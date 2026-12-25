//! Waiting for sockets and serving them, the second half of `io_loop`.
//!
//! There are two passes over ready sockets. The first one serves transmission
//! and sockets with `fast_rx`, several steps for each of them. The second one
//! serves reception of other sockets. As handling of received data is usually
//! expensive, just a few of them are served in one iteration; the next one
//! continues where the previous one ended.

use super::*;
use crate::evloop::Class;
use bird_sys::poll::{poll, pollfd, PollFd, POLLERR, POLLHUP, POLLIN, POLLOUT};
use std::time::Duration;

/// Maximum of steps for one socket in the first pass.
const MAX_STEPS: usize = 4;
/// The same for connections which are accepted. Every iteration of the main loop asks about
/// all sockets, so thousands of clients would wait for long if it accepted just a few.
const MAX_ACCEPTS: usize = 64;
/// Maximum of steps for all sockets in the second pass.
const MAX_RX_STEPS: usize = 4;
/// Number of iterations which may skip the second pass because of events.
const SHORT_LOOP_MAX: u32 = 10;
/// Pause of accepting connections when resources are exhausted.
const ACCEPT_PAUSE: Btime = Btime::secs(1);

/// Order of sockets and state kept between iterations.
#[derive(Default)]
pub(crate) struct Sched {
    /// Open sockets in the order of creation, which is that of their numbers. Closed ones
    /// are `NONE` until the next wait.
    list: Vec<(u64, SockId)>,
    has_closed: bool,
    last_seq: u64,
    /// Where the second pass continues.
    next_slow: u64,
    short_loops: u32,
    /// Buffer for received data.
    buffer: Vec<u8>,
    /// Buffers for waiting, as there may be thousands of sockets.
    fds: Vec<PollFd>,
    ready: Vec<Ready>,
}

impl Sched {
    pub(super) fn new_seq(&mut self) -> u64 {
        self.last_seq += 1;
        self.last_seq
    }
    pub(super) fn add(&mut self, seq: u64, id: SockId) {
        self.list.push((seq, id));
    }
    pub(super) fn remove(&mut self, seq: u64) {
        if let Ok(i) = self.list.binary_search_by_key(&seq, |s| s.0) {
            self.list[i].1 = SockId::NONE;
            self.has_closed = true;
        }
    }
    pub(super) fn iter(&self) -> impl Iterator<Item = (u64, SockId)> + '_ {
        self.list.iter().copied().filter(|s| !s.1.is_none())
    }
}

/// A socket found ready.
#[derive(Clone, Copy)]
struct Ready {
    seq: u64,
    id: SockId,
    revents: i16,
}

impl Sock {
    /// What to wait for.
    fn poll_events(&self, now: Btime) -> i16 {
        let hooks = &self.par.hooks;
        let rx = hooks.rx.is_some() && !self.rx_paused && self.end == End::Open;
        let when = |c, e| if c { e } else { 0 };
        match self.par.ty {
            _ if self.end == End::Failed => 0,
            SkType::TcpActive => POLLOUT,
            SkType::TcpPassive | SkType::UnixPassive => {
                when(hooks.accept.is_some() && now >= self.accept_after, POLLIN)
            }
            SkType::Magic => when(rx, POLLIN) | when(hooks.tx.is_some(), POLLOUT),
            _ => when(rx, POLLIN) | when(self.pending() > 0, POLLOUT),
        }
    }
    fn has_leftover(&self) -> bool {
        self.rx_again && !self.rx_paused && self.par.hooks.rx.is_some() && self.end != End::Failed
    }
    /// Description of a stream for the `rx` hook.
    fn stream_info(&self) -> RxInfo {
        RxInfo {
            faddr: self.par.daddr,
            fport: self.par.dport,
            laddr: self.par.saddr,
            lifindex: self.ifindex(),
            ttl: -1,
            truncated: false,
        }
    }
}

impl Core {
    /// Wait for sockets and serve them. `busy` says that there are events
    /// waiting, so expensive work has to be postponed.
    pub(crate) fn sk_poll(&mut self, wait: Btime, busy: bool) {
        let mut fds = std::mem::take(&mut self.sched.fds);
        let mut ready = std::mem::take(&mut self.sched.ready);
        self.sk_wait(wait, &mut fds, &mut ready);
        if !ready.is_empty() {
            self.sk_serve(&ready, busy);
        }
        (self.sched.fds, self.sched.ready) = (fds, ready);
    }
    /// Find sockets which are ready.
    fn sk_wait(&mut self, mut wait: Btime, fds: &mut Vec<PollFd>, ready: &mut Vec<Ready>) {
        let now = self.now();
        let waker = self.waker();
        if std::mem::take(&mut self.sched.has_closed) {
            self.sched.list.retain(|s| !s.1.is_none());
        }
        fds.clear();
        ready.clear();
        fds.push(pollfd(waker.fd(), POLLIN));
        let mut has_leftover = false;
        for (_, id) in &self.sched.list {
            let s = &self.socks[*id];
            let events = s.poll_events(now);
            let leftover = s.has_leftover();
            if leftover {
                has_leftover = true;
                wait = Btime(0);
            }
            if s.accept_after > now {
                wait = wait.min(s.accept_after - now);
            }
            // Every socket has its place; negative descriptors are ignored by the system.
            fds.push(pollfd(if events != 0 || leftover { s.fd } else { -1 }, events));
        }

        self.evloop.monitor.loop_end(now);
        let r = poll(fds, Some(Duration::from_micros(wait.0.max(0) as u64)));
        let count = r.unwrap_or_else(|e| crate::die!("poll: {}", bird_sys::strerror(errno_of(&e))));
        self.update_time();
        self.evloop.woken = self.now();
        self.evloop.monitor.loop_begin(self.evloop.woken);

        if count > 0 || has_leftover {
            for ((seq, id), f) in self.sched.list.iter().zip(&fds[1..]) {
                // Data in the buffer are as good as those in the kernel.
                let leftover = if has_leftover && self.socks[*id].has_leftover() { POLLIN } else { 0 };
                let revents = f.revents | leftover;
                if revents != 0 {
                    ready.push(Ready { seq: *seq, id: *id, revents });
                }
            }
        }
        if fds[0].revents != 0 {
            waker.clear();
            self.run_mail();
            self.cli_kick_echo();
        }
    }
    fn sk_serve(&mut self, ready: &[Ready], busy: bool) {
        self.sk_fast_pass(ready);
        self.sched.short_loops += 1;
        if busy && self.sched.short_loops < SHORT_LOOP_MAX {
            return;
        }
        self.sched.short_loops = 0;
        self.sk_slow_pass(ready);
    }

    fn sk_fast_pass(&mut self, ready: &[Ready]) {
        for r in ready {
            let fast = |s: &Sock| s.par.fast_rx && s.poll_events(s.accept_after) & POLLIN != 0;
            let is_passive = self.socks.get(r.id).is_some_and(|s| s.par.ty.is_passive());
            for _ in 0..if is_passive { MAX_ACCEPTS } else { MAX_STEPS } {
                let go = r.revents & POLLIN != 0 && self.socks.get(r.id).is_some_and(fast);
                if !go || !self.sk_read_step(r.id) {
                    break;
                }
                // Queues of many neighbors stay small and in the cache of the processor when
                // changes are sent before more of them come.
                self.run_events(Class::Normal, usize::MAX);
            }
            for _ in 0..MAX_STEPS {
                if r.revents & POLLOUT == 0 || !self.sk_write_step(r.id) {
                    break;
                }
            }
        }
    }

    fn sk_slow_pass(&mut self, ready: &[Ready]) {
        let start = ready.partition_point(|r| r.seq < self.sched.next_slow);
        // When there is nothing behind that point, begin from the first one.
        let start = if start == ready.len() { 0 } else { start };
        let mut count = 0;
        for r in &ready[start..] {
            if count >= MAX_RX_STEPS {
                self.sched.next_slow = r.seq;
                return;
            }
            let Some(s) = self.socks.get(r.id) else { continue };
            let wants_rx = (s.poll_events(s.accept_after) & POLLIN != 0 || s.has_leftover()) && !s.par.fast_rx;
            let has_rx = r.revents & POLLIN != 0;
            if wants_rx && has_rx {
                count += 1;
                self.sk_read_step(r.id);
            }
            // While there are data, reading goes on and finds the error or the
            // end of file after them.
            if r.revents & (POLLHUP | POLLERR) != 0 && !(has_rx && (wants_rx || s_fast(self, r.id))) {
                self.sk_poll_error(r.id, r.revents);
            }
        }
        self.sched.next_slow = 0;
    }

    /// Receive something and pass it to the hook. Returns whether it makes sense
    /// to try again.
    fn sk_read_step(&mut self, id: SockId) -> bool {
        let Some(s) = self.socks.get_mut(id) else { return false };
        let ty = s.par.ty;
        if ty.is_passive() {
            return self.sk_accept(id);
        }
        if ty == SkType::Magic {
            let info = s.stream_info();
            self.sk_call_rx(id, &[], info);
            return false;
        }
        if s.has_leftover() {
            let (info, data) = (s.stream_info(), std::mem::take(&mut s.rbuf));
            self.sk_call_rx(id, &data, info);
            return true;
        }
        if s.end != End::Open {
            return false;
        }
        let size = s.rx_size();
        if ty.is_stream() && s.rbuf.len() >= size {
            // The hook cannot do anything with a full buffer.
            self.sk_run_error(id, libc::EMSGSIZE);
            return false;
        }
        // It is not needed twice, as hooks do not wait for sockets.
        let mut buf = std::mem::take(&mut self.sched.buffer);
        if buf.len() < size {
            buf.resize(size, 0);
        }
        let again = match ty.is_datagram() {
            true => self.sk_read_datagram(id, &mut buf[..size]),
            false => self.sk_read_stream(id, &mut buf[..size]),
        };
        self.sched.buffer = buf;
        again
    }

    fn sk_read_stream(&mut self, id: SockId, buf: &mut [u8]) -> bool {
        let Some(s) = self.socks.get_mut(id) else { return false };
        let kept = s.rbuf.len();
        buf[..kept].copy_from_slice(&s.rbuf);
        match sys::read(s.handle.as_fd(), &mut buf[kept..]) {
            Ok(0) => {
                self.sk_run_error(id, 0);
                false
            }
            Ok(n) => {
                let info = s.stream_info();
                self.sk_call_rx(id, &buf[..kept + n], info);
                true
            }
            Err(e) if is_temporary(&e) => false,
            Err(e) => {
                self.sk_run_error(id, errno_of(&e));
                false
            }
        }
    }

    fn sk_read_datagram(&mut self, id: SockId, buf: &mut [u8]) -> bool {
        let Some(s) = self.socks.get_mut(id) else { return false };
        match sys::recv_datagram(s.handle.as_fd(), buf) {
            Ok((n, info)) => {
                let mut data = &buf[..n];
                if s.par.ty == SkType::Ip && s.af == Af::Ip4 {
                    let Some(payload) = sys::skip_ip_header(data) else { return true };
                    data = payload;
                }
                self.sk_call_rx(id, data, info);
                true
            }
            Err(e) if is_temporary(&e) => false,
            Err(e) => {
                self.sk_run_error(id, errno_of(&e));
                false
            }
        }
    }

    /// Pass all received data to the `rx` hook and keep the rest.
    fn sk_call_rx(&mut self, id: SockId, data: &[u8], info: RxInfo) {
        let Some(s) = self.socks.get_mut(id) else { return };
        s.rbuf.clear();
        let (Some(hook), owner) = (s.par.hooks.rx.clone(), s.owner) else {
            // It may come back.
            if s.par.ty.is_stream() {
                s.rbuf.extend_from_slice(data);
            }
            return;
        };
        s.rx_again = false;
        self.run_hook("rx", owner, |core| {
            // The hook may do anything with the socket.
            let used = hook(core, id, data, &info);
            let Some(s) = core.socks.get_mut(id) else { return };
            if s.par.ty.is_stream() && used < data.len() {
                s.rbuf.extend_from_slice(&data[used..]);
                // Hooks replaced meanwhile have not seen the rest yet.
                let same = s.par.hooks.rx.as_ref().is_some_and(|h| Rc::ptr_eq(h, &hook));
                s.rx_again |= !same;
            } else {
                s.rbuf.shrink_to(BUFFER_KEPT);
            }
        });
    }

    /// Accept one connection (`sk_passive_connected`).
    fn sk_accept(&mut self, id: SockId) -> bool {
        let now = self.now();
        let Some(s) = self.socks.get_mut(id) else { return false };
        let (handle, peer) = match sys::accept(s.borrow_fd()) {
            Ok(x) => x,
            Err(e) if is_temporary(&e) => return false,
            Err(e) => {
                let errno = errno_of(&e);
                if matches!(errno, libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM) {
                    // The connection still waits, so it would be tried again
                    // and again.
                    s.accept_after = now + ACCEPT_PAUSE;
                }
                self.sk_run_error(id, errno);
                return false;
            }
        };
        let ty = if s.par.ty == SkType::TcpPassive { SkType::Tcp } else { SkType::Unix };
        let mut par = SockParams {
            ttl: s.par.ttl,
            tos: s.par.tos,
            vrf: s.par.vrf.clone(),
            iface: s.par.iface.clone(),
            rbsize: s.par.rbsize,
            tbsize: s.par.tbsize,
            ..SockParams::new(ty)
        };
        let (owner, af) = (s.owner, s.af);
        if ty == SkType::Tcp {
            self.sk_accepted_addrs(&handle, peer, &mut par);
            let mut spec = par.spec(SockKind::Tcp, af);
            // Failures of options which are only warnings concern datagrams.
            if let Err(e) = sys::setup(handle.as_fd(), &mut spec, &mut vec![]) {
                crate::log_err!("SOCK: Incoming connection: {e}");
                return true;
            }
        }
        let new = self.sk_insert(owner, par, af, handle);
        let hook = self.socks.get(id).and_then(|s| s.par.hooks.accept.clone());
        match hook {
            Some(h) => self.run_hook("accept", owner, |core| h(core, id, new)),
            None => self.sk_close(new),
        }
        true
    }

    /// Fill in both addresses of an accepted connection and find its interface.
    fn sk_accepted_addrs(&self, fd: &OwnedFd, peer: Option<Endpoint>, par: &mut SockParams) {
        let mut local_if = None;
        match sys::local_addr(fd.as_fd()) {
            Ok(e) => {
                (par.saddr, par.sport) = (e.addr, e.port);
                local_if = self.sk_scope_iface(&e);
            }
            Err(_) => crate::log_warn!("SOCK: Cannot get local IP address for TCP<"),
        }
        let mut remote_if = None;
        match peer {
            Some(e) => {
                (par.daddr, par.dport) = (e.addr, e.port);
                remote_if = self.sk_scope_iface(&e);
            }
            None => crate::log_warn!("SOCK: Cannot get remote IP address for TCP<"),
        }
        if let (Some(a), Some(b)) = (&local_if, &remote_if) {
            if !Rc::ptr_eq(a, b) {
                crate::log_warn!(
                    "SOCK: Interface collision for TCP<, got src {}%{}, dst {}%{}",
                    par.saddr,
                    a.name,
                    par.daddr,
                    b.name
                );
            }
        }
        if let Some(own) = &par.iface {
            for (what, addr, i) in [("src", par.saddr, &local_if), ("dst", par.daddr, &remote_if)] {
                if let Some(i) = i.as_ref().filter(|i| !Rc::ptr_eq(i, own)) {
                    crate::log_warn!(
                        "SOCK: Interface collision for TCP<%{}, got {what} {addr}%{}",
                        own.name,
                        i.name
                    );
                }
            }
        }
        par.iface = par.iface.take().or(remote_if).or(local_if);
    }

    /// Interface of a link-local address.
    fn sk_scope_iface(&self, e: &Endpoint) -> Option<Rc<Iface>> {
        if !e.addr.is_link_local() {
            return None;
        }
        let i = self.if_find_by_index(e.scope);
        if i.is_none() {
            crate::log_warn!(
                "SOCK: Failed to resolve interface ID {} of link-local address {}",
                e.scope,
                e.addr
            );
        }
        i
    }

    /// Send waiting data. Returns whether it makes sense to try again.
    fn sk_write_step(&mut self, id: SockId) -> bool {
        let Some(s) = self.socks.get_mut(id) else { return false };
        match s.par.ty {
            _ if s.end == End::Failed => false,
            SkType::TcpActive => {
                self.sk_finish_connect(id);
                false
            }
            SkType::Magic => {
                self.sk_call_tx(id);
                false
            }
            ty if ty.is_datagram() => {
                if s.pending() == 0 {
                    return false;
                }
                let r = s.send_datagram(&s.tbuf, s.tdst);
                if r.as_ref().is_err_and(is_temporary) {
                    return false;
                }
                s.reset_tx();
                match r {
                    Ok(_) => self.sk_call_tx(id),
                    Err(e) => self.sk_run_error(id, errno_of(&e)),
                }
                true
            }
            _ => {
                if s.pending() == 0 {
                    return false;
                }
                match s.flush_stream() {
                    Ok(false) => false,
                    Ok(true) => {
                        self.sk_call_tx(id);
                        true
                    }
                    Err(errno) => {
                        s.end = End::Failed;
                        self.sk_run_error(id, errno);
                        false
                    }
                }
            }
        }
    }

    fn sk_call_tx(&mut self, id: SockId) {
        let Some(s) = self.socks.get_mut(id) else { return };
        s.tx_wait = false;
        let owner = s.owner;
        if let Some(hook) = s.par.hooks.tx.clone() {
            self.run_hook("tx", owner, |core| hook(core, id));
        }
    }

    /// Find the result of a connection attempt.
    fn sk_finish_connect(&mut self, id: SockId) {
        let Some(s) = self.socks.get_mut(id) else { return };
        let peer = s.endpoint(s.par.daddr, s.par.dport, None);
        match sys::connect(s.borrow_fd(), s.af, &peer) {
            Ok(()) => {}
            Err(e) if is_temporary(&e) || errno_of(&e) == libc::EINPROGRESS => return,
            Err(e) => return self.sk_run_error(id, errno_of(&e)),
        }
        s.par.ty = SkType::Tcp;
        match sys::local_addr(s.borrow_fd()) {
            Ok(e) => {
                (s.par.saddr, s.par.sport) = (e.addr, e.port);
                if let Some(i) = self.sk_scope_iface(&e) {
                    self.socks[id].par.iface = Some(i);
                }
            }
            Err(_) => crate::log_warn!("SOCK: Cannot get local IP address for TCP>"),
        }
        self.sk_call_tx(id);
    }

    /// Handle `POLLERR` and `POLLHUP` (`sk_err`).
    fn sk_poll_error(&mut self, id: SockId, revents: i16) {
        let Some(s) = self.socks.get_mut(id) else { return };
        if s.end == End::Failed {
            return;
        }
        let mut errno = 0;
        if s.par.ty != SkType::Magic && revents & POLLERR != 0 {
            match sys::take_error(s.borrow_fd()) {
                Ok(e) => errno = e,
                Err(e) => {
                    crate::log_err!("IO: Socket error: SO_ERROR: {}", bird_sys::strerror(errno_of(&e)))
                }
            }
        }
        if s.par.ty.is_stream() {
            // Neither direction works.
            s.end = End::Eof;
        }
        self.sk_run_error(id, errno);
    }

    /// Call the error hook from the main loop.
    fn sk_run_error(&mut self, id: SockId, errno: i32) {
        if let Some(owner) = self.socks.get(id).map(|s| s.owner) {
            self.run_hook("err", owner, |core| core.sk_report_error(id, errno));
        }
    }

    /// Change the state of a broken socket and call the error hook.
    pub(super) fn sk_report_error(&mut self, id: SockId, errno: i32) {
        let Some(s) = self.socks.get_mut(id) else { return };
        let stream = s.par.ty.is_stream();
        if stream {
            // After the first end of file, it is still possible to send.
            s.end = if errno == 0 && s.end == End::Open { End::Eof } else { End::Failed };
            if s.end == End::Failed {
                s.reset_tx();
            }
        }
        match s.par.hooks.err.clone() {
            Some(hook) => hook(self, id, errno),
            None if stream => self.sk_close(id),
            None => {}
        }
    }
}

fn s_fast(core: &Core, id: SockId) -> bool {
    core.socks.get(id).is_some_and(|s| s.par.fast_rx && s.end == End::Open && !s.rx_paused)
}
