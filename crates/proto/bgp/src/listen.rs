//! Listening sockets, which are shared by all instances with the same local
//! address, and incoming connections.
//!
//! Every instance has a request for each socket it needs. TCP-MD5 and TCP-AO keys
//! belong to the request: they are installed whenever a socket is assigned to it
//! and removed with it.

use crate::conn::{reject, BUFFER, EXT_BUFFER, TOS_CONTROL};
use crate::config::BgpConfig;
use crate::error::MiscError;
use crate::proto::{BgpProto, Side, StartState};
use bird_core::prelude::*;

/// Period of attempts to open sockets on interfaces which could not be opened.
const RETRY: Btime = Btime::secs(10);
/// Connections which both sides have opened at the same time come within this time.
const CROSSING_TIME: Btime = Btime::secs(1);

/// What a socket is bound to (`struct bgp_socket_params`).
#[derive(Clone)]
pub(crate) struct ListenParams {
    pub addr: IpAddr,
    pub port: u16,
    pub iface: Option<Rc<Iface>>,
    pub vrf: Option<Rc<Iface>>,
    pub free_bind: bool,
}

impl ListenParams {
    fn new(cf: &BgpConfig, iface: Option<Rc<Iface>>, vrf: Option<Rc<Iface>>) -> ListenParams {
        let any = if cf.ipv4 { IpAddr::NONE4 } else { IpAddr::NONE };
        let addr = if cf.strict_bind && !cf.local_ip.is_zero() { cf.local_ip } else { any };
        ListenParams { addr, port: cf.local_port, iface, vrf, free_bind: cf.free_bind }
    }
    fn same(&self, o: &ListenParams) -> bool {
        self.addr == o.addr
            && self.port == o.port
            && self.free_bind == o.free_bind
            && same_iface(self.iface.as_ref(), o.iface.as_ref())
            && same_iface(self.vrf.as_ref(), o.vrf.as_ref())
    }
    fn open(&self, core: &mut Core) -> SkResult<SockId> {
        let mut par = SockParams::new(SkType::TcpPassive);
        par.af = Some(if self.addr.is_ip4() { Af::Ip4 } else { Af::Ip6 });
        (par.saddr, par.sport) = (self.addr, self.port);
        (par.iface, par.vrf) = (self.iface.clone(), self.vrf.clone());
        if self.free_bind {
            par.flags |= SkFlags::FREEBIND;
        }
        (par.ttl, par.tos) = (Some(255), Some(TOS_CONTROL));
        (par.rbsize, par.tbsize) = (BUFFER, BUFFER);
        par.hooks.accept = Some(Rc::new(|core, _, sk| incoming_connection(core, sk)));
        par.hooks.err = Some(Rc::new(|_, _, errno| listen_error(errno)));
        core.sk_open(Owner::Core, par)
    }
}

/// An open socket (`struct bgp_socket`).
struct ListenSocket {
    params: ListenParams,
    sk: SockId,
    /// Number of requests using it.
    users: usize,
}

/// Sockets of all instances, kept by [`Core::shared_state`].
#[derive(Default)]
struct ListenSockets(Vec<ListenSocket>);

/// Need of an instance for a socket (`struct bgp_listen_request`).
pub(crate) struct ListenRequest {
    params: ListenParams,
    /// Missing when the socket could not be opened or prepared.
    pub sk: Option<SockId>,
}

impl BgpProto {
    fn trace_listen(&self, core: &Core, p: &ListenParams, what: &str) {
        let iface = p.iface.as_ref().map_or(String::new(), |i| format!("%{}", i.name));
        let vrf = p.vrf.as_ref().map_or("default", |v| &v.name);
        let flags = if p.free_bind { SkFlags::FREEBIND } else { SkFlags::empty() };
        let (addr, port, flags) = (p.addr, p.port, flags.bits());
        trace!(
            core,
            self.id,
            D_IFACES,
            "Listening socket at {addr}{iface} port {port} (vrf {vrf}) flags {flags}: {what}"
        );
    }

    /// Find or open a socket and add own keys to it (`bgp_listen_open`).
    fn listen_attach(&mut self, core: &mut Core, params: &ListenParams) -> Result<SockId, MiscError> {
        let list = &mut core.shared_state::<ListenSockets>().0;
        let sk = if let Some(s) = list.iter_mut().find(|s| s.params.same(params)) {
            s.users += 1;
            let sk = s.sk;
            self.trace_listen(core, params, "exists");
            sk
        } else {
            let sk = params.open(core).map_err(|e| {
                sk_log_error(&core.protos[self.id].name, &e);
                log_err!("{}: Cannot open listening socket", core.protos[self.id].name);
                MiscError::NoSocket
            })?;
            let new = ListenSocket { params: params.clone(), sk, users: 1 };
            core.shared_state::<ListenSockets>().0.push(new);
            self.trace_listen(core, params, "create");
            sk
        };
        if self.install_keys(core, sk).is_err() {
            self.listen_detach(core, params);
            return Err(MiscError::InvalidAuth);
        }
        Ok(sk)
    }
    fn listen_detach(&self, core: &mut Core, params: &ListenParams) {
        let list = &mut core.shared_state::<ListenSockets>().0;
        let Some(i) = list.iter().position(|s| s.params.same(params)) else { return };
        list[i].users -= 1;
        if list[i].users > 0 {
            self.trace_listen(core, params, "unlink");
        } else {
            let s = list.remove(i);
            core.sk_close(s.sk);
            self.trace_listen(core, params, "free");
        }
    }

    /// Open the listening socket when it is known at the start (`bgp_open`).
    pub(crate) fn listen_open(&mut self, core: &mut Core) -> Result<(), MiscError> {
        // Sockets on interfaces are opened by notifications about them. Spawned
        // instances use sockets of their parents, which are needed anyway.
        if self.conf.ipatt.is_some() || self.cf.parent.is_some() {
            return Ok(());
        }
        let iface = self.conf.iface.clone().filter(|_| self.conf.strict_bind);
        let params = ListenParams::new(&self.conf, iface, core.protos[self.id].vrf.clone());
        let sk = Some(self.listen_attach(core, &params)?);
        self.listen.push(ListenRequest { params, sk });
        Ok(())
    }
    /// Release all sockets (`bgp_close`).
    pub(crate) fn listen_close(&mut self, core: &mut Core) {
        while let Some(req) = self.listen.pop() {
            self.listen_release(core, req);
        }
    }
    fn listen_release(&mut self, core: &mut Core, req: ListenRequest) {
        if let Some(sk) = req.sk {
            self.remove_keys(core, sk);
            self.listen_detach(core, &req.params);
        }
    }

    /// Add or remove the socket on an interface (`bgp_iface_update`).
    pub(crate) fn listen_iface(&mut self, core: &mut Core, iface: &Rc<Iface>, add: bool) {
        let vrf = core.protos[self.id].vrf.clone();
        let params = ListenParams::new(&self.conf, Some(iface.clone()), vrf);
        let found = self.listen.iter().position(|r| r.params.same(&params));
        match (found, add) {
            (None, true) => {
                let sk = self.listen_attach(core, &params).ok();
                if sk.is_none() {
                    core.timer_start(self.listen_timer, RETRY);
                }
                self.listen.push(ListenRequest { params, sk });
            }
            (Some(i), false) => {
                let req = self.listen.remove(i);
                self.listen_release(core, req);
            }
            _ => {}
        }
    }
    /// Try to open sockets which failed before.
    pub(crate) fn listen_retry(&mut self, core: &mut Core) {
        for i in 0..self.listen.len() {
            if self.listen[i].sk.is_none() {
                let params = self.listen[i].params.clone();
                self.listen[i].sk = self.listen_attach(core, &params).ok();
            }
        }
        if self.listen.iter().any(|r| r.sk.is_none()) {
            core.timer_start(self.listen_timer, RETRY);
        }
    }

    /// Which notifications are needed for sockets on interfaces.
    pub(crate) fn iface_wants(cf: &BgpConfig) -> Wants {
        // With free bind, the local address may be missing on the interface.
        match cf.ipatt {
            None => Wants::empty(),
            Some(_) if cf.local_ip.is_zero() || cf.free_bind => Wants::IFACES,
            Some(_) => Wants::ADDRS,
        }
    }
    /// Interfaces where the instance should listen with the given configuration.
    fn listen_ifaces(&self, core: &Core, cf: &BgpConfig) -> Vec<Rc<Iface>> {
        let wants = BgpProto::iface_wants(cf);
        let vrf = core.protos[self.id].vrf.clone();
        let has_local = |i: &Iface| i.addrs.borrow().iter().any(|a| a.ip == cf.local_ip);
        let is_wanted = |i: &&Rc<Iface>| {
            cf.ipatt.as_ref().is_some_and(|p| p.matches(i, None))
                && i.is_up()
                && (!core.protos[self.id].vrf_set || i.in_vrf(vrf.as_ref()))
                && (wants == Wants::IFACES || has_local(i))
        };
        core.ifaces.list.iter().filter(is_wanted).cloned().collect()
    }
    /// Follow a change of the interface pattern (`bgp_if_reload`).
    pub(crate) fn listen_reload(&mut self, core: &mut Core, old: &BgpConfig) {
        let (old, new) = (self.listen_ifaces(core, old), self.listen_ifaces(core, &self.conf));
        let has = |list: &[Rc<Iface>], i: &Rc<Iface>| list.iter().any(|x| Rc::ptr_eq(x, i));
        for i in old.iter().filter(|i| !has(&new, i)) {
            self.listen_iface(core, i, false);
        }
        for i in new.iter().filter(|i| !has(&old, i)) {
            self.listen_iface(core, i, true);
        }
    }
}

/// `bgp_listen_sock_err`
fn listen_error(errno: i32) {
    if errno == libc::ECONNABORTED {
        log_warn!("BGP: Incoming connection aborted");
    } else {
        log_err!("BGP: Error on listening socket: {}", bird_core::sys::strerror(errno));
    }
}

/// Ends of an incoming connection.
struct Incoming {
    remote: IpAddr,
    remote_port: u16,
    local: IpAddr,
    local_port: u16,
    iface: Option<Rc<Iface>>,
    vrf: Option<Rc<Iface>>,
}
impl Incoming {
    fn new(par: &SockParams) -> Incoming {
        Incoming {
            remote: par.daddr,
            remote_port: par.dport,
            local: par.saddr,
            local_port: par.sport,
            iface: par.iface.clone(),
            vrf: par.vrf.clone(),
        }
    }
    /// Text for messages, with the interface of a link-local address.
    fn text(&self) -> String {
        format!("{}{} (port {})", self.remote, scope_text(self.remote, self.iface.as_ref()), self.remote_port)
    }
}

/// Suffix of a link-local address.
pub(crate) fn scope_text(addr: IpAddr, iface: Option<&Rc<Iface>>) -> String {
    match iface {
        Some(i) if addr.is_link_local() => format!("%{}", i.name),
        _ => String::new(),
    }
}

/// Instance for an incoming connection (`bgp_find_proto`): the one for the
/// address, or the dynamic one with the longest range. A disabled one is used, and so
/// refuses the neighbor, only when there is no other for the same address or range.
fn find_proto(core: &Core, c: &Incoming) -> Option<ProtoId> {
    // The interface is known only for link-local addresses and for sockets bound
    // to an interface.
    let link = c.local.is_link_local() || c.remote.is_link_local();
    let accepts = |p: &BgpProto| {
        let cf = &p.conf;
        let same_vrf = same_iface(core.protos[p.id].vrf.as_ref(), c.vrf.as_ref());
        let right_iface = match (&cf.iface, &cf.ipatt) {
            _ if !link && !cf.strict_bind => true,
            (Some(i), _) => same_iface(Some(i), c.iface.as_ref()),
            (None, Some(patt)) => c.iface.as_ref().is_some_and(|i| patt.matches(i, None)),
            (None, None) => true,
        };
        (p.remote_ip == c.remote || p.is_dynamic())
            && cf.remote_range.as_ref().is_none_or(|r| r.contains(c.remote))
            && same_vrf
            && cf.local_port == c.local_port
            && (cf.local_ip.is_zero() || cf.local_ip == c.local)
            && right_iface
    };
    let candidates = core.protos_iter().filter_map(|p| core.proto_ref::<BgpProto>(p.id)).filter(|p| accepts(p));
    let rank = |p: &&BgpProto| {
        let range = p.conf.remote_range.as_ref().filter(|_| p.is_dynamic());
        (range.map(|r| u8::MAX - r.pxlen()), core.protos[p.id].disabled)
    };
    candidates.min_by_key(rank).map(|p| p.id)
}

/// Accept hook of all listening sockets (`bgp_incoming_connection`).
fn incoming_connection(core: &mut Core, sk: SockId) {
    let c = Incoming::new(&core.socks[sk].par);
    let Some(pid) = find_proto(core, &c) else {
        log_warn!("BGP: Unexpected connect from unknown address {}", c.text());
        reject(core, sk);
        return;
    };
    core.with_proto::<BgpProto, _>(pid, |p, core| p.incoming(core, sk, &c));
}

impl BgpProto {
    fn incoming(&mut self, core: &mut Core, sk: SockId, c: &Incoming) {
        let name = core.protos[self.id].name.clone();
        if core.protos[self.id].state != PState::Down && !self.ao.is_empty() {
            let current = core.sk_get_ao_info(sk).ok().and_then(|i| i.current_key);
            if current.is_none() {
                log_warn!("{name}: Connection from address {} has no TCP-AO key", c.text());
                core.sk_close(sk);
                return;
            }
        }

        // Several incoming connections in the state OpenSent should be kept, see
        // RFC 4271, 8.2.1. We have only one of them, but a new one replaces the old
        // one whose OPEN has not come yet: a restarted neighbor connects again.
        let running = matches!(core.protos[self.id].state, PState::Start | PState::Up);
        let is_replaceable = self.conns.inc.state <= crate::proto::ConnState::OpenSent;
        let mut accepted = running && self.start_state >= StartState::Connect && is_replaceable;
        // RFC 4724 4.2: the neighbor has restarted, and the end of the old connection was not noticed. But when the session has
        // just begun, both sides have connected at the same time, and this is the other connection (RFC 4271 6.8). After a
        // restart, of the neighbor or of ours, old routes would be gone with another one.
        let is_crossing = core.now() - self.last_established < CROSSING_TIME;
        if self.conn.is_some() && self.gr_ready && !is_crossing {
            self.store_error(core, None, MiscError::GracefulRestart.into());
            self.restart_session(core, crate::fsm::FSM_TCP_CONFIRMED);
            // The protocol stops when no routes are kept.
            accepted = core.protos[self.id].state == PState::Start;
        }
        let verdict = if accepted { "accepted" } else { "rejected" };
        trace!(core, self.id, D_EVENTS, "Incoming connection from {} {verdict}", c.text());
        if !accepted {
            match core.protos[self.id].disabled {
                true => reject(core, sk),
                // We are not ready, or there is another connection. The neighbor should try again.
                false => core.sk_close(sk),
            }
            return;
        }
        if self.conns.inc.sk.is_some() {
            self.enter_idle(core, Side::In);
        }
        if let Err(e) = self.setup_incoming(core, sk) {
            if let Some(e) = e {
                sk_log_error(&name, &e);
            }
            log_err!("{name}: Incoming connection aborted");
            core.sk_close(sk);
            return;
        }
        if self.is_dynamic() {
            self.spawn_for_connection(core, sk, c.remote, c.local, c.iface.clone());
        } else {
            self.accept(core, sk);
        }
    }
    /// Set options which the listening socket does not have. An error without a
    /// description was logged already.
    fn setup_incoming(&mut self, core: &mut Core, sk: SockId) -> Result<(), Option<SkError>> {
        let hops = self.conf.hops();
        core.sk_set_ttl(sk, if self.conf.ttl_security { 255 } else { hops })?;
        if self.conf.ttl_security {
            core.sk_set_min_ttl(sk, (256 - u16::from(hops)) as u8)?;
        }
        if !self.ao.is_empty() {
            let name = core.protos[self.id].name.clone();
            let keys = self.ao.usable(&name).ok_or(None)?;
            // Differences and errors are logged by the function.
            if core.sk_check_ao_keys(sk, &keys, &name) != Ok(true) {
                return Err(None);
            }
            core.sk_set_rnext_ao_key(sk, &keys[0])?;
        }
        if self.conf.enable_extended_messages {
            core.sk_set_rbsize(sk, EXT_BUFFER);
            core.sk_set_tbsize(sk, EXT_BUFFER);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notifications_about_interfaces() {
        let wants = |ipatt: bool, local: IpAddr, free_bind: bool| {
            let ipatt = ipatt.then(Rc::default);
            BgpProto::iface_wants(&BgpConfig { ipatt, local_ip: local, free_bind, ..Default::default() })
        };
        let addr = IpAddr::from_ip4(Ip4::new(10, 0, 0, 1));
        assert_eq!(wants(false, addr, true), Wants::empty());
        assert_eq!(wants(true, IpAddr::NONE, false), Wants::IFACES);
        assert_eq!(wants(true, addr, false), Wants::ADDRS);
        assert_eq!(wants(true, addr, true), Wants::IFACES);
    }
}
