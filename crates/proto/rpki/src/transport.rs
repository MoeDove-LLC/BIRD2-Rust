//! Opening and closing of connections (`proto/rpki/transport.c` and
//! `tcp_transport.c`).

use crate::config::{Server, Transport};
#[cfg(feature = "secure")]
use crate::helper::{self, Failure, Guard, Message};
use crate::packet::MAX_LEN;
use crate::Rpki;
use bird_core::evloop::MailboxId;
use bird_core::prelude::*;
use bird_sys::strerror;

/// Value of the TOS field: Internetwork Control.
const PRECEDENCE: u8 = 0xc0;
/// Limit for a connection in seconds when there is another address to be tried.
const SHORT_TIME: u32 = 30;

/// Progress of a connection.
#[derive(Default)]
pub enum Connection {
    #[default]
    None,
    /// Waiting for addresses of the server.
    Resolving(MailboxId),
    /// TCP is being connected.
    Connecting(SockId),
    /// SSH or TLS is being prepared, the socket leads to its thread.
    #[cfg(feature = "secure")]
    Authenticating(SockId, Helper),
    /// PDUs may be sent.
    Open(SockId),
    #[cfg(feature = "secure")]
    OpenSecure(SockId, Helper),
}

/// Connection to the thread working with SSH or TLS.
#[cfg(feature = "secure")]
pub struct Helper {
    mailbox: MailboxId,
    failure: Failure,
    _guard: Guard,
}

impl Rpki {
    pub fn current_server(&self) -> Server {
        let c = self.config();
        let mut servers = c.servers();
        servers.nth(self.server).unwrap_or(Server { host: c.remote.clone(), port: c.port })
    }
    /// Socket for sending and receiving of PDUs.
    pub fn open_socket(&self) -> Option<SockId> {
        match self.conn {
            Connection::Open(sk) => Some(sk),
            #[cfg(feature = "secure")]
            Connection::OpenSecure(sk, _) => Some(sk),
            _ => None,
        }
    }

    /// Begin to connect to the current server (`rpki_open_connection`).
    pub fn open_connection(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Opening a connection");
        let server = self.current_server();
        // This attempt consumes the previous failure, even if reconfiguration
        // has since removed the last backup.
        self.failed.remove(&server);
        self.prune_timing(core);
        self.is_origin = self.origin.as_ref() == Some(&server);
        self.addrs.clear();
        self.start_connect_timer(core);
        if let Some(a) = server.address() {
            self.addrs.push_back(a);
            return self.connect_next(core, "");
        }
        let pid = self.id;
        let request = core.resolve_hostname(Owner::Proto(pid), &server.host, false, move |core, r| {
            core.with_proto(pid, |p: &mut Rpki, core| p.resolved(core, r));
        });
        self.conn = Connection::Resolving(request);
    }
    fn resolved(&mut self, core: &mut Core, result: Result<Vec<IpAddr>, String>) {
        self.conn = Connection::None;
        let local = self.config().local_ip;
        let error = match result {
            Ok(mut addrs) => {
                addrs.retain(|a| local.is_zero() || a.is_ip4() == local.is_ip4());
                if !addrs.is_empty() {
                    self.addrs = addrs.into();
                    return self.connect_next(core, "");
                }
                "No address of the same family as the local address".into()
            }
            Err(e) => e,
        };
        let (name, host) = (&core.protos[self.id].name, self.current_server().host);
        log_err!("{name}: Cannot resolve hostname '{host}': {error}");
        self.transport_failed(core, &format!("Cannot resolve hostname: {error}"));
    }

    /// Connect to the next address of the server. The error is the reason why the
    /// previous one is not used.
    pub fn connect_next(&mut self, core: &mut Core, error: &str) {
        let mut error = error.to_owned();
        while let Some(addr) = self.addrs.pop_front() {
            match self.connect(core, addr) {
                Ok(sk) => {
                    self.conn = Connection::Connecting(sk);
                    return self.start_connect_timer(core);
                }
                Err(e) => {
                    sk_log_error(&core.protos[self.id].name, &e);
                    error = e.to_string();
                }
            }
        }
        self.transport_failed(core, &error);
    }
    fn start_connect_timer(&mut self, core: &mut Core) {
        let retry = self.retry_interval();
        let is_last = self.addrs.is_empty() && self.server + 1 >= self.config().servers().count();
        self.connect_time = if is_last { retry } else { retry.min(SHORT_TIME) };
        core.timer_start(self.retry_timer, Btime::secs(self.connect_time.into()));
    }
    fn connect(&self, core: &mut Core, addr: IpAddr) -> SkResult<SockId> {
        let c = self.config();
        let mut par = SockParams::new(SkType::TcpActive);
        par.saddr = c.local_ip;
        par.daddr = addr;
        par.dport = self.current_server().port;
        par.tos = Some(PRECEDENCE);
        par.vrf = core.protos[self.id].vrf.clone();
        par.rbsize = MAX_LEN;
        if let Transport::Tcp(auth) = c.transport() {
            auth.apply(&mut par);
        }
        par.hooks = self.hooks();
        core.sk_open(Owner::Proto(self.id), par)
    }
    fn hooks(&self) -> SockHooks {
        SockHooks {
            rx: proto_rx(self.id, |p: &mut Rpki, core, sk, data, _| p.received(core, sk, data)),
            tx: proto_tx(self.id, Rpki::tx_hook),
            err: proto_err(self.id, Rpki::err_hook),
            accept: None,
        }
    }

    fn tx_hook(&mut self, core: &mut Core, sk: SockId) {
        // Otherwise a delayed query was sent.
        if !matches!(self.conn, Connection::Connecting(s) if s == sk) {
            return;
        }
        #[cfg(feature = "secure")]
        if matches!(self.config().transport(), Transport::Ssh(_) | Transport::Tls(_)) {
            self.conn = Connection::None;
            match self.start_helper(core, sk) {
                Ok(c) => self.conn = c,
                Err(e) => {
                    let name = &core.protos[self.id].name;
                    log_err!("{name}: Cannot start a secure connection: {e}");
                    self.connect_next(core, &e.to_string());
                }
            }
            return;
        }
        self.conn = Connection::Open(sk);
        self.connected(core);
    }
    /// Pass a TCP connection to a new thread.
    #[cfg(feature = "secure")]
    fn start_helper(&self, core: &mut Core, sk: SockId) -> std::io::Result<Connection> {
        use bird_core::evloop::proto_mail;
        use std::os::fd::IntoRawFd;
        let gone = || std::io::Error::from(std::io::ErrorKind::NotConnected);
        let socket = core.sk_detach(sk).ok_or_else(gone)?.into();
        let server = self.current_server();
        let owner = Owner::Proto(self.id);
        let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
        let (mailbox, news) = core.mailbox_new(owner, proto_mail(self.id, Rpki::helper_news));
        let failure = Failure::default();
        let started = match self.config().transport() {
            #[cfg(feature = "ssh")]
            Transport::Ssh(c) => {
                let r = crate::ssh::Request::new(&server.host, server.port, c);
                let session = async move |remote, local: &mut _| crate::ssh::session(r, remote, local).await;
                helper::start(socket, theirs, failure.clone(), news, session)
            }
            #[cfg(feature = "tls")]
            Transport::Tls(c) => {
                let r = crate::tls::Request::new(&server.host, c);
                let session = async move |remote, local: &mut _| crate::tls::session(r, remote, local).await;
                helper::start(socket, theirs, failure.clone(), news, session)
            }
            _ => Err(gone()),
        };
        let started = started.and_then(|guard| {
            let mut par = SockParams::new(SkType::Unix);
            par.fd = Some(ours.into_raw_fd());
            par.rbsize = MAX_LEN;
            par.hooks = self.hooks();
            let sk = core.sk_open(owner, par).map_err(|e| std::io::Error::from_raw_os_error(e.errno))?;
            Ok((sk, guard))
        });
        match started {
            Ok((sk, _guard)) => Ok(Connection::Authenticating(sk, Helper { mailbox, failure, _guard })),
            Err(e) => {
                core.mailbox_free(mailbox);
                Err(e)
            }
        }
    }
    #[cfg(feature = "secure")]
    fn helper_news(&mut self, core: &mut Core, news: Message) {
        match news {
            Message::Warning(text) => log_warn!("{text}"),
            Message::Ready => match std::mem::take(&mut self.conn) {
                Connection::Authenticating(sk, helper) => {
                    self.conn = Connection::OpenSecure(sk, helper);
                    self.connected(core);
                }
                other => self.conn = other,
            },
            Message::Failed(e) => {
                // The end of an open connection is reported by the socket.
                if matches!(self.conn, Connection::Authenticating(..)) {
                    self.attempt_failed(core, &e);
                }
            }
        }
    }

    /// `rpki_err_hook`
    fn err_hook(&mut self, core: &mut Core, sk: SockId, errno: i32) {
        let error = (errno != 0).then(|| strerror(errno));
        let (is_open, error) = match &self.conn {
            Connection::Connecting(s) if *s == sk => (false, error),
            Connection::Open(s) if *s == sk => (true, error),
            #[cfg(feature = "secure")]
            Connection::Authenticating(s, h) if *s == sk => (false, h.failure.take().or(error)),
            #[cfg(feature = "secure")]
            Connection::OpenSecure(s, h) if *s == sk => (true, h.failure.take().or(error)),
            _ => return core.sk_close(sk),
        };
        match error {
            Some(e) if is_open => {
                trace!(core, self.id, D_EVENTS, "Lost connection: {e}");
                self.connection_lost(core, &e);
            }
            None if is_open => {
                trace!(core, self.id, D_EVENTS, "The other side closed a connection");
                self.connection_lost(core, "Connection closed");
            }
            e => self.attempt_failed(core, e.as_deref().unwrap_or("Connection closed")),
        }
    }
    /// The current address cannot be used.
    fn attempt_failed(&mut self, core: &mut Core, error: &str) {
        trace!(core, self.id, D_EVENTS, "Lost connection: {error}");
        self.close_socket(core);
        self.connect_next(core, error);
    }

    /// Give the connection up, whatever its state is.
    pub fn close_socket(&mut self, core: &mut Core) {
        match std::mem::take(&mut self.conn) {
            Connection::None => {}
            Connection::Resolving(m) => core.mailbox_free(m),
            Connection::Connecting(sk) | Connection::Open(sk) => core.sk_close(sk),
            // The thread finds that and finishes.
            #[cfg(feature = "secure")]
            Connection::Authenticating(sk, h) | Connection::OpenSecure(sk, h) => {
                core.sk_close(sk);
                core.mailbox_free(h.mailbox);
            }
        }
    }
}
