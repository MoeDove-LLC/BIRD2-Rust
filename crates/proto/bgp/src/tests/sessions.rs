//! Sessions with a neighbor played by the test over real connections.

use super::{hex, update};
use crate::attrs::{bgp_ea, BA_LOCAL_PREF};
use crate::error::describe;
use crate::BGP;
use bird_core::bgpwatch::{BgpDownReason, BgpEvent, TOPIC_BGP};
use bird_core::conf::Reconfig;
use bird_core::prelude::*;
use bird_core::table::RteFlags;
use bird_testkit::Lab;
use std::cell::RefCell;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

const OPEN: u8 = 1;
const UPDATE: u8 = 2;
const NOTIFICATION: u8 = 3;
const KEEPALIVE: u8 = 4;
const ROUTE_REFRESH: u8 = 5;

/// Capabilities: IPv4 unicast, route refresh, AS number 65002.
const CAPS: &str = "0104 0001 0001 0200 4104 0000fdea";
/// Graceful restart of 120 s, IPv4 with forwarding state.
const GR: &str = "4006 0078 0001 01 80";
/// Announcement of 10.2.0.0/16 and its attributes.
const ATTRS: &str = "40010100 400206 0201 0000fdea 400304 0a000009";
const NET: &str = "10 0a02";

/// Longest wait for a message.
const PATIENCE: Duration = Duration::from_secs(20);

/// End of a connection controlled by the test.
struct Peer {
    stream: TcpStream,
    buf: Vec<u8>,
}

/// Body of OPEN with capabilities given in the hexadecimal form.
fn open_msg(asn: u16, hold: u16, id: [u8; 4], caps: &str) -> Vec<u8> {
    let caps = hex(caps);
    let mut b = vec![4];
    b.extend(asn.to_be_bytes());
    b.extend(hold.to_be_bytes());
    b.extend(id);
    match caps.len() as u8 {
        0 => b.push(0),
        n => b.extend([n + 2, 2, n]),
    }
    b.extend(caps);
    b
}
fn message(ty: u8, body: &[u8]) -> Vec<u8> {
    let len = (19 + body.len() as u16).to_be_bytes();
    [&[0xff; 16][..], &len, &[ty], body].concat()
}

impl Peer {
    fn new(stream: TcpStream) -> Peer {
        stream.set_nonblocking(true).unwrap();
        stream.set_nodelay(true).unwrap();
        Peer { stream, buf: vec![] }
    }
    fn send(&mut self, ty: u8, body: &[u8]) {
        self.stream.write_all(&message(ty, body)).unwrap();
    }
    /// Next message, `None` when the connection is closed.
    fn next(&mut self, lab: &mut Lab) -> Option<(u8, Vec<u8>)> {
        let start = Instant::now();
        loop {
            if self.buf.len() >= 19 {
                assert_eq!(self.buf[..16], [0xff; 16]);
                let len = u16::from_be_bytes([self.buf[16], self.buf[17]]) as usize;
                if self.buf.len() >= len {
                    let msg: Vec<u8> = self.buf.drain(..len).collect();
                    return Some((msg[18], msg[19..].to_vec()));
                }
            }
            let mut data = [0; 65536];
            match self.stream.read(&mut data) {
                Ok(0) => return None,
                Ok(n) => self.buf.extend(&data[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock => lab.wait(Btime::millis(1)),
                Err(e) if e.kind() == ErrorKind::ConnectionReset => return None,
                Err(e) => panic!("{e}"),
            }
            assert!(start.elapsed() < PATIENCE, "no message; log: {:#?}", lab.log());
        }
    }
    /// The next message has to be of the given type, but there may be KEEPALIVEs
    /// before it.
    fn expect(&mut self, lab: &mut Lab, ty: u8) -> Vec<u8> {
        loop {
            match self.next(lab) {
                Some((t, body)) if t == ty => return body,
                Some((KEEPALIVE, _)) => {}
                Some((t, body)) => panic!("message {t} instead of {ty}: {body:02x?}, {:#?}", lab.log()),
                None => panic!("closed instead of message {ty}: {:#?}", lab.log()),
            }
        }
    }
    fn expect_error(&mut self, lab: &mut Lab, code: u8, subcode: u8) -> Vec<u8> {
        let n = self.expect(lab, NOTIFICATION);
        let (found, wanted) = (describe(n[0], n[1]), describe(code, subcode));
        assert_eq!((n[0], n[1]), (code, subcode), "{found} instead of {wanted}: {:#?}", lab.log());
        assert_eq!(self.next(lab), None, "the connection is still open");
        n[2..].to_vec()
    }
    fn expect_close(&mut self, lab: &mut Lab) {
        while let Some((ty, body)) = self.next(lab) {
            assert_eq!(ty, KEEPALIVE, "{body:02x?}");
        }
    }
    /// Exchange OPEN and KEEPALIVE.
    fn handshake(&mut self, lab: &mut Lab, open: &[u8]) -> Vec<u8> {
        let received = self.expect(lab, OPEN);
        self.send(OPEN, open);
        self.send(KEEPALIVE, &[]);
        self.expect(lab, KEEPALIVE);
        received
    }
    fn announce(&mut self) {
        self.send(UPDATE, &update("", ATTRS, NET));
    }
    fn end_of_rib(&mut self) {
        self.send(UPDATE, &[0; 4]);
    }
}

/// A daemon with one or more instances listening on a port of its own.
struct Net {
    lab: Lab,
    port: u16,
    /// Port for connections opened by the daemon.
    listener: TcpListener,
}

fn listen() -> TcpListener {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    l.set_nonblocking(true).unwrap();
    l
}
/// Port where a daemon can listen. It is not one of those which are given to other
/// sockets by the system, as they would be taken sometimes before it is used.
fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let i = std::process::id().wrapping_mul(97).wrapping_add(NEXT.fetch_add(1, Ordering::Relaxed));
        let port = 10_000 + (i % 20_000) as u16;
        if TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).is_ok() {
            return port;
        }
    }
}
fn standard_open() -> Vec<u8> {
    open_msg(65002, 90, [2, 2, 2, 2], CAPS)
}
fn open_with(caps: &str) -> Vec<u8> {
    open_msg(65002, 90, [2, 2, 2, 2], &format!("{CAPS} {caps}"))
}

impl Net {
    /// `PORT` and `PEER` in the configuration are replaced by numbers of ports.
    fn new(config: &str) -> Net {
        let port = free_port();
        let mut net = Net { lab: Lab::new(&[&BGP, &bird_proto_static::STATIC]), port, listener: listen() };
        net.configure(config);
        net
    }
    /// One passive instance `b1` with the given options and options of its
    /// channel.
    fn passive(opts: &str, channel: &str) -> Net {
        Net::new(&passive(opts, channel))
    }
    fn configure(&mut self, config: &str) {
        self.commit(config, Reconfig::Hard);
        self.lab.settle();
    }
    fn commit(&mut self, config: &str, ty: Reconfig) {
        let peer = self.listener.local_addr().unwrap().port();
        let config = config.replace("PORT", &self.port.to_string()).replace("PEER", &peer.to_string());
        self.lab.commit(&format!("router id 1.1.1.1; {config}"), ty);
    }
    fn connect(&mut self) -> Peer {
        let stream = TcpStream::connect((Ipv4Addr::LOCALHOST, self.port)).unwrap();
        Peer::new(stream)
    }
    /// Wait for a connection from the daemon.
    fn accept(&mut self) -> Peer {
        let start = Instant::now();
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => return Peer::new(stream),
                Err(e) if e.kind() == ErrorKind::WouldBlock => self.lab.wait(Btime::millis(1)),
                Err(e) => panic!("{e}"),
            }
            assert!(start.elapsed() < PATIENCE, "no connection; log: {:#?}", self.lab.log());
        }
    }
    fn establish(&mut self, open: &[u8]) -> Peer {
        let mut p = self.connect();
        p.handshake(&mut self.lab, open);
        self.wait_state("up");
        p
    }
    fn wait_state(&mut self, state: &'static str) {
        self.lab.run_until(state, |core| {
            core.find_proto("b1").is_some_and(|p| core.protos[p].state_name() == state)
        });
    }
    /// Wait for a route of the neighbor, or for its removal.
    fn wait_route(&mut self, exists: bool) {
        self.lab.run_until("route", |core| {
            let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
            t.fib.iter().any(|n| !n.routes.is_empty()) == exists
        });
    }
    fn show(&mut self) -> String {
        self.lab.cli("show protocols all b1")
    }
    fn wait_log(&mut self, text: &str) {
        let start = Instant::now();
        let mut all = vec![];
        loop {
            all.extend(self.lab.log());
            if all.iter().any(|l| l.contains(text)) {
                return;
            }
            assert!(start.elapsed() < PATIENCE, "no {text:?} in {all:#?}");
            self.lab.wait(Btime::millis(1));
        }
    }
}

fn passive(opts: &str, channel: &str) -> String {
    format!(
        "protocol bgp b1 {{
            local 127.0.0.1 port PORT as 65001; neighbor 127.0.0.1 port PEER as 65002;
            multihop; strict bind; passive; debug {{ events }}; {opts}
            ipv4 {{ import all; export none; {channel} }};
        }}"
    )
}

#[test]
fn session() {
    let mut net = Net::passive("", "");
    assert!(net.lab.cli("show protocols").contains("Passive"));
    let mut p = net.connect();
    let open = p.handshake(&mut net.lab, &standard_open());
    assert_eq!(open[..9], [4, 0xfd, 0xe9, 0, 240, 1, 1, 1, 1]);
    net.wait_state("up");
    // The feed of an empty table ends with End-of-RIB.
    assert_eq!(p.expect(&mut net.lab, UPDATE), [0; 4]);
    p.announce();
    net.wait_route(true);

    let s = net.show();
    for x in [
        "BGP state:          Established",
        "Neighbor address: 127.0.0.1",
        "Neighbor AS:      65002",
        "Neighbor ID:      2.2.2.2",
        "Session:          external multihop AS4",
        "Source address:   127.0.0.1",
        "/90\n",
        "/30\n",
        "/480\n",
        "BGP Next hop:   127.0.0.1",
        "AF announced: ipv4",
    ] {
        assert!(s.contains(x), "no {x:?} in {s}");
    }
    assert!(!s.contains("Last error"), "{s}");
    let s = net.lab.cli("show bgp statistics b1");
    assert!(s.contains("Received messages:    3 total / 1 updates"), "{s}");

    drop(p);
    net.wait_state("start");
    net.wait_route(false);
    assert!(net.lab.cli("show protocols b1").contains("Socket: Connection closed"));
}

#[test]
fn hold_timers_are_not_shortened() {
    // By chance, one of them would be long enough, but not all.
    let mut net = Net::passive("", "");
    for _ in 0..8 {
        let p = net.establish(&standard_open());
        let s = net.show();
        let remains = |what: &str| -> f64 {
            let line = s.lines().find(|l| l.contains(what)).unwrap();
            line.split_whitespace().last().unwrap().split('/').next().unwrap().parse().unwrap()
        };
        assert!(remains("Hold timer:") > 89.0, "{s}");
        assert!(remains("Send hold timer:") > 179.0, "{s}");
        assert!(remains("Keepalive timer:") <= 30.0, "{s}");
        drop(p);
        net.wait_state("start");
        net.lab.settle();
    }
}

/// Response to a message sent instead of OPEN or after it.
fn error_of(opts: &str, data: &[u8]) -> (u8, u8, Vec<u8>) {
    let mut net = Net::passive(opts, "");
    let mut p = net.connect();
    p.expect(&mut net.lab, OPEN);
    p.stream.write_all(data).unwrap();
    let n = p.expect(&mut net.lab, NOTIFICATION);
    assert_eq!(p.next(&mut net.lab), None);
    (n[0], n[1], n[2..].to_vec())
}

#[test]
fn wrong_headers() {
    let mut m = message(KEEPALIVE, &[]);
    m[3] = 0;
    // Nothing after it is processed.
    let two = [m, message(9, &[])].concat();
    assert_eq!(error_of("", &two), (1, 1, vec![]));
    let mut m = message(OPEN, &standard_open());
    (m[16], m[17]) = (0, 18);
    assert_eq!(error_of("", &m), (1, 2, vec![0, 18]));
    (m[16], m[17]) = (16, 1);
    assert_eq!(error_of("", &m), (1, 2, vec![16, 1]));
    assert_eq!(error_of("", &message(6, &[])), (1, 3, vec![6]));
    assert_eq!(error_of("", &message(OPEN, &[4; 9])), (1, 2, vec![0, 28]));
    assert_eq!(error_of("", &message(KEEPALIVE, &[0])), (1, 2, vec![0, 20]));
    assert_eq!(error_of("", &message(NOTIFICATION, &[6])), (1, 2, vec![0, 20]));
}

#[test]
fn wrong_open() {
    let m = |body: &[u8]| message(OPEN, body);
    let error = |opts: &str, body: &[u8]| error_of(opts, &m(body));
    let mut v3 = standard_open();
    v3[0] = 3;
    assert_eq!(error("", &v3), (2, 1, vec![0, 4]));
    let id = [2, 2, 2, 2];
    assert_eq!(error("", &open_msg(65003, 90, id, "")), (2, 2, vec![0xfd, 0xeb]));
    assert_eq!(error("", &open_msg(23456, 90, id, "0104 0001 0001 4104 00010000")), (2, 2, vec![0, 1, 0, 0]));
    assert_eq!(error("", &open_msg(65002, 90, [0; 4], CAPS)), (2, 3, vec![]));
    assert_eq!(error("", &open_msg(65002, 2, id, CAPS)), (2, 6, vec![0, 2]));
    assert_eq!(error("min hold time 100;", &standard_open()), (2, 6, vec![0, 90]));
    assert_eq!(error("min keepalive time 31;", &standard_open()), (2, 6, vec![0, 90]));
    // Optional parameters
    let params = |p: &[u8]| [&open_msg(65002, 90, id, "")[..9], p].concat();
    assert_eq!(error("", &params(&[3, 1, 1, 9])), (2, 4, vec![1, 1, 9]));
    assert_eq!(error("", &params(&[255, 255, 0, 4, 7, 0, 1, 9])), (2, 4, vec![7, 0, 1, 9]));
    assert_eq!(error("", &params(&[3, 2, 2, 9])), (2, 0, vec![]));
    assert_eq!(error("", &params(&[4, 2, 2, 2, 1])), (2, 0, vec![]));
    // The first of two errors is reported.
    assert_eq!(error("", &params(&[5, 1, 1, 9, 2, 1])), (2, 4, vec![1, 1, 9]));
    // Required capabilities; the neighbor has no IPv6 and no family in common.
    assert_eq!(error("require hostname;", &standard_open()), (2, 7, vec![73, 2, 0, 0]));
    assert_eq!(error("", &open_msg(65002, 90, id, "0104 0002 0001")), (2, 7, hex("0104 0001 0001")));
    // Roles
    let role = |r: &str| open_with(&format!("0901 {r}"));
    assert_eq!(error("local role customer;", &role("03")), (2, 11, vec![]));
    assert_eq!(error("local role customer; require roles;", &standard_open()), (2, 11, vec![]));
}

#[test]
fn unexpected_messages() {
    let open = message(OPEN, &standard_open());
    assert_eq!(error_of("", &message(KEEPALIVE, &[])), (5, 1, vec![KEEPALIVE]));
    assert_eq!(error_of("", &message(UPDATE, &[0; 4])), (5, 1, vec![UPDATE]));
    assert_eq!(error_of("", &message(ROUTE_REFRESH, &[0, 1, 0, 1])), (5, 1, vec![ROUTE_REFRESH]));
    let after = |m: Vec<u8>| error_of("", &[open.clone(), m].concat());
    assert_eq!(after(open.clone()), (5, 2, vec![OPEN]));
    assert_eq!(after(message(ROUTE_REFRESH, &[0, 1, 0, 1])), (5, 2, vec![ROUTE_REFRESH]));
    let established = |m: Vec<u8>| after([message(KEEPALIVE, &[]), m].concat());
    assert_eq!(established(open.clone()), (5, 3, vec![OPEN]));
    // RFC 6608 4, with a workaround for implementations which begin with UPDATE.
    assert_eq!(after(message(UPDATE, &[0; 4])), (5, 2, vec![UPDATE]));
    let mut net = Net::passive("allow missing keepalive;", "");
    let mut p = net.connect();
    p.send(OPEN, &standard_open());
    p.announce();
    net.wait_state("up");
    net.wait_route(true);
}

#[test]
fn errors_delay_the_next_start() {
    let mut net = Net::passive("error wait time 1, 3;", "");
    let fail = |net: &mut Net| {
        let mut p = net.connect();
        p.expect(&mut net.lab, OPEN);
        p.send(9, &[]);
        p.expect_error(&mut net.lab, 1, 3);
        net.lab.settle();
    };
    fail(&mut net);
    let s = net.show();
    assert!(s.contains("Error wait:") && s.contains("/1\n"), "{s}");
    assert!(s.contains("Last error:       BGP Error: Bad message type"), "{s}");
    net.lab.log();
    net.lab.run_until("start", |core| core.is_idle());
    // Connections are refused meanwhile.
    let mut p = net.connect();
    p.expect_close(&mut net.lab);
    let start = Instant::now();
    while !net.show().contains("Passive") {
        net.lab.wait(Btime::millis(10));
        assert!(start.elapsed() < PATIENCE);
    }
    fail(&mut net);
    assert!(net.show().contains("/2\n"));
}

#[test]
fn disabled_after_an_error() {
    let mut net = Net::passive("disable after error;", "");
    let mut p = net.connect();
    p.expect(&mut net.lab, OPEN);
    p.send(9, &[]);
    p.expect_error(&mut net.lab, 1, 3);
    net.wait_state("down");
    assert!(net.lab.proto("b1").disabled);
}

#[test]
fn disabled_after_cease() {
    // Even when the session was not established yet.
    let mut net = Net::passive("disable after cease { administrative shutdown };", "");
    let mut p = net.connect();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, &[6, 4]);
    p.expect_close(&mut net.lab);
    net.lab.settle();
    assert_eq!(net.lab.state("b1"), "start");
    let mut p = net.connect();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, b"\x06\x02\x03bye");
    p.expect_close(&mut net.lab);
    net.wait_state("down");
    assert!(net.lab.proto("b1").disabled);
    let log = net.lab.log().join("\n");
    assert!(log.contains("b1: Received: Administrative shutdown: \"bye\""), "{log}");
    assert!(log.contains("b1: Disabled after Cease notification"), "{log}");
    assert!(net.show().contains("Message:        bye"));
}

#[test]
fn route_limit_with_a_restart() {
    let limit = "receive limit 1 action restart;";
    let two = update("", ATTRS, &format!("{NET} 10 0a03"));
    let mut net = Net::passive("", limit);
    let mut p = net.establish(&standard_open());
    p.expect(&mut net.lab, UPDATE);
    p.send(UPDATE, &two);
    p.expect_error(&mut net.lab, 6, 1);
    let s = net.show();
    assert!(s.contains("Automatic shutdown: Route limit exceeded"), "{s}");
    net.lab.settle();
    assert!(net.show().contains("Error wait:"));

    // The protocol disables itself, so it must not start again.
    let mut net = Net::passive("disable after error;", limit);
    let mut p = net.establish(&standard_open());
    p.expect(&mut net.lab, UPDATE);
    p.send(UPDATE, &two);
    p.expect_error(&mut net.lab, 6, 1);
    net.wait_state("down");
    net.lab.wait(Btime::millis(50));
    assert_eq!(net.lab.state("b1"), "down");
}

#[test]
fn messages_of_shutdown() {
    let mut net = Net::passive("", "");
    let close = |net: &mut Net, command: &str, subcode: u8| {
        let mut p = net.establish(&standard_open());
        p.expect(&mut net.lab, UPDATE);
        net.lab.run(|core| core.cli_run(command));
        let data = p.expect_error(&mut net.lab, 6, subcode);
        net.lab.settle();
        String::from_utf8(data).unwrap()
    };
    assert_eq!(close(&mut net, "restart b1", 4), "");
    net.wait_state("start");
    assert_eq!(close(&mut net, "restart b1 \"new version\"", 4), "\u{b}new version");
    assert_eq!(close(&mut net, "disable b1 \"p\u{159}estaneme\"", 2), "\u{b}p\u{159}estaneme");
    net.lab.command("enable b1");
    let mut p = net.establish(&standard_open());
    p.expect(&mut net.lab, UPDATE);
    net.configure(&passive("disabled;", ""));
    p.expect_error(&mut net.lab, 6, 3);
}

/// A disabled protocol does not take connections from another one for the same neighbor or range.
#[test]
fn disabled_protocol_for_the_same_neighbor() {
    let twins = |opts: &str| format!("{} {}", passive(opts, "").replace("bgp b1", "bgp b0"), passive("", ""));
    let mut net = Net::new(&twins("disabled;"));
    net.establish(&standard_open());
    assert_eq!(net.lab.state("b0"), "down");

    // The same with a command
    let mut net = Net::new(&twins(""));
    net.lab.command("disable b0");
    net.establish(&standard_open());

    let range = RANGE.replace("bgp dyn", "bgp off").replace("dynamic name \"b\"", "dynamic name \"off\"");
    let mut net = Net::new(&format!("{} {}", range.replace("OPTS", "disabled;"), RANGE.replace("OPTS", "")));
    net.establish(&standard_open());

    // Nobody else takes the neighbor of a disabled one.
    let mut net = Net::new(&format!(
        "{} {}",
        passive("disabled;", ""),
        RANGE.replace("OPTS", "").replace("\"b\"", "\"c\"")
    ));
    net.connect().expect_error(&mut net.lab, 6, 5);
    net.wait_log("b1: Incoming connection from 127.0.0.1");
}

/// Instance which connects too, without a delay after errors.
fn active(opts: &str) -> String {
    passive(opts, "").replace("passive;", "connect delay time 1; error wait time 1, 1;")
}

#[test]
fn connection_to_the_neighbor() {
    let mut net = Net::new(&active(""));
    assert!(net.show().contains("Connect delay:"));
    let mut p = net.accept();
    p.handshake(&mut net.lab, &standard_open());
    net.wait_state("up");
    let port = net.listener.local_addr().unwrap().port();
    assert!(net.show().contains(&format!("Neighbor port:    {port}")));
    // Another connection is refused.
    let mut second = net.connect();
    second.expect(&mut net.lab, OPEN);
    second.send(OPEN, &standard_open());
    second.expect_error(&mut net.lab, 6, 7);
    assert_eq!(net.lab.state("b1"), "up");
}

/// Which connection stays, when both of them reach the state OpenConfirm at
/// once?
fn collision(id: [u8; 4], neighbor: &str) -> Side {
    let mut net = Net::new(&active("").replace("as 65002", neighbor));
    let mut out = net.accept();
    out.expect(&mut net.lab, OPEN);
    let mut inc = net.connect();
    inc.expect(&mut net.lab, OPEN);
    let open = open_msg(65002, 90, id, CAPS);
    out.send(OPEN, &open);
    out.expect(&mut net.lab, KEEPALIVE);
    inc.send(OPEN, &open);
    let (kept, mut lost) = match inc.next(&mut net.lab).unwrap() {
        (KEEPALIVE, _) => (Side::In, out),
        (NOTIFICATION, n) => {
            assert_eq!(n, [6, 7]);
            (Side::Out, inc)
        }
        m => panic!("{m:?}"),
    };
    if kept == Side::In {
        lost.expect_error(&mut net.lab, 6, 7);
    } else {
        assert_eq!(lost.next(&mut net.lab), None);
    }
    kept
}
use crate::proto::Side;

#[test]
fn collisions() {
    // The connection opened by the side with the higher identifier is kept.
    assert_eq!(collision([2, 2, 2, 2], "as 65002"), Side::In);
    assert_eq!(collision([1, 0, 0, 0], "as 65002"), Side::Out);
    // AS numbers decide when they are the same.
    assert_eq!(collision([1, 1, 1, 1], "as 65002"), Side::In);
    assert_eq!(collision([1, 1, 1, 1], "external"), Side::In);
}

#[test]
fn new_incoming_connection_replaces_a_silent_one() {
    let mut net = Net::passive("", "");
    let mut first = net.connect();
    first.expect(&mut net.lab, OPEN);
    let mut second = net.connect();
    first.expect_close(&mut net.lab);
    second.handshake(&mut net.lab, &standard_open());
    net.wait_state("up");
    // Not when the neighbor talks.
    let mut net = Net::passive("", "");
    let mut first = net.connect();
    first.expect(&mut net.lab, OPEN);
    first.send(OPEN, &standard_open());
    first.expect(&mut net.lab, KEEPALIVE);
    let mut second = net.connect();
    second.expect_close(&mut net.lab);
    first.send(KEEPALIVE, &[]);
    net.wait_state("up");
}

#[test]
fn fallback_without_capabilities() {
    let mut net = Net::passive("", "");
    let refuse = |net: &mut Net| {
        let mut p = net.connect();
        let open = p.expect(&mut net.lab, OPEN);
        p.send(NOTIFICATION, &[2, 4]);
        p.expect_close(&mut net.lab);
        net.lab.settle();
        open[9]
    };
    assert_ne!(refuse(&mut net), 0);
    // There is no delay, but it is done once.
    let mut p = net.connect();
    let open = p.handshake(&mut net.lab, &open_msg(65002, 90, [2, 2, 2, 2], ""));
    assert_eq!(open.len(), 10);
    net.wait_state("up");
    p.send(UPDATE, &update("", "40010100 400204 0201fdea 400304 0a000009", NET));
    net.wait_route(true);
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    assert_eq!(refuse(&mut net), 0);
    net.lab.settle();
    assert!(net.show().contains("Error wait:"));

    // Not when it is not allowed.
    for (opts, channel) in [("capabilities on;", ""), ("require as4;", ""), ("", "require add paths; add paths;")] {
        let mut net = Net::passive(opts, channel);
        assert_ne!(refuse(&mut net), 0);
        net.lab.settle();
        assert!(net.show().contains("Error wait:"), "{opts}{channel}");
    }
}

/// Session which can be restarted, with a route.
fn restartable(opts: &str, caps: &str) -> (Net, Peer) {
    let mut net = Net::passive(opts, "");
    let mut p = net.establish(&open_with(caps));
    p.expect(&mut net.lab, UPDATE);
    p.announce();
    p.end_of_rib();
    net.wait_route(true);
    (net, p)
}
fn is_stale(net: &Net) -> bool {
    let t = net.lab.table("master4");
    t.fib.iter().any(|n| n.routes.iter().any(|r| r.flags.contains(RteFlags::STALE)))
}

/// The neighbor has restarted, and both sides connect to each other at the same time. One connection becomes the session, and the other one comes
/// a moment later. That is no second restart, after which stale routes would be gone (RFC 4724 4.2), but a collision (RFC 4271 6.8). See
/// also `tests/network.rs`.
#[test]
fn crossing_connections_after_a_restart() {
    let (mut net, p) = restartable("", GR);
    drop(p);
    net.wait_state("start");
    let mut first = net.establish(&open_with(GR));
    let second = net.connect();
    net.lab.settle();
    drop(second);
    net.lab.settle();
    assert_eq!((is_stale(&net), net.lab.state("b1")), (true, "up"));
    first.expect(&mut net.lab, UPDATE);
    first.announce();
    first.end_of_rib();
    net.lab.run_until("fresh routes", |core| {
        let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
        t.fib.iter().any(|n| n.routes.iter().any(|r| !r.flags.contains(RteFlags::STALE)))
    });
    // A later one is from a neighbor which has restarted again.
    Lab::skip_time(Btime::secs(2));
    let _third = net.connect();
    net.wait_state("start");
    assert!(is_stale(&net));
}

/// The neighbor may see the two connections in another order and give up the one which is a session for us already. It has not restarted
/// again, so stale routes stay.
#[test]
fn session_given_up_for_another_connection() {
    let (mut net, mut p) = restartable("", GR);
    for _ in 0..3 {
        p.send(NOTIFICATION, &[6, 7]);
        p.expect_close(&mut net.lab);
        net.lab.settle();
        assert!(is_stale(&net));
        p = net.establish(&open_with(GR));
        p.expect(&mut net.lab, UPDATE);
    }
    // Another reason is the end of them.
    p.send(NOTIFICATION, &[6, 4]);
    net.wait_route(false);

    // Without graceful restart, nobody keeps routes.
    let (mut net, mut p) = restartable("", "");
    p.send(NOTIFICATION, &[6, 7]);
    net.wait_route(false);
}

#[test]
fn graceful_restart() {
    let (mut net, p) = restartable("", GR);
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    let s = net.show();
    assert!(s.contains("Neighbor graceful restart active") && s.contains("Restart timer:"), "{s}");
    assert!(s.contains("Neighbor GR:    Regular"), "{s}");
    assert!(is_stale(&net));

    // The route is not announced again.
    let mut p = net.establish(&open_with(GR));
    p.expect(&mut net.lab, UPDATE);
    assert!(is_stale(&net));
    p.end_of_rib();
    net.wait_route(false);
    net.wait_log("Neighbor graceful restart done");

    // The state was not kept.
    p.announce();
    net.wait_route(true);
    drop(p);
    net.wait_state("start");
    let _p = net.establish(&open_with("4006 0078 0001 01 00"));
    net.wait_route(false);
}

#[test]
fn new_connection_means_a_restart() {
    let (mut net, _p) = restartable("", GR);
    // At once, it would be the other one of two connections, see `crossing_connections_after_a_restart`.
    Lab::skip_time(Btime::secs(2));
    let mut p = net.connect();
    p.handshake(&mut net.lab, &open_with(GR));
    net.wait_state("up");
    p.announce();
    p.end_of_rib();
    net.wait_log("Neighbor graceful restart done");
    assert!(!is_stale(&net));
    net.wait_route(true);
}

/// Routes in the import table are kept too, so they follow changes of ROA tables and of the import
/// filter, but only the neighbor can confirm them.
#[test]
fn restart_with_an_import_table() {
    let config = |opts: &str, pref: u32, asn: u32| {
        let channel = format!(
            "import table; receive limit 2;
            import filter {{
                if roa_check(r, net, 65002) = ROA_INVALID then reject;
                bgp_local_pref = {pref}; accept;
            }};"
        );
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 2 ms; }}
            protocol static roas {{ roa4 {{ table r; }}; route 10.3.0.0/16 max 16 as {asn}; }} {}",
            passive(opts, &channel)
        )
    };
    let wait_prefs = |net: &mut Net, what: &str, prefs: &[u32]| {
        net.lab.run_until(what, |core| {
            let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
            let mut nets: Vec<_> = t.fib.iter().collect();
            nets.sort_by(|a, b| a.addr.cmp(&b.addr));
            let routes = nets.iter().flat_map(|n| n.routes.iter());
            routes.map(|r| r.attrs.eattrs.get_int(bgp_ea(BA_LOCAL_PREF), 0)).eq(prefs.iter().copied())
        });
    };
    let long = ["max graceful restart time 1; long lived graceful restart aware;", &llgr("80")];
    for [opts, caps] in [["", GR], long] {
        let mut net = Net::new(&config(opts, 1, 65002));
        let mut p = net.establish(&open_with(caps));
        p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
        p.end_of_rib();
        wait_prefs(&mut net, "routes", &[1, 1]);
        drop(p);
        net.wait_state("start");
        if !opts.is_empty() {
            net.wait_log("Neighbor graceful restart timeout");
        }
        // Changes of the ROA table, then of the filter
        net.configure(&config(opts, 1, 7));
        wait_prefs(&mut net, "removal of an invalid route", &[1]);
        net.configure(&config(opts, 1, 65002));
        wait_prefs(&mut net, "return of the route", &[1, 1]);
        net.configure(&config(opts, 2, 65002));
        wait_prefs(&mut net, "another filter", &[2, 2]);
        net.lab.settle();
        let nets = net.lab.table("master4").fib.iter();
        assert!(nets.flat_map(|n| n.routes.iter()).all(|r| r.flags.contains(RteFlags::STALE)));
        let marked = |net: &mut Net| net.lab.cli("show route all").matches("(65535,6)").count();
        assert_eq!(marked(&mut net), if opts.is_empty() { 0 } else { 2 });

        // One route is announced again, and another one. There is space for it.
        let mut p = net.establish(&open_with(caps));
        p.announce();
        p.send(UPDATE, &update("", ATTRS, "10 0a04"));
        wait_prefs(&mut net, "new routes", &[2, 2, 2]);
        net.configure(&config(opts, 3, 65002));
        wait_prefs(&mut net, "the third filter", &[3, 3, 3]);
        p.end_of_rib();
        wait_prefs(&mut net, "the end of the restart", &[3, 3]);
        assert_eq!((net.lab.routes("master4").len(), marked(&mut net)), (2, 0));
        assert!(net.lab.cli("show route").contains("10.4.0.0/16"));
        assert!(!net.show().contains("[HIT]"));
        // A table which is not used any more is released.
        net.configure(&config(opts, 3, 65002).replace("table r", "table other").replace("(r,", "(other,"));
        assert_eq!(net.lab.core.config_status().0, bird_core::conf::CommitResult::Done);
        drop(p);
        net.wait_state("start");
        net.configure(&config(opts, 3, 65002));
        assert_eq!(net.lab.core.config_status().0, bird_core::conf::CommitResult::Done);
    }
}

#[test]
fn restart_time() {
    let (mut net, p) = restartable("min graceful restart time 1; max graceful restart time 1;", GR);
    drop(p);
    net.wait_state("start");
    net.wait_log("Neighbor graceful restart timeout");
    net.wait_route(false);
}

/// Long-lived graceful restart of IPv4 for 256 seconds with given flags.
fn llgr(flags: &str) -> String {
    format!("4006 0001 0001 01 80 4707 0001 01 {flags} 000100")
}

#[test]
fn long_lived_restart() {
    let opts = "max graceful restart time 1; long lived graceful restart aware;";
    let (mut net, p) = restartable(opts, &llgr("80"));
    drop(p);
    net.wait_log("Neighbor graceful restart timeout");
    net.lab.settle();
    let s = net.show();
    assert!(s.contains("Neighbor GR:    Long-lived") && s.contains("LL stale timer:"), "{s}");
    net.wait_route(true);

    // The flag for long-lived restarts matters, not the one of the regular one.
    let caps = "4006 0001 0001 01 00 4707 0001 01 80 000100";
    let mut p = net.establish(&open_with(caps));
    net.lab.settle();
    assert!(is_stale(&net));
    p.announce();
    p.end_of_rib();
    net.wait_log("Neighbor graceful restart done");
    net.wait_route(true);

    drop(p);
    net.wait_log("Neighbor graceful restart timeout");
    let _p = net.establish(&open_with(&llgr("00")));
    net.wait_route(false);
}

#[test]
fn long_lived_restart_is_not_used_without_an_offer() {
    // LLGR is announced for IPv6 only, but there is the minimal time.
    let opts = "max graceful restart time 1; long lived graceful restart aware; min long lived stale time 100;";
    let caps = format!("0104 0002 0001 {GR} 4707 0002 01 80 000100");
    let mut net = Net::new(&format!(
        "{} ",
        passive(opts, "").replacen("ipv4 {", "ipv6 { import all; export none; }; ipv4 {", 1)
    ));
    let mut p = net.establish(&open_with(&caps));
    p.announce();
    net.wait_route(true);
    drop(p);
    net.wait_log("Neighbor graceful restart timeout");
    net.wait_route(false);
}

#[test]
fn stale_routes_have_a_limit() {
    let (mut net, p) = restartable("graceful restart stale time 1;", GR);
    drop(p);
    net.wait_state("start");
    let mut p = net.establish(&open_with(&format!("{GR} 4600")));
    net.wait_log("b1.ipv4: No END-OF-RIB received in time, removing stale routes");
    net.wait_route(false);

    // The same for a refresh.
    p.end_of_rib();
    p.announce();
    net.wait_route(true);
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    net.wait_log("b1.ipv4: No END-OF-RR received in time, removing stale routes");
    net.wait_route(false);
}

#[test]
fn restart_by_a_notification() {
    // RFC 8538: both sides have the N flag.
    let caps = "4006 4078 0001 01 80";
    let opts = "graceful restart notification;";
    let (mut net, mut p) = restartable(opts, caps);
    p.send(NOTIFICATION, &[6, 4]);
    p.expect_close(&mut net.lab);
    net.wait_state("start");
    assert!(is_stale(&net));
    // An error of the neighbor does not end it either.
    let mut p = net.establish(&open_with(caps));
    p.expect(&mut net.lab, UPDATE);
    p.announce();
    p.send(9, &[]);
    p.expect_error(&mut net.lab, 1, 3);
    net.wait_state("start");
    assert!(is_stale(&net));
    // Except for Hard Reset.
    let mut p = net.establish(&open_with(caps));
    p.expect(&mut net.lab, UPDATE);
    net.lab.log();
    p.send(NOTIFICATION, b"\x06\x09\x06\x02\x03bye");
    net.wait_log("Received: Hard reset (Administrative shutdown): \"bye\"");
    net.wait_route(false);

    // Our own shutdown is final too.
    let (mut net, mut p) = restartable(opts, caps);
    net.lab.run(|core| core.cli_run("disable b1 \"x\""));
    assert_eq!(p.expect_error(&mut net.lab, 6, 9), b"\x06\x02\x01x");

    // So is an error when it disables the protocol. The neighbor has to know that its
    // routes are gone.
    let (mut net, mut p) = restartable(&format!("{opts} disable after error;"), caps);
    p.send(9, &[]);
    assert_eq!(p.expect_error(&mut net.lab, 6, 9), [1, 3, 9]);
    net.wait_state("down");
    net.wait_route(false);

    // Without the flag of the neighbor, everything is as before.
    let (mut net, mut p) = restartable(opts, GR);
    p.send(NOTIFICATION, &[6, 4]);
    net.wait_route(false);
}

#[test]
fn refresh_of_routes() {
    let (mut net, mut p) = restartable("", "4600");
    // Asked by the neighbor
    p.send(ROUTE_REFRESH, &[0, 1, 0, 1]);
    assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 1, 1]);
    assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 2, 1]);
    // Asked by us
    net.lab.command("reload in b1");
    assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 0, 1]);
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    p.announce();
    p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
    p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
    net.wait_log("END-OF-RR received without prior BEGIN-OF-RR, ignoring");
    net.lab.settle();
    net.wait_route(true);
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
    net.wait_route(false);
    // Unknown ones are ignored, broken ones are not.
    p.send(ROUTE_REFRESH, &[0, 2, 0, 1]);
    net.wait_log("Got ROUTE-REFRESH subtype 0 for AF 2.1, ignoring");
    p.send(ROUTE_REFRESH, &[0, 1, 9, 1]);
    net.wait_log("Got ROUTE-REFRESH message with unknown subtype 9, ignoring");
    p.send(ROUTE_REFRESH, &[0, 1, 0, 1, 0]);
    assert_eq!(p.expect_error(&mut net.lab, 7, 1), message(ROUTE_REFRESH, &[0, 1, 0, 1, 0]));
}

/// With a channel for labels, the neighbor is asked for routes of channels with labels again, and the session stays: by a command, and when
/// the range gets labels which routes have lacked. One which cannot be asked needs a new session then.
#[test]
fn reload_of_labels() {
    let config = |length: u32| {
        let channel = passive("mpls { table mt; };", "").replace("ipv4 {", "ipv4 mpls {");
        format!("mpls domain d {{ label range dynamic {{ start 1000; length {length}; }}; }} mpls table mt; {channel}")
    };
    for can_refresh in [true, false] {
        let mut net = Net::new(&config(1));
        let caps = format!("0104 0001 0004 4104 0000fdea {}", if can_refresh { "0200" } else { "" });
        let mut p = net.establish(&open_msg(65002, 90, [2, 2, 2, 2], &caps));
        // The labels 300 and 301
        let routes = "900e0015 000104 04 c0000209 00 28 0012c1 0a01 28 0012d1 0a02";
        p.send(UPDATE, &update("", &format!("40010100 40020602010000fdea {routes}"), ""));
        net.wait_log("Label allocation in range dynamic failed for 10.2.0.0/16 from b1");
        // End-of-RIB
        p.expect(&mut net.lab, UPDATE);
        if can_refresh {
            net.lab.command("reload in b1");
            assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 0, 4]);
        }
        net.configure(&config(2));
        match can_refresh {
            true => assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 0, 4]),
            false => _ = p.expect(&mut net.lab, NOTIFICATION),
        }
    }
}

/// A reload from the import table would confirm routes which the neighbor has not
/// announced again.
#[test]
fn reload_during_a_refresh() {
    let mut net = Net::passive("", "import table;");
    let mut p = net.establish(&open_with("4600"));
    let count = |core: &Core| {
        let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
        t.fib.iter().map(|n| n.routes.len()).sum::<usize>()
    };
    p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
    net.lab.run_until("both routes", |core| count(core) == 2);
    let pid = net.lab.proto("b1").id;
    let is_refreshing = |core: &Core| {
        let p = core.proto_ref::<crate::proto::BgpProto>(pid).unwrap();
        p.channels[0].load_state == crate::proto::FeedState::Refreshing
    };
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    net.lab.run_until("refresh", is_refreshing);
    net.lab.command("reload in b1");
    net.lab.settle();
    p.announce();
    p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
    net.lab.run_until("end of the refresh", |core| !is_refreshing(core));
    net.lab.settle();
    assert_eq!(count(&net.lab.core), 1);
    net.wait_log("Reload resumed (route refresh completed)");
}

/// Routes refused by `receive limit` are not in the import table, so the neighbor has to be
/// asked for them when there is space.
#[test]
fn receive_limit_of_import_table() {
    let limited = |n: u32| passive("", &format!("import table; receive limit {n} action block;"));
    let mut net = Net::new(&limited(1));
    let mut p = net.establish(&open_with("4600"));
    let count = |core: &Core| {
        let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
        t.fib.iter().map(|n| n.routes.len()).sum::<usize>()
    };
    let announce = |p: &mut Peer| p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
    announce(&mut p);
    net.wait_log("hits route receive limit (1), action: block");
    // There is no space, so nothing is asked for.
    net.lab.command("reload in b1");
    net.lab.settle();
    assert_eq!(count(&net.lab.core), 1);
    net.configure(&limited(2));
    p.expect(&mut net.lab, UPDATE);
    assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 0, 1]);
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    announce(&mut p);
    p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
    net.lab.run_until("both routes", |core| count(core) == 2);
    // The table is complete now.
    net.lab.command("reload in b1");
    net.lab.settle();
    net.lab.command("disable b1");
    p.expect(&mut net.lab, NOTIFICATION);
}

#[test]
fn refresh_before_end_of_rib() {
    let mut net = Net::passive("", "");
    let mut p = net.establish(&open_with(&format!("{GR} 4600")));
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    net.wait_log("BEGIN-OF-RR received before END-OF-RIB, ignoring");
}

#[test]
fn next_hop_follows_the_session() {
    // The neighbor comes back without support of IPv6 next hops.
    let ext = "0506 0001 0001 0002";
    let mut net = Net::passive("", "extended next hop; next hop address 2001:db8::1;");
    let p = net.establish(&open_with(&format!("{GR} {ext}")));
    assert!(net.show().contains("BGP Next hop:   2001:db8::1"));
    drop(p);
    net.wait_state("start");
    let ext_next_hop = |net: &mut Net| {
        let pid = net.lab.proto("b1").id;
        net.lab.core.proto_ref::<crate::proto::BgpProto>(pid).unwrap().channels[0].ext_next_hop
    };
    let _p = net.establish(&open_with(GR));
    assert!(!ext_next_hop(&mut net));
}

/// VPN-IPv6 over a network with IPv4 only: next hops are IPv4 addresses (RFC 4659 3.2.1.2).
#[test]
fn ipv6_vpn_over_ipv4() {
    let caps = "0104 0002 0080";
    let channel = "vpn6 table v6; protocol bgp b1 { vpn6 mpls { table v6; import all; export none; };";
    let mut net = Net::new(&passive("", "").replace("protocol bgp b1 {", channel));
    let mut p = net.establish(&open_with(caps));
    assert_eq!(net.show().matches("BGP Next hop:   127.0.0.1").count(), 2, "{}", net.show());
    // With the label 100
    let nlri = "78 000641 0000000100000002 20010db8";
    let nh = "0000000000000000 00000000000000000000ffff0a090909";
    let path = "40010100 40020602010000fdea c01008 0002000100000001";
    p.send(UPDATE, &update("", &format!("{path} 800e 2d 0002 80 18 {nh} 00 {nlri}"), ""));
    let start = Instant::now();
    while net.lab.routes("v6").is_empty() {
        net.lab.wait(Btime::millis(1));
        assert!(start.elapsed() < PATIENCE, "{:#?}", net.lab.log());
    }
    let shown = net.lab.cli("show route table v6 all");
    assert!(shown.contains("BGP.next_hop: 10.9.9.9"), "{shown}");
    // It is resolved by the table for IPv4 without any option.
    let pid = net.lab.proto("b1").id;
    let channels = &net.lab.core.proto_ref::<crate::proto::BgpProto>(pid).unwrap().channels;
    let table = channels.iter().find(|c| c.desc.name == "vpn6-mpls").unwrap().igp.ip4.tables.first().copied();
    assert_eq!(net.lab.core.tables[table.unwrap()].name[..], *"master4");
}

/// Configuration with another protocol which listens to events.
/// Flowspec routes follow unicast ones, also through an import table.
#[test]
fn flowspec_validation() {
    const FLOW: &str = "0104 0001 0085";
    let flow = |prefix: &str| {
        // MP_REACH_NLRI without a next hop
        let path = "40010100 40020602010000fdea";
        update("", &format!("{path} 800e0e 0001 85 00 00 08 0118 {prefix} 038106"), "")
    };
    for import_table in ["", "import table;"] {
        let flow4 = format!("flow4 {{ table f4; import all; export none; validate; {import_table} }};");
        // There is no way to the next hop of unicast routes.
        let ipv4 = format!("{flow4} ipv4 {{ allow unresolved next hop; import all");
        let config = passive("", "").replace("ipv4 { import all", &ipv4);
        let mut net = Net::new(&format!("ipv4 table master4 {{ trie; }}; flow4 table f4; {config}"));
        let flows = |net: &mut Net| -> Vec<bool> {
            net.lab.routes("f4").iter().map(|r| !r.contains("unreachable")).collect()
        };
        let wait = |net: &mut Net, valid: &[bool]| {
            let start = Instant::now();
            while flows(net) != valid {
                net.lab.wait(Btime::millis(1));
                assert!(start.elapsed() < PATIENCE, "{:?} {:#?}", net.lab.routes("f4"), net.lab.log());
            }
        };
        let mut p = net.establish(&open_with(FLOW));
        p.announce();
        p.send(UPDATE, &flow("0a0201"));
        p.send(UPDATE, &flow("0a0301"));
        wait(&mut net, &[true, false]);
        // The other one becomes valid by a unicast route, the first one loses its.
        p.send(UPDATE, &update("", ATTRS, "10 0a03"));
        p.send(UPDATE, &update(NET, "", ""));
        wait(&mut net, &[false, true]);
        net.lab.command("reload in b1.flow4");
        net.lab.settle();
        assert_eq!(flows(&mut net), [false, true]);
    }
}

fn watched() -> String {
    let watcher = passive("", "").replace("b1", "w").replace("neighbor 127.0.0.1", "neighbor 127.0.0.9");
    format!("{} {watcher}", passive("", ""))
}
/// Events of the message bus.
fn watch(net: &mut Net) -> Rc<RefCell<Vec<String>>> {
    let list = Rc::new(RefCell::new(vec![]));
    let (sink, pid) = (list.clone(), net.lab.proto("w").id);
    net.lab.run(|core| {
        core.bus_subscribe(
            pid,
            TOPIC_BGP,
            Rc::new(move |_, m| {
                let text = match m.downcast_ref::<BgpEvent>() {
                    Some(BgpEvent::Up(s)) => {
                        assert_eq!((s.sent_open[18], s.received_open[18]), (OPEN, OPEN));
                        assert_eq!(s.received_open.len(), 29 + 2 + hex(CAPS).len() + hex(GR).len());
                        format!("up {} {} {}", s.name, s.peer.remote_as, s.is_new)
                    }
                    Some(BgpEvent::Down(_, r)) => match r {
                        BgpDownReason::Sent(n) => format!("sent {}.{}", n.code, n.subcode),
                        BgpDownReason::Received(n) => format!("received {}.{}", n.code, n.subcode),
                        BgpDownReason::Closed(e) => format!("closed {e}"),
                        BgpDownReason::Lost => "lost".into(),
                    },
                    None => "?".into(),
                };
                sink.borrow_mut().push(text);
            }),
        );
    });
    net.lab.settle();
    list
}

#[test]
fn sessions_are_announced() {
    let mut net = Net::new(&watched());
    let events = watch(&mut net);
    let take = || std::mem::take(&mut *events.borrow_mut());
    let mut p = net.establish(&open_with(GR));
    net.lab.settle();
    assert_eq!(take(), ["up b1 65002 true"]);
    p.send(NOTIFICATION, &[6, 4]);
    net.wait_state("start");
    net.lab.settle();
    assert_eq!(take(), ["received 6.4"]);

    let p = net.establish(&open_with(GR));
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    assert_eq!(take(), ["up b1 65002 true", "lost"]);

    let _p = net.establish(&open_with(GR));
    // At once, it would be the other one of two connections, see `crossing_connections_after_a_restart`.
    Lab::skip_time(Btime::secs(2));
    let mut second = net.connect();
    second.expect(&mut net.lab, OPEN);
    net.lab.settle();
    assert_eq!(take(), ["up b1 65002 true", "closed 17"]);
}

#[test]
fn session_is_announced_to_new_subscribers() {
    let mut net = Net::new(&watched());
    let _p = net.establish(&open_with(GR));
    net.lab.settle();
    let events = watch(&mut net);
    assert_eq!(*events.borrow(), ["up b1 65002 false"]);
}

const RANGE: &str = "protocol bgp dyn {
    local 127.0.0.1 port PORT as 65001; neighbor range 127.0.0.0/24 port PEER external;
    multihop; strict bind; passive; dynamic name \"b\"; OPTS
    ipv4 { import all; export none; };
}";

#[test]
fn dynamic_instances() {
    let mut net = Net::new(&RANGE.replace("OPTS", "dynamic limit 1; dynamic idle time 1;"));
    let p = net.establish(&standard_open());
    net.lab.settle();
    let s = net.show();
    assert!(s.contains("Neighbor address: 127.0.0.1\n"), "{s}");
    let s = net.lab.cli("show protocols all dyn");
    assert!(s.contains("Neighbor range:   127.0.0.0/24") && s.contains("Passive"), "{s}");

    // It is reconfigured with its parent.
    net.configure(&RANGE.replace("OPTS", "dynamic limit 1; dynamic idle time 1; description \"x\";"));
    assert_eq!(net.lab.state("b1"), "up");
    // It is removed when there is no session for a while.
    drop(p);
    net.wait_state("start");
    net.lab.run_until("removal", |core| core.find_proto("b1").is_none());
    // Its name can be used again.
    let _p = net.establish(&standard_open());
}

/// A configured protocol takes the name of a spawned one, which crashes the original.
#[test]
fn name_of_a_spawned_instance() {
    let range = RANGE.replace("OPTS", "");
    let mut net = Net::new(&range);
    let mut p = net.establish(&standard_open());
    p.expect(&mut net.lab, UPDATE);
    let other = passive("", "").replace("neighbor 127.0.0.1", "neighbor 127.0.0.9");
    net.configure(&format!("{range} {other}"));
    p.expect_error(&mut net.lab, 6, 6);
    net.wait_state("start");
    assert!(net.show().contains("Neighbor address: 127.0.0.9\n"));
}

/// Put the neighbor of a spawned instance to the table of its parent, or withdraw it.
fn set_present(net: &mut Net, is_present: bool) {
    let dynamic = net.lab.proto("dyn").id;
    let n = NetAddr::Neighbor { addr: IpAddr::from_ip4(Ip4::new(127, 0, 0, 1)), ifindex: 1 };
    net.lab.run(|core| {
        let hook = |p: &mut crate::proto::BgpProto, core: &mut Core| p.neighbor_changed(core, &n, is_present);
        core.with_proto(dynamic, hook)
    });
}

/// A neighbor which restarts does not announce itself. Its routes are kept anyway.
#[test]
fn restart_of_a_released_neighbor() {
    let restart = "debug { events }; long lived graceful restart aware; dynamic idle time 1;";
    for (opts, caps) in [("", GR.to_string()), ("max graceful restart time 1;", llgr("80").replace("000100", "000002"))] {
        let mut net = Net::new(&RANGE.replace("OPTS", &format!("{restart} {opts}")));
        let mut p = net.establish(&open_with(&caps));
        p.expect(&mut net.lab, UPDATE);
        p.announce();
        p.end_of_rib();
        net.wait_route(true);
        set_present(&mut net, true);
        drop(p);
        net.wait_state("start");
        set_present(&mut net, false);
        if opts.is_empty() {
            net.lab.wait(Btime::secs(2));
            assert!(is_stale(&net));
            let _p = net.establish(&open_with(&caps));
            net.lab.settle();
            assert!(is_stale(&net));
        } else {
            net.wait_log("Neighbor graceful restart timeout");
            net.lab.settle();
            assert!(is_stale(&net));
            // The routes are too old in the end.
            net.lab.run_until("removal", |core| core.find_proto("b1").is_none());
            net.wait_route(false);
        }
    }
}

/// The end of a session whose neighbor was withdrawn from the table.
#[test]
fn released_instances() {
    for (release, state) in [("off", Some("up")), ("on", None)] {
        let mut net = Net::new(&RANGE.replace("OPTS", &format!("dynamic release {release};")));
        let mut p = net.establish(&standard_open());
        set_present(&mut net, true);
        set_present(&mut net, false);
        p.expect(&mut net.lab, UPDATE);
        if state.is_none() {
            p.expect_error(&mut net.lab, 6, 3);
        }
        net.lab.settle();
        let found = net.lab.core.find_proto("b1");
        assert_eq!(found.map(|p| net.lab.core.protos[p].state_name()), state);
        drop(p);
        // It is not kept after the session in any case.
        net.lab.run_until("removal", |core| core.find_proto("b1").is_none());
    }
}

#[test]
fn names_of_hosts() {
    let mut net = Net::new(&format!(
        "hostname \"r1\"; {}",
        passive("advertise hostname; advertise domain \"example.net\";", "")
    ));
    let mut p = net.connect();
    // Capability 73 with the lengths and texts of both, "r2" and "a.b"
    let open = p.handshake(&mut net.lab, &open_with("4907 02 7232 03 612e62"));
    let sent = b"\x49\x0f\x02r1\x0bexample.net";
    assert!(open.windows(sent.len()).any(|w| w == sent), "{open:02x?}");
    net.wait_state("up");
    let s = net.show();
    assert!(s.contains("Hostname: r1.example.net\n") && s.contains("Hostname: r2.a.b\n"), "{s}");
}

#[test]
fn the_longest_range_is_used() {
    // Regardless of their order.
    for ranges in [["127.0.0.0/8", "127.0.0.0/24"], ["127.0.0.0/24", "127.0.0.0/8"]] {
        let one = |range: &str| {
            let len = range.split('/').nth(1).unwrap();
            let c = RANGE.replace("127.0.0.0/24", range).replace("OPTS", "").replace("bgp dyn", &format!("bgp d{len}"));
            c.replace("\"b\"", &format!("\"n{len}x\""))
        };
        let mut net = Net::new(&ranges.map(one).concat());
        let mut p = net.connect();
        p.expect(&mut net.lab, OPEN);
        assert!(net.lab.core.find_proto("n24x1").is_some(), "{ranges:?}");
    }
}

#[test]
fn neighbors_from_a_table() {
    let config = RANGE
        .replace("local 127.0.0.1 port PORT", "local port PORT")
        .replace("127.0.0.0/24", "10.0.0.0/8")
        .replace("multihop;", "")
        .replace("strict bind;", "")
        .replace("ipv4 {", "neighbors { table nbr; export all; }; ipv4 {");
    let config = format!("neighbor table nbr; {config}");
    let mut net = Net::new(&config.replace("OPTS", "dynamic limit 2;"));
    net.lab.iface("eth0", 1, &["10.0.0.1/24"]);
    let pid = net.lab.proto("dyn").id;
    let change = |net: &mut Net, addr: &str, is_present: bool| {
        let n = NetAddr::Neighbor { addr: IpAddr::parse(addr).unwrap(), ifindex: 1 };
        net.lab.run(|core| {
            core.with_proto(pid, |p: &mut crate::proto::BgpProto, core| {
                assert!(p.accepts_neighbor(core, &n));
                p.neighbor_changed(core, &n, is_present)
            })
        });
        net.lab.settle();
    };
    change(&mut net, "10.0.0.2", true);
    change(&mut net, "10.0.0.2", true);
    assert_eq!(net.lab.state("b1"), "start");
    assert!(net.lab.core.find_proto("b2").is_none());
    let s = net.show();
    assert!(s.contains("Neighbor address: 10.0.0.2%eth0\n"), "{s}");
    // Not more than the limit
    change(&mut net, "10.0.0.3", true);
    change(&mut net, "10.0.0.4", true);
    assert!(net.lab.core.find_proto("b3").is_none());
    let log = net.lab.log().join("\n");
    assert!(log.contains("dyn: Limit of dynamic protocols reached, ignoring neighbor 10.0.0.4"), "{log}");
    // Without a session, it is removed at once.
    change(&mut net, "10.0.0.2", false);
    assert!(net.lab.core.find_proto("b1").is_none());
    assert_eq!(net.lab.state("b2"), "start");
    change(&mut net, "10.0.0.4", false);
    change(&mut net, "10.0.0.4", true);
    assert_eq!(net.lab.state("b3"), "start");
}

/// The same range on other interfaces is not in the way.
#[test]
fn ranges_on_different_interfaces() {
    let one = |name: &str| {
        format!(
            "protocol bgp {name} {{ local as 65001; neighbor range fe80::/64 external; strict bind;
                interface range \"{name}*\"; ipv6 {{ import all; export none; }}; }}"
        )
    };
    let mut net = Net::new(&["b1", "b2"].map(one).concat());
    let s = net.lab.cli("show protocols");
    assert_eq!(s.matches("Passive").count(), 2, "{s}");
}

/// Neighbors whose AS number is not known in advance.
#[test]
fn unspecified_neighbors() {
    let config = passive("", "").replace("as 65002", "external");
    for (asn, caps, data) in [(0, "", "0000"), (65001, "", "fde9"), (23456, "4104 00000000", "00000000")] {
        let mut net = Net::new(&config);
        let mut p = net.connect();
        p.expect(&mut net.lab, OPEN);
        p.send(OPEN, &open_msg(asn, 90, [2, 2, 2, 2], &format!("0104 0001 0001 {caps}")));
        assert_eq!(p.expect_error(&mut net.lab, 2, 2), hex(data));
    }
    let mut net = Net::new(&config);
    let _p = net.establish(&standard_open());
    assert!(net.show().contains("Neighbor AS:      65002\n"));
}

/// Source of routes in the table of neighbors: announces 10.0.0.N where N is the
/// local AS number in its configuration.
struct Discovery {
    id: ProtoId,
    channel: ChannelId,
    neighbor: Option<NetAddr>,
}
impl Discovery {
    fn update(&mut self, core: &mut Core, n: NetAddr, exists: bool) {
        let src = core.protos[self.id].main_source.clone().unwrap();
        let new = exists.then(|| Rte::new(Rta::new(Rts::Static, Scope::Universe, Rtd::None), &src));
        core.rte_update(self.channel, &n, new, &src);
        self.neighbor = exists.then_some(n);
    }
    fn announce(&mut self, core: &mut Core, cf: &Rc<ProtoConfig>) {
        let number = cf.spec::<Rc<crate::config::BgpConfig>>().local_as;
        if let Some(n) = self.neighbor.take() {
            self.update(core, n, false);
        }
        let addr = IpAddr::parse(&format!("10.0.0.{number}")).unwrap();
        self.update(core, NetAddr::Neighbor { addr, ifindex: 1 }, true);
    }
}
impl Proto for Discovery {
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }
    fn id(&self) -> ProtoId {
        self.id
    }
    fn start(&mut self, core: &mut Core) -> PState {
        core.proto_notify_state(self.id, PState::Up);
        let cf = core.protos[self.id].cf.clone();
        self.announce(core, &cf);
        PState::Up
    }
    fn shutdown(&mut self, _: &mut Core) -> PState {
        self.neighbor = None;
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        self.announce(core, new);
        true
    }
}

/// Protocols whose names begin with `scanner` are sources of neighbors.
fn with_discovery() -> Lab {
    let class = ProtoClass {
        init: |core, pid, cf| {
            if !cf.name.starts_with("scanner") {
                return (BGP.init)(core, pid, cf);
            }
            let channel = core.proto_add_channel(pid, cf.channel(NetType::Neighbor).unwrap());
            Box::new(Discovery { id: pid, channel, neighbor: None })
        },
        ..BGP
    };
    let mut lab = Lab::new(&[Box::leak(Box::new(class))]);
    lab.iface("eth0", 1, &["10.0.0.1/24"]);
    lab
}
/// Addresses of neighbors with instances.
fn neighbors(lab: &Lab) -> Vec<String> {
    let list = lab.core.protos_iter().filter_map(|p| lab.core.proto_ref::<crate::proto::BgpProto>(p.id));
    list.filter(|p| !p.is_dynamic()).map(|p| p.remote_ip.to_string()).collect()
}

/// A neighbor above the limit gets the place of another one.
#[test]
fn neighbors_above_the_limit() {
    let mut lab = with_discovery();
    let scanner = |i: u32| {
        format!(
            "protocol bgp scanner{i} {{ local as {i}; neighbor range 0.0.0.0/0 external;
                neighbors {{ table nbr; import all; }}; }}"
        )
    };
    lab.configure(&format!(
        "router id 1.1.1.1; neighbor table nbr; {} {} {}
        protocol bgp dyn {{ local port {} as 65001; neighbor range 10.0.0.0/8 port 1 external; dynamic limit 1;
            neighbors {{ table nbr; export all; }}; ipv4 {{ import all; export none; }}; }}",
        scanner(2),
        scanner(3),
        scanner(4),
        free_port()
    ));
    for _ in 0..3 {
        let list = neighbors(&lab);
        assert_eq!(list.len(), 1, "{list:?} {:#?}", lab.log());
        lab.cli(&list[0].replace("10.0.0.", "disable scanner"));
        lab.settle();
        assert!(!neighbors(&lab).contains(&list[0]), "{:#?}", lab.log());
    }
    assert!(neighbors(&lab).is_empty());
}

#[test]
fn neighbors_found_during_a_reconfiguration() {
    let mut lab = with_discovery();
    let port = free_port();
    let config = |number: u32, dynamic: &str| {
        format!(
            "router id 1.1.1.1; neighbor table nbr;
            protocol bgp scanner {{ local as {number}; neighbor range 0.0.0.0/0 external; neighbors {{ table nbr; import all; }}; }}
            protocol bgp dyn {{ local port {port} as 65001; neighbor range 10.0.0.0/8 port 1 external; {dynamic}
                neighbors {{ table nbr; export all; }}; ipv4 {{ import all; export none; }}; }}"
        )
    };
    lab.configure(&config(2, ""));
    assert_eq!(neighbors(&lab), ["10.0.0.2"], "{:#?}", lab.log());
    // The table changes before the dynamic protocol has its new configuration.
    lab.configure(&config(3, "description \"new\";"));
    assert_eq!(neighbors(&lab), ["10.0.0.3"], "{:#?}", lab.log());
    let child = lab.core.protos_iter().find(|p| p.cf.parent.is_some()).unwrap();
    assert_eq!(child.cf.dsc.as_deref(), Some("new"));
}

/// Sessions with all neighbors would end for a filter which has nothing to do.
#[test]
fn import_filter_of_neighbors() {
    let mut lab = Lab::new(&[&BGP]);
    lab.iface("eth0", 1, &["10.0.0.1/24"]);
    let port = free_port();
    let config = |filter: &str| {
        format!(
            "router id 1.1.1.1; neighbor table nbr;
            protocol bgp dyn {{ local port {port} as 65001; neighbor range 10.0.0.0/8 external;
                neighbors {{ table nbr; import {filter}; export all; }}; ipv4 {{ import all; export none; }}; }}"
        )
    };
    lab.configure(&config("none"));
    lab.log();
    lab.configure(&config("filter { reject; }"));
    let log = lab.log();
    assert!(!log.iter().any(|m| m.starts_with("Restarting")), "{log:#?}");
    assert!(log.contains(&"Reloading channel dyn.neighbors for import".to_owned()), "{log:#?}");
}

/// RFC 6811 4 and RFC 9324 5: a change of RPKI data is applied to received routes, and the neighbor
/// is not asked for them.
#[test]
fn rpki_changes() {
    let with_roa = |config: &str| {
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 2 ms; }}
             protocol static roas {{ disabled; roa4 {{ table r; }}; route 10.2.0.0/16 max 16 as 65099; }}
             function is_valid() -> bool {{ return roa_check(r, net, bgp_path.last) != ROA_INVALID; }}
             {config}"
        )
    };
    let checked = "import where is_valid();";
    let config = |options: &str| with_roa(&passive("", options));
    let has_table = |net: &Net| net.lab.channel("b1").in_table.is_some();

    let mut net = Net::new(&config(checked));
    let mut p = net.establish(&standard_open());
    assert!(has_table(&net));
    p.announce();
    net.wait_route(true);
    for (command, exists) in [("enable", false), ("disable", true), ("enable", false)] {
        net.lab.command(&format!("{command} roas"));
        net.wait_route(exists);
    }
    net.lab.command("disable b1");
    // There was no ROUTE-REFRESH.
    assert_eq!(p.expect(&mut net.lab, UPDATE), [0; 4]);
    p.expect(&mut net.lab, NOTIFICATION);

    // The user has decided, or nothing depends on RPKI.
    let limited = format!("{checked} rpki reload interval 60;");
    for options in
        [&format!("{checked} import table off;"), "", &format!("{checked} rpki reload off;"), &limited]
    {
        let mut net = Net::new(&config(options));
        let _p = net.establish(&standard_open());
        assert!(!has_table(&net), "{options}");
    }
}

/// The import filter of an established session begins to use RPKI. The session is not lost, and
/// routes received before are asked for.
#[test]
fn rpki_used_later() {
    let config = |options: &str| {
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 2 ms; }}
             protocol static roas {{ disabled; roa4 {{ table r; }}; route 10.2.0.0/16 max 16 as 65099; }}
             {}",
            passive("", options)
        )
    };
    let checked = config("import where roa_check(r, net, bgp_path.last) != ROA_INVALID;");
    let mut net = Net::new(&config(""));
    let mut p = net.establish(&standard_open());
    assert_eq!(p.expect(&mut net.lab, UPDATE), [0; 4]);
    p.announce();
    net.wait_route(true);
    net.configure(&checked);
    assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 0, 1]);
    // The route is not in the new table yet, but it is known.
    net.wait_route(true);
    p.send(UPDATE, &update(NET, "", ""));
    net.wait_route(false);
    p.announce();
    net.wait_route(true);
    net.lab.command("enable roas");
    net.wait_route(false);
    // The table stays when it is not needed any more.
    net.configure(&config(""));
    net.wait_route(true);
    net.configure(&checked);
    net.lab.command("enable roas");
    net.wait_route(false);
    assert_eq!(net.lab.state("b1"), "up");
    // An explicit option needs a new session.
    net.configure(&checked.replace("import where", "import table off; import where"));
    p.expect(&mut net.lab, NOTIFICATION);
}

/// Both sides send their routes again when the attribute is allowed, and the session stays.
#[test]
fn prefix_sid_allowed_later() {
    let config = |options: &str| {
        let own = "protocol static { ipv4; route 10.7.0.0/16 blackhole { bgp_prefix_sid_index = 7; }; }";
        let channel = "export where source = RTS_STATIC; next hop address 10.0.0.1;";
        format!("{own} {}", passive("", &format!("{channel} {options}")))
    };
    let is_sent = |body: &[u8]| body.windows(13).any(|x| x == hex("c0280a 01000700000000000007"));
    let mut net = Net::new(&config(""));
    let mut p = net.establish(&standard_open());
    assert!(!is_sent(&p.expect(&mut net.lab, UPDATE)));
    assert_eq!(p.expect(&mut net.lab, UPDATE), [0; 4]);
    let announcement = update("", &format!("{ATTRS} c02803 630000"), NET);
    let shown = |net: &mut Net| net.lab.cli("show route all").contains("BGP.prefix_sid: type 99");
    p.send(UPDATE, &announcement);
    net.wait_route(true);
    assert!(!shown(&mut net));
    for (options, is_allowed) in [("prefix sid;", true), ("", false)] {
        net.configure(&config(options));
        assert_eq!(p.expect(&mut net.lab, ROUTE_REFRESH), [0, 1, 0, 1]);
        assert_eq!(is_sent(&p.expect(&mut net.lab, UPDATE)), is_allowed);
        p.send(UPDATE, &announcement);
        net.lab.run_until("attribute", |core| {
            let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
            let has_sid = |r: &Rte| r.attrs.eattrs.find(crate::attrs::EA_PREFIX_SID).is_some();
            t.fib.iter().any(|n| n.routes.iter().any(|r| has_sid(r) == is_allowed))
        });
        assert_eq!(shown(&mut net), is_allowed);
        assert_eq!(net.lab.state("b1"), "up");
    }
}

/// Nothing is prepared for a session which is over, and the next one has just one table.
#[test]
fn reconfiguration_of_a_closing_session() {
    let checked = "import where roa_check(r, net, bgp_path.last) != ROA_INVALID;";
    let config = |options: &str| format!("roa4 table r; {}", passive("", options));
    for (before, after) in [("import table;", "import table;"), (checked, checked), ("", checked)] {
        let mut net = Net::new(&config(before));
        let tables = |net: &Net| net.lab.core.tables.iter().filter(|(_, t)| t.name == "import").count();
        let mut p = net.establish(&standard_open());
        // It takes some time to remove so many routes.
        for i in 0..20 {
            let nets: String = (0..250).map(|j| format!("18 0b{i:02x}{j:02x}")).collect();
            p.send(UPDATE, &update("", ATTRS, &nets));
        }
        p.announce();
        let count = |core: &Core| core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1.rt_count;
        net.lab.run_until("routes", |core| count(core) == 5001);
        drop(p);
        let is_closing = |core: &Core| core.protos[core.find_proto("b1").unwrap()].state == PState::Stop;
        net.lab.run_until("closing", is_closing);
        net.configure(&config(after));
        assert!(is_closing(&net.lab.core) || count(&net.lab.core) == 0);
        net.wait_route(false);
        assert_eq!(tables(&net), 0, "{before} {after}");
        let _p = net.establish(&standard_open());
        assert_eq!(tables(&net), 1, "{before} {after}");
    }
}

/// The table is made by the next session when the filter was changed by `configure soft` or
/// while the neighbor restarts.
#[test]
fn rpki_used_from_the_next_session() {
    let config = |options: &str| {
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 2 ms; }}
             protocol static roas {{ disabled; roa4 {{ table r; }}; route 10.2.0.0/16 max 16 as 65099; }} {}",
            passive("", options)
        )
    };
    let checked = config("import where roa_check(r, net, bgp_path.last) != ROA_INVALID;");
    // The neighbor does not always know route refresh.
    let without_refresh = open_msg(65002, 90, [2, 2, 2, 2], &format!("{} {GR}", CAPS.replace(" 0200", "")));
    for (is_soft, open) in [(true, open_with(GR)), (false, open_with(GR)), (false, without_refresh)] {
        let mut net = Net::new(&config(""));
        let mut p = net.establish(&open);
        p.announce();
        p.end_of_rib();
        net.wait_route(true);
        if is_soft {
            let ports = [("PORT", net.port), ("PEER", net.listener.local_addr().unwrap().port())];
            let text =
                ports.iter().fold(checked.clone(), |t, (name, port)| t.replace(name, &port.to_string()));
            net.lab.commit(&format!("router id 1.1.1.1; {text}"), bird_core::conf::Reconfig::Soft);
            assert!(net.lab.channel("b1").in_table.is_none());
        }
        drop(p);
        net.wait_state("start");
        assert!(is_stale(&net));
        if !is_soft {
            net.configure(&checked);
            assert!(is_stale(&net));
        }
        let mut p = net.establish(&open);
        p.announce();
        p.end_of_rib();
        net.wait_log("Neighbor graceful restart done");
        net.wait_route(true);
        net.lab.command("enable roas");
        net.wait_route(false);
        net.lab.command("disable roas");
        net.wait_route(true);
        assert_eq!(net.lab.state("b1"), "up");
    }
}

/// The capability for multiple labels, RFC 8277 2.1
#[test]
fn negotiated_labels() {
    // IPv4 with labels, up to 4 of them
    const FAMILY: &str = "0104 0001 0004";
    let run = |options: &str, caps: &str| {
        let ipv4 = passive("", "");
        let labelled = format!("ipv4 mpls {{ table master4; import all; export none; {options} }}; ipv4 {{");
        let mut net = Net::new(&format!("mpls domain d; {}", ipv4.replace("ipv4 {", &labelled)));
        let mut p = net.connect();
        let open = p.handshake(&mut net.lab, &open_with(&format!("{FAMILY} {caps}")));
        net.wait_state("up");
        let sent = open.windows(6).find(|c| c[..5] == [8, 4, 0, 1, 4]).map(|c| c[5]);
        let pid = net.lab.proto("b1").id;
        let labels = net.lab.core.proto_ref::<crate::proto::BgpProto>(pid).unwrap().channels[0].labels;
        (sent, (labels.are_used, labels.rx, labels.tx), net.show())
    };
    let (sent, limits, show) = run("", "0804 0001 04 04");
    assert_eq!((sent, limits), (Some(8), (true, 8, 4)));
    assert!(show.contains("Multiple labels\n         RX limits: ipv4-mpls 4\n"), "{show}");
    let (sent, limits, _) = run("multiple labels 2;", "");
    assert_eq!((sent, limits), (Some(2), (false, 1, 1)));
    let (sent, limits, _) = run("multiple labels always;", "0804 0001 04 04");
    assert_eq!((sent, limits), (None, (true, usize::MAX, usize::MAX)));
    let (sent, limits, show) = run("multiple labels off;", "0804 0001 04 04");
    assert_eq!((sent, limits), (None, (false, 1, 1)));
    assert_eq!(show.matches("Multiple labels").count(), 1, "{show}");
}

/// Another option of a ROA table lets no invalid route in or out, neither where changes of the table are followed nor
/// where they are not.
#[test]
fn options_of_a_roa_table() {
    let config = |table: &str, channel: &str| {
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 2 ms; {table} }}
            protocol static roas {{ roa4 {{ table r; }}; route 10.0.0.0/8 max 8 as 7; }}
            protocol static ours {{ ipv4; route 10.3.0.0/16 blackhole; }}
            {}",
            passive("", &format!("debug {{ routes }}; {channel}")).replace("import all; export none;", "")
        )
    };
    let is_valid = "roa_check(r, net, 65002) != ROA_INVALID";
    for channel in [
        format!("import where {is_valid}; export none;"),
        format!("rpki reload off; import where {is_valid}; export none;"),
        format!("import table; import where {is_valid}; export none;"),
        format!("import none; export where {is_valid};"),
        format!("import none; export table; export where {is_valid};"),
    ] {
        let mut net = Net::new(&config("", &channel));
        let mut p = net.establish(&standard_open());
        p.announce();
        net.lab.settle();
        net.lab.log();
        for option in ["sorted;", "trie;", ""] {
            net.configure(&config(option, &channel));
            net.lab.wait(Btime::millis(20));
            net.lab.settle();
            let log = net.lab.log();
            let used: Vec<_> = log.iter().filter(|l| l.contains("b1.ipv4") && l.contains(" 10.")).collect();
            assert!(used.is_empty(), "{channel} {option} {used:#?}");
            assert_eq!(net.lab.routes("master4"), ["10.3.0.0/16 blackhole [ours]"], "{channel} {option}");
            assert!(!net.lab.cli("show route exported b1").contains("10.3.0.0/16"), "{channel} {option}");
            assert_eq!(net.lab.table("r").rt_count, 1);
        }
    }
}

/// Routes from before a restart do not count for the limit until they are announced again, and then they do. Without an
/// import table, they count all the time, as in the original.
#[test]
fn receive_limit_after_a_restart() {
    for (limit, expected) in [
        ("receive limit 2 action block;", ["10.2.0.0/16", "10.3.0.0/16"]),
        ("import table; receive limit 2 action block;", ["10.4.0.0/16", "10.5.0.0/16"]),
    ] {
        let mut net = Net::passive("", limit);
        let mut p = net.establish(&open_with(GR));
        p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
        p.end_of_rib();
        net.wait_route(true);
        drop(p);
        net.wait_state("start");
        net.lab.log();
        let mut p = net.establish(&open_with(GR));
        // Two new routes, and then the old ones
        p.send(UPDATE, &update("", ATTRS, "10 0a04 10 0a05"));
        p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
        net.wait_log("Protocol b1 hits route receive limit (2), action: block");
        p.end_of_rib();
        net.wait_log("Neighbor graceful restart done");
        net.lab.settle();
        let routes = net.lab.routes("master4");
        let nets: Vec<_> = routes.iter().filter_map(|r| r.split(' ').next()).collect();
        assert_eq!(nets, expected, "{limit}");
        assert!(net.show().contains("2 [HIT]"));
    }
    let mut net = Net::passive("", "import table; receive limit 1 action disable;");
    let mut p = net.establish(&open_with(GR));
    p.announce();
    p.end_of_rib();
    net.wait_route(true);
    drop(p);
    net.wait_state("start");
    let mut p = net.establish(&open_with(GR));
    p.send(UPDATE, &update("", ATTRS, "10 0a04"));
    p.announce();
    net.wait_log("Protocol b1 hits route receive limit (1), action: disable");
    net.wait_state("down");
}

/// A limit which was hit before a restart does not refuse anything after it while there is space.
#[test]
fn limit_hit_before_a_restart() {
    let channel = "import table; receive limit 2 action block; export where source = RTS_STATIC; export limit 1 action block;";
    let mut net = Net::new(&format!(
        "protocol static ours {{ ipv4; route 10.8.0.0/16 blackhole; route 10.9.0.0/16 blackhole; }} {}",
        passive("", channel).replace("export none;", "")
    ));
    let mut p = net.establish(&open_with(GR));
    p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03 10 0a04")));
    p.end_of_rib();
    net.wait_log("b1 hits route receive limit (2), action: block");
    net.lab.settle();
    assert_eq!(net.show().matches("[HIT]").count(), 2, "{}", net.show());
    drop(p);
    net.wait_state("start");
    let mut p = net.establish(&open_with(GR));
    p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a05")));
    p.end_of_rib();
    net.wait_log("Neighbor graceful restart done");
    net.lab.settle();
    let routes = net.lab.routes("master4");
    assert!(routes.len() == 4 && routes[0].starts_with("10.2.") && routes[1].starts_with("10.5."), "{routes:?}");
    let exported = net.lab.cli("show route exported b1");
    assert!(exported.contains("10.8.0.0/16") && !exported.contains("10.9.0.0/16"), "{exported} {}", net.show());
}

/// Routes from before a restart are still imported, so they count for `import limit`. What was refused because of them
/// comes when somebody asks for it.
#[test]
fn import_limit_after_a_restart() {
    let config = passive("", "import table; import limit 2 action block;");
    let mut net = Net::new(&config);
    let mut p = net.establish(&open_with(GR));
    p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
    p.end_of_rib();
    net.wait_route(true);
    drop(p);
    net.wait_state("start");
    let mut p = net.establish(&open_with(GR));
    p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a05")));
    p.end_of_rib();
    net.wait_log("Neighbor graceful restart done");
    net.lab.settle();
    assert_eq!(net.lab.routes("master4").len(), 1);
    net.configure(&config);
    net.lab.settle();
    assert_eq!(net.lab.routes("master4").len(), 2);
}

/// A new import filter is applied to kept routes also when the session ends while the neighbor is announcing its
/// routes again. A reload waits for the end of that, or gives way to it when it has begun before.
#[test]
fn restart_during_a_refresh() {
    let config = |pref: u32| {
        passive("", &format!("import table; import filter {{ bgp_local_pref = {pref}; accept; }};"))
    };
    for is_before in [false, true] {
        let mut net = Net::new(&config(1));
        let mut p = net.establish(&open_with(&format!("{GR} 4600")));
        p.send(UPDATE, &update("", ATTRS, &format!("{NET} 10 0a03")));
        p.end_of_rib();
        net.wait_route(true);
        net.lab.settle();
        let pid = net.lab.proto("b1").id;
        let refresh = |core: &mut Core| {
            if is_before {
                core.channel_schedule_reload(core.protos[pid].channels[0]);
            }
            core.with_proto(pid, |p: &mut crate::proto::BgpProto, core| p.refresh_begin(core, 0));
        };
        if is_before {
            net.commit(&config(2), Reconfig::Soft);
        }
        net.lab.run(refresh);
        if !is_before {
            net.configure(&config(2));
        }
        let prefs = |net: &Net| {
            let routes = net.lab.table("master4").fib.iter().flat_map(|n| n.routes.iter());
            routes.map(|r| r.attrs.eattrs.get_int(bgp_ea(BA_LOCAL_PREF), 0)).collect::<Vec<_>>()
        };
        net.lab.settle();
        assert_eq!(prefs(&net), [1, 1]);
        drop(p);
        net.wait_state("start");
        net.lab.settle();
        assert_eq!(prefs(&net), [2, 2], "{is_before}, {:#?}", net.lab.log());
        assert!(is_stale(&net));
    }
}

/// What the neighbor announces after a restart is not a flap, also when its old routes were loaded from the import table
/// meanwhile. The next change is one.
#[test]
fn damping_after_a_restart() {
    let config = |pref: u32| {
        let filter = format!("import filter {{ bgp_local_pref = {pref}; accept; }};");
        passive("", &format!("import table; import damping; {filter}"))
    };
    let mut net = Net::new(&config(1));
    let mut p = net.establish(&open_with(GR));
    p.announce();
    p.end_of_rib();
    net.wait_route(true);
    drop(p);
    net.wait_state("start");
    net.configure(&config(2));
    assert!(net.lab.cli("show route all").contains("BGP.local_pref: 2"), "{}", net.lab.cli("show route all"));
    let mut p = net.establish(&open_with(GR));
    p.expect(&mut net.lab, UPDATE);
    let with_med = |med: u8| format!("{ATTRS} 800404 000000{med:02x}");
    for (med, histories) in [(1, "0 with history"), (2, "1 with history")] {
        p.send(UPDATE, &update("", &with_med(med), NET));
        net.lab.run_until("the new route", |core| {
            let t = core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1;
            t.fib.iter().flat_map(|n| n.routes.iter()).any(|r| r.attrs.eattrs.get_int(bgp_ea(4), 9) == med.into())
        });
        let shown = net.show();
        assert!(shown.contains(histories), "{med}: {shown}");
    }
}

/// Where the RFC asks for something else than BIRD does.
mod rfc;
