//! Sockets of the simulated network behave as those of the system: which of them gets a packet, what
//! it knows about it, and how connections begin, fail and end.

use bird_core::evloop::Owner;
use bird_core::lib::{Btime, IpAddr};
use bird_core::sock::{Af, SkFlags, SkResult, SkType, SockHooks, SockId, SockParams};
use bird_testkit::net::{Net, NodeId, Quality};
use std::cell::RefCell;
use std::rc::Rc;

const GROUP: &str = "224.0.0.2";

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}

/// What sockets have received, in lines
#[derive(Clone, Default)]
struct Log(Rc<RefCell<Vec<String>>>);
impl Log {
    fn note(&self, text: String) {
        self.0.borrow_mut().push(text);
    }
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut self.0.borrow_mut())
    }
    /// Hooks which note datagrams with their addresses
    fn datagrams(&self, name: &'static str) -> SockHooks {
        let log = self.clone();
        let rx = Rc::new(move |_: &mut _, _, data: &[u8], i: &bird_core::sock::RxInfo| {
            let text = String::from_utf8_lossy(data);
            log.note(format!(
                "{name}: {text} from {}:{} to {} on {} ttl {}",
                i.faddr, i.fport, i.laddr, i.lifindex, i.ttl
            ));
            data.len()
        });
        SockHooks { rx: Some(rx), ..SockHooks::default() }
    }
    /// Hooks of a connection which note everything
    fn stream(&self, name: &'static str) -> SockHooks {
        let (rx, tx, err) = (self.clone(), self.clone(), self.clone());
        SockHooks {
            rx: Some(Rc::new(move |_, _, data, _| {
                rx.note(format!("{name}: {}", String::from_utf8_lossy(data)));
                data.len()
            })),
            tx: Some(Rc::new(move |_, _| tx.note(format!("{name}: sent")))),
            err: Some(Rc::new(move |core, sk, errno| {
                err.note(format!("{name}: error {errno}"));
                core.sk_close(sk);
            })),
            accept: None,
        }
    }
}

fn open(net: &mut Net, n: NodeId, par: SockParams) -> SkResult<SockId> {
    net.lab_mut(n).run(|core| core.sk_open(Owner::Core, par))
}
fn udp(port: u16, hooks: SockHooks) -> SockParams {
    let flags = SkFlags::LADDR_RX | SkFlags::TTL_RX;
    SockParams { sport: port, saddr: ip("0.0.0.0"), flags, hooks, ..SockParams::new(SkType::Udp) }
}
fn send(net: &mut Net, n: NodeId, sk: SockId, text: &str, to: IpAddr, port: u16) {
    net.lab_mut(n).run(|core| core.sk_send_to(sk, text.as_bytes(), to, port));
}
/// Three routers in a line, the ones at the ends know each other.
fn line() -> (Net, [NodeId; 3]) {
    let mut net = Net::new(5);
    let nodes = [(); 3].map(|()| net.node(&[&bird_proto_static::STATIC]));
    let [a, b, c] = nodes;
    let (ab, bc) = (net.link(&[a, b]), net.link(&[b, c]));
    let route = |to, via| format!("protocol static {{ ipv4; route {to}/24 via {via}; }}");
    let (first, second) = (route("10.0.1.0", net.addr_on(b, ab)), route("10.0.0.0", net.addr_on(b, bc)));
    net.configure(a, &first);
    net.configure(c, &second);
    (net, nodes)
}

#[test]
fn datagrams() {
    let (mut net, [a, b, c]) = line();
    let log = Log::default();
    let iface = |net: &Net, n, l| net.lab(n).core.if_find_by_name(&net.iface(l));
    open(&mut net, c, udp(700, log.datagrams("any"))).unwrap();
    let from = open(&mut net, a, udp(600, SockHooks::default())).unwrap();
    // Through a router
    let to = net.addr_on(c, 1);
    send(&mut net, a, from, "hello", to, 700);
    send(&mut net, a, from, "nobody", to, 701);
    net.run(Btime::millis(50));
    assert_eq!(log.take(), ["any: hello from 10.0.0.1:600 to 10.0.1.3 on 3 ttl 63"]);
    net.lab_mut(a).run(|core| core.sk_set_ttl(from, 1)).unwrap();
    send(&mut net, a, from, "short", to, 700);
    net.run(Btime::millis(50));
    assert_eq!(log.take(), Vec::<String>::new());

    // A socket of an interface goes first, and only members get packets for a group.
    let bound = SockParams { iface: iface(&net, c, 1), ttl: Some(1), ..udp(700, log.datagrams("l1")) };
    let member = open(&mut net, c, bound).unwrap();
    let sender = SockParams { iface: iface(&net, b, 1), ttl: Some(9), ..udp(600, SockHooks::default()) };
    let sender = open(&mut net, b, sender).unwrap();
    net.lab_mut(b).run(|core| core.sk_setup_multicast(sender)).unwrap();
    send(&mut net, b, sender, "one", to, 700);
    send(&mut net, b, sender, "group", ip(GROUP), 700);
    net.run(Btime::millis(50));
    assert_eq!(log.take(), ["l1: one from 10.0.1.2:600 to 10.0.1.3 on 3 ttl 9"]);
    net.lab_mut(c).run(|core| core.sk_join_group(member, ip(GROUP))).unwrap();
    send(&mut net, b, sender, "group", ip(GROUP), 700);
    net.run(Btime::millis(50));
    assert_eq!(log.take(), ["l1: group from 10.0.1.2:600 to 224.0.0.2 on 3 ttl 9"]);
    // A closed socket does not take them from others.
    net.lab_mut(c).run(|core| core.sk_close(member));
    send(&mut net, b, sender, "two", to, 700);
    net.run(Btime::millis(50));
    net.cut(1, true);
    send(&mut net, b, sender, "lost", to, 700);
    net.cut(1, false);
    send(&mut net, b, sender, "three", to, 700);
    net.run(Btime::millis(50));
    let texts: Vec<_> = log.take().iter().map(|l| l[..9].to_owned()).collect();
    assert_eq!(texts, ["any: two ", "any: thre"]);
}

fn listen(net: &mut Net, n: NodeId, log: &Log) -> SockId {
    let log = log.clone();
    let accept = Rc::new(move |core: &mut bird_core::Core, _, new| {
        let par = &core.socks.get(new).unwrap().par;
        log.note(format!("accepted {} for {}:{}", par.daddr, par.saddr, par.sport));
        core.sk_set_hooks(new, log.stream("server"));
    });
    let hooks = SockHooks { accept: Some(accept), ..SockHooks::default() };
    let par = SockParams { sport: 179, saddr: ip("0.0.0.0"), hooks, ..SockParams::new(SkType::TcpPassive) };
    open(net, n, par).unwrap()
}
fn connect(net: &mut Net, n: NodeId, to: IpAddr, log: &Log) -> SockId {
    let par = SockParams {
        daddr: to,
        dport: 179,
        hooks: log.stream("client"),
        ..SockParams::new(SkType::TcpActive)
    };
    open(net, n, par).unwrap()
}

#[test]
fn connections() {
    let (mut net, [a, b, c]) = line();
    let log = Log::default();
    let to = net.addr_on(c, 1);
    let second = Btime::secs(1);
    // Nobody listens, no way, and nobody answers
    connect(&mut net, a, to, &log);
    connect(&mut net, a, ip("198.51.100.1"), &log);
    net.run(second);
    assert_eq!(
        log.take(),
        [format!("client: error {}", libc::EHOSTUNREACH), format!("client: error {}", libc::ECONNREFUSED)]
    );
    net.set_quality(1, Quality { loss: 100, ..Quality::default() });
    connect(&mut net, a, to, &log);
    net.run(Btime::secs(120));
    assert_eq!(log.take(), Vec::<String>::new());
    net.run(Btime::secs(10));
    assert_eq!(log.take(), [format!("client: error {}", libc::ETIMEDOUT)]);
    net.repair();

    // Everything written before the end comes.
    let listener = listen(&mut net, c, &log);
    let sk = connect(&mut net, a, to, &log);
    net.run(second);
    assert_eq!(log.take(), ["client: sent", "accepted 10.0.0.1 for 10.0.1.3:179"]);
    net.lab_mut(a).run(|core| {
        core.sk_send(sk, b"last words");
        core.sk_close(sk);
    });
    net.run(second);
    assert_eq!(log.take().concat().replace("server: ", ""), "last wordserror 0");

    // The other side loses its power: the next data are answered by a reset.
    let sk = connect(&mut net, a, to, &log);
    net.run(second);
    net.restart(c);
    net.run(Btime::secs(100));
    log.take();
    net.lab_mut(a).run(|core| core.sk_send(sk, b"anybody there?"));
    net.run(second);
    assert_eq!(log.take(), ["client: error 0"]);
    let _ = listener;

    // A connection which has to come from a direct neighbor (RFC 5082); others get no answer.
    let listener = listen(&mut net, c, &log);
    net.lab_mut(c).run(|core| core.sk_set_min_ttl(listener, 255)).unwrap();
    for n in [a, b] {
        let par = SockParams {
            daddr: to,
            dport: 179,
            ttl: Some(255),
            hooks: log.stream("client"),
            ..SockParams::new(SkType::TcpActive)
        };
        open(&mut net, n, par).unwrap();
        net.run(second);
    }
    assert_eq!(log.take(), ["client: sent", "accepted 10.0.1.2 for 10.0.1.3:179"]);
}

/// Closed connections do not use descriptors for ever, also when both sides close them at once or
/// another socket gets the number of a closed one.
#[test]
fn closed_connections() {
    let (mut net, [a, _, c]) = line();
    let log = Log::default();
    listen(&mut net, c, &log);
    let to = net.addr_on(c, 1);
    let files = || std::fs::read_dir("/proc/self/fd").unwrap().count();
    let before = files();
    for i in 0..60 {
        let client = connect(&mut net, a, to, &log);
        net.run(Btime::millis(200));
        let server = net.lab(c).core.socks.iter().find(|s| s.1.par.ty == SkType::Tcp).unwrap().0;
        let close = |core: &mut bird_core::Core, sk| {
            core.sk_send(sk, b"bye");
            core.sk_close(sk);
        };
        net.lab_mut(a).run(|core| close(core, client));
        if i % 2 == 0 {
            net.lab_mut(c).run(|core| close(core, server));
        }
        let another = open(&mut net, a, udp(0, SockHooks::default())).unwrap();
        net.run(Btime::millis(200));
        net.lab_mut(a).run(|core| core.sk_close(another));
    }
    // Other tests of this program have files, too.
    assert!(files() < before + 40, "{before} files before, {} after", files());
}

/// Much data in both directions over bad links, for a side which does not read for a while
#[test]
fn streams() {
    let (mut net, [a, _, c]) = line();
    let log = Log::default();
    listen(&mut net, c, &log);
    for l in 0..2 {
        net.set_quality(l, Quality { loss: 30, delay: 10..200 });
    }
    let to = net.addr_on(c, 1);
    let client = connect(&mut net, a, to, &log);
    net.run_until("a connection", Btime::secs(200), |_| log.0.borrow().len() == 2);
    log.take();
    let find = |net: &Net| net.lab(c).core.socks.iter().find(|s| s.1.par.ty == SkType::Tcp).unwrap().0;
    let server = find(&net);
    let text = |seed: u32| {
        (0..200_000u32).map(|i| char::from(b'a' + (i.wrapping_mul(seed) >> 7) as u8 % 26)).collect::<String>()
    };
    let (there, back) = (text(77), text(1234));
    net.lab_mut(c).run(|core| {
        core.sk_pause_rx(server, true);
        core.sk_send(server, back.as_bytes());
    });
    net.lab_mut(a).run(|core| core.sk_send(client, there.as_bytes()));
    net.run(Btime::secs(60));
    net.lab_mut(c).run(|core| core.sk_pause_rx(server, false));
    let received = |name: &str| {
        let log = log.0.borrow();
        log.iter()
            .filter_map(|l| l.strip_prefix(name)?.strip_prefix(": ").filter(|t| *t != "sent"))
            .collect::<String>()
    };
    net.run_until("all data", Btime::secs(600), |_| {
        received("server").len() + received("client").len() == 400_000
    });
    assert!(received("server") == there && received("client") == back);
}

#[test]
fn addresses_of_sockets() {
    let (mut net, [a, _, _]) = line();
    let par = |saddr: &str, flags| SockParams {
        sport: 179,
        saddr: ip(saddr),
        flags,
        ..SockParams::new(SkType::TcpPassive)
    };
    let errno = |r: SkResult<SockId>| r.unwrap_err().errno;
    assert_eq!(errno(open(&mut net, a, par("10.0.0.2", SkFlags::empty()))), libc::EADDRNOTAVAIL);
    open(&mut net, a, par("10.0.0.2", SkFlags::FREEBIND)).unwrap();
    let first = open(&mut net, a, par("10.0.0.1", SkFlags::empty())).unwrap();
    assert_eq!(errno(open(&mut net, a, par("0.0.0.0", SkFlags::empty()))), libc::EADDRINUSE);
    net.lab_mut(a).run(|core| core.sk_close(first));
    open(&mut net, a, par("10.0.0.1", SkFlags::empty())).unwrap();
    // A password would not be compared, so it is refused.
    let secret = SockParams {
        daddr: ip("10.0.0.2"),
        password: Some("secret".into()),
        ..SockParams::new(SkType::TcpActive)
    };
    assert_eq!(open(&mut net, a, secret).unwrap_err().to_string(), "not simulated: Invalid argument");
    // Sockets of others are real ones.
    let mut lab = bird_testkit::Lab::new(&[]);
    let real = lab.core.sk_open(Owner::Core, udp(0, SockHooks::default())).unwrap();
    assert_ne!(lab.core.sk_local_addr(real).1, 0);
}

/// Packets with headers of their own go to the chosen neighbor. A router looks at those with the option router
/// alert where a socket wants that, and passes others on.
#[test]
fn packets_with_headers() {
    let (mut net, [a, b, c]) = line();
    let log = Log::default();
    let raw = |hooks, flags| SockParams {
        dport: 46,
        af: Some(Af::Ip4),
        flags: SkFlags::LADDR_RX | SkFlags::TTL_RX | flags,
        hooks,
        ..SockParams::new(SkType::Ip)
    };
    let iface = net.lab(b).core.if_find_by_name(&net.iface(0));
    let on_link = SockParams { iface, ..raw(log.datagrams("b"), SkFlags::ROUTER_ALERT) };
    let router = open(&mut net, b, on_link).unwrap();
    open(&mut net, c, raw(log.datagrams("c"), SkFlags::empty())).unwrap();
    let iface = net.lab(a).core.if_find_by_name("l0");
    let whole = SockParams { iface, ..raw(SockHooks::default(), SkFlags::HDRINCL) };
    let sk = open(&mut net, a, whole).unwrap();
    let (to, next) = (net.addr_on(c, 1), net.addr_on(b, 0));
    let send = |net: &mut Net, option: u8, to: IpAddr, text: &str| {
        let mut p = vec![0x46, 0, 0, 0, 0, 0, 0, 0, 9, 46, 0, 0, 192, 0, 2, 77];
        p.extend(to.to_ip4().octets());
        p.extend([option, 4, 0, 0]);
        p.extend(text.as_bytes());
        net.lab_mut(a).run(|core| core.sk_send_to(sk, &p, next, 0));
        net.run(Btime::millis(50));
        log.take()
    };
    assert_eq!(send(&mut net, 148, to, "look"), ["b: look from 192.0.2.77:0 to 10.0.1.3 on 2 ttl 9"]);
    assert_eq!(send(&mut net, 1, to, "pass"), ["c: pass from 192.0.2.77:0 to 10.0.1.3 on 3 ttl 8"]);
    // As in Linux, a router without a route drops the packet before it looks at the option.
    assert_eq!(send(&mut net, 148, ip("198.51.100.1"), "lost"), Vec::<String>::new());
    net.lab_mut(b).run(|core| core.sk_close(router));
    assert_eq!(send(&mut net, 148, to, "again"), ["c: again from 192.0.2.77:0 to 10.0.1.3 on 3 ttl 8"]);
}
