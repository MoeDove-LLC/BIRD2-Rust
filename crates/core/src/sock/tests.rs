use super::*;
use std::cell::RefCell;
use std::io::{Read, Write as _};
use std::net::{TcpStream, UdpSocket};
use std::time::{Duration, Instant};

/// Address where nobody listens. Dynamic ports may be used by other tests.
const UNUSED: (&str, u16) = ("127.0.0.9", 1);

type Log = Rc<RefCell<Vec<String>>>;

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn note(log: &Log, s: impl Into<String>) {
    log.borrow_mut().push(s.into())
}

/// Hooks which write down everything.
fn hooks(log: &Log) -> SockHooks {
    let (l1, l2, l3) = (log.clone(), log.clone(), log.clone());
    SockHooks {
        rx: Some(Rc::new(move |_: &mut Core, _, data: &[u8], _: &_| {
            note(&l1, format!("rx {}", String::from_utf8_lossy(data)));
            data.len()
        })),
        tx: Some(Rc::new(move |_: &mut Core, _| note(&l2, "tx"))),
        err: Some(Rc::new(move |_: &mut Core, _, e| note(&l3, format!("err {e}")))),
        accept: None,
    }
}

/// Run the loop until the condition holds.
fn until(core: &mut Core, cond: impl Fn(&Core) -> bool) {
    let start = Instant::now();
    while !cond(core) {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out");
        core.run_once(Btime::millis(20));
    }
}
fn wait_log(core: &mut Core, log: &Log, count: usize) -> Vec<String> {
    until(core, |_| log.borrow().len() >= count);
    std::mem::take(&mut log.borrow_mut())
}
fn idle(core: &mut Core) {
    (0..3).for_each(|_| core.run_once(Btime::millis(5)));
}

/// Listening socket whose connections are stored and have given hooks.
fn listen(core: &mut Core, addr: &str, h: SockHooks) -> (SockId, u16, Rc<RefCell<Vec<SockId>>>) {
    let conns = Rc::new(RefCell::new(vec![]));
    let mut par = SockParams::new(SkType::TcpPassive);
    par.saddr = ip(addr);
    let c = conns.clone();
    par.hooks.accept = Some(Rc::new(move |core: &mut Core, _, new| {
        c.borrow_mut().push(new);
        core.sk_set_hooks(new, h.clone());
    }));
    let id = core.sk_open(Owner::Core, par).unwrap();
    let port = core.sk_local_addr(id).1;
    (id, port, conns)
}
fn connect(core: &mut Core, addr: &str, port: u16, h: SockHooks) -> SockId {
    let mut par = SockParams::new(SkType::TcpActive);
    par.daddr = ip(addr);
    par.dport = port;
    par.hooks = h;
    core.sk_open(Owner::Core, par).unwrap()
}

#[test]
fn tcp_both_sides() {
    let mut core = Core::new(vec![]);
    for addr in ["127.0.0.1", "::1"] {
        let (server, client) = (Log::default(), Log::default());
        let (l, port, conns) = listen(&mut core, addr, hooks(&server));
        let c = connect(&mut core, addr, port, hooks(&client));
        assert_eq!(wait_log(&mut core, &client, 1), ["tx"]);
        assert_eq!(core.socks[c].par.ty, SkType::Tcp);
        assert_eq!(core.socks[c].par.saddr, ip(addr));
        until(&mut core, |_| !conns.borrow().is_empty());
        let s = conns.borrow()[0];
        let (cp, sp) = (&core.socks[c].par, &core.socks[s].par);
        assert_eq!((sp.saddr, sp.sport, sp.daddr, sp.dport), (cp.daddr, cp.dport, cp.saddr, cp.sport));
        assert_eq!(core.sk_is_ipv4(s), addr.contains('.'));

        assert_eq!(core.sk_send(c, b"hello"), SkSend::Done);
        assert_eq!(wait_log(&mut core, &server, 1), ["rx hello"]);
        assert_eq!(core.sk_send(s, b"world"), SkSend::Done);
        assert_eq!(wait_log(&mut core, &client, 1), ["rx world"]);
        core.sk_close(c);
        assert_eq!(wait_log(&mut core, &server, 1), ["err 0"]);
        // The end is reported once only.
        idle(&mut core);
        assert!(server.borrow().is_empty());
        core.sk_close(s);
        core.sk_close(l);
    }
    assert!(core.socks.is_empty());
}

#[test]
fn refused_connection() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let c = connect(&mut core, UNUSED.0, UNUSED.1, hooks(&log));
    // Data wait for the connection, which fails.
    assert_eq!(core.sk_send(c, b"data"), SkSend::Sleep);
    assert_eq!(wait_log(&mut core, &log, 1), [format!("err {}", libc::ECONNREFUSED)]);
    assert_eq!(core.sk_send(c, b"data"), SkSend::Error);
    idle(&mut core);
    assert!(log.borrow().is_empty());
    // Without an error hook, a broken socket is closed.
    let c = connect(&mut core, UNUSED.0, UNUSED.1, SockHooks::default());
    until(&mut core, |core| !core.socks.contains(c));
}

/// Every iteration of the loop takes time for each open socket.
#[test]
fn many_connections_are_accepted_at_once() {
    const COUNT: usize = 100;
    let mut core = Core::new(vec![]);
    let (listener, port, conns) = listen(&mut core, "127.0.0.1", hooks(&Log::default()));
    core.socks[listener].par.fast_rx = true;
    let _clients: Vec<_> = (0..COUNT).map(|_| TcpStream::connect(("127.0.0.1", port)).unwrap()).collect();
    for _ in 0..3 {
        core.run_once(Btime::millis(20));
    }
    assert_eq!(conns.borrow().len(), COUNT);
}

/// A hook may leave expensive work for later. Others are served before it goes on, and it does
/// not wait for more data.
#[test]
fn rest_of_data_after_others() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let by_one = |name: &'static str| {
        let log = log.clone();
        let rx = move |core: &mut Core, id, data: &[u8], _: &_| {
            note(&log, format!("{name}{}", data[0] as char));
            core.sk_rx_later(id);
            1
        };
        SockHooks { rx: Some(Rc::new(rx)), ..SockHooks::default() }
    };
    let mut peers = vec![];
    for name in ["a", "b"] {
        let (_, port, _) = listen(&mut core, "127.0.0.1", by_one(name));
        let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
        c.write_all(b"123").unwrap();
        peers.push(c);
    }
    let served = wait_log(&mut core, &log, 6);
    let (a1, b1) = ("a1".to_string(), "b1".to_string());
    assert!(served[..2] == [a1.clone(), b1.clone()] || served[..2] == [b1, a1], "{served:?}");
    assert_eq!(served[5].as_bytes()[1], b'3');
}

#[test]
fn unconsumed_data_are_passed_again() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    // Consumes whole lines only.
    let l = log.clone();
    let mut h = hooks(&log);
    h.rx = Some(Rc::new(move |_: &mut Core, _, data: &[u8], _: &_| {
        let used = data.iter().rposition(|c| *c == b'\n').map_or(0, |i| i + 1);
        note(&l, format!("{:?} {used}", String::from_utf8_lossy(data)));
        used
    }));
    let (_, port, conns) = listen(&mut core, "127.0.0.1", h);
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"one\ntw").unwrap();
    assert_eq!(wait_log(&mut core, &log, 1), [r#""one\ntw" 4"#]);
    c.write_all(b"o").unwrap();
    assert_eq!(wait_log(&mut core, &log, 1), [r#""two" 0"#]);
    c.write_all(b"\n").unwrap();
    assert_eq!(wait_log(&mut core, &log, 1), [r#""two\n" 4"#]);

    // No data are received when paused, nor a leftover is passed.
    let s = conns.borrow()[0];
    c.write_all(b"half").unwrap();
    assert_eq!(wait_log(&mut core, &log, 1).len(), 1);
    core.sk_pause_rx(s, true);
    c.write_all(b"\n").unwrap();
    idle(&mut core);
    assert!(log.borrow().is_empty());
    core.sk_pause_rx(s, false);
    // The leftover comes first, then the new data.
    assert_eq!(wait_log(&mut core, &log, 2), [r#""half" 0"#, r#""half\n" 5"#]);

    // New hooks get the rest without waiting for more.
    c.write_all(b"rest").unwrap();
    assert_eq!(wait_log(&mut core, &log, 1).len(), 1);
    core.sk_set_hooks(s, hooks(&log));
    assert_eq!(wait_log(&mut core, &log, 1), ["rx rest"]);
}

#[test]
fn full_buffer_is_an_error() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let mut h = hooks(&log);
    h.rx = Some(Rc::new(|_: &mut Core, _, _: &[u8], _: &_| 0));
    let (_, port, conns) = listen(&mut core, "127.0.0.1", h.clone());
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    until(&mut core, |_| !conns.borrow().is_empty());
    let s = conns.borrow()[0];
    core.sk_set_rbsize(s, 10);
    c.write_all(&[b'x'; 10]).unwrap();
    until(&mut core, |core| core.socks[s].rbuf.len() == 10);
    // A bigger buffer solves the problem, data are kept.
    core.sk_set_rbsize(s, 20);
    c.write_all(&[b'x'; 10]).unwrap();
    until(&mut core, |core| core.socks[s].rbuf.len() == 20);
    assert!(log.borrow().is_empty());
    c.write_all(b"x").unwrap();
    assert_eq!(wait_log(&mut core, &log, 1), [format!("err {}", libc::EMSGSIZE)]);
}

/// Idle sockets need no memory for data.
#[test]
fn buffers_are_released() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let (_, port, conns) = listen(&mut core, "127.0.0.1", hooks(&log));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    until(&mut core, |_| !conns.borrow().is_empty());
    let s = conns.borrow()[0];
    core.sk_set_rbsize(s, 100_000);
    let capacity = |core: &Core| core.socks[s].rbuf.capacity() + core.socks[s].tbuf.capacity();
    c.write_all(&[b'x'; 50_000]).unwrap();
    until(&mut core, |_| log.borrow().iter().map(|l| l.matches('x').count() - 1).sum::<usize>() == 50_000);
    assert!(capacity(&core) <= BUFFER_KEPT, "{}", capacity(&core));

    assert_eq!(core.sk_send(s, &[0; 20_000_000]), SkSend::Sleep);
    assert!(capacity(&core) > BUFFER_KEPT);
    let reader = std::thread::spawn(move || c.read_exact(&mut vec![0; 20_000_000]));
    until(&mut core, |core| core.sk_tx_buffer_empty(s));
    reader.join().unwrap().unwrap();
    assert!(capacity(&core) <= BUFFER_KEPT, "{}", capacity(&core));
}

#[test]
fn long_output_is_buffered() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let (_, port, conns) = listen(&mut core, "127.0.0.1", hooks(&log));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    until(&mut core, |_| !conns.borrow().is_empty());
    let s = conns.borrow()[0];
    let data: Vec<u8> = (0..20_000_000u32).map(|i| (i % 251) as u8).collect();
    let (a, b) = data.split_at(15_000_000);
    assert_eq!(core.sk_send(s, a), SkSend::Sleep);
    assert!(!core.sk_tx_buffer_empty(s));
    assert_eq!(core.sk_send(s, b), SkSend::Sleep);
    let reader = std::thread::spawn(move || {
        let mut got = vec![0; 20_000_000];
        c.read_exact(&mut got).unwrap();
        (c, got)
    });
    assert_eq!(wait_log(&mut core, &log, 1), ["tx"]);
    assert!(core.sk_tx_buffer_empty(s));
    let (c, got) = reader.join().unwrap();
    assert!(got == data);

    // Writing to a closed connection ends by the error hook, never inline.
    drop(c);
    until(&mut core, |core| {
        // The first write only causes a reset.
        !core.sk_can_send(s) || !log.borrow().is_empty()
    });
    let _ = core.sk_send(s, a);
    std::thread::sleep(Duration::from_millis(5));
    log.borrow_mut().clear();
    assert_eq!(core.sk_send(s, a), SkSend::Error);
    assert!(log.borrow().is_empty());
    idle(&mut core);
    assert!(log.borrow().len() <= 1, "{log:?}");
}

#[test]
fn half_closed_connection_can_send() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let (_, port, conns) = listen(&mut core, "127.0.0.1", hooks(&log));
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.write_all(b"question").unwrap();
    c.shutdown(std::net::Shutdown::Write).unwrap();
    assert_eq!(wait_log(&mut core, &log, 2), ["rx question", "err 0"]);
    let s = conns.borrow()[0];
    assert_eq!(core.sk_send(s, b"answer"), SkSend::Done);
    core.sk_close(s);
    let mut got = String::new();
    c.read_to_string(&mut got).unwrap();
    assert_eq!(got, "answer");
}

#[test]
fn udp() {
    let mut core = Core::new(vec![]);
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let port = peer.local_addr().unwrap().port();
    let log = Log::default();
    let infos = Rc::new(RefCell::new(vec![]));
    let mut par = SockParams::new(SkType::Udp);
    par.saddr = ip("127.0.0.1");
    par.ttl = Some(7);
    par.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX;
    par.hooks = hooks(&log);
    let (l, i) = (log.clone(), infos.clone());
    par.hooks.rx = Some(Rc::new(move |_: &mut Core, _, data: &[u8], info: &RxInfo| {
        note(&l, String::from_utf8_lossy(data));
        i.borrow_mut().push(*info);
        0
    }));
    let s = core.sk_open(Owner::Core, par).unwrap();
    // Without `BIND`, the address is only given to every datagram sent.
    let own = core.sk_local_addr(s).1;
    let addr = ip("127.0.0.1");
    assert_eq!(core.sk_send_to(s, b"ping", addr, port), SkSend::Done);
    let mut buf = [0; 100];
    let (n, from) = peer.recv_from(&mut buf).unwrap();
    assert_eq!((&buf[..n], from.port()), (&b"ping"[..], own));
    // The destination is remembered.
    assert_eq!(core.sk_send(s, b"again"), SkSend::Done);
    assert_eq!(peer.recv(&mut buf).unwrap(), 5);

    // Every datagram is passed alone, whatever the hook returns; also an empty
    // one.
    for d in ["one", "two", ""] {
        peer.send_to(d.as_bytes(), ("127.0.0.1", own)).unwrap();
    }
    assert_eq!(wait_log(&mut core, &log, 3), ["one", "two", ""]);
    let info = infos.borrow()[0];
    assert_eq!((info.faddr, info.fport, info.laddr), (addr, port, addr));
    assert_eq!((info.lifindex, info.ttl > 0), (1, true));

    // Errors of a connected socket are reported.
    let mut par = SockParams::new(SkType::Udp);
    (par.daddr, par.dport) = (ip(UNUSED.0), UNUSED.1);
    par.flags = SkFlags::CONNECT;
    par.hooks = hooks(&log);
    let s = core.sk_open(Owner::Core, par).unwrap();
    core.sk_send(s, b"nobody");
    let e = wait_log(&mut core, &log, 1);
    assert_eq!(e, [format!("err {}", libc::ECONNREFUSED)]);
}

#[test]
fn udp_error_does_not_disable_the_socket() {
    let mut core = Core::new(vec![]);
    let log = Log::default();
    let mut par = SockParams::new(SkType::Udp);
    par.saddr = ip("127.0.0.1");
    par.hooks = hooks(&log);
    let s = core.sk_open(Owner::Core, par).unwrap();
    let (addr, own) = core.sk_local_addr(s);
    // Too long for UDP.
    assert_eq!(core.sk_send_to(s, &[0; 70000], addr, own), SkSend::Error);
    assert_eq!(wait_log(&mut core, &log, 1), [format!("err {}", libc::EMSGSIZE)]);
    assert_eq!(core.sk_send_to(s, b"works", addr, own), SkSend::Done);
    assert_eq!(wait_log(&mut core, &log, 1), ["rx works"]);
}

#[test]
fn magic_socket_uses_a_descriptor_of_the_caller() {
    let mut core = Core::new(vec![]);
    let own = UdpSocket::bind("127.0.0.1:0").unwrap();
    own.set_nonblocking(true).unwrap();
    let addr = own.local_addr().unwrap();
    let fd = own.as_raw_fd();
    let got = Rc::new(RefCell::new(0));
    let mut par = SockParams::new(SkType::Magic);
    par.fd = Some(fd);
    let g = got.clone();
    par.hooks.rx = Some(Rc::new(move |_: &mut Core, _, data: &[u8], _: &_| {
        assert!(data.is_empty());
        let mut buf = [0; 10];
        *g.borrow_mut() += own.recv(&mut buf).unwrap();
        0
    }));
    let s = core.sk_open(Owner::Core, par).unwrap();
    UdpSocket::bind("127.0.0.1:0").unwrap().send_to(b"12345", addr).unwrap();
    until(&mut core, |_| *got.borrow() == 5);
    core.sk_close(s);
    drop(core);
}

#[test]
fn slow_sockets_take_turns() {
    let mut core = Core::new(vec![]);
    let served = Rc::new(RefCell::new(vec![]));
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut ports = vec![];
    for i in 0..10 {
        let mut par = SockParams::new(SkType::Udp);
        par.saddr = ip("127.0.0.1");
        par.fast_rx = i == 9;
        let v = served.clone();
        par.hooks.rx = Some(Rc::new(move |_: &mut Core, _, d: &[u8], _: &_| {
            v.borrow_mut().push(i);
            d.len()
        }));
        let s = core.sk_open(Owner::Core, par).unwrap();
        ports.push(core.sk_local_addr(s).1);
    }
    for p in &ports {
        for _ in 0..6 {
            peer.send_to(b"x", ("127.0.0.1", *p)).unwrap();
        }
    }
    let mut step = || {
        core.run_once(Btime(0));
        std::mem::take(&mut *served.borrow_mut())
    };
    // The fast one is served first and more times, the others in circles.
    assert_eq!(step(), [9, 9, 9, 9, 0, 1, 2, 3]);
    assert_eq!(step(), [9, 9, 4, 5, 6, 7]);
    assert_eq!(step(), [8]);
    assert_eq!(step(), [0, 1, 2, 3]);
}

/// Closed sockets leave the list during the next wait, and others keep their order.
#[test]
fn list_of_sockets() {
    let mut core = Core::new(vec![]);
    let received = Rc::new(RefCell::new(vec![]));
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    let open = |core: &mut Core| {
        let mut par = SockParams::new(SkType::Udp);
        par.saddr = ip("127.0.0.1");
        let r = received.clone();
        par.hooks.rx = Some(Rc::new(move |_: &mut Core, id, _: &[u8], _: &_| {
            r.borrow_mut().push(id);
            1
        }));
        core.sk_open(Owner::Core, par).unwrap()
    };
    let mut ids: Vec<_> = (0..5).map(|_| open(&mut core)).collect();
    let listed = |core: &Core| core.sched.iter().map(|s| s.1).collect::<Vec<_>>();
    core.run_once(Btime(0));
    // The place of a closed socket is used by a new one, which is the last one in order.
    for i in [3, 0] {
        core.sk_close(ids.remove(i));
        core.sk_close(ids[1]);
        ids.remove(1);
        ids.push(open(&mut core));
        assert_eq!(listed(&core), ids);
    }
    core.run_once(Btime(0));
    assert_eq!(listed(&core), ids);
    for id in &ids {
        peer.send_to(b"x", ("127.0.0.1", core.sk_local_addr(*id).1)).unwrap();
    }
    until(&mut core, |_| received.borrow().len() == ids.len());
    assert_eq!(*received.borrow(), ids);
}

#[test]
fn hook_may_close_any_socket() {
    let mut core = Core::new(vec![]);
    let ids = Rc::new(RefCell::new(vec![]));
    let calls = Rc::new(RefCell::new(0));
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    for _ in 0..3 {
        let mut par = SockParams::new(SkType::Udp);
        par.saddr = ip("127.0.0.1");
        let (v, c) = (ids.clone(), calls.clone());
        par.hooks.rx = Some(Rc::new(move |core: &mut Core, _, _: &[u8], _: &_| {
            *c.borrow_mut() += 1;
            v.borrow().iter().for_each(|i| core.sk_close(*i));
            7
        }));
        let s = core.sk_open(Owner::Core, par).unwrap();
        peer.send_to(b"x", ("127.0.0.1", core.sk_local_addr(s).1)).unwrap();
        ids.borrow_mut().push(s);
    }
    until(&mut core, |core| core.socks.is_empty());
    assert_eq!(*calls.borrow(), 1);
    assert_eq!(core.sched.iter().count(), 0);
    assert_eq!(core.sk_send(ids.borrow()[0], b"x"), SkSend::Error);
    assert_eq!(core.sk_set_ttl(ids.borrow()[0], 1).unwrap_err().errno, libc::EBADF);
}

#[test]
fn dump() {
    let mut core = Core::new(vec![]);
    let (_, port, _) = listen(&mut core, "127.0.0.1", SockHooks::default());
    let out = Dump::text(|out| core.sk_dump_all(out));
    let line = out.lines().nth(1).unwrap();
    assert!(line.contains("(TCP<, ud=0x"), "{out}");
    assert!(line.ends_with("sa=127.0.0.1, sp=0, da=::, dp=0, tos=-1, ttl=-1, if=none)"), "{out} {port}");
}

bird_sys::netns_tests! {
/// Signatures need privileges.
fn tcp_md5() {
    bird_sys::testns::cmd("ip link set lo up");
    let mut core = Core::new(vec![]);
    let (server, client) = (Log::default(), Log::default());
    let (l, port, conns) = listen(&mut core, "127.0.0.1", hooks(&server));
    core.sk_set_md5(l, ip("127.0.0.1"), None, None, Some("secret")).unwrap();
    let open = |core: &mut Core, password: Option<&str>| {
        let mut par = SockParams::new(SkType::TcpActive);
        par.daddr = ip("127.0.0.1");
        par.dport = port;
        par.password = password.map(|p| p.into());
        par.hooks = hooks(&client);
        core.sk_open(Owner::Core, par).unwrap()
    };
    // Segments without a signature or with a wrong one are ignored.
    let bad = [open(&mut core, None), open(&mut core, Some("other"))];
    for _ in 0..20 {
        core.run_once(Btime::millis(10));
    }
    assert!(client.borrow().is_empty() && conns.borrow().is_empty());
    bad.into_iter().for_each(|s| core.sk_close(s));
    let c = open(&mut core, Some("secret"));
    assert_eq!(wait_log(&mut core, &client, 1), ["tx"]);
    core.sk_send(c, b"signed");
    assert_eq!(wait_log(&mut core, &server, 1), ["rx signed"]);

    // Removed for a prefix, then anybody may connect.
    core.sk_set_md5(l, ip("127.0.0.1"), None, None, None).unwrap();
    open(&mut core, None);
    assert_eq!(wait_log(&mut core, &client, 1), ["tx"]);
}

/// Multicast over a pair of interfaces, raw sockets of both families, binding to
/// an interface and options which need privileges.
fn raw_and_multicast() {
    use bird_sys::testns::cmd;
    cmd("ip link add va type veth peer name vb");
    // Both ends are in the same machine. Addresses have to be usable at once.
    for (name, value) in [
        ("ipv4/conf/vb/accept_local", "1"),
        ("ipv4/conf/vb/rp_filter", "0"),
        ("ipv4/conf/all/rp_filter", "0"),
        ("ipv6/conf/va/accept_dad", "0"),
        ("ipv6/conf/vb/accept_dad", "0"),
    ] {
        std::fs::write(format!("/proc/sys/net/{name}"), value).unwrap();
    }
    for l in ["va", "vb", "lo"] {
        cmd(&format!("ip link set {l} up"));
    }
    cmd("ip addr add 10.1.0.1/24 dev va");
    cmd("ip addr add 10.1.0.2/24 dev vb");
    let mut core = Core::new(vec![]);
    let faces = ["va", "vb"].map(|n| {
        let i = core.if_get_by_name(n);
        // The output begins with the index.
        let out = cmd(&format!("ip -o link show {n}"));
        i.index.set(out.split(':').next().unwrap().parse().unwrap());
        i
    });
    let ib = faces[1].index.get();
    let infos = Rc::new(RefCell::new(vec![]));
    let log = Log::default();
    for (proto, group) in [(89, "224.0.0.5"), (89, "ff02::5")] {
        let mut ids = vec![];
        for f in &faces {
            let mut par = SockParams::new(SkType::Ip);
            par.af = Some(Af::of(ip(group), ip(group)));
            par.dport = proto;
            par.iface = Some(f.clone());
            par.ttl = Some(1);
            par.tos = Some(0xc0);
            par.priority = Some(SK_PRIORITY_CONTROL);
            par.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX;
            par.hooks = hooks(&log);
            let (l, i) = (log.clone(), infos.clone());
            par.hooks.rx = Some(Rc::new(move |_: &mut Core, sk, data: &[u8], info: &RxInfo| {
                note(&l, format!("{sk:?} {}", String::from_utf8_lossy(data)));
                i.borrow_mut().push(*info);
                0
            }));
            let s = core.sk_open(Owner::Core, par).unwrap();
            core.sk_setup_multicast(s).unwrap();
            core.sk_join_group(s, ip(group)).unwrap();
            if group.contains(':') {
                core.sk_set_ipv6_checksum(s, 2).unwrap();
            }
            ids.push(s);
        }
        // Long enough for the checksum.
        let r = core.sk_send_to(ids[0], b"hello", ip(group), 0);
        idle(&mut core);
        assert_eq!(r, SkSend::Done, "{group} {log:?}");
        let got = wait_log(&mut core, &log, 1);
        assert_eq!(got.len(), 1, "{got:?}");
        assert!(got[0].starts_with(&format!("{:?} he", ids[1])), "{got:?}");
        let info = infos.borrow_mut().pop().unwrap();
        assert_eq!((info.laddr, info.lifindex, info.ttl), (ip(group), ib, 1));
        core.sk_leave_group(ids[1], ip(group)).unwrap();
        core.sk_send(ids[0], b"hello");
        idle(&mut core);
        assert!(log.borrow().is_empty(), "{log:?}");
        ids.into_iter().for_each(|s| core.sk_close(s));
    }
}

/// A packet with a header of its own goes to the chosen neighbor. That one looks at it because of the option
/// router alert, although it is for somebody else.
fn router_alert() {
    use bird_sys::testns::cmd;
    cmd("ip link add va type veth peer name vb");
    cmd("ip link add far type dummy");
    for name in ["ip_forward", "conf/vb/accept_local"] {
        std::fs::write(format!("/proc/sys/net/ipv4/{name}"), "1").unwrap();
    }
    for i in ["all", "vb"] {
        std::fs::write(format!("/proc/sys/net/ipv4/conf/{i}/rp_filter"), "0").unwrap();
    }
    for l in ["va", "vb", "far", "lo"] {
        cmd(&format!("ip link set {l} up"));
    }
    cmd("ip addr add 10.1.0.1/24 dev va");
    cmd("ip addr add 10.1.0.2/24 dev vb");
    cmd("ip route add 198.51.100.0/24 dev far");
    let mut core = Core::new(vec![]);
    let [va, vb] = ["va", "vb"].map(|n| {
        let i = core.if_get_by_name(n);
        i.index.set(cmd(&format!("ip -o link show {n}")).split(':').next().unwrap().parse().unwrap());
        i
    });
    let mut par = SockParams::new(SkType::Ip);
    (par.af, par.dport, par.iface) = (Some(Af::Ip4), 46, Some(vb.clone()));
    par.flags = SkFlags::LADDR_RX | SkFlags::TTL_RX | SkFlags::ROUTER_ALERT;
    let came = Rc::new(RefCell::new(vec![]));
    let list = came.clone();
    par.hooks.rx = Some(Rc::new(move |_: &mut Core, _, data: &[u8], info: &RxInfo| {
        list.borrow_mut().push((String::from_utf8_lossy(data).into_owned(), *info));
        0
    }));
    core.sk_open(Owner::Core, par).unwrap();
    let mut par = SockParams::new(SkType::Ip);
    (par.af, par.dport, par.iface) = (Some(Af::Ip4), 46, Some(va));
    par.flags = SkFlags::HDRINCL;
    let sk = core.sk_open(Owner::Core, par).unwrap();
    let mut packet = |option: [u8; 4], text: &[u8]| {
        let mut p = vec![0x46, 0, 0, 24 + text.len() as u8, 0, 0, 0, 0, 7, 46, 0, 0];
        p.extend([203, 0, 113, 1, 198, 51, 100, 9]);
        p.extend(option);
        p.extend(text);
        assert_eq!(core.sk_send_to(sk, &p, ip("10.1.0.2"), 0), SkSend::Done);
        idle(&mut core);
        came.take()
    };
    // No operations instead of the option: it is forwarded.
    assert_eq!(packet([1; 4], b"for others"), []);
    let [(text, info)] = &packet([148, 4, 0, 0], b"look")[..] else { panic!("nothing came") };
    assert_eq!(text, "look");
    let addresses = (info.faddr, info.laddr, info.lifindex, info.ttl);
    assert_eq!(addresses, (ip("203.0.113.1"), ip("198.51.100.9"), vb.index.get(), 7));
}
}
