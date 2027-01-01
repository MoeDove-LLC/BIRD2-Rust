//! The whole protocol: two routers inside of one process, each with its own
//! thread, connected by the loopback interface with common addresses.

use crate::packet::diag;
use crate::session::Session;
use crate::{Bfd, BFD};
use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdState, BfdStatus};
use bird_core::log::Level;
use bird_core::password::Password;
use bird_core::prelude::*;
use bird_core::sys::testns::cmd;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use std::cell::RefCell;
use std::time::{Duration, Instant};

const A: &str = "10.0.0.1";
const B: &str = "10.0.0.2";
/// Both routers listen on the same ports, so they have to differ in addresses.
const FAST: &str = "strict bind; interface \"lo\" { interval 50 ms; idle tx interval 50 ms; };";

fn prepare() {
    cmd("ip link set lo up");
    cmd("ip addr add 10.0.0.1/24 dev lo");
    cmd("ip addr add 10.0.0.2/24 dev lo");
}
fn router(addr: &str) -> Lab {
    let mut lab = Lab::new(&[&BFD, &STATIC]);
    lab.iface("lo", 1, &[&format!("{addr}/24")]);
    lab
}
fn bfd(opts: &str) -> String {
    format!("protocol bfd {{ {FAST} {opts} }}")
}
/// Two routers with a session configured on both sides.
fn pair(opts: &str) -> (Lab, Lab) {
    let (mut a, mut b) = (router(A), router(B));
    a.configure(&bfd(&format!("neighbor {B}; {opts}")));
    b.configure(&bfd(&format!("neighbor {A}; {opts}")));
    (a, b)
}
/// BFD workers use real sockets and run on other threads. Bound this
/// wait by wall time, independently of how often either main loop runs.
fn both(a: &mut Lab, b: &mut Lab, what: &str, cond: impl Fn(&Lab, &Lab) -> bool) {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(10) {
        if cond(a, b) {
            return;
        }
        a.wait(Btime::millis(5));
        b.wait(Btime::millis(5));
    }
    panic!("waiting for {what}: {} {}", a.cli("show bfd sessions"), b.cli("show bfd sessions"));
}
fn states(lab: &Lab) -> Vec<BfdState> {
    lab.core.bfd.requests.iter().map(|(_, r)| r.status.state).collect()
}
fn is_up(lab: &Lab) -> bool {
    let s = states(lab);
    !s.is_empty() && s.iter().all(|s| *s == BfdState::Up)
}
fn options(lab: &Lab) -> crate::session::Options {
    let p = lab.core.proto_ref::<Bfd>(lab.proto("bfd1").id).unwrap();
    p.groups.values().next().unwrap().params.session.clone()
}
/// State of the only session as seen by the thread of `bfd1`.
fn session(lab: &Lab) -> Session {
    let p = lab.core.proto_ref::<Bfd>(lab.proto("bfd1").id).unwrap();
    let n = *p.groups.keys().next().unwrap();
    p.thread.as_ref().unwrap().read(|e| e.view(n)).unwrap().session
}
type Seen = Rc<RefCell<Vec<(BfdState, u8, bool)>>>;

/// Request of a client which notes what it is told.
fn request(lab: &mut Lab, addr: &str, opts: BfdOptions) -> (BfdRequestId, Seen) {
    let iface = lab.core.if_find_by_name("lo");
    request_at(lab, addr, iface, opts)
}
fn request_at(lab: &mut Lab, addr: &str, iface: Option<Rc<Iface>>, opts: BfdOptions) -> (BfdRequestId, Seen) {
    request_in(lab, addr, iface, None, opts)
}
fn request_in(
    lab: &mut Lab,
    addr: &str,
    iface: Option<Rc<Iface>>,
    vrf: Option<Rc<Iface>>,
    opts: BfdOptions,
) -> (BfdRequestId, Seen) {
    let seen = Seen::default();
    let log = seen.clone();
    let id = lab.run(|core| {
        core.bfd_request(BfdRequest {
            owner: Owner::Core,
            addr: IpAddr::parse(addr).unwrap(),
            local: IpAddr::NONE,
            iface,
            vrf,
            opts,
            status: BfdStatus::default(),
            session: None,
            hook: Rc::new(move |_, s| log.borrow_mut().push((s.state, s.diag, s.down))),
        })
    });
    lab.settle();
    (id, seen)
}

bird_core::sys::netns_tests! {
    /// The threads keep a session up while the main thread does something else.
    fn busy_main_thread() {
        prepare();
        let (mut a, mut b) = pair("");
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
        let (_, seen) = request(&mut a, B, BfdOptions::default());
        // Six detection times.
        std::thread::sleep(Duration::from_millis(1500));
        a.wait(Btime::millis(50));
        b.wait(Btime::millis(50));
        assert!(is_up(&a) && is_up(&b));
        assert_eq!(*seen.borrow(), []);
        // Which would be noticed.
        cmd("ip addr del 10.0.0.2/24 dev lo");
        cmd("ip link set lo down");
        both(&mut a, &mut b, "failure", |a, _| states(a)[0] == BfdState::Down);
        assert_eq!(seen.borrow()[0], (BfdState::Down, diag::TIMEOUT, true));
    }

    /// A thread which got no time for longer than the detection time looks at waiting
    /// packets before it decides that the neighbor is lost.
    fn delayed_thread() {
        prepare();
        let (mut a, mut b) = (router(A), router(B));
        let patient = "strict bind; interface \"lo\" { interval 50 ms; idle tx interval 50 ms; multiplier 100; };";
        a.configure(&format!("protocol bfd {{ {patient} neighbor {B}; }}"));
        b.configure(&bfd(&format!("neighbor {A};")));
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
        let (_, seen) = request(&mut a, B, BfdOptions::default());
        for _ in 0..3 {
            let p = a.core.proto_ref::<Bfd>(a.proto("bfd1").id).unwrap();
            // Four detection times
            p.thread.as_ref().unwrap().read(|_| std::thread::sleep(Duration::from_secs(1)));
            a.wait(Btime::millis(100));
            assert_eq!(*seen.borrow(), []);
        }
    }

    /// Many routes to the same next hop share a session. Releasing them
    /// restores the options of the remaining request.
    fn many_requests_for_a_session() {
        prepare();
        let mut a = router(A);
        a.configure(&bfd("neighbor 10.0.0.2;"));
        let iface = a.core.if_find_by_name("lo");
        let ids: Vec<_> = a.run(|core| {
            let request = |_| core.bfd_request(BfdRequest {
                owner: Owner::Core,
                addr: IpAddr::parse(B).unwrap(),
                local: IpAddr::NONE,
                iface: iface.clone(),
                vrf: None,
                opts: BfdOptions { multiplier: Some(3), ..BfdOptions::default() },
                status: BfdStatus::default(),
                session: None,
                hook: Rc::new(|_, _| {}),
            });
            (0..50_000).map(request).collect()
        });
        a.settle();
        let groups = |lab: &Lab| {
            let p = lab.core.proto_ref::<Bfd>(lab.proto("bfd1").id).unwrap();
            p.groups.values().map(|g| g.requests.len()).collect::<Vec<_>>()
        };
        assert_eq!((groups(&a), options(&a).multiplier), (vec![50_001], 3));
        a.run(|core| ids.into_iter().for_each(|id| core.bfd_release(id)));
        a.settle();
        assert_eq!((groups(&a), options(&a).multiplier), (vec![1], 5));
    }

    /// The interface determines the VRF of a link, so protocols which do not say it use
    /// the same session as others.
    fn session_of_a_link_in_vrf() {
        prepare();
        cmd("ip link add red type vrf table 10");
        cmd("ip link add e0 type dummy");
        let mut a = router(A);
        a.configure("protocol bfd { }");
        a.iface("e0", 5, &["10.0.5.1/24"]);
        let [red, e0] = ["lo", "e0"].map(|n| a.core.if_find_by_name(n));
        request_in(&mut a, "10.0.5.2", e0.clone(), red.clone(), BfdOptions::default());
        request_in(&mut a, "10.0.5.2", e0, None, BfdOptions::default());
        // Multihop sessions are different.
        request_in(&mut a, "10.0.7.2", None, red, BfdOptions::default());
        request_in(&mut a, "10.0.7.2", None, None, BfdOptions::default());
        let p = a.core.proto_ref::<Bfd>(a.proto("bfd1").id).unwrap();
        let mut sizes: Vec<_> = p.groups.values().map(|g| g.requests.len()).collect();
        sizes.sort();
        assert_eq!(sizes, [1, 1, 2]);
    }

    fn static_route_with_bfd() {
        prepare();
        let (mut a, mut b) = (router(A), router(B));
        let route = "protocol static { ipv4; route 10.1.0.0/16 via 10.0.0.2 bfd; }";
        a.configure(&format!("{} {route}", bfd("")));
        assert_eq!(a.routes("master4"), Vec::<String>::new());
        let neighbor = bfd("neighbor 10.0.0.1;");
        b.configure(&neighbor);
        both(&mut a, &mut b, "route", |a, _| !a.routes("master4").is_empty());
        assert_eq!(a.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%lo [static1]"]);
        // The other side ends the session.
        b.configure("protocol bfd { strict bind; }");
        both(&mut a, &mut b, "removal", |a, _| a.routes("master4").is_empty());
        b.configure(&neighbor);
        both(&mut a, &mut b, "return", |a, _| !a.routes("master4").is_empty());
        // Another instance takes over.
        a.configure(&format!("protocol bfd other {{ {FAST} }} {route}"));
        both(&mut a, &mut b, "a new session", |a, b| is_up(b) && !a.routes("master4").is_empty());
        // The configuration is complete when the old instance is gone.
        a.run_until("end of the old instance", |core| core.protos.iter().count() == 2);
        // Without the option there is no session.
        a.configure(&format!("protocol bfd other {{ {FAST} }} {}", route.replace(" bfd;", ";")));
        assert_eq!((states(&a).len(), a.routes("master4").len()), (0, 1));
    }

    /// Requests move to another instance without looking like a failure.
    fn moved_request() {
        prepare();
        let (mut a, mut b) = (router(A), router(B));
        a.configure(&format!("protocol bfd one {{ {FAST} }} protocol bfd two {{ {FAST} }}"));
        b.configure(&bfd("neighbor 10.0.0.1;"));
        let (id, seen) = request(&mut a, B, BfdOptions::default());
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
        let first = a.core.bfd.requests[id].session.unwrap().0;
        assert_eq!(first, a.proto("one").id);
        let (_, seen_by_b) = request(&mut b, A, BfdOptions::default());
        seen.borrow_mut().clear();
        a.command("disable one");
        assert_eq!(a.core.bfd.requests[id].session.unwrap().0, a.proto("two").id);
        assert_eq!(seen.borrow()[0], (BfdState::Down, 0, false));
        both(&mut a, &mut b, "handover", |a, b| {
            a.proto("one").state == PState::Down && is_up(a) && is_up(b)
        });
        // Observe two detection intervals. Packets about the end of the
        // old session must not bring the new one down.
        let start = Instant::now();
        both(&mut a, &mut b, "stable new session", |a, b| {
            start.elapsed() >= Duration::from_millis(500) && is_up(a) && is_up(b)
        });
        for list in [&seen, &seen_by_b] {
            let list = list.borrow();
            assert!(list.iter().filter(|s| s.0 == BfdState::Down).count() == 1 && list.iter().all(|s| !s.2), "{list:?}");
        }
        // Nobody else is left.
        seen.borrow_mut().clear();
        a.command("disable two");
        assert!(a.core.bfd.requests[id].session.is_none());
        assert!(seen.borrow().iter().all(|s| !s.2), "{seen:?}");
        a.command("enable one");
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
    }

    /// Down, Init and Up have to be seen even when they last for a microsecond.
    fn every_change_is_reported() {
        prepare();
        let (mut a, mut b) = (router(A), router(B));
        a.configure(&bfd(""));
        let (_, seen) = request(&mut a, B, BfdOptions::default());
        b.configure(&bfd("neighbor 10.0.0.1;"));
        // The main loop of A does not run meanwhile, only its thread. B is up
        // before A, which has to hear about it.
        b.run_until("session of both", |core| {
            session(&a).loc_state == BfdState::Up
                && core.bfd.requests.iter().all(|(_, r)| r.status.state == BfdState::Up)
        });
        assert_eq!(*seen.borrow(), []);
        b.command("disable bfd1");
        b.run_until("shutdown", |core| core.protos.iter().all(|(_, p)| p.state == PState::Down));
        a.run_until("neighbor shutdown", |_| {
            let changes = seen.borrow();
            changes.iter().any(|s| s.0 == BfdState::Up)
                && changes.last().is_some_and(|s| s.0 == BfdState::Down)
        });
        let states: Vec<_> = seen.borrow().iter().map(|s| s.0).collect();
        assert!(states.ends_with(&[BfdState::Init, BfdState::Up, BfdState::Down]), "{states:?}");
        // The neighbor said why, so this is not a failure of the path.
        assert_eq!(seen.borrow().last().unwrap(), &(BfdState::Down, diag::NEIGHBOR_DOWN, false));
    }

    fn options_of_requests() {
        prepare();
        let mut a = router(A);
        a.configure("protocol bfd { interface \"lo\" { interval 50 ms; multiplier 4; passive; };
            multihop 10.5.0.0/16 { interval 300 ms; }; multihop { interval 400 ms; }; }");
        let ms = |x| Some(Btime::millis(x));
        let (one, _) = request(&mut a, B, BfdOptions::default());
        let o = options(&a);
        assert_eq!((o.min_rx_int, o.min_tx_int, o.idle_tx_int), (50_000, 50_000, 1_000_000));
        assert_eq!((o.multiplier, o.passive), (4, true));
        // The fastest request wins, but it does not have to be faster than the
        // configuration of the interface, which is only a default.
        let opts = BfdOptions { min_rx_int: ms(200), multiplier: Some(3), passive: Some(false), ..BfdOptions::default() };
        let (two, _) = request(&mut a, B, opts.clone());
        let o = options(&a);
        assert_eq!((o.min_rx_int, o.min_tx_int, o.multiplier, o.passive), (50_000, 50_000, 3, false));
        a.run(|core| core.bfd_release(one));
        a.settle();
        let o = options(&a);
        assert_eq!((o.min_rx_int, o.min_tx_int, o.multiplier), (200_000, 50_000, 3));
        a.run(|core| core.bfd_update_request(two, BfdOptions { min_tx_int: ms(70), ..opts }));
        a.settle();
        assert_eq!(options(&a).min_tx_int, 70_000);
        a.run(|core| core.bfd_release(two));
        a.settle();
        assert_eq!(a.core.proto_ref::<Bfd>(a.proto("bfd1").id).unwrap().groups.len(), 0);

        for (addr, interval) in [("10.5.1.1", 300_000), ("10.6.1.1", 400_000)] {
            let (id, _) = request_at(&mut a, addr, None, BfdOptions::default());
            assert_eq!(options(&a).min_rx_int, interval);
            a.run(|core| core.bfd_release(id));
            a.settle();
        }
    }

    fn authentication_of_requests() {
        prepare();
        let mut a = router(A);
        let block = |s: &str| format!("protocol bfd {{ strict bind; interface \"lo\" {{ {s} }}; }}");
        a.configure(&block("authentication keyed md5; password \"iface\";"));
        let keys = |s: &str| {
            let key = Password { key: s.as_bytes().into(), id: 1, alg: None, accept_from: Btime::ZERO,
                accept_to: Btime::ZERO, generate_from: Btime::ZERO, generate_to: Btime::ZERO };
            Some(Rc::new(vec![key]))
        };
        let used = |lab: &Lab| {
            let o = options(lab);
            (o.auth_type as u8, o.passwords.first().map(|p| String::from_utf8(p.key.to_vec()).unwrap()))
        };
        let (plain, _) = request(&mut a, B, BfdOptions::default());
        assert_eq!(used(&a), (2, Some("iface".into())));
        // An explicit choice of a request has priority over the interface.
        let sha = BfdOptions { auth_type: Some(4), passwords: keys("one"), ..BfdOptions::default() };
        let (one, _) = request(&mut a, B, sha);
        assert_eq!(used(&a), (4, Some("one".into())));
        assert_eq!(a.log_level(Level::Warn), Vec::<String>::new());
        let none = BfdOptions { auth_type: Some(0), ..BfdOptions::default() };
        let (_, _) = request(&mut a, B, none);
        assert_eq!(used(&a).0, 4);
        let conflict = "bfd1: Protocols request different authentication for session to 10.0.0.2";
        assert_eq!(a.log_level(Level::Warn), [conflict]);
        // The session does not keep keys of a request which is gone.
        a.run(|core| core.bfd_release(one));
        a.settle();
        assert_eq!(used(&a).0, 0);
        a.configure(&block("authentication keyed md5; password \"new\";"));
        assert_eq!(used(&a).0, 0);
        let last = a.core.bfd.requests.iter().map(|(i, _)| i).find(|i| *i != plain).unwrap();
        a.run(|core| core.bfd_release(last));
        a.settle();
        assert_eq!(used(&a), (2, Some("new".into())));
    }

    /// Sessions survive changes of anything but the address.
    fn reconfiguration() {
        prepare();
        let (mut a, mut b) = pair("");
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
        let (_, seen) = request(&mut a, B, BfdOptions::default());
        let changed = "protocol bfd { strict bind; accept direct; zero udp6 checksum rx;
            interface \"lo\" { min rx interval 40 ms; min tx interval 70 ms; multiplier 7;
            ttl security tx only; tx class 0xa0; demand; }; neighbor 10.0.0.2; }";
        a.configure(changed);
        assert_eq!(options(&a).min_rx_int, 40_000);
        both(&mut a, &mut b, "parameters", |a, b| {
            let (a, b) = (session(a), session(b));
            // Both changes are used only after the neighbor has confirmed them. B
            // does not send packets as A does not want them.
            a.tx_interval() == Btime::millis(70) && a.req_min_rx_int == 40_000 && b.rem_min_rx_int == 40_000 && b.tx_interval() == Btime::ZERO
        });
        let details = b.cli("show bfd sessions all");
        assert!(details.contains("Demand mode:        Yes"), "{details}");
        assert_eq!(*seen.borrow(), []);
        assert_eq!(a.log_level(Level::Err), Vec::<String>::new());

        // Requests which are not accepted any more wait for another instance.
        a.configure("protocol bfd { strict bind; accept multihop; }");
        assert_eq!(states(&a), [BfdState::AdminDown]);
        assert_eq!(seen.borrow().iter().filter(|s| s.2).count(), 0);
        a.configure(changed);
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
    }

    fn neighbors() {
        prepare();
        let mut a = router(A);
        a.configure(&bfd("neighbor 10.0.0.2; neighbor 10.0.0.3%lo; neighbor 10.1.1.1; neighbor 10.0.0.2 local 10.0.0.1;
            neighbor 10.2.2.2 local 10.0.0.1 multihop; neighbor 127.0.0.1; debug { events };"));
        let log = a.log();
        assert!(log.contains(&"bfd1: Waiting for 10.1.1.1 to become my neighbor".to_string()), "{log:?}");
        assert!(log.contains(&"bfd1: Duplicate neighbor 10.0.0.2".to_string()), "{log:?}");
        let list = |lab: &mut Lab| {
            let out = lab.cli("show bfd sessions");
            out.lines().skip(2).filter(|l| l.starts_with(' ')).map(|l| l.split_whitespace().take(3).collect::<Vec<_>>().join(" ")).collect::<Vec<_>>()
        };
        assert_eq!(list(&mut a), ["10.0.0.2 lo Down", "10.0.0.3 lo Down", "10.2.2.2 --- Down"]);
        a.iface("lo", 1, &["10.0.0.1/24", "10.1.1.2/24"]);
        assert_eq!(list(&mut a), ["10.0.0.2 lo Down", "10.0.0.3 lo Down", "10.1.1.1 lo Down", "10.2.2.2 --- Down"]);
        a.iface_flags("lo", 1, IfFlags::MULTICAST, &["10.0.0.1/24", "10.1.1.2/24"]);
        assert_eq!(list(&mut a), ["10.2.2.2 --- Down"]);
        a.iface("lo", 1, &["10.0.0.1/24"]);
        assert_eq!(list(&mut a), ["10.0.0.2 lo Down", "10.0.0.3 lo Down", "10.2.2.2 --- Down"]);
        a.configure(&bfd("neighbor 10.0.0.3%lo; neighbor 10.0.0.4;"));
        assert_eq!(list(&mut a), ["10.0.0.3 lo Down", "10.0.0.4 lo Down"]);
        a.command("disable bfd1");
        assert_eq!(a.core.bfd.requests.len(), 0);
        assert_eq!(a.cli("show bfd sessions bfd1"), "1020-bfd1: is not up\n0000 \n");
    }

    /// The error stays visible until it is gone.
    fn socket_errors() {
        prepare();
        let mut a = router(A);
        a.iface("lo", 1, &["10.7.7.1/24"]);
        a.configure("protocol bfd { neighbor 10.7.7.2; }");
        assert_eq!(a.log_level(Level::Err), ["bfd1: Socket error: bind: Cannot assign requested address"]);
        let out = a.cli("show bfd sessions all");
        assert!(out.contains("  Socket error:         bind: Cannot assign requested address\n"), "{out}");
        cmd("ip addr add 10.7.7.1/24 dev lo");
        // The kernel tells about the address.
        a.iface("lo", 1, &["10.7.7.1/24", "10.8.8.1/24"]);
        assert!(!a.cli("show bfd sessions all").contains("Socket error"));

        // Another program uses the port.
        a.configure("protocol static { ipv4; }");
        let other = std::net::UdpSocket::bind("0.0.0.0:3784").unwrap();
        a.configure("protocol bfd two { accept ipv4 direct; }");
        assert!(a.cli("show protocols all two").contains("Socket error:"), "{}", a.cli("show protocols all two"));
        drop(other);
        a.run_until("free port", |core| {
            core.protos.iter().all(|(id, _)| {
                core.proto_ref::<Bfd>(id).unwrap().thread.as_ref().unwrap().read(|e| e.socket_errors().is_empty())
            })
        });
    }

    fn dampening() {
        prepare();
        // Two failures within 4 s are enough, and there are almost 2 s to look at
        // the suppressed session.
        let block = "dampening { half life 4 s; reuse 1400; suppress 1500; max suppress time 4 s; };";
        let conf = |opts: &str| format!("protocol bfd {{ strict bind; debug {{ events }};
            interface \"lo\" {{ interval 20 ms; idle tx interval 20 ms; {opts} }}; neighbor 10.0.0.2; }}");
        let (mut a, mut b) = (router(A), router(B));
        a.configure(&conf(block));
        let (_, seen) = request(&mut a, B, BfdOptions::default());
        let neighbor = bfd("neighbor 10.0.0.1;");
        b.configure(&neighbor);
        both(&mut a, &mut b, "session", |a, b| is_up(a) && is_up(b));
        for _ in 0..2 {
            cmd("ip link set lo down");
            both(&mut a, &mut b, "failure", |a, b| !is_up(a) && !is_up(b));
            cmd("ip link set lo up");
            both(&mut a, &mut b, "return", |a, b| {
                session(a).loc_state == BfdState::Up && session(b).loc_state == BfdState::Up
            });
        }
        let out = a.cli("show bfd sessions all");
        assert!(out.contains("Session state:        Up") && out.contains("suppressed for "), "{out}");
        assert!(!is_up(&a));
        let ups = |seen: &Seen| seen.borrow().iter().filter(|s| s.0 == BfdState::Up).count();
        assert_eq!(ups(&seen), 2);
        both(&mut a, &mut b, "release", |a, _| is_up(a));
        assert_eq!(ups(&seen), 3);
        let log = a.log_level(Level::Trace);
        let texts: Vec<_> = log.iter().filter(|l| l.contains("suppressed") || l.contains("released")).collect();
        assert_eq!(texts, ["bfd1: Session to 10.0.0.2 suppressed", "bfd1: Session to 10.0.0.2 released"]);
    }
}

#[test]
fn templates() {
    let mut lab = Lab::new(&[&BFD]);
    lab.configure(
        "template bfd t { disabled; interface \"eth*\" { interval 1 s; }; interface \"dummy*\" { interval 3 s; };
           multihop 10.0.0.0/8 { interval 4 s; }; multihop { interval 5 s; }; neighbor 1.2.3.4; }
         protocol bfd from t { interface \"eth0\" { interval 2 s; }; multihop 10.1.0.0/16 { interval 6 s; };
           neighbor 1.2.3.5; }",
    );
    let eth0 = lab.iface("eth0", 1, &[]);
    let eth1 = lab.iface("eth1", 2, &[]);
    let dummy = lab.iface("dummy1", 3, &[]);
    let other = lab.iface("x", 4, &[]);
    let cf = lab.proto("bfd1").cf.clone();
    let cf = cf.spec::<crate::BfdConfig>();
    let find = |addr: &str, i: Option<&Iface>| cf.find(IpAddr::parse(addr).unwrap(), i).session.min_rx_int;
    let direct = [&eth0, &eth1, &dummy, &other].map(|i| find("1.1.1.1", Some(i)));
    assert_eq!(direct, [2_000_000, 1_000_000, 3_000_000, 10_000]);
    assert_eq!(
        ["10.1.1.1", "10.2.2.2", "11.1.1.1"].map(|a| find(a, None)),
        [6_000_000, 4_000_000, 5_000_000]
    );
    let neighbors: Vec<_> = cf.neighbors.iter().map(|n| n.addr.to_string()).collect();
    assert_eq!(neighbors, ["1.2.3.5", "1.2.3.4"]);
}

/// Without the check of received packets, ours are still sent with TTL 255 (RFC 5881 5). Those
/// of multihop sessions have the TTL of the system.
#[test]
fn ttl_without_security() {
    let mut lab = Lab::new(&[&BFD]);
    lab.configure(
        "protocol bfd { interface \"eth0\" { ttl security off; }; multihop { ttl security hops 3; ttl security off; }; }",
    );
    let eth0 = lab.iface("eth0", 1, &[]);
    let cf = lab.proto("bfd1").cf.clone();
    let ttl = |i: Option<&Iface>| {
        let c = cf.spec::<crate::BfdConfig>().find(IpAddr::parse("1.1.1.1").unwrap(), i);
        (c.tx.ttl, c.min_ttl)
    };
    assert_eq!((ttl(Some(&eth0)), ttl(None)), ((Some(255), 0), (None, 0)));
}
