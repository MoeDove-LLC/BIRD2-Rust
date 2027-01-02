//! Protocol `kernel` with a real kernel table. The daemon hears about interfaces from the
//! test and not from the kernel, so that both may differ for a while, as they do when the
//! daemon is faster.

use bird_core::conf::Reconfig;
use bird_core::prelude::*;
use bird_core::sys::netlink::route::RTPROT_BIRD;
use bird_core::sys::netlink::{Event, EventSocket, Events};
use bird_core::sys::testns::cmd;
use bird_proto_kernel::KERNEL;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, DUMMY};

const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTIACCESS);
const DOWN: IfFlags = IfFlags::MULTIACCESS;

/// Dummy interfaces `d0` and `d1`, which the daemon knows by their numbers.
struct Setup {
    lab: Lab,
    index: [u32; 2],
}

impl Setup {
    fn new() -> Setup {
        let index = [0, 1].map(|i| {
            cmd(&format!("ip link add d{i} type dummy"));
            // Notifications about link-local addresses would cause scans, too.
            cmd(&format!("ip link set d{i} addrgenmode none"));
            cmd(&format!("ip link set d{i} up"));
            cmd(&format!("ip addr add 10.0.{i}.1/24 dev d{i}"));
            cmd(&format!("ip addr add 2001:db8:{i}::1/64 dev d{i} nodad"));
            let line = cmd(&format!("ip -o link show d{i}"));
            line.split(':').next().unwrap().parse().unwrap()
        });
        let mut s = Setup { lab: Lab::new(&[&KERNEL, &STATIC]), index };
        s.show(0, UP);
        s.show(1, UP);
        s.lab.configure(
            "protocol kernel k { learn; scan time 1000; ipv4; debug { events }; }
             protocol kernel k6 { learn; scan time 1000; ipv6; }",
        );
        s
    }
    /// The daemon hears about the state of an interface.
    fn show(&mut self, i: usize, flags: IfFlags) {
        self.lab.iface_flags(&format!("d{i}"), self.index[i], flags, &[&format!("10.0.{i}.1/24"), &format!("2001:db8:{i}::1/64")]);
    }
    fn scans(&mut self) -> usize {
        self.lab.log().iter().filter(|l| l.contains("Scanning")).count()
    }
    fn expect(&mut self, want: &[&str]) {
        let want: Vec<String> = want.iter().map(|w| format!("10.5.0.0/16 unicast {w} [k]")).collect();
        self.expect_table("master4", &want);
    }
    fn expect_table(&mut self, table: &str, want: &[String]) {
        for _ in 0..600 {
            if self.lab.routes(table) == want {
                return;
            }
            self.lab.wait(Btime::millis(10));
        }
        panic!("{want:?} {:?}", self.lab.routes(table));
    }
    /// Change a route of a static protocol without a new configuration.
    fn change(&mut self, proto: &str, n: &str, change: impl FnOnce(&mut Rta)) {
        let (ch, n) = (self.lab.proto(proto).channels[0], net(n));
        self.lab.run(|core| {
            let routes = core.tables[core.channels[ch].table].fib.find(&n).unwrap().routes.clone();
            let r = routes.iter().find(|r| r.sender_proto(core) == core.channels[ch].proto).unwrap();
            let mut a = (*r.attrs).clone();
            change(&mut a);
            core.rte_update(ch, &n, Some(Rte::new(a, &r.src)), &r.src);
        });
        self.lab.settle();
    }
}

/// The recovery of the daemon waits for this protocol, which never finds its neighbors.
static LONELY: ProtoClass = ProtoClass {
    name: "Lonely",
    template: "lonely",
    start_keywords: &["lonely"],
    init: |core, id, cf| {
        cf.channels.iter().for_each(|c| _ = core.proto_add_channel(id, c));
        Box::new(Lonely { id })
    },
    ..DUMMY
};
struct Lonely {
    id: ProtoId,
}
impl Proto for Lonely {
    proto_common!();
    fn start(&mut self, core: &mut Core) -> PState {
        core.channel_graceful_restart_lock(core.protos[self.id].channels[0]);
        PState::Up
    }
}

fn net(n: &str) -> NetAddr {
    let (px, len) = n.split_once('/').unwrap();
    NetAddr::from_ipa(IpAddr::parse(px).unwrap(), len.parse().unwrap())
}

/// Listener to changes of routes of BIRD in the kernel.
struct Monitor(EventSocket);
impl Monitor {
    fn new() -> Monitor {
        let sock = EventSocket::open().unwrap();
        for group in [libc::RTNLGRP_IPV4_ROUTE, libc::RTNLGRP_IPV6_ROUTE] {
            sock.join(group).unwrap();
        }
        Monitor(sock)
    }
    /// Changes since the last call: `+` for an added route or a new version of it, `-` for a removed
    /// one.
    fn changes(&mut self) -> Vec<String> {
        let mut list = vec![];
        while let Events::Msgs(mut msgs) = self.0.receive() {
            for m in &mut msgs {
                match Event::parse(&m) {
                    Ok(Some(Event::Route { new, route })) if route.protocol == RTPROT_BIRD => {
                        list.push(format!("{}{}", if new { '+' } else { '-' }, route.net));
                    }
                    _ => {}
                }
            }
        }
        list
    }
}

bird_core::sys::netns_tests! {
    /// During the recovery, the kernel goes on with routes of the previous daemon. Without any, as after a start of the
    /// computer, new ones are installed at once: otherwise BGP could not reach its neighbors over an IGP, and the
    /// recovery would wait for that.
    fn recovery_without_old_routes() {
        let index = Setup::new().index;
        for has_old in [true, false] {
            if has_old {
                cmd("ip route add 10.7.0.0/16 via 10.0.0.9 proto bird metric 32");
            }
            let mut l = Lab::new(&[&KERNEL, &STATIC, &LONELY]);
            l.core.params.graceful_recovery = true;
            l.iface_flags("d0", index[0], UP, &["10.0.0.1/24"]);
            l.configure(
                "protocol kernel k { graceful restart; scan time 1; ipv4 { export all; }; }
                 protocol lonely { ipv4; } protocol static { ipv4; route 10.5.0.0/16 via 10.0.0.2; }",
            );
            l.wait(Btime::millis(2500));
            assert!(l.cli("show status").contains("Graceful restart recovery in progress"));
            let routes = cmd("ip route show proto bird");
            let list: Vec<_> = routes.lines().filter_map(|r| r.split(' ').next()).collect();
            assert_eq!(list, [if has_old { "10.7.0.0/16" } else { "10.5.0.0/16" }], "{routes}");
            cmd("ip route flush proto bird");
        }
    }

    /// Each table counts alone, and routes of other programs and those with another metric are not old ones.
    fn recovery_with_old_routes_in_some_tables() {
        let index = Setup::new().index;
        let tables = ["ip route show", "ip route show table 100", "ip -6 route show"];
        let nets = ["10.5.0.0/16", "10.5.0.0/16", "2001:db8:5::/48"];
        let bird = "proto bird metric 32";
        for (old, waiting) in [
            (format!("ip route add 10.7.0.0/16 via 10.0.0.9 {bird}"), Some(0)),
            (format!("ip route add 10.7.0.0/16 via 10.0.0.9 {bird} table 100"), Some(1)),
            (format!("ip -6 route add 2001:db8:7::/48 dev d0 {bird}"), Some(2)),
            ("ip route add 10.7.0.0/16 via 10.0.0.9 proto static metric 32".into(), None),
            ("ip route add 10.7.0.0/16 via 10.0.0.9 proto bird metric 99".into(), None),
        ] {
            cmd(&old);
            let mut l = Lab::new(&[&KERNEL, &STATIC, &LONELY]);
            l.core.params.graceful_recovery = true;
            l.core.params.is_new_start = true;
            l.iface_flags("d0", index[0], UP, &["10.0.0.1/24", "2001:db8::1/64"]);
            l.configure(
                "ipv4 table t; protocol lonely { ipv4; }
                 protocol kernel k4 { graceful restart; learn; ipv4 { export all; }; }
                 protocol kernel k6 { graceful restart; ipv6 { export all; }; }
                 protocol kernel k100 { graceful restart; kernel table 100; ipv4 { table t; export all; }; }
                 protocol static s4 { ipv4; route 10.5.0.0/16 via 10.0.0.2; }
                 protocol static t4 { ipv4 { table t; }; route 10.5.0.0/16 via 10.0.0.2; }
                 protocol static s6 { ipv6; route 2001:db8:5::/48 blackhole; }",
            );
            let has = || [0, 1, 2].map(|i| !cmd(&format!("{} {}", tables[i], nets[i])).is_empty());
            l.wait(Btime::millis(2500));
            assert_eq!(has(), [0, 1, 2].map(|i| waiting != Some(i)), "{old}");
            assert_eq!(l.core.graceful_restart_has_kept(), waiting.is_some(), "{old}");
            // Later, there may just be no routes to install.
            l.core.params.is_new_start = false;
            assert!(l.core.graceful_restart_has_kept());
            l.command("disable lonely1");
            l.wait(Btime::millis(2500));
            assert_eq!(has(), [true; 3], "{old}");
            if waiting.is_some() {
                assert!(tables.iter().all(|t| !cmd(&format!("{t} proto bird")).contains(":7::/48")), "{old}");
                assert!(tables.iter().all(|t| !cmd(&format!("{t} proto bird")).contains("10.7.0.0")), "{old}");
            }
            tables.iter().for_each(|t| _ = cmd(&t.replace("show", "flush proto bird")));
            cmd("ip route flush proto static");
        }
    }

    /// The first scan after the end of an interface may be faster than the kernel, which
    /// does not tell when it removes the routes.
    fn late_removal_of_routes() {
        let mut s = Setup::new();
        cmd("ip route add 10.5.0.0/16 dev d0 proto static");
        s.expect(&["%d0"]);
        s.scans();
        s.show(0, DOWN);
        s.lab.wait(Btime::millis(300));
        assert_eq!(s.scans(), 1);
        s.expect(&["%d0"]);
        cmd("ip link set d0 down");
        s.expect(&[]);
        // There is nothing to wait for any more.
        s.scans();
        s.lab.wait(Btime::millis(2500));
        assert_eq!(s.scans(), 0);
    }

    /// The kernel does not tell that a next hop is usable again.
    fn next_hop_is_usable_again() {
        let mut s = Setup::new();
        cmd("ip route add 10.5.0.0/16 proto static nexthop via 10.0.0.2 nexthop via 10.0.1.2");
        s.expect(&["10.0.0.2%d0 10.0.1.2%d1"]);
        cmd("ip link set d1 down");
        s.show(1, DOWN);
        s.expect(&["10.0.0.2%d0"]);
        cmd("ip link set d1 up");
        s.show(1, UP);
        s.expect(&["10.0.0.2%d0 10.0.1.2%d1"]);
    }

    /// The kernel replaces the first IPv6 route of the same kind, which need not be the first
    /// one of those with the same metric.
    fn replaced_route_of_several() {
        let mut s = Setup::new();
        let change = |what: &str| cmd(&format!("ip -6 route {what} metric 5 proto static"));
        let route = |to: &str| [format!("3000::/16 unicast {to} [k6]")];
        change("add 3000::/16 dev d0");
        change("append 3000::/16 via 2001:db8:1::2");
        s.expect_table("master6", &route("%d0"));
        change("replace 3000::/16 via 2001:db8:1::3");
        s.lab.wait(Btime::millis(1500));
        s.expect_table("master6", &route("%d0"));
        change("del 3000::/16 dev d0");
        s.expect_table("master6", &route("2001:db8:1::3%d1"));
    }

    /// Every notification goes to the protocol of its table, whatever happens to others.
    fn notifications_of_tables() {
        let mut s = Setup::new();
        let config = |second: &str| {
            format!(
                "ipv4 table t2; ipv6 table t3;
                 protocol kernel k {{ learn; scan time 1000; ipv4; }}
                 protocol kernel k3 {{ learn; scan time 1000; kernel table 1000; ipv6 {{ table t3; }}; }}
                 {second}"
            )
        };
        let second = |name: &str| format!("protocol kernel {name} {{ learn; scan time 1000; kernel table 1000; ipv4 {{ table t2; }}; }}");
        s.lab.configure(&config(&second("k2")));
        // Scans at the start are over.
        s.lab.wait(Btime::millis(1300));
        let route = |net: &str, proto: &str| format!("{net} unicast %d0 [{proto}]");
        for table in [254, 1000, 2000] {
            cmd(&format!("ip route add 10.5.0.0/16 dev d0 proto static table {table}"));
        }
        cmd("ip -6 route add 3000::/16 dev d0 proto static table 1000");
        s.expect_table("t2", &[route("10.5.0.0/16", "k2")]);
        s.expect_table("t3", &[route("3000::/16", "k3")]);
        s.expect_table("master4", &[route("10.5.0.0/16", "k")]);
        cmd("ip route del 10.5.0.0/16 table 1000");
        cmd("ip route del 10.5.0.0/16 table 2000");
        s.expect_table("t2", &[]);
        s.expect_table("master4", &[route("10.5.0.0/16", "k")]);

        s.lab.cli("disable k2");
        cmd("ip route add 10.6.0.0/16 dev d0 proto static table 1000");
        cmd("ip route add 10.7.0.0/16 dev d0 proto static");
        s.expect_table("master4", &[route("10.5.0.0/16", "k"), route("10.7.0.0/16", "k")]);
        s.expect_table("t2", &[]);
        // Another protocol takes over the table.
        s.lab.configure(&config(&second("other")));
        s.expect_table("t2", &[route("10.6.0.0/16", "other")]);
        cmd("ip route add 10.8.0.0/16 dev d0 proto static table 1000");
        s.expect_table("t2", &[route("10.6.0.0/16", "other"), route("10.8.0.0/16", "other")]);
    }

    /// The largest size of all protocols is used, also after a change of any of them.
    fn size_of_receive_buffer() {
        let mut s = Setup::new();
        let mut change = |k: u32, k6: u32| {
            s.lab.log();
            s.lab.configure(&format!(
                "protocol kernel k {{ learn; netlink rx buffer {k}; ipv4; }}
                 protocol kernel k6 {{ learn; netlink rx buffer {k6}; ipv6; }}"
            ));
            let changes = s.lab.log().into_iter().filter(|l| l.contains("Changing netlink rx buffer")).collect::<Vec<_>>();
            changes.iter().map(|l| l.rsplit(' ').next().unwrap().trim().parse().unwrap()).collect::<Vec<u32>>()
        };
        assert_eq!(change(300_000, 0), [300_000]);
        assert_eq!(change(300_000, 1000), []);
        assert_eq!(change(300_000, 400_000), [400_000]);
        assert_eq!(change(500_000, 400_000), [500_000]);
        assert_eq!(change(0, 0), []);
    }

    /// Only the last scan tells which routes are missing.
    fn missing_routes_are_installed_again() {
        let mut s = Setup::new();
        s.lab.configure(
            "protocol kernel k { scan time 1; ipv4 { export all; }; }
             protocol static st { ipv4; route 10.6.0.0/16 via 10.0.0.2; route 10.7.0.0/16 blackhole; route 10.8.0.0/16 via 10.0.1.2; }",
        );
        let mut expect = |want: usize| {
            for _ in 0..400 {
                if cmd("ip route show proto bird").lines().count() == want {
                    return;
                }
                s.lab.wait(Btime::millis(10));
            }
            panic!("{}", cmd("ip route show"));
        };
        expect(3);
        for net in ["10.6.0.0/16", "blackhole 10.7.0.0/16", "10.8.0.0/16", "10.8.0.0/16"] {
            cmd(&format!("ip route del {net} metric 32"));
            assert_eq!(cmd("ip route show proto bird").lines().count(), 2);
            expect(3);
        }
    }

    /// Somebody else who changes routes of the daemon is heard, also without periodic scans. Its own
    /// changes cause nothing.
    fn routes_changed_by_others() {
        let mut s = Setup::new();
        s.lab.configure(
            "protocol kernel k { scan time 0; ipv4 { export all; }; debug { events }; }
             protocol kernel k6 { scan time 0; ipv6 { export all; }; }
             protocol static st { ipv4; route 10.6.0.0/16 via 10.0.0.2; route 10.7.0.0/16 blackhole; }
             protocol static st6 { ipv6; route 3000::/16 via 2001:db8:0::2; }",
        );
        s.lab.wait(Btime::millis(1300));
        s.scans();
        for igp_metric in 1..5 {
            s.change("st", "10.6.0.0/16", |a| (a.nh[0].gw, a.igp_metric) = (IpAddr::parse(&format!("10.0.0.{}", 6 - igp_metric)).unwrap(), igp_metric));
        }
        // Another daemon with a metric of its own
        cmd("ip route add 10.8.0.0/16 dev d0 proto bird metric 64");
        s.lab.wait(Btime::millis(1300));
        assert_eq!(s.scans(), 0);

        let shown = || (cmd("ip route show proto bird metric 32"), cmd("ip -6 route show proto bird"));
        let want = shown();
        assert!(want.0.lines().count() == 2 && want.0.contains("10.6.0.0/16 via 10.0.0.2 ") && want.1.lines().count() == 1, "{want:?}");
        for (i, change) in [
            "route replace 10.6.0.0/16 via 10.0.0.3",
            "route replace 10.6.0.0/16 via 10.0.0.2 mtu 1300",
            "route del 10.6.0.0/16",
        ]
        .iter()
        .enumerate()
        {
            cmd(&format!("ip {change} proto bird metric 32"));
            assert_ne!(shown(), want);
            // Every delay is twice the previous one.
            s.lab.wait(Btime::millis(300) + Btime::secs(1 << i));
            assert_eq!((shown(), s.scans()), (want.clone(), 1), "{change}");
        }
        // Another protocol, where that happens for the first time
        cmd("ip -6 route del 3000::/16 proto bird");
        s.lab.wait(Btime::millis(1300));
        assert_eq!(shown(), want);
    }

    /// Attributes which somebody sets again after the daemon has set its own ones stay, as BIRD 2 compares just
    /// destinations. Otherwise both would overwrite each other for ever. Some attributes are not even known here.
    fn attributes_set_by_others() {
        let mut s = Setup::new();
        s.lab.configure(
            "protocol kernel k { scan time 1; ipv4 { export all; }; debug { events }; }
             protocol static st { ipv4; route 10.6.0.0/16 via 10.0.0.2; }",
        );
        s.lab.wait(Btime::millis(1300));
        for is_kept in [false, true, true] {
            cmd("ip route change 10.6.0.0/16 via 10.0.0.2 proto bird metric 32 initcwnd 30");
            s.lab.wait(Btime::millis(2300));
            assert_eq!(cmd("ip route show 10.6.0.0/16").contains("initcwnd 30"), is_kept);
        }
        // After a change of the destination, the route is that of the daemon again.
        cmd("ip route change 10.6.0.0/16 via 10.0.0.3 proto bird metric 32 initcwnd 30");
        s.lab.wait(Btime::millis(1300));
        let shown = cmd("ip route show 10.6.0.0/16");
        assert!(shown.contains("via 10.0.0.2 ") && !shown.contains("initcwnd"), "{shown}");
    }

    /// `ip route replace` gives a route another origin than `bird`, and the kernel does not say that ours is gone. Ours
    /// cannot come back before the other one is removed, but then it does, also without periodic scans.
    fn routes_replaced_by_others() {
        let mut s = Setup::new();
        for metric in [32, 0] {
            s.lab.configure(&format!(
                "protocol kernel k {{ scan time 0; metric {metric}; ipv4 {{ export all; }}; debug {{ events, routes }}; }}
                 protocol kernel k6 {{ scan time 0; metric {metric}; ipv6 {{ export all; }}; debug {{ events, routes }}; }}
                 protocol static st {{ ipv4; route 10.6.0.0/16 via 10.0.0.2; }}
                 protocol static st6 {{ ipv6; route 3000::/16 via 2001:db8:0::2; }}"
            ));
            s.lab.wait(Btime::millis(1300));
            let shown = || (cmd("ip route show 10.6.0.0/16"), cmd("ip -6 route show 3000::/16"));
            let want = shown();
            assert!(want.0.contains("via 10.0.0.2 ") && want.1.contains("via 2001:db8::2 "), "{want:?}");
            let change = |command: &str, metrics: [u32; 2]| {
                cmd(&format!("ip route {command} 10.6.0.0/16 via 10.0.0.3 metric {}", metrics[0]));
                cmd(&format!("ip -6 route {command} 3000::/16 via 2001:db8:0::3 metric {}", metrics[1]));
            };
            // Routes with another metric do not matter.
            change("add", [77, 77]);
            change("del", [77, 77]);
            s.lab.log();
            s.lab.wait(Btime::millis(100));
            let log = s.lab.log();
            assert!(!log.iter().any(|l| l.contains("changed by another program")), "{log:?}");
            // The defaults of the kernel
            let metrics = if metric == 0 { [0, 1024] } else { [metric; 2] };
            change("replace", metrics);
            s.lab.wait(Btime::millis(1300));
            assert_eq!(s.scans(), 2);
            assert!(!shown().0.contains("10.0.0.2") && !shown().1.contains("db8::2"), "{:?}", shown());
            change("del", metrics);
            s.lab.wait(Btime::millis(2300));
            assert_eq!((shown(), s.scans()), (want, 2));
        }
    }

    /// Routes of another daemon with a table of its own do not fill the buffer for notifications while this one is busy.
    /// Otherwise it would read all of its tables again.
    fn routes_of_a_neighbor_daemon() {
        let mut s = Setup::new();
        // The default size of the buffer is a setting of the computer, and some have a large one.
        s.lab.configure(
            "protocol kernel k { scan time 0; netlink rx buffer 50000; ipv4 { export all; }; debug { events }; }
             protocol kernel k6 { scan time 0; ipv6 { export all; }; debug { events }; }
             ipv4 table t; protocol kernel k7 { scan time 0; kernel table 7; ipv4 { table t; export all; }; debug { events }; }",
        );
        s.lab.wait(Btime::millis(1300));
        s.scans();
        let file = std::env::temp_dir().join(format!("bird-batch-{}", std::process::id()));
        let mut add = |table: &str| {
            let route = |i: u32| format!("20.0.{}.{}/32 dev d0 proto bird metric 64 table {table}\n", i / 256, i % 256);
            std::fs::write(&file, (0..1000).map(|i| format!("route add {}", route(i))).collect::<String>()).unwrap();
            cmd(&format!("ip -batch {}", file.display()));
            std::fs::remove_file(&file).unwrap();
            s.lab.wait(Btime::millis(2300));
            s.lab.log().iter().filter(|l| l.contains("Scanning") || l.contains("dropped")).count()
        };
        assert_eq!(add("100"), 0);
        // The buffer is large enough for the routes of no table which is watched.
        assert_ne!(add("7"), 0);
    }

    /// Requests to the kernel wait for others, but not longer than somebody asks for results.
    fn result_of_waiting_requests() {
        let mut s = Setup::new();
        s.lab.configure(
            "protocol kernel k { learn; scan time 1000; ipv4 { export all; }; }
             protocol static st { disabled; ipv4; route 10.6.0.0/16 via 10.0.0.2; route 10.7.0.0/16 blackhole; }",
        );
        cmd("ip route add 10.7.0.0/16 dev d0 metric 32");
        s.lab.wait(Btime::millis(1200));
        s.lab.cli("enable st");
        let shown = s.lab.cli("show route protocol st");
        assert!(shown.contains("10.6.0.0/16          unicast [st") && shown.matches(" * (200)").count() == 1, "{shown}");
        assert_eq!(shown.matches(" ! (200)").count(), 1, "the kernel has refused it: {shown}");
    }

    /// Routes of the previous daemon are installed again only when they are different.
    fn routes_of_the_previous_daemon() {
        let mut s = Setup::new();
        for route in ["blackhole 3000::/16", "3001::/16 via 2001:db8:0::2", "3002::/16 via 2001:db8:0::9", "3003::/16 dev d0 mtu 1400", "3004::/16 dev d0"] {
            cmd(&format!("ip -6 route add {route} proto bird metric 32"));
        }
        s.lab.configure(
            "protocol kernel other { scan time 1; ipv6 { export all; }; debug { packets }; }
             protocol static st { ipv6; route 3000::/16 blackhole; route 3001::/16 via 2001:db8:0::2; route 3002::/16 via 2001:db8:0::2;
               route 3003::/16 via \"d0\"; route 3005::/16 via \"d0\"; }",
        );
        s.lab.wait(Btime::millis(1500));
        let log = s.lab.log();
        for (net, what) in [("3000::/16", "seen"), ("3001::/16", "seen"), ("3002::/16", "updating"), ("3003::/16", "updating"), ("3004::/16", "deleting"), ("3005::/16", "installing")] {
            let first = log.iter().find(|l| l.contains(&format!("other: {net}: ")) && !l.ends_with("ignored"));
            assert!(first.is_some_and(|l| l.ends_with(what)), "{net} {what}: {log:?}");
        }
        let shown = cmd("ip -6 route show proto bird");
        assert_eq!(shown.lines().count(), 5, "{shown}");
        assert!(shown.contains("3002::/16 via 2001:db8::2") && !shown.contains("mtu"), "{shown}");
        let shown = s.lab.cli("show route");
        assert_eq!(shown.matches(" * (200)").count(), 5, "all are accepted: {shown}");
    }

    /// Just one route to a network stays in the kernel, even when a request to delete the
    /// other one matches the right one, too.
    fn several_routes_with_one_metric() {
        let mut s = Setup::new();
        for v4 in ["10.6.0.0/16 dev d0", "10.6.0.0/16 via 10.0.0.9", "10.7.0.0/16 via 10.0.0.9", "10.7.0.0/16 blackhole"] {
            let (net, to) = v4.split_once(' ').unwrap();
            let route = if to == "blackhole" { format!("blackhole {net}") } else { v4.to_string() };
            cmd(&format!("ip route append {route} proto bird metric 32"));
        }
        s.lab.configure(
            "protocol kernel k4 { scan time 1; ipv4 { export all; }; debug { packets }; }
             protocol kernel k6 { scan time 1; ipv6 { export all; }; debug { packets }; }
             protocol static { ipv4; route 10.6.0.0/16 via 10.0.0.2; route 10.7.0.0/16 via 10.0.0.9; }
             protocol static { ipv6; route 3006::/16 via 2001:db8:0::2; }",
        );
        s.lab.wait(Btime::millis(500));
        // Added by somebody while the daemon is running, before and after its own route
        for route in ["-4 route prepend 10.6.0.0/16 dev d0", "-4 route append 10.7.0.0/16 dev d0", "-4 route append 10.7.0.0/16 via 10.0.0.5", "-6 route append 3006::/16 dev d0"] {
            cmd(&format!("ip {route} proto bird metric 32"));
        }
        // It belongs to another program.
        cmd("ip route append 10.6.0.0/16 via 10.0.0.7 proto static metric 32");
        s.lab.wait(Btime::millis(2500));
        let shown = |v: &str| cmd(&format!("ip {v} route show proto bird"));
        let v4 = shown("-4");
        assert_eq!(v4.lines().count(), 2, "{v4}");
        assert!(v4.contains("10.6.0.0/16 via 10.0.0.2 ") && v4.contains("10.7.0.0/16 via 10.0.0.9 "), "{v4}");
        let v6 = shown("-6");
        assert!(v6.lines().count() == 1 && v6.contains("3006::/16 via 2001:db8::2 "), "{v6}");
        assert!(cmd("ip route show proto static").contains("10.6.0.0/16 via 10.0.0.7 "));
        // Nothing more is to be done.
        s.lab.log();
        s.lab.wait(Btime::millis(2500));
        let log = s.lab.log();
        assert!(log.iter().filter(|l| l.ends_with(" seen")).count() >= 6 && !log.iter().any(|l| l.ends_with("already seen") || l.ends_with("updating")), "{log:?}");
        assert_eq!(s.lab.cli("show route").matches(" ! (200)").count(), 0);
    }

    /// A new version of a route which is the same for the kernel is not sent to it, but only when
    /// the kernel has the old one for sure. It tells about each request to replace an IPv6 route.
    fn changes_unknown_to_the_kernel() {
        let mut s = Setup::new();
        let config = |mtu: u32| {
            format!(
                "ipv6 table m6;
                 protocol kernel k {{ scan time 1000; ipv6 {{ export filter {{ if preference = 7 then krt_mtu = {mtu}; accept; }}; }}; }}
                 protocol kernel k2 {{ scan time 1000; ipv6 {{ table m6; export all; }}; merge paths on; kernel table 77; }}
                 protocol static st {{ ipv6; route 3000::/16 via 2001:db8:0::2; route 3001::/16 blackhole;
                   route 3002::/16 via 2001:db8:1::2 {{ krt_prefsrc = 2001:db8:99::1; }}; }}
                 protocol static a {{ ipv6 {{ table m6; }}; route 3009::/16 via 2001:db8:0::2 {{ igp_metric = 5; }}; }}
                 protocol static b {{ ipv6 {{ table m6; }}; route 3009::/16 via 2001:db8:1::2 {{ igp_metric = 5; }}; }}"
            )
        };
        let mut m = Monitor::new();
        s.lab.configure(&config(1400));
        s.lab.wait(Btime::millis(1300));
        assert!(m.changes().len() >= 3);
        let errors = |s: &mut Setup| s.lab.cli("show route").matches(" ! (").count();
        assert_eq!(errors(&mut s), 1, "the kernel refuses one of them");

        for net in ["3000::/16", "3001::/16"] {
            for igp_metric in 1..5 {
                s.change("st", net, |a| a.igp_metric = igp_metric);
            }
        }
        assert_eq!((m.changes(), errors(&mut s)), (vec![], 1));
        // An attribute added and removed by the filter
        for pref in [7, 7, 200] {
            s.change("st", "3000::/16", |a| (a.pref, a.igp_metric) = (pref, a.igp_metric + 1));
        }
        assert_eq!(m.changes(), ["+3000::/16"; 2]);
        s.change("st", "3000::/16", |a| a.nh[0].gw = IpAddr::parse("2001:db8:0::3").unwrap());
        assert_eq!(m.changes(), ["+3000::/16"]);
        assert!(cmd("ip -6 route show 3000::/16").contains("via 2001:db8::3 "));

        // The kernel gets a route which it has refused again.
        cmd("ip addr add 2001:db8:99::1/128 dev d0 nodad");
        s.change("st", "3002::/16", |a| a.igp_metric = 1);
        assert_eq!((m.changes(), errors(&mut s)), (vec!["+3002::/16".to_string()], 0));

        // Merged routes, whose next hops may be the same or not
        let hops = || cmd("ip -6 route show table 77").matches(" via ").count();
        assert_eq!(hops(), 2);
        for (proto, metric, want, is_sent) in [
            ("a", 5, 2, false),
            ("b", 5, 2, false),
            ("b", 6, 1, true),
            ("b", 7, 1, false),
            ("a", 7, 2, true),
            ("a", 8, 1, true),
        ] {
            s.change(proto, "3009::/16", |a| {
                a.eattrs.set_int(EA_GEN_IGP_METRIC, 0, EaType::Int, metric);
                a.igp_metric += 1;
            });
            assert_eq!((hops(), !m.changes().is_empty()), (want, is_sent), "{proto} {metric}");
        }

        // Another route in a new configuration with the same filter
        let changed = |mtu: u32| config(mtu).replace("3000::/16 via 2001:db8:0::2;", "3000::/16 via 2001:db8:0::3 { igp_metric = 3; };");
        s.lab.configure(&changed(1400));
        assert_eq!(m.changes(), [""; 0]);
        assert!(s.lab.cli("show route").contains("(200/3)"));

        // The kernel does not know about another filter.
        s.change("st", "3000::/16", |a| a.pref = 7);
        m.changes();
        s.lab.commit(&changed(1300), Reconfig::Soft);
        s.lab.settle();
        assert_eq!(m.changes(), [""; 0]);
        s.change("st", "3000::/16", |a| a.igp_metric = 10);
        assert_eq!(m.changes(), ["+3000::/16"]);
        assert!(cmd("ip -6 route show 3000::/16").contains("mtu 1300"));
        s.lab.configure(&config(1400));
        s.lab.wait(Btime::millis(100));
        m.changes();

        // A route gone with its interface, and another one which has lost its source address
        cmd("ip addr del 2001:db8:99::1/128 dev d0");
        cmd("ip link set d0 down");
        cmd("ip link set d0 up");
        cmd("ip addr add 2001:db8:0::1/64 dev d0 nodad");
        s.lab.wait(Btime::millis(50));
        assert!(!cmd("ip -6 route show").contains("3000::/16"));
        assert!(!cmd("ip -6 route show 3002::/16").contains("src"));
        m.changes();
        s.change("st", "3001::/16", |a| a.igp_metric = 9);
        assert_eq!(m.changes(), [""; 0]);
        s.change("st", "3000::/16", |a| a.igp_metric = 9);
        assert_eq!((m.changes(), errors(&mut s)), (vec!["+3000::/16".to_string()], 0));
        s.change("st", "3002::/16", |a| a.igp_metric = 9);
        assert_eq!(errors(&mut s), 1);
    }

    /// Another name of a protocol, or another order of those without names, does not touch routes
    /// which stay the same.
    fn successors_of_protocols() {
        let mut s = Setup::new();
        let mut m = Monitor::new();
        let routes = |more: &str| format!(
            "protocol static {{ ipv4; route 10.6.0.0/16 via 10.0.0.2; route 10.7.0.0/16 blackhole; }}
             protocol static {{ ipv6; route 3000::/16 blackhole; route 3001::/16 via \"d0\"; }}
             protocol static more {{ ipv4; {more} }}"
        );
        let kernel = |name: &str, v: u32, more: &str| format!("protocol kernel {name} {{ ipv{v} {{ export all; }}; scan time 1000; {more} }}\n");
        let bird = |v: &str| cmd(&format!("ip {v} route show proto bird table all")).lines().count();
        let counts = || (bird("-4"), bird("-6"));
        let (old, new) = ("route 10.8.0.0/16 blackhole;", "route 10.9.0.0/16 blackhole;");
        for option in ["", "persist;", "metric 0;"] {
            s.lab.configure(&(kernel("", 4, option) + &kernel("", 6, option) + &routes(old)));
            s.lab.wait(Btime::millis(200));
            assert_eq!(counts(), (3, 2));
            m.changes();
            let mut change = |s: &mut Setup, text: String, wait| {
                s.lab.configure(&text);
                s.lab.wait(Btime::millis(wait));
                m.changes()
            };
            assert_eq!(change(&mut s, kernel("", 6, option) + &kernel("", 4, option) + &routes(old), 200), [""; 0], "{option}");
            assert_eq!(s.lab.routes("master4").len(), 3);
            assert!(!s.lab.cli("show route").contains(" ! ("));
            let text = kernel("a", 6, option) + &kernel("b", 4, option) + &routes(new);
            assert_eq!(change(&mut s, text, 200), ["-10.8.0.0/16", "+10.9.0.0/16"], "{option}");
            let text = |names: [&str; 2]| kernel(names[0], 4, option) + &kernel(names[1], 6, option) + &routes(new);
            assert_eq!(change(&mut s, text(["c", "d"]), 0), [""; 0]);
            assert_eq!(change(&mut s, text(["e", "f"]), 0), [""; 0]);
            assert_eq!(counts(), (3, 2));
            // Another table for one of them, and none for the other
            let text = kernel("e", 4, &format!("{option} kernel table 77;")) + &routes(new);
            assert_eq!(change(&mut s, text, 200).len(), 3 + 2 + 3, "{option}");
            assert_eq!(cmd("ip route show table 77").lines().count(), 3);
            change(&mut s, routes(new), 100);
            assert_eq!(counts(), (0, 0));
        }

        // The successor is removed as well, before it has got all of many routes.
        let many: String = (0..5000).map(|i| format!("route 10.{}.{}.0/24 blackhole;", 100 + i / 256, i % 256)).collect();
        s.lab.configure(&(kernel("a", 4, "") + &routes(&many)));
        s.lab.wait(Btime::millis(200));
        assert_eq!(counts(), (5002, 0));
        s.lab.commit(&(kernel("b", 4, "") + &routes(&many)), Reconfig::Hard);
        s.lab.commit(&routes(&many), Reconfig::Hard);
        s.lab.settle();
        assert_eq!(counts(), (0, 0));
    }
}
