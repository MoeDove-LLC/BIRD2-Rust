//! Protocol `kernel` with a real kernel table. The daemon hears about interfaces from the
//! test and not from the kernel, so that both may differ for a while, as they do when the
//! daemon is faster.

use bird_core::prelude::*;
use bird_core::sys::testns::cmd;
use bird_proto_kernel::KERNEL;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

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
}

bird_core::sys::netns_tests! {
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
}
