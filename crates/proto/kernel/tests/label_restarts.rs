//! Ownership of the single MPLS forwarding table across starts and handovers.

use bird_core::prelude::*;
use bird_core::sys::mpls::{self, LABEL_LIMIT};
use bird_core::sys::testns::{cmd, has_mpls};
use bird_proto_kernel::KERNEL;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

fn device() -> bool {
    if !has_mpls() {
        eprintln!("SKIPPED: no MPLS in the kernel");
        return false;
    }
    cmd("ip link add d0 type dummy");
    cmd("ip addr add 10.0.0.1/24 dev d0");
    cmd("ip link set d0 up");
    mpls::set(LABEL_LIMIT, 2000).unwrap();
    true
}

fn lab() -> Lab {
    let mut l = Lab::new(&[&KERNEL, &STATIC]);
    let line = cmd("ip -o link show d0");
    let index = line.split(':').next().unwrap().parse().unwrap();
    l.iface("d0", index, &["10.0.0.1/24"]);
    l
}

fn config(first: u32, options: &str, routes: &str) -> String {
    format!(
        "mpls domain d {{ label range pool {{ start {first}; length 3; }}; }}
        mpls table labels;
        protocol kernel k {{ mpls {{ export all; }}; scan time 0; {options} }}
        protocol static s {{ ipv4; mpls {{ label range pool; }}; {routes} }}"
    )
}

const ONE: &str = "route 10.5.1.0/24 via 10.0.0.2;";

fn gateway(label: u32) -> Option<String> {
    let output = cmd(&format!("ip -color=never -f mpls route show {label}"));
    output.split_whitespace().find(|s| s.starts_with("10.0.0.")).map(str::to_string)
}

bird_core::sys::netns_tests! {
    /// Two independent daemons share a network namespace but no in-memory
    /// state. A disjoint pool does not give the second one a separate FIB.
    fn one_writer() {
        if !device() {
            return;
        }
        for (first, second) in [(500, 800), (800, 500)] {
            let mut a = lab();
            let mut b = lab();
            a.configure(&config(first, "", ONE));
            assert_eq!(gateway(first).as_deref(), Some("10.0.0.2"));
            b.configure(&config(second, "mpls setup;", ONE));
            assert!(b.routes("labels").is_empty());
            assert_eq!(gateway(first).as_deref(), Some("10.0.0.2"));
            assert_eq!(gateway(second), None);
            assert_eq!(mpls::get(&mpls::input("lo")), Some(0));
            a.command("disable k");
            b.command("restart k");
            assert_eq!(gateway(second).as_deref(), Some("10.0.0.2"));
            b.command("disable k");
            assert_eq!(gateway(second), None);
        }
    }

    /// A new process knows neither the owner nor the lifetime of a left-over
    /// label. The protocol number and the end of GR do not establish ownership.
    fn previous_writer() {
        if !device() {
            return;
        }
        {
            let mut a = lab();
            a.configure(&config(500, "persist;", ONE));
            a.command("disable k");
        }
        cmd("ip -f mpls route add 501 via inet 10.0.0.3 dev d0 proto static");
        let mut b = lab();
        b.core.params.graceful_recovery = true;
        let routes = "route 10.5.2.0/24 via 10.0.0.4; route 10.5.3.0/24 via 10.0.0.5;";
        let direct = "protocol static given { mpls; route mpls 500 via 10.0.0.6; }";
        b.configure(&(config(500, "", routes) + direct));
        assert_eq!(gateway(500).as_deref(), Some("10.0.0.2"));
        assert_eq!(gateway(501).as_deref(), Some("10.0.0.3"));
        assert_eq!(gateway(502).as_deref(), Some("10.0.0.4"));
        assert_eq!(b.routes("master4").len(), 1);

        Lab::skip_time(Btime::secs(61));
        b.settle();
        b.command("reload k");
        assert_eq!(gateway(500).as_deref(), Some("10.0.0.2"));
        assert_eq!(gateway(501).as_deref(), Some("10.0.0.3"));

        // A complete scan after the administrator frees a foreign label
        // lets the refused route acquire it without further input.
        cmd("ip -f mpls route del 501");
        b.command("reload k");
        assert_eq!(b.routes("master4").len(), 2);
        assert_eq!(gateway(501).as_deref(), Some("10.0.0.5"));
        b.command("disable k");
        assert_eq!(gateway(500).as_deref(), Some("10.0.0.2"));
        assert_eq!(gateway(501), None);
        assert_eq!(gateway(502), None);

        // Removing an old local route alone does not end the lifetime of
        // labels announced by the previous daemon.
        b.command("enable k");
        cmd("ip -f mpls route del 500");
        b.command("reload k");
        b.command("reload k");
        assert_eq!(gateway(500), None);
        assert_eq!(gateway(501).as_deref(), Some("10.0.0.5"));
    }

    /// An explicit MPLS route is subject to the same isolation as a label
    /// allocated from a pool.
    fn retired_binding() {
        if !device() {
            return;
        }
        let mut a = lab();
        a.configure(&config(500, "", ONE));
        assert_eq!(gateway(500).as_deref(), Some("10.0.0.2"));
        a.run(|core| core.mpls_label_advertised(500));
        a.configure(&config(500, "", ""));
        assert_eq!(gateway(500), None);
        let direct = "protocol static given { mpls; route mpls 500 via 10.0.0.6; }";
        a.configure(&(config(500, "", "") + direct));
        a.command("reload k");
        assert_eq!(gateway(500), None);
        a.configure(&config(500, "", ONE));
        assert_eq!(gateway(500).as_deref(), Some("10.0.0.2"));
    }
}
