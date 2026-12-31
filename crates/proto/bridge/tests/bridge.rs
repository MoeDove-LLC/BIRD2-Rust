//! Protocol `bridge` with the kernel, in a network namespace.

use bird_core::bus::VlanRequest;
use bird_core::prelude::*;
use bird_core::sys::testns::{cmd, try_cmd};
use bird_proto_bridge::BRIDGE;
use bird_proto_kernel::DEVICE;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&BRIDGE, &DEVICE, &STATIC]);
    config(&mut l, text);
    l
}
fn config(l: &mut Lab, text: &str) {
    l.configure(&format!(
        "debug protocols {{ events, routes, packets }}; eth table et; protocol device {{}} {text}"
    ));
}
/// Create a bridge `br0` with ports `d0` and the VXLAN device `vx0`.
fn prepare(bridge: &str, vxlan: &str) {
    cmd(&format!("ip link add br0 address 02:00:00:00:00:ff type bridge {bridge}"));
    cmd("ip link add d0 address 02:00:00:00:00:d0 type dummy");
    cmd(&format!("ip link add vx0 address 02:00:00:00:00:ee type vxlan dstport 4789 nolearning {vxlan}"));
    for port in ["d0", "vx0"] {
        cmd(&format!("ip link set {port} master br0 up"));
    }
    cmd("ip link set lo up");
    cmd("ip link set br0 up");
}
/// Externally learned entries, sorted. The kernel adds copies for the default
/// VLAN when none is given.
fn entries() -> Vec<String> {
    let list = cmd("/sbin/bridge fdb show");
    let ours = list.lines().filter(|l| l.contains("extern_learn") && !l.contains(" vlan 1 "));
    let mut v: Vec<String> = ours
        .map(|l| {
            l.trim()
                .replace("02:00:00:00:00:", "")
                .replace("00:00:00:00:00:", "")
                .replace(" extern_learn", "")
        })
        .collect();
    v.sort();
    v
}
fn vlans(port: &str) -> String {
    let words = |s: String| s.split_whitespace().skip(2).collect::<Vec<_>>().join(" ");
    let list = words(cmd(&format!("/sbin/bridge vlan show dev {port}")));
    let tunnels = words(cmd(&format!("/sbin/bridge vlan tunnelshow dev {port}")))
        .replace("tunnel-id ", "")
        .replace("tunnel-id", "");
    format!("{list} | {tunnels}")
}
fn wait_log(l: &mut Lab, text: &str) -> Vec<String> {
    let mut log = vec![];
    for _ in 0..2000 {
        log.extend(l.log());
        if log.iter().any(|m| m.contains(text)) {
            // The kernel does what was logged.
            l.run(|core| core.krt_flush());
            return log;
        }
        l.wait(Btime::millis(5));
    }
    panic!("no message {text}: {log:#?}")
}
/// The host behind the port `p1` sends a frame. The first ones may be lost, as the port
/// is not ready at once.
fn send_until(l: &mut Lab, text: &str) -> Vec<String> {
    let mut log = vec![];
    for _ in 0..200 {
        try_cmd("ping -c 1 -W 0.1 10.9.0.2");
        for _ in 0..10 {
            log.extend(l.log());
            if log.iter().any(|m| m.contains(text)) {
                l.run(|core| core.krt_flush());
                return log;
            }
            l.wait(Btime::millis(5));
        }
    }
    panic!("no message {text}: {log:#?}")
}
fn log_of(log: &[String], what: &str) -> Vec<String> {
    log.iter().filter(|m| m.contains(what)).map(|m| m.replace("02:00:00:00:00:", "")).collect()
}
fn imported(l: &Lab) -> Vec<String> {
    l.routes("et").into_iter().filter(|r| r.ends_with("[b]")).collect()
}

bird_core::sys::netns_tests! {
    fn addresses_of_the_bridge() {
        prepare("", "id 100 local 127.0.0.1");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static");
        let mut l = lab("protocol bridge b { eth { table et; }; bridge device \"br0\"; }");
        wait_log(&mut l, "Synced");
        let known = ["02:00:00:00:00:01 unicast %d0 [b]", "02:00:00:00:00:d0 unicast %d0 [b]",
            "02:00:00:00:00:ee unicast %vx0 [b]"];
        assert_eq!(imported(&l), known);
        let shown = l.cli("show route table et eth 02:00:00:00:00:01 all");
        assert!(shown.contains("S (100)") && shown.contains("source: static"), "{shown}");
        let shown = l.cli("show route table et where kbr_source = KBR_SRC_LOCAL count");
        assert!(shown.contains("2 of 3 routes"), "{shown}");

        // Changes are noticed without a scan.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev d0 master dynamic");
        l.run_until("new entry", |core| core.tables.iter().any(|(_, t)| t.fib.len() == 4));
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        l.run_until("deletion", |core| core.tables.iter().any(|(_, t)| t.fib.len() == 3));
        assert!(imported(&l).contains(&"02:00:00:00:00:02 unicast %d0 [b]".into()));

        // The bridge goes down and back.
        l.log();
        cmd("ip link set br0 down");
        l.run_until("end of the protocol", |core| core.tables.iter().any(|(_, t)| &*t.name == "et" && t.fib.is_empty()));
        l.settle();
        assert_eq!(l.state("b"), "start");
        cmd("ip link set br0 up");
        wait_log(&mut l, "Synced");
        // The kernel has forgotten the dynamic one.
        assert_eq!(imported(&l), known[1..]);
    }

    fn deletion_of_suppressed_addresses() {
        prepare("", "id 100 local 127.0.0.1");
        let add = "/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static";
        let del = "/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master";
        cmd(add);
        let mut l = lab(r#"protocol bridge b { bridge device "br0"; scan time 0 s;
            eth { table et; import where kbr_source = KBR_SRC_STATIC;
                  import damping { half life 60; reuse 500; suppress 750; max suppress time 240; }; };
        }"#);
        wait_log(&mut l, "Synced");
        assert_eq!(l.routes("et"), ["02:00:00:00:00:01 unicast %d0 [b]"]);
        cmd(del);
        cmd(add);
        let ch = l.proto("b").channels[0];
        l.run_until("damping", |c| c.channels[ch].stats.damp_routes == 1);
        assert_eq!(l.channel("b").stats.imp_routes, 0);
        cmd(del);
        // A later notification confirms the delete has been processed.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev d0 master static");
        l.run_until("next address", |c| c.channels[ch].stats.imp_routes == 1);
        Lab::skip_time(Btime::secs(300));
        l.settle();
        assert_eq!(l.routes("et"), ["02:00:00:00:00:02 unicast %d0 [b]"]);
    }

    fn deletion_of_filtered_addresses() {
        prepare("vlan_filtering 1", "id 100 local 127.0.0.1");
        for vid in [10, 11] {
            cmd(&format!("/sbin/bridge vlan add dev d0 vid {vid}"));
            cmd(&format!("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static vlan {vid}"));
        }
        let mut l = lab(r#"protocol bridge b { bridge device "br0"; vlan filtering on; scan time 0 s;
            eth { table et; import none; import keep filtered on; };
        }"#);
        wait_log(&mut l, "Synced");
        let ch = l.proto("b").channels[0];
        let entries = |l: &Lab| l.routes("et").into_iter()
            .filter(|r| r.starts_with("02:00:00:00:00:01 ")).collect::<Vec<_>>();
        assert_eq!(l.channel("b").stats.imp_routes, 0);
        assert_eq!(entries(&l).len(), 2);
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master vlan 10");
        let before = l.channel("b").stats.filt_routes;
        l.run_until("filtered withdrawal", |c| c.channels[ch].stats.filt_routes < before);
        assert_eq!(entries(&l), ["02:00:00:00:00:01 vlan 11 unicast %d0 [b] filtered"]);
    }

    fn entries_for_routes() {
        prepare("", "id 100 local 127.0.0.1");
        // The external-learning flag is shared with other controllers.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev d0 master extern_learn");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev vx0 self extern_learn dst 192.0.2.9");
        cmd("/sbin/bridge fdb append 00:00:00:00:00:00 dev vx0 self extern_learn dst 192.0.2.9");
        // Same endpoint as a wanted route, but with a different UDP port.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:07 dev vx0 self extern_learn dst 192.0.2.1 port 4790");
        let foreign = entries();
        // Exact targets can be reclaimed from a previous daemon.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master extern_learn");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev vx0 master extern_learn");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev vx0 self extern_learn dst 192.0.2.1");
        cmd("/sbin/bridge fdb append 00:00:00:00:00:00 dev vx0 self extern_learn dst 192.0.2.1");
        let bridge = "protocol bridge b { eth { table et; export all; }; bridge device \"br0\"; scan time 60 s; }";
        let route = |r: &str| format!("protocol static st {{ eth {{ table et; }}; {r} }} {bridge}");
        let all = "route eth 02:00:00:00:00:01 via \"d0\";
            route eth 02:00:00:00:00:02 via 192.0.2.1 dev \"vx0\" mpls 100;
            route eth 02:00:00:00:00:03 via 192.0.2.1 dev \"vx0\" mpls 200;
            route eth 02:00:00:00:00:04 blackhole;
            route eth 02:00:00:00:00:05 vlan 3 via \"d0\";
            route eth 02:00:00:00:00:06 via \"lo\";
            route eth 02:00:00:00:00:07 via 192.0.2.1 dev \"vx0\";
            route eth 00:00:00:00:00:00 via 192.0.2.1 dev \"vx0\" mpls 100;";
        let mut l = lab(&route(all));
        wait_log(&mut l, "Synced");
        let check = |ours: &[&str]| {
            let mut expected = foreign.clone();
            expected.extend(ours.iter().map(|s| s.to_string()));
            expected.sort();
            assert_eq!(entries(), expected);
        };
        let good = [
            "00 dev vx0 dst 192.0.2.1 self permanent",
            "01 dev d0 master br0",
            "02 dev vx0 dst 192.0.2.1 self permanent",
            "02 dev vx0 master br0",
            "03 dev vx0 dst 192.0.2.1 vni 200 self permanent",
            "03 dev vx0 master br0",
        ];
        check(&good);
        // A missing entry is repaired. An unrelated external one is preserved.
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        l.command("reload in b");
        wait_log(&mut l, "Pruning");
        check(&good);

        // Two routes with the same destination of flooding
        let flood = "route eth 00:00:00:00:00:00 via 192.0.2.1 dev \"vx0\";";
        let second = format!("protocol static t {{ eth {{ table et; }}; {flood} }}");
        config(&mut l, &format!("{second} {}", route(all)));
        config(&mut l, &format!("{second} {}", route("route eth 02:00:00:00:00:02 via 192.0.2.5 dev \"vx0\";")));
        let changed = [
            "00 dev vx0 dst 192.0.2.1 self permanent",
            "02 dev vx0 dst 192.0.2.5 self permanent",
            "02 dev vx0 master br0",
        ];
        check(&changed);
        l.command("disable b");
        check(&[]);
    }

    fn many_vlans_share_one_retry() {
        prepare("", "id 100 local 127.0.0.1");
        cmd("/sbin/bridge vlan add dev vx0 vid 2-4094");
        cmd("/sbin/bridge vlan add dev d0 vid 4094");
        let mut l = lab(r#"protocol bridge b { bridge device "br0"; scan time 0 s; eth { table et; export all; }; }
            protocol static hot { disabled; eth { table et; };
                route eth 02:00:00:00:00:01 via "vx0";
                route eth 02:00:00:00:00:02 via "vx0";
            }
            protocol static alt { disabled; eth { table et; preference 250; };
                route eth 02:00:00:00:00:02 via "d0";
            }"#);
        wait_log(&mut l, "Synced");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master extern_learn vlan 4094");
        l.command("enable hot");
        let foreign = "01 dev d0 vlan 4094 master br0";
        assert_eq!(entries(), [foreign]);
        l.advance(Btime::secs(2));
        let first = entries();
        assert!(first.iter().any(|e| e == foreign));
        assert!(first.iter().any(|e| e == "02 dev vx0 master br0"));
        assert_eq!(first.len(), 4095);
        l.advance(Btime::secs(3));
        assert_eq!(log_of(&l.log(), "Scanning").len(), 1);
        // Move to a port with just two of these VLANs, then back.
        l.command("enable alt");
        l.advance(Btime::secs(2));
        assert_eq!(entries(), [foreign, "02 dev d0 master br0", "02 dev d0 vlan 4094 master br0"]);
        l.command("disable alt");
        l.advance(Btime::secs(2));
        assert_eq!(entries(), first);
        l.command("disable b");
        assert_eq!(entries(), [foreign]);
    }

    fn untagged_master_moves_back_to_port_with_more_vlans() {
        prepare("", "id 100 local 127.0.0.1");
        cmd("/sbin/bridge vlan add dev vx0 vid 6");
        cmd("ip link add d1 type dummy");
        cmd("ip link set d1 master br0 up");
        cmd("/sbin/bridge vlan add dev d1 vid 6");
        let mut l = lab(r#"protocol bridge b { bridge device "br0"; scan time 0 s; eth { table et; export all; }; }
            protocol static st { eth { table et; preference 150; };
                route eth 02:00:00:00:00:01 via "vx0";
                route eth 02:00:00:00:00:02 via 192.0.2.1 dev "vx0";
            }
            protocol static hot { disabled; eth { table et; preference 160; };
                route eth 02:00:00:00:00:01 via "d0";
                route eth 02:00:00:00:00:02 via "d0";
            }"#);
        wait_log(&mut l, "Synced");
        let original = [
            "01 dev vx0 master br0", "01 dev vx0 vlan 6 master br0",
            "02 dev vx0 dst 192.0.2.1 self permanent", "02 dev vx0 master br0", "02 dev vx0 vlan 6 master br0",
        ];
        assert_eq!(entries(), original);
        l.command("enable hot");
        assert_eq!(entries(), ["01 dev d0 master br0", "02 dev d0 master br0"]);
        l.command("disable hot");
        assert_eq!(entries(), original);
        // One copy moved away and another was replaced on the same port.
        cmd("/sbin/bridge fdb replace 02:00:00:00:00:01 dev d1 master extern_learn vlan 6");
        cmd("/sbin/bridge fdb del 02:00:00:00:00:02 dev vx0 master vlan 6");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev vx0 master static vlan 6");
        l.command("enable hot");
        let other = "01 dev d1 vlan 6 master br0";
        assert_eq!(entries(), ["01 dev d0 master br0", other, "02 dev d0 master br0"]);
        l.command("disable b");
        assert_eq!(entries(), [other]);
        assert!(cmd("/sbin/bridge fdb show").contains("02:00:00:00:00:02 dev vx0 vlan 6 master br0 static"));
    }

    fn untagged_master_respects_vlan_owners() {
        prepare("vlan_default_pvid 0", "id 100 local 127.0.0.1");
        for port in ["d0", "vx0"] {
            cmd(&format!("/sbin/bridge vlan add dev {port} vid 6"));
        }
        cmd("/sbin/bridge vlan add dev d0 vid 8");
        let external = |mac, port, vid| {
            cmd(&format!("/sbin/bridge fdb add 02:00:00:00:00:{mac} dev {port} master extern_learn vlan {vid}"));
        };
        external("01", "d0", 6);
        external("02", "d0", 8);
        external("03", "vx0", 6);
        let mut foreign = entries();
        // The untagged master and its matching VLAN copy can be adopted together.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:04 dev vx0 master extern_learn");
        let mut l = lab(r#"protocol bridge b { bridge device "br0"; scan time 0 s; eth { table et; export all; }; }
            protocol static st { eth { table et; };
                route eth 02:00:00:00:00:01 via 192.0.2.1 dev "vx0";
                route eth 02:00:00:00:00:02 via "vx0";
                route eth 02:00:00:00:00:03 via "vx0";
                route eth 02:00:00:00:00:04 via "vx0";
            }
            protocol static hot { disabled; eth { table et; };
                route eth 02:00:00:00:00:05 via 192.0.2.1 dev "vx0";
                route eth 02:00:00:00:00:06 via "vx0";
            }"#);
        wait_log(&mut l, "Synced");
        let cold = ["01 dev d0 vlan 6 master br0", "02 dev d0 vlan 8 master br0",
            "02 dev vx0 master br0", "02 dev vx0 vlan 6 master br0", "03 dev vx0 vlan 6 master br0",
            "04 dev vx0 master br0", "04 dev vx0 vlan 6 master br0"];
        assert_eq!(entries(), cold);
        external("05", "d0", 6);
        external("06", "d0", 8);
        l.command("enable hot");
        let mut all = cold.to_vec();
        all.extend(["05 dev d0 vlan 6 master br0", "06 dev d0 vlan 8 master br0",
            "06 dev vx0 master br0", "06 dev vx0 vlan 6 master br0"]);
        assert_eq!(entries(), all);
        l.command("reload in b");
        wait_log(&mut l, "Pruning");
        assert_eq!(entries(), all);
        l.command("disable b");
        foreign.extend(["05 dev d0 vlan 6 master br0".to_string(), "06 dev d0 vlan 8 master br0".to_string()]);
        assert_eq!(entries(), foreign);
    }

    fn preserve_nonpermanent_tunnel_entries() {
        prepare("", "id 100 local 127.0.0.1");
        let other = |mac| {
            cmd(&format!("/sbin/bridge fdb add 02:00:00:00:00:{mac} dev vx0 self extern_learn static dst 192.0.2.1"));
        };
        other("01");
        let foreign = "01 dev vx0 dst 192.0.2.1 self static";
        let mut l = lab(r#"protocol bridge b { eth { table et; export all; }; bridge device "br0"; scan time 0 s; }
            protocol static st { eth { table et; };
                route eth 02:00:00:00:00:01 via 192.0.2.1 dev "vx0";
                route eth 02:00:00:00:00:02 via 192.0.2.1 dev "vx0";
            }"#);
        wait_log(&mut l, "Synced");
        assert_eq!(entries(), [foreign, "02 dev vx0 dst 192.0.2.1 self permanent", "02 dev vx0 master br0"]);
        cmd("/sbin/bridge fdb del 02:00:00:00:00:02 dev vx0 self dst 192.0.2.1");
        other("02");
        l.command("disable b");
        assert_eq!(entries(), [foreign, "02 dev vx0 dst 192.0.2.1 self static"]);
    }

    fn preserve_foreign_fdb_changes() {
        prepare("", "id 100 local 127.0.0.1");
        let bridge = r#"protocol bridge b { eth { table et; export all; }; bridge device "br0"; scan time 0 s; }"#;
        let static_route = r#"protocol static st { eth { table et; };
            route eth 02:00:00:00:00:01 via "d0";
            route eth 02:00:00:00:00:02 via 192.0.2.1 dev "vx0" mpls 200;
        }"#;
        let mut l = lab(bridge);
        wait_log(&mut l, "Synced");
        // A new writer between scans. NLM_F_EXCL alone does not protect this MAC.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev vx0 master extern_learn");
        config(&mut l, &format!("{static_route} {bridge}"));
        let other = "01 dev vx0 master br0";
        assert_eq!(entries(), [other, "02 dev vx0 dst 192.0.2.1 vni 200 self permanent", "02 dev vx0 master br0"]);
        cmd("/sbin/bridge fdb replace 02:00:00:00:00:02 dev vx0 self extern_learn dst 192.0.2.7 vni 200");
        l.command("reload in b");
        wait_log(&mut l, "Pruning");
        let taken = [other, "02 dev vx0 dst 192.0.2.7 vni 200 self permanent"];
        assert_eq!(entries(), taken);
        let changed = static_route.replace("192.0.2.1", "192.0.2.5");
        config(&mut l, &format!("{changed} {bridge}"));
        assert_eq!(entries(), taken);
        l.command("disable st");
        l.command("disable b");
        assert_eq!(entries(), taken);
    }

    /// A local entry replaces the remote one and the other way round.
    fn moved_address() {
        prepare("", "id 100 local 127.0.0.1");
        cmd("/sbin/bridge vlan add dev vx0 vid 6");
        let text = |pref| format!("protocol static st {{ eth {{ table et; preference {pref}; }};
              route eth 02:00:00:00:00:01 via 192.0.2.1 dev \"vx0\"; }}
            protocol bridge b {{ eth {{ table et; export all; }}; bridge device \"br0\"; }}");
        let mut l = lab(&text(80));
        wait_log(&mut l, "Synced");
        let remote = [
            "01 dev vx0 dst 192.0.2.1 self permanent",
            "01 dev vx0 master br0",
            "01 dev vx0 vlan 6 master br0",
        ];
        assert_eq!(entries(), remote);
        // The host sends something here.
        cmd("ip link add p0 type veth peer name p1 address 02:00:00:00:00:01");
        cmd("ip link set p1 addrgenmode none");
        cmd("ip addr add 10.9.0.1/24 dev p1");
        cmd("ip link set p0 master br0 up");
        cmd("ip link set p1 up");
        // Without a question for the address, there is just one frame.
        cmd("ip neigh add 10.9.0.2 lladdr 02:00:00:00:00:77 dev p1 nud permanent");
        let log = send_until(&mut l, "vni 100: deleting");
        assert_eq!(log_of(&log, "Netlink"), [""; 0], "a missing entry is not an error");
        let fdb = cmd("/sbin/bridge fdb show dev vx0");
        assert!(!fdb.contains("02:00:00:00:00:01"), "{fdb}");
        assert_eq!(entries(), [""; 0]);
        let local = "02:00:00:00:00:01 unicast %p0 [b]".to_string();
        assert!(imported(&l).contains(&local));
        // It disappears, which does not wait for a scan.
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev p0 master");
        wait_log(&mut l, "vni 100: installing");
        assert_eq!(entries(), remote);
        send_until(&mut l, "vni 100: deleting");
        // The remote route is preferred, so the local one is not true any more.
        config(&mut l, &text(150));
        wait_log(&mut l, "vni 100: installing");
        assert_eq!(entries(), remote);
        for _ in 0..1000 {
            if !imported(&l).contains(&local) {
                return;
            }
            l.wait(Btime::millis(5));
        }
        panic!("the local route is still there");
    }

    /// The kernel learns also addresses behind the tunnel, unless that is turned off.
    /// Any route is better.
    fn address_behind_tunnel() {
        prepare("", "id 100 local 127.0.0.1");
        let route = "protocol static st { eth { table et; preference 1; }; route eth 02:00:00:00:00:01 via 192.0.2.1 dev \"vx0\"; }";
        let bridge = "protocol bridge b { eth { table et; export all; }; bridge device \"br0\"; }";
        cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev vx0 master dynamic");
        let mut l = lab(bridge);
        wait_log(&mut l, "Synced");
        let learned = "02:00:00:00:00:01 unicast %vx0 [b]".to_string();
        assert!(imported(&l).contains(&learned));
        config(&mut l, &format!("{route} {bridge}"));
        wait_log(&mut l, "vni 100: installing");
        assert_eq!(entries(), ["01 dev vx0 dst 192.0.2.1 self permanent", "01 dev vx0 master br0"]);
        for _ in 0..1000 {
            if !imported(&l).contains(&learned) {
                return;
            }
            l.wait(Btime::millis(5));
        }
        panic!("the learned route is still there");
    }

    fn vlans_on_request() {
        prepare("vlan_filtering 1", "external");
        cmd("ip link set dev vx0 type bridge_slave vlan_tunnel on");
        let routes = "route eth 02:00:00:00:00:01 vlan 10 via 192.0.2.1 dev \"vx0\" mpls 100;
            route eth 00:00:00:00:00:00 vlan 10 via 192.0.2.1 dev \"vx0\" mpls 100;
            route eth 02:00:00:00:00:02 via \"d0\";";
        let mut l = lab(&format!("protocol static st {{ eth {{ table et; import filter {{ gw_mpls = 100; mpls_label = 100; accept; }}; }}; {routes} }}
            protocol bridge b {{ eth {{ table et; export all; }}; bridge device \"br0\"; vlan filtering; }}"));
        wait_log(&mut l, "Synced");
        // The VLAN is not there yet, only the tunnel does not care.
        assert_eq!(vlans("vx0"), "vx0 1 PVID Egress Untagged | ");

        let vx0 = l.core.if_find_by_name("vx0").unwrap();
        let owner = l.core.proto_order[0];
        let send = |l: &mut Lab, update, vlans: &[(u32, u32)]| {
            let r = VlanRequest { iface: vx0.clone(), owner, update, vlans: vlans.to_vec() };
            l.run(|core| core.bus_publish("vlan:br0", Rc::new(r)));
            wait_log(l, "Pruning")
        };
        let log = send(&mut l, true, &[(10, 100), (11, 110)]);
        assert_eq!(log_of(&log, " VLAN"), [
            "b: VLAN request received for 2 VLANs on vx0", "b: Adding VLAN 10 VNI 100 on vx0", "b: Adding VLAN 11 VNI 110 on vx0",
            "b: Removing VLAN 1 on vx0"]);
        l.settle();
        assert_eq!(vlans("vx0"), "vx0 10 11 | vx0 10 100 11 110");
        let good = [
            "00 dev vx0 dst 192.0.2.1 vni 100 src_vni 100 self permanent",
            "01 dev vx0 dst 192.0.2.1 vni 100 src_vni 100 self permanent",
            "01 dev vx0 vlan 10 master br0",
        ];
        assert_eq!(entries(), good);
        // An external entry in an unrelated network survives VLAN changes.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev vx0 dst 192.0.2.9 vni 999 src_vni 999 self extern_learn");
        let foreign = entries().into_iter().find(|e| e.starts_with("09")).unwrap();
        // Identifiers are swapped.
        let log = send(&mut l, true, &[(10, 110), (11, 100)]);
        assert!(entries().contains(&foreign));
        assert_eq!(log_of(&log, "Netlink"), [""; 0]);
        assert_eq!(vlans("vx0"), "vx0 10 11 | vx0 10 110 11 100");
        send(&mut l, false, &[(11, 0)]);
        l.settle();
        assert_eq!(vlans("vx0"), "vx0 10 | vx0 10 110");
        // All changes are taken back at the end.
        l.command("disable b");
        assert_eq!(vlans("vx0"), "vx0 1 PVID Egress Untagged | ");
        assert_eq!(entries(), [foreign]);
    }

    /// Entries which do not say what the VLAN is: the device has no mapping for them.
    fn tunnel_without_mapping() {
        prepare("vlan_filtering 1", "external");
        let mut l = lab("protocol static st { eth { table et; };
              route eth 02:00:00:00:00:01 vlan 10 via 192.0.2.1 dev \"vx0\" mpls 200;
              route eth 02:00:00:00:00:02 vlan 11 via 192.0.2.1 dev \"vx0\" mpls 200;
              route eth 00:00:00:00:00:00 vlan 11 via 192.0.2.2 dev \"vx0\" mpls 200; }
            protocol bridge b { eth { table et; export all; }; bridge device \"br0\"; vlan filtering; scan time 0 s; }");
        cmd("/sbin/bridge vlan add dev vx0 vid 10");
        cmd("/sbin/bridge vlan add dev vx0 vid 11");
        wait_log(&mut l, "Synced");
        l.command("reload in b");
        let log = wait_log(&mut l, "Pruning");
        assert_eq!(log_of(&log, "File exists"), [""; 0], "installed again by a scan");
        let tunnel = [
            "00 dev vx0 dst 192.0.2.2 vni 200 self permanent",
            "01 dev vx0 dst 192.0.2.1 vni 200 self permanent",
            "02 dev vx0 dst 192.0.2.1 vni 200 self permanent",
        ];
        let of_tunnel = || entries().into_iter().filter(|e| e.contains(" dst ")).collect::<Vec<_>>();
        assert_eq!(of_tunnel(), tunnel);
        l.command("disable st");
        l.settle();
        assert_eq!(entries(), [""; 0]);
    }

    /// The protocol waits for the right device and starts when it is there.
    fn waiting_for_the_bridge() {
        cmd("ip link add br0 type dummy");
        cmd("ip link set br0 up");
        let text = |name, options: &str| format!("protocol bridge {name} {{ eth {{ table et; }}; bridge device \"br0\"; {options} }}");
        let filtering = text("a", "vlan filtering; scan time 1 s;");
        let mut l = lab(&filtering);
        wait_log(&mut l, "a: Interface br0 is not a bridge");
        cmd("ip link del br0");
        cmd("ip link add br0 type bridge");
        cmd("ip link set br0 up");
        wait_log(&mut l, "a: Mismatch in VLAN filtering");
        cmd("ip link set br0 type bridge vlan_filtering 1");
        wait_log(&mut l, "a: Synced");
        // Another instance gets it only when the first one is over.
        config(&mut l, &format!("{filtering} {}", text("b", "")));
        wait_log(&mut l, "b: Bridge device br0 already registered by a");
        l.command("disable a");
        wait_log(&mut l, "b: Synced");
        l.command("disable b");
        l.command("enable a");
        wait_log(&mut l, "a: Synced");
        cmd("ip link set br0 type bridge vlan_filtering 0");
        wait_log(&mut l, "a: Mismatch in VLAN filtering");
        assert_eq!(l.state("a"), "start");
    }

    /// Notifications about our own changes do not fill the buffer, and changes of others are
    /// not lost among them.
    fn many_own_changes() {
        prepare("", "id 100 local 127.0.0.1");
        for i in 1..=3 {
            cmd(&format!("/sbin/bridge fdb add 02:00:00:00:00:{:02x} dev d0 master static", 2 * i));
        }
        let routes = |numbers: std::ops::Range<u32>| {
            let route = |i: u32| format!("route eth 02:00:00:00:{:02x}:{:02x} via 192.0.2.1 dev \"vx0\";", i >> 8, i & 255);
            numbers.map(route).collect::<Vec<_>>().join("\n")
        };
        let mut l = lab(&format!(
            "protocol static st {{ disabled; eth {{ table et; preference 150; }}; {} }}
             protocol bridge b {{ eth {{ table et; export all; }}; bridge device \"br0\"; scan time 1000 s; }}",
            routes(1..2000),
        ));
        wait_log(&mut l, "Synced");
        let local = |l: &Lab| imported(l).iter().filter(|r| r.contains("%d0") && r.starts_with("02:00:00:00:00:0")).count();
        assert_eq!(local(&l), 3);
        l.log();
        // Three of them replace entries which are imported.
        l.command("enable st");
        assert_eq!(local(&l), 0);
        assert_eq!(entries().len(), 2 * 1999);
        l.command("disable st");
        assert_eq!(entries().len(), 0);
        // Later changes are noticed.
        let ch = l.proto("b").channels[0];
        let before = l.channel("b").stats.imp_routes;
        cmd("/sbin/bridge fdb add 02:00:00:00:00:08 dev d0 master static");
        l.run_until("local address", |c| c.channels[ch].stats.imp_routes > before);
        assert_eq!(local(&l), 1);
        let log = l.log();
        assert_eq!((log_of(&log, "Kernel dropped"), log_of(&log, "Scanning")), (vec![], vec![]));
    }

    fn time_of_scans() {
        prepare("", "id 100 local 127.0.0.1");
        let text = |time| format!("protocol bridge b {{ eth {{ table et; }}; bridge device \"br0\"; scan time {time}; }}");
        let mut l = lab(&text("100 s"));
        wait_log(&mut l, "Synced");
        let id = l.channel("b").proto;
        l.run(|c| c.krt_unwatch(id));
        let before = imported(&l);
        cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static");
        Lab::skip_time(Btime::secs(20));
        l.settle();
        assert_eq!(imported(&l), before);
        config(&mut l, &text("10 s"));
        Lab::skip_time(Btime::secs(11));
        l.settle();
        assert_eq!(imported(&l).len(), before.len() + 1);
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        Lab::skip_time(Btime::secs(11));
        l.settle();
        assert_eq!(imported(&l), before);
    }
}
