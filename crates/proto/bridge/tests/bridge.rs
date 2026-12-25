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
/// Entries installed by the daemon, sorted. The kernel adds copies for the default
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

    fn entries_for_routes() {
        prepare("", "id 100 local 127.0.0.1");
        // Entries left by a previous run
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev d0 master extern_learn");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev vx0 self extern_learn dst 192.0.2.9");
        cmd("/sbin/bridge fdb append 00:00:00:00:00:00 dev vx0 self extern_learn dst 192.0.2.9");
        cmd("/sbin/bridge fdb append 00:00:00:00:00:00 dev vx0 self extern_learn dst 192.0.2.1");
        let bridge = "protocol bridge b { eth { table et; export all; }; bridge device \"br0\"; scan time 60 s; }";
        let route = |r: &str| format!("protocol static st {{ eth {{ table et; }}; {r} }} {bridge}");
        let all = "route eth 02:00:00:00:00:01 via \"d0\";
            route eth 02:00:00:00:00:02 via 192.0.2.1 dev \"vx0\" mpls 100;
            route eth 02:00:00:00:00:03 via 192.0.2.1 dev \"vx0\" mpls 200;
            route eth 02:00:00:00:00:04 blackhole;
            route eth 02:00:00:00:00:05 vlan 3 via \"d0\";
            route eth 02:00:00:00:00:06 via \"lo\";
            route eth 00:00:00:00:00:00 via 192.0.2.1 dev \"vx0\" mpls 100;";
        let mut l = lab(&route(all));
        let log = wait_log(&mut l, "Synced");
        let good = [
            "00 dev vx0 dst 192.0.2.1 self permanent",
            "01 dev d0 master br0",
            "02 dev vx0 dst 192.0.2.1 self permanent",
            "02 dev vx0 master br0",
            "03 dev vx0 dst 192.0.2.1 vni 200 self permanent",
            "03 dev vx0 master br0",
        ];
        assert_eq!(entries(), good);
        assert_eq!(log_of(&log, "09 dev"), ["b: 09 dev d0: deleting", "b: 09 dev vx0 dst 192.0.2.9 vni 100: deleting"]);
        // The right one was found.
        assert_eq!(log_of(&log, "dst 192.0.2.1 vni 100: seen").len(), 1);
        assert_eq!(log_of(&log, "not a port"), ["b: Interface lo is not a port of the bridge"]);

        // Nothing is written by another scan, unless somebody else changes entries.
        l.command("reload in b");
        let log = wait_log(&mut l, "Prunning");
        assert_eq!(log_of(&log, "seen").len(), 6);
        assert!(log_of(&log, "ing\"").is_empty() && log_of(&log, "updating").is_empty(), "{log:#?}");
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        cmd("/sbin/bridge fdb replace 02:00:00:00:00:03 dev vx0 self extern_learn dst 192.0.2.7 vni 200");
        l.command("reload in b");
        wait_log(&mut l, "Prunning");
        assert_eq!(entries(), good);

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
        assert_eq!(entries(), changed);
        // Nothing is left.
        l.log();
        l.command("disable b");
        assert_eq!(entries(), [""; 0]);
        assert_eq!(log_of(&l.log(), "deleting").len(), 3);
    }

    /// A local entry replaces the remote one and the other way round.
    fn moved_address() {
        prepare("", "id 100 local 127.0.0.1");
        let text = |pref| format!("protocol static st {{ eth {{ table et; preference {pref}; }};
              route eth 02:00:00:00:00:01 via 192.0.2.1 dev \"vx0\"; }}
            protocol bridge b {{ eth {{ table et; export all; }}; bridge device \"br0\"; }}");
        let mut l = lab(&text(80));
        wait_log(&mut l, "Synced");
        let remote = ["01 dev vx0 dst 192.0.2.1 self permanent", "01 dev vx0 master br0"];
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
            wait_log(l, "Prunning")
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
        // Left by an earlier run, in a network which nobody has here now
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev vx0 dst 192.0.2.9 vni 999 src_vni 999 self extern_learn");
        // Identifiers are swapped.
        let log = send(&mut l, true, &[(10, 110), (11, 100)]);
        assert!(!entries().iter().any(|e| e.starts_with("09")), "{:?}", entries());
        assert_eq!(log_of(&log, "Netlink"), [""; 0]);
        assert_eq!(vlans("vx0"), "vx0 10 11 | vx0 10 110 11 100");
        send(&mut l, false, &[(11, 0)]);
        l.settle();
        assert_eq!(vlans("vx0"), "vx0 10 | vx0 10 110");
        // All changes are taken back at the end.
        l.command("disable b");
        assert_eq!(vlans("vx0"), "vx0 1 PVID Egress Untagged | ");
        assert_eq!(entries(), [""; 0]);
    }

    /// Entries which do not say what the VLAN is: the device has no mapping for them.
    fn tunnel_without_mapping() {
        prepare("vlan_filtering 1", "external");
        let mut l = lab("protocol static st { eth { table et; };
              route eth 02:00:00:00:00:01 vlan 10 via 192.0.2.1 dev \"vx0\" mpls 200;
              route eth 02:00:00:00:00:02 vlan 11 via 192.0.2.1 dev \"vx0\" mpls 200;
              route eth 00:00:00:00:00:00 vlan 11 via 192.0.2.2 dev \"vx0\" mpls 200; }
            protocol bridge b { eth { table et; export all; }; bridge device \"br0\"; vlan filtering; scan time 50 ms; }");
        cmd("/sbin/bridge vlan add dev vx0 vid 10");
        cmd("/sbin/bridge vlan add dev vx0 vid 11");
        wait_log(&mut l, "Synced");
        let mut log = vec![];
        for _ in 0..4 {
            // The end of a scan, and the beginning of the next one
            log.extend(wait_log(&mut l, "Prunning"));
            log = wait_log(&mut l, "Scanning").into_iter().chain(log).collect();
        }
        assert_eq!(log_of(&log, "File exists"), [""; 0], "installed again by every scan");
        assert!(log_of(&log, "vni 200: seen").len() >= 9, "{log:#?}");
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

    /// Notifications which are lost again and again do not postpone the scan.
    fn scan_during_many_changes() {
        prepare("", "id 100 local 127.0.0.1");
        let mut l = lab("protocol bridge b { eth { table et; }; bridge device \"br0\"; scan time 100 s; }");
        wait_log(&mut l, "Synced");
        l.run(|core| core.krt_set_rx_buffer(1));
        let changes = |what| (1..60).map(|i| format!("fdb {what} 02:00:00:00:01:{i:02x} dev d0 master static\n")).collect::<String>();
        let path = std::env::temp_dir().join(format!("bird-bridge-{}", std::process::id()));
        std::fs::write(&path, changes("add") + &changes("del")).unwrap();
        let mut log = vec![];
        let start = std::time::Instant::now();
        while start.elapsed().as_millis() < 2300 {
            cmd(&format!("/sbin/bridge -batch {}", path.display()));
            l.wait(Btime::millis(10));
            log.extend(l.log());
        }
        std::fs::remove_file(&path).unwrap();
        assert!(log_of(&log, "Kernel dropped").len() > 2, "{log:#?}");
        assert!(log_of(&log, "Scanning").len() > 1, "{log:#?}");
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
             protocol static others {{ disabled; eth {{ table et; preference 150; }}; {} }}
             protocol bridge b {{ eth {{ table et; export all; }}; bridge device \"br0\"; scan time 1000 s; }}",
            routes(1..2000),
            routes(3000..3001),
        ));
        wait_log(&mut l, "Synced");
        let local = |l: &Lab| imported(l).iter().filter(|r| r.contains("%d0") && r.starts_with("02:00:00:00:00:0")).count();
        assert_eq!(local(&l), 3);
        l.log();
        // Three of them replace entries which are imported.
        l.command("enable st");
        let mut log = vec![];
        for _ in 0..1000 {
            log.extend(l.log());
            if local(&l) == 0 {
                break;
            }
            l.wait(Btime::millis(5));
        }
        assert_eq!(local(&l), 0);
        assert_eq!(entries().len(), 2 * 1999);
        l.command("disable st");
        l.wait(Btime::millis(300));
        assert_eq!(entries().len(), 0);
        // Later changes are noticed.
        cmd("/sbin/bridge fdb add 02:00:00:00:00:08 dev d0 master static");
        for _ in 0..1000 {
            if local(&l) == 1 {
                break;
            }
            l.wait(Btime::millis(5));
        }
        assert_eq!(local(&l), 1);
        log.extend(l.log());
        assert_eq!((log_of(&log, "Kernel dropped"), log_of(&log, "Scanning")), (vec![], vec![]));
    }

    fn time_of_scans() {
        prepare("", "id 100 local 127.0.0.1");
        let text = |time| format!("protocol bridge b {{ eth {{ table et; }}; bridge device \"br0\"; scan time {time}; }}");
        let mut l = lab(&text("100 s"));
        wait_log(&mut l, "Synced");
        l.wait(Btime::millis(30));
        assert_eq!(log_of(&l.log(), "Scanning"), [""; 0]);
        config(&mut l, &text("10 ms"));
        wait_log(&mut l, "Scanning");
        wait_log(&mut l, "Scanning");
        assert_eq!(l.state("b"), "up");
    }
}
