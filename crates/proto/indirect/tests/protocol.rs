//! Life of protocol `indirect` and of its labels.

use bird_core::hostcache::Via;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::path::PATHS;
use bird_testkit::{Lab, DUMMY};

/// Has just a channel. Tests say what the kernel can do.
static KERNEL: ProtoClass = ProtoClass {
    name: "Kernel",
    template: "kernel",
    id: ProtoClassId::Kernel,
    start_keywords: &["kernel"],
    init: |core, id, cf| {
        cf.channels.iter().for_each(|c| _ = core.proto_add_channel(id, c));
        Box::new(Kernel { id })
    },
    ..DUMMY
};
struct Kernel {
    id: ProtoId,
}
impl Proto for Kernel {
    proto_common!();
}
const CLASSES: &[&ProtoClass] = &[
    &KERNEL,
    &bird_proto_indirect::INDIRECT,
    &bird_proto_l3vpn::L3VPN,
    &bird_proto_pipe::PIPE,
    &bird_proto_static::STATIC,
    &PATHS,
];
const LOOPBACK: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::LOOPBACK);

fn lab() -> Lab {
    let mut lab = Lab::new(CLASSES);
    lab.iface_flags("lo", 1, LOOPBACK, &["192.0.2.200/32"]);
    lab.iface("eth1", 2, &["10.0.1.1/24", "2001:db8:1::1/64"]);
    lab
}
/// Services over two routers, whose ways are in the main table
fn config(length: u32, options: &str, services: &str) -> String {
    format!(
        "mpls domain d {{ label range few {{ start 100; length {length}; }}; }} mpls table mtab; ipv4 table svc;
         protocol indirect i {{ mpls {{ table mtab; label range few; {options} }}; }}
         protocol static core {{ ipv4; route 192.0.2.1/32 via 10.0.1.2; route 192.0.2.2/32 via 10.0.1.3; }}
         protocol static st {{ ipv4 {{ table svc; }}; igp table master4; gateway indirect; {services} }}"
    )
}
const SERVICES: &str = "route 10.1.0.0/16 recursive 192.0.2.1; route 10.2.0.0/16 recursive 192.0.2.1 mpls 7;
     route 10.3.0.0/16 recursive 192.0.2.2; route 10.4.0.0/16 recursive 192.0.2.3;";

/// Warnings, but not those about the clock which was moved
fn warnings(lab: &mut Lab) -> Vec<String> {
    lab.log_level(Level::Warn).into_iter().filter(|m| !m.starts_with("I/O loop")).collect()
}
/// The timer of the protocol fires.
fn later(lab: &mut Lab) {
    Lab::skip_time(Btime::secs(11));
    lab.wait(Btime::millis(1));
    lab.settle();
}

#[test]
fn labels_of_routers() {
    let mut l = lab();
    l.configure(&config(10, "", SERVICES));
    let services = [
        "10.1.0.0/16 unicast %lo mpls 100 [st]",
        "10.2.0.0/16 unicast %lo mpls 100/7 [st]",
        "10.3.0.0/16 unicast %lo mpls 101 [st]",
        "10.4.0.0/16 unreachable [st]",
    ];
    assert_eq!(l.routes("svc"), services);
    let labels = ["100 unicast 10.0.1.2%eth1 [i]", "101 unicast 10.0.1.3%eth1 [i]"];
    assert_eq!(l.routes("mtab"), labels);
    assert_eq!(l.state("i"), "up");
    assert!(l.cli("show protocols").contains("2 routers"));

    // Another path changes the label route only.
    let moved =
        config(10, "", SERVICES).replace("192.0.2.1/32 via 10.0.1.2", "192.0.2.1/32 via 10.0.1.9 mpls 55");
    let changes = l.table("svc").last_rt_change;
    Lab::skip_time(Btime::secs(1));
    l.configure(&moved);
    assert_eq!(l.table("svc").last_rt_change, changes, "routes of services have changed");
    assert_eq!(l.routes("mtab")[0], "100 unicast 10.0.1.9%eth1 mpls 55 [i]");
    // Without a way, the label waits for its return.
    l.configure(&config(10, "", SERVICES).replace("route 192.0.2.1/32 via 10.0.1.2;", ""));
    assert_eq!(
        (&*l.routes("svc")[0], &*l.routes("mtab")[0]),
        ("10.1.0.0/16 unreachable [st]", "100 unreachable [i]")
    );
    l.configure(&config(10, "", SERVICES));
    assert_eq!(
        (l.routes("svc"), l.routes("mtab")),
        (services.map(String::from).into(), labels.map(String::from).into())
    );

    // A label without routes is returned, and another router gets another one.
    let of = |net: u8, router: u8| format!("route 10.{net}.0.0/16 recursive 192.0.2.{router};");
    l.configure(&config(10, "", &of(1, 1)));
    later(&mut l);
    assert_eq!(l.routes("mtab"), &labels[..1]);
    assert!(l.cli("show mpls labels 101").contains("returned, free in"), "{}", l.cli("show mpls labels 101"));
    l.configure(&config(10, "", &(of(1, 1) + &of(2, 2))));
    assert_eq!(l.routes("mtab"), ["100 unicast 10.0.1.2%eth1 [i]", "102 unicast 10.0.1.3%eth1 [i]"]);
}

/// Two neighbors on a link may announce the same address with link-local ones of their own (RFC 2545 3). They are
/// different next hops.
#[test]
fn link_local_addresses() {
    let mut l = lab();
    let flags = IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTIACCESS;
    l.iface_flags("eth1", 2, flags, &["2001:db8:1::1/64"]);
    l.configure(&(config(10, "", "") + "protocol static { ipv6; route 2001:db8:1::/64 via \"eth1\"; }"));
    let table = |l: &Lab, name: &str| l.core.tables.iter().find(|(_, t)| t.name == name).unwrap().0;
    let via = Via { tables: [table(&l, "master6")].into_iter().collect(), indirect: true };
    let ip = |s: &str| IpAddr::parse(s).unwrap();
    let dep = table(&l, "svc");
    let entries: Vec<_> = ["fe80::1", "fe80::2", "fe80::1"]
        .map(|link| {
            l.run(|core| core.rt_get_hostentry_via(&via, ip("2001:db8:1::9"), ip(link), dep)).unwrap()
        })
        .into();
    l.settle();
    assert!(Rc::ptr_eq(&entries[0], &entries[2]));
    assert_eq!(l.routes("mtab"), ["100 unicast fe80::1%eth1 [i]", "101 unicast fe80::2%eth1 [i]"]);
}

/// The option of static routes changes without a restart.
#[test]
fn option_of_static_routes() {
    let mut l = lab();
    let services = "route 10.1.0.0/16 recursive 192.0.2.1; route 10.2.0.0/16 blackhole;";
    let with = |gateway: &str| config(10, "", services).replace("gateway indirect", gateway);
    for (gateway, way) in
        [("gateway recursive", "10.0.1.2%eth1"), ("gateway indirect", "%lo mpls 100")].repeat(2)
    {
        l.log();
        l.configure(&with(gateway));
        assert_eq!(
            l.routes("svc"),
            [&format!("10.1.0.0/16 unicast {way} [st]"), "10.2.0.0/16 blackhole [st]"]
        );
        assert!(!l.log().iter().any(|m| m.contains("Restarting")));
    }
}

/// Filters see where packets go at first.
#[test]
fn next_hops_in_filters() {
    let mut l = lab();
    let filter = "table svc; import where ifname = \"lo\" && gw = ::; }";
    l.configure(&config(10, "", SERVICES).replace("table svc; }", filter));
    let routes = l.routes("svc");
    assert!(routes.len() == 3 && routes.iter().all(|r| r.contains("%lo mpls 10")), "{routes:?}");
}

/// Without the protocol, and in all states when it cannot work, routes have their usual next hops.
#[test]
fn without_labels() {
    let mut l = lab();
    let services = "route 10.1.0.0/16 recursive 192.0.2.1; route 10.2.0.0/16 recursive 192.0.2.2 mpls 7;";
    let usual = ["10.1.0.0/16 unicast 10.0.1.2%eth1 [st]", "10.2.0.0/16 unicast 10.0.1.3%eth1 mpls 7 [st]"];
    let labelled = ["10.1.0.0/16 unicast %lo mpls 100 [st]", "10.2.0.0/16 unicast %lo mpls 101/7 [st]"];
    l.configure(
        &config(10, "", services).replace("protocol indirect i {", "protocol indirect i { disabled;"),
    );
    assert_eq!(l.routes("svc"), usual);
    l.command("enable i");
    assert_eq!(l.routes("svc"), labelled);
    l.command("disable i");
    assert_eq!(
        (l.routes("svc"), l.routes("mtab").len(), l.state("i")),
        (usual.map(String::from).into(), 0, "down")
    );
    // Labels rest after that.
    assert!(l.cli("show mpls labels 100").contains("returned, free in"), "{}", l.cli("show mpls labels 100"));
    l.command("enable i");
    assert_eq!(
        l.routes("svc"),
        ["10.1.0.0/16 unicast %lo mpls 102 [st]", "10.2.0.0/16 unicast %lo mpls 103/7 [st]"]
    );

    // The kernel drops everything for `lo` when it goes down.
    l.iface_flags("lo", 1, IfFlags::LOOPBACK, &["192.0.2.200/32"]);
    assert_eq!(l.routes("svc"), usual);
    assert!(l.cli("show protocols").contains("Interface lo is down"));
    assert_eq!(l.routes("mtab").len(), 2, "labels stay");
    l.iface_flags("lo", 1, LOOPBACK, &["192.0.2.200/32"]);
    assert_eq!(
        l.routes("svc"),
        ["10.1.0.0/16 unicast %lo mpls 102 [st]", "10.2.0.0/16 unicast %lo mpls 103/7 [st]"]
    );
    assert_eq!(warnings(&mut l), [""; 0]);
}

/// What protocol `kernel` says decides when labels are used. The administrator hears once what is missing.
#[test]
fn obstacles_in_the_kernel() {
    use bird_core::mpls::MplsKernel;
    let mut l = lab();
    let services = "route 10.1.0.0/16 recursive 192.0.2.1; route 10.2.0.0/16 recursive 192.0.2.2;";
    let text = |table: &str| {
        let kernel = format!("mpls table mtab2; protocol kernel k {{ mpls {{ table {table}; }}; }}");
        config(10, "", services).replace("protocol indirect i {", "protocol indirect i { disabled;") + &kernel
    };
    l.configure(&text("mtab2"));
    let kernel = l.proto("k").id;
    let ready =
        MplsKernel { present: true, limit: 101, loopback: true, is_ready: true, ..MplsKernel::default() };
    l.run(|core| core.mpls_serve(kernel, MplsKernel::default(), Rc::new(|_, _| {})));
    l.command("enable i");
    let state = |l: &mut Lab, k: MplsKernel| {
        l.run(|core| core.mpls_kernel_changed(kernel, k));
        l.settle();
        let shown = l.cli("show protocols \"i\"").lines().nth(1).unwrap()[5..].to_string();
        let words: Vec<_> = shown.split_whitespace().collect();
        let warnings = warnings(l);
        assert!(l.routes("svc").iter().all(|r| r.contains("eth1")));
        (words[3].to_string(), words[5..].join(" "), warnings)
    };
    let no_mpls = "Kernel has no MPLS";
    let is = |text: &str, logged: &str| {
        let log = if logged.is_empty() {
            vec![]
        } else {
            vec![format!("i: Routes have usual next hops: {logged}")]
        };
        ("start".to_string(), text.to_string(), log)
    };
    assert_eq!(state(&mut l, MplsKernel { present: true, ..MplsKernel::default() }), is(no_mpls, no_mpls));
    assert_eq!(state(&mut l, MplsKernel { is_ready: false, ..ready }), is("Waiting for protocol kernel", ""));
    let dropped = "Kernel drops packets with labels from lo";
    assert_eq!(state(&mut l, MplsKernel { loopback: false, ..ready }), is(dropped, dropped));
    // Its label routes come from another table.
    let foreign = "No protocol kernel has the table mtab for labels";
    assert_eq!(state(&mut l, ready), is(foreign, foreign));
    l.configure(&text("mtab"));
    l.command("enable i");
    // This test has no connection to a kernel.
    let refused = "Kernel refuses next hop objects with labels (Transport endpoint is not connected)";
    assert_eq!(state(&mut l, ready), is(refused, refused));
    for _ in 0..3 {
        later(&mut l);
    }
    assert_eq!((l.state("i"), warnings(&mut l)), ("start", vec![]));
}

/// Without the protocol, nobody looks after routers regularly. Those without routes are forgotten with the next
/// change of a path.
#[test]
fn forgotten_routers() {
    let mut l = lab();
    let text = |router: u8, gw: u8| {
        let routes = format!("route 10.1.0.0/16 recursive 192.0.2.{router};");
        let text =
            config(10, "", &routes).replace("protocol indirect i {", "protocol indirect i { disabled;");
        text.replace("192.0.2.1/32 via 10.0.1.2", &format!("192.0.2.1/32 via 10.0.1.{gw}"))
    };
    l.configure(&text(1, 2));
    l.configure(&text(2, 2));
    l.configure(&text(2, 9));
    let routers: Vec<_> = l.core.egress_routers().iter().map(|r| r.addr.to_string()).collect();
    assert_eq!(routers, ["192.0.2.2"]);
}

/// Labels of the path need place, too. The first one replaces that of the router.
#[test]
fn narrow_links() {
    let mut l = lab();
    let text = |mtu| {
        let text = config(10, "", SERVICES)
            .replace("label range few;  };", &format!("label range few; }}; mtu {mtu};"));
        text.replace("192.0.2.1/32 via 10.0.1.2", "192.0.2.1/32 via 10.0.1.2 mpls 55/56/57")
    };
    l.configure(&text(1492));
    later(&mut l);
    assert_eq!(warnings(&mut l), [""; 0]);
    l.configure(&text(1493));
    later(&mut l);
    let message =
        "i: Packets of 1501 octets to 192.0.2.1 do not fit into eth1 with the MTU 1500, see option mtu";
    assert_eq!(warnings(&mut l), [message]);
    later(&mut l);
    assert_eq!(warnings(&mut l), [""; 0], "it is said once");
}

/// There are fewer labels than routers.
#[test]
fn no_free_labels() {
    let mut l = lab();
    let services = "route 10.1.0.0/16 recursive 192.0.2.1; route 10.2.0.0/16 recursive 192.0.2.2;";
    l.configure(&config(1, "", services));
    let usual = |l: &Lab| l.routes("svc").iter().filter(|r| r.contains("eth1")).count();
    let message = "i: No label is free for 192.0.2.2, its routes have usual next hops";
    assert_eq!((usual(&l), warnings(&mut l)), (1, vec![message.to_string()]));
    for _ in 0..3 {
        later(&mut l);
    }
    // Once for each reason
    assert_eq!(
        (usual(&l), warnings(&mut l)),
        (1, vec!["i: 1 of 1 labels are used, define a longer 'label range' in the MPLS domain".into()])
    );
    // The first one is not needed any more, and its label has rested.
    l.configure(&config(1, "", "route 10.2.0.0/16 recursive 192.0.2.2;"));
    for _ in 0..4 {
        later(&mut l);
    }
    assert_eq!(l.routes("svc"), ["10.2.0.0/16 unicast %lo mpls 100 [st]"]);
    // Others get labels when there are more.
    l.configure(&config(1, "", services));
    assert_eq!(usual(&l), 1);
    l.configure(&config(5, "", services));
    assert_eq!(usual(&l), 0);
    // Those which are used now do not belong to this range.
    l.configure(&config(5, "", services).replace("start 100", "start 500"));
    later(&mut l);
    let labels: Vec<_> = l.routes("mtab").iter().map(|r| r[..4].to_string()).collect();
    assert_eq!((usual(&l), labels), (0, ["500 ", "501 "].map(String::from).into()));
}

/// The kernel accepts fewer labels than before, and more again. Nobody waits for the next look at labels.
#[test]
fn another_limit_of_labels() {
    use bird_core::mpls::MplsKernel;
    let mut l = lab();
    let services = "route 10.1.0.0/16 recursive 192.0.2.1; route 10.2.0.0/16 recursive 192.0.2.2;";
    let change = |l: &mut Lab, services: &str| {
        l.configure(&(config(20, "", services) + "protocol kernel k { mpls { table mtab; }; }"));
    };
    // Protocol `indirect` begins before there is a kernel, which this test does not have.
    l.configure(&config(20, "", services));
    change(&mut l, services);
    let kernel = l.proto("k").id;
    let with =
        |limit| MplsKernel { present: true, limit, loopback: true, is_ready: true, ..MplsKernel::default() };
    l.run(|core| core.mpls_serve(kernel, with(1000), Rc::new(|_, _| {})));
    l.settle();
    let labels = |l: &Lab| {
        let of_label = |r: String| {
            r.split("%lo mpls ").nth(1).map_or(0, |t| t.split(' ').next().unwrap().parse().unwrap())
        };
        let list: Vec<u32> = l.routes("svc").into_iter().map(of_label).collect();
        // Only those which are used have a route.
        assert_eq!(l.routes("mtab").len(), list.iter().filter(|label| **label > 0).count());
        list
    };
    assert_eq!(labels(&l), [100, 101]);
    // The labels are free again before the others are needed.
    change(&mut l, "");
    later(&mut l);
    change(&mut l, services);
    assert_eq!(labels(&l), [102, 103]);
    // They have rested.
    (0..3).for_each(|_| later(&mut l));
    warnings(&mut l);
    let limit = |l: &mut Lab, limit| {
        l.run(|core| core.mpls_kernel_changed(kernel, with(limit)));
        l.settle();
        (labels(l), warnings(l))
    };
    assert_eq!(limit(&mut l, 102), (vec![100, 101], vec![]));
    let message = "i: Kernel accepts only labels below 101, so there is none for 192.0.2.2, its routes have usual next hops";
    assert_eq!(limit(&mut l, 101), (vec![100, 0], vec![message.to_string()]));
    assert_eq!(limit(&mut l, 1000), (vec![100, 104], vec![]));
}

/// A table goes away with the last routes whose next hops were looked for there. The label route is the last
/// one which needs it.
#[test]
fn removed_tables() {
    let mut l = lab();
    let igp = |more: &str| {
        format!(
            "mpls domain d; mpls table mtab; protocol indirect i {{ mpls {{ table mtab; }}; }}
             protocol static x {{ ipv4; route 10.9.0.0/16 blackhole; }} {more}"
        )
    };
    let more = "ipv4 table lsp4; protocol static core { ipv4 { table lsp4; }; route 192.0.2.1/32 via 10.0.1.2; }
         protocol static st { ipv4; igp table lsp4, master4; gateway indirect; route 10.1.0.0/16 recursive 192.0.2.1; }";
    for _ in 0..2 {
        l.configure(&igp(more));
        assert_eq!(l.routes("mtab").len(), 1);
        l.configure(&igp(""));
        later(&mut l);
        assert_eq!(l.routes("mtab").len(), 0);
        assert!(!l.core.tables.iter().any(|(_, t)| t.name == "lsp4"), "the table is still there");
        l.configure(&igp(more));
        // Together with the protocol
        l.configure("protocol static x { ipv4; route 10.9.0.0/16 blackhole; }");
        later(&mut l);
        assert_eq!(l.core.tables.iter().filter(|(_, t)| !t.internal).count(), 2, "only the usual tables");
    }
    let log = l.log();
    assert!(!log.iter().any(|m| m.contains("Hostcache") || m.contains("not leased")), "{log:?}");
}

/// A change of an option replaces a table by another one. The end of the reconfiguration does not wait until the
/// timer looks for labels which nobody needs.
#[test]
fn replaced_tables() {
    use bird_core::conf::CommitResult;
    let mut l = lab();
    let config = |options: &str| {
        format!(
            "mpls domain d; mpls table mtab; ipv4 table lsp4 {{ {options} }}; protocol indirect i {{ mpls {{ table mtab; }}; }}
             protocol static paths {{ ipv4 {{ table lsp4; }}; route 192.0.2.7/32 via 10.0.1.2; }}
             protocol static core {{ ipv4; route 192.0.2.1/32 via 10.0.1.2; }}
             protocol static st {{ ipv4; igp table lsp4, master4; gateway indirect; route 10.1.0.0/16 recursive 192.0.2.1; }}"
        )
    };
    for options in ["", "sorted;", "", "sorted;"] {
        l.configure(&config(options));
        assert_eq!(l.core.config_status().0, CommitResult::Done, "{options}");
        assert_eq!((l.routes("master4").len(), l.routes("mtab").len()), (2, 1));
    }
}

/// The daemon ends while routes have labels, or while the protocol waits until none has. There are so many
/// routes that they are gone after the ways to their routers.
#[test]
fn end_of_the_daemon() {
    let route = |i| format!("route 10.{}.{}.0/24 recursive 192.0.2.{};", i / 256, i % 256, 1 + i % 2);
    let services: String = (0..5000).map(route).collect();
    for command in ["show status", "disable i"] {
        let mut l = lab();
        l.configure(&config(10, "", &services));
        assert_eq!(l.routes("mtab").len(), 2);
        l.cli(command);
        l.command("down");
        l.run_until("the end", |core| core.protos.iter().next().is_none());
        assert_eq!(l.log_level(Level::Err), [""; 0], "after {command}");
    }
}

/// Nobody would find the way of packets with a label whose route is refused.
#[test]
fn refused_label_routes() {
    let mut l = lab();
    l.configure(&config(10, "import where net.label != 101;", SERVICES));
    let routes = l.routes("svc");
    assert_eq!(routes[0], "10.1.0.0/16 unicast %lo mpls 100 [st]");
    assert_eq!(routes[2], "10.3.0.0/16 unicast 10.0.1.3%eth1 [st]");
    let log = warnings(&mut l);
    assert!(log.iter().any(|m| m == "i: A filter or a limit refuses the label route for 192.0.2.2, its routes have usual next hops"), "{log:?}");
    // Another filter is tried at once.
    l.configure(&config(10, "", SERVICES));
    assert_eq!(l.routes("svc")[2], "10.3.0.0/16 unicast %lo mpls 102 [st]");
    // One which refuses a label in use must not leave packets without a way.
    l.configure(&config(10, "import where net.label != 100;", SERVICES));
    let routes = l.routes("svc");
    assert_eq!(
        routes[1..3],
        ["10.2.0.0/16 unicast 10.0.1.2%eth1 mpls 7 [st]", "10.3.0.0/16 unicast %lo mpls 102 [st]"]
    );
    let lost = "i: Route of label 100 for 192.0.2.1 is not in the kernel, its routes have usual next hops";
    assert_eq!(warnings(&mut l), [lost]);
    l.configure(&config(10, "", SERVICES));
    later(&mut l);
    assert_eq!(l.routes("svc")[1], "10.2.0.0/16 unicast %lo mpls 100/7 [st]");
}

/// Two instances follow each other. All label routes of the first one stay until nobody uses them.
#[test]
fn another_protocol() {
    let mut l = lab();
    l.configure(&config(10, "", SERVICES));
    let error = l.config_error(&(config(10, "", "") + "protocol indirect j { mpls { table mtab; }; }"));
    assert_eq!(error, "There is a protocol indirect already, i");
    l.configure(&config(10, "", SERVICES).replace("indirect i", "indirect j"));
    l.run_until("the other protocol", |core| {
        let find = |name: &str| core.protos.iter().any(|(_, p)| &*p.name == name && p.state == PState::Up);
        find("j")
    });
    later(&mut l);
    assert_eq!(l.routes("mtab"), ["102 unicast 10.0.1.2%eth1 [j]", "103 unicast 10.0.1.3%eth1 [j]"]);
    assert_eq!(l.routes("svc")[1], "10.2.0.0/16 unicast %lo mpls 102/7 [st]");
}

#[test]
fn errors() {
    let mut l = lab();
    let mut error = |text: &str| l.config_error(&format!("mpls domain d; mpls table mtab; {text}"));
    assert_eq!(
        error("protocol indirect { }"),
        "Protocol indirect needs the channel 'mpls { table <name>; }' for its labels"
    );
    assert_eq!(
        error("protocol indirect { mpls { table mtab; }; mtu 1000; }"),
        "MTU must be in range 1280-65520"
    );
    assert_eq!(
        error("protocol indirect { vrf \"red\"; mpls { table mtab; }; }"),
        "Protocol indirect works for all VRFs, remove the option 'vrf'"
    );
    assert_eq!(
        error("ipv6 sadr table s6; protocol static { ipv6 sadr; gateway indirect; }"),
        "Indirect gateway mode is not possible for source-specific routes"
    );
}

/// The administrator may enable a second instance. The one whose labels are in use is shown.
#[test]
fn shown_instance() {
    let first = |l: &mut Lab| l.cli("show indirect").lines().next().unwrap_or("").to_owned();
    let other = "protocol indirect j { disabled; mpls { table mtab; }; } ";
    let behind = config(10, "", SERVICES) + other;
    let before = config(10, "", SERVICES).replace("protocol indirect i", &format!("{other} protocol indirect i"));
    for text in [behind, before] {
        let mut l = lab();
        l.configure(&text);
        assert_eq!(first(&mut l), "1040-i: 2 routers");
        l.command("enable j");
        assert_eq!(l.state("j"), "up");
        assert_eq!(first(&mut l), "1040-i: 2 routers");
        l.command("disable i");
        later(&mut l);
        assert_eq!(first(&mut l), "1040-j: 2 routers");
        // None of them has labels now, but one of them will.
        l.command("disable j");
        l.iface_flags("lo", 1, IfFlags::LOOPBACK, &["192.0.2.200/32"]);
        l.command("enable i");
        assert_eq!(first(&mut l), "1040-i: Interface lo is down");
    }
    // An error is the whole reply, otherwise the next command would get the rest.
    let mut l = lab();
    l.configure("protocol static { ipv4; }");
    let cli = bird_core::cli::Cli::detached();
    let run = l.core.cli_parse(&cli, "show indirect").unwrap();
    run(&mut l.core, &cli);
    assert_eq!(cli.take_output().lines().count(), 1);
}

/// What an administrator sees
#[test]
fn commands() {
    let mut l = lab();
    let text = |l: &mut Lab, command: &str| {
        let out = l.cli(command);
        // Without the codes for clients
        let line =
            |s: &str| s.get(if s.starts_with(' ') { 1 } else { 5 }..).unwrap_or("").trim_end().to_string();
        out.lines().map(line).filter(|l| !l.is_empty()).collect::<Vec<_>>().join("\n")
    };
    l.configure("protocol static { ipv4; }");
    assert_eq!(
        text(&mut l, "show indirect"),
        "There is no protocol indirect, so 'gateway indirect' is the same as 'gateway recursive'"
    );
    let vpn = "vpn4 table vpntab; ipv4 table red4; ipv4 table lsp4;
         protocol paths { ipv4 { table lsp4; }; path 192.0.2.1/32 via 10.0.1.7 mpls 77 metric 20; }
         protocol static v { vpn4 { table vpntab; }; igp table lsp4; gateway indirect; route 1:1 10.9.0.0/16 recursive 192.0.2.1 mpls 300; }";
    l.configure(&(config(10, "", SERVICES) + vpn));
    assert_eq!(
        text(&mut l, "show indirect"),
        "i: 3 routers
Router                     Label     Metric    Routes  Looked for in
192.0.2.1                    100        ---         2  master4
	via 10.0.1.2 on eth1
192.0.2.1                    102         20         1  lsp4
	via 10.0.1.7 on eth1 mpls 77
192.0.2.2                    101        ---         1  master4
	via 10.0.1.3 on eth1
192.0.2.3                    ---        ---         1  master4
	unreachable"
    );
    assert_eq!(
        text(&mut l, "show mpls labels 102"),
        "Label   Protocol         Meaning\n102     i                192.0.2.1 in lsp4\n\tvia 10.0.1.7 on eth1 mpls 77"
    );
    let path = text(&mut l, "show mpls path 192.0.2.1");
    assert!(
        path.contains("192.0.2.1 for routes in mtab, svc: path without labels in table master4"),
        "{path}"
    );
    assert!(path.contains("  i: label 100, label 102"), "{path}");
    assert_eq!(l.routes("vpntab"), ["1:1 10.9.0.0/16 unicast %lo mpls 102/300 [v]"]);
    // Labelled unicast to a router over another one, whose label leads to the same path
    let over = "ipv4 table lu4; protocol static lu { ipv4 { table lu4; }; gateway indirect; igp table lsp4;
           route 192.0.2.7/32 recursive 192.0.2.1 mpls 9; }
         protocol pipe { table lu4; peer table lsp4; import none; export all; }
         protocol static w { vpn4 { table vpntab; }; igp table lsp4; gateway indirect;
           route 1:1 10.8.0.0/16 recursive 192.0.2.7 mpls 301; }";
    l.configure(&(config(10, "", SERVICES) + vpn + over));
    let path = text(&mut l, "show mpls path 192.0.2.7");
    assert_eq!(path.matches("  192.0.2.1: path in table lsp4").count(), 1, "{path}");
    // Two of them lead to each other. Each address is shown once.
    let back = over.replace("mpls 9;", "mpls 9; route 192.0.2.1/32 recursive 192.0.2.7 mpls 8;");
    l.configure(
        &(config(10, "", SERVICES) + vpn + &back)
            .replace("path 192.0.2.1/32 via 10.0.1.7", "path 192.0.2.6/32 via 10.0.1.7"),
    );
    let path = text(&mut l, "show mpls path 192.0.2.7");
    let heads = |a: &str| path.lines().filter(|l| l.trim_start().starts_with(a) && l.contains(':')).count();
    assert_eq!((heads("192.0.2.7"), heads("192.0.2.1")), (1, 1), "{path}");
    // The table of a route without a way
    let route = text(&mut l, "show route 10.4.0.0/16 table svc");
    assert!(route.contains("10.4.0.0/16          unreachable [st"), "{route}");
}

/// Random limits of the kernel, also several ones before anybody can look at the first, with routers which come
/// and go and suspensions of the protocol. At the end of each round, routes have labels below the limit if there are enough, each label
/// has one router and one route, and nothing else stays.
#[test]
fn random_limits() {
    use bird_core::mpls::MplsKernel;
    for seed in 1..20u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        let mut l = lab();
        let core = "route 192.0.2.1/32 via 10.0.1.2; route 192.0.2.2/32 via 10.0.1.3;";
        let more = "route 192.0.2.3/32 via 10.0.1.4; route 192.0.2.4/32 via 10.0.1.5;";
        let text = |mask: u64| {
            let services = (1..5)
                .filter(|i| mask >> (i - 1) & 1 == 1)
                .map(|i| format!("route 10.{i}.0.0/16 recursive 192.0.2.{i};"));
            config(12, "", &services.collect::<String>()).replace(core, &format!("{core} {more}"))
                + "protocol kernel k { mpls { table mtab; export all; }; }"
        };
        l.configure(&text(15).replace("protocol kernel k { mpls { table mtab; export all; }; }", ""));
        l.configure(&text(15));
        let kernel = l.proto("k").id;
        let with = |limit, loopback| MplsKernel {
            present: true,
            limit,
            loopback,
            is_ready: true,
            ..MplsKernel::default()
        };
        l.run(|core| core.mpls_serve(kernel, with(1000, true), Rc::new(|_, _| {})));
        l.settle();
        for round in 0..12 {
            let (mut limit, mut mask) = (1000, 15);
            for _ in 0..=below(4) {
                match below(5) {
                    0 => {
                        mask = below(16);
                        l.commit(&text(mask), bird_core::conf::Reconfig::Hard);
                    }
                    1 => l.run(|core| core.mpls_kernel_changed(kernel, with(limit, false))),
                    2 => l.settle(),
                    _ => {}
                }
                limit = [1000, 1000, 112, 106, 104, 102, 101, 100][below(8) as usize];
                l.run(|core| core.mpls_kernel_changed(kernel, with(limit, true)));
            }
            l.commit(&text(mask), bird_core::conf::Reconfig::Hard);
            l.settle();
            if below(3) == 0 {
                later(&mut l);
            }
            let of_label = |r: &String| {
                r.split("%lo mpls ").nth(1).and_then(|t| t.split(' ').next()?.parse::<u32>().ok())
            };
            let routes = l.routes("svc");
            let mut labels: Vec<u32> = routes.iter().filter_map(of_label).collect();
            labels.sort();
            let entries: Vec<u32> =
                l.routes("mtab").iter().map(|r| r.split(' ').next().unwrap().parse().unwrap()).collect();
            let what = format!("seed {seed}, round {round}, limit {limit}: {routes:?} {entries:?}");
            assert!(labels.iter().all(|label| *label < limit), "{what}");
            assert!(labels.windows(2).all(|w| w[0] != w[1]), "{what}");
            // Routers without routes keep their labels until the next look.
            assert!(labels.iter().all(|label| entries.contains(label)), "{what}");
            later(&mut l);
            let entries: Vec<u32> =
                l.routes("mtab").iter().map(|r| r.split(' ').next().unwrap().parse().unwrap()).collect();
            let mut labels: Vec<u32> = l.routes("svc").iter().filter_map(of_label).collect();
            labels.sort();
            assert_eq!(labels, entries, "{what}");
            // After enough time, everybody has one when the kernel accepts enough.
            (0..4).for_each(|_| later(&mut l));
            let count = l.routes("svc").iter().filter_map(of_label).count();
            assert_eq!(
                count,
                (mask.count_ones()).min(limit.min(112) - 100) as usize,
                "{what}: {:?}",
                l.routes("svc")
            );
        }
        let bugs = l.log_level(Level::Bug);
        assert!(bugs.is_empty(), "{bugs:?}");
    }
}
