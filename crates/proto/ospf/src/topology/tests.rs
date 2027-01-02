//! Life cycle of LSAs: origination, postponing, refresh, flushing and export.

use super::*;
use crate::body::*;
use crate::iface::IfaceState::*;
use crate::neighbor::NeighState;
use crate::testnet::*;
use bird_core::conf::Reconfig;
use bird_core::log::Level;

/// Our router-LSA in the area 0 of OSPFv2.
const RT: LsaKey = LsaKey { domain: 0, ty: LsaType::RT, id: 0x0a00_0001, rt: 0x0a00_0001 };

/// One area with a stub network.
fn router() -> TestNet {
    let mut n = TestNet::v2(r#"area 0 { interface "*" { type ptp; }; };"#);
    n.iface(1, Ptp);
    n.tick();
    n
}
fn state(n: &TestNet, key: LsaKey) -> (i32, u16) {
    let lsa = n.find(key).expect("the LSA exists").header(n.lab.core.now());
    (lsa.sn, lsa.age)
}
fn change_cost(n: &mut TestNet, cost: u32) {
    n.with(|p, core| {
        let ifa = p.iface_list[0];
        p.ifaces[ifa].cost = cost;
        p.notify_rt_lsa(p.ifaces[ifa].oa);
        p.update_topology(core);
    })
}
const FIRST: i32 = LSA_ZEROSEQNO + 1;

#[test]
fn origination_and_refresh() {
    let mut n = router();
    assert_eq!(n.own(0, LsaType::RT), ["Stub 10.1.1.0 10"]);
    assert_eq!(state(&n, RT), (FIRST, 0));
    // The same LSA is not originated again.
    n.pass(100);
    n.with(|p, core| {
        p.notify_rt_lsa(p.area_list[0]);
        p.update_topology(core)
    });
    n.tick();
    assert_eq!(state(&n, RT), (FIRST, 100));
    n.pass(1699);
    n.tick();
    assert_eq!(state(&n, RT), (FIRST, 1799));
    n.pass(1);
    n.tick();
    assert_eq!(state(&n, RT), (FIRST + 1, 0));
    let e = n.find(RT).unwrap();
    assert!(lsa_verify_checksum(&[&e.lsa.to_bytes(), e.body()].concat()));
}

/// Router-LSAs are not originated more often than once in MinLSInterval.
#[test]
fn own_links_wait() {
    let mut n = router();
    change_cost(&mut n, 20);
    assert_eq!(n.own(0, LsaType::RT), ["Stub 10.1.1.0 10"]);
    n.pass(5);
    n.tick();
    assert_eq!(n.own(0, LsaType::RT), ["Stub 10.1.1.0 20"]);
    assert_eq!(n.route("10.1.1.0/24"), "Intra 20 dev eth1");
}

/// An interface of OSPFv3 which goes up changes only the prefix-LSA. The adjacency which follows
/// is announced at once, although another change of prefixes has to wait.
#[test]
fn adjacency_after_change_of_prefixes() {
    let mut n = TestNet::v3(r#"area 0 { interface "*" { type ptp; }; };"#);
    n.tick();
    n.pass(10);
    let ifa = n.iface(1, Ptp);
    n.tick();
    assert_eq!(n.own(0, LsaType::PREFIX), ["2001:db8:1::/64 10"]);
    n.pass(1);
    n.neighbor(ifa, r(2), "fe80::2", 7);
    n.iface(2, Ptp);
    n.tick();
    assert_eq!(n.own(0, LsaType::RT), ["Ptp 10.0.0.2 10"]);
    // The route belongs to the interface even while a new version waits.
    assert_eq!(n.own(0, LsaType::PREFIX), ["2001:db8:1::/64 10"]);
    assert_eq!(n.route("2001:db8:1::/64"), "Intra 10 dev eth1");
    n.pass(5);
    n.tick();
    assert_eq!(n.own(0, LsaType::PREFIX), ["2001:db8:1::/64 10, 2001:db8:2::/64 10"]);
    assert_eq!(n.route("2001:db8:2::/64"), "Intra 10 dev eth2");
}

fn external(metric: u32) -> NewLsa<'static> {
    NewLsa {
        ty: LsaType::EXT,
        mode: LsaMode::Basic,
        domain: 0,
        id: 0xac10_0000,
        opts: OPT_E as u8,
        body: ext2("172.16.0.0/16", metric).body(true).to_vec().leak(),
    }
}
const EXT: LsaKey = LsaKey { domain: 0, ty: LsaType::EXT, id: 0xac10_0000, rt: 0x0a00_0001 };

/// Other LSAs are postponed, and only the last version is originated.
#[test]
fn postponed_origination() {
    let mut n = router();
    for m in [1, 2, 3] {
        n.with(|p, core| p.originate_lsa(core, external(m)));
    }
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 1 E2"]);
    n.pass(4);
    n.tick();
    assert_eq!(state(&n, EXT), (FIRST, 4));
    n.pass(1);
    n.tick();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 3 E2"]);
    assert_eq!(state(&n, EXT), (FIRST + 1, 0));

    // A return to the current version cancels the postponed one, and so does a flush.
    n.with(|p, core| {
        p.originate_lsa(core, external(4));
        p.originate_lsa(core, external(3));
    });
    n.pass(10);
    n.tick();
    assert_eq!(state(&n, EXT), (FIRST + 1, 10));
    n.with(|p, core| {
        p.originate_lsa(core, external(5));
        p.originate_lsa(core, external(6));
        let id = p.lsdb.find(EXT).unwrap();
        p.flush_lsa(core, id);
    });
    n.pass(10);
    n.tick();
    assert_eq!(n.own(0, LsaType::EXT), [""; 0]);
}

/// A removed LSA is remembered with its sequence number for an hour, unless it is
/// originated again.
#[test]
fn flushing_and_sequence_numbers() {
    let mut n = router();
    let id = n.with(|p, core| p.originate_lsa(core, external(1))).unwrap();
    n.pass(10);
    n.with(|p, core| p.flush_lsa(core, id));
    assert_eq!(state(&n, EXT), (FIRST, LSA_MAXAGE));

    // It has to be acknowledged by neighbors.
    n.with(|p, _| p.lsdb[id].ret_count = 1);
    n.tick();
    assert!(n.find(EXT).is_some());
    n.with(|p, _| p.lsdb[id].ret_count = 0);
    n.with(|p, _| p.padj = 1);
    n.tick();
    assert!(n.find(EXT).is_some());
    n.with(|p, _| p.padj = 0);
    n.tick();
    assert!(n.find(EXT).is_none());
    assert_eq!(n.proto().lsdb[id].lsa.sn, FIRST);

    n.with(|p, core| p.originate_lsa(core, external(1)));
    assert_eq!(state(&n, EXT), (FIRST + 1, 0));
    n.with(|p, core| p.flush_lsa(core, id));
    n.tick();
    n.pass(LSA_MAXAGE as i64);
    n.tick();
    assert!(n.proto().lsdb.get(id).is_none());
}

/// After the highest sequence number, the LSA is flushed first.
#[test]
fn wrapping_sequence_number() {
    let mut n = router();
    let id = n.with(|p, core| p.originate_lsa(core, external(1))).unwrap();
    n.with(|p, _| {
        p.lsdb[id].lsa.sn = LSA_MAXSEQNO;
        p.lsdb[id].ret_count = 1;
    });
    n.pass(10);
    n.with(|p, core| p.originate_lsa(core, external(2)));
    assert_eq!(state(&n, EXT), (LSA_MAXSEQNO, LSA_MAXAGE));
    n.tick();
    assert_eq!(state(&n, EXT), (LSA_MAXSEQNO, LSA_MAXAGE));
    n.with(|p, _| p.lsdb[id].ret_count = 0);
    n.tick();
    assert_eq!(state(&n, EXT), (FIRST, 0));
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 2 E2"]);

    // The same for a periodic refresh
    n.with(|p, _| p.lsdb[id].lsa.sn = LSA_MAXSEQNO);
    n.pass(1800);
    n.tick();
    assert_eq!(state(&n, EXT), (LSA_MAXSEQNO, LSA_MAXAGE));
    n.tick();
    assert_eq!(state(&n, EXT), (FIRST, 0));
}

fn header(sn: i32, body: &[u8]) -> LsaHeader {
    let mut h = LsaHeader {
        type_raw: LsaType::EXT.to_v2() as u16,
        id: EXT.id,
        rt: EXT.rt,
        sn,
        length: (LsaHeader::LEN + body.len()) as u16,
        ..LsaHeader::default()
    };
    h.set_options(OPT_E as u8);
    h.generate_checksum(body);
    h
}
/// Receive our own LSA from the time before our restart.
fn receive_own(n: &mut TestNet, sn: i32) {
    n.with(|p, core| {
        let body: LsaBody = ext2("172.16.0.0/16", 77).body(true)[..].into();
        let en = p.lsdb.find(EXT);
        p.advance_lsa(core, en, &header(sn, &body), EXT, body);
    })
}

#[test]
fn received_own_lsa() {
    let mut n = router();
    // We do not have it, so it is flushed.
    receive_own(&mut n, 100);
    assert_eq!(state(&n, EXT), (100, LSA_MAXAGE));
    n.tick();
    assert!(n.find(EXT).is_none());

    // We have another one, which has to win.
    n.with(|p, core| p.originate_lsa(core, external(1)));
    assert_eq!(state(&n, EXT), (FIRST, 0));
    receive_own(&mut n, 200);
    assert_eq!(state(&n, EXT), (201, 0));
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 1 E2"]);

    // Nothing is newer than the highest number.
    receive_own(&mut n, LSA_MAXSEQNO);
    assert_eq!(state(&n, EXT), (LSA_MAXSEQNO, LSA_MAXAGE));
    n.pass(6);
    n.tick();
    n.tick();
    assert_eq!(state(&n, EXT), (FIRST, 0));
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 1 E2"]);
}

#[test]
fn aging_of_foreign_lsas() {
    let mut n = router();
    let id = n.rt_lsa(0, r(2), 0, &[stub("10.2.0.0/16", 5)]);
    n.pass(3599);
    n.tick();
    assert_eq!(n.proto().lsdb[id].header(n.lab.core.now()).age, 3599);
    assert!(!n.proto().lsdb[id].is_max_age());
    n.pass(1);
    n.with(|p, _| p.lsdb[id].ret_count = 1);
    n.tick();
    assert!(n.proto().lsdb[id].is_max_age());
    n.with(|p, _| p.lsdb[id].ret_count = 0);
    n.tick();
    assert!(n.proto().lsdb.get(id).is_none());
}

#[test]
fn damaged_memory() {
    let mut n = router();
    let id = n.rt_lsa(0, r(2), 0, &[stub("10.2.0.0/16", 5)]);
    n.lab.log();
    n.pass(300);
    n.tick();
    assert_eq!(n.lab.log_level(Level::Err), [""; 0]);
    n.with(|p, _| p.lsdb[id].lsa.checksum ^= 4);
    n.pass(299);
    n.tick();
    assert_eq!(n.lab.log_level(Level::Err), [""; 0]);
    n.pass(1);
    n.tick();
    let log = n.lab.log_level(Level::Err);
    assert_eq!(log, ["o: LSA damaged in memory (Type: 2001, Id: 10.0.0.2, Rt: 10.0.0.2), restarting"]);
    assert!(n.lab.proto("o").restart_scheduled());
    // It takes some time, but there is just one message.
    n.pass(1);
    n.tick();
    assert_eq!(n.lab.log_level(Level::Err), [""; 0]);
}

#[test]
fn too_large_lsa() {
    let mut n = router();
    n.lab.log();
    let lsa = NewLsa { body: &[0; 65_516], ..external(1) };
    assert_eq!(n.with(|p, core| p.originate_lsa(core, lsa)), None);
    let log = n.lab.log_level(Level::Err);
    assert_eq!(
        log,
        ["o: Failed to originate LSA (Type: 4005, Id: 172.16.0.0, Rt: 10.0.0.1) - too large (65536)"]
    );
}

// Export of routes

/// Run a protocol with more items besides our OSPF, which exports everything.
/// `routes` are items of a static protocol.
fn exporting(area: &str, routes: &str) -> TestNet {
    let mut n = TestNet::v2(&format!("ipv4 {{ export all; }}; {area}"));
    export(&mut n, area, routes, "");
    n
}
fn export(n: &mut TestNet, area: &str, routes: &str, options: &str) {
    let text = format!(
        "protocol static static1 {{ ipv4; {routes} }}
         protocol ospf v2 o {{ {options} ipv4 {{ export all; }}; {area} }}"
    );
    n.lab.commit(&text, Reconfig::Hard);
    n.lab.settle();
}
const AREA0: &str = r#"area 0 { interface "*" { type ptp; }; };"#;
const NSSA: &str = r#"area 1 { nssa; interface "*" { type ptp; }; };"#;

#[test]
fn metrics_of_exported_routes() {
    let mut n = exporting(
        AREA0,
        "route 172.16.0.0/16 blackhole;
         route 172.17.0.0/16 blackhole { ospf_metric1 = 5; ospf_tag = 9; };
         route 172.18.0.0/16 blackhole { ospf_metric2 = 7; };
         route 172.19.0.0/16 blackhole { ospf_metric1 = 5; ospf_metric2 = 7; };
         route 172.20.0.0/16 blackhole { ospf_metric1 = 20000000; };",
    );
    assert_eq!(
        n.own(0, LsaType::EXT),
        [
            "172.16.0.0/16 10000 E2",
            "172.17.0.0/16 5 tag 9",
            "172.18.0.0/16 7 E2",
            "172.19.0.0/16 8 E2",
            "172.20.0.0/16 16777215",
        ]
    );
    let log = n.lab.log_level(Level::Warn);
    assert_eq!(log, ["o: Invalid ospf_metric1 value 20000000 for route 172.20.0.0/16"]);

    export(&mut n, AREA0, "route 172.17.0.0/16 blackhole { ospf_metric1 = 5; ospf_tag = 9; };", "");
    assert_eq!(n.own(0, LsaType::EXT), ["172.17.0.0/16 5 tag 9"]);
}

/// Routes which are not exported any more disappear after a new feed.
#[test]
fn repeated_feed() {
    let mut n = exporting(AREA0, "route 172.16.0.0/16 blackhole; route 172.17.0.0/16 blackhole;");
    n.with(|p, core| {
        p.ospf_feed_begin(core);
        assert_eq!(p.lsdb.iter().filter(|(_, e)| e.mode == LsaMode::ExportStale).count(), 2);
    });
    let is_ext = |e: &lsdb::LsaEntry| e.ty == LsaType::EXT;
    n.with(|p, core| {
        let kept = p.lsdb.iter().find(|(_, e)| is_ext(e)).map(|(id, _)| id).unwrap();
        p.lsdb[kept].mode = LsaMode::Export;
        p.ospf_feed_end(core);
    });
    assert_eq!(n.own(0, LsaType::EXT).len(), 1);
}

/// The forwarding address is the next hop when it is in a network of OSPF.
#[test]
fn forwarding_addresses_of_exported_routes() {
    let mut n = exporting(AREA0, "route 172.16.0.0/16 via 10.1.1.9; route 172.17.0.0/16 via 10.1.2.9;");
    n.iface(1, Ptp);
    n.lab.iface("dummy", 9, &["10.1.2.1/24"]);
    n.converge();
    assert_eq!(
        n.own(0, LsaType::EXT),
        ["172.16.0.0/16 10000 E2 via 10.1.1.9", "172.17.0.0/16 10000 E2 via 10.1.2.9"]
    );

    // The interface left OSPF, but the route is the same.
    let area = r#"area 0 { interface "eth*" { type ptp; }; };"#;
    let routes = "route 172.16.0.0/16 via 10.1.1.9; route 172.17.0.0/16 via 10.1.2.9;";
    export(&mut n, area, routes, "");
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 10000 E2 via 10.1.1.9", "172.17.0.0/16 10000 E2"]);
    // It is back.
    export(&mut n, AREA0, routes, "");
    n.converge();
    assert_eq!(
        n.own(0, LsaType::EXT),
        ["172.16.0.0/16 10000 E2 via 10.1.1.9", "172.17.0.0/16 10000 E2 via 10.1.2.9"]
    );
}

/// Packets of others would come to the gateway without the labels which we put on them.
#[test]
fn forwarding_addresses_and_labels() {
    let mut n = exporting(AREA0, "route 172.16.0.0/16 via 10.1.1.9 mpls 100;");
    n.iface(1, Ptp);
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT), ["172.16.0.0/16 10000 E2"]);
}

/// A route exported right after a change of interfaces has the right address at once, as
/// another instance of its LSA would have to wait.
#[test]
fn forwarding_addresses_after_a_change() {
    let mut n = exporting(AREA0, "route 172.16.0.0/16 via 10.1.1.9;");
    let ifa = n.iface(1, Ptp);
    let notify = |n: &mut TestNet| {
        n.with(|p, core| {
            p.rt.min_ls_interval = Btime::ZERO;
            let (_, table) = core.tables.iter().find(|(_, t)| &*t.name == "master4").unwrap();
            let route = table.fib.find(&net("172.16.0.0/16")).unwrap().routes[0].clone();
            p.ospf_rt_notify(core, &net("172.16.0.0/16"), Some(&route));
        });
        n.own(0, LsaType::EXT)
    };
    assert_eq!(notify(&mut n), ["172.16.0.0/16 10000 E2 via 10.1.1.9"]);
    n.with(|p, core| p.iface_remove(core, ifa));
    assert_eq!(notify(&mut n), ["172.16.0.0/16 10000 E2"]);
}

/// In an NSSA, some address of the router is used when there is no next hop, even
/// when it appears later than the route.
#[test]
fn surrogate_forwarding_address() {
    let mut n = exporting(NSSA, "route 172.16.0.0/16 blackhole;");
    assert_eq!(n.own(1, LsaType::NSSA), [""; 0]);
    let log = n.lab.log_level(Level::Err);
    assert_eq!(log, ["o: Cannot find forwarding address for NSSA-LSA 172.16.0.0/16"]);

    n.iface(1, Ptp);
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), ["172.16.0.0/16 10000 E2 via 10.1.1.1 P"]);
    // Addresses of hosts are preferred.
    n.iface_with(2, Ptp, &["10.0.0.1/32"]);
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), ["172.16.0.0/16 10000 E2 via 10.0.0.1 P"]);
    n.lab.iface_delete("eth2");
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), ["172.16.0.0/16 10000 E2 via 10.1.1.1 P"]);
}

/// Exported routes follow an internal router to another NSSA.
#[test]
fn exported_routes_after_a_change_of_the_area() {
    let area = |id| format!(r#"area {id} {{ nssa; interface "eth1" {{ type ptp; }}; }};"#);
    let (route, none) = ("route 172.16.0.0/16 blackhole;", [""; 0]);
    let mut n = exporting(&area(1), route);
    n.iface(1, Ptp);
    n.converge();
    let lsa = ["172.16.0.0/16 10000 E2 via 10.1.1.1 P"];
    assert_eq!(n.own(1, LsaType::NSSA), lsa);

    export(&mut n, &area(2), route, "");
    n.converge();
    assert_eq!(n.own(1, LsaType::NSSA), none);
    assert_eq!(n.own(2, LsaType::NSSA), lsa);
    export(&mut n, &area(2), "", "");
    n.converge();
    assert_eq!(n.own(2, LsaType::NSSA), none);
}

/// Networks with the same address have different IDs, which belong to them.
#[test]
fn ids_of_similar_networks() {
    let id = |s: &str| ids_of(s).swap_remove(0);
    assert_eq!(id("192.168.0.0/24"), "192.168.0.255");
    assert_eq!(id("192.168.1.0/24"), "192.168.1.0");
    assert_eq!(id("0.0.0.0/0"), "0.0.0.0");
    assert_eq!(id("10.0.0.7/32"), "10.0.0.7");
    let mut n = exporting(
        AREA0,
        "route 192.168.0.0/23 blackhole; route 192.168.0.0/24 blackhole; route 192.168.0.255/32 blackhole;
         route 192.168.0.0/32 blackhole; route 192.168.1.0/24 blackhole; route 192.168.0.0/25 blackhole;",
    );
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT).len(), 6);
    n.with(|p, _| {
        for (_, e) in p.lsdb.iter().filter(|(_, e)| e.ty == LsaType::EXT) {
            let net = net_from_mask(e.lsa.id, u32::from_be_bytes(e.body()[..4].try_into().unwrap()));
            let id = p.rt.routes.find(&net).and_then(|r| r.lsa_id);
            assert_eq!(id, Some(e.lsa.id), "{net}");
        }
    });
}
fn ids_of(s: &str) -> Vec<String> {
    external::ids_for(&net(s)).map(|id| RouterId(id).to_string()).collect()
}

/// Two of three networks are announced when there are just two possible IDs. The
/// last one follows as soon as some ID is released.
#[test]
fn collisions_of_ids() {
    let host = "route 172.16.0.0/32 blackhole; route 172.16.0.1/32 blackhole;";
    let mut n = exporting(AREA0, "route 172.16.0.0/31 blackhole;");
    assert_eq!(n.own(0, LsaType::EXT).len(), 1);
    export(&mut n, AREA0, &format!("route 172.16.0.0/31 blackhole; {host}"), "");
    n.converge();
    assert_eq!(n.own(0, LsaType::EXT).len(), 2);
    export(&mut n, AREA0, "route 172.16.0.0/31 blackhole; route 172.16.0.1/32 blackhole;", "");
    n.converge();
    let all = n.own(0, LsaType::EXT);
    assert_eq!(all, ["172.16.0.0/31 10000 E2", "172.16.0.1/32 10000 E2"]);
}

// Own topology

#[test]
fn router_lsa_flags_and_links() {
    let mut n = TestNet::v2(
        r#"stub router; ipv4 { export all; };
           area 0 { interface "eth1" { type ptp; }; stubnet 10.7.0.0/16 { cost 3; };
             stubnet 10.8.0.0/16 { hidden; }; stubnet 10.1.0.0/16 { summary; cost 4; };
             stubnet 10.9.0.0/16 { cost 0; }; };
           area 1 { nssa; translator; interface "eth2" { type ptmp; }; };"#,
    );
    let eth1 = n.iface(1, Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.iface(2, Ptp);
    n.converge();
    // The network of eth1 is a part of the last one.
    assert_eq!(n.own(0, LsaType::RT), ["Ptp 10.0.0.2 65535, Stub 10.7.0.0 3, Stub 10.1.0.0 4, Stub 10.9.0.0 0"]);
    assert_eq!(n.own(1, LsaType::RT), ["Stub 10.1.2.1 0"]);
    let flags = |domain| rt_options(n.find(LsaKey { domain, ..RT }).unwrap().body()) >> 24 << 24;
    assert_eq!(flags(0), OPT_RT_B | OPT_RT_E);
    assert_eq!(flags(1), OPT_RT_B | OPT_RT_E | OPT_RT_NT);
}

#[test]
fn network_lsa() {
    let mut n = TestNet::v2(r#"area 0 { interface "*" { type broadcast; }; };"#);
    let eth1 = n.iface(1, Dr);
    n.with(|p, _| {
        p.ifaces[eth1].drid = r(1);
        p.ifaces[eth1].drip = ip("10.1.1.1");
    });
    n.converge();
    assert_eq!(n.own(0, LsaType::NET), [""; 0]);
    assert_eq!(n.own(0, LsaType::RT), ["Stub 10.1.1.0 10"]);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    n.neighbor(eth1, r(3), "10.1.1.3", 0);
    n.converge();
    assert_eq!(n.own(0, LsaType::NET), ["10.0.0.1 10.0.0.2 10.0.0.3"]);
    assert_eq!(n.own(0, LsaType::RT), ["Net 10.1.1.1 10"]);
    // We are not designated any more.
    n.with(|p, _| {
        p.ifaces[eth1].state = DrOther;
        p.ifaces[eth1].drid = r(2);
        p.ifaces[eth1].drip = ip("10.1.1.2");
        p.notify_net_lsa(eth1);
        p.notify_rt_lsa(p.area_list[0]);
    });
    n.converge();
    assert_eq!(n.own(0, LsaType::NET), [""; 0]);
    assert_eq!(n.own(0, LsaType::RT), ["Net 10.1.1.2 10"]);
}

#[test]
fn prefixes_of_ospf3() {
    let mut n = TestNet::v3(r#"area 0 { interface "*" { type broadcast; }; };"#);
    let eth1 = n.iface(1, Dr);
    n.with(|p, _| p.ifaces[eth1].drid = r(1));
    n.iface_with(2, Ptp, &["fe80::1/64", "2001:db8:2::1/64", "2001:db8::1/128"]);
    n.neighbor(eth1, r(2), "fe80::2", 7);
    let link =
        link_lsa_body(0, 1, ip("fe80::2").to_ip6(), &[px("2001:db8:1::/64", 0), px("2001:db8:9::/64", 0)]);
    let domain = n.proto().ifaces[eth1].iface_id;
    n.lsa(LsaKey { domain, ty: LsaType::LINK, id: 7, rt: r(2) }, 0, link);
    n.converge();
    let all = n.own(0, LsaType::PREFIX);
    // Prefixes of the network come from all routers there, others belong to this
    // router.
    assert_eq!(all, ["2001:db8:1::/64 0, 2001:db8:9::/64 0", "2001:db8:2::/64 10, 2001:db8::1/128 0"]);
    assert_eq!(n.own(domain, LsaType::LINK).len(), 1);
}

/// As long as an older prefix-LSA is in use, its prefixes belong to interfaces as
/// they did when it was originated.
#[test]
fn positions_of_postponed_prefixes() {
    let mut n = TestNet::v3(r#"area 0 { interface "*" { type ptp; }; };"#);
    n.iface(1, Ptp);
    n.iface(2, Ptp);
    n.tick();
    let first = ["2001:db8:1::/64 10, 2001:db8:2::/64 10"];
    assert_eq!(n.own(0, LsaType::PREFIX), first);
    // Only the router-LSA may be originated again.
    n.with(|p, _| {
        let id = p.lsdb.find_rt(0, r(1)).unwrap();
        p.lsdb[id].inst_time -= Btime::secs(6);
    });
    n.iface_with(1, Ptp, &["fe80::1/64", "2001:db8:1::1/64", "2001:db8:5::1/64"]);
    n.tick();
    n.with(|p, core| p.rt_spf(core));
    assert_eq!(n.own(0, LsaType::PREFIX), first);
    assert_eq!(n.route("2001:db8:2::/64"), "Intra 10 dev eth2");
    n.converge();
    assert_eq!(n.own(0, LsaType::PREFIX), ["2001:db8:1::/64 10, 2001:db8:5::/64 10, 2001:db8:2::/64 10"]);
    assert_eq!(n.route("2001:db8:5::/64"), "Intra 10 dev eth1");
    assert_eq!(n.route("2001:db8:2::/64"), "Intra 10 dev eth2");
}

/// Two instances on one device have link-LSAs of their own.
#[test]
fn link_lsas_of_one_device() {
    let area = |id| format!(r#"area {id} {{ interface "eth1" instance {id} {{ type ptp; }}; }};"#);
    let mut n = TestNet::v3(&format!("{} {}", area(0), area(1)));
    n.iface(1, Ptp);
    n.with(|p, _| {
        for ifa in p.iface_list.clone() {
            (p.ifaces[ifa].state, p.ifaces[ifa].stub) = (Ptp, false);
            p.notify_link_lsa(ifa);
        }
    });
    n.converge();
    let ids: Vec<u32> = n.proto().ifaces.iter().map(|(_, i)| i.iface_id).collect();
    assert_eq!(ids.len(), 2);
    assert_ne!(ids[0], ids[1]);
    for id in ids {
        assert_eq!(n.own(id, LsaType::LINK).len(), 1);
    }
}

/// Router information is announced just when it is configured.
#[test]
fn router_information() {
    let config = |options: &str| format!(r#"{options} area 0 {{ interface "*" {{ type ptp; }}; }};"#);
    let mut n = TestNet::v2(&config(""));
    n.tick();
    assert_eq!(n.own(0, LsaType::RI_AREA).len(), 0);
    let mut n = TestNet::v2(&config("router information; graceful restart;"));
    n.tick();
    let key = LsaKey { domain: 0, ty: LsaType::RI_AREA, id: 4 << 24, rt: r(1) };
    let e = n.find(key).expect("a router information LSA");
    assert!(lsa_validate(e.ty, true, e.body()));
    assert_eq!(tlv_u32(e.body(), LSA_RI_RIC), 0xe000_0000);
    // It can be turned off without a restart.
    n.pass(10);
    n.reconfigure(&config(""));
    n.converge();
    assert_eq!(n.own(0, LsaType::RI_AREA).len(), 0);
}

/// LSAs are sent to neighbors on all interfaces, also after others have come and gone.
#[test]
fn flooding_to_present_neighbors() {
    let mut n = router();
    let check = |n: &mut TestNet, metric, expected: &[u32]| {
        let id = n.lsa(LsaKey { rt: r(9), ..EXT }, OPT_E, ext2("172.16.0.0/16", metric).body(true).to_vec());
        n.with(|p, core| {
            p.flood_lsa(core, id, None);
            let waiting = p.neighbors.iter().filter(|(x, _)| p.lsdb[id].waiting.contains(x.index()));
            let mut rids: Vec<_> = waiting.map(|x| x.1.rid).collect();
            rids.sort_unstable();
            assert_eq!(rids, expected);
            p.flood_queued(core);
            assert_eq!(p.lsdb[id].ret_count as usize, expected.len());
        });
    };
    check(&mut n, 1, &[]);
    let ifaces = [n.proto().iface_list[0], n.iface(2, Ptp), n.iface(3, Ptp)];
    check(&mut n, 2, &[]);
    n.neighbor(ifaces[1], r(2), "10.1.2.2", 0);
    n.neighbor(ifaces[0], r(3), "10.1.1.2", 0);
    n.neighbor(ifaces[1], r(4), "10.1.2.3", 0);
    check(&mut n, 3, &[r(2), r(3), r(4)]);
    n.with(|p, core| p.neigh_sm(core, p.ifaces[ifaces[1]].neighbors[0], neighbor::NeighEvent::KillNbr));
    check(&mut n, 4, &[r(3), r(4)]);
    n.lab.iface_delete("eth1");
    check(&mut n, 5, &[r(4)]);
    n.neighbor(ifaces[2], r(5), "10.1.3.2", 0);
    check(&mut n, 6, &[r(4), r(5)]);
}

/// It is known whether a neighbor has not got a change, or just a new instance with the same
/// content, which does not prevent helping it in a restart (RFC 3623 3.1). Others do not matter.
#[test]
fn changes_on_the_way() {
    let mut n = router();
    let (first, second) = (n.proto().iface_list[0], n.iface(2, Ptp));
    n.neighbor(first, r(2), "10.1.1.2", 0);
    n.neighbor(second, r(3), "10.1.2.2", 0);
    let [a, b] = [first, second].map(|i| n.proto().ifaces[i].neighbors[0]);
    // Returns who still needs a change, when the given ones have acknowledged everything before.
    let flood = |n: &mut TestNet, metric, acks: &[neighbor::NeighId]| {
        let id = n.lsa(LsaKey { rt: r(9), ..EXT }, OPT_E, ext2("172.16.0.0/16", metric).body(true).to_vec());
        n.with(|p, core| {
            p.flood_lsa(core, id, None);
            p.flood_queued(core);
            let changes = [a, b].map(|x| p.lsdb[id].waiting.has_change(x.index()));
            acks.iter().for_each(|x| assert!(p.lsa_acked(core, *x, id)));
            assert!(acks.iter().all(|x| !p.lsdb[id].waiting.has_change(x.index())));
            changes
        })
    };
    assert_eq!(flood(&mut n, 1, &[a, b]), [true, true]);
    assert_eq!(flood(&mut n, 1, &[a, b]), [false, false]);
    assert_eq!(flood(&mut n, 2, &[]), [true, true]);
    // The change has not been acknowledged yet.
    assert_eq!(flood(&mut n, 2, &[a]), [true, true]);
    assert_eq!(flood(&mut n, 2, &[]), [false, true]);

    for x in [a, b] {
        let (domain, rt) = (n.proto().ifaces[n.proto().neighbors[x].ifa].iface_id, n.proto().neighbors[x].rid);
        let mut body = vec![];
        put_tlv(&mut body, LSA_GR_PERIOD, &120u32.to_be_bytes());
        put_tlv(&mut body, LSA_GR_REASON, &[1]);
        let grace = n.lsa(LsaKey { domain, ty: LsaType::GR, id: 3 << 24, rt }, OPT_O, body);
        n.with(|p, core| p.neigh_notify_grace_lsa(core, x, grace));
    }
    assert_eq!([a, b].map(|x| n.proto().neighbors[x].gr_active), [true, false]);
}

/// A neighbor which has described a newer instance does not have to acknowledge the
/// older one, which we have sent to it.
#[test]
fn acknowledgement_by_description() {
    let mut n = router();
    let ifa = n.proto().iface_list[0];
    n.neighbor(ifa, r(2), "10.1.1.2", 0);
    let flood = |n: &mut TestNet, metric| {
        let key = LsaKey { rt: r(3), ..EXT };
        let id = n.lsa(key, OPT_E, ext2("172.16.0.0/16", metric).body(true).to_vec());
        n.with(|p, core| {
            p.flood_lsa(core, id, None);
            p.flood_queued(core);
        });
        id
    };
    let id = flood(&mut n, 1);
    let x = n.proto().neighbors.ids()[0];
    assert_eq!((n.proto().neighbors[x].unacked, n.proto().lsdb[id].ret_count), (1, 1));
    n.with(|p, _| {
        let lsa = p.lsdb[id].lsa;
        // The next instance, the checksum follows from the content.
        let body = ext2("172.16.0.0/16", 2).body(true);
        let mut lsa = LsaHeader { sn: lsa.sn + 1, ..lsa };
        lsa.generate_checksum(&body);
        p.neighbors[x].state = NeighState::Loading;
        p.padj = 1;
        p.neighbors[x].requests.insert(p.lsdb[id].key(), lsa);
    });
    assert_eq!(flood(&mut n, 2), id);
    let p = n.proto();
    assert!(p.neighbors[x].requests.is_empty() && p.neighbors[x].state == NeighState::Full);
    assert_eq!((p.neighbors[x].unacked, p.lsdb[id].ret_count), (0, 0));
    // Others are sent as usual.
    flood(&mut n, 3);
    assert_eq!((n.proto().neighbors[x].unacked, n.proto().lsdb[id].ret_count), (1, 1));
}

/// A neighbor becomes adjacent while our router-LSA is flooded, as that is the last one which was requested from it.
/// The next instance has a link to it.
#[test]
fn adjacency_during_origination() {
    let mut n = router();
    let ifa = n.proto().iface_list[0];
    n.neighbor(ifa, r(2), "10.1.1.2", 0);
    n.with(|p, _| {
        let (x, id) = (p.neighbors.ids()[0], p.lsdb.find(RT).unwrap());
        p.neighbors[x].state = NeighState::Loading;
        p.padj = 1;
        let lsa = p.lsdb[id].lsa;
        p.neighbors[x].requests.insert(RT, lsa);
    });
    n.pass(6);
    change_cost(&mut n, 20);
    let x = n.proto().neighbors.ids()[0];
    assert!(n.proto().neighbors[x].state == NeighState::Full);
    assert_eq!(n.own(0, LsaType::RT), ["Stub 10.1.1.0 20"]);
    n.converge();
    assert_eq!(n.own(0, LsaType::RT), ["Ptp 10.0.0.2 20, Stub 10.1.1.0 20"]);
}

/// Opaque LSAs, such as those of traffic engineering, may change often. They cannot change routes,
/// and neither can LSAs of unknown types.
#[test]
fn changes_without_influence_on_routes() {
    let opaque = |ty: LsaType, n: u32| (ty, (ty.opaque_type().max(1) as u32) << 24 | n);
    let v2 = [LsaType::OPAQUE_LINK, LsaType::OPAQUE_AREA, LsaType::OPAQUE_AS, LsaType::GR, LsaType::RI_AREA];
    let v3 = [LsaType(0x00ff), LsaType(0xa0ff), LsaType(0xc0ff), LsaType::GR, LsaType::RI_AREA];
    for (mut n, types) in [
        (router(), v2.map(|ty| opaque(ty, 0))),
        (TestNet::v3(r#"area 0 { interface "*" { type ptp; }; };"#), v3.map(|ty| (ty, 0))),
    ] {
        n.converge();
        n.lab.log();
        let mut ids = vec![];
        for i in 0..1000u32 {
            let (ty, id) = types[i as usize % types.len()];
            // Everything is changed several times.
            let key = LsaKey { domain: 0, ty, id: id + i % 100, rt: r(2) };
            let tlv = [LSA_GR_PERIOD as u32 * 0x1_0000 + 4, i].iter().flat_map(|w| w.to_be_bytes()).collect();
            ids.push(n.lsa(key, OPT_E, tlv));
            assert_eq!(n.proto().calcrt, proto::CalcRt::No, "{ty:?}");
            if i % 100 == 99 {
                n.tick();
            }
        }
        // Our own one
        let (ty, mode, body) = (LsaType::RI_AREA, LsaMode::Basic, &[0; 4]);
        n.with(|p, core| p.originate_lsa(core, NewLsa { ty, mode, domain: 0, id: 0, opts: 0, body }));
        n.withdraw(ids[0]);
        n.pass(3600);
        n.with(|p, core| p.update_lsadb(core));
        n.tick();
        let log = n.lab.log();
        assert!(log.iter().filter(|l| l.contains("Installing LSA")).count() > 1000, "{log:?}");
        assert!(!log.iter().any(|l| l.contains("routing table calculation")), "{log:?}");
    }
}

/// All types which the calculation reads
#[test]
fn changes_with_influence_on_routes() {
    let area = |id: &str| format!(r#"area {id} {{ interface "*" {{ type ptp; }}; }};"#);
    let v3_link = |n: &mut TestNet, x: u32| {
        let body = [x, 0xfe80_0000, 0, 0, 2, 0];
        let key = LsaKey { domain: 1, ty: LsaType::LINK, id: 7, rt: r(2) };
        n.lsa(key, 0, body.iter().flat_map(|w| w.to_be_bytes()).collect())
    };
    type Install<'a> = &'a dyn Fn(&mut TestNet, u32) -> LsaId;
    let v2: [Install; 5] = [
        &|n, x| n.rt_lsa(0, r(2), 0, &[stub("10.2.0.0/16", x as u16)]),
        &|n, x| n.net_lsa(0, r(2), "10.3.0.2/24", &[r(2), r(x)]),
        &|n, x| n.sum_net(0, r(2), "10.4.0.0/16", x),
        &|n, x| n.sum_rt(0, r(2), r(9), x),
        &|n, x| n.ext(r(2), ext2("10.5.0.0/16", x)),
    ];
    let v3: [Install; 3] = [
        &|n, x| n.rt_lsa(0, r(2), 0, &[ptp3(r(3), 1, 1, x as u16)]),
        &|n, x| n.prefixes(0, r(2), &[px("2001:db8:2::/48", x as u16)]),
        &v3_link,
    ];
    for (net, installs) in [(TestNet::v2 as fn(&str) -> TestNet, &v2[..]), (TestNet::v3, &v3)] {
        let mut n = net(&area("0"));
        n.converge();
        for (i, install) in installs.iter().enumerate() {
            for x in [4, 5] {
                let id = install(&mut n, x);
                assert_ne!(n.proto().calcrt, proto::CalcRt::No, "{i} {:?}", n.proto().lsdb[id].ty);
                n.tick();
            }
        }
    }
}

/// A link or an adjacency fails and returns before our router-LSA could be changed. Routes over it,
/// lost in a calculation meanwhile, come back, although no LSA has changed.
#[test]
fn short_failure_of_a_link() {
    for is_v2 in [true, false] {
        let items = r#"area 0 { interface "eth1" { type ptp; }; };"#;
        let mut n = if is_v2 { TestNet::v2(items) } else { TestNet::v3(items) };
        let up = |n: &mut TestNet| {
            let eth = n.iface(1, Ptp);
            n.neighbor(eth, r(2), if is_v2 { "10.1.1.2" } else { "fe80::2" }, 7);
        };
        up(&mut n);
        if is_v2 {
            n.rt_lsa(0, r(2), 0, &[ptp(r(1), "10.1.1.2", 10), stub("10.20.0.0/16", 1)]);
        } else {
            n.rt_lsa(0, r(2), 0, &[ptp3(r(1), 7, 1, 10)]);
            n.prefixes(0, r(2), &[px("2001:db8:20::/48", 1)]);
        }
        let route = if is_v2 { "10.20.0.0/16" } else { "2001:db8:20::/48" };
        n.converge();
        let through = n.route(route);
        assert!(through.starts_with("Intra 11 via"), "{through}");
        // A new instance has just been originated.
        let key = LsaKey { id: if is_v2 { r(1) } else { 0 }, ..RT };
        n.with(|p, core| {
            let id = p.lsdb.find(key).unwrap();
            p.lsdb[id].inst_time = core.now();
        });
        n.lab.iface_delete("eth1");
        n.with(|p, core| p.schedule_rtcalc(core));
        n.tick();
        assert_eq!(n.route(route), "none");
        up(&mut n);
        n.tick();
        n.converge();
        assert_eq!(n.route(route), through);

        // The same for the adjacency only
        let set = |n: &mut TestNet, state| {
            n.with(|p, core| {
                let x = p.neighbors.ids()[0];
                p.neighbors[x].state = state;
                p.notify_adjacency(p.neighbors[x].ifa);
                p.schedule_rtcalc(core);
                p.rt_spf(core);
            })
        };
        n.with(|p, core| {
            let id = p.lsdb.find(key).unwrap();
            p.lsdb[id].inst_time = core.now();
        });
        set(&mut n, NeighState::ExStart);
        assert_eq!(n.route(route), "none");
        n.with(|p, _| p.neighbors.iter_mut().for_each(|(_, x)| x.state = NeighState::Full));
        n.tick();
        n.converge();
        assert_eq!(n.route(route), through);
    }
}

/// A network moves to another interface at once. The LSA with it is the same, but not the route.
#[test]
fn network_on_another_interface() {
    for (addr, network) in [("10.5.0.1/24", "10.5.0.0/24"), ("2001:db8:5::1/64", "2001:db8:5::/64")] {
        let items = r#"area 0 { interface "eth*" { type ptp; }; };"#;
        let is_v2 = !addr.contains(':');
        let mut n = if is_v2 { TestNet::v2(items) } else { TestNet::v3(items) };
        let addrs = [addr, "fe80::1/64"];
        let addrs = &addrs[..if is_v2 { 1 } else { 2 }];
        n.iface_with(1, Ptp, addrs);
        n.converge();
        assert_eq!(n.route(network), "Intra 10 dev eth1");
        n.lab.iface_delete("eth1");
        n.iface_with(2, Ptp, addrs);
        n.tick();
        n.converge();
        assert_eq!(n.route(network), "Intra 10 dev eth2");
    }
}
