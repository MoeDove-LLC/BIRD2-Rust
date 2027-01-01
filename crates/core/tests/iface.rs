//! Interfaces, neighbors and order of notifications about them.

mod common;

use bird_core::conf::{CommitResult, Reconfig};
use bird_core::prelude::*;
use common::{hooks, hooks_with, FakeConfig, Lab, FAKE};

fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&FAKE]);
    l.configure(text);
    l
}
const UP: IfFlags = IfFlags::ADMIN_UP.union(IfFlags::LINK_UP).union(IfFlags::MULTICAST);

#[test]
fn order_of_notifications() {
    let mut l = lab("protocol fake f { ipv4; interfaces; neighbor 10.0.0.2 sticky; neighbor 10.0.0.1 sticky; }");
    assert_eq!(hooks_with("neighbor"), ["f: neighbor 10.0.0.2 lost", "f: neighbor 10.0.0.1 lost"]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    assert_eq!(
        hooks(),
        [
            // The preferred address is chosen before the interface comes up.
            "f: iface eth0 addr4",
            "f: iface eth0 up",
            "f: addr 10.0.0.1 up",
            "f: neighbor 10.0.0.2 Site on eth0",
            "f: neighbor 10.0.0.1 Host on eth0",
        ]
    );
    // Everything in the opposite direction. Own addresses are always reachable.
    l.iface_flags("eth0", 1, IfFlags::empty(), &["10.0.0.1/24"]);
    assert_eq!(
        hooks(),
        [
            "f: neighbor 10.0.0.2 lost",
            "f: addr 10.0.0.1 down",
            "f: iface eth0 down",
        ]
    );
}

/// Neighbors which went down return after those which have been down longer.
#[test]
fn order_of_returning_neighbors() {
    let mut l = lab("protocol fake f { ipv4; neighbor 10.0.0.2 sticky; neighbor 10.0.1.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface("eth0", 1, &[]);
    hooks();
    l.iface("eth1", 2, &["10.0.0.1/23"]);
    assert_eq!(
        hooks_with("neighbor"),
        ["f: neighbor 10.0.1.2 Site on eth1", "f: neighbor 10.0.0.2 Site on eth1"]
    );
}

#[test]
fn changes_of_addresses() {
    let mut l = lab("protocol fake f { ipv4; interfaces; neighbor 10.0.0.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    hooks();
    // Another address in the same network keeps the neighbor.
    l.iface("eth0", 1, &["10.0.0.1/24", "10.0.0.7/24"]);
    assert_eq!(hooks(), ["f: addr 10.0.0.7 up+create"]);
    l.iface("eth0", 1, &["10.0.0.7/24"]);
    assert_eq!(
        hooks(),
        [
            // Its local address has changed.
            "f: neighbor 10.0.0.2 Site on eth0",
            "f: addr 10.0.0.1 down",
            "f: iface eth0 addr4"
        ]
    );
    l.iface("eth0", 1, &[]);
    assert_eq!(hooks(), ["f: neighbor 10.0.0.2 lost", "f: addr 10.0.0.7 down", "f: iface eth0 addr4"]);
    // The neighbor moves to a longer prefix on another interface.
    l.iface("eth0", 1, &["10.0.0.1/8"]);
    hooks();
    l.iface("eth1", 2, &["10.0.0.9/24"]);
    assert_eq!(
        hooks_with("neighbor"),
        ["f: neighbor 10.0.0.2 lost", "f: neighbor 10.0.0.2 Site on eth1"]
    );
    l.iface_delete("eth1");
    assert_eq!(
        hooks_with("neighbor"),
        ["f: neighbor 10.0.0.2 lost", "f: neighbor 10.0.0.2 Site on eth0"]
    );
}

#[test]
fn neighbor_loses_its_longest_prefix() {
    let mut l = lab("protocol fake f { ipv4; vrf default; }");
    let pid = l.proto("f").id;
    let eth0 = l.iface("eth0", 1, &["10.0.0.1/28", "10.0.0.129/24"]);
    l.iface("eth1", 2, &["10.0.0.33/26"]);
    l.iface_flags("red", 10, UP | IfFlags::VRF, &["10.0.0.6/29"]);
    let gateway = IpAddr::parse("10.0.0.2").unwrap();
    let sticky = l.core.neigh_find(pid, gateway, None, NeighFlags::STICKY).unwrap();
    let pinned = l.core.neigh_find(pid, gateway, Some(&eth0), NeighFlags::STICKY).unwrap();
    let transient = |l: &mut Lab| {
        l.core.neigh_find(pid, IpAddr::parse("10.0.0.3").unwrap(), None, NeighFlags::empty()).unwrap()
    };
    let old = transient(&mut l);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
    assert_eq!(old.iface().unwrap().name, "eth0");

    // The gateway is still on eth0, but eth1 now has a better match.
    l.iface("eth0", 1, &["10.0.0.129/24"]);
    assert_eq!(sticky.iface().unwrap().name, "eth1");
    assert_eq!(pinned.iface().unwrap().name, "eth0");
    assert!(!old.is_reachable());
    assert_eq!(transient(&mut l).iface().unwrap().name, "eth1");

    // Our own address takes precedence even on the shorter prefix.
    l.iface("eth0", 1, &["10.0.0.129/24", "10.0.0.2/24"]);
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
    l.iface("eth0", 1, &["10.0.0.129/24"]);
    assert_eq!(sticky.iface().unwrap().name, "eth1");
    device(&mut l, "eth1", 2, UP, 10);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
}

#[test]
fn neighbors_on_overlapping_subnets() {
    let subnet = "10.0.3.2/24";
    // Only the second endpoint is reserved by the /24 broadcast route.
    let endpoints = [("10.0.3.0", "10.0.3.1/31", true), ("10.0.3.255", "10.0.3.254/31", false)];
    for (host, link, reachable) in endpoints {
        for addrs in [[subnet, link], [link, subnet]] {
            let mut l = lab("protocol fake f { ipv4; }");
            let pid = l.proto("f").id;
            l.iface("eth0", 1, &addrs);
            let addr = IpAddr::parse(host).unwrap();
            let n = l.core.neigh_find(pid, addr, None, NeighFlags::STICKY).unwrap();
            assert_eq!(n.is_reachable(), reachable, "{host} on {addrs:?}");
            l.iface("eth0", 1, &[link]);
            assert!(n.is_reachable());
            l.iface("eth0", 1, &[link, subnet]);
            assert_eq!(n.is_reachable(), reachable);
            l.iface("eth0", 1, &[subnet, "10.0.3.3/24", "10.0.2.1/16"]);
            assert!(!n.is_reachable());
            l.iface("eth0", 1, &["10.0.3.3/24", "10.0.2.1/16"]);
            assert!(!n.is_reachable());
            l.iface("eth0", 1, &["10.0.2.1/16"]);
            assert!(n.is_reachable());
        }
    }
}

#[test]
fn own_address_follows_vrf_while_down() {
    let mut l = lab("protocol fake f { ipv4; vrf default; }");
    let pid = l.proto("f").id;
    let gateway = IpAddr::parse("10.0.0.2").unwrap();
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface_flags("eth1", 2, IfFlags::empty(), &["10.0.0.2/32"]);
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    let sticky = l.core.neigh_find(pid, gateway, None, NeighFlags::STICKY).unwrap();
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
    device(&mut l, "eth1", 2, IfFlags::empty(), 10);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
    device(&mut l, "eth1", 2, IfFlags::empty(), 0);
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
    l.iface_flags("eth1", 2, IfFlags::empty(), &[]);
    assert_eq!(sticky.iface().unwrap().name, "eth0");
    l.iface_flags("eth1", 2, IfFlags::empty(), &["10.0.0.2/32"]);
    assert_eq!(sticky.scope.get(), Some(Scope::Host));
}

#[test]
fn neighbors_of_a_starting_protocol() {
    let mut l = Lab::new(&[&FAKE]);
    l.iface("eth0", 1, &["10.0.0.1/24", "fe80::1/64"]);
    l.iface("eth1", 2, &["192.168.0.1/30"]);
    l.configure("protocol fake f { ipv4;
        neighbor 10.0.0.2;
        neighbor 10.0.0.1;
        neighbor 10.0.0.255;
        neighbor 10.0.0.0;
        neighbor 10.1.0.0;
        neighbor 127.0.0.1;
        neighbor 224.0.0.5;
        neighbor fe80::2%eth0;
        neighbor fe80::2%eth1;
        neighbor fe80::2;
        neighbor 8.8.8.8 dev \"eth1\" onlink;
        neighbor 8.8.8.8 onlink;
        neighbor 10.0.0.2 dev \"eth1\";
        neighbor :: dev \"eth1\";
        neighbor :: dev \"eth9\" sticky;
    }");
    let found = hooks_with("neighbor");
    let found: Vec<_> = found.iter().map(|h| h.strip_prefix("f: neighbor ").unwrap()).collect();
    assert_eq!(
        found,
        [
            "10.0.0.2 Site on eth0",
            "10.0.0.1 Host on eth0",
            // Broadcast address and address of the network
            "10.0.0.255 none",
            "10.0.0.0 none",
            "10.1.0.0 none",
            "127.0.0.1 none",
            "224.0.0.5 none",
            "fe80::2 Link on eth0",
            "fe80::2 none",
            "fe80::2 none",
            "8.8.8.8 Universe on eth1",
            "8.8.8.8 none",
            "10.0.0.2 none",
            ":: Host on eth1",
            ":: lost",
        ]
    );
}

#[test]
fn link_state() {
    let mut l = lab("protocol fake f { ipv4; interfaces; neighbor 10.0.0.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    hooks();
    l.iface_flags("eth0", 1, UP - IfFlags::LINK_UP, &["10.0.0.1/24"]);
    // The neighbor stays, its user checks the link itself.
    assert_eq!(hooks(), ["f: iface eth0 link", "f: neighbor 10.0.0.2 Site on eth0"]);
}

#[test]
fn interface_with_another_index() {
    let mut l = lab("protocol fake f { ipv4; interfaces; }");
    let old = l.iface("eth0", 1, &["10.0.0.1/24"]);
    hooks();
    let new = l.iface("eth0", 5, &["10.0.0.1/24"]);
    assert!(Rc::ptr_eq(&old, &new));
    let h = hooks_with("iface");
    assert_eq!(h, ["f: iface eth0 down", "f: iface eth0 up"], "{h:?}");
    assert!(l.core.if_find_by_index(1).is_none());
    assert_eq!(l.core.if_find_by_index(5).unwrap().name, "eth0");
}

#[test]
fn feed_of_a_starting_protocol() {
    let mut l = Lab::new(&[&FAKE]);
    l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.iface_flags("eth1", 2, IfFlags::empty(), &["10.1.0.1/24"]);
    l.configure("protocol fake f { ipv4; interfaces; }");
    let h: Vec<_> = hooks().into_iter().filter(|h| h.contains("eth") || h.contains("addr")).collect();
    assert_eq!(h, ["f: iface eth0 up+create", "f: addr 10.0.0.1 up+create", "f: iface eth1 create"]);
}

fn update_device(core: &mut Core, name: &str, index: u32, flags: IfFlags, master_index: u32) {
    let i = core.if_update(IfaceUpdate {
        name: name.into(),
        index,
        flags,
        mtu: 1500,
        master_index,
        lladdr: MacAddr::default(),
        attrs: None,
    });
    core.if_end_partial_update(&i);
}

/// Interface with a master, or another VRF.
fn device(l: &mut Lab, name: &str, index: u32, flags: IfFlags, master_index: u32) {
    l.run(|core| update_device(core, name, index, flags, master_index));
    l.settle();
}

#[test]
fn vrf() {
    let mut l = Lab::new(&[&FAKE]);
    l.configure("protocol fake a { ipv4; interfaces; vrf \"red\"; }
        protocol fake b { ipv4; interfaces; vrf default; }
        protocol fake c { ipv4; interfaces; }");
    hooks();
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    device(&mut l, "eth0", 1, UP, 10);
    device(&mut l, "eth1", 2, UP, 0);
    let h = hooks_with("iface");
    assert_eq!(
        h,
        [
            "a: iface red up",
            "c: iface red up",
            "a: iface eth0 up",
            "c: iface eth0 up",
            "b: iface eth1 up",
            "c: iface eth1 up"
        ]
    );
    assert!(l.cli("show protocols all a").contains("  VRF:            red\n"));
    assert!(l.cli("show protocols all b").contains("  VRF:            default\n"));
}

struct Device {
    id: ProtoId,
    live_started: bool,
}

impl Proto for Device {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.live_started = core.find_proto("live").is_some_and(|id| core.protos[id].active);
        let red = core.ifaces.list.iter().find(|i| i.name == "red").unwrap().clone();
        assert!(red.has(IfFlags::SHUTDOWN));
        update_device(core, "red", 10, UP | IfFlags::VRF, 0);
        assert_eq!(red.index.get(), 10);
        update_device(core, "blue", 20, UP | IfFlags::VRF, 0);
        PState::Up
    }
    fn reconfigure(&mut self, _: &mut Core, _: &Rc<ProtoConfig>) -> bool {
        true
    }
}

fn lab_with_device_scan() -> Lab {
    static DEVICE: ProtoClass = ProtoClass {
        id: ProtoClassId::Device,
        start_keywords: &["device"],
        init: |_, id, _| Box::new(Device { id, live_started: false }),
        ..bird_testkit::DUMMY
    };
    Lab::new(&[&FAKE, &DEVICE])
}

#[test]
fn cold_start_binds_the_first_device_scan() {
    let mut l = lab_with_device_scan();
    let text = r#"protocol fake live { vrf "red"; } protocol device scan { vrf "red"; }"#;
    l.configure(text);
    let first = l.proto("live").id;
    let scan = l.proto("scan").id;
    l.configure(text);
    assert_eq!(l.proto("scan").id, scan);
    assert_eq!(l.proto("live").id, first);

    l.iface_delete("red");
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    l.configure(text);
    assert_ne!(l.proto("live").id, first);
}

#[test]
fn active_device_keeps_its_binding_across_a_rescan() {
    struct Rescan {
        id: ProtoId,
    }
    impl Proto for Rescan {
        proto_common!();

        fn start(&mut self, core: &mut Core) -> PState {
            update_device(core, "red", 10, UP | IfFlags::VRF, 0);
            PState::Up
        }
        fn reconfigure(&mut self, core: &mut Core, _: &Rc<ProtoConfig>) -> bool {
            update_device(core, "red", 11, UP | IfFlags::VRF, 0);
            true
        }
    }
    static DEVICE: ProtoClass = ProtoClass {
        id: ProtoClassId::Device,
        start_keywords: &["device"],
        init: |_, id, _| Box::new(Rescan { id }),
        ..bird_testkit::DUMMY
    };

    for settle in [true, false] {
        let mut l = Lab::new(&[&DEVICE]);
        let text = r#"protocol device scan { vrf "red"; }"#;
        assert_eq!(l.commit(text, Reconfig::Hard), CommitResult::Done);
        let id = l.proto("scan").id;
        assert_eq!(l.proto("scan").vrf.as_ref().unwrap().index.get(), 10);
        if settle {
            l.settle();
        }

        // This instance started on index 10 even if its first event has yet to run.
        assert_eq!(l.configure(text), CommitResult::Done);
        assert_eq!(l.proto("scan").id, id);
        assert_eq!(l.proto("scan").vrf.as_ref().unwrap().index.get(), 11);
        l.configure(text);
        assert_ne!(l.proto("scan").id, id, "settle={settle}");
        // Its replacement scanned during deferred cleanup. That scan must
        // not trigger another replacement on the very next commit.
        let replacement = l.proto("scan").id;
        l.configure(text);
        assert_eq!(l.proto("scan").id, replacement, "settle={settle}");
    }
}

#[test]
fn adding_device_binds_new_names_after_the_first_device_scan() {
    let mut l = lab_with_device_scan();
    l.configure(r#"protocol fake keep { vrf "blue"; }"#);
    let keep = l.proto("keep").id;
    let text = r#"protocol fake keep { vrf "blue"; }
                  protocol fake live { vrf "red"; }
                  protocol device scan {}"#;
    l.configure(text);
    assert_eq!(l.proto("keep").id, keep);
    let live = l.proto("live").id;
    l.configure(text);
    // Only keep had already started when its placeholder became a device.
    assert_ne!(l.proto("keep").id, keep);
    assert_eq!(l.proto("live").id, live);
}

#[test]
fn first_device_scan_during_reconfiguration() {
    let text = r#"protocol fake live { vrf "red"; } protocol device scan { vrf "red"; }"#;
    // A disabled instance can be replaced and started before new instances
    // are added. Preserve the identity that live actually started with.
    for (before, started) in [
        (r#"template fake saved { vrf "red"; } protocol fake other {}"#, false),
        ("protocol fake live { disabled; }", true),
        ("protocol device scan { disabled; }", false),
        ("protocol fake live { disabled; } protocol device scan { disabled; }", true),
        ("protocol device scan { disabled; } protocol fake live { disabled; }", false),
        (r#"protocol device scan { disabled; } protocol fake live { disabled; vrf "red"; }"#, false),
        (r#"protocol fake removed { vrf "red"; }"#, false),
        ("protocol fake removed { neighbor fe80::1%red sticky; }", false),
    ] {
        let mut l = lab_with_device_scan();
        l.configure(before);
        l.configure(text);
        let scan = l.proto("scan").id;
        assert_eq!(l.core.proto_ref::<Device>(scan).unwrap().live_started, started, "{before}");
        let live = l.proto("live").id;
        l.configure(text);
        assert_eq!(l.proto("live").id != live, started, "{before}");
        assert_eq!(l.proto("scan").id != scan, started, "{before}");
    }
}

#[test]
fn first_device_scan_before_an_existing_user() {
    let mut l = lab_with_device_scan();
    l.configure(r#"protocol device scan { disabled; } protocol fake live { vrf "red"; }"#);
    let old = l.proto("live").id;
    let text = r#"protocol device scan {} protocol fake live { vrf "red"; }"#;
    l.configure(text);
    let live = l.proto("live").id;
    // The old instance saw the placeholder. Its replacement sees the device.
    assert_ne!(live, old);
    l.configure(text);
    assert_eq!(l.proto("live").id, live);
}

#[test]
fn first_device_scan_respects_protocol_specific_references() {
    for (before, started) in [("protocol fake other {}", false), ("protocol fake live { disabled; }", true)] {
        let mut l = lab_with_device_scan();
        l.configure(before);
        l.configure(
            r#"protocol fake live { neighbor fe80::1%red sticky; }
               protocol device scan { vrf "red"; }"#,
        );
        // Only the neighbor can have used the shared binding before the scan.
        let red = l.core.if_find_by_name("red").unwrap();
        assert_eq!(l.proto("scan").cf.vrf != Some(IfaceRef::bound(&red)), started, "{before}");
    }
}

#[test]
fn queued_interface_names_do_not_pin_devices() {
    let mut l = lab("protocol fake blocker { slow stop; }");
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    let old = Rc::downgrade(&l.core.if_find_by_name("red").unwrap());
    assert_eq!(l.configure("protocol fake live {}"), CommitResult::Progress);
    assert_eq!(l.configure(r#"protocol fake live { vrf "cancelled"; }"#), CommitResult::Queued);
    assert_eq!(l.run(Core::config_undo), CommitResult::Unqueued);
    let text = r#"protocol fake live { vrf "red"; neighbor fe80::1%port0 sticky; }"#;
    assert_eq!(l.configure(text), CommitResult::Queued);
    assert_eq!(l.core.ifaces.list.len(), 1);
    l.run(|core| {
        core.if_start_update();
        core.if_end_update();
    });
    l.settle();
    assert!(old.upgrade().is_none());
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    let current = l.core.if_find_by_name("red").unwrap();
    common::finish(&mut l, "blocker");
    assert!(Rc::ptr_eq(l.proto("live").vrf.as_ref().unwrap(), &current));
    assert_eq!(l.proto("live").cf.vrf, Some(IfaceRef::bound(&current)));
    assert_eq!(l.core.ifaces.list.len(), 2);
    let port = l.core.ifaces.list.iter().find(|i| i.name == "port0").unwrap();
    assert!(port.has(IfFlags::SHUTDOWN));
}

#[test]
fn preview_uses_the_current_identity_of_a_placeholder() {
    let text = r#"protocol fake live { vrf "red"; }"#;
    let mut l = lab(text);
    let running = l.proto("live").cf.clone();
    let pending = l.core.config_parse_str("test.conf", text).unwrap();
    let vrf = &pending.protos[0].vrf;
    assert!(running.vrf.as_ref().unwrap().published().has(IfFlags::SHUTDOWN));
    assert_ne!(&running.vrf, vrf);
    assert!(IfaceRef::same_for_reconfigure(&running.vrf, vrf));
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    assert!(!IfaceRef::same_for_reconfigure(&running.vrf, vrf));
    assert!(vrf.as_ref().unwrap().get().is_none());
}

#[test]
fn preview_and_commit_preserve_only_the_same_attachment() {
    let mut l = Lab::new(&[&FAKE]);
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    device(&mut l, "blue", 20, UP | IfFlags::VRF, 0);
    device(&mut l, "port", 1, UP, 10);
    let text = r#"protocol fake live { vrf "port"; }"#;
    l.configure(text);
    let first = l.proto("live").id;
    let pending = l.core.config_parse_str("test.conf", text).unwrap();
    let vrf = pending.protos[0].vrf.clone();
    for flags in [UP - IfFlags::LINK_UP, UP - IfFlags::ADMIN_UP, UP] {
        device(&mut l, "port", 1, flags, 10);
        assert!(IfaceRef::same_for_reconfigure(&l.proto("live").cf.vrf, &vrf));
        l.configure(text);
        assert_eq!(l.proto("live").id, first);
    }
    let running = l.proto("live").cf.clone();
    device(&mut l, "port", 1, UP, 20);
    device(&mut l, "port", 1, UP, 10);
    assert!(!IfaceRef::same_for_reconfigure(&running.vrf, &vrf));
    assert!(vrf.as_ref().unwrap().get().is_none());
    l.run(|core| core.config_commit(pending, Reconfig::Hard, Btime::ZERO));
    l.settle();
    assert_ne!(l.proto("live").id, first);
    assert_ne!(l.proto("live").cf.vrf, running.vrf);
    assert_eq!(l.proto("live").cf.vrf, vrf);
}

#[test]
fn binding_detects_master_deletion_before_port_resolution() {
    let mut core = Core::default();
    update_device(&mut core, "red", 10, UP | IfFlags::VRF, 0);
    update_device(&mut core, "port", 1, UP, 10);
    let port = core.if_find_by_index(1).unwrap();
    let red = core.if_find_by_index(10).unwrap();
    let running = IfaceRef::bound(&port);
    update_device(&mut core, "red", 10, IfFlags::VRF | IfFlags::MULTICAST, 0);
    assert_eq!(running, IfaceRef::bound(&port));
    core.if_delete(&red);
    assert_ne!(running, IfaceRef::bound(&port));
    update_device(&mut core, "red", 10, UP | IfFlags::VRF, 0);
    assert_ne!(running, IfaceRef::bound(&port));
}

#[test]
fn undo_binds_the_current_interface_generation() {
    let mut l = Lab::new(&[&FAKE]);
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    let red = l.core.if_find_by_name("red").unwrap();
    let original = IfaceRef::bound(&red);
    l.configure(r#"protocol fake live { vrf "red"; } protocol fake blocker { slow stop; }"#);
    let old = l.proto("live").cf.clone();
    assert_eq!(old.vrf.as_ref(), Some(&original));
    let target = r#"protocol fake live { vrf "red"; }"#;
    assert_eq!(l.configure(target), CommitResult::Progress);
    let intermediate = l.proto("live").cf.clone();
    assert_eq!(intermediate.vrf, old.vrf);
    assert!(!Rc::ptr_eq(intermediate.vrf.as_ref().unwrap(), old.vrf.as_ref().unwrap()));
    assert_eq!(l.run(Core::config_undo), CommitResult::Queued);
    l.iface_delete("red");
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    assert!(Rc::ptr_eq(&red, &l.core.if_find_by_name("red").unwrap()));
    let current = IfaceRef::bound(&red);
    assert_ne!(original, current);
    assert_eq!(old.vrf.as_ref(), Some(&original));
    assert!(!IfaceRef::same_for_reconfigure(&intermediate.vrf, &old.vrf));
    let before = l.proto("live").id;
    common::finish(&mut l, "blocker");
    assert_ne!(l.proto("live").id, before);
    assert_eq!(l.proto("live").cf.vrf.as_ref(), Some(&current));
    assert_eq!(intermediate.vrf.as_ref(), Some(&original));
    assert!(IfaceRef::same_for_reconfigure(&l.proto("live").cf.vrf, &intermediate.vrf));
    assert!(Rc::ptr_eq(l.proto("live").vrf.as_ref().unwrap(), &red));
}

/// A given interface may be outside of the VRF, for example in a static route
/// which leaks to another one.
#[test]
fn neighbors_on_an_interface_of_another_vrf() {
    let mut l = Lab::new(&[&FAKE]);
    device(&mut l, "red", 10, UP | IfFlags::VRF, 0);
    device(&mut l, "eth0", 1, UP, 0);
    l.configure("protocol fake f { ipv4; vrf \"red\";
        neighbor :: dev \"eth0\" sticky;
        neighbor 10.0.0.2 dev \"eth0\" onlink sticky;
        neighbor :: dev \"eth1\" sticky; }");
    let up = |name: &str| vec![format!("f: neighbor :: Host on {name}")];
    let both_up = vec!["f: neighbor :: Host on eth0".to_owned(), "f: neighbor 10.0.0.2 Site on eth0".to_owned()];
    assert_eq!(hooks_with("neighbor"), [both_up.clone(), vec!["f: neighbor :: lost".to_owned()]].concat());
    device(&mut l, "eth0", 1, IfFlags::empty(), 0);
    assert_eq!(hooks_with("neighbor"), ["f: neighbor :: lost", "f: neighbor 10.0.0.2 lost"]);
    device(&mut l, "eth0", 1, UP, 0);
    assert_eq!(hooks_with("neighbor"), both_up);
    // It appears later, and then it moves.
    device(&mut l, "eth1", 2, UP, 0);
    assert_eq!(hooks_with("neighbor"), up("eth1"));
    device(&mut l, "eth1", 2, UP, 10);
    assert_eq!(hooks_with("neighbor").last(), up("eth1").first());
    device(&mut l, "eth1", 2, UP, 0);
    assert_eq!(hooks_with("neighbor").last(), up("eth1").first());
}

#[test]
fn listing() {
    let mut l = lab("protocol fake f { ipv4; }");
    l.iface("eth0", 1, &["10.0.0.1/24", "10.0.1.1/24", "2001:db8::1/64", "fe80::1/64"]);
    l.iface_flags("eth1", 2, IfFlags::ADMIN_UP, &[]);
    assert_eq!(
        l.cli("show interfaces"),
        "1001-eth0 up (index=1)\n\
         1004-\tPtP Multicast AdminUp LinkUp MTU=1500\n\
         1003-\t10.0.0.1/24 (Preferred, scope site)\n \
         \t10.0.1.1/24 (scope site)\n \
         \t2001:db8::1/64 (Preferred, scope univ)\n \
         \tfe80::1/64 (Preferred, scope link)\n\
         1001-eth1 up (index=2)\n\
         1004-\tPtP AdminUp LinkDown MTU=1500\n\
         0000 \n"
    );
    assert_eq!(
        l.cli("show interfaces summary"),
        "2005-Interface  State  IPv4 address       IPv6 address\n\
         1005-eth0       up     10.0.0.1/24        2001:db8::1/64\n \
         eth1       up                        \n\
         0000 \n"
    );
}

#[test]
fn dumps() {
    let mut l = lab("protocol fake f { ipv4; neighbor 10.0.0.2 sticky; neighbor 10.9.0.2 sticky; }");
    l.iface("eth0", 1, &["10.0.0.1/24", "10.0.1.1/32"]);
    let out = Dump::text(|out| {
        l.core.if_dump_all(out);
        l.core.neigh_dump_all(out);
    });
    assert_eq!(
        out,
        "Known network interfaces:\n\
         IF1: eth0 UP ADMIN-UP LINK-UP MC MTU=1500\n\
         \t10.0.0.1, net 10.0.0.0/24 bc 10.0.0.255 -> :: PRIMARY\n\
         \t10.0.1.1, net 10.0.1.1/32 bc :: -> :: HOST\n\
         Router ID: 0a000001\n\
         Known neighbors:\n\
         10.0.0.2 eth0 [] f scope site STICKY\n\
         10.9.0.2 [] [] f scope ? STICKY\n\
         \n"
    );
}

/// Interfaces chosen by a list of patterns, the first match decides.
#[test]
fn patterns() {
    let mut l = lab("protocol fake f { ipv4; }");
    let eth0 = l.iface("eth0", 1, &["10.0.0.1/24", "192.168.1.1/24"]);
    let eth1 = l.iface("eth1.5", 2, &["2001:db8::1/64"]);
    let (addrs, addrs6) = (eth0.addrs.borrow().clone(), eth1.addrs.borrow().clone());
    for (text, i, a, found) in [
        ("\"eth0\"", &eth0, None, Some(0)),
        ("\"eth*\"", &eth1, None, Some(0)),
        ("\"eth?\"", &eth1, None, None),
        ("-\"eth0\", \"*\"", &eth0, None, None),
        ("-\"eth0\", \"*\"", &eth1, None, Some(0)),
        // A prefix needs an address.
        ("192.168.0.0/16", &eth0, None, None),
        ("192.168.0.0/16", &eth0, Some(&addrs[0]), None),
        ("192.168.0.0/16", &eth0, Some(&addrs[1]), Some(0)),
        ("\"eth1*\" 192.168.0.0/16", &eth0, Some(&addrs[1]), None),
        ("-192.168.0.0/16, \"eth0\"", &eth0, Some(&addrs[1]), None),
        ("-192.168.0.0/16, \"eth0\"", &eth0, Some(&addrs[0]), Some(0)),
        ("\"x\"; \"eth0\"; \"*\"", &eth0, None, Some(1)),
        // This is not a restriction, not even to the family.
        ("0.0.0.0/0", &eth0, None, Some(0)),
        ("0.0.0.0/0", &eth1, Some(&addrs6[0]), Some(0)),
        ("-\"eth1*\" ::/0, 0.0.0.0/0", &eth0, Some(&addrs[0]), Some(0)),
        ("-\"eth1*\" ::/0, 0.0.0.0/0", &eth1, None, None),
        ("\"x\"; \"eth0\"; \"*\"", &eth1, None, Some(2)),
    ] {
        let patts: String = text.split(';').map(|t| format!("pattern {t}; ")).collect();
        l.configure(&format!("protocol fake f {{ ipv4; {patts} }}"));
        let cf = l.proto("f").cf.clone();
        let patts = &cf.spec::<FakeConfig>().patterns;
        assert_eq!(patts.iter().position(|p| p.matches(i, a.map(|a| &**a))), found, "{text} {}", i.name);
    }
}
