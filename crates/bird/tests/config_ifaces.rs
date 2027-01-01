//! Interface references in configuration checks and publications of one Core.

use bird_core::conf::{CommitResult, Reconfig};
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_proto_bfd::BFD;
use bird_proto_bgp::{config::BgpConfig, BGP};
use bird_proto_bridge::BRIDGE;
use bird_proto_evpn::EVPN;
use bird_proto_static::STATIC;
use bird_testkit::{Lab, DUMMY};

struct Guard {
    id: ProtoId,
}

impl Proto for Guard {
    proto_common!();

    fn check_soft_reconfigure(&self, _: &Core, _: &ProtoConfig) -> Result<(), String> {
        Err("guard: use a hard change".into())
    }
}

static GUARD: ProtoClass = ProtoClass { init: |_, id, _| Box::new(Guard { id }), ..DUMMY };

const CONFIG: &str = r#"
    router id 192.0.2.1;
    protocol dummy guard {}
    template bgp peer_base { disabled; local as 65001; vrf "blue"; interface "port0"; }
    protocol bgp peer_one from peer_base { neighbor 192.0.2.2 as 65002; }
    protocol bgp peer_two from peer_base { neighbor fe80::2%port1 as 65002; vrf default; }
    protocol bgp peer_three { disabled; local fe80::1%port2 as 65001; neighbor fe80::3 as 65002; }
    protocol bfd monitor { disabled; neighbor fe80::4%port3; neighbor 192.0.2.4 dev "port4"; }
    eth table et;
    evpn table ev;
    protocol bridge br { disabled; eth { table et; }; bridge device "br0"; }
    protocol evpn overlay {
        disabled; eth { table et; }; evpn { table ev; }; rd 1:1; route target (rt,1,1);
        encapsulation vxlan { tunnel device "vx0"; };
    }
    protocol static routes_v4 {
        disabled; ipv4; vrf "superseded"; vrf "blue";
        route 198.51.100.0/24 via "port5";
        route 203.0.113.0/24 via 192.0.2.6 dev "port6";
        route 198.18.0.0/15 via 192.0.2.7%port7;
        route 192.0.2.0/24 via "port0";
    }
"#;

#[test]
fn only_publication_registers_interface_names() {
    let mut l = Lab::new(&[&GUARD, &BFD, &BGP, &BRIDGE, &EVPN, &STATIC]);
    assert_eq!(l.configure("protocol dummy guard {}"), CommitResult::Done);
    let port = l.iface("port0", 42, &[]);
    let placeholder = l.core.if_get_by_name("port1");
    let snapshot = |l: &Lab| {
        l.core.ifaces.list.iter().map(|i| (i.name.clone(), Rc::strong_count(i))).collect::<Vec<_>>()
    };
    let before = snapshot(&l);
    let candidate = l.core.config_parse_str("test.conf", CONFIG).unwrap();
    let peer = candidate.protos.iter().find(|p| &*p.name == "peer_one").unwrap();
    assert!(peer.vrf.as_ref().unwrap().get().is_none());
    assert!(peer.spec::<Rc<BgpConfig>>().iface.as_ref().unwrap().get().is_none());
    assert_eq!(snapshot(&l), before);
    assert!(l.core.config_parse_str("test.conf", &format!("{CONFIG}\n invalid;")).is_err());
    let file = std::env::temp_dir().join(format!("bird-ifaces-{}.conf", std::process::id()));
    std::fs::write(&file, CONFIG).unwrap();
    l.core.params.config_name = file.clone();
    let (next, _) = l.core.config_parse_sources(&file).unwrap();
    for _ in 0..2 {
        assert!(l.command("configure check").ends_with("0020 Configuration OK\n"));
        assert_eq!(snapshot(&l), before);
    }
    std::fs::remove_file(file).unwrap();

    let result = l.run(|core| core.config_commit(candidate, Reconfig::Soft, Btime::ZERO));
    assert_eq!(result, CommitResult::Rejected);
    assert_eq!(l.log_level(Level::Err), ["guard: use a hard change"]);
    assert_eq!(l.core.config_generation(), 1);
    assert_eq!(snapshot(&l), before);

    let result = l.run(|core| core.config_commit(next, Reconfig::Hard, Btime::ZERO));
    assert!(matches!(result, CommitResult::Done | CommitResult::Progress));
    l.settle();
    let mut names: Vec<_> = l.core.ifaces.list.iter().map(|i| i.name.as_str()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["blue", "br0", "port0", "port1", "port2", "port3", "port4", "port5", "port6", "port7", "vx0"]
    );
    for i in &l.core.ifaces.list {
        if i.name != "port0" {
            assert!(i.has(IfFlags::SHUTDOWN));
            assert_eq!(i.index.get(), 0);
        }
    }
    let peer = l.proto("peer_one");
    let iface = peer.cf.spec::<Rc<BgpConfig>>().iface.as_ref().unwrap();
    assert!(Rc::ptr_eq(&iface.get().unwrap(), &port));
    let scoped = l.proto("peer_two").cf.spec::<Rc<BgpConfig>>().iface.as_ref().unwrap();
    assert!(Rc::ptr_eq(&scoped.get().unwrap(), &placeholder));
    assert!(peer.vrf_set && peer.vrf.as_ref().unwrap().name == "blue");
    assert!(same_iface(peer.vrf.as_ref(), l.proto("routes_v4").vrf.as_ref()));
    assert!(l.proto("peer_two").vrf_set && l.proto("peer_two").vrf.is_none());
    assert!(!l.proto("peer_three").vrf_set && l.proto("peer_three").vrf.is_none());
}

#[test]
fn scoped_address_follows_the_interface_vrf_at_publication() {
    let text = "protocol bgp peer { disabled; local as 65001; neighbor fe80::1%port0 as 65002; }";
    let mut l = Lab::new(&[&BGP]);
    l.iface_flags("blue", 10, IfFlags::ADMIN_UP | IfFlags::VRF, &[]);
    let port = l.iface("port0", 42, &[]);
    let generation = port.generation();
    let config = |l: &Lab| l.proto("peer").cf.spec::<Rc<BgpConfig>>().clone();
    assert_eq!(l.configure(text), CommitResult::Done);
    let before = config(&l);
    let pending = l.core.config_parse_str("test.conf", text).unwrap();
    let preview = pending.protos[0].spec::<Rc<BgpConfig>>().clone();
    assert!(!before.needs_restart(&preview));
    let result = l.run(|core| {
        let i = core.if_update(IfaceUpdate {
            name: port.name.clone(),
            index: port.index.get(),
            flags: IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST,
            mtu: 1500,
            master_index: 10,
            lladdr: MacAddr::default(),
            attrs: None,
        });
        core.if_end_partial_update(&i);
        assert!(Rc::ptr_eq(&port, &i));
        assert_eq!(generation, i.generation());
        assert!(before.needs_restart(&preview));
        assert!(preview.iface.as_ref().unwrap().get().is_none());
        core.config_commit(pending, Reconfig::Hard, Btime::ZERO)
    });
    assert!(matches!(result, CommitResult::Done | CommitResult::Progress));
    l.settle();
    let after = config(&l);
    assert!(before.needs_restart(&after));
    assert!(!after.needs_restart(&before));
    assert_eq!(after.iface, Some(IfaceRef::bound(&port)));
}
