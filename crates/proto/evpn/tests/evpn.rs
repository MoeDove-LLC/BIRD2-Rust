//! Protocol `evpn` in a running daemon, with routes of other routers put directly
//! into the table and artificial devices.

mod common;

use bird_core::bus::VlanRequest;
use bird_core::lib::evpn::EvpnNet;
use bird_core::prelude::*;
use bird_proto_bgp::attrs::EA_PREFIX_SID;
use bird_proto_bgp::BGP;
use bird_proto_bridge::BRIDGE;
use bird_proto_evpn::EVPN;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use bird_vpn::*;
use common::*;
use std::cell::RefCell;
use std::collections::HashMap;

/// Routes of this site.
const SITE: &str = "protocol static site { eth { table et; }; route eth 02:00:00:00:00:01 via \"d0\"; }";

fn delete(l: &mut Lab, r: &Remote) {
    update(l, &r.net, None);
}
/// Set attributes of an interface.
fn device(l: &mut Lab, name: &str, index: u32, master: u32, attrs: &[(EaCode, u32)], addr: Option<&str>) {
    let mut a = Rta::new(Rts::Device, Scope::Universe, Rtd::None);
    for (id, v) in attrs {
        a.eattrs.set_int(*id, 0, EaType::Int, *v);
    }
    if let Some(addr) = addr {
        a.eattrs.set_data(EA_IFACE_VXLAN_IP_ADDR, 0, EaType::IpAddress, &ip(addr).octets());
    }
    l.run(|core| {
        let i = core.if_update(IfaceUpdate {
            name: name.into(),
            index,
            flags: IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTIACCESS,
            mtu: 1500,
            master_index: master,
            lladdr: MacAddr::default(),
            attrs: Some(a),
        });
        core.if_end_partial_update(&i);
    });
    l.settle();
}
fn bridge(l: &mut Lab, pvid: Option<u32>) {
    let filtering = u32::from(pvid.is_some());
    let mut attrs = vec![(EA_IFACE_TYPE, IF_TYPE_BRIDGE), (EA_IFACE_BRIDGE_VLAN_FILTERING, filtering)];
    attrs.extend(pvid.map(|v| (EA_IFACE_BRIDGE_PVID, v)));
    device(l, "br0", 1, 0, &attrs, None);
}
fn vxlan(l: &mut Lab, vni: u32, addr: Option<&str>) {
    let attrs = [(EA_IFACE_TYPE, IF_TYPE_VXLAN), (EA_IFACE_VXLAN_ID, vni)];
    let attrs = if vni == 0 { &attrs[..1] } else { &attrs };
    device(l, "vx0", 2, 1, attrs, addr);
}

fn lab() -> Lab {
    let mut l = Lab::new(&[&BGP, &BRIDGE, &EVPN, &STATIC]);
    l.iface("d0", 9, &[]);
    l
}
/// Bridge without VLANs and a device with VNI 100.
fn simple_lab() -> Lab {
    let mut l = lab();
    bridge(&mut l, None);
    vxlan(&mut l, 100, Some("192.0.2.1"));
    l
}
fn text(options: &str, rest: &str) -> String {
    format!(
        "eth table et; evpn table ev; {OTHERS} {rest}
         protocol evpn e {{ eth {{ table et; }}; evpn {{ table ev; }}; {options} }}"
    )
}
const COMMON: &str = "rd 1:1; route target (rt,1,1); encapsulation vxlan { tunnel device \"vx0\"; };";
/// Default options.
fn config(options: &str, rest: &str) -> String {
    text(&format!("{COMMON} {options}"), rest)
}

/// Networks of a table from a protocol, sorted.
fn nets(l: &Lab, table: &str, proto: &str) -> Vec<String> {
    let t = l.table(table).fib.iter();
    let ours = |r: &Rte| &**r.src.proto_name.borrow() == proto;
    let mut v: Vec<_> = t.flat_map(|n| n.routes.iter().filter(|r| ours(r)).map(|_| n.addr.clone())).collect();
    v.sort();
    v.iter().map(|n| n.to_string()).collect()
}
/// Short forms of ethernet routes: address, VLAN, gateway, label, VNI and preference.
fn eth(l: &Lab) -> Vec<String> {
    let mut v = vec![];
    for n in l.table("et").fib.iter() {
        let NetAddr::Eth { mac, vid } = &n.addr else { panic!("not ethernet") };
        for (i, r) in n.routes.iter().enumerate().filter(|(_, r)| r.attrs.source == Rts::Evpn) {
            let (a, nh) = (&r.attrs, &r.attrs.nh[0]);
            assert_eq!(nh.iface.as_ref().unwrap().name, "vx0");
            let best = if i == 0 { "*" } else { "" };
            let vni = a.eattrs.get_int(EA_MPLS_LABEL, 0);
            v.push(format!("{:x}/{vid} {} {} {vni} {}{best}", mac.0[5], nh.gw, nh.labels[0], a.pref));
        }
    }
    v.sort();
    v
}
/// Local routes as if learned by a bridge.
fn learned(list: &[u8]) -> String {
    let route = |i: &u8| format!("route eth 02:00:00:00:00:{i:02x} via \"d0\";");
    let routes: String = list.iter().map(route).collect();
    format!(
        "protocol static site {{ eth {{ table et; import filter {{ preference = 100; kbr_source = KBR_SRC_DYNAMIC; accept; }}; }}; {routes} }}"
    )
}

type Requests = Rc<RefCell<Vec<String>>>;

/// Record requests for VLANs like protocol `bridge`.
fn subscribe(l: &mut Lab) -> Requests {
    let list = Requests::default();
    let log = list.clone();
    let hook = move |_: &mut Core, msg: &dyn std::any::Any| {
        let r = msg.downcast_ref::<VlanRequest>().unwrap();
        log.borrow_mut().push(format!("{} {} {:?}", r.iface.name, r.update, r.vlans));
    };
    let pid = *l.core.proto_order.iter().find(|p| l.core.protos[**p].name[..] == *"others").unwrap();
    l.run(|core| core.bus_subscribe(pid, "vlan:br0", Rc::new(hook)));
    l.settle();
    list
}

#[test]
fn exported_routes() {
    let mut l = simple_lab();
    l.configure(&config("", &format!("{SITE} protocol static none {{ eth {{ table et; }};
        route eth 00:00:00:00:00:00 via \"d0\"; route eth 01:00:00:00:00:01 via \"d0\"; route eth 02:00:00:00:00:03 vlan 7 via \"d0\"; }}")));
    assert_eq!(l.state("e"), "up");
    assert_eq!(nets(&l, "ev", "e"), ["evpn mac 1:1 0 02:00:00:00:00:01 *", "evpn imet 1:1 0 192.0.2.1"]);
    let shown = l.cli("show route table ev all");
    for line in [
        "BGP.next_hop: 192.0.2.1",
        "mpls_label: 100",
        "BGP.ext_community: (generic, 0x30c0000, 0x8) (rt, 1, 1) (generic, 0x6000100, 0x0)",
        "BGP.ext_community: (generic, 0x30c0000, 0x8) (rt, 1, 1)\n",
        "BGP.pmsi_tunnel: ingress-replication 192.0.2.1 mpls 100",
        "[e ",
        "* (120/0)",
    ] {
        assert!(shown.contains(line), "no {line} in {shown}");
    }
    let shown = l.cli("show protocols all e");
    assert!(shown.contains("  VNI: 100\n") && shown.contains("  Router address: 192.0.2.1\n"), "{shown}");
}

#[test]
fn limited_replay() {
    // A MAC from the site and an IMET generated by EVPN share a limit.
    // In reverse, two MAC/IP advertisements share one slot alongside a remote IMET.
    for local in [true, false] {
        let (table, site, a, b) = if local {
            ("ev", SITE, "net.evpn_type = NET_EVPN_MAC", "net.evpn_type = NET_EVPN_IMET")
        } else {
            ("et", "", "gw = 192.0.2.2", "gw = 192.0.2.3")
        };
        let config = |limit, filter: &str| {
            let opts = format!("import limit {limit} action disable; import {filter};");
            let (eth, evpn) = if local { ("", opts.as_str()) } else { (opts.as_str(), "") };
            format!(
                "eth table et; evpn table ev; {OTHERS} {site}
                 protocol evpn e {{ eth {{ table et; {eth} }}; evpn {{ table ev; {evpn} }}; {COMMON} }}"
            )
        };
        let mut l = simple_lab();
        l.configure(&config(2, "all"));
        if !local {
            add(&mut l, &Remote::imet(2, 0));
            add(&mut l, &Remote::mac(3, 0, 2, None));
            add(&mut l, &Remote::mac(3, 0, 2, Some("192.0.2.42")));
        }
        let both = nets(&l, table, "e");
        assert_eq!(both.len(), 2);
        for (filter, i) in [(b, 1), (a, 0), (b, 1)] {
            l.configure(&config(1, &format!("where {filter}")));
            l.advance(Btime::secs(1));
            assert_eq!(nets(&l, table, "e"), [both[i].as_str()]);
        }
        l.configure(&config(2, "all"));
        assert_eq!(nets(&l, table, "e"), both);
        l.configure(&config(1, &format!("where {a} || {b}")));
        l.advance(Btime::secs(1));
        assert_eq!(l.state("e"), "down");
    }
}

#[test]
fn imported_routes() {
    let mut l = simple_lab();
    l.configure(&config("", ""));
    let good = Remote::mac(2, 0, 1, None);
    add(&mut l, &good);
    add(&mut l, &Remote::imet(2, 0));
    // Unknown tag, foreign target, multicast address, route types without a use
    add(&mut l, &Remote::mac(2, 5, 2, None));
    add(&mut l, &Remote { communities: vec![TARGET + 1, VXLAN], ..Remote::mac(2, 0, 2, None) });
    let group = MacAddr([1, 0, 0, 0, 0, 2]);
    add(&mut l, &Remote::new(EvpnNet::Mac { rd: rd(2), tag: 0, mac: group, ip: None }, 2));
    let esi = bird_core::lib::evpn::EvpnEsi([1; 10]);
    add(&mut l, &Remote::new(EvpnNet::Ead { rd: rd(2), tag: 0, esi }, 2));
    add(&mut l, &Remote::new(EvpnNet::Es { rd: rd(2), esi, rtr: ip("192.0.2.2") }, 2));
    assert_eq!(eth(&l), ["0/0 192.0.2.2 200 100 80*", "1/0 192.0.2.2 200 100 80*"]);
    let shown = l.cli("show route table et eth 02:00:00:00:00:01 all");
    assert!(shown.contains("* (80/10)") && shown.contains("BGP.ext_community: (rt, 1, 1)"), "{shown}");
    assert!(!shown.contains("next_hop"), "{shown}");
    assert_eq!(l.log_level(bird_core::log::Level::Err), [""; 0]);

    // Routes which can not be used
    let bad: [(Remote, &str); 4] = [
        (Remote { communities: vec![TARGET], ..good.clone() }, "No matching encapsulation found for"),
        (
            Remote { communities: vec![TARGET, VXLAN + 0x100], ..good.clone() },
            "No matching encapsulation found for",
        ),
        (Remote { label: None, ..good.clone() }, "Missing MPLS label stack in"),
        (Remote { label: None, ..Remote::imet(2, 0) }, "Missing PMSI_TUNNEL attribute in"),
    ];
    for (r, msg) in bad {
        let good = Remote { communities: vec![TARGET, VXLAN], label: Some(200), ..r.clone() };
        add(&mut l, &good);
        assert_eq!(eth(&l).len(), 2);
        add(&mut l, &r);
        assert_eq!(eth(&l).len(), 1, "{msg}");
        assert_eq!(
            l.log_level(bird_core::log::Level::Err),
            [format!("e: {msg} {}", NetAddr::Evpn(Rc::new(r.net.clone())))]
        );
        add(&mut l, &good);
    }

    // The label field has a part of an SRv6 SID (RFC 9252 6.2) and not a VNI. BGP tells the reason.
    for r in [good.clone(), Remote::imet(2, 0)] {
        let mut a = r.attrs();
        a.eattrs.set_data(EA_PREFIX_SID, BAF_OPTIONAL | BAF_TRANSITIVE, EaType::Opaque, &[6, 0, 1, 0]);
        update(&mut l, &r.net, Some(a));
        assert_eq!(eth(&l).len(), 1);
        assert_eq!(l.log_level(bird_core::log::Level::Err), [""; 0]);
        add(&mut l, &r);
        assert_eq!(eth(&l).len(), 2);
    }

    // The next hop of BGP can not be reached.
    let unreachable = Rta { dest: Rtd::Unreachable, nh: Nexthops::new(), ..good.attrs() };
    update(&mut l, &good.net, Some(unreachable));
    assert_eq!(eth(&l), ["0/0 192.0.2.2 200 100 80*"]);

    // Default encapsulation, changed in place
    add(&mut l, &Remote { communities: vec![TARGET], ..good });
    assert_eq!(eth(&l).len(), 1);
    let default = COMMON.replace("\"vx0\";", "\"vx0\"; default on;");
    l.configure(&text(&default, ""));
    assert_eq!(eth(&l), ["0/0 192.0.2.2 200 100 80*", "1/0 192.0.2.2 200 100 80*"]);
}

#[test]
fn more_routes_for_an_address() {
    let mut l = simple_lab();
    l.configure(&config("", ""));
    // One router announces it alone and with an IP address (gap 7).
    let (plain, with_ip) = (Remote::mac(2, 0, 1, None), Remote::mac(2, 0, 1, Some("10.0.0.1")));
    add(&mut l, &plain);
    add(&mut l, &with_ip);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80*"]);
    delete(&mut l, &with_ip);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80*"]);
    add(&mut l, &with_ip);
    delete(&mut l, &plain);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80*"]);

    // The metric of the way to routers decides.
    add(&mut l, &Remote { metric: 5, ..Remote::mac(3, 0, 1, None) });
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80", "1/0 192.0.2.3 200 100 80*"]);
    // A newer location is better.
    add(&mut l, &Remote::mac(4, 0, 1, None).moved(1));
    assert!(eth(&l).contains(&"1/0 192.0.2.4 200 100 80*".into()), "{:?}", eth(&l));
    for r in [&with_ip, &Remote::mac(3, 0, 1, None), &Remote::mac(4, 0, 1, None)] {
        delete(&mut l, r);
    }
    assert!(eth(&l).is_empty());

    // Two routers with the same distinguisher (gap 8)
    let other =
        Remote { net: EvpnNet::Imet { rd: rd(2), tag: 0, rtr: ip("192.0.2.3") }, ..Remote::imet(3, 0) };
    add(&mut l, &Remote::imet(2, 0));
    add(&mut l, &other);
    let list = eth(&l);
    assert!(
        list.len() == 2 && list[0].starts_with("0/0 192.0.2.2") && list[1].starts_with("0/0 192.0.2.3"),
        "{list:?}"
    );
    delete(&mut l, &other);
    assert_eq!(eth(&l), ["0/0 192.0.2.2 200 100 80*"]);
}

/// Sequence number and flag of our announcement.
fn announced(l: &Lab) -> Option<String> {
    let m = own_mac(&l.core, 1)?;
    Some(format!("{}{}", if m.is_static { "static " } else { "" }, m.seq))
}

#[test]
fn moving_address() {
    let mut l = simple_lab();
    let here = config("", &learned(&[1]));
    let gone = config("", &learned(&[]));
    l.configure(&here);
    assert_eq!(announced(&l).as_deref(), Some("0"));

    // It moves to another router, whose route has to win in the ethernet table.
    let r = Remote::mac(2, 0, 1, None);
    add(&mut l, &r.clone().moved(1));
    assert_eq!(announced(&l), None);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 101*"]);
    // The bridge forgets the local one after that.
    l.configure(&gone);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80*"]);
    // It is back with a higher number.
    l.configure(&here);
    assert_eq!(announced(&l).as_deref(), Some("2"));
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80"]);
    delete(&mut l, &r);
    assert_eq!(announced(&l).as_deref(), Some("2"));

    // Both announce it at the same time: the lower address wins.
    l.configure(&gone);
    assert_eq!(announced(&l), None);
    l.configure(&here);
    assert_eq!(announced(&l).as_deref(), Some("0"));
    add(&mut l, &r);
    assert_eq!(announced(&l).as_deref(), Some("0"));
    delete(&mut l, &r);
    let lower = Remote { router: ip("192.0.2.0"), ..r };
    add(&mut l, &lower);
    assert_eq!(announced(&l), None);
    delete(&mut l, &lower);
    assert_eq!(announced(&l).as_deref(), Some("0"));
}

/// The session with the last location is down for a long time: every other route is better, and
/// so is a host which is here.
#[test]
fn stale_routes() {
    let mut l = simple_lab();
    l.configure(&config("", ""));
    let mark = |l: &mut Lab, r: &Remote| add(l, &Remote { is_stale: true, ..r.clone() });
    let (old, last) = (Remote::mac(2, 0, 1, None), Remote::mac(3, 0, 1, None).moved(5));
    add(&mut l, &old);
    add(&mut l, &last);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80", "1/0 192.0.2.3 200 100 80*"]);
    mark(&mut l, &last);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80*", "1/0 192.0.2.3 200 100 80"]);
    // The same between routes with one distinguisher
    let same_rd = Remote::mac(2, 0, 1, Some("10.0.0.1"));
    mark(&mut l, &Remote { router: ip("192.0.2.4"), ..same_rd.clone().moved(9) });
    assert!(eth(&l).contains(&"1/0 192.0.2.2 200 100 80*".into()), "{:?}", eth(&l));
    delete(&mut l, &same_rd);
    delete(&mut l, &old);
    assert_eq!(eth(&l), ["1/0 192.0.2.3 200 100 80*"]);

    l.configure(&config("", &learned(&[1])));
    add(&mut l, &last.clone().moved(8));
    assert_eq!(announced(&l), None);
    mark(&mut l, &last.clone().moved(8));
    assert_eq!(announced(&l).as_deref(), Some("6"));
    assert_eq!(eth(&l), ["1/0 192.0.2.3 200 100 80"]);

    // The host comes here, while there is an old route of another router too. When the session with
    // the last location is up again, it has to be known that this was the last move.
    l.configure(&config("", ""));
    add(&mut l, &old.moved(2));
    assert_eq!(announced(&l), None);
    l.configure(&config("", &learned(&[1])));
    assert_eq!(announced(&l).as_deref(), Some("9"));
    add(&mut l, &last.moved(8));
    assert_eq!(announced(&l).as_deref(), Some("9"));
}

#[test]
fn static_address() {
    let mut l = simple_lab();
    l.configure(&config("", SITE));
    add(&mut l, &Remote::mac(2, 0, 1, None).moved(5));
    assert_eq!(announced(&l).as_deref(), Some("static 0"));
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 80"]);
    // A dynamic address does not replace a remote static one.
    let mut fixed = Remote::mac(2, 0, 1, None);
    fixed.communities.push(0x0600_0100_0000_0000);
    l.configure(&config("", &learned(&[1])));
    add(&mut l, &fixed);
    assert_eq!(announced(&l), None);
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 101*"]);
}

/// An address which is static elsewhere has appeared here.
#[test]
fn alert_about_static_address() {
    let mut l = simple_lab();
    let mut fixed = Remote::mac(2, 0, 1, None);
    fixed.communities.push(0x0600_0100_0000_0000);
    l.configure(&config("", SITE));
    add(&mut l, &fixed);
    let warnings = |l: &mut Lab| l.log_level(bird_core::log::Level::Warn);
    // Both were configured, as the address of a gateway which is everywhere.
    assert_eq!(warnings(&mut l), [""; 0]);
    let msg = "e: Address 02:00:00:00:00:01 was learned here, but it is static at 192.0.2.2";
    for _ in 0..2 {
        l.configure(&config("", ""));
        assert_eq!(warnings(&mut l), [""; 0]);
        l.configure(&config("", &learned(&[1])));
        assert_eq!(warnings(&mut l), [msg]);
        // Another version of the route is not another event.
        add(&mut l, &Remote { metric: 11, ..fixed.clone() });
        assert_eq!(warnings(&mut l), [""; 0]);
    }
    // The remote route wins whatever its preference is, but somebody has to know about the host.
    l.configure(&config("", ""));
    let prefer = |rest: &str| text(COMMON, rest).replace("eth { table et; }; evpn", "eth { table et; preference 200; }; evpn");
    l.configure(&prefer(""));
    l.log();
    l.configure(&prefer(&learned(&[1])));
    assert_eq!(eth(&l), ["1/0 192.0.2.2 200 100 200*"]);
    assert_eq!(warnings(&mut l), [msg]);
    l.configure(&config("", ""));
    // A host which appears again and again does not fill the log.
    for _ in 0..50 {
        l.configure(&config("", ""));
        l.configure(&config("", &learned(&[1])));
    }
    let count = warnings(&mut l).len();
    assert!((1..20).contains(&count), "{count}");
}

#[test]
fn duplicate_address() {
    let mut l = simple_lab();
    let options = "duplicate detection { moves 2; hold time 300 ms; };";
    let with = |here: bool| config(options, &learned(if here { &[1] } else { &[] }));
    let move_around = |l: &mut Lab, seq: u32| {
        l.configure(&with(false));
        add(l, &Remote::mac(2, 0, 1, None).moved(seq));
        l.configure(&with(true));
    };
    move_around(&mut l, 0);
    assert_eq!(announced(&l).as_deref(), Some("1"));
    l.log();
    move_around(&mut l, 2);
    let msg =
        "e: Duplicate address 02:00:00:00:00:01, moved 2 times in 180 s between 192.0.2.2 and this router";
    assert_eq!(l.log_level(bird_core::log::Level::Warn), [msg]);
    // It stays here, but others are not told.
    assert_eq!((announced(&l), eth(&l)), (None, vec!["1/0 192.0.2.2 200 100 80".into()]));
    add(&mut l, &Remote::mac(2, 0, 1, None).moved(9));
    assert_eq!((announced(&l), eth(&l)), (None, vec!["1/0 192.0.2.2 200 100 80".into()]));
    assert!(l.cli("show protocols all e").contains("  Duplicate addresses: 1\n"));
    // Another attempt after a while
    l.run_until("the end of the hold time", |core| own_mac(core, 1).is_some());
    assert_eq!(announced(&l).as_deref(), Some("10"));
    assert_eq!(
        l.log_level(bird_core::log::Level::Info),
        ["e: Address 02:00:00:00:00:01 is not duplicate any more"]
    );
}

/// Addresses learned on the tunnel belong to other routers.
#[test]
fn address_behind_tunnel() {
    let mut l = simple_lab();
    let with = |source: &str| {
        config("", &format!("protocol static site {{ eth {{ table et; import filter {{ kbr_source = {source}; accept; }}; }};
            route eth 02:00:00:00:00:01 via \"vx0\"; }}"))
    };
    for (source, expected) in [
        ("KBR_SRC_DYNAMIC", None),
        ("KBR_SRC_STATIC", None),
        // The address of the device itself
        ("KBR_SRC_LOCAL", Some("static 0")),
    ] {
        l.configure(&with(source));
        assert_eq!(announced(&l).as_deref(), expected, "{source}");
    }
}

const VLANS: &str = "vlan 10; vlan 20 { vni 2000; vid 21; range 2; };";

/// Bridge with VLANs and a device for more networks.
fn vlan_lab() -> Lab {
    let mut l = lab();
    bridge(&mut l, Some(1));
    vxlan(&mut l, 0, Some("192.0.2.1"));
    l
}

#[test]
fn vlans() {
    let mut l = vlan_lab();
    let site = "protocol static site { eth { table et; }; route eth 02:00:00:00:00:01 vlan 10 via \"d0\";
        route eth 02:00:00:00:00:01 vlan 22 via \"d0\"; route eth 02:00:00:00:00:01 vlan 1 via \"d0\"; }";
    // Without VNI, there is no untagged traffic (gap 12).
    l.configure(&config(VLANS, site));
    let requests = subscribe(&mut l);
    let (imet10, imet20, imet21) =
        ("evpn imet 1:1 10 192.0.2.1", "evpn imet 1:1 20 192.0.2.1", "evpn imet 1:1 21 192.0.2.1");
    let (mac10, mac21) = ("evpn mac 1:1 10 02:00:00:00:00:01 *", "evpn mac 1:1 21 02:00:00:00:00:01 *");
    assert_eq!(nets(&l, "ev", "e"), [mac10, mac21, imet10, imet20, imet21]);
    assert_eq!(*requests.borrow(), ["vx0 true [(10, 10), (21, 2000), (22, 2001)]"]);
    for r in [
        Remote::mac(2, 10, 5, None),
        Remote::mac(2, 20, 5, None),
        Remote::mac(2, 21, 5, None),
        Remote::mac(2, 0, 5, None),
    ] {
        add(&mut l, &r);
    }
    add(&mut l, &Remote::imet(2, 10));
    add(&mut l, &Remote::imet(2, 21));
    let list = [
        "0/10 192.0.2.2 200 10 80*",
        "0/22 192.0.2.2 200 2001 80*",
        "5/10 192.0.2.2 200 10 80*",
        "5/21 192.0.2.2 200 2000 80*",
        "5/22 192.0.2.2 200 2001 80*",
    ];
    assert_eq!(eth(&l), list);

    // One has another VLAN ID, one is removed and one is new.
    requests.borrow_mut().clear();
    l.configure(&config("vlan 10; vlan 20 { vni 2000; vid 22; }; vlan 30;", site));
    assert_eq!(l.state("e"), "up");
    assert_eq!(
        nets(&l, "ev", "e"),
        [mac10, "evpn mac 1:1 20 02:00:00:00:00:01 *", imet10, imet20, "evpn imet 1:1 30 192.0.2.1"]
    );
    assert_eq!(eth(&l), [list[0], list[2], "5/22 192.0.2.2 200 2000 80*"]);
    assert_eq!(*requests.borrow(), ["vx0 false [(21, 2000), (22, 2001)]", "vx0 true [(22, 2000), (30, 30)]"]);

    // Untagged traffic belongs to the VLAN which is the default of the bridge
    // (gap 13).
    requests.borrow_mut().clear();
    l.configure(&config("vni 5; tag 7; vlan 10;", site));
    assert_eq!(l.state("e"), "up");
    let (root_mac, root_imet) = ("evpn mac 1:1 7 02:00:00:00:00:01 *", "evpn imet 1:1 7 192.0.2.1");
    assert_eq!(nets(&l, "ev", "e"), [root_mac, mac10, root_imet, imet10]);
    assert_eq!(*requests.borrow(), ["vx0 false []", "vx0 true [(1, 5), (10, 10)]"]);
    // It stays after a change of others (gap 9).
    l.configure(&config("vni 5; tag 7; vlan 10; vlan 20;", site));
    assert_eq!(nets(&l, "ev", "e"), [root_mac, mac10, root_imet, imet10, imet20]);
    l.cli("disable e");
    assert_eq!(requests.borrow().last().unwrap(), "vx0 false []");
    l.run_until("removal of routes", |core| {
        let of_e = |r: &Rte| &**r.src.proto_name.borrow() == "e";
        !core.tables.iter().any(|(_, t)| t.fib.iter().any(|n| n.routes.iter().any(of_e)))
    });
}

#[test]
fn default_vlan() {
    let mut l = vlan_lab();
    // It is used otherwise, or there is none.
    l.configure(&config("vni 5; vlan 1; vlan 10;", ""));
    let msg = "e: Bridge br0 has no VLAN for untagged traffic";
    assert_eq!(l.log_level(bird_core::log::Level::Warn), [msg]);
    assert_eq!(nets(&l, "ev", "e"), ["evpn imet 1:1 1 192.0.2.1", "evpn imet 1:1 10 192.0.2.1"]);
    bridge(&mut l, Some(0));
    l.configure(&config("vni 5;", ""));
    assert_eq!((l.state("e"), l.log_level(bird_core::log::Level::Err)), ("start", vec![msg.into()]));
    bridge(&mut l, Some(3));
    assert_eq!(l.state("e"), "up");
    let requests = subscribe(&mut l);
    assert_eq!(*requests.borrow(), ["vx0 true [(3, 5)]"]);
    // Another default VLAN
    bridge(&mut l, Some(4));
    assert_eq!(requests.borrow()[1..], ["vx0 false []", "vx0 true [(4, 5)]"]);
}

#[test]
fn changes_of_targets() {
    let mut l = simple_lab();
    let with = |targets: &str| {
        text(&format!("rd 1:1; {targets}; encapsulation vxlan {{ tunnel device \"vx0\"; }};"), SITE)
    };
    l.configure(&with("import target none; export target none"));
    let count = |l: &mut Lab, target: &str| {
        let shown =
            l.cli(&format!("show route table ev protocol e where (rt,1,{target}) ~ bgp_ext_community count"));
        shown
            .lines()
            .find_map(|line| line.split_once(" of "))
            .map(|_| shown.contains("2 of "))
            .unwrap_or(false)
    };
    add(&mut l, &Remote::mac(2, 0, 5, None));
    assert!(eth(&l).is_empty() && !count(&mut l, "3"));
    // Both types of routes have the new target (gap 10).
    l.configure(&with("import target all; export target (rt,1,3)"));
    assert_eq!(l.state("e"), "up");
    assert!(count(&mut l, "3"));
    assert_eq!(eth(&l), ["5/0 192.0.2.2 200 100 80*"]);
    l.configure(&with("import target []; export target (rt,1,4)"));
    assert!(count(&mut l, "4") && eth(&l).is_empty());

    // Filters of the channel are applied to both too.
    let filtered = with("import target []; export target (rt,1,4)").replace(
        "evpn { table ev; }; rd",
        "evpn { table ev; import filter { bgp_ext_community.add((rt,1,9)); accept; }; }; rd",
    );
    l.configure(&filtered);
    assert!(count(&mut l, "9"));
}

#[test]
fn restarts() {
    let mut l = simple_lab();
    let base = format!("vni 100; {COMMON}");
    l.configure(&text(&base, ""));
    let since = |l: &Lab| l.proto("e").last_state_change;
    let mut last = since(&l);
    // Options which are the same as before or learned (gap 11)
    let router = |r: &str| base.replace("\"vx0\";", &format!("\"vx0\"; router address {r};"));
    for (options, is_same) in [
        (format!("tag 0; {base}"), true),
        (format!("tag 7; {base}"), false),
        (router("192.0.2.1"), false),
        (router("192.0.2.1").replace("vni 100;", ""), false),
        (router("192.0.2.1"), true),
        (base.clone(), false),
        (format!("vid 5; {base}"), false),
        (format!("vid 5; {base}").replace("rd 1:1", "rd 1:2"), false),
    ] {
        l.wait(Btime::millis(2));
        l.configure(&text(&options, ""));
        assert_eq!(l.state("e"), "up", "{options}");
        assert_eq!(since(&l) == last, is_same, "{options}");
        last = since(&l);
    }
}

#[test]
fn waiting_for_devices() {
    let mut l = lab();
    let errors = |l: &mut Lab| l.log_level(bird_core::log::Level::Err);
    l.configure(&config("", ""));
    assert_eq!((l.state("e"), errors(&mut l).len()), ("start", 0));
    let up = [(EA_IFACE_TYPE, IF_TYPE_VXLAN), (EA_IFACE_VXLAN_ID, 100)];
    device(&mut l, "vx0", 2, 0, &up, None);
    assert_eq!(errors(&mut l), ["e: Interface vx0 has no master bridge"]);
    device(&mut l, "br0", 1, 0, &[], None);
    device(&mut l, "vx0", 2, 1, &[], None);
    assert_eq!(errors(&mut l), ["e: Interface vx0 is not VXLAN"]);
    device(&mut l, "vx0", 2, 1, &up[..1], None);
    assert_eq!(errors(&mut l), ["e: Interface br0 is not a bridge"]);
    // Changes of the bridge are noticed too (gap 19).
    bridge(&mut l, None);
    assert_eq!(errors(&mut l), ["e: Unknown VNI"]);
    vxlan(&mut l, 100, None);
    assert_eq!(errors(&mut l), ["e: Unknown router IP"]);
    vxlan(&mut l, 100, Some("192.0.2.1"));
    assert_eq!((l.state("e"), errors(&mut l).len()), ("up", 0));
    assert_eq!(nets(&l, "ev", "e"), ["evpn imet 1:1 0 192.0.2.1"]);
    // Another address needs new routes.
    vxlan(&mut l, 100, Some("192.0.2.9"));
    assert_eq!(nets(&l, "ev", "e"), ["evpn imet 1:1 0 192.0.2.9"]);

    l.configure(&config("vni 101;", ""));
    assert_eq!((l.state("e"), errors(&mut l)), ("start", vec!["e: VNI mismatch".into()]));
    l.configure(&config("vlan 7;", ""));
    assert_eq!((l.state("e"), errors(&mut l)), ("start", vec!["e: VNI mismatch".into()]));
    vxlan(&mut l, 0, Some("192.0.2.9"));
    assert_eq!(nets(&l, "ev", "e"), ["evpn imet 1:1 7 192.0.2.9"]);
    let other = COMMON.replace("\"vx0\";", "\"vx0\"; router address 192.0.2.7;");
    l.configure(&text(&format!("{other} vni 5;"), ""));
    assert_eq!((l.state("e"), errors(&mut l)), ("start", vec!["e: Router IP mismatch".into()]));
    l.iface_delete("vx0");
    vxlan(&mut l, 0, None);
    assert_eq!(nets(&l, "ev", "e"), ["evpn imet 1:1 0 192.0.2.7"]);
    l.iface_delete("vx0");
    assert_eq!((l.state("e"), nets(&l, "ev", "e").len()), ("start", 0));
}

/// Two instances on different bridges choose different distinguishers and exchange
/// routes with each other.
#[test]
fn automatic_distinguishers() {
    let mut l = simple_lab();
    l.iface("eth0", 20, &["192.0.2.1/24"]);
    device(&mut l, "br1", 5, 0, &[(EA_IFACE_TYPE, IF_TYPE_BRIDGE)], None);
    device(
        &mut l,
        "vx1",
        6,
        5,
        &[(EA_IFACE_TYPE, IF_TYPE_VXLAN), (EA_IFACE_VXLAN_ID, 300)],
        Some("192.0.2.5"),
    );
    let second = format!(
        "eth table et2; protocol evpn e2 {{ eth {{ table et2; }}; evpn {{ table ev; }}; {} }}",
        COMMON.replace("1:1;", "auto;").replace("vx0", "vx1")
    );
    let collision = format!("{} {}", config("", SITE), second.replace("rd auto", "rd 1:1"));
    assert!(l.config_error(&collision).contains("1:1"));

    let first = config("", &format!("{second} {SITE}")).replace("rd 1:1", "rd auto");
    l.configure(&first);
    assert_eq!(nets(&l, "ev", "e")[1..], ["evpn imet 10.0.0.1:2 0 192.0.2.1"]);
    assert_eq!(nets(&l, "ev", "e2"), ["evpn imet 10.0.0.1:1 0 192.0.2.5"]);
    assert!(l.cli("show protocols all e").contains("  Route distinguisher: 10.0.0.1:2\n"));
    assert_eq!(eth(&l), ["0/0 192.0.2.5 300 100 80*"]);
    l.cli("restart e2");
    assert_eq!(nets(&l, "ev", "e2"), ["evpn imet 10.0.0.1:1 0 192.0.2.5"]);

    // Reverse declaration order and fix one RD. MAC and IMET routes must agree.
    let fixed = second.replace("rd auto", "rd 10.0.0.1:1");
    let ordered = format!("{} {fixed}", config("", SITE).replace("rd 1:1", "rd auto"));
    l.configure("protocol static idle { ipv4; }");
    l.configure(&ordered);
    assert_eq!(
        nets(&l, "ev", "e"),
        ["evpn mac 10.0.0.1:2 0 02:00:00:00:00:01 *", "evpn imet 10.0.0.1:2 0 192.0.2.1"]
    );
    assert_eq!(nets(&l, "ev", "e2"), ["evpn imet 10.0.0.1:1 0 192.0.2.5"]);
}

/// Reconfiguration is not a flap of routes.
#[test]
fn damping() {
    let mut l = simple_lab();
    let with = |target: &str| {
        let common = COMMON
            .replace("route target (rt,1,1)", &format!("import target (rt,1,1); export target {target}"));
        text(&common, SITE).replace(
            "evpn { table ev; }; rd",
            "evpn { table ev; import damping { half life 60 s; suppress 1500; reuse 1000; }; }; rd",
        )
    };
    l.configure(&with("(rt,1,1)"));
    for i in 2..9 {
        l.configure(&with(&format!("(rt,1,{i})")));
        assert_eq!(l.state("e"), "up");
        let t = l.table("ev").fib.iter();
        let is_damped = t.flat_map(|n| n.routes.iter()).any(|r| r.flags.contains(RteFlags::DAMPED));
        assert!(!is_damped, "change {i}");
    }
}

/// Small generator of random numbers (xorshift).
struct Random(u64);
impl Random {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// Where addresses are, by the tag and the last octet of the address.
#[derive(Default)]
struct World {
    vlans: Vec<u16>,
    local: Vec<(u16, u8)>,
    remote: Vec<(u16, u8, Remote)>,
    /// The last announced numbers of local addresses.
    numbers: HashMap<(u16, u8), u32>,
}
impl World {
    fn configure(&self, l: &mut Lab) {
        let route = |a: &(u16, u8)| format!("route eth 02:00:00:00:00:{:02x} vlan {} via \"d0\";", a.1, a.0);
        let routes: String = self.local.iter().map(route).collect();
        let import = "import filter { preference = 100; kbr_source = KBR_SRC_DYNAMIC; accept; };";
        let site = format!("protocol static site {{ eth {{ table et; {import} }}; {routes} }}");
        let vlans: String = self.vlans.iter().map(|v| format!("vlan {v};")).collect();
        l.configure(&config(&format!("{vlans} duplicate detection off;"), &site));
    }
    /// Routes of the protocol follow from what is known, except the owner of an address
    /// which is on both sides.
    fn check(&mut self, l: &Lab, tag: u16, host: u8) {
        let of_e = |r: &&Rte| &**r.src.proto_name.borrow() == "e";
        let mobility = |r: &Rte| Mobility::new(r.attrs.eattrs.get_data(EA_BGP_EXT_COMMUNITY).unwrap());
        let is_stale = |r: &Rte| r.attrs.eattrs.find(EA_BGP_COMMUNITY).is_some();
        let known = self.vlans.contains(&tag);
        let is_local = known && self.local.contains(&(tag, host));
        let remote: Vec<_> = self.remote.iter().filter(|r| known && (r.0, r.1) == (tag, host)).collect();

        let own = EvpnNet::Mac { rd: Rd(1 << 32 | 1), tag: tag.into(), mac: mac(host), ip: None };
        let own = l.table("ev").fib.find(&NetAddr::Evpn(Rc::new(own))).and_then(|n| n.best());
        let net = l.table("et").fib.find(&NetAddr::Eth { mac: mac(host), vid: tag });
        let routes: Vec<&Rte> = net.map_or(vec![], |n| n.routes.iter().filter(of_e).collect());

        let mut best: Vec<(u64, bool, Mobility)> = vec![];
        for (.., r) in &remote {
            let EvpnNet::Mac { rd, .. } = r.net else { panic!("not an address") };
            let m = Mobility::new(&bird_core::sets::from_iter(r.communities.iter().copied()));
            match best.iter_mut().find(|b| b.0 == rd.0) {
                Some(b) if b.1 == r.is_stale => b.2 = b.2.better(m),
                Some(b) if r.is_stale => assert!(!b.1),
                Some(b) => (b.1, b.2) = (false, m),
                None => best.push((rd.0, r.is_stale, m)),
            }
        }
        best.sort_by_key(|b| b.0);
        let mut found: Vec<_> = routes.iter().map(|r| (r.src.private_id, is_stale(r), mobility(r))).collect();
        found.sort_by_key(|f| f.0);
        assert_eq!(found, best, "routes to {host} in {tag}");
        if remote.is_empty() || !is_local {
            assert_eq!(own.is_some(), is_local, "announcement of {host} in {tag}");
        }
        // The announced address is preferred in the bridge, otherwise a remote one is.
        let preference = if is_local && own.is_none() { 101 } else { 80 };
        assert!(routes.iter().all(|r| r.attrs.pref == preference), "preference of {host} in {tag}");
        let vni = |r: &Rte| r.attrs.eattrs.get_int(EA_MPLS_LABEL, 0);
        assert!(routes.iter().all(|r| vni(r) == tag.into()), "VNI of {host} in {tag}");
        // A stale route does not take an address away.
        let best = best.iter().filter(|b| !b.1).map(|b| b.2).reduce(Mobility::better);
        let last = self.numbers.get(&(tag, host)).copied().filter(|_| is_local);
        let last = last.map(|seq| Mobility { is_static: false, seq });
        match own.map(mobility) {
            Some(own) => {
                assert!(last.is_none_or(|last| own.compare(last).is_ge()), "lower number of {host} in {tag}");
                assert!(
                    best.is_none_or(|best| own.compare(best).is_ge()),
                    "older announcement of {host} in {tag}"
                );
                self.numbers.insert((tag, host), own.seq);
            }
            // Another router has a newer one.
            None if is_local => {
                let last = last.unwrap_or_default();
                assert!(
                    best.is_some_and(|best| best.compare(last).is_ge()),
                    "no announcement of {host} in {tag}"
                );
            }
            None => drop(self.numbers.remove(&(tag, host))),
        }
    }
}

/// Whatever has happened, no route is missing or left.
#[test]
fn random_moves() {
    // The second time, numbers begin again from zero.
    [0, u32::MAX - 1].into_iter().for_each(check_random_moves);
}
fn check_random_moves(first_number: u32) {
    let mut l = vlan_lab();
    let mut r = Random(7);
    let mut w = World { vlans: vec![10, 20], ..World::default() };
    w.configure(&mut l);
    for _ in 0..1500 {
        let (tag, host) = ([10, 20][r.below(2) as usize], r.below(3) as u8 + 1);
        match r.below(10) {
            0..5 => {
                let ip = [None, Some("10.0.0.1")][r.below(2) as usize];
                let new = Remote::mac(r.below(2) + 2, tag.into(), host, ip);
                w.remote.retain(|(.., old)| old.net != new.net);
                if r.below(5) < 3 {
                    delete(&mut l, &new);
                } else {
                    let mut new = new.moved(first_number.wrapping_add(r.below(4) as u32));
                    if r.below(8) == 0 {
                        new.communities.push(0x0600_0100_0000_0000);
                    }
                    new.is_stale = r.below(4) == 0;
                    add(&mut l, &new);
                    w.remote.push((tag, host, new));
                }
            }
            5..9 => {
                match w.local.iter().position(|a| *a == (tag, host)) {
                    Some(i) => drop(w.local.remove(i)),
                    None => w.local.push((tag, host)),
                }
                w.configure(&mut l);
            }
            _ => {
                w.vlans = [vec![10], vec![20], vec![10, 20], vec![20, 10]][r.below(4) as usize].clone();
                w.configure(&mut l);
            }
        }
        [10, 20].iter().for_each(|t| (1..4).for_each(|h| w.check(&l, *t, h)));
    }
    for (.., old) in std::mem::take(&mut w.remote) {
        delete(&mut l, &old);
    }
    w.local.clear();
    w.vlans = vec![10];
    w.configure(&mut l);
    assert_eq!(nets(&l, "ev", "e"), ["evpn imet 1:1 10 192.0.2.1"]);
    assert!(eth(&l).is_empty());
}
