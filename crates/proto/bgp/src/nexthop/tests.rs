use super::*;
use crate::write::{write_mrt_attrs, UpdateFormat};
use bird_core::channel::ExportState;
use bird_core::conf::{CommitResult, Reconfig};

fn ip(text: &str) -> IpAddr {
    IpAddr::parse(text).unwrap()
}

/// Only initialize the configuration objects. No session or event loop.
fn fixture(afi: Afi) -> (Core, SessionInfo, BgpChannel, Rte) {
    let mut core = Core::new(vec![&crate::BGP]);
    let text = "router id 192.0.2.1;
                protocol bgp rr1 {
                  disabled; local 2001:db8:1::1 as 65000; neighbor 2001:db8:1::2 as 65000;
                  direct; rr client;
                  ipv4 { extended next hop; export filter { bgp_next_hop = bgp_next_hop; accept; }; };
                  ipv4 multicast { extended next hop; export filter { bgp_next_hop = bgp_next_hop; accept; }; };
                  ipv6 { export filter { bgp_next_hop = 2001:db8:1::3; accept; }; };
                  ipv6 multicast { export filter { bgp_next_hop = 2001:db8:1::3; accept; }; };
                }";
    let cf = core.config_parse_str("test.conf", text).unwrap();
    assert!(cf.protos.iter().all(|p| p.disabled));
    assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
    let pid = core.find_proto("rr1").unwrap();
    assert_eq!(core.protos[pid].state, PState::Down);
    let p = core.proto_ref::<BgpProto>(pid).unwrap();
    let src = (*p.info).clone();
    let c = &p.channels[p.channel_index(afi).unwrap()];
    let channel = BgpChannel::new(c.id, &c.conf);
    let route = Rte::new(Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast), &core.rt_get_source(pid, 0));
    (core, src, channel, route)
}

fn selected(
    core: &Core,
    src: &SessionInfo,
    to: &SessionInfo,
    channel: &BgpChannel,
    route: &Rte,
) -> Result<(NextHopChoice, NextHop), String> {
    let mut attrs = route.attrs.eattrs.clone();
    let choice = Exported { to, channel, src: Some(src), route }.update_next_hop(core, &mut attrs, None)?;
    Ok((choice, NextHop::from_attr(attrs.get_data(EA_NEXT_HOP).unwrap())))
}

#[test]
fn mapped_next_hop_preserves_encoding() {
    let mut core = Core::new(vec![]);
    let cache = NextHopCache::default();
    let address = ip("198.51.100.1");
    let short = address.to_ip4().octets();
    let long = address.octets();
    let mut intern = |bytes: &[u8]| {
        let nh = NextHop::decode(bytes, false).unwrap();
        let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        set_data(&mut a.eattrs, BA_NEXT_HOP, 0, cache.attr(nh));
        core.rta_lookup(Rc::new(a))
    };
    let v4 = intern(&short);
    let mapped = intern(&long);
    assert_ne!(v4, mapped);
    assert!(Rc::ptr_eq(&mapped, &intern(&long)));
    assert!(Rc::ptr_eq(&v4, &intern(&short)));

    let af = Afi::IPV4.desc().unwrap();
    let net = NetAddr::from_ipa(ip("192.0.2.0"), 24);
    let mut queue = crate::txqueue::TxQueue::new(true);
    let first = queue.bucket(v4.eattrs.clone(), None);
    queue.announce(&net, 0, first);
    let second = queue.bucket(mapped.eattrs.clone(), None);
    assert_ne!(queue.attrs_of(first), queue.attrs_of(second));
    queue.announce(&net, 0, second);
    let selected = queue.select().unwrap();
    assert_eq!(queue.take_attrs(selected), mapped.eattrs);

    let legacy = UpdateFormat::new(af);
    let mut body = vec![];
    assert!(!legacy.write_route(&mut body, &net, 0, Some(&mapped.eattrs)));
    assert!(body.is_empty());
    assert!(legacy.write_route(&mut body, &net, 0, Some(&v4.eattrs)));

    for (a, expected) in [(&v4, &short[..]), (&mapped, &long[..])] {
        let attr = a.eattrs.find(EA_NEXT_HOP).unwrap();
        // The filter value and CLI text remain the normal IP address.
        assert_eq!(attr.val.ip(), address);
        assert!(matches!(attr_text(&core, attr), AttrText::Full(s) if s == "next_hop: 198.51.100.1"));
        for afi in [Afi::IPV4, Afi::IPV4_MC] {
            let format = UpdateFormat { mp: true, ..UpdateFormat::new(afi.desc().unwrap()) };
            let mut body = vec![];
            assert!(format.write_route(&mut body, &net, 0, Some(&a.eattrs)));
            assert_eq!(body[11] as usize, expected.len(), "{afi:?}");
            assert_eq!(&body[12..12 + expected.len()], expected);
        }
        let mut mrt = vec![];
        write_mrt_attrs(&mut mrt, &a.eattrs, true);
        let header = if expected == short { &[0x40, 3, 4][..] } else { &[0x80, 14, 17, 16][..] };
        assert_eq!(mrt, [header, expected].concat());
    }
}

#[test]
fn reflected_encoding_and_policy() {
    check_reflection(Afi::IPV4, "ipv4");
    check_reflection(Afi::IPV4_MC, "ipv4-mc");
}

fn check_reflection(afi: Afi, name: &str) {
    let (core, src, mut c, mut route) = fixture(afi);
    let mut to = src.clone();
    to.remote_ip = ip("2001:db8:1::3");
    let address = ip("198.51.100.1");
    let mapped = NextHop::decode(&address.octets(), false).unwrap();
    // Dropping an out-of-scope companion must keep the original address family.
    let pair = NextHop { link: ip("fe80::2"), ..mapped };
    set_data(&mut route.attrs_mut().eattrs, BA_NEXT_HOP, 0, pair.to_attr());
    c.ext_next_hop = true;
    assert_eq!(selected(&core, &src, &to, &c, &route), Ok((NextHopChoice::Kept, mapped)));

    set_data(&mut route.attrs_mut().eattrs, BA_NEXT_HOP, 0, mapped.to_attr());
    c.next_hop_addr = ip("192.0.2.1");
    for keep in [NhMode::All, NhMode::No] {
        Rc::make_mut(&mut c.conf).next_hop_keep = keep;
        c.ext_next_hop = true;
        assert!(is_usable(&c, mapped));
        assert_eq!(selected(&core, &src, &to, &c, &route), Ok((NextHopChoice::Kept, mapped)));
        c.ext_next_hop = false;
        assert!(!is_usable(&c, mapped));
        let error = selected(&core, &src, &to, &c, &route).unwrap_err();
        assert!(error.contains(&format!("mismatched address family (::ffff:198.51.100.1 for {name})")));
    }

    // A policy assignment, even of the same address, chooses a new encoding.
    let net = NetAddr::from_ipa(ip("192.0.2.0"), 24);
    let mut rewritten = route.clone();
    assert_eq!(core.f_run(&core.channels[c.id].out_filter, &net, &mut rewritten, true), FilterResult::Accept);
    assert_eq!(
        selected(&core, &src, &to, &c, &rewritten),
        Ok((NextHopChoice::Replaced, NextHop::new(address)))
    );
    Rc::make_mut(&mut c.conf).next_hop_self = NhMode::All;
    assert_eq!(
        selected(&core, &src, &to, &c, &route),
        Ok((NextHopChoice::Local, NextHop::new(c.next_hop_addr)))
    );
}

fn address(text: &str, len: u8) -> IfaUpdate {
    let ip = ip(text);
    let mut prefix = NetAddr::from_ipa(ip, len);
    prefix.normalize();
    IfaUpdate {
        prefix,
        ip,
        brd: IpAddr::NONE,
        opposite: IpAddr::NONE,
        scope: ip.host_scope().unwrap(),
        flags: IfFlags::empty(),
    }
}

fn interface(core: &mut Core, index: u32, addresses: &[&str]) -> Rc<Iface> {
    let i = core.if_update(IfaceUpdate {
        name: format!("lan{index}"),
        index,
        flags: IfFlags::ADMIN_UP | IfFlags::LINK_UP,
        mtu: 1500,
        master_index: 0,
        lladdr: MacAddr::default(),
        attrs: None,
    });
    for text in addresses {
        core.ifa_update(&i, address(text, 64));
    }
    core.if_end_partial_update(&i);
    i
}

#[test]
fn link_scope_before_neighbor_check() {
    for afi in [Afi::IPV4, Afi::IPV4_MC, Afi::IPV6, Afi::IPV6_MC] {
        check_link_scope(afi);
    }
}

fn check_link_scope(afi: Afi) {
    let (mut core, mut src, mut c, mut route) = fixture(afi);
    let lan1 = interface(&mut core, 1, &["2001:db8:1::1", "2001:db8:2::1", "fe80::1"]);
    // Only the /64 also covers the third-party next hop.
    core.ifa_update(&lan1, address("2001:db8:1::1:0:1", 96));
    let lan2 = interface(&mut core, 2, &["2001:db8:3::1", "fe80::1"]);
    let nh = NextHop { link: ip("fe80::2"), ..NextHop::new(src.remote_ip) };
    set_data(&mut route.attrs_mut().eattrs, BA_NEXT_HOP, 0, nh.to_attr());
    src.neigh = core.neigh_find(route.src.proto, src.remote_ip, Some(&lan1), NeighFlags::empty());
    if afi.is_plain_ipv4() {
        assert!(!c.update_next_hop_subnet(src.neigh.as_deref()));
        c.ext_next_hop = true;
    }
    let mut to = src.clone();
    for (iface, remote, retain) in [
        (&lan1, "2001:db8:1::3", true),
        (&lan1, "2001:db8:2::3", false),
        (&lan1, "2001:db8:1::1:0:3", true),
        (&lan2, "2001:db8:3::3", false),
        (&lan2, "fe80::2", false),
    ] {
        to.remote_ip = ip(remote);
        to.neigh = core.neigh_find(route.src.proto, to.remote_ip, Some(iface), NeighFlags::empty());
        assert!(to.neigh.is_some());
        assert!(c.update_next_hop_subnet(to.neigh.as_deref()), "{afi:?} {remote}");
        assert!(!c.update_next_hop_subnet(to.neigh.as_deref()));
        let expected = if retain { nh } else { NextHop::new(nh.global) };
        assert_eq!(selected(&core, &src, &to, &c, &route), Ok((NextHopChoice::Kept, expected)), "{remote}");
        if remote == "2001:db8:3::3" {
            Rc::make_mut(&mut c.conf).next_hop_self = NhMode::All;
            c.next_hop_addr = ip("2001:db8:3::1");
            c.link_addr = ip("fe80::1");
            let local = NextHop { link: c.link_addr, ..NextHop::new(c.next_hop_addr) };
            assert_eq!(selected(&core, &src, &to, &c, &route), Ok((NextHopChoice::Local, local)));
            Rc::make_mut(&mut c.conf).next_hop_self = NhMode::No;
        }
    }
    assert!(selected(&core, &src, &src, &c, &route).unwrap_err().contains("neighbor address"));
    // The IPv6 export filters assign the receiver's address explicitly.
    if afi.is_plain_ipv4() {
        return;
    }
    let net = NetAddr::from_ipa(ip("2001:db8:9::"), 64);
    to.remote_ip = ip("2001:db8:1::3");
    to.neigh = core.neigh_find(route.src.proto, to.remote_ip, Some(&lan1), NeighFlags::empty());
    c.update_next_hop_subnet(to.neigh.as_deref());
    assert_eq!(core.f_run(&core.channels[c.id].out_filter, &net, &mut route, true), FilterResult::Accept);
    assert!(selected(&core, &src, &to, &c, &route).unwrap_err().contains("neighbor address"));
}

#[test]
fn overlapping_subnet_changes() {
    let (mut core, mut to, _, mut route) = fixture(Afi::IPV6);
    let pid = route.src.proto;
    let lan = interface(&mut core, 1, &["fe80::1"]);
    let best = core.ifa_update(&lan, address("2001:db8:1::1", 96));
    let wide = address("2001:db8:1::4", 64);
    core.ifa_update(&lan, IfaUpdate { flags: IfFlags::IA_PEER, opposite: to.remote_ip, ..wide.clone() });
    let mut src = to.clone();
    src.remote_ip = ip("2001:db8:1::3");
    src.neigh = core.neigh_find(pid, src.remote_ip, Some(&lan), NeighFlags::empty());
    to.neigh = core.neigh_find(pid, to.remote_ip, Some(&lan), NeighFlags::STICKY);
    let nh = NextHop { link: ip("fe80::2"), ..NextHop::new(ip("2001:db8:1::1:0:2")) };
    set_data(&mut route.attrs_mut().eattrs, BA_NEXT_HOP, 0, nh.to_attr());

    // Enable only deferred neighbor notifications. Never run the feed event.
    let (index, ch) = core
        .with_proto(pid, |p: &mut BgpProto, core| {
            p.neigh = to.neigh.clone();
            let index = p.channel_index(Afi::IPV6).unwrap();
            let c = &mut p.channels[index];
            c.active = true;
            assert!(c.update_next_hop_subnet(p.neigh.as_deref()));
            core.protos[pid].state = PState::Up;
            core.channels[c.id].state = ChState::Up;
            (index, c.id)
        })
        .unwrap();
    let check = |core: &mut Core, retain, changed| {
        core.channels[ch].export_state = ExportState::Ready;
        core.if_end_partial_update(&lan);
        core.run_deferred();
        let c = &core.proto_ref::<BgpProto>(pid).unwrap().channels[index];
        let current = to.neigh.as_ref().unwrap().ifa.borrow();
        assert!(Rc::ptr_eq(current.as_ref().unwrap(), &best));
        assert_eq!(c.next_hop_ifa.as_ref().unwrap().prefix.pxlen(), if retain { 64 } else { 96 });
        let expected = if retain { nh } else { NextHop::new(nh.global) };
        assert_eq!(selected(core, &src, &to, c, &route), Ok((NextHopChoice::Kept, expected)));
        assert_eq!(core.channels[ch].export_state == ExportState::Feeding, changed);
    };
    check(&mut core, false, false);
    core.ifa_update(&lan, IfaUpdate { flags: IfFlags::IA_HOST, ..wide.clone() });
    check(&mut core, false, false);
    core.ifa_update(&lan, wide.clone());
    check(&mut core, true, true);
    // A secondary address still shares the subnet after the first address goes away.
    let other =
        core.ifa_update(&lan, IfaUpdate { flags: IfFlags::IA_SECONDARY, ..address("2001:db8:1::5", 64) });
    check(&mut core, true, false);
    core.ifa_delete(&lan, &wide.prefix, wide.ip);
    check(&mut core, true, false);
    core.ifa_delete(&lan, &other.prefix, other.ip);
    check(&mut core, false, true);
    core.ifa_update(&lan, IfaUpdate { flags: IfFlags::IA_SECONDARY, ..wide });
    check(&mut core, true, true);
}

#[test]
fn transparent_route_server_and_ordinary_export() {
    let (mut core, mut src, mut c, mut route) = fixture(Afi::IPV6);
    let lan1 = interface(&mut core, 1, &["2001:db8:1::1", "fe80::1"]);
    let lan2 = interface(&mut core, 2, &["2001:db8:3::1", "fe80::1"]);
    src.neigh = core.neigh_find(route.src.proto, src.remote_ip, Some(&lan1), NeighFlags::empty());
    (src.is_internal, src.is_interior, src.rr_client, src.rs_client) = (false, false, false, true);
    let mut to = src.clone();
    to.remote_ip = ip("2001:db8:3::3");
    to.neigh = core.neigh_find(route.src.proto, to.remote_ip, Some(&lan2), NeighFlags::empty());
    c.update_next_hop_subnet(to.neigh.as_deref());
    c.next_hop_addr = ip("2001:db8:3::1");
    let third = NextHop { link: ip("fe80::2"), ..NextHop::new(ip("2001:db8:1::7")) };
    set_data(&mut route.attrs_mut().eattrs, BA_NEXT_HOP, 0, third.to_attr());
    for (rs, keep, choice, expected) in [
        (true, NhMode::RsClient, NextHopChoice::Kept, third.global),
        (false, NhMode::No, NextHopChoice::Local, c.next_hop_addr),
        (false, NhMode::All, NextHopChoice::Kept, third.global),
    ] {
        to.rs_client = rs;
        Rc::make_mut(&mut c.conf).next_hop_keep = keep;
        assert_eq!(selected(&core, &src, &to, &c, &route), Ok((choice, NextHop::new(expected))));
    }
}
