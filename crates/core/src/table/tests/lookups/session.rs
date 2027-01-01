//! Explicit ASPA validation at BGP import, including local table replay.

use super::*;
use crate::attrs::{bgp_input_data, ea_code, BgpRole, Eattr, BGP_PEER_SIZE, EA_BGP_INPUT};
use crate::evloop::Class;
use crate::filter::{AttrDef, FilterResult, Ty};
use crate::log::log_capture;
use std::borrow::Cow;
use BgpRole::*;

const AS_PATH: u16 = ea_code(ProtoClassId::Bgp, 2);
static PEER: ProtoClass = ProtoClass {
    id: ProtoClassId::Bgp,
    attrs: &[AttrDef::new("bgp_path", EaType::AsPath, Ty::Path, AS_PATH)],
    ..DUMMY
};

fn setup(policy: &str) -> (World, TableId, [ChannelId; 2]) {
    let mut w = World { core: Core::new(vec![&PEER]) };
    let config = format!(
        "aspa table auth;
         function received() {{ return aspa_check_session(auth); }}
         filter inbound {{ {policy} }}
         protocol dummy {{ ipv4 {{ import filter inbound; rpki reload on; }};
                           ipv6 {{ import filter inbound; rpki reload on; }}; }}"
    );
    let cf = Rc::new(w.core.config_parse_str("session.conf", &config).unwrap());
    w.core.rt_commit(&cf, None);
    let t = cf.tables.iter().find(|t| t.addr_type == NetType::Aspa).unwrap().table.get();
    let (pid, _) = w.proto(&PEER, "neighbor");
    w.core.protos[pid].wants.remove(Wants::ROUTES);
    let channels = [NetType::Ip4, NetType::Ip6].map(|ty| {
        let config = cf.protos[0].channels.iter().find(|c| c.net_type == ty).unwrap();
        let ch = w.core.proto_add_channel(pid, config);
        w.core.channel_setup_in_table(ch);
        w.core.channel_open(ch);
        ch
    });
    w.core.run_deferred();
    assert_eq!(w.core.tables[t].subscribers.len(), 2);
    (w, t, channels)
}

fn session(src: &RteSrc, neighbor: u32, role: Option<BgpRole>, negotiated: bool, interior: bool) -> Eattr {
    let mut peer = [0; BGP_PEER_SIZE];
    peer[..8].copy_from_slice(&src.proto.identity().to_be_bytes());
    peer[8..12].copy_from_slice(&neighbor.to_be_bytes());
    let data = bgp_input_data(&peer, 1, role, negotiated, interior);
    Eattr::new(EA_BGP_INPUT, 0, EaType::Opaque, data.into())
}

fn input(src: &Rc<RteSrc>, neighbor: u32, role: Option<BgpRole>, asns: &[u32]) -> Rte {
    let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unreachable);
    a.eattrs.set(session(src, neighbor, role, false, false));
    let mut path = vec![aspath::AS_PATH_SEQUENCE, asns.len() as u8];
    path.extend(asns.iter().flat_map(|a| a.to_be_bytes()));
    a.eattrs.set_data(AS_PATH, 0, EaType::AsPath, &path);
    Rte::new(a, src)
}

#[test]
fn aspa_session_direction_and_neighbor() {
    let (mut w, t, [v4, v6]) = setup(
        "if aspa_check_upstream(auth) != aspa_check(auth, bgp_path, true) then reject;
         if aspa_check_downstream(auth) != aspa_check(auth, bgp_path, false) then reject;
         if received() = ASPA_VALID then preference = 101;
         else if received() = ASPA_INVALID then preference = 102;
         else preference = 100;
         accept;",
    );
    let cache = w.source(t, "cache");
    add_aspa(&mut w, cache, 65002, &[65003]);
    for (ch, afi, n) in [(v4, 1, net(1)), (v6, 2, ip6("2001:db8::/32"))] {
        let src = w.src(ch, RteSrc::bgp_source_key(afi, 1, None));
        let mut check = |role, neighbor, asns: &[u32], expected: Aspa| {
            let r = input(&src, neighbor, Some(role), asns);
            w.core.rte_update(ch, &n, Some(r), &src);
            let r = w.core.channel_input(ch, &n, &src).unwrap();
            assert_eq!(r.attrs.pref, 100 + expected as u16, "{role:?} {asns:?} from AS{neighbor}");
        };
        for asns in [&[65001, 65002][..], &[65001, 65001, 65002, 65002]] {
            check(Customer, 65001, asns, Aspa::Valid);
            for role in [Provider, Peer, RsServer, RsClient] {
                check(role, 65001, asns, Aspa::Invalid);
            }
        }
        for role in [Provider, Customer, Peer, RsServer] {
            check(role, 65002, &[65001], Aspa::Invalid);
        }
        check(RsClient, 65002, &[65001], Aspa::Valid);
        check(RsClient, 65003, &[65001, 65002], Aspa::Invalid);
        check(Provider, 65001, &[65001, 65003], Aspa::Unknown);
    }
}

#[test]
fn aspa_session_before_policy_and_on_replay() {
    let (mut w, t, [v4, v6]) = setup(
        "bgp_path.delete(65002);
         if net.type = NET_IP6 then { if received() = ASPA_INVALID then reject; accept; }
         if received() = ASPA_VALID then accept;
         reject;",
    );
    let (a, b) = (w.source(t, "a"), w.source(t, "b"));
    add_aspa(&mut w, a, 65002, &[65003]);
    add_aspa(&mut w, a, 65003, &[65001, 65002]);
    let routes = [(v4, 1, net(1)), (v6, 2, ip6("2001:db8::/32"))].map(|(ch, afi, n)| {
        let src = w.src(ch, RteSrc::bgp_source_key(afi, 1, Some(0)));
        let r = input(&src, 65001, Some(Provider), &[65001, 65002, 65003]);
        w.core.rte_update(ch, &n, Some(r), &src);
        assert!(w.core.channel_input(ch, &n, &src).is_none());
        (ch, n, src)
    });
    let verify = |w: &mut World, accepted: [bool; 2]| {
        w.core.evloop.now += Btime::secs(30);
        w.core.timer_stop(w.core.tables[t].settle_timer);
        w.core.rt_settle_timer(t);
        for ch in [v4, v6] {
            assert!(w.core.event_active(w.core.channels[ch].reload_event));
        }
        w.core.run_events(Class::Work, 10);
        for ((ch, n, src), expected) in routes.iter().zip(accepted) {
            let raw = w.core.channels[*ch].in_table.unwrap();
            let raw = w.core.tables[raw].find_valid(n).unwrap().best().unwrap();
            assert_eq!(aspath::format(raw.attrs.eattrs.get_data(AS_PATH).unwrap()), "65001 65002 65003");
            let route = w.core.channel_input(*ch, n, src);
            assert_eq!(route.is_some(), expected, "{n}");
            if let Some(r) = route {
                assert_eq!(aspath::format(r.attrs.eattrs.get_data(AS_PATH).unwrap()), "65001 65003");
            }
        }
    };
    add_aspa(&mut w, b, 65002, &[65001]);
    verify(&mut w, [true, true]);
    let customer = NetAddr::Aspa { asn: 65002 };
    w.withdraw(a, &customer, 0);
    verify(&mut w, [true, true]);
    w.withdraw(b, &customer, 0);
    verify(&mut w, [false, true]); // Unknown
    add_aspa(&mut w, a, 65002, &[65003]);
    verify(&mut w, [false, false]);
    add_aspa(&mut w, b, 65002, &[65001]);
    verify(&mut w, [true, true]);
}

#[test]
fn aspa_session_requires_import_context() {
    let (mut w, _, [ch, _]) = setup("if received() = ASPA_INVALID then reject; accept;");
    let filter = w.core.channels[ch].in_filter.clone();
    let FilterRef::Filter(f) = &filter else { unreachable!() };
    let src = w.src(ch, RteSrc::bgp_source_key(1, 1, None));
    let mut r = input(&src, 65001, Some(Customer), &[65001, 65002]);
    let n = net(1);
    // An ordinary filter evaluation has no import context, even on a BGP route.
    assert_eq!(w.core.f_run(&filter, &n, &mut r, true), FilterResult::Error);
    let export =
        w.core.f_with_export(ch, |core| core.f_run_shared(&filter, &n, &mut Cow::Borrowed(&r), true));
    assert_eq!(export, FilterResult::Error);
    let other = w.source(w.core.channels[ch].table, "other");
    let (result, messages) = log_capture(|| w.core.f_run_import(other, f, &n, &mut r));
    assert_eq!(result, FilterResult::Error);
    assert!(messages.iter().any(|(_, m)| m.contains("Missing receiving BGP session")));
    for interior in [false, true] {
        r.attrs_mut().eattrs.set(session(&src, 65001, Some(Customer), true, interior));
        let (result, _) = log_capture(|| w.core.f_run_import(ch, f, &n, &mut r));
        assert_eq!(result, if interior { FilterResult::Error } else { FilterResult::Accept });
    }
    for code in [AS_PATH, EA_BGP_INPUT] {
        let mut r = input(&src, 65001, Some(Customer), &[65001, 65002]);
        r.attrs_mut().eattrs.remove(code).unwrap();
        let (result, _) = log_capture(|| w.core.f_run_import(ch, f, &n, &mut r));
        assert_eq!(result, FilterResult::Error);
    }
    for (afi, safi, role) in [(1, 1, None), (2, 1, Some(Provider)), (1, 2, Some(Provider))] {
        let src = w.src(ch, RteSrc::bgp_source_key(afi, safi, None));
        let mut r = input(&src, 65001, role, &[65001, 65002]);
        let (result, _) = log_capture(|| w.core.f_run_import(ch, f, &n, &mut r));
        assert_eq!(result, FilterResult::Error);
    }
}
