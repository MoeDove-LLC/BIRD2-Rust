//! RFC 5004 applies to the previous winner of this prefix.
use crate::attrs::{set_data, set_int, BA_AS_PATH, BA_LOCAL_PREF, BA_ORIGIN, ORIGIN_IGP};
use crate::proto::SessionInfo;
use bird_core::aspath;
use bird_core::conf::Reconfig;
use bird_core::lib::flowspec::{FlowBuilder, FlowType};
use bird_core::prelude::*;

struct Setup {
    core: Core,
    net: NetAddr,
    sources: [(ChannelId, Rc<RteSrc>, Adata); 3],
}

/// Use the BGP hooks and configuration without starting a protocol. Only the
/// input side of the channels is needed for these in-memory table updates.
fn setup(sorted: bool, peers: [(u32, &str, u32); 3], mixed: bool) -> Setup {
    static INPUT: ProtoClass = ProtoClass { init: bird_testkit::DUMMY.init, ..crate::BGP };
    let mut core = Core::new(vec![&INPUT]);
    let mut config = "router id 10.0.0.1;".to_string();
    if sorted {
        config += "ipv4 table master4 sorted;";
    }
    if mixed {
        config += "flow4 table f4;";
    }
    let multicast = |i| mixed && i == 0;
    for (i, (asn, options, _)) in peers.iter().enumerate() {
        let family = if multicast(i) { "ipv4 multicast" } else { "ipv4" };
        config += &format!(
            "protocol bgp b{i} {{ disabled; direct; local 10.0.0.1 as 65001; neighbor 10.0.0.{} as {asn};
             {options} {family} {{ gateway direct; import all; export none; }}; }}",
            i + 2
        );
    }
    let cf = core.config_parse_str("test.conf", &config).unwrap();
    core.config_commit(cf, Reconfig::Hard, Btime::ZERO);
    let sources = [0, 1, 2].map(|i| {
        let pid = core.find_proto(&format!("b{i}")).unwrap();
        let slot = &core.protos[pid];
        let mut info = SessionInfo::configured(slot, slot.cf.spec());
        info.remote_id = peers[i].2;
        let path = if info.is_internal {
            Adata::default()
        } else {
            let kind =
                if info.is_interior { aspath::AS_PATH_CONFED_SEQUENCE } else { aspath::AS_PATH_SEQUENCE };
            aspath::prepend(&[], kind, info.remote_as)
        };
        let cf = slot.cf.channels[0].clone();
        let ch = core.proto_add_channel(pid, &cf);
        core.channels[ch].state = ChState::Up;
        assert_eq!(core.tables[core.channels[ch].table].sorted, sorted);
        core.rt_publish_info(pid, Rc::new(info));
        let safi = if multicast(i) { 2 } else { 1 };
        (ch, core.rt_get_source(pid, RteSrc::bgp_source_key(1, safi, None)), path)
    });
    let net = NetAddr::host(Ip4(0xc000_0201).into());
    Setup { core, net, sources }
}

impl Setup {
    fn change(&mut self, i: usize, pref: Option<u32>) -> Vec<usize> {
        let Self { core, net, sources } = self;
        let (ch, src, path) = &sources[i];
        let new = pref.map(|p| {
            let mut a = Rta::new_discard(Rts::Bgp);
            set_int(&mut a.eattrs, BA_ORIGIN, 0, ORIGIN_IGP);
            set_data(&mut a.eattrs, BA_AS_PATH, 0, path.clone());
            set_int(&mut a.eattrs, BA_LOCAL_PREF, 0, p);
            Rte::new(a, src)
        });
        core.rte_update(*ch, net, new, src);
        let t = core.channels[*ch].table;
        let entry = core.tables[t].fib.find(net).unwrap();
        // A fresh selection over the same candidates must agree with incremental updates.
        for r in entry.valid() {
            core.channels[*ch].export_map.set(r.id);
        }
        let selected = core.rt_best_exported(*ch, net);
        assert_eq!(selected.map(|r| r.id), entry.best().map(|r| r.id));
        core.channels[*ch].export_map.reset();
        entry
            .valid()
            .map(|r| sources.iter().position(|(_, src, _)| Rc::ptr_eq(src, &r.src)).unwrap())
            .collect()
    }

    fn check_unicast(&mut self, winner: usize) {
        let Self { core, net, sources } = self;
        let (ch, src, _) = &sources[winner];
        let t = core.channels[*ch].table;
        let entry = core.tables[t].fib.find(net).unwrap();
        let attrs = entry.find_src(src).unwrap().attrs.clone();
        for r in entry.valid().filter(|r| r.src.bgp_family() == Some((1, 1))) {
            core.channels[*ch].export_map.set(r.id);
        }
        let best = core.rt_best_exported(*ch, net).unwrap();
        assert!(Rc::ptr_eq(&best.src, src));
        core.channels[*ch].export_map.reset();

        let flow = core.tables.iter().find(|(_, t)| t.name == "f4").unwrap().0;
        let mut b = FlowBuilder::new(false);
        b.set_type(FlowType::DstPrefix);
        assert!(b.add_prefix(net, 0));
        let rule = NetAddr::Flow4(Rc::new(b.finalize().unwrap()));
        assert!(core.rt_flowspec_check(t, flow, &rule, &attrs, false));
    }
}

#[test]
fn withdraw_winner() {
    for sorted in [false, true] {
        for option in ["prefer older on;", "prefer older off;"] {
            for [first, second] in [[1, 0], [0, 1]] {
                let mut s =
                    setup(sorted, [(65002, option, 2), (65003, option, 3), (65004, option, 4)], false);
                s.change(2, Some(200));
                s.change(first, Some(100));
                assert_eq!(s.change(second, Some(100))[0], 2);
                assert_eq!(s.change(2, None), [0, 1], "sorted={sorted} {option} first={first}");
            }
        }
    }
}

#[test]
fn retain_only_an_external_winner() {
    let on = "prefer older on;";
    let off = "prefer older off;";
    let member = "prefer older; confederation 65000; confederation member;";
    for sorted in [false, true] {
        for (a, b, winner) in [
            ((65002, on, 2), (65003, on, 3), 1),
            ((65002, on, 2), (65003, off, 3), 1),
            ((65002, off, 2), (65003, on, 3), 1),
            ((65002, off, 2), (65003, off, 3), 0),
            ((65002, on, 2), (65003, on, 2), 0),
            ((65001, on, 2), (65001, on, 3), 0),
            ((65002, member, 2), (65003, member, 3), 0),
        ] {
            for [first, second] in [[1, 0], [0, 1]] {
                let mut s = setup(sorted, [a, b, (65004, on, 4)], false);
                s.change(first, Some(100));
                let expected = if first == 0 { 0 } else { winner };
                assert_eq!(s.change(second, Some(100))[0], expected, "sorted={sorted} {a:?} {b:?}");
                let routes = s.change(2, Some(200));
                assert_eq!(routes[0], 2);
                if sorted {
                    assert_eq!(routes, [2, 0, 1]);
                }
                assert_eq!(s.change(2, None), [0, 1]);
            }
        }
    }
}

#[test]
fn replace_winner() {
    let on = "prefer older;";
    for sorted in [false, true] {
        let mut s = setup(sorted, [(65002, on, 2), (65003, on, 3), (65004, on, 4)], false);
        s.change(2, Some(200));
        s.change(1, Some(100));
        s.change(0, Some(100));
        // Still a contender after the change, then beaten before router ID.
        assert_eq!(s.change(2, Some(100))[0], 2);
        assert_eq!(s.change(2, Some(90))[0], 0);
    }
}

#[test]
fn only_the_ordinary_winner_challenges_the_incumbent() {
    let on = "prefer older on;";
    let off = "prefer older off;";
    for sorted in [false, true] {
        // The second alternative either has prefer older off like the
        // incumbent, or shares its ID and has a lower peer address.
        for (option, id) in [(off, 3), (on, 4)] {
            for replacement in [None, Some(90)] {
                let mut s = setup(sorted, [(65002, on, 2), (65003, off, id), (65004, option, 4)], true);
                s.change(2, Some(100));
                s.change(0, Some(100));
                assert_eq!(s.change(1, Some(100)), [2, 0, 1]);

                // Path 0 is multicast. Without it the incumbent loses to path 1.
                s.check_unicast(1);
                assert_eq!(s.change(0, replacement)[0], 1);
            }
        }
    }
}
