//! Longest match, origin validation and validation of AS paths.

use super::*;
use crate::aspath;
use crate::attrs::{EaType, EA_ASPA_PROVIDERS};
use bird_lib::{Ip6, Rd};

mod session;

fn ip4(text: &str) -> NetAddr {
    let (a, l) = text.split_once('/').unwrap();
    NetAddr::ip4(Ip4::parse(a).unwrap(), l.parse().unwrap())
}
fn ip6(text: &str) -> NetAddr {
    let (a, l) = text.split_once('/').unwrap();
    NetAddr::ip6(addr6(a), l.parse().unwrap())
}
fn addr6(text: &str) -> Ip6 {
    Ip6::parse(text).unwrap()
}

/// Run a test on tables with and without a trie, which use different code.
fn both(ty: NetType, f: impl Fn(&mut World, TableId, ChannelId)) {
    for trie_used in [false, true] {
        let mut w = World::new();
        let t = w.table("t", ty, |o| o.trie = Some(trie_used));
        let ch = w.source(t, "source");
        f(&mut w, t, ch);
    }
}
fn add(w: &mut World, ch: ChannelId, n: &NetAddr, dest: Rtd) {
    let src = w.src(ch, 0);
    let a = if dest == Rtd::Unicast { route(1, 1) } else { Rta::new(Rts::Static, Scope::Universe, dest) };
    w.core.rte_update(ch, n, Some(Rte::new(a, &src)), &src);
    assert!(w.core.tables[w.core.channels[ch].table].fib.find(n).is_some(), "{n} was not accepted");
}

#[test]
fn longest_match() {
    both(NetType::Ip4, |w, t, ch| {
        let find = |w: &World, n| w.core.tables[t].route(&ip4(n)).map(|n| n.addr.to_string());
        assert_eq!(find(w, "10.1.2.3/32"), None);
        for n in ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.3/32", "10.1.2.0/27"] {
            add(w, ch, &ip4(n), Rtd::Unicast);
        }
        for (n, found) in [
            ("10.1.2.3/32", "10.1.2.3/32"),
            ("10.1.2.4/32", "10.1.2.0/27"),
            ("10.1.2.64/32", "10.1.2.0/24"),
            ("10.1.2.0/25", "10.1.2.0/24"),
            ("10.1.0.0/16", "10.1.0.0/16"),
            ("10.1.0.0/15", "10.0.0.0/8"),
            ("11.0.0.0/8", "0.0.0.0/0"),
            ("0.0.0.0/0", "0.0.0.0/0"),
        ] {
            assert_eq!(find(w, n).as_deref(), Some(found), "{n}");
        }
        // Filtered routes and other families are not found.
        w.withdraw(ch, &ip4("10.1.2.3/32"), 0);
        (w.core.channels[ch].in_filter, w.core.channels[ch].in_keep_filtered) =
            (crate::filter::FilterRef::Reject, true);
        w.update(ch, &ip4("10.1.2.0/27"), 0, 2);
        assert_eq!(find(w, "10.1.2.3/32").as_deref(), Some("10.1.2.0/24"));
        assert!(w.core.tables[t].route(&ip6("::/0")).is_none());
    });
}

#[test]
fn longest_match_vpn_and_sadr() {
    both(NetType::Vpn4, |w, t, ch| {
        let vpn = |rd, n: &str| match ip4(n) {
            NetAddr::Ip4 { prefix, pxlen } => NetAddr::Vpn4 { rd: Rd(rd), prefix, pxlen },
            _ => unreachable!(),
        };
        let mut a = route(1, 1);
        a.nh[0].labels.push(100);
        for n in [vpn(1, "10.0.0.0/8"), vpn(2, "10.1.0.0/16")] {
            let src = w.src(ch, 0);
            w.core.rte_update(ch, &n, Some(Rte::new(a.clone(), &src)), &src);
        }
        let find = |n: NetAddr| w.core.tables[t].route(&n).map(|n| n.addr.clone());
        assert_eq!(find(vpn(1, "10.1.2.0/24")), Some(vpn(1, "10.0.0.0/8")));
        assert_eq!(find(vpn(2, "10.1.2.0/24")), Some(vpn(2, "10.1.0.0/16")));
        assert_eq!(find(vpn(3, "10.1.2.0/24")), None);
    });
    both(NetType::Ip6Sadr, |w, t, ch| {
        let sadr = |dst: &str, dlen, src: &str, slen| NetAddr::sadr(addr6(dst), dlen, addr6(src), slen);
        for n in [
            sadr("2001:db8::", 32, "::", 0),
            sadr("2001:db8:1::", 48, "2001:db8:a::", 48),
            sadr("2001:db8:1::", 48, "2001:db8:a:1::", 64),
        ] {
            add(w, ch, &n, Rtd::Unicast);
        }
        let find = |src| {
            let want = sadr("2001:db8:1::5", 128, src, 128);
            w.core.tables[t].route(&want).map(|n| n.addr.clone())
        };
        // The longest destination wins, then the longest source.
        assert_eq!(find("2001:db8:a:1::7"), Some(sadr("2001:db8:1::", 48, "2001:db8:a:1::", 64)));
        assert_eq!(find("2001:db8:a:2::7"), Some(sadr("2001:db8:1::", 48, "2001:db8:a::", 48)));
        // No matching source there, so a shorter destination is used.
        assert_eq!(find("2001:db8:b::7"), Some(sadr("2001:db8::", 32, "::", 0)));
    });
}

/// The trie has a prefix as long as some network has it.
#[test]
fn trie_with_shared_prefixes() {
    let mut w = World::new();
    let t = w.table("roa", NetType::Roa4, |o| o.trie = Some(true));
    let ch = w.source(t, "source");
    let roa = |asn| NetAddr::Roa4 { prefix: Ip4(10 << 24), pxlen: 8, max_pxlen: 8, asn };
    add(&mut w, ch, &roa(1), Rtd::None);
    add(&mut w, ch, &roa(2), Rtd::None);
    w.withdraw(ch, &roa(1), 0);
    assert_eq!(w.core.tables[t].roa_check(&ip4("10.0.0.0/8"), 1), Roa::Invalid);
    assert_eq!(w.core.tables[t].roa_check(&ip4("10.0.0.0/8"), 2), Roa::Valid);
    w.withdraw(ch, &roa(2), 0);
    assert_eq!(w.core.tables[t].roa_check(&ip4("10.0.0.0/8"), 2), Roa::Unknown);
    assert!(w.core.tables[t].trie.as_ref().unwrap().is_empty());
    assert!(w.core.tables[t].trie_refs.is_empty());
}

/// A channel flush withdraws one covering ROA at a time, regardless of walk order.
#[test]
fn validation_during_prune() {
    both(NetType::Roa4, |w, t, ch| {
        w.core.traces_routes = false;
        let listener = w.listener(t, RaMode::Any);
        for asn in [65001, 65002] {
            add(w, ch, &NetAddr::Roa4 { prefix: Ip4(10 << 24), pxlen: 8, max_pxlen: 24, asn }, Rtd::None);
        }
        w.core.run_deferred();
        w.fake(listener.ch, |p| {
            p.react = Some(|core, to, _| {
                let c = &core.channels[to];
                let expected = if c.stats.exp_routes == 0 { Roa::Unknown } else { Roa::Invalid };
                assert_eq!(core.tables[c.table].roa_check(&ip4("10.0.0.0/8"), 65003), expected);
            });
        });
        w.core.protos[w.core.channels[ch].proto].active_channels = 1;
        w.core.channel_close(ch);
        w.run_table(t);
        assert_eq!(w.stats(listener.ch).exp_withdraws_accepted, 2);
    });
}

#[test]
fn roa_refresh() {
    both(NetType::Roa4, |w, t, a| {
        let b = w.source(t, "b");
        let roa = |asn| NetAddr::Roa4 { prefix: Ip4(10 << 24), pxlen: 8, max_pxlen: 24, asn };
        let check = |w: &World, asn| w.core.tables[t].roa_check(&ip4("10.1.2.0/24"), asn);
        for asn in [1, 2, 3] {
            add(w, a, &roa(asn), Rtd::None);
        }
        add(w, b, &roa(2), Rtd::None);
        w.core.rt_refresh_begin(t, a);
        add(w, a, &roa(3), Rtd::None);
        assert_eq!(check(w, 1), Roa::Valid);
        w.core.rt_refresh_end(t, a);

        // The first route is still waiting for pruning. The second source counts.
        let best = w.core.tables[t].fib.find(&roa(2)).unwrap().best().unwrap();
        assert!(best.flags.contains(RteFlags::DISCARD));
        assert_eq!((check(w, 1), check(w, 2), check(w, 3)), (Roa::Invalid, Roa::Valid, Roa::Valid));
        w.withdraw(b, &roa(2), 0);
        assert_eq!(check(w, 2), Roa::Invalid);
        w.withdraw(a, &roa(3), 0);
        assert_eq!(check(w, 1), Roa::Unknown);
        w.run_table(t);
        assert_eq!(check(w, 1), Roa::Unknown);
    });
}

/// `t_roa_check` of `filter/test.conf`
#[test]
fn roa_ip4() {
    both(NetType::Roa4, |w, t, ch| {
        for (n, max_pxlen, asn) in [
            ("10.110.0.0/16", 16, 1000),
            ("10.120.0.0/16", 24, 1000),
            ("10.130.0.0/16", 24, 2000),
            ("10.130.128.0/18", 24, 3000),
        ] {
            let NetAddr::Ip4 { prefix, pxlen } = ip4(n) else { unreachable!() };
            add(w, ch, &NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn }, Rtd::None);
        }
        let tab = &w.core.tables[t];
        for (n, asn, want) in [
            ("10.10.0.0/16", 1000, Roa::Unknown),
            ("10.0.0.0/8", 1000, Roa::Unknown),
            ("10.110.0.0/16", 1000, Roa::Valid),
            ("10.110.0.0/16", 2000, Roa::Invalid),
            ("10.110.32.0/20", 1000, Roa::Invalid),
            ("10.120.32.0/20", 1000, Roa::Valid),
            ("10.120.32.0/20", 2000, Roa::Invalid),
            ("10.120.32.32/28", 1000, Roa::Invalid),
            ("10.130.130.0/24", 1000, Roa::Invalid),
            ("10.130.130.0/24", 2000, Roa::Valid),
            ("10.130.30.0/24", 3000, Roa::Invalid),
            ("10.130.130.0/24", 3000, Roa::Valid),
        ] {
            assert_eq!(tab.roa_check(&ip4(n), asn), want, "{n} AS{asn}");
        }
        assert_eq!(tab.roa_check(&ip6("2001:db8:85a3:8a2e:1234::/80"), 1000), Roa::Unknown);
        // Records whose routes are not valid do not count, whatever the others are.
        let roa = |max_pxlen, asn| NetAddr::Roa4 { prefix: Ip4(10 << 24 | 120 << 16), pxlen: 16, max_pxlen, asn };
        for asn in 2..6 {
            add(w, ch, &roa(24, asn), Rtd::None);
        }
        let mut set = |n: NetAddr, valid: bool| {
            let net = w.core.tables[t].fib.find_mut(&n).unwrap();
            net.routes[0].flags.set(RteFlags::FILTERED, !valid);
        };
        let check = |w: &World, asn| w.core.tables[t].roa_check(&ip4("10.120.32.0/20"), asn);
        set(roa(24, 1000), false);
        assert_eq!((check(w, 1000), check(w, 4)), (Roa::Invalid, Roa::Valid));
    });
}
#[test]
fn roa_ip6() {
    both(NetType::Roa6, |w, t, ch| {
        let NetAddr::Ip6 { prefix, pxlen } = ip6("2001:db8:85a3:8a2e::/64") else { unreachable!() };
        add(w, ch, &NetAddr::Roa6 { prefix, pxlen, max_pxlen: 96, asn: 1000 }, Rtd::None);
        for (n, want) in [
            ("2001:db8:85a3:8a2e:1234::/80", Roa::Valid),
            ("2001:db8:85a3:8a2e:1234::/97", Roa::Invalid),
            ("2001:db8:85a3:8a2e::/64", Roa::Valid),
            ("2001:db8:85a3::/48", Roa::Unknown),
        ] {
            assert_eq!(w.core.tables[t].roa_check(&ip6(n), 1000), want, "{n}");
        }
    });
}
/// A ROA for AS 0 (RFC 6483 section 4) and an unknown origin make no network
/// valid.
#[test]
fn roa_as0() {
    both(NetType::Roa4, |w, t, ch| {
        add(w, ch, &NetAddr::Roa4 { prefix: Ip4(10 << 24), pxlen: 8, max_pxlen: 32, asn: 0 }, Rtd::None);
        assert_eq!(w.core.tables[t].roa_check(&ip4("10.0.0.0/8"), 0), Roa::Invalid);
        assert_eq!(w.core.tables[t].roa_check(&ip4("10.0.0.0/8"), 5), Roa::Invalid);
    });
}

fn add_aspa(w: &mut World, ch: ChannelId, asn: u32, providers: &[u32]) {
    let data: Vec<u8> = providers.iter().flat_map(|a| a.to_be_bytes()).collect();
    let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::None);
    a.eattrs.set_data(EA_ASPA_PROVIDERS, 0, EaType::IntSet, &data);
    let src = w.src(ch, 0);
    w.core.rte_update(ch, &NetAddr::Aspa { asn }, Some(Rte::new(a, &src)), &src);
}
/// Table of authorizations; no provider means `transit`.
fn aspa_table(w: &mut World, list: &[(u32, &[u32])]) -> TableId {
    let t = w.table("at", NetType::Aspa, |_| {});
    let ch = w.source(t, "source");
    for (asn, providers) in list {
        add_aspa(w, ch, *asn, if providers.is_empty() { &[0] } else { providers });
    }
    t
}
/// Path from AS numbers in the order of prepending, so the origin is the first.
fn path(asns: &[u32]) -> Vec<u8> {
    let mut p = vec![aspath::AS_PATH_SEQUENCE, asns.len() as u8];
    p.extend(asns.iter().rev().flat_map(|a| a.to_be_bytes()));
    p
}

#[test]
fn aspa_refresh() {
    let mut w = World::new();
    let t = w.table("at", NetType::Aspa, |_| {});
    let (a, b) = (w.source(t, "a"), w.source(t, "b"));
    let check = |w: &World, provider| w.core.tables[t].aspa_check(&path(&[1, provider]), true);
    add_aspa(&mut w, a, 1, &[2]);
    add_aspa(&mut w, b, 1, &[3]);
    w.core.rt_refresh_begin(t, a);
    assert_eq!((check(&w, 2), check(&w, 3)), (Aspa::Valid, Aspa::Valid));
    w.core.rt_refresh_end(t, a);
    assert_eq!((check(&w, 2), check(&w, 3)), (Aspa::Invalid, Aspa::Valid));
    w.withdraw(b, &NetAddr::Aspa { asn: 1 }, 0);
    assert_eq!(check(&w, 2), Aspa::Unknown);
}

/// `t_aspa_check` of `filter/test.conf`
#[test]
fn aspa() {
    let mut w = World::new();
    let t = aspa_table(
        &mut w,
        &[
            (65540, &[65544, 65549]),
            (65541, &[65545]),
            (65542, &[65544, 65545]),
            (65543, &[65544, 65545]),
            (65544, &[]),
            (65545, &[]),
            (65550, &[65540]),
            (65551, &[65543]),
        ],
    );
    use Aspa::*;
    for (p, down, up) in [
        (&[65540, 65544][..], Valid, Valid),
        (&[65540, 65544, 65542], Valid, Invalid),
        (&[65540, 65544, 65542, 65555], Unknown, Invalid),
        (&[65554, 65541, 65545], Unknown, Unknown),
        (&[65554, 65541, 65545, 65543], Unknown, Invalid),
        (&[65541, 65544], Valid, Invalid),
        (&[65540, 65544, 65545], Valid, Invalid),
        (&[65540, 65544, 65545, 65555], Unknown, Invalid),
        (&[65550, 65540, 65549], Valid, Valid),
        // Prepending changes nothing.
        (&[65540, 65540, 65544, 65544, 65544], Valid, Valid),
    ] {
        assert_eq!(w.core.tables[t].aspa_check(&path(p), false), down, "{p:?} from a provider");
        assert_eq!(w.core.tables[t].aspa_check(&path(p), true), up, "{p:?} from a customer");
    }
    // Empty paths, sets and confederation segments cannot be validated.
    let mut set = path(&[65540, 65544]);
    set[0] = aspath::AS_PATH_SET;
    let mut confed = path(&[65540, 65544]);
    confed[0] = aspath::AS_PATH_CONFED_SEQUENCE;
    for p in [&[][..], &set, &confed] {
        assert_eq!(w.core.tables[t].aspa_check(p, false), Invalid);
        assert_eq!(w.core.tables[t].aspa_check(p, true), Invalid);
    }
}

/// `t_aspa_check_official` of `filter/test.conf`, examples from the working group
#[test]
fn aspa_official() {
    let mut w = World::new();
    let t = aspa_table(
        &mut w,
        &[
            (65541, &[65543, 65544]),
            (65542, &[65545]),
            (65543, &[65546]),
            (65544, &[65546, 65547]),
            (65547, &[]),
            (65548, &[]),
            (65550, &[]),
            (65551, &[65550]),
            (65552, &[]),
            (65553, &[]),
            (65554, &[65553]),
            (65555, &[65554]),
        ],
    );
    let [a, b, c, d, e, f, g] = [65541, 65542, 65543, 65544, 65545, 65546, 65547];
    let [h, j, k, p, q, r] = [65548, 65549, 65550, 65552, 65553, 65554];
    use Aspa::*;
    let upstream = [
        (&[a, c, f][..], Valid),
        (&[a, c, d, g], Invalid),
        (&[a, c, f, d, g], Unknown),
        (&[b, e, d], Unknown),
        (&[b, e, d, a, c], Invalid),
        (&[b, e, g, d, a, c], Invalid),
        (&[f, c, a, d], Invalid),
        (&[g, f, c, a, d], Invalid),
        (&[b, e], Valid),
        (&[h, j], Invalid),
        (&[p, q], Invalid),
    ];
    let downstream = [
        (&[a, c, f, g, e][..], Unknown),
        (&[a, d, g, e], Valid),
        (&[a, c, d, e], Unknown),
        (&[a, c, d, g, e], Invalid),
        (&[g, d, f, c], Unknown),
        (&[b, e, g, d], Valid),
        (&[b, e, g, d, c], Invalid),
        (&[a, c, f], Valid),
        (&[h, j, k], Invalid),
        (&[p, q], Valid),
        (&[p, q, r], Valid),
    ];
    for (list, up) in [(&upstream, true), (&downstream, false)] {
        for (asns, want) in list {
            assert_eq!(w.core.tables[t].aspa_check(&path(asns), up), *want, "{asns:?} upstream {up}");
        }
    }
}

/// Searches in a table with many networks, which come and go between them.
#[test]
fn large_tables() {
    let mut seed = 7u64;
    let mut random = move |n: u32| {
        seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
        (seed >> 33) as u32 % n
    };
    // Networks are crowded, so that one contains many others.
    let mut prefix = move |min: u8| {
        let len = min + random(33 - u32::from(min)) as u8;
        let mut n = NetAddr::ip4(Ip4(10 << 24 | random(1 << 14) << 8 | random(4) << 6), len);
        n.normalize();
        n
    };
    let nets: Vec<NetAddr> = (0..8000).map(|_| prefix(0)).chain((0..=32).map(|l| NetAddr::ip4(Ip4(0), l))).collect();
    let wanted: Vec<NetAddr> = (0..300).map(|_| prefix(8)).collect();
    let check = |w: &World, t: TableId| {
        let tab = &w.core.tables[t];
        for n in &wanted {
            let covering = tab.fib.nodes().map(|x| &x.addr).filter(|x| lookup::ip_part(x).is_some_and(|x| n.is_in(&x)));
            if tab.addr_type == NetType::Ip4 {
                assert_eq!(tab.route(n).map(|x| &x.addr), covering.max_by_key(|x| x.pxlen()), "{n}");
                continue;
            }
            let covering: Vec<_> = covering.collect();
            for as_number in [1, 2] {
                let is_valid = |x: &&NetAddr| matches!(x, NetAddr::Roa4 { max_pxlen, asn, .. } if *asn == as_number && *max_pxlen >= n.pxlen());
                let want = match (covering.iter().any(is_valid), covering.is_empty()) {
                    (true, _) => Roa::Valid,
                    (_, true) => Roa::Unknown,
                    _ => Roa::Invalid,
                };
                assert_eq!(tab.roa_check(n, as_number), want, "{n}");
            }
        }
    };
    for ty in [NetType::Ip4, NetType::Roa4] {
        both(ty, |w, t, ch| {
            let of_table = |i: usize| match (&nets[i], ty) {
                (NetAddr::Ip4 { prefix, pxlen }, NetType::Roa4) => {
                    let max_pxlen = (*pxlen + i as u8 % 3).min(32);
                    NetAddr::Roa4 { prefix: *prefix, pxlen: *pxlen, max_pxlen, asn: 1 + i as u32 % 3 }
                }
                (n, _) => (*n).clone(),
            };
            let dest = if ty == NetType::Ip4 { Rtd::Blackhole } else { Rtd::None };
            let mut end = 0;
            for more in [100, 300, 3000, nets.len()] {
                (end..more).for_each(|i| add(w, ch, &of_table(i), dest));
                check(w, t);
                end = more;
            }
            for left in [6000, 1500, 200] {
                (left..nets.len()).for_each(|i| w.withdraw(ch, &of_table(i), 0));
                check(w, t);
            }
        });
    }
}

/// A protocol of a new configuration needs a trie, or it does not any more. The table stays.
#[test]
fn trie_needed_later() {
    for ty in [NetType::Ip4, NetType::Vpn4] {
        let mut w = World::new();
        let t = w.table("t", ty, |_| ());
        let ch = w.source(t, "source");
        let nets = ["10.0.0.0/8", "10.1.2.0/24", "11.0.0.0/8"];
        let net = |rd: u64, n: &str| match ip4(n) {
            NetAddr::Ip4 { prefix, pxlen } if ty == NetType::Vpn4 => {
                NetAddr::Vpn4 { rd: Rd(rd), prefix, pxlen }
            }
            n => n,
        };
        for n in nets.iter().flat_map(|n| [net(1, n), net(2, n)]) {
            add(&mut w, ch, &n, Rtd::Blackhole);
        }
        let walk = |w: &World| {
            let trie = w.core.tables[t].trie.as_ref()?;
            let mut walk = trie.walk(Some(&ip4("10.0.0.0/8")));
            Some(std::iter::from_fn(|| trie.walk_next(&mut walk)).map(|n| n.to_string()).collect::<Vec<_>>())
        };
        assert_eq!(walk(&w), None);
        let with = |trie, needed| table_config("t", ty, |o| (o.trie, o.trie_needed) = (trie, needed));
        let off = with(Some(false), false);
        let needed = with(None, true);
        let previous = w.core.tables[t].config.clone();
        assert!(!needed.same_table(&off));
        assert!(!previous.same_table(&needed));
        assert_eq!(w.core.tables[t].change_for(&needed), TableChange::AddTrie);
        assert_eq!(w.core.tables[t].change_for(&off), TableChange::Reuse);
        assert!(w.core.tables[t].can_reconfigure(&needed));
        assert_eq!(walk(&w), None);
        assert!(w.core.rt_reconfigure(t, &needed));
        assert!(previous.same_table(&needed));
        assert_eq!(walk(&w).unwrap(), nets[..2]);
        // Explicitly enabling the same index changes the table identity.
        let on = with(Some(true), false);
        assert_eq!(w.core.tables[t].change_for(&on), TableChange::Replace);
        assert_eq!(w.core.tables[t].change_for(&off), TableChange::DropTrie);
        // It is kept up to date.
        for rd in [1, 2] {
            w.withdraw(ch, &net(rd, nets[1]), 0);
            w.core.run_deferred();
        }
        assert_eq!(walk(&w).unwrap(), nets[..1]);
        // A reconfiguration can drop a requirement before old validating
        // channels have left. Keep the index until the last user retires.
        if ty == NetType::Ip4 {
            let flow = w.table("flows", NetType::Flow4, |_| {});
            w.core.rt_flowspec_link(t, flow);
            w.core.rt_flowspec_link(t, flow);
            assert_eq!(w.core.tables[t].change_for(&off), TableChange::Reuse);
            assert!(w.core.rt_reconfigure(t, &with(None, false)));
            w.core.rt_flowspec_unlink(t, flow);
            assert_eq!(walk(&w).unwrap(), nets[..1]);
            // Rollback restores the requirement while the old user is leaving.
            assert!(w.core.rt_reconfigure(t, &with(None, true)));
            w.core.rt_flowspec_unlink(t, flow);
            assert_eq!(walk(&w).unwrap(), nets[..1]);
            w.core.rt_flowspec_link(t, flow);
            assert!(w.core.rt_reconfigure(t, &with(None, false)));
            w.core.rt_flowspec_unlink(t, flow);
            assert_eq!(walk(&w), None);
        }
        assert!(w.core.rt_reconfigure(t, &with(None, false)));
        assert_eq!(walk(&w), None);
        // As in the original, the table is created again when the user changes his mind.
        assert!(!w.core.rt_reconfigure(t, &with(Some(true), false)));
    }
}
