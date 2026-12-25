use super::*;
use crate::iface::{IfaUpdate, IfaceUpdate};
use crate::proto::Proto;
use crate::testutil::{add_proto, DUMMY};
use bird_lib::MacAddr;

struct Quiet {
    id: ProtoId,
}
impl Proto for Quiet {
    crate::proto_common!();
}

/// Deterministic sequence of numbers (splitmix64)
struct Random(u64);
impl Random {
    fn below(&mut self, max: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % max as u64) as u32
    }
    fn of<'a, T>(&mut self, list: &'a [T]) -> &'a T {
        &list[self.below(list.len() as u32) as usize]
    }
}

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn address(rnd: &mut Random) -> IfaUpdate {
    const LIST: [&str; 8] =
        ["10.0.0.1", "10.0.0.9", "10.0.1.1", "10.1.0.1", "2001:db8::1", "2001:db8::9", "2001:db8:1::1", "fe80::1"];
    let a = ip(rnd.of(&LIST));
    let len = *rnd.of(if a.is_ip4() { &[8, 16, 24, 30, 31, 32, 0][..] } else { &[32, 48, 64, 127, 128, 0] });
    let is_peer = rnd.below(5) == 0;
    let mut prefix = NetAddr::from_ipa(a, len);
    prefix.normalize();
    let opposite = if is_peer { *rnd.of(&[ip("10.0.0.2"), ip("10.7.0.1"), ip("2001:db8::2")]) } else { IpAddr::NONE };
    if is_peer {
        prefix = NetAddr::host(opposite);
    }
    let scope = if a.is_link_local() { Scope::Link } else { Scope::Site };
    let flags = if is_peer { IfFlags::IA_PEER } else { IfFlags::empty() };
    IfaUpdate { prefix, ip: a, brd: IpAddr::NONE, opposite, scope, flags }
}

/// An interface is compared with neighbors which might be there only. No other one
/// could be concerned by a change of the interface.
#[test]
fn neighbors_near_an_interface() {
    const HOSTS: [&str; 14] = [
        "10.0.0.1", "10.0.0.2", "10.0.0.9", "10.0.1.1", "10.0.1.7", "10.1.0.1", "10.7.0.1", "10.255.255.254",
        "192.0.2.1", "2001:db8::1", "2001:db8::2", "2001:db8:1::5", "2001:db8:ffff:ffff::1", "fe80::2",
    ];
    for seed in 0..60 {
        let mut rnd = Random(seed);
        let mut core = Core::new(vec![]);
        let protos = [0, 1].map(|i| add_proto(&mut core, &DUMMY, &format!("p{i}"), |id| Box::new(Quiet { id })));
        let mut found = 0;
        for _ in 0..150 {
            let name = format!("eth{}", rnd.below(4));
            match rnd.below(12) {
                0..=3 => {
                    let index = 1 + name.as_bytes()[3] as u32 - b'0' as u32 + 10 * rnd.below(2);
                    let master_index = *rnd.of(&[0, 0, 0, 1, 2]);
                    let up = if rnd.below(3) > 0 { IfFlags::ADMIN_UP } else { IfFlags::empty() };
                    let i = core.if_update(IfaceUpdate {
                        name,
                        index,
                        flags: up | IfFlags::MULTIACCESS | IfFlags::LINK_UP,
                        mtu: 1500,
                        master_index: if master_index == index { 0 } else { master_index },
                        lladdr: MacAddr::default(),
                        attrs: None,
                    });
                    core.if_end_partial_update(&i);
                }
                4..=6 => {
                    if let Some(i) = core.if_find_by_name(&name) {
                        let entries: Vec<_> = core.neighbors.iter().cloned().collect();
                        let state = || entries.iter().map(|n| if_connected(n.addr, &i, n.flags)).collect::<Vec<_>>();
                        let before = state();
                        let a = core.ifa_update(&i, address(&mut rnd));
                        // Only these are considered then.
                        let near: Vec<u64> = core.neighbors.near_address(&a).iter().map(|n| n.seq).collect();
                        for (n, (old, new)) in entries.iter().zip(before.iter().zip(state())) {
                            let address = |r: &Reach| r.ifa.as_ref().map(Rc::as_ptr);
                            let is_same = (old.scope, address(old)) == (new.scope, address(&new));
                            assert!(is_same || near.contains(&n.seq), "seed {seed}: {} {:?}", n.addr, a.prefix);
                        }
                        core.if_end_partial_update(&i);
                    }
                }
                7 => {
                    if let Some(i) = core.if_find_by_name(&name) {
                        let first = i.addrs.borrow().first().cloned();
                        first.iter().for_each(|a| core.ifa_delete(&i, &a.prefix, a.ip));
                        core.if_end_partial_update(&i);
                    }
                }
                8 => {
                    if let Some(i) = core.if_find_by_name(&name) {
                        core.if_delete(&i);
                        // Something else changes.
                        core.if_end_partial_update(&i);
                    }
                }
                9 if rnd.below(5) == 0 => core.neigh_prune(protos[1]),
                _ => {
                    let iface = (rnd.below(3) == 0).then(|| core.if_get_by_name(&name));
                    let mut flags = NeighFlags::STICKY;
                    flags.set(NeighFlags::ONLINK, rnd.below(4) == 0);
                    let is_iface = iface.is_some() && rnd.below(4) == 0;
                    let a = if is_iface { IpAddr::NONE } else { ip(rnd.of(&HOSTS)) };
                    flags.set(NeighFlags::IFACE, is_iface);
                    core.neigh_find(*rnd.of(&protos), a, iface.as_ref(), flags);
                }
            }
            if rnd.below(2) == 0 {
                core.run_deferred();
            }
            for i in &core.ifaces.list {
                let near: Vec<u64> = core.neighbors.near_iface(i).iter().map(|n| n.seq).collect();
                found += near.len();
                let mut on: Vec<_> = core.neighbors.iter().filter(|n| n.is_on(i)).cloned().collect();
                on.sort_by_key(|n| n.turn.get());
                let known = core.neighbors.on_iface(i);
                assert!(known.iter().map(|n| n.seq).eq(on.iter().map(|n| n.seq)), "seed {seed}");
                for n in core.neighbors.iter().filter(|n| !near.contains(&n.seq)) {
                    let is_foreign = n.ifreq.as_ref().is_some_and(|x| !Rc::ptr_eq(x, i));
                    let is_better = if_connected(n.addr, i, n.flags).better_than(&n.reach());
                    assert!(!n.is_on(i) && (is_foreign || !is_better), "seed {seed}: {} on {}", n.addr, i.name);
                }
            }
            for a in HOSTS.map(ip) {
                let all = core.ifaces.list.iter().filter(|i| if_connected(a, i, NeighFlags::empty()).scope.is_some());
                let near = core.ifaces.connected_to(a);
                let near = near.iter().filter(|i| if_connected(a, i, NeighFlags::empty()).scope.is_some());
                assert!(all.map(|i| &i.name).eq(near.map(|i| &i.name)), "seed {seed}: {a}");
            }
            // References to masters follow all changes.
            for i in core.ifaces.list.iter().filter(|i| !i.has(IfFlags::SHUTDOWN)) {
                let master = core.if_find_by_index(i.master_index.get()).filter(|_| i.master_index.get() != 0);
                assert!(same_iface(i.master.borrow().as_ref(), master.as_ref()), "seed {seed}: {}", i.name);
            }
        }
        assert!(found > 100);
        core.neigh_prune(protos[0]);
        core.neigh_prune(protos[1]);
        let c = &core.neighbors;
        assert!(c.by_addr.is_empty() && c.by_iface.is_empty() && c.index.is_empty() && c.entries.is_empty());
    }
}

/// Entries for next hops which were used once do not stay, unlike those which somebody holds
/// or waits for.
#[test]
fn unused_neighbors_are_forgotten() {
    let mut core = Core::new(vec![]);
    let pid = add_proto(&mut core, &DUMMY, "p", |id| Box::new(Quiet { id }));
    let flags = IfFlags::ADMIN_UP | IfFlags::MULTIACCESS | IfFlags::LINK_UP;
    let i = core.if_update(IfaceUpdate {
        name: "eth0".into(),
        index: 1,
        flags,
        mtu: 1500,
        master_index: 0,
        lladdr: MacAddr::default(),
        attrs: None,
    });
    let (a, scope) = (ip("2001:db8::1"), Scope::Universe);
    let prefix = NetAddr::from_ipa(ip("2001:db8::"), 64);
    let brd = IpAddr::NONE;
    core.ifa_update(&i, IfaUpdate { prefix, ip: a, brd, opposite: brd, scope, flags: IfFlags::empty() });
    core.if_end_partial_update(&i);

    let host = |i: u32| ip(&format!("2001:db8::1:{i:x}"));
    let find = |core: &mut Core, n, flags| core.neigh_find(pid, host(n), Some(&i), flags).unwrap();
    let held: Vec<_> = (0..700).map(|n| find(&mut core, n, NeighFlags::empty())).collect();
    for n in 700..1000 {
        find(&mut core, n, NeighFlags::STICKY);
    }
    let sticky = |core: &Core| core.neighbors.iter().filter(|n| n.flags.contains(NeighFlags::STICKY)).count();
    for n in 1000..20_000 {
        assert!(find(&mut core, n, NeighFlags::empty()).is_reachable());
        assert!(core.neighbors.entries.len() <= 2000);
    }
    assert!(held.iter().zip(0..).all(|(h, n)| Rc::ptr_eq(h, &find(&mut core, n, NeighFlags::empty()))));
    assert_eq!(sticky(&core), 300);
    let c = &core.neighbors;
    assert_eq!((c.by_addr.len(), c.by_proto[&pid].len()), (c.entries.len(), c.entries.len()));
}
