//! Tests of the state machine: rules of the RFCs one by one, random events at one router compared with a
//! model, and networks of routers in one process.

mod adjacencies;
mod blocks;
mod conflicts;
mod hostile;
mod model;
mod ospf;
mod random;
mod rules;
mod simulation;

use crate::*;
use bird_core::lib::{Btime, Ip4, IpAddr, NetAddr};
use bird_core::linkstate::*;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

fn net(text: &str) -> NetAddr {
    let (addr, pxlen) = text.split_once('/').unwrap();
    NetAddr::from_ipa(ip(addr), pxlen.parse().unwrap())
}
fn ip(text: &str) -> IpAddr {
    IpAddr::parse(text).unwrap()
}
fn blocks(list: &[(u32, u32)]) -> LabelBlocks {
    LabelBlocks::new(list.iter().map(|&(start, length)| LabelBlock { start, length }))
}
fn secs(n: i64) -> Btime {
    Btime::secs(n)
}

/// Router ID and loopback of router r.
fn router(r: u32) -> u32 {
    0xc000_0200 + r
}
fn loopback(r: u32) -> NetAddr {
    NetAddr::host(Ip4(router(r)).into())
}
/// Address of a neighbor on a link of ours. Interfaces have the numbers of links.
fn gateway(r: u32, iface: u32) -> IpAddr {
    Ip4(0x0a00_0000 + (iface << 8) + r).into()
}
fn hop(r: u32, iface: u32) -> RouteHop {
    RouteHop { gateway: gateway(r, iface), iface, weight: 0, onlink: false }
}
fn via(hops: &[RouteHop]) -> Route {
    Route::Via { hops: hops.iter().copied().collect(), metric: 10, origin: None }
}

fn prefix(net: NetAddr, index: u32, flags: SidFlags) -> LsPrefix {
    let sid = PrefixSid { algorithm: 0, flags, sid: SidValue::Index(index), count: 1 };
    LsPrefix { net, flags: PrefixFlags::empty(), sids: [sid].into_iter().collect() }
}
fn mapped(net: NetAddr, index: u32) -> LsPrefix {
    LsPrefix { flags: PrefixFlags::MAPPED, ..prefix(net, index, SidFlags::empty()) }
}
fn caps(global: &[(u32, u32)]) -> SrCaps {
    let algorithms = [0].into_iter().collect();
    SrCaps { algorithms, global: blocks(global), ..SrCaps::default() }
}
/// Record of a router with segment routing and this global block.
fn record(r: u32, global: &[(u32, u32)], prefixes: Vec<LsPrefix>) -> LsNode {
    let sr = Some(Box::new(caps(global)));
    LsNode { prefixes, sr, ..LsNode::new(LsKey::Router(router(r))) }
}

/// What the kernel and the table of paths have, and the IGP.
#[derive(Clone, Default, PartialEq, Debug)]
struct Tables {
    entries: BTreeMap<u32, Entry>,
    /// Metric, our label and next hops
    paths: BTreeMap<NetAddr, (u32, Option<u32>, Vec<Hop>)>,
    announced: Option<Announcement>,
}

/// Labels for adjacencies, and those of LDP.
struct World {
    next_label: u32,
    /// So many labels may be used at once.
    limit: usize,
    used: BTreeSet<u32>,
    ldp: BTreeMap<(NetAddr, IpAddr), u32>,
}
impl Outside for World {
    fn new_label(&mut self) -> Option<u32> {
        if self.used.len() >= self.limit {
            return None;
        }
        self.next_label += 1;
        self.used.insert(self.next_label);
        Some(self.next_label)
    }
    fn ldp_label(&mut self, net: &NetAddr, to: &RouteHop) -> Option<u32> {
        self.ldp.get(&(net.clone(), to.gateway)).copied()
    }
}

/// A router whose environment does what the speaker says, and checks what must always be right.
struct Lab {
    now: Btime,
    speaker: Speaker,
    world: World,
    tables: Tables,
    /// What labels with entries mean
    meanings: BTreeMap<u32, Meaning>,
    reports: Vec<Report>,
}

const WE: u32 = 0;
/// Our block and the first dynamic label
const OURS: &[(u32, u32)] = &[(16000, 8000)];
const LOCAL: &[(u32, u32)] = &[(15000, 1000)];
const DYNAMIC: u32 = 1001;

impl Lab {
    fn options() -> crate::Options {
        crate::Options::new(router(WE), blocks(OURS), blocks(LOCAL))
    }
    fn new() -> Lab {
        Lab::with(Lab::options())
    }
    fn with(options: crate::Options) -> Lab {
        let world =
            World { next_label: DYNAMIC - 1, limit: 1000, used: BTreeSet::new(), ldp: BTreeMap::new() };
        let speaker = Speaker::new(Btime::ZERO, options);
        Lab {
            now: Btime::ZERO,
            speaker,
            world,
            tables: Tables::default(),
            meanings: BTreeMap::new(),
            reports: vec![],
        }
    }
    /// The usual neighbors 1 to 3 on interfaces 1 to 3, with our block and a SID for their loopbacks.
    fn with_neighbors() -> Lab {
        let mut lab = Lab::new();
        for r in 1..=3 {
            lab.connect(r, r);
            lab.record(record(r, OURS, vec![prefix(loopback(r), r, SidFlags::empty())]));
            lab.speaker.set_route(&loopback(r), Some(&via(&[hop(r, r)])));
        }
        lab.settle();
        lab
    }
    fn connect(&mut self, r: u32, iface: u32) {
        self.speaker.set_neighbor(iface, gateway(r, iface), Some(router(r)));
    }
    fn record(&mut self, node: LsNode) {
        self.speaker.set_record(node.key, Some(&Rc::new(node)));
    }

    /// Do everything which the speaker wants, and return it.
    fn settle(&mut self) -> Vec<Action> {
        let mut list = vec![];
        while let Some(a) = self.speaker.next_action(self.now, &mut self.world) {
            self.apply(&a);
            list.push(a);
        }
        // Make before break: nothing new comes behind the removal of old entries.
        let is_removal = |a: &Action| matches!(a, Action::Entry { entry: None, .. });
        let mut rest = list.iter().skip_while(|a| !is_removal(a));
        let is_new =
            |a: &Action| !is_removal(a) && matches!(a, Action::Entry { .. } | Action::Announce(Some(_)));
        assert!(!rest.any(is_new), "{list:?}");
        // Labels which we have are those of adjacencies.
        let dynamic = self.speaker.adjacencies().filter_map(|(.., sid)| sid);
        let dynamic = dynamic.filter(|s| !s.flags.contains(SidFlags::PERSISTENT)).map(|s| s.label);
        let dynamic: BTreeSet<_> = dynamic.collect();
        assert_eq!(self.world.used, dynamic);
        list
    }
    fn apply(&mut self, a: &Action) {
        let t = &mut self.tables;
        match a {
            // Every change is one.
            Action::Entry { label, entry: Some(e) } => {
                let meaning = self.speaker.label(*label).unwrap();
                // Nobody was told that this label is for something else.
                let is_other = |n: &&NetAddr| meaning != Meaning::Prefix((*n).clone());
                let mut paths = t.paths.iter().filter(|(_, p)| p.1 == Some(*label)).map(|(n, _)| n);
                assert_eq!(paths.find(is_other), None, "{a:?}");
                let mut sids = t.announced.iter().flat_map(|n| &n.adjacencies).map(|(_, sid)| sid);
                let is_other = |s: &&AdjSid| meaning != Meaning::Adjacency { router: s.neighbor };
                assert_eq!(sids.find(|s| s.label == *label && is_other(s)), None, "{a:?}");

                let is_same = self.meanings.insert(*label, meaning.clone()) == Some(meaning);
                assert!(t.entries.insert(*label, e.clone()).as_ref() != Some(e) || !is_same, "{a:?}");
            }
            Action::Entry { label, entry: None } => {
                assert!(t.entries.remove(label).is_some(), "{a:?}");
                assert_eq!(self.speaker.label(*label), None, "{a:?}");
                self.meanings.remove(label);
            }
            Action::Path { net, hops, .. } if hops.is_empty() => {
                assert!(t.paths.remove(net).is_some(), "{a:?}");
            }
            Action::Path { net, metric, label, hops } => {
                let new = (*metric, *label, hops.clone());
                assert_ne!(t.paths.insert(net.clone(), new.clone()), Some(new), "{a:?}");
                assert!(label.is_none_or(|l| t.entries.contains_key(&l)), "no entry yet: {a:?}");
            }
            Action::Announce(new) => {
                assert_ne!(&t.announced, new, "{a:?}");
                t.announced = new.clone();
                let Some(new) = new else { return };
                let adjacencies = new.adjacencies.iter().map(|(_, sid)| Some(sid.label));
                let prefixes = new.prefixes.iter().map(|p| {
                    // After a conflict which we have lost, nobody uses our SID.
                    let (index, _) = self.speaker.class(&p.net)?.sid?.ok()?;
                    let is_used = p.sids[0].sid == SidValue::Index(index);
                    new.caps.global.label(index).filter(|_| is_used)
                });
                for label in adjacencies.chain(prefixes).flatten() {
                    assert!(t.entries.contains_key(&label), "no entry for {label}: {a:?}");
                }
            }
            Action::FreeLabel { label, rest } => {
                assert_eq!(*rest, secs(30));
                assert!(!t.entries.contains_key(label), "{a:?}");
                assert!(self.world.used.remove(label), "{a:?}");
            }
            Action::Report(r) => self.reports.push(r.clone()),
        }
    }
    /// Let the time pass, with all timeouts.
    fn pass(&mut self, time: Btime) {
        let end = self.now + time;
        while self.speaker.next_time() <= end {
            self.now = self.speaker.next_time().max(self.now);
            self.speaker.timeout(self.now);
            self.settle();
            assert!(self.speaker.next_time() > self.now, "the same timeout again");
        }
        self.now = end;
    }

    fn entry(&self, label: u32) -> Option<&Entry> {
        self.tables.entries.get(&label)
    }
    fn path(&self, net: &NetAddr) -> Option<&[Hop]> {
        self.tables.paths.get(net).map(|p| &p.2[..])
    }
    /// Why the SID of a router for a network is not used.
    fn unused(&self, r: u32, net: &NetAddr) -> Option<Unused> {
        self.speaker.sids().find(|s| s.router == router(r) && s.net == *net).unwrap().label.err()
    }
}

/// A next hop with a label, or without one.
fn out(r: u32, iface: u32, label: impl Into<Option<u32>>) -> Hop {
    Hop { to: hop(r, iface), label: label.into() }
}
fn forward(hops: &[Hop]) -> Option<Entry> {
    Some(Entry::Forward(hops.to_vec()))
}

struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
    fn pick<T: Clone>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())].clone()
    }
    fn shuffle<T>(&mut self, list: &mut [T]) {
        for i in (1..list.len()).rev() {
            list.swap(i, self.below(i + 1));
        }
    }
}

fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}
/// `SEED` and `COUNT` are for longer tests, or for one of them.
fn for_seeds(count: u64, f: impl Fn(u64) + std::panic::RefUnwindSafe) {
    let seed = number("SEED", 0);
    for s in seed..seed + number("COUNT", count) {
        assert!(std::panic::catch_unwind(|| f(s)).is_ok(), "SEED={s} COUNT=1");
    }
}
