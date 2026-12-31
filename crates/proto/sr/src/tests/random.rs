//! One router with random events, among them records which nobody should send. It is compared with the model, and
//! with another speaker which gets the last state at once.

use super::model::Situation;
use super::*;

type Event = Box<dyn Fn(&mut Speaker)>;

struct Test {
    random: Random,
    now: Situation,
    lab: Lab,
}

/// Other routers, and interfaces, each with a network of its own
const ROUTERS: u32 = 5;
const IFACES: u32 = 4;
const NETS: usize = 9;

/// Loopbacks of all routers, and networks which may be anywhere.
fn any_net(i: usize) -> NetAddr {
    match i {
        0..=5 => loopback(i as u32),
        6 => net("198.51.100.0/24"),
        7 => net("2001:db8::7/128"),
        _ => net("198.51.100.1/32"),
    }
}

impl Test {
    fn new(seed: u64) -> Test {
        let lab = Lab::new();
        let now = Situation {
            options: lab.speaker.options().clone(),
            records: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            routes: BTreeMap::new(),
            labels: BTreeMap::new(),
            ldp: BTreeMap::new(),
        };
        Test { random: Random(seed), now, lab }
    }

    fn index(&mut self) -> u32 {
        self.random.pick(&[1, 2, 3, 4, 5, 6, 7, 50, 150, 8000, 7999, u32::MAX])
    }
    fn blocks(&mut self) -> LabelBlocks {
        let lists = [
            &[(16000, 8000)][..],
            &[(16000, 8000)],
            &[(16000, 100)],
            &[(20000, 3), (30000, 100), (400, 50)],
            &[(16000, 100), (16050, 100)],
            &[],
        ];
        blocks(self.random.pick(&lists))
    }
    fn prefix(&mut self) -> LsPrefix {
        let net = any_net(self.random.below(NETS));
        let count = 1 + usize::from(self.random.chance(10));
        let sids = (0..count).map(|_| {
            let index = SidValue::Index(self.index());
            let r = &mut self.random;
            PrefixSid {
                algorithm: r.pick(&[0, 0, 0, 0, 1]),
                flags: SidFlags::from_bits_truncate(r.below(4) as u8),
                sid: if r.chance(5) { SidValue::Label(16005) } else { index },
                count: r.pick(&[1, 1, 1, 1, 1, 1, 1, 50, 0]),
            }
        });
        let sids = sids.collect();
        let flags = self.random.pick(&[PrefixFlags::empty(), PrefixFlags::empty(), PrefixFlags::MAPPED]);
        LsPrefix { net, flags, sids }
    }
    fn record(&mut self, r: u32) -> LsNode {
        let count = self.random.below(4);
        let prefixes = (0..count).map(|_| self.prefix()).collect();
        let global = self.blocks();
        let random = &mut self.random;
        let sr = SrCaps {
            algorithms: random.pick(&[&[0][..], &[0, 1], &[0], &[1]]).into(),
            global,
            server_preference: random.pick(&[None, None, Some(0), Some(1), Some(200), Some(255)]),
            ..SrCaps::default()
        };
        LsNode {
            reachable: random.chance(90),
            te_addr: if random.chance(30) { any_net(random.below(NETS)).prefix() } else { IpAddr::NONE },
            prefixes,
            sr: random.chance(85).then(|| Box::new(sr)),
            ..LsNode::new(LsKey::Router(router(r)))
        }
    }
    fn route(&mut self) -> Option<Route> {
        let r = &mut self.random;
        match r.below(10) {
            0 => None,
            1 | 2 => Some(Route::Local),
            _ => {
                let mut hops = smallvec::SmallVec::new();
                for _ in 0..r.below(4) {
                    let h =
                        RouteHop { weight: r.below(2) as u8, ..hop(any_router(r), 1 + r.below(4) as u32) };
                    if !hops.iter().any(|o: &RouteHop| o.gateway == h.gateway) {
                        hops.push(h);
                    }
                }
                Some(Route::Via { hops, metric: r.below(3) as u32 })
            }
        }
    }
    fn options(&mut self) -> crate::Options {
        let global = self.random.pick(&[
            &[(16000, 8000)][..],
            &[(16000, 100)],
            &[(16000, 8000), (40000, 100)],
            &[(16050, 8000)],
            &[(30000, 5), (16000, 8000)],
            &[(15000, 100)],
        ]);
        let local =
            self.random.pick(&[&[(15000, 1000)][..], &[(15000, 1000)], &[(15500, 100)], &[(16000, 100)]]);
        let (global, mut local) = (blocks(global), blocks(local));
        if crate::Options::new(1, global.clone(), local.clone()).check().is_err() {
            local = LabelBlocks::default();
        }
        let mut prefixes = vec![];
        for _ in 0..self.random.below(3) {
            let net = any_net(self.random.below(NETS));
            if !prefixes.iter().any(|p: &OwnPrefix| p.net == net) {
                let egress_label =
                    self.random.pick(&[EgressLabel::Implicit, EgressLabel::Explicit, EgressLabel::Own]);
                prefixes.push(OwnPrefix { net, index: self.index(), egress_label, anycast: false });
            }
        }
        crate::Options { prefixes, ..crate::Options::new(router(WE), global, local) }
    }

    fn step(&mut self) {
        let r = &mut self.random;
        match r.below(100) {
            0..30 => {
                let id = any_router(r);
                let new = r.chance(90).then(|| self.record(id));
                self.lab.speaker.set_record(LsKey::Router(router(id)), new.clone().map(Rc::new).as_ref());
                self.now.records.remove(&router(id));
                self.now.records.extend(new.map(|n| (router(id), n)));
            }
            30..60 => {
                let net = any_net(r.below(NETS));
                let route = self.route();
                self.lab.speaker.set_route(&net, route.as_ref());
                self.now.routes.remove(&net);
                let is_one = |r: &Route| !matches!(r, Route::Via { hops, .. } if hops.is_empty());
                self.now.routes.extend(route.filter(is_one).map(|r| (net, r)));
            }
            60..75 => {
                // An address stays with its router mostly, but not always.
                let (iface, r1) = (1 + r.below(IFACES as usize) as u32, any_router(r));
                let owner = if r.chance(95) { r1 } else { any_router(r) };
                let (address, id) = (gateway(r1, iface), r.chance(70).then(|| router(owner)));
                self.lab.speaker.set_neighbor(iface, address, id);
                self.now.neighbors.remove(&(iface, address));
                self.now.neighbors.extend(id.map(|id| ((iface, address), id)));
            }
            75..83 => {
                let iface = 1 + r.below(IFACES as usize) as u32;
                let label = r.pick(&[None, Some(15001), Some(15001), Some(15002), Some(15550), Some(16001)]);
                self.lab.speaker.set_interface(iface, InterfaceOptions { adjacency_label: label });
                self.now.labels.remove(&iface);
                self.now.labels.extend(label.map(|l| (iface, l)));
            }
            83..93 => {
                let net = any_net(r.below(NETS));
                let at = gateway(any_router(r), 1 + r.below(IFACES as usize) as u32);
                let place = (net.clone(), at);
                match r.pick(&[None, Some(3), Some(700)]) {
                    Some(label) => _ = self.now.ldp.insert(place, label),
                    None => _ = self.now.ldp.remove(&place),
                }
                self.lab.world.ldp = self.now.ldp.clone();
                self.lab.speaker.label_changed(&net);
            }
            93..97 => {
                self.now.options = self.options();
                assert!(self.lab.speaker.reconfigure(self.lab.now, self.now.options.clone()));
            }
            _ => {
                let time = self.random.pick(&[1, 10, 31]);
                self.lab.settle();
                self.lab.pass(secs(time));
            }
        }
    }
    /// Whatever our labels are just now, packets have the right ones for others.
    fn check_hops(&self) {
        let hops = |t: &Tables| -> Vec<_> {
            t.paths.iter().map(|(net, (metric, _, hops))| (net.clone(), *metric, hops.clone())).collect()
        };
        let nets = (0..NETS).filter_map(|i| self.lab.speaker.class(&any_net(i)));
        let nets: Vec<_> = nets.collect();
        assert_eq!(hops(&self.lab.tables), hops(&self.now.tables()), "{nets:#?}");
    }
    /// After a while, nothing is left of what was before.
    fn check(&mut self) {
        self.lab.settle();
        self.lab.pass(secs(61));
        assert_eq!(self.lab.speaker.next_time(), Btime::INFINITY);
        self.now.check(&self.lab);
        self.check_views();
    }
    /// The same from the last state, in any order.
    fn check_new_one(&mut self) {
        let mut lab = Lab::with(self.now.options.clone());
        lab.world.ldp = self.now.ldp.clone();
        let mut events: Vec<Event> = vec![];
        for r in self.now.records.values() {
            let r = Rc::new(r.clone());
            events.push(Box::new(move |s| s.set_record(r.key, Some(&r))));
        }
        for ((iface, address), id) in &self.now.neighbors {
            let (iface, address, id) = (*iface, *address, *id);
            events.push(Box::new(move |s| s.set_neighbor(iface, address, Some(id))));
        }
        for (net, route) in &self.now.routes {
            let (net, route) = (net.clone(), route.clone());
            events.push(Box::new(move |s| s.set_route(&net, Some(&route))));
        }
        for (iface, label) in &self.now.labels {
            let (iface, options) = (*iface, InterfaceOptions { adjacency_label: Some(*label) });
            events.push(Box::new(move |s| s.set_interface(iface, options)));
        }
        self.random.shuffle(&mut events);
        for e in events {
            e(&mut lab.speaker);
            if self.random.chance(30) {
                lab.settle();
            }
        }
        lab.settle();
        lab.pass(secs(61));
        self.now.check(&lab);
        assert_eq!(lab.speaker.conflicts(), self.lab.speaker.conflicts());
        assert!(lab.speaker.sids().eq(self.lab.speaker.sids()));

        lab.speaker.shutdown();
        lab.settle();
        assert_eq!(lab.tables, Tables::default());
        assert_eq!(lab.speaker.next_action(lab.now, &mut lab.world), None);
    }
    /// Everything goes away.
    fn finish(&mut self) {
        let Lab { speaker, .. } = &mut self.lab;
        self.now.records.keys().for_each(|id| speaker.set_record(LsKey::Router(*id), None));
        self.now.routes.keys().for_each(|net| speaker.set_route(net, None));
        self.now.neighbors.keys().for_each(|(iface, address)| speaker.set_neighbor(*iface, *address, None));
        self.lab.settle();
        assert!(self.lab.speaker.is_empty() && self.lab.tables.entries.is_empty());
        assert!(self.lab.tables.paths.is_empty() && self.lab.world.used.is_empty());
    }
    /// Answers for commands agree with the tables.
    fn check_views(&self) {
        let Lab { speaker, tables, .. } = &self.lab;
        for s in speaker.sids() {
            if let Ok(label) = s.label {
                assert_eq!(speaker.network_at(router(WE), label), Some(s.net.clone()));
                let class = speaker.class(&s.net).unwrap();
                assert_eq!(class.label, Some(label).filter(|l| tables.entries.contains_key(l)));
                let meaning = class.label.map(|_| Meaning::Prefix(s.net));
                assert_eq!(speaker.label(label), meaning);
            }
        }
        for i in 0..NETS {
            let Some(class) = speaker.class(&any_net(i)) else { continue };
            let entry = class.label.and_then(|l| tables.entries.get(&l));
            let labels = class.next_hops.iter().filter_map(|(to, state)| match (*state)? {
                HopState::Labelled { label, .. } | HopState::Ldp { label } => {
                    Some(Hop { to: *to, label: Some(label).filter(|l| *l != 3) })
                }
                _ => None,
            });
            let labels: Vec<_> = labels.collect();
            match entry {
                Some(Entry::Forward(hops)) => assert_eq!(*hops, labels),
                Some(Entry::Local) => assert!(class.is_local),
                None => assert!(labels.is_empty() && !class.is_local || !matches!(class.sid, Some(Ok(_)))),
            }
        }
        let used: BTreeSet<_> = speaker.sids().filter(|s| s.label.is_ok()).map(|s| s.net).collect();
        let winners = self.now.winners().into_iter().filter(|s| self.now.has_label(s));
        assert_eq!(used, winners.map(|s| s.net).collect());
    }
}
fn any_router(r: &mut Random) -> u32 {
    1 + r.below(ROUTERS as usize) as u32
}

#[test]
fn random_events() {
    for_seeds(300, |s| {
        let mut test = Test::new(s);
        for i in 1..=300 {
            test.step();
            if test.random.chance(50) {
                test.lab.settle();
                test.check_hops();
            }
            if i % 50 == 0 {
                test.check();
            }
        }
        test.check_new_one();
        test.finish();
    });
}
