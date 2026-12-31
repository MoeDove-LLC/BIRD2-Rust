//! What a router has to do in a situation, written from the texts of the RFCs without a thought about time. It
//! shares nothing with the speaker but the types.

use super::*;

/// Everything which one router knows.
#[derive(Clone)]
pub struct Situation {
    pub options: crate::Options,
    pub records: BTreeMap<u32, LsNode>,
    /// Router IDs by interfaces and addresses
    pub neighbors: BTreeMap<(u32, IpAddr), u32>,
    pub routes: BTreeMap<NetAddr, Route>,
    /// Configured labels of adjacencies by interfaces
    pub labels: BTreeMap<u32, u32>,
    /// Labels of LDP by networks and next hops
    pub ldp: BTreeMap<(NetAddr, IpAddr), u32>,
}

/// One SID of one router.
#[derive(Clone, PartialEq, Debug)]
pub struct Sid {
    router: u32,
    pub net: NetAddr,
    algorithm: u8,
    index: u32,
    flags: SidFlags,
    /// Preference of the mapping server
    server: Option<u8>,
}

/// RFC 8660 2.4: `Ll` and `Lh` of all ranges, and the loop of the text.
fn label_of(blocks: &LabelBlocks, i: u32) -> Option<u32> {
    let ranges: Vec<(u64, u64)> =
        blocks.iter().map(|b| (b.start as u64, b.start as u64 + b.length as u64 - 1)).collect();
    let size: u64 = ranges.iter().map(|(low, high)| high - low + 1).sum();
    let i = i as u64;
    if i >= size {
        return None;
    }
    let (mut j, mut temp) = (0, 0);
    while temp + ranges[j].1 - ranges[j].0 < i {
        temp += ranges[j].1 - ranges[j].0 + 1;
        j += 1;
    }
    Some((i - temp + ranges[j].0) as u32)
}

/// Numerical value of a FEC (RFC 8660 2.5.1): type, address family, prefix length, prefix, instance, topology and
/// algorithm.
pub fn prefix_value(net: &NetAddr, algorithm: u8) -> Vec<u8> {
    let (family, address) = match net {
        NetAddr::Ip4 { prefix, .. } => (100, (prefix.0 as u128) << 96),
        NetAddr::Ip6 { prefix, .. } => (110, prefix.to_u128()),
        _ => panic!("{net}"),
    };
    let mut v = vec![120, family, net.pxlen()];
    v.extend(address.to_be_bytes());
    v.extend([0, 1, 0, 0, 0, algorithm]);
    v
}
/// The same for one or several links to a neighbor.
pub fn adjacency_value(links: &[(u32, IpAddr)]) -> Vec<u8> {
    let address = |a: &IpAddr| ((a.to_ip4().0 as u128) << 96).to_be_bytes();
    let mut addresses: Vec<_> = links.iter().map(|(_, a)| address(a)).collect();
    let mut ifaces: Vec<_> = links.iter().map(|(i, _)| i.to_be_bytes()).collect();
    addresses.sort();
    ifaces.sort();
    let mut v = if links.len() == 1 { vec![130, 100] } else { vec![140, 100, links.len() as u8] };
    v.extend(addresses.concat());
    v.extend(ifaces.concat());
    v
}

impl Situation {
    /// Is it on this router?
    fn is_ours(&self, net: &NetAddr) -> bool {
        self.routes.get(net) == Some(&Route::Local)
    }
    /// SIDs which routers announce rightly.
    fn sids(&self) -> Vec<Sid> {
        let mut all = vec![];
        for (router, record) in &self.records {
            // RFC 5250 5
            if *router == self.options.router_id || !record.reachable {
                continue;
            }
            let preference = record.sr.as_ref().and_then(|sr| sr.server_preference).unwrap_or(128);
            for p in &record.prefixes {
                let server = p.flags.contains(PrefixFlags::MAPPED).then_some(preference);
                for s in &p.sids {
                    // RFC 8665 5: several SIDs for one prefix, topology and algorithm
                    let is_same = |q: &&LsPrefix| {
                        q.net == p.net && q.flags.contains(PrefixFlags::MAPPED) == server.is_some()
                    };
                    let same = record.prefixes.iter().filter(is_same).flat_map(|q| &q.sids);
                    let same = same.filter(|t| t.algorithm == s.algorithm && t.count == 1).count();
                    // RFC 8661 3.2.3 about the preference 0
                    let (1, 1, SidValue::Index(index)) = (s.count, same, s.sid) else { continue };
                    if server == Some(0) {
                        continue;
                    }
                    all.push(Sid {
                        router: *router,
                        net: p.net.clone(),
                        algorithm: s.algorithm,
                        index,
                        flags: s.flags,
                        server,
                    });
                }
            }
        }
        for p in self.options.prefixes.iter().filter(|p| self.is_ours(&p.net)) {
            let (router, index) = (self.options.router_id, p.index);
            let sid = Sid {
                router,
                net: p.net.clone(),
                algorithm: 0,
                index,
                flags: SidFlags::empty(),
                server: None,
            };
            all.push(sid);
        }
        all
    }
    /// One SID for each prefix and algorithm, and one of them for each index: all pairs are compared.
    pub fn winners(&self) -> Vec<Sid> {
        let all = self.sids();
        let is_better = |a: &Sid, b: &Sid| match (a.server, b.server) {
            // RFC 8661 3.2.1 and 3.2.3
            (None, Some(_)) => true,
            (Some(_), None) => false,
            (Some(p), Some(q)) if p != q => p > q,
            _ => a.router < b.router,
        };
        let is_same = |a: &Sid, b: &Sid| (&a.net, a.algorithm) == (&b.net, b.algorithm);
        let is_first = |a: &&Sid| !all.iter().any(|b| is_same(a, b) && is_better(b, a));
        let first: Vec<_> = all.iter().filter(is_first).cloned().collect();
        let value = |s: &Sid| prefix_value(&s.net, s.algorithm);
        let wins = |a: &&Sid| !first.iter().any(|b| a.index == b.index && value(b) < value(a));
        first.iter().filter(wins).cloned().collect()
    }

    /// Can we use the SID of a winner?
    pub fn has_label(&self, sid: &Sid) -> bool {
        sid.algorithm == 0 && label_of(&self.options.global, sid.index).is_some()
    }
    /// Label for a packet of the winner to a next hop, 3 for none, and whether it is that of LDP.
    fn label(&self, sid: &Sid, to: &RouteHop) -> Option<(u32, bool)> {
        let ldp = || self.ldp.get(&(sid.net.clone(), to.gateway)).map(|l| (*l, true));
        let Some(next) = self.neighbors.get(&(to.iface, to.gateway)) else { return ldp() };
        let sids = self.sids();
        let own = sids.iter().find(|s| {
            s.router == *next && s.net == sid.net && s.algorithm == sid.algorithm && s.server.is_none()
        });
        let null = if sid.net.prefix().is_ip4() { 0 } else { 2 };
        if let Some(own) = own {
            let has = |flag| own.flags.contains(flag);
            if !has(SidFlags::NO_PHP) {
                return Some((3, false));
            }
            if has(SidFlags::EXPLICIT_NULL) {
                return Some((null, false));
            }
        }
        let record = self.records.get(next).filter(|r| r.reachable);
        let route = self.routes.get(&sid.net);
        let owns = matches!(route, Some(Route::Via { origin: Some(id), .. }) if id == next);
        if own.is_none() && sid.server.is_some() && owns {
            return Some((3, false));
        }
        let sr = record.and_then(|r| r.sr.as_ref()).filter(|sr| sr.algorithms.contains(&0));
        sr.and_then(|sr| label_of(&sr.global, sid.index)).map(|l| (l, false)).or_else(ldp)
    }

    /// Entries for prefixes, and all paths.
    pub fn tables(&self) -> Tables {
        let mut t = Tables::default();
        for sid in self.winners().iter().filter(|s| s.algorithm == 0) {
            let Some(label) = label_of(&self.options.global, sid.index) else { continue };
            let (hops, metric) = match self.routes.get(&sid.net) {
                None => continue,
                Some(Route::Local) => {
                    t.entries.insert(label, Entry::Local);
                    continue;
                }
                Some(Route::Via { hops, metric, .. }) => (hops, *metric),
            };
            let list = |with_ldp: bool| -> Vec<Hop> {
                let usable = hops.iter().filter_map(|to| Some((*to, self.label(sid, to)?)));
                let usable = usable.filter(|(_, (_, is_ldp))| with_ldp || !is_ldp);
                usable.map(|(to, (l, _))| Hop { to, label: (l != 3).then_some(l) }).collect()
            };
            let (all, path) = (list(true), list(false));
            if !all.is_empty() {
                t.entries.insert(label, Entry::Forward(all));
            }
            if !path.is_empty() && sid.net == NetAddr::host(sid.net.prefix()) {
                t.paths.insert(sid.net.clone(), (metric, Some(label), path));
            }
        }
        t
    }

    /// Configured labels with the links which have them.
    pub fn configured(&self) -> BTreeMap<u32, Vec<(u32, IpAddr)>> {
        let mut result = BTreeMap::new();
        for label in self.labels.values() {
            let is_local = |b: LabelBlock| (b.start..b.start + b.length).contains(label);
            if !self.options.local.iter().any(is_local) {
                continue;
            }
            let wanted = self.neighbors.iter().filter(|((i, _), _)| self.labels.get(i) == Some(label));
            let mut routers = BTreeMap::<u32, Vec<_>>::new();
            wanted.for_each(|(at, router)| routers.entry(*router).or_default().push(*at));
            if let Some(links) = routers.into_values().min_by_key(|links| adjacency_value(links)) {
                result.insert(*label, links);
            }
        }
        result
    }

    /// Compare everything which the router has now with this.
    pub fn check(&self, lab: &Lab) {
        let mut expected = self.tables();
        let Some(announced) = &lab.tables.announced else { panic!("nothing is announced") };
        let given = |label: u32| {
            let links = announced.adjacencies.iter().filter(move |(_, sid)| sid.label == label);
            links.map(|(at, _)| (at.iface, at.address)).collect::<Vec<_>>()
        };
        let mut configured = self.configured();
        for (label, links) in &configured {
            assert_eq!(given(*label), *links, "label {label}");
        }
        for (at, sid) in &announced.adjacencies {
            assert_eq!(self.neighbors.get(&(at.iface, at.address)), Some(&sid.neighbor));
            let is_fixed = configured.contains_key(&sid.label);
            let links = configured.entry(sid.label).or_insert_with(|| vec![(at.iface, at.address)]);
            assert!(links.contains(&(at.iface, at.address)), "one dynamic label for two links");
            let mut flags = SidFlags::empty();
            flags.set(SidFlags::PERSISTENT, is_fixed);
            flags.set(SidFlags::GROUP, links.len() > 1);
            assert_eq!(sid.flags, flags);
        }
        assert_eq!(announced.adjacencies.len(), self.neighbors.len());
        for (label, links) in configured {
            let hops = links.iter().map(|(iface, gateway)| Hop {
                to: RouteHop { gateway: *gateway, iface: *iface, weight: 0, onlink: false },
                label: None,
            });
            expected.entries.insert(label, Entry::Forward(hops.collect()));
        }
        assert_eq!(lab.tables.entries, expected.entries);
        assert_eq!(lab.tables.paths, expected.paths);

        let Announcement { caps, prefixes, .. } = announced;
        let algorithms = [0].into_iter().collect();
        let options = &self.options;
        let expected = SrCaps {
            algorithms,
            global: options.global.clone(),
            local: options.local.clone(),
            max_depth: options.max_depth,
            server_preference: None,
        };
        assert_eq!(*caps, expected);
        let indexes = |p: &LsPrefix| (p.net.clone(), p.sids[0].sid);
        let ours = options.prefixes.iter().filter(|p| self.is_ours(&p.net));
        let expected = ours.map(|p| (p.net.clone(), SidValue::Index(p.index)));
        assert!(prefixes.iter().map(indexes).eq(expected));
    }
}
