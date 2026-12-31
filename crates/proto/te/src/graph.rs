//! Graph of an area, made of the records of its routers and networks.
//!
//! A link can be used when both ends are reachable and the other end has a link back, as the IGP
//! requires it too (RFC 2328 16.1). Of several links between two routers, those which belong
//! together are found by addresses.

use crate::segments::node_prefixes;
use bird_core::linkstate::{Groups, LsChanges, LsKey, LsLink, LsNode, LsTopology, TeAttrs};
use bird_core::prelude::{Ip4, IpAddr};
use hashbrown::HashMap;
use smallvec::SmallVec;
use std::cmp::Ordering;
use std::rc::Rc;

/// Place of a router or network in the graph. It is valid until [`Graph::update`] returns
/// [`Effect::Topology`], and so are numbers of links and everything computed.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct NodeIx(pub(crate) u32);

/// One direction of a link.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct LinkIx {
    /// The beginning of the link.
    pub from: NodeIx,
    pub(crate) place: u32,
}

/// What a change of the database means.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Effect {
    Nothing,
    /// Shortest paths by the metric of the IGP are the same, but attributes of links for traffic
    /// engineering or segments have changed.
    Values,
    Topology,
}

/// Cost of a link which cannot be used.
pub(crate) const NO_COST: u32 = u32::MAX;
const NO_TWIN: u32 = u32::MAX;

/// A link as it is needed by calculations. Its place is that in the record.
#[derive(Clone, Copy)]
pub(crate) struct Edge {
    pub to: NodeIx,
    /// Place of the other direction among links of `to`.
    twin: u32,
    /// By [`crate::Metric`].
    pub costs: [u32; 3],
}

/// Copy of attributes which decide whether a link may be used. Records are all over the memory, so
/// a search would wait for them most of the time.
#[derive(Default)]
pub(crate) struct Offer {
    /// `None` when the link is not announced for traffic engineering.
    pub unreserved: Option<[f32; 8]>,
    pub groups: Groups,
    pub srlg: SmallVec<[u32; 4]>,
}

pub(crate) struct Node {
    key: LsKey,
    /// A router without a record is known just by links to it.
    record: Option<Rc<LsNode>>,
    pub out: Vec<Edge>,
    /// For each of `out`
    pub offers: Vec<Offer>,
    /// Links which end here.
    pub inc: Vec<LinkIx>,
}

#[derive(Default)]
pub struct Graph {
    pub(crate) nodes: Vec<Node>,
    index: HashMap<LsKey, NodeIx>,
    free: Vec<NodeIx>,
}

impl Graph {
    pub fn new(t: &LsTopology) -> Graph {
        let mut graph = Graph::default();
        t.nodes().for_each(|n| {
            graph.set(n.key, Some(n));
        });
        graph
    }
    /// Take over changes of the database, given by the result of `Core::ls_area`: the graph of an
    /// area which is gone is empty.
    pub fn update(&mut self, area: Option<&LsTopology>, changes: &LsChanges) -> Effect {
        let record = |key| area.and_then(|a| a.node(key));
        changes.nodes.iter().map(|k| self.set(*k, record(*k))).max().unwrap_or(Effect::Nothing)
    }

    pub fn find(&self, key: LsKey) -> Option<NodeIx> {
        self.index.get(&key).copied()
    }
    /// The router with an address: that which does not depend on interfaces, its router ID, the
    /// address of a prefix with a SID or of a link, in this order. Routers which can be reached
    /// go first, as one with a new router ID leaves its old records behind.
    pub fn find_router(&self, a: IpAddr) -> Option<NodeIx> {
        let rank = |n: &LsNode| match n.key {
            LsKey::Router(_) if n.te_addr == a => Some(0),
            LsKey::Router(id) if IpAddr::from(Ip4(id)) == a => Some(1),
            LsKey::Router(_) if node_prefixes(n).any(|p| p.net.prefix() == a) => Some(2),
            LsKey::Router(_) if n.links.iter().any(|l| l.local == a) => Some(3),
            _ => None,
        };
        let records = self.nodes.iter().filter_map(|n| n.record.as_ref()).filter(|_| a != IpAddr::NONE);
        let (.., key) = records.filter_map(|n| Some((!n.reachable, rank(n)?, n.key))).min()?;
        self.find(key)
    }
    pub fn key(&self, n: NodeIx) -> Option<LsKey> {
        Some(self.node(n)?.key)
    }
    pub fn record(&self, n: NodeIx) -> Option<&Rc<LsNode>> {
        self.node(n)?.record.as_ref()
    }
    pub fn link(&self, l: LinkIx) -> Option<&LsLink> {
        self.record(l.from)?.links.get(l.place as usize)
    }
    /// Where the link ends.
    pub fn end(&self, l: LinkIx) -> Option<NodeIx> {
        Some(self.edge(l)?.to)
    }
    /// The other direction of the same link.
    pub fn twin(&self, l: LinkIx) -> Option<LinkIx> {
        let e = self.edge(l)?;
        (e.twin != NO_TWIN).then_some(LinkIx { from: e.to, place: e.twin })
    }
    /// All links between usable ends which begin in the node.
    pub fn links(&self, n: NodeIx) -> impl Iterator<Item = LinkIx> + '_ {
        let edges = self.node(n).map_or(&[][..], |n| &n.out);
        let usable = edges.iter().enumerate().filter(|(_, e)| e.is_usable());
        usable.map(move |(i, _)| LinkIx { from: n, place: i as u32 })
    }

    pub(crate) fn node(&self, n: NodeIx) -> Option<&Node> {
        self.nodes.get(n.0 as usize)
    }
    pub(crate) fn edge(&self, l: LinkIx) -> Option<&Edge> {
        self.node(l.from)?.out.get(l.place as usize)
    }
    pub(crate) fn offer(&self, l: LinkIx) -> Option<&Offer> {
        self.node(l.from)?.offers.get(l.place as usize)
    }
    fn at(&mut self, n: NodeIx) -> &mut Node {
        &mut self.nodes[n.0 as usize]
    }
}

impl Node {
    pub fn is_router(&self) -> bool {
        matches!(self.key, LsKey::Router(_))
    }
    fn is_reachable(&self) -> bool {
        self.record.as_ref().is_some_and(|r| r.reachable)
    }
    /// Costs of a link by all metrics. The way from a network to its routers costs nothing.
    fn costs(&self, l: &LsLink) -> [u32; 3] {
        if !self.is_router() {
            return [0; 3];
        }
        // Every way round costs something, so equal paths never go round in circles. The highest
        // metric means that the link is the last choice.
        let cost = |metric: u32| metric.clamp(1, NO_COST - 1);
        let te = l.te.as_deref();
        let te_metric = te.and_then(|t| t.metric).unwrap_or(l.metric);
        [cost(l.metric), cost(te_metric), te.and_then(|t| t.delay).map_or(NO_COST, cost)]
    }
}

impl Offer {
    fn new(l: &LsLink) -> Offer {
        let of = |te: &TeAttrs| Offer {
            unreserved: Some(te.bandwidth.unreserved),
            groups: te.groups.clone(),
            srlg: te.srlg.iter().copied().collect(),
        };
        l.te.as_deref().map(of).unwrap_or_default()
    }
}

impl Edge {
    fn is_usable(&self) -> bool {
        self.costs[0] != NO_COST
    }
}

// Changes

impl Graph {
    /// Replace or remove the record of a node.
    fn set(&mut self, key: LsKey, new: Option<&Rc<LsNode>>) -> Effect {
        let old = self.find(key).and_then(|n| self.record(n));
        match (old, new) {
            (None, None) => Effect::Nothing,
            (Some(old), Some(new)) if old == new => Effect::Nothing,
            (Some(old), Some(new)) if has_same_topology(old, new) => {
                self.replace_values(key, new);
                Effect::Values
            }
            _ => {
                self.replace_links(key, new);
                Effect::Topology
            }
        }
    }
    fn replace_values(&mut self, key: LsKey, new: &Rc<LsNode>) {
        let Some(n) = self.find(key) else { return };
        let node = self.at(n);
        node.record = Some(new.clone());
        let mut out = std::mem::take(&mut node.out);
        for (e, l) in out.iter_mut().zip(&new.links).filter(|(e, _)| e.is_usable()) {
            e.costs = node.costs(l);
        }
        node.out = out;
        node.offers = new.links.iter().map(Offer::new).collect();
    }
    fn replace_links(&mut self, key: LsKey, new: Option<&Rc<LsNode>>) {
        let n = self.find_or_add(key);
        let old = std::mem::take(&mut self.at(n).out);
        let mut near: Vec<_> = old.iter().map(|e| e.to).collect();
        near.sort_unstable();
        near.dedup();
        near.iter().for_each(|x| self.at(*x).inc.retain(|l| l.from != n));

        self.at(n).record = new.cloned();
        self.at(n).offers = new.iter().flat_map(|r| &r.links).map(Offer::new).collect();
        for (place, l) in new.iter().flat_map(|r| &r.links).enumerate() {
            let to = self.find_or_add(l.to);
            self.at(to).inc.push(LinkIx { from: n, place: place as u32 });
            self.at(n).out.push(Edge { to, twin: NO_TWIN, costs: [NO_COST; 3] });
            near.push(to);
        }
        // Links from other nodes are not affected: without a link back they cannot be used.
        near.sort_unstable();
        near.dedup();
        self.connect(n, &near);
        near.iter().chain([&n]).for_each(|x| self.drop_unknown(*x));
    }
    fn find_or_add(&mut self, key: LsKey) -> NodeIx {
        if let Some(n) = self.find(key) {
            return n;
        }
        let node = Node { key, record: None, out: vec![], offers: vec![], inc: vec![] };
        let n = match self.free.pop() {
            Some(n) => {
                *self.at(n) = node;
                n
            }
            None => {
                self.nodes.push(node);
                NodeIx(self.nodes.len() as u32 - 1)
            }
        };
        self.index.insert(key, n);
        n
    }
    /// Forget a node which has no record and to which no link leads.
    fn drop_unknown(&mut self, n: NodeIx) {
        let node = self.at(n);
        if node.record.is_none() && node.inc.is_empty() {
            let key = node.key;
            if self.index.remove(&key).is_some() {
                self.free.push(n);
            }
        }
    }

    /// Find out which links between a node and its neighbors can be used, in both directions.
    fn connect(&mut self, n: NodeIx, near: &[NodeIx]) {
        let out = self.at(n).out.iter().enumerate();
        let mut ours: Vec<_> = out.map(|(i, e)| (e.to, LinkIx { from: n, place: i as u32 })).collect();
        let mut theirs: Vec<_> = self.at(n).inc.iter().map(|l| (l.from, *l)).collect();
        ours.sort_unstable();
        theirs.sort_unstable();
        for x in near {
            let of = |list: &[(NodeIx, LinkIx)]| -> Vec<LinkIx> {
                let (first, end) = (list.partition_point(|l| l.0 < *x), list.partition_point(|l| l.0 <= *x));
                list[first..end].iter().map(|l| l.1).collect()
            };
            let (ours, theirs) = (of(&ours), of(&theirs));
            let [a, b] = [n, *x].map(|n| &self.nodes[n.0 as usize]);
            let is_first = a.key < b.key;
            // Networks have links just to routers. Anything else would be a mistake, as a way
            // round could cost nothing.
            let is_usable = n != *x
                && a.is_reachable()
                && b.is_reachable()
                && (a.is_router() || b.is_router())
                && !ours.is_empty()
                && !theirs.is_empty();
            for l in ours.iter().chain(&theirs) {
                let node = &self.nodes[l.from.0 as usize];
                let costs = self.link(*l).filter(|_| is_usable).map(|l| node.costs(l));
                let e = &mut self.at(l.from).out[l.place as usize];
                (e.costs, e.twin) = (costs.unwrap_or([NO_COST; 3]), NO_TWIN);
            }
            // The result must be the same, whoever of them has changed last.
            if is_usable && is_first {
                self.join(ours, theirs);
            } else if is_usable {
                self.join(theirs, ours);
            }
        }
    }
    /// Find directions of the same links between two nodes. There may be thousands of links in
    /// LSAs of somebody evil, so not all pairs of them are compared.
    fn join(&mut self, mut ours: Vec<LinkIx>, mut theirs: Vec<LinkIx>) {
        // Those which agree about both ends, then those of which one side knows both.
        let ends = |l: &LsLink| Some((l.local, l.remote, l.local_id, l.remote_id));
        let opposite = |l: &LsLink| Some((l.remote, l.local, l.remote_id, l.local_id));
        let known = |a: IpAddr| (a != IpAddr::NONE).then_some(a);
        self.join_equal(&mut ours, &mut theirs, ends, opposite);
        self.join_equal(&mut ours, &mut theirs, |l| known(l.remote), |l| known(l.local));
        self.join_equal(&mut ours, &mut theirs, |l| known(l.local), |l| known(l.remote));
        // Where nobody knows the other end, addresses have the same order at both of them, as each
        // link has a network of its own.
        for list in [&mut ours, &mut theirs] {
            let end = |l: &LinkIx| self.link(*l).map(|l| (l.remote, l.remote_id, l.local, l.local_id));
            list.retain(|l| end(l).is_some_and(|e| (e.0, e.1) == (IpAddr::NONE, 0)));
            list.sort_by_key(end);
        }
        ours.into_iter().zip(theirs).for_each(|(a, b)| self.set_twins(a, b));
    }
    /// Join links with equal names and remove them from both lists.
    fn join_equal<N: Ord>(
        &mut self,
        ours: &mut Vec<LinkIx>,
        theirs: &mut Vec<LinkIx>,
        our_name: impl Fn(&LsLink) -> Option<N>,
        their_name: impl Fn(&LsLink) -> Option<N>,
    ) {
        if ours.is_empty() || theirs.is_empty() {
            return;
        }
        let our_name = |g: &Graph, l: LinkIx| g.link(l).and_then(&our_name);
        let their_name = |g: &Graph, l: LinkIx| g.link(l).and_then(&their_name);
        ours.sort_by_key(|l| our_name(self, *l));
        theirs.sort_by_key(|l| their_name(self, *l));
        let (mut i, mut k, mut pairs) = (0, 0, vec![]);
        while let (Some(a), Some(b)) = (ours.get(i), theirs.get(k)) {
            let (x, y) = (our_name(self, *a), their_name(self, *b));
            match x.cmp(&y) {
                Ordering::Equal if x.is_some() => {
                    pairs.push((*a, *b));
                    (i, k) = (i + 1, k + 1);
                }
                Ordering::Greater => k += 1,
                _ => i += 1,
            }
        }
        pairs.iter().for_each(|(a, b)| self.set_twins(*a, *b));
        ours.retain(|l| self.twin(*l).is_none());
        theirs.retain(|l| self.twin(*l).is_none());
    }
    fn set_twins(&mut self, a: LinkIx, b: LinkIx) {
        for (l, twin) in [(a, b), (b, a)] {
            self.at(l.from).out[l.place as usize].twin = twin.place;
        }
    }
}

/// Do two records of a node differ at most in attributes which do not concern the IGP?
fn has_same_topology(a: &LsNode, b: &LsNode) -> bool {
    let of = |l: &LsLink| (l.to, l.metric, l.local, l.remote, l.local_id, l.remote_id);
    a.reachable == b.reachable && a.links.iter().map(of).eq(b.links.iter().map(of))
}
