//! Lists of segments for a path (RFC 8402 3, RFC 8660 2.10).

use crate::graph::{Graph, LinkIx, NodeIx};
use crate::path::{Hop, Path};
use crate::tree::{Avoid, Metric};
use bird_core::linkstate::{AdjSid, LsKey, LsNode, LsPrefix, PrefixFlags, SidFlags, SidValue};
use bird_core::prelude::{IpAddr, NetAddr};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Segment {
    /// The shortest way to a router, by the SID of its own address.
    Node(NodeIx),
    /// A link of the router where the segment before ends, to this router.
    Adjacency(LinkIx, NodeIx),
}

/// Prefixes with a SID which mean just this router.
pub(crate) fn node_prefixes(n: &LsNode) -> impl Iterator<Item = &LsPrefix> {
    let others = PrefixFlags::ANYCAST | PrefixFlags::MAPPED;
    let is_own = move |p: &&LsPrefix| {
        p.flags.contains(PrefixFlags::NODE)
            && !p.flags.intersects(others)
            && p.net == NetAddr::host(p.net.prefix())
    };
    n.prefixes.iter().filter(is_own)
}

impl Graph {
    /// Address of a router and the index of its SID for shortest paths.
    pub fn node_sid(&self, n: NodeIx) -> Option<(IpAddr, u32)> {
        node_prefixes(self.record(n)?).find_map(|p| {
            let index = p.sids.iter().find_map(|s| match s.sid {
                SidValue::Index(i) if s.algorithm == 0 => Some(i),
                _ => None,
            });
            Some((p.net.prefix(), index?))
        })
    }
    /// SID of just this link to the given router. One without a repair path is preferred, as others
    /// may lead packets elsewhere after a failure.
    pub fn adjacency_sid(&self, l: LinkIx, to: NodeIx) -> Option<&AdjSid> {
        let Some(LsKey::Router(neighbor)) = self.key(to) else { return None };
        let sids = self.link(l)?.sids.iter();
        let ours = sids.filter(|s| s.neighbor == neighbor && !s.flags.contains(SidFlags::GROUP));
        ours.min_by_key(|s| s.flags.contains(SidFlags::PROTECTED))
    }

    /// The shortest list of segments by which packets follow just this path, if `max` of them are
    /// enough.
    ///
    /// The segment of a router can be used when the path is the only shortest one to it. This holds
    /// for each part of such a path, so the farthest possible end of a segment is always the best
    /// one.
    pub fn segments(&self, p: &Path, max: usize) -> Option<Vec<Segment>> {
        let hops: Vec<_> = self.hops(p).collect();
        let (mut list, mut done) = (vec![], 0);
        while done < hops.len() && list.len() < max {
            let rest = &hops[done..];
            let (segment, count) = self.node_segment(p, rest, done > 0).or_else(|| {
                self.adjacency_sid(rest[0].link, rest[0].router)?;
                Some((Segment::Adjacency(rest[0].link, rest[0].router), 1))
            })?;
            list.push(segment);
            done += count;
        }
        (done == hops.len()).then_some(list)
    }
    /// Segment of the farthest possible router of a path, and the number of hops to it.
    /// `is_inside`: the first router gets the label from another one.
    fn node_segment(&self, p: &Path, rest: &[Hop], is_inside: bool) -> Option<(Segment, usize)> {
        let first = rest[0].link.from;
        let tree = self.tree(first, Metric::Igp, &Avoid::default());
        let links = p.links.iter().skip_while(|l| l.from != first);
        let is_only_way = |l: &&LinkIx| self.end(**l).is_some_and(|n| tree.links(n).eq([**l]));
        let ends = links.take_while(is_only_way).filter_map(|l| self.end(*l));
        let count = ends.filter(|n| self.is_router(*n)).count();
        // Everybody on the way has to know the label.
        let on_way = |count: usize| {
            let begin = is_inside.then_some(first);
            begin.into_iter().chain(rest[..count].iter().map(|h| h.router))
        };
        let can_end = |count: &usize| {
            let index = self.node_sid(rest[*count - 1].router).map(|s| s.1);
            index.is_some_and(|i| on_way(*count).all(|n| self.knows_label(n, i)))
        };
        let count = (1..=count).rev().find(can_end)?;
        Some((Segment::Node(rest[count - 1].router), count))
    }
    /// Does the router forward packets by shortest paths to the SID with this index?
    fn knows_label(&self, n: NodeIx, index: u32) -> bool {
        let sr = self.record(n).and_then(|r| r.sr.as_ref());
        sr.is_some_and(|s| s.algorithms.contains(&0) && s.global.label(index).is_some())
    }
}
