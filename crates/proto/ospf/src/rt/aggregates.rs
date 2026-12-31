//! Networks aggregated on the border of an area, options `networks` and
//! `external` (`struct area_net`).

use crate::config::AreaNetConfig;
use crate::lsa::{LSA_EXT3_EBIT, LSA_METRIC_MASK, LSINFINITY};
use crate::*;
use bird_core::fib::{Fib, FibNode};

#[derive(Clone, Debug)]
pub struct Aggregate {
    pub net: NetAddr,
    pub is_hidden: bool,
    pub tag: u32,
    /// Metric, that of the worst network inside. `None` when there is no network.
    /// External metrics of type 2 have `LSA_EXT3_EBIT`.
    metric: Option<u32>,
    /// There is also some network inside which is not the same.
    pub has_parts: bool,
    /// An intra-area route with usable next hops, including in a more specific range.
    pub(super) has_path: bool,
}
impl FibNode for Aggregate {
    fn addr(&self) -> &NetAddr {
        &self.net
    }
}
impl Aggregate {
    /// Does this range have a network in its own summary group?
    pub fn is_active(&self) -> bool {
        self.metric.is_some()
    }
    /// Metric to be announced to others.
    pub fn visible_metric(&self) -> Option<u32> {
        self.metric.filter(|_| !self.is_hidden)
    }
}

#[derive(Default)]
pub struct Aggregates {
    nets: Fib<Aggregate>,
    lengths: Vec<u8>,
}

impl Aggregates {
    /// `add_area_nets`
    pub fn new(list: &[AreaNetConfig]) -> Aggregates {
        let mut fib = Fib::default();
        for cf in list {
            let new = || Aggregate {
                net: cf.prefix.clone(),
                is_hidden: cf.hidden,
                tag: cf.tag,
                metric: None,
                has_parts: false,
                has_path: false,
            };
            let slot = fib.get_or_insert(&cf.prefix, new);
            // The last of repeated ones is valid.
            if let Some(a) = fib.slot_mut(slot) {
                *a = new();
            }
        }
        Aggregates { lengths: prefix_lengths(list.iter().map(|cf| &cf.prefix)), nets: fib }
    }
    /// In the order of configuration.
    pub fn iter(&self) -> impl Iterator<Item = &Aggregate> {
        self.nets.iter()
    }
    pub fn find(&self, net: &NetAddr) -> Option<&Aggregate> {
        self.nets.find(net)
    }
    /// The most specific aggregate with the network.
    pub fn route(&self, net: &NetAddr) -> Option<&Aggregate> {
        longest_match(&self.nets, &self.lengths, net, |_| true)
    }
    /// Forget all networks inside.
    pub fn reset(&mut self) {
        for a in self.nets.iter_mut() {
            a.metric = None;
            a.has_parts = false;
            a.has_path = false;
        }
    }
    /// Account a network in the summary group. Only an intra-area path
    /// with a usable next hop also activates local area protection.
    pub fn include(&mut self, net: &NetAddr, metric: u32, intra_path: bool) {
        if metric & LSA_METRIC_MASK == LSINFINITY || metric & !(LSA_METRIC_MASK | LSA_EXT3_EBIT) != 0 {
            return;
        }
        // Only the most specific range summarizes a network. Each enclosing
        // area range needs local protection, even if hidden or not advertised.
        let mut first = true;
        for parent in covering_prefixes(&self.lengths, net) {
            let Some(a) = self.nets.find_mut(&parent) else { continue };
            if first {
                a.metric = a.metric.max(Some(metric));
                a.has_parts |= *net != parent;
                first = false;
            }
            if !intra_path || a.has_path {
                break;
            }
            a.has_path = true;
        }
    }
}

/// Lengths of networks without repetition, the longest one first.
pub fn prefix_lengths<'a>(nets: impl Iterator<Item = &'a NetAddr>) -> Vec<u8> {
    let mut lengths = [false; 129];
    nets.for_each(|n| lengths[n.pxlen() as usize] = true);
    (0..129).rev().filter(|len| lengths[*len as usize]).collect()
}
/// The longest prefix with `net` among accepted nodes, whose lengths are given (`fib_route`).
pub fn longest_match<'a, T: FibNode>(
    fib: &'a Fib<T>,
    lengths: &[u8],
    net: &NetAddr,
    accept: impl Fn(&T) -> bool,
) -> Option<&'a T> {
    covering_prefixes(lengths, net).find_map(|n| fib.find(&n).filter(|n| accept(n)))
}

fn covering_prefixes<'a>(lengths: &'a [u8], net: &'a NetAddr) -> impl Iterator<Item = NetAddr> + 'a {
    let parent = |len| {
        let mut n = NetAddr::from_ipa(net.prefix(), len);
        n.normalize();
        n
    };
    lengths.iter().copied().filter(|len| *len <= net.pxlen()).map(parent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testnet::net;

    #[test]
    fn most_specific_aggregates() {
        let nets = ["10.0.0.0/8", "10.1.0.0/16", "10.1.2.0/24", "10.1.2.0/24", "10.1.2.3/32", "20.0.0.0/7", "30.0.0.0/8"];
        let cf = |s: &&str| AreaNetConfig { prefix: net(s), hidden: false, tag: 0 };
        let find = |nets: &[&str], s: &str| {
            let list = Aggregates::new(&nets.iter().map(cf).collect::<Vec<_>>());
            list.route(&net(s)).map_or("none".into(), |a| a.net.to_string())
        };
        for (s, expected) in [
            ("10.1.2.3/32", "10.1.2.3/32"),
            ("10.1.2.4/32", "10.1.2.0/24"),
            ("10.1.2.0/24", "10.1.2.0/24"),
            ("10.1.2.0/23", "10.1.0.0/16"),
            ("10.2.0.0/16", "10.0.0.0/8"),
            ("21.1.0.0/16", "20.0.0.0/7"),
            ("0.0.0.0/0", "none"),
            ("40.0.0.0/8", "none"),
        ] {
            assert_eq!(find(&nets, s), expected, "{s}");
        }
        assert_eq!(find(&[&nets[..], &["0.0.0.0/0"]].concat(), "40.0.0.0/8"), "0.0.0.0/0");
        assert_eq!(find(&[], "10.0.0.0/8"), "none");
    }
}
