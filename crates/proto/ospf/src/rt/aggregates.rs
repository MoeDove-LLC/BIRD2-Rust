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
}
impl FibNode for Aggregate {
    fn addr(&self) -> &NetAddr {
        &self.net
    }
}
impl Aggregate {
    /// Is there any network inside?
    pub fn is_active(&self) -> bool {
        self.metric.is_some()
    }
    /// Metric to be announced to others.
    pub fn visible_metric(&self) -> Option<u32> {
        self.metric.filter(|_| !self.is_hidden)
    }
}

#[derive(Default)]
pub struct Aggregates(Fib<Aggregate>);

impl Aggregates {
    /// `add_area_nets`
    pub fn new(list: &[AreaNetConfig]) -> Aggregates {
        let mut fib = Fib::default();
        for cf in list {
            let new =
                || Aggregate { net: cf.prefix.clone(), is_hidden: cf.hidden, tag: cf.tag, metric: None };
            let slot = fib.get_or_insert(&cf.prefix, new);
            // The last of repeated ones is valid.
            if let Some(a) = fib.slot_mut(slot) {
                *a = new();
            }
        }
        Aggregates(fib)
    }
    /// In the order of configuration.
    pub fn iter(&self) -> impl Iterator<Item = &Aggregate> {
        self.0.iter()
    }
    pub fn find(&self, net: &NetAddr) -> Option<&Aggregate> {
        self.0.find(net)
    }
    /// The most specific aggregate with the network.
    pub fn route(&self, net: &NetAddr) -> Option<&Aggregate> {
        longest_match(&self.0, net, |_| true)
    }
    /// Forget all networks inside.
    pub fn reset(&mut self) {
        self.0.iter_mut().for_each(|a| a.metric = None);
    }
    /// Account a network. Unreachable ones are left out, and the metric is limited
    /// to stay reachable.
    pub fn include(&mut self, net: &NetAddr, metric: u32) {
        if metric & LSA_METRIC_MASK == LSINFINITY || metric & !(LSA_METRIC_MASK | LSA_EXT3_EBIT) != 0 {
            return;
        }
        let Some(found) = self.route(net).map(|a| a.net.clone()) else { return };
        if let Some(a) = self.0.find_mut(&found) {
            a.metric = a.metric.max(Some(metric));
        }
    }
}

/// The longest prefix with `net` among accepted nodes (`fib_route`).
pub fn longest_match<'a, T: FibNode>(
    fib: &'a Fib<T>,
    net: &NetAddr,
    accept: impl Fn(&T) -> bool,
) -> Option<&'a T> {
    if fib.is_empty() {
        return None;
    }
    let parent = |len| {
        let mut n = NetAddr::from_ipa(net.prefix(), len);
        n.normalize();
        n
    };
    (0..=net.pxlen()).rev().find_map(|len| fib.find(&parent(len)).filter(|n| accept(n)))
}
