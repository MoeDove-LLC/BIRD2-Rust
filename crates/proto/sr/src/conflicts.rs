//! Who gets a label when several claim it (RFC 8660 2.5).
//!
//! The answer is an order: that of the types here is the one of RFC 8660 2.5.1, and the smallest gets the
//! label. So it never matters who came first, and all routers with the same records decide in the same way.
//!
//! Before the order of the RFC comes the administrative distance. SIDs of prefixes all have the same one,
//! and labels of adjacencies cannot meet them, as [`crate::Options::check_label`] keeps configured ones out of
//! the global block. So prefixes are compared with prefixes, and adjacencies with adjacencies.

use crate::options::NextHop;
use bird_core::lib::{IpAddr, NetAddr};
use std::collections::BTreeSet;

/// A prefix together with an algorithm. IPv4 goes before IPv6, then the shorter prefix, the lower address and
/// the lower algorithm. The instance of the IGP and the topology, which stand before the algorithm in
/// the RFC, are the same for everything that one speaker hears.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct PrefixFec {
    is_ip6: bool,
    pxlen: u8,
    prefix: IpAddr,
    pub algorithm: u8,
}
impl PrefixFec {
    /// Lower than all others.
    const FIRST: PrefixFec = PrefixFec { is_ip6: false, pxlen: 0, prefix: IpAddr::NONE, algorithm: 0 };

    pub fn new(net: &NetAddr, algorithm: u8) -> PrefixFec {
        let prefix = net.prefix();
        PrefixFec { is_ip6: !prefix.is_ip4(), pxlen: net.pxlen(), prefix, algorithm }
    }
    pub fn net(&self) -> NetAddr {
        NetAddr::from_ipa(self.prefix, self.pxlen)
    }
    /// The only address of the prefix.
    pub fn host(&self) -> Option<IpAddr> {
        (self.pxlen == self.prefix.max_pxlen()).then_some(self.prefix)
    }
    pub fn is_ip6(&self) -> bool {
        self.is_ip6
    }
}

/// Adjacencies with one label: a single one goes before a set of parallel links, then comes the lower address
/// of the neighbor and the lower interface. In a set, the number of links is compared before.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum AdjacencyFec {
    One { next_hop: IpAddr, iface: u32 },
    Parallel { count: usize, next_hops: Vec<IpAddr>, ifaces: Vec<u32> },
}
impl AdjacencyFec {
    pub fn new(links: &[NextHop]) -> AdjacencyFec {
        if let [link] = links {
            return AdjacencyFec::One { next_hop: link.address, iface: link.iface };
        }
        let mut next_hops: Vec<_> = links.iter().map(|l| l.address).collect();
        let mut ifaces: Vec<_> = links.iter().map(|l| l.iface).collect();
        next_hops.sort_unstable();
        ifaces.sort_unstable();
        AdjacencyFec::Parallel { count: links.len(), next_hops, ifaces }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Claim {
    index: u32,
    fec: PrefixFec,
    /// Number of the class
    class: u32,
}

/// Which prefixes want which index. An index means the same label of a router for everybody, whatever its
/// blocks are, so collisions are those of indexes. One change costs the same however many claim one index.
#[derive(Default)]
pub struct Claims(BTreeSet<Claim>);
impl Claims {
    pub fn insert(&mut self, index: u32, fec: PrefixFec, class: u32) {
        self.0.insert(Claim { index, fec, class });
    }
    pub fn remove(&mut self, index: u32, fec: PrefixFec, class: u32) {
        self.0.remove(&Claim { index, fec, class });
    }
    /// All classes which want the index. The first one gets it.
    pub fn of(&self, index: u32) -> impl Iterator<Item = u32> + '_ {
        let first = Claim { index, fec: PrefixFec::FIRST, class: 0 };
        self.0.range(first..).take_while(move |c| c.index == index).map(|c| c.class)
    }
    pub fn owner(&self, index: u32) -> Option<u32> {
        self.of(index).next()
    }
    /// Indexes which several classes want, in ascending order.
    pub fn contested(&self) -> Vec<u32> {
        let mut last = None;
        let mut list: Vec<u32> = vec![];
        for c in &self.0 {
            if last.replace(c.index) == Some(c.index) && list.last() != Some(&c.index) {
                list.push(c.index);
            }
        }
        list
    }
}
