//! Records received during a synchronisation. They wait for its end, because a part of them can
//! make a route invalid: the record which covers it is known, and the one which allows it is not yet
//! (draft-ietf-sidrops-8210bis 11).

use bird_lib::{Ip4, Ip6, NetAddr};
use std::collections::VecDeque;

/// Records take at most so many octets, enough for two million of them. When there are more, they
/// are used at once, so limits of the channel protect the memory.
const MAX_SIZE: usize = 32 << 20;

/// Address of either family
pub trait Address: Copy + Ord {
    fn is_in(self, prefix: Self, len: u8) -> bool;
}
impl Address for Ip4 {
    fn is_in(self, prefix: Ip4, len: u8) -> bool {
        self.in_net(prefix, len)
    }
}
impl Address for Ip6 {
    fn is_in(self, prefix: Ip6, len: u8) -> bool {
        self.in_net(prefix, len)
    }
}

/// ROA in as little memory as possible
#[derive(Clone, Copy)]
pub struct Roa<A> {
    prefix: A,
    asn: u32,
    pxlen: u8,
    max_pxlen: u8,
    is_announced: bool,
}
impl<A: Address> Roa<A> {
    /// Everything except for the last field. A network is less than those inside of it.
    fn key(&self) -> (A, u64) {
        let lengths = u16::from_be_bytes([self.pxlen, self.max_pxlen]);
        (self.prefix, u64::from(lengths) << 32 | u64::from(self.asn))
    }
}
impl From<Roa<Ip4>> for NetAddr {
    fn from(r: Roa<Ip4>) -> NetAddr {
        NetAddr::Roa4 { prefix: r.prefix, pxlen: r.pxlen, max_pxlen: r.max_pxlen, asn: r.asn }
    }
}
impl From<Roa<Ip6>> for NetAddr {
    fn from(r: Roa<Ip6>) -> NetAddr {
        NetAddr::Roa6 { prefix: r.prefix, pxlen: r.pxlen, max_pxlen: r.max_pxlen, asn: r.asn }
    }
}

/// Records with the same contents
fn groups<A: Address>(list: &[Roa<A>]) -> impl Iterator<Item = &[Roa<A>]> {
    list.chunk_by(|a, b| a.key() == b.key())
}
fn described<A: Address>(group: &[Roa<A>]) -> Option<(NetAddr, impl Iterator<Item = bool> + '_)>
where
    NetAddr: From<Roa<A>>,
{
    Some(((*group.first()?).into(), group.iter().map(|r| r.is_announced)))
}

/// ROAs of one address family
pub struct Queue<A> {
    list: Vec<Roa<A>>,
    /// Number of those which were taken already
    taken: usize,
    /// The last network which was not inside of another one
    outer: Option<(A, u8)>,
}
impl<A> Default for Queue<A> {
    fn default() -> Queue<A> {
        Queue { list: vec![], taken: 0, outer: None }
    }
}
impl<A: Address> Queue<A>
where
    NetAddr: From<Roa<A>>,
{
    /// Networks inside of another one follow it.
    fn sort(&mut self) {
        // Records with the same contents stay in the order in which they came.
        self.list.sort_by_key(Roa::key);
    }
    /// Is the network of the next record inside of one taken before? Both may decide about the
    /// same route.
    pub fn is_joined(&self) -> bool {
        let next = self.list.get(self.taken);
        next.zip(self.outer).is_some_and(|(r, (prefix, len))| r.prefix.is_in(prefix, len))
    }
    /// The next record, with all of the same contents: is each of them an announcement?
    pub fn take(&mut self) -> Option<(NetAddr, impl Iterator<Item = bool> + '_)> {
        if !self.is_joined() {
            self.outer = self.list.get(self.taken).map(|r| (r.prefix, r.pxlen));
        }
        let start = self.taken;
        self.taken += groups(&self.list[start..]).next()?.len();
        described(&self.list[start..self.taken])
    }
    /// The same for all records, which stay here.
    pub fn iter(&self) -> impl Iterator<Item = (NetAddr, impl Iterator<Item = bool> + '_)> {
        groups(&self.list).filter_map(described)
    }
}

/// Customer and providers of an ASPA record as in its PDU, without providers for a withdrawal
pub type Aspa = (u32, Box<[u8]>);

#[derive(Default)]
pub struct Records {
    pub roa4: Queue<Ip4>,
    pub roa6: Queue<Ip6>,
    pub aspa: VecDeque<Aspa>,
    size: usize,
}

impl Records {
    pub fn add_roa(&mut self, net: &NetAddr, is_announced: bool) {
        match *net {
            NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn } => {
                self.size += size_of::<Roa<Ip4>>();
                self.roa4.list.push(Roa { prefix, asn, pxlen, max_pxlen, is_announced });
            }
            NetAddr::Roa6 { prefix, pxlen, max_pxlen, asn } => {
                self.size += size_of::<Roa<Ip6>>();
                self.roa6.list.push(Roa { prefix, asn, pxlen, max_pxlen, is_announced });
            }
            _ => {}
        }
    }
    pub fn add_aspa(&mut self, customer: u32, providers: &[u8]) {
        self.size += size_of::<Aspa>() + providers.len();
        self.aspa.push_back((customer, providers.into()));
    }
    pub fn is_full(&self) -> bool {
        self.size >= MAX_SIZE
    }
    /// Prepare the records to be taken.
    pub fn sort(&mut self) {
        self.roa4.sort();
        self.roa6.sort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_of_records() {
        assert_eq!((size_of::<Roa<Ip4>>(), size_of::<Roa<Ip6>>()), (12, 24));
    }

    #[test]
    fn order() {
        let mut r = Records::default();
        let roa = |a: [u8; 4], pxlen, max_pxlen, asn| NetAddr::Roa4 {
            prefix: Ip4(u32::from_be_bytes(a)),
            pxlen,
            max_pxlen,
            asn,
        };
        let nets = [
            roa([10, 1, 0, 0], 16, 16, 2),
            roa([10, 0, 0, 0], 8, 24, 1),
            roa([9, 0, 0, 0], 8, 8, 1),
            roa([10, 0, 0, 0], 16, 16, 1),
            roa([10, 0, 0, 0], 8, 8, 1),
        ];
        nets.iter().for_each(|n| r.add_roa(n, true));
        r.add_roa(&nets[1], false);
        r.add_roa(&nets[1], true);
        r.sort();
        let mut next = || {
            let is_joined = r.roa4.is_joined();
            r.roa4.take().map(|(net, same)| (net, is_joined, same.collect::<Vec<_>>()))
        };
        let expected = [(2, false), (4, false), (1, true), (3, true), (0, true)];
        for (i, is_joined) in expected {
            let same = if i == 1 { vec![true, false, true] } else { vec![true] };
            assert_eq!(next(), Some((nets[i].clone(), is_joined, same)));
        }
        assert!(next().is_none());
    }
}
