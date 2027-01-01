//! Lookups which do not modify the table: longest match, origin validation and
//! validation of AS paths.

use super::{Aspa, Net, Roa, Rte, RteFlags, Table};
use crate::aspath;
use crate::attrs::EA_ASPA_PROVIDERS;
use bird_lib::{Ip4, Ip6, NetAddr, NetType};

/// The part of a network which is a prefix, as stored in tries; the destination
/// for source-specific networks.
pub(super) fn ip_part(n: &NetAddr) -> Option<NetAddr> {
    Some(match n {
        NetAddr::Ip4 { prefix, pxlen }
        | NetAddr::Vpn4 { prefix, pxlen, .. }
        | NetAddr::Roa4 { prefix, pxlen, .. } => NetAddr::ip4(*prefix, *pxlen),
        NetAddr::Ip6 { prefix, pxlen } | NetAddr::Roa6 { prefix, pxlen, .. } => NetAddr::ip6(*prefix, *pxlen),
        NetAddr::Vpn6(n) => NetAddr::ip6(n.prefix, n.pxlen),
        NetAddr::Ip6Sadr(n) => NetAddr::ip6(n.dst, n.dst_len),
        _ => return None,
    })
}

/// IP network containing `n` with a shorter prefix.
fn shorten(n: &NetAddr, len: u8) -> NetAddr {
    match *n {
        NetAddr::Ip4 { prefix, .. } => NetAddr::ip4(prefix.and(Ip4::mkmask(len)), len),
        NetAddr::Ip6 { prefix, .. } => NetAddr::ip6(prefix.and(Ip6::mkmask(len)), len),
        _ => n.clone(),
    }
}

impl Net {
    /// Stale routes still authorize during a refresh. Once it ends, a discarded
    /// route may remain first until pruning, ahead of another source for this key.
    fn authorizations(&self) -> impl Iterator<Item = &Rte> {
        self.valid().filter(|r| !r.flags.contains(RteFlags::DISCARD))
    }
}

impl Table {
    /// `net_find_valid`
    pub fn find_valid(&self, n: &NetAddr) -> Option<&Net> {
        self.fib.find(n).filter(|n| n.best().is_some())
    }

    /// First result of `f` for prefixes containing the network, from the longest
    /// one.
    fn find_covering<R>(&self, n: &NetAddr, mut f: impl FnMut(NetAddr) -> Option<R>) -> Option<R> {
        let n = ip_part(n)?;
        if let Some(trie) = &self.trie {
            return trie.walk_to_root(&n).into_iter().find_map(f);
        }
        let nets = || self.fib.nodes().filter_map(|net| ip_part(&net.addr));
        let (mut set, has_longest) = self.lengths.of(&n, self.fib.len(), nets);
        if has_longest {
            if let Some(r) = f(n.clone()) {
                return Some(r);
            }
        }
        while let Some(len) = set.pop_longest() {
            if let Some(r) = f(shorten(&n, len)) {
                return Some(r);
            }
        }
        None
    }

    /// Longest match with a valid route (`net_route`). Networks of tables for VPN
    /// have to have the same distinguisher. For source-specific networks, the
    /// destination is matched first and then the longest source.
    pub fn route(&self, n: &NetAddr) -> Option<&Net> {
        if n.net_type() != self.addr_type {
            return None;
        }
        match n {
            NetAddr::Ip4 { .. } | NetAddr::Ip6 { .. } => self.longest_match(n, |net| net.best().map(|_| net)),
            NetAddr::Vpn4 { .. } | NetAddr::Vpn6(_) => self.find_covering(n, |p| match p {
                NetAddr::Ip4 { prefix, pxlen } => self.find_valid(&NetAddr::Vpn4 { rd: n.rd(), prefix, pxlen }),
                NetAddr::Ip6 { prefix, pxlen } => self.find_valid(&NetAddr::vpn6(n.rd(), prefix, pxlen)),
                _ => None,
            }),
            NetAddr::Ip6Sadr(want) => self.find_covering(n, |p| {
                let NetAddr::Ip6 { prefix, pxlen } = p else { return None };
                let key = NetAddr::sadr(prefix, pxlen, Ip6::NONE, 0);
                let matching = |net: &&Net| match &net.addr {
                    NetAddr::Ip6Sadr(a) => a.src_len <= want.src_len && want.src.in_net(a.src, a.src_len),
                    _ => false,
                };
                let candidates = self.fib.find_prefix(&key).filter(|n| n.best().is_some());
                candidates.filter(matching).max_by_key(|n| match &n.addr {
                    NetAddr::Ip6Sadr(a) => a.src_len,
                    _ => 0,
                })
            }),
            _ => None,
        }
    }

    /// The first result of `f` for networks which contain the address, from the longest one.
    pub(crate) fn longest_match<'a, R>(
        &'a self,
        n: &NetAddr,
        mut f: impl FnMut(&'a Net) -> Option<R>,
    ) -> Option<R> {
        if n.net_type() != self.addr_type {
            return None;
        }
        self.find_covering(n, |p| f(self.fib.find(&p)?))
    }

    /// Route origin validation of RFC 6483 (`net_roa_check`): a network is valid
    /// when some covering ROA has the same AS and permits its length, invalid when
    /// there are only other covering ROAs. An unknown origin AS is 0, which never
    /// gives a valid result.
    pub fn roa_check(&self, n: &NetAddr, asn: u32) -> Roa {
        if !matches!(
            (self.addr_type, n.net_type()),
            (NetType::Roa4, NetType::Ip4) | (NetType::Roa6, NetType::Ip6)
        ) {
            return Roa::Unknown;
        }
        let mut covered = false;
        let valid = self.find_covering(n, |p| {
            let key = match p {
                NetAddr::Ip4 { prefix, pxlen } => NetAddr::Roa4 { prefix, pxlen, max_pxlen: 0, asn: 0 },
                NetAddr::Ip6 { prefix, pxlen } => NetAddr::Roa6 { prefix, pxlen, max_pxlen: 0, asn: 0 },
                _ => return None,
            };
            let mut roas = self.fib.find_prefix(&key);
            roas.any(|r| {
                let (NetAddr::Roa4 { max_pxlen, asn: a, .. } | NetAddr::Roa6 { max_pxlen, asn: a, .. }) =
                    r.addr
                else {
                    return false;
                };
                let is_match = asn != 0 && a == asn && max_pxlen >= n.pxlen();
                // There may be thousands of others, whose routes do not matter.
                if !is_match && covered || r.authorizations().next().is_none() {
                    return false;
                }
                covered = true;
                is_match
            })
            .then_some(())
        });
        match (valid, covered) {
            (Some(()), _) => Roa::Valid,
            (None, true) => Roa::Invalid,
            (None, false) => Roa::Unknown,
        }
    }

    /// Validation of an AS path according to
    /// draft-ietf-sidrops-aspa-verification (`aspa_check`). `force_upstream`
    /// is the procedure for routes from customers and peers, otherwise the path
    /// is taken as received from a provider.
    ///
    /// The path has to consist of an up-ramp from the origin AS, whose hops go from
    /// a customer to its provider, and of a down-ramp to the neighbor, whose hops go
    /// the other way. For both ramps we look for the shortest extent, with all hops
    /// attested, and for the longest one, with no hop refuted. When the certain
    /// ramps cover the path (or their ends are adjacent), it is valid. When even
    /// the possible ramps do not cover it, it is invalid.
    ///
    /// Positions are counted from the neighbor. The down-ramp is `0..=down` and the
    /// up-ramp is `up..`.
    pub fn aspa_check(&self, path: &[u8], force_upstream: bool) -> Aspa {
        if aspath::contains_confed(path) || aspath::contains_set(path) {
            return Aspa::Invalid;
        }
        let mut asns: Vec<u32> = aspath::segments(path).flat_map(|(_, asns)| asns).collect();
        asns.dedup();
        if asns.is_empty() {
            return Aspa::Invalid;
        }

        let (mut max_up, mut min_up, mut max_down, mut min_down) = (0, 0, 0, 0);
        for (i, asn) in asns.iter().enumerate() {
            let left = i.checked_sub(1).map(|j| asns[j]);
            let right = asns.get(i + 1).copied();
            let Some((up, down)) = self.aspa_providers(*asn, left, right) else {
                // No attestation: possible ramps go on, certain ones end here.
                if max_down == i {
                    max_down = i + 1;
                }
                min_up = i;
                continue;
            };
            if down {
                if max_down == i {
                    max_down = i + 1;
                }
                if min_down == i {
                    min_down = i + 1;
                }
            }
            if !up {
                (min_up, max_up) = (i, i);
            }
        }

        let (certain, possible) = match force_upstream {
            // Without a down-ramp, the up-ramp has to reach the neighbor.
            true => (min_up == 0, max_up == 0),
            false => (min_up <= min_down + 1, max_up <= max_down + 1),
        };
        match (certain, possible) {
            (true, _) => Aspa::Valid,
            (false, true) => Aspa::Unknown,
            (false, false) => Aspa::Invalid,
        }
    }

    /// Whether the given neighbors in the path are among attested providers of an
    /// AS, `None` when it has no attestation.
    fn aspa_providers(&self, asn: u32, left: Option<u32>, right: Option<u32>) -> Option<(bool, bool)> {
        let net = self.fib.find(&NetAddr::Aspa { asn })?;
        let mut found = None;
        for list in net.authorizations().filter_map(|r| r.attrs.eattrs.get_data(EA_ASPA_PROVIDERS)) {
            let has =
                |asn: Option<u32>| asn.is_some_and(|a| list.chunks_exact(4).any(|c| c == a.to_be_bytes()));
            let (up, down) = found.unwrap_or((false, false));
            found = Some((up || has(left), down || has(right)));
        }
        found
    }
}
