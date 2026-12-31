//! SIDs of prefixes as routers announce them.

use crate::conflicts::PrefixFec;
use bird_core::lib::ip::RouterId;
use bird_core::lib::NetAddr;
use bird_core::linkstate::*;
use std::fmt;

/// So many SIDs of prefixes are used from one router, the first ones in its record.
const MAX_SIDS: usize = 1 << 16;

/// Why a SID is not used.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Unused {
    /// The IGP has no way to the router, so what it once said does not count (RFC 5250 5).
    Unreachable,
    /// It is a label of the router itself, not an index for all.
    LocalLabel,
    /// It stands for several prefixes. That is for mapping servers.
    Range,
    /// The mapping server does not want to be used (RFC 8661 3.2.3).
    UnwantedServer,
    /// The router has several for the prefix and the algorithm (RFC 8665 5).
    Repeated,
    /// The router has more SIDs than we use from one.
    TooMany,
    /// Our own prefix, but there is no such network on this router.
    NotOurs,
    Algorithm(u8),
    /// Another router announces this index for the same prefix.
    OtherIndex {
        router: u32,
        index: u32,
    },
    /// The index belongs to another prefix.
    Taken {
        index: u32,
        net: NetAddr,
    },
    /// Our global block has no label for the index (RFC 8402 3.1.2).
    OutsideBlock {
        index: u32,
    },
    /// Our global block is just being changed.
    BlockChange,
}
impl fmt::Display for Unused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Unused::Unreachable => f.write_str("the router is unreachable"),
            Unused::LocalLabel => f.write_str("it is a label for this router only"),
            Unused::Range => f.write_str("ranges of prefixes are not supported"),
            Unused::UnwantedServer => f.write_str("the mapping server has the preference 0"),
            Unused::Repeated => f.write_str("the router announces several SIDs for the prefix"),
            Unused::TooMany => write!(f, "the router announces more than {MAX_SIDS} SIDs"),
            Unused::NotOurs => f.write_str("the network is not on this router"),
            Unused::Algorithm(a) => write!(f, "algorithm {a} is not supported"),
            Unused::OtherIndex { router, index } => {
                write!(f, "{} announces index {index} for the prefix", RouterId(*router))
            }
            Unused::Taken { index, net } => write!(f, "index {index} belongs to {net}"),
            Unused::OutsideBlock { index } => write!(f, "index {index} is outside of our global block"),
            Unused::BlockChange => f.write_str("our global block is being changed"),
        }
    }
}

/// A SID which can be used, unless others claim the prefix or the index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Candidate {
    /// 0 for a router which announces a prefix of its own, which goes before mapping servers (RFC 8661
    /// 3.2.1). For them it is 256 less their preference.
    rank: u8,
    pub router: u32,
    pub index: u32,
    pub flags: SidFlags,
}
impl Candidate {
    /// The lowest one is used when several routers announce the prefix. The RFCs do not say who wins when two of
    /// them have different SIDs. The lower router ID is the same for everybody, while the nearer router
    /// would not be: a label must mean the same at the next router.
    pub fn place(&self) -> (u8, u32) {
        (self.rank, self.router)
    }
    pub fn is_mapped(&self) -> bool {
        self.rank > 0
    }
    /// Does it contradict the one which is used? What servers with a lower rank say does not matter.
    pub fn contradicts(&self, used: &Candidate) -> bool {
        self.rank == used.rank && self.index != used.index
    }
}

/// One SID in a record.
pub struct Announced<'a> {
    pub prefix: &'a LsPrefix,
    pub sid: PrefixSid,
    pub fec: PrefixFec,
    pub result: Result<Candidate, Unused>,
}

/// All SIDs of a record in its order, with those reasons not to use them which are found there. The IGP has
/// removed SIDs with algorithms which the router does not have.
pub fn announced(record: &LsNode) -> Vec<Announced<'_>> {
    let LsKey::Router(router) = record.key else { return vec![] };
    let preference = record.sr.as_ref().and_then(|sr| sr.server_preference).unwrap_or(128);
    let mut number = 0;
    let mut result = |prefix: &LsPrefix, sid: &PrefixSid| {
        let is_mapped = prefix.flags.contains(PrefixFlags::MAPPED);
        let rank = if is_mapped { preference.wrapping_neg() } else { 0 };
        number += 1;
        match sid.sid {
            _ if !record.reachable => Err(Unused::Unreachable),
            _ if number > MAX_SIDS => Err(Unused::TooMany),
            _ if sid.count != 1 => Err(Unused::Range),
            SidValue::Label(_) => Err(Unused::LocalLabel),
            SidValue::Index(_) if is_mapped && preference == 0 => Err(Unused::UnwantedServer),
            SidValue::Index(index) => Ok(Candidate { rank, router, index, flags: sid.flags }),
        }
    };
    let mut list: Vec<_> = record
        .prefixes
        .iter()
        .flat_map(|prefix| prefix.sids.iter().map(move |sid| (prefix, *sid)))
        .map(|(prefix, sid)| {
            let fec = PrefixFec::new(&prefix.net, sid.algorithm);
            Announced { prefix, sid, fec, result: result(prefix, &sid) }
        })
        .collect();
    refuse_repeated(&mut list);
    list
}
/// Of several SIDs of a router for one prefix and algorithm, none is right. A mapping server may have
/// one of its own besides.
fn refuse_repeated(list: &mut [Announced<'_>]) {
    let name = |a: &Announced<'_>| (a.fec, a.prefix.flags.contains(PrefixFlags::MAPPED));
    let is_single = |a: &Announced<'_>| !matches!(a.result, Err(Unused::Range | Unused::TooMany));
    let named = list.iter().enumerate().filter(|(_, a)| is_single(a));
    let mut names: Vec<_> = named.map(|(i, a)| (name(a), i)).collect();
    names.sort_unstable();
    for pair in names.windows(2).filter(|w| w[0].0 == w[1].0) {
        for (_, i) in pair {
            if list[*i].result.is_ok() {
                list[*i].result = Err(Unused::Repeated);
            }
        }
    }
}

/// SIDs of a record which take part in the choice, in the order of [`PrefixFec`]. There are at most two for each
/// of them: one of the router itself and one of a mapping server.
pub fn candidates(record: Option<&LsNode>) -> Vec<(PrefixFec, Candidate)> {
    let all = record.map(announced).unwrap_or_default();
    let mut list: Vec<_> = all.into_iter().filter_map(|a| Some((a.fec, a.result.ok()?))).collect();
    list.sort_unstable_by_key(|(fec, c)| (*fec, c.place()));
    list
}
/// May the candidates of two records of a router differ?
pub fn may_differ(old: Option<&LsNode>, new: Option<&LsNode>) -> bool {
    let (Some(old), Some(new)) = (old, new) else { return true };
    let preference = |n: &LsNode| n.sr.as_ref().and_then(|sr| sr.server_preference);
    old.reachable != new.reachable || preference(old) != preference(new) || old.prefixes != new.prefixes
}
