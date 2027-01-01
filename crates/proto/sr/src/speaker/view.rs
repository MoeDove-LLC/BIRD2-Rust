//! Answers for commands. Nothing of this is stored, it is found when somebody asks.

use super::forwarding::state_of;
use super::*;
use crate::database::{Class, Sent};
use crate::sids::{announced, Announced, Candidate, Unused};
use bird_core::lib::ip::{RouterId, MPLS_NULL};
use bird_core::linkstate::{AdjSid, PrefixFlags, PrefixSid, SrCaps};
use bird_core::paths::GatewayHop;
use std::borrow::Cow;
use std::fmt;

/// SID of a prefix as one router announces it.
#[derive(Clone, PartialEq, Debug)]
pub struct SidView {
    pub router: u32,
    pub net: NetAddr,
    pub flags: PrefixFlags,
    pub sid: PrefixSid,
    /// Our label for it, or why it is not used.
    pub label: Result<u32, Unused>,
}

/// A router of the area.
pub struct NodeView<'a> {
    pub router: u32,
    pub is_reachable: bool,
    /// `None` when it does not do segment routing. Those of this router are as we announce them.
    pub caps: Option<Cow<'a, SrCaps>>,
    /// Number of its SIDs for prefixes
    pub sids: usize,
}

/// SIDs which cannot be used together.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Conflict {
    /// Routers announce different indexes for one prefix: router ID and index.
    Prefix { net: NetAddr, algorithm: u8, used: (u32, u32), others: Vec<(u32, u32)> },
    /// Several prefixes have one index. The others have no labels.
    Index { index: u32, used: NetAddr, others: Vec<NetAddr> },
    /// A label is configured for links to several routers. The others have dynamic labels.
    Label { label: u32, used: Option<u32>, routers: Vec<u32> },
}
impl Conflict {
    /// Why this one is used, in words.
    pub fn rule(&self) -> &'static str {
        match self {
            Conflict::Prefix { .. } => "the lowest router ID counts, as all routers have to use the same SID",
            Conflict::Index { .. } => "the shorter prefix counts, then the lower address (RFC 8660 2.5.1)",
            Conflict::Label { .. } => {
                "one link counts before several ones, then the lower address of the neighbor (RFC 8660 2.5.1)"
            }
        }
    }
}
impl fmt::Display for Conflict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = |router: &u32| RouterId(*router);
        match self {
            Conflict::Prefix { net, algorithm, used: (router, index), others } => {
                write!(f, "{net}")?;
                if *algorithm != 0 {
                    write!(f, " algorithm {algorithm}")?;
                }
                write!(f, ": index {index} from {} is used, not", id(router))?;
                list(f, others, |(router, index)| format!("{index} from {}", id(router)))
            }
            Conflict::Index { index, used, others } => {
                write!(f, "index {index}: {used} has it, not")?;
                list(f, others, NetAddr::to_string)
            }
            Conflict::Label { label, used, routers } => {
                write!(f, "label {label}: ")?;
                match used {
                    Some(router) => write!(f, "{} has it, configured for", id(router))?,
                    None => write!(f, "nobody has it yet, configured for")?,
                }
                list(f, routers, |router| id(router).to_string())
            }
        }
    }
}
fn list<T>(f: &mut fmt::Formatter<'_>, items: &[T], text: impl Fn(&T) -> String) -> fmt::Result {
    let texts: Vec<_> = items.iter().map(text).collect();
    write!(f, " {}", texts.join(", "))
}

/// Which label packets have for a next hop, or why there is none.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HopState {
    /// The router ID and the label, 3 when the router wants none.
    Labelled {
        router: u32,
        label: u32,
    },
    /// The label is that of LDP. It is used for packets which come with a label.
    Ldp {
        label: u32,
    },
    /// The router has no global block or does not know shortest paths.
    NoSegments {
        router: u32,
    },
    /// The global block of the router has no label for the index.
    SmallBlock {
        router: u32,
    },
    NotNeighbor,
}
impl fmt::Display for HopState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let id = |router: &u32| RouterId(*router);
        match self {
            HopState::Labelled { router, label: MPLS_NULL } => write!(f, "implicit null of {}", id(router)),
            HopState::Labelled { router, label: 0 | 2 } => write!(f, "explicit null of {}", id(router)),
            HopState::Labelled { router, label } => write!(f, "label {label} of {}", id(router)),
            HopState::Ldp { label: MPLS_NULL } => {
                f.write_str("implicit null of LDP, for packets with labels")
            }
            HopState::Ldp { label } => write!(f, "label {label} of LDP, for packets with labels"),
            HopState::NoSegments { router } => write!(f, "{} does not do segment routing", id(router)),
            HopState::SmallBlock { router } => write!(f, "{} has no label for the index", id(router)),
            HopState::NotNeighbor => f.write_str("not a neighbor in the IGP"),
        }
    }
}

/// A network for output.
#[derive(Clone, PartialEq, Debug)]
pub struct ClassView {
    pub net: NetAddr,
    /// The index and the first router which announces it, or why there is none for this network. `None` when
    /// nobody announces a SID.
    pub sid: Option<Result<(u32, u32), Unused>>,
    /// Our label, if there is an entry for it.
    pub label: Option<u32>,
    /// It is on this router. Without that and without next hops, there is no route.
    pub is_local: bool,
    /// There is a path for services.
    pub has_path: bool,
    /// Those of the route, with what we know when the network has a usable SID.
    pub next_hops: Vec<(RouteHop, Option<HopState>)>,
}

/// What packets with a label of ours are.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Meaning {
    Prefix(NetAddr),
    /// They go to this router over the links which have the label.
    Adjacency {
        router: u32,
    },
}
impl fmt::Display for Meaning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Meaning::Prefix(net) => write!(f, "{net}"),
            Meaning::Adjacency { router } => write!(f, "adjacency to {}", RouterId(*router)),
        }
    }
}

impl Speaker {
    pub fn options(&self) -> &Options {
        &self.options
    }
    /// Until when old labels stay beside new ones after a change of the global block.
    pub fn block_change(&self) -> Option<Btime> {
        Some(self.blocks.next_time()).filter(|t| *t != Btime::INFINITY)
    }
    /// Networks with a SID or a route.
    pub fn count_classes(&self) -> usize {
        self.db.count()
    }
    /// All routers of the area which the IGP knows, ordered by their IDs, and this one.
    pub fn nodes(&self) -> impl Iterator<Item = NodeView<'_>> + '_ {
        self.records.iter().map(|(router, record)| {
            let own = || self.options.caps(self.blocks.global.clone(), self.blocks.local.clone());
            let is_ours = *router == self.options.router_id;
            let caps =
                if is_ours { Some(Cow::Owned(own())) } else { record.sr.as_deref().map(Cow::Borrowed) };
            let sids = record.prefixes.iter().map(|p| p.sids.len()).sum();
            NodeView { router: *router, is_reachable: record.reachable, caps, sids }
        })
    }
    /// All SIDs of prefixes, ordered by routers.
    pub fn sids(&self) -> impl Iterator<Item = SidView> + '_ {
        self.records.keys().flat_map(|router| self.sids_of(*router)).chain(self.missing_sids())
    }
    /// SIDs of this router.
    pub fn own_sids(&self) -> impl Iterator<Item = SidView> + '_ {
        self.sids_of(self.options.router_id).into_iter().chain(self.missing_sids())
    }
    fn sids_of(&self, router: u32) -> Vec<SidView> {
        let view = |a: Announced<'_>| SidView {
            router,
            net: a.prefix.net.clone(),
            flags: a.prefix.flags,
            sid: a.sid,
            label: a.result.and_then(|c| self.label_of(&a.fec, &c)),
        };
        self.records.get(&router).map(|r| announced(r).into_iter().map(view).collect()).unwrap_or_default()
    }
    /// SIDs of the configuration whose networks are not here
    fn missing_sids(&self) -> impl Iterator<Item = SidView> + '_ {
        let missing = self.options.prefixes.iter().filter(|p| !self.is_ours(&p.net));
        missing.map(|p| {
            let LsPrefix { net, flags, sids } = p.announced();
            SidView { router: self.options.router_id, net, flags, sid: sids[0], label: Err(Unused::NotOurs) }
        })
    }
    fn label_of(&self, fec: &PrefixFec, candidate: &Candidate) -> Result<u32, Unused> {
        let why = self.db.find_class(fec).and_then(|class| self.why_unused(class, candidate));
        match (why, self.blocks.labels(candidate.index)) {
            (Some(why), _) => Err(why),
            (None, [Some(label), _]) => Ok(label),
            (None, [None, _]) => Err(Unused::BlockChange),
        }
    }
    /// Why the SID of a router does not get our label of its index, apart from changes of our block.
    pub(super) fn why_unused(&self, class: &Class, candidate: &Candidate) -> Option<Unused> {
        if class.fec.algorithm != 0 {
            return Some(Unused::Algorithm(class.fec.algorithm));
        }
        let used = class.candidates.first()?;
        let index = used.index;
        if index != candidate.index {
            return Some(Unused::OtherIndex { router: used.router, index });
        }
        if !class.is_owner {
            let owner = self.db.claims.owner(index).and_then(|c| self.db.get(c))?;
            return Some(Unused::Taken { index, net: owner.fec.net() });
        }
        self.options.global.label(index).is_none().then_some(Unused::OutsideBlock { index })
    }

    /// All conflicts: those about prefixes, about indexes and about labels of adjacencies.
    pub fn conflicts(&self) -> Vec<Conflict> {
        let name = |c: &Candidate| (c.router, c.index);
        let contradictions = self.db.iter().filter_map(|(_, class)| {
            let used = class.candidates.first()?;
            let others = class.candidates.iter().filter(|c| c.contradicts(used));
            Some((class.fec, name(used), others.map(name).collect::<Vec<_>>()))
        });
        let mut prefixes: Vec<_> = contradictions.filter(|(.., others)| !others.is_empty()).collect();
        prefixes.sort_unstable_by_key(|(fec, ..)| *fec);
        let prefixes = prefixes.into_iter().map(|(fec, used, others)| Conflict::Prefix {
            net: fec.net(),
            algorithm: fec.algorithm,
            used,
            others,
        });
        let indexes = self.db.claims.contested().into_iter().filter_map(|index| {
            let classes = self.db.claims.of(index).filter_map(|c| self.db.get(c));
            let mut nets = classes.map(|class| class.fec.net());
            Some(Conflict::Index { index, used: nets.next()?, others: nets.collect() })
        });
        let labels = self.adjacencies.contested().into_iter();
        let labels = labels.map(|(label, routers, used)| Conflict::Label { label, used, routers });
        prefixes.chain(indexes).chain(labels).collect()
    }

    pub fn class(&self, net: &NetAddr) -> Option<ClassView> {
        let class = self.db.find_class(&PrefixFec::new(net, 0))?;
        let sid = class.candidates.first().map(|c| match self.why_unused(class, c) {
            Some(why) => Err(why),
            None => Ok((c.index, c.router)),
        });
        let hops = if let ClassRoute::Via { hops, .. } = &class.route { &hops[..] } else { &[] };
        let sent = if let Sent::Forward(list) = &class.sent { &list[..] } else { &[] };
        let index = class.index().filter(|_| matches!(sid, Some(Ok(_))));
        let state = |h: &GatewayHop| {
            let ldp = sent.iter().find(|o| o.is_ldp && o.hop == *h).map(|o| HopState::Ldp { label: o.label });
            let state = state_of(class, index?, self.db.gateways.get(h).way.as_deref());
            Some(ldp.unwrap_or(state))
        };
        Some(ClassView {
            net: net.clone(),
            sid,
            label: class.labels[0],
            is_local: class.route == ClassRoute::Local,
            has_path: class.path.is_some(),
            next_hops: hops.iter().map(|h| (self.db.gateways.route_hop(h), state(h))).collect(),
        })
    }
    /// Our neighbors: where they are, their router IDs, and the SIDs of our adjacencies with them.
    pub fn adjacencies(&self) -> impl Iterator<Item = (NextHop, u32, Option<AdjSid>)> + '_ {
        self.adjacencies.iter()
    }
    /// What a label of ours means.
    pub fn label(&self, label: u32) -> Option<Meaning> {
        let class = self.owners.get(&label).and_then(|c| self.db.get(*c));
        let prefix = class.map(|class| Meaning::Prefix(class.fec.net()));
        prefix.or_else(|| self.adjacencies.meaning(label).map(|router| Meaning::Adjacency { router }))
    }
}
