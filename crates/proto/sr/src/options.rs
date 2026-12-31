//! What is configured, what the speaker asks the outside, and what it tells to the outside.

use crate::blocks::{overlap, size};
use crate::sids::Unused;
use bird_core::iface::Iface;
use bird_core::lib::ip::RouterId;
use bird_core::lib::{Btime, IpAddr, NetAddr};
use bird_core::linkstate::*;
use smallvec::SmallVec;
use std::collections::BTreeSet;
use std::fmt;
use std::rc::Rc;

/// Options of the whole instance. Interfaces are set apart from them.
#[derive(Clone, PartialEq, Debug)]
pub struct Options {
    pub router_id: u32,
    /// Labels for SIDs of prefixes, by their indexes.
    pub global: LabelBlocks,
    /// Labels for configured SIDs of adjacencies.
    pub local: LabelBlocks,
    /// SIDs of our own networks.
    pub prefixes: Vec<OwnPrefix>,
    /// Number of labels which we can add to a packet.
    pub max_depth: Option<u8>,
    /// A label gets another meaning only after this time, as neighbors may still use the old one.
    pub label_rest: Btime,
}

/// What the router before us does with the label of our own network.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EgressLabel {
    /// It removes the label.
    Implicit,
    /// It replaces it by label 0 or 2, which keeps the traffic class.
    Explicit,
    /// It leaves it, so packets can be counted.
    Own,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnPrefix {
    pub net: NetAddr,
    pub index: u32,
    pub egress_label: EgressLabel,
    /// Other routers have the same network with the same index.
    pub anycast: bool,
}
impl OwnPrefix {
    /// As we announce it.
    pub(crate) fn announced(&self) -> LsPrefix {
        let is_host = self.net.pxlen() == self.net.prefix().max_pxlen();
        let mut flags = PrefixFlags::empty();
        flags.set(PrefixFlags::ANYCAST, self.anycast);
        flags.set(PrefixFlags::NODE, is_host && !self.anycast);
        let sid_flags = match self.egress_label {
            EgressLabel::Implicit => SidFlags::empty(),
            EgressLabel::Explicit => SidFlags::NO_PHP | SidFlags::EXPLICIT_NULL,
            EgressLabel::Own => SidFlags::NO_PHP,
        };
        let sid = PrefixSid { algorithm: 0, flags: sid_flags, sid: SidValue::Index(self.index), count: 1 };
        LsPrefix { net: self.net.clone(), flags, sids: [sid].into_iter().collect() }
    }
}

impl Options {
    /// Without SIDs of prefixes.
    pub fn new(router_id: u32, global: LabelBlocks, local: LabelBlocks) -> Options {
        Options { router_id, global, local, prefixes: vec![], max_depth: None, label_rest: Btime::secs(30) }
    }
    /// Is anything wrong? The text is for the user.
    pub fn check(&self) -> Result<(), String> {
        let size = size(&self.global);
        if size == 0 {
            return Err("The global block has no labels, or its ranges overlap".into());
        }
        if overlap(&self.global, &self.local) {
            return Err(format!(
                "The global block {} and the local block {} overlap",
                self.global, self.local
            ));
        }
        let (mut nets, mut indexes) = (BTreeSet::new(), BTreeSet::new());
        for OwnPrefix { net, index, .. } in &self.prefixes {
            if *index >= size {
                return Err(format!(
                    "Index {index} of {net} is not below {size}, the size of the global block"
                ));
            }
            if !nets.insert(net) {
                return Err(format!("{net} has two SIDs"));
            }
            if !indexes.insert(index) {
                return Err(format!("Two networks have the index {index}"));
            }
        }
        Ok(())
    }
    /// Can this label be given to the adjacencies on an interface? In the local block it cannot meet any
    /// other label of the router.
    pub fn check_label(&self, label: u32) -> Result<(), String> {
        match crate::blocks::index_of(&self.local, label) {
            Some(_) => Ok(()),
            None => Err(format!("Label {label} is not in the local block {}", self.local)),
        }
    }
    /// What we shall say when all networks and entries are there, apart from adjacencies.
    pub(crate) fn announcement(&self) -> Announcement {
        let prefixes = self.prefixes.iter().map(OwnPrefix::announced).collect();
        Announcement {
            caps: self.caps(self.global.clone(), self.local.clone()),
            prefixes,
            adjacencies: vec![],
        }
    }
    pub(crate) fn caps(&self, global: LabelBlocks, local: LabelBlocks) -> SrCaps {
        let algorithms = [0].into_iter().collect();
        SrCaps { algorithms, global, local, max_depth: self.max_depth, server_preference: None }
    }
}

/// Options of an interface.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct InterfaceOptions {
    /// Label for the adjacency, which is the same after a restart. Other adjacencies have dynamic labels.
    /// Several links to one router with the same label share the traffic for it.
    pub adjacency_label: Option<u32>,
}

/// A router on a link of ours, or its address there.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct NextHop {
    pub iface: u32,
    pub address: IpAddr,
}

/// Next hop of a route, as the routing table has it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouteHop {
    pub gateway: IpAddr,
    pub iface: u32,
    pub weight: u8,
    pub onlink: bool,
}

/// Where a network is, according to the routing table.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    /// An address of ours or a network of an interface of ours.
    Local,
    /// Without next hops it is no route. `metric` goes to the path unchanged. `origin` is the router ID of the
    /// router to which the network belongs, if the IGP knows it.
    Via { hops: SmallVec<[RouteHop; 1]>, metric: u32, origin: Option<u32> },
}

/// What the speaker asks while it makes entries. The speaker must not be called from here.
pub trait Outside {
    /// A free label for an adjacency, which is ours until [`Action::FreeLabel`]. It is in neither of our
    /// blocks.
    fn new_label(&mut self) -> Option<u32>;
    /// The label which LDP has for the network from the router behind this next hop, 3 for none on the packet.
    /// When it changes, [`crate::Speaker::label_changed`] is called.
    fn ldp_label(&mut self, net: &NetAddr, to: &RouteHop) -> Option<u32> {
        let _ = (net, to);
        None
    }
}

/// Where packets with a label go. Without a label on a next hop, ours is removed: the neighbor has
/// asked for that.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hop {
    pub to: RouteHop,
    pub label: Option<u32>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Entry {
    /// The packet is for us, or for a network of ours.
    Local,
    Forward(Vec<Hop>),
}

/// What the IGP shall say about us, [`SrWish`] with numbers instead of interfaces. Networks which are not on this
/// router are left out.
#[derive(Clone, PartialEq, Debug)]
pub struct Announcement {
    pub caps: SrCaps,
    pub prefixes: Vec<LsPrefix>,
    pub adjacencies: Vec<(NextHop, AdjSid)>,
}
impl Announcement {
    /// Adjacencies on interfaces which are gone are left out.
    pub fn into_wish(self, iface: impl Fn(u32) -> Option<Rc<Iface>>) -> SrWish {
        let adjacencies = self.adjacencies.into_iter();
        let adjacencies = adjacencies.filter_map(|(link, sid)| Some((iface(link.iface)?, link.address, sid)));
        SrWish {
            caps: self.caps,
            prefixes: self.prefixes,
            adjacencies: adjacencies.collect(),
            mappings: vec![],
        }
    }
}

/// What has to be done outside, in this order.
#[derive(Clone, PartialEq, Debug)]
pub enum Action {
    /// Entry for packets with a label of ours, for the MPLS table. `None` removes it.
    /// [`crate::Speaker::label`] tells what the label means.
    Entry {
        label: u32,
        entry: Option<Entry>,
    },
    /// The path to a host, for the table of paths. Without next hops, there is none. `label` is our own
    /// label for it.
    Path {
        net: NetAddr,
        metric: u32,
        label: Option<u32>,
        hops: Vec<Hop>,
    },
    /// Let the IGP announce this, or nothing about segments. Before this, all entries have to be in the
    /// kernel, since neighbors begin to send packets with labels.
    Announce(Option<Announcement>),
    /// The label is not used any more. It should rest for the given time.
    FreeLabel {
        label: u32,
        rest: Btime,
    },
    Report(Report),
}

/// Events for the log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Report {
    /// This SID cannot be used, and so many others since the last report.
    Unused { net: NetAddr, router: u32, why: Unused, others: usize },
    /// The new global block gives another meaning to labels of the old one, so we have none for this time.
    NewBlock { rest: Btime },
    /// There are no labels for adjacencies.
    NoLabels,
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Report::Unused { net, router, why, others } => {
                write!(f, "SID of {net} from {} is not used: {why}", RouterId(*router))?;
                match others {
                    0 => Ok(()),
                    n => write!(f, " (and {n} more prefixes with problems)"),
                }
            }
            Report::NewBlock { rest } => {
                write!(f, "Labels get another meaning, so none are announced for {rest:.0} s")
            }
            Report::NoLabels => f.write_str("No free labels"),
        }
    }
}
