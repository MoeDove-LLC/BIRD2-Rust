//! What is configured, and what the speaker tells to the outside.

use crate::discovery::{HelloTimes, Place};
use crate::packet::Status;
use crate::session::Cause;
pub use bird_core::paths::{PathEntry as Entry, PathHop as Hop, RouteHop};
use bird_lib::ip::RouterId;
use bird_lib::{Btime, IpAddr, NetAddr};
use std::collections::HashMap;
use std::fmt;

/// Options of the whole instance. Interfaces and targets are set apart from them.
#[derive(Clone, PartialEq, Debug)]
pub struct Options {
    pub router_id: u32,
    /// Our end of connections.
    pub transport: IpAddr,
    /// Seconds.
    pub keepalive: u16,
    /// Our own networks have an explicit null label instead of an implicit one.
    pub explicit_null: bool,
    /// Labels with more hops are refused as a loop.
    pub hop_limit: u8,
    /// Longest path vector, when loops are detected by path vectors.
    pub path_limit: Option<u8>,
    /// Keep the labels of a neighbor which restarts: how long without a session, and
    /// how long after it is back. `None` for no help.
    pub restart_help: Option<(Btime, Btime)>,
    /// Routers which may ask us for targeted Hellos, and the times for them.
    pub accept_targeted: Vec<NetAddr>,
    pub targeted: HelloTimes,
    /// Ignore neighbors which have no password in the lists below.
    pub password_required: bool,
    pub neighbors: HashMap<u32, NeighborOptions>,
    /// Transport addresses for whose connections there is a password, whatever the router ID is.
    pub password_addresses: Vec<IpAddr>,
    /// So many classes may exist. More labels of neighbors are given back, unless we have a route.
    pub max_classes: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NeighborOptions {
    pub has_password: bool,
    pub ttl_security: bool,
}

impl Options {
    /// Default values of everything which has one.
    pub fn new(router_id: u32, transport: IpAddr) -> Options {
        Options {
            router_id,
            transport,
            keepalive: 180,
            explicit_null: false,
            hop_limit: 254,
            path_limit: None,
            restart_help: Some((Btime::secs(120), Btime::secs(120))),
            accept_targeted: vec![],
            targeted: HelloTimes::TARGETED,
            password_required: false,
            neighbors: HashMap::new(),
            password_addresses: vec![],
            max_classes: 1 << 18,
        }
    }
    pub(crate) fn ttl_security(&self, router: u32) -> bool {
        self.neighbors.get(&router).is_none_or(|n| n.ttl_security)
    }
    pub(crate) fn is_allowed(&self, router: u32, transport: IpAddr) -> bool {
        !self.password_required
            || self.neighbors.get(&router).is_some_and(|n| n.has_password)
            || self.password_addresses.contains(&transport)
    }
}

/// Number of a connection, which is never used again.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct ConnId(pub(crate) u64);

/// What the speaker asks while it makes entries. The speaker must not be called from here. A function which gives labels is
/// enough where nobody else has any.
pub trait Outside {
    /// A free label for a class, which is ours until [`Action::FreeLabel`]
    fn new_label(&mut self) -> Option<u32>;
    /// The label which another protocol, such as segment routing, has for the network from the router behind this next hop, 3
    /// for none on the packet. When it changes, [`crate::Speaker::label_changed`] is called.
    fn other_label(&mut self, net: &NetAddr, to: &RouteHop) -> Option<u32> {
        let _ = (net, to);
        None
    }
}
impl<F: FnMut() -> Option<u32>> Outside for F {
    fn new_label(&mut self) -> Option<u32> {
        self()
    }
}

/// What has to be done outside, in this order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    /// Send a datagram: to the group 224.0.0.2 with TTL 1 on an interface, or to an address. The port
    /// is [`crate::packet::LDP_PORT`].
    SendHello {
        to: Place,
        data: Vec<u8>,
    },
    /// A neighbor was found at this address, has another one, or is gone. Keys for its
    /// connections are set before it connects.
    Neighbor {
        router: u32,
        transport: Option<IpAddr>,
    },
    /// Hellos of a router come from this address to a place, or not any more. When BFD is wanted there, this
    /// is the other end of its session.
    Adjacency {
        place: Place,
        router: u32,
        from: Option<IpAddr>,
    },
    /// Connect from our transport address to this one, and call `connected` or `closed`. The TTL of segments is
    /// checked as in `ProtectByTtl` when `by_ttl` says so, also that of the first answer: otherwise there would be a
    /// connection as long as the way from the neighbor to us is longer than ours, but nothing would come through it.
    Connect {
        conn: ConnId,
        router: u32,
        to: IpAddr,
        by_ttl: bool,
    },
    /// Both sides are on one link and agree that segments of the connection, which they have opened, have TTL 255.
    /// The labels of a path between them may cost one, so 254 should be accepted.
    ProtectByTtl {
        conn: ConnId,
    },
    /// There is something to send: call `transmit` until it returns nothing, or as long as
    /// the socket takes it, and continue when there is space again. Before this, all
    /// entries have to be in the kernel, since neighbors begin to send packets with labels.
    Write {
        conn: ConnId,
    },
    /// Do not receive (`false`), as the neighbor does not read our answers, or continue.
    Read {
        conn: ConnId,
        on: bool,
    },
    /// Send the last words, if there are any, and close the connection. Its number is not valid any more.
    Close {
        conn: ConnId,
        last: Vec<u8>,
    },
    /// The path to a host, for the table of paths. Without next hops, there is none. `label` is our own
    /// label for it.
    Path {
        net: NetAddr,
        metric: u32,
        label: Option<u32>,
        hops: Vec<Hop>,
    },
    /// Entry for packets with a label of ours, for the MPLS table. `None` removes it.
    Entry {
        label: u32,
        net: NetAddr,
        entry: Option<Entry>,
    },
    /// The label is not used any more. It should rest for the given time.
    FreeLabel {
        label: u32,
        rest: Btime,
    },
    Report(Report),
}

/// Events for the log.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Report {
    /// A session is operational.
    Up { router: u32 },
    /// A session or an attempt has ended. The active side tries it again after `delay`.
    Down { router: u32, cause: Cause, was_up: bool, delay: Option<Btime> },
    /// Somebody who is not a neighbor has connected to us.
    Refused { from: IpAddr, status: Status },
    /// All first labels of the neighbor are here, or there were no more for a while.
    Complete { router: u32 },
    /// The neighbor did not like a message of ours.
    Complaint { router: u32, status: Status },
    /// We have no labels for new classes.
    NoLabels,
    /// Labels or addresses of the neighbor are ignored, as there are too many.
    TooMany { router: u32 },
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = |router: &u32| RouterId(*router);
        match self {
            Report::Up { router } => write!(f, "Session with {} is up", name(router)),
            Report::Down { router, cause, was_up, delay } => {
                let what = if *was_up { "is down" } else { "was not established" };
                write!(f, "Session with {} {what}: {cause}", name(router))?;
                match delay {
                    Some(d) => write!(f, ", next attempt in {d:.0} s"),
                    None => Ok(()),
                }
            }
            Report::Refused { from, status } => write!(f, "Connection from {from} was refused: {status}"),
            Report::Complete { router } => write!(f, "Labels of {} are complete", name(router)),
            Report::Complaint { router, status } => {
                write!(f, "Neighbor {} has not accepted a message: {status}", name(router))
            }
            Report::NoLabels => f.write_str("No free labels"),
            Report::TooMany { router } => {
                write!(f, "Too many labels or addresses from {}, some are ignored", name(router))
            }
        }
    }
}
