//! What is configured, what the speaker asks the outside, and what it tells to the outside.

use crate::follow::NextHop;
use crate::packet::{Error, ErrorSpec, Prefix, Sender, Session, Step, Style};
use bird_lib::{Btime, Ip4};
use smallvec::SmallVec;
use std::fmt;

/// Label for LSPs which end here.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EgressLabel {
    /// The router before us removes the label.
    Implicit,
    /// Label 0 or 2, which keeps the traffic class.
    Explicit,
    /// One of our own labels for each LSP, so packets can be counted.
    Own,
}

/// Options of the whole instance.
#[derive(Clone, PartialEq, Debug)]
pub struct Options {
    /// Our address which stays the same. LSPs which begin here have it as their sender.
    pub router: Ip4,
    /// So many LSPs of others may pass or end here, and so many of one session.
    pub max_lsps: usize,
    pub max_per_session: usize,
    pub egress_label: EgressLabel,
    /// Wait after a change of a route, so that routing can settle (W in RFC 2205 3.6).
    pub reroute_delay: Btime,
    /// A changed state is sent again after this time, after twice this time and so on until the usual time
    /// between messages is reached. So a lost message is repaired soon (RFC 2205 3.7). Zero: not before the
    /// usual time.
    pub first_refresh: Btime,
    /// A reservation which was refused for its size is tried again after so many times the usual time between
    /// messages (Kb in RFC 2205 3.5).
    pub blockade: u32,
    /// Rest of a label after its use.
    pub label_rest: Btime,
    /// An LSP which begins here has to be complete after this time.
    pub setup_time: Btime,
    /// First and longest time between attempts for a tunnel, more than zero.
    pub retry: (Btime, Btime),
}
impl Options {
    /// Default values of everything which has one.
    pub fn new(router: Ip4) -> Options {
        Options {
            router,
            max_lsps: 10_000,
            // A tunnel has a few of them while it changes.
            max_per_session: 100,
            egress_label: EgressLabel::Implicit,
            reroute_delay: Btime::secs(2),
            first_refresh: Btime::secs(1),
            blockade: 3,
            label_rest: Btime::secs(30),
            setup_time: Btime::secs(20),
            retry: (Btime::secs(1), Btime::secs(60)),
        }
    }
}

/// An interface where RSVP is spoken.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct InterfaceOptions {
    pub address: Ip4,
    pub mtu: usize,
    /// Average time between messages about the same state (R in RFC 2205 3.7).
    pub refresh: Btime,
    /// So many messages, one after another, may be lost but one (K in RFC 2205 3.7).
    pub keep: u32,
    /// Time between Hellos for neighbors with common LSPs. Requests of others are always answered.
    pub hello: Option<Btime>,
}
impl InterfaceOptions {
    pub fn new(address: Ip4) -> InterfaceOptions {
        InterfaceOptions { address, mtu: 1500, refresh: Btime::secs(30), keep: 3, hello: None }
    }
}

/// A tunnel which begins here.
#[derive(Clone, PartialEq, Debug)]
pub struct TunnelOptions {
    pub name: String,
    pub endpoint: Ip4,
    /// Paths in the order in which they are tried. One without steps goes as the IGP says.
    pub paths: Vec<Vec<Step>>,
    /// Octets per second.
    pub bandwidth: f32,
    /// Priorities for getting and for keeping bandwidth, 0 is the highest.
    pub setup: u8,
    pub hold: u8,
    /// Routers write their addresses into the messages. This also finds loops.
    pub record: bool,
    /// They add their labels.
    pub record_labels: bool,
    /// Routers on the path may need this time until they use a new label. So a new path of the tunnel
    /// gets the traffic later than its reservation is there.
    pub switch_delay: Btime,
}
impl TunnelOptions {
    pub fn new(name: &str, endpoint: Ip4) -> TunnelOptions {
        TunnelOptions {
            name: name.into(),
            endpoint,
            paths: vec![vec![]],
            bandwidth: 0.0,
            setup: 7,
            hold: 7,
            record: true,
            record_labels: false,
            switch_delay: Btime::secs(5),
        }
    }
}

/// Bandwidth on a link of ours which an LSP wants.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Demand {
    /// The interface through which packets of the LSP leave.
    pub iface: u32,
    pub session: Session,
    pub sender: Sender,
    /// Octets per second.
    pub bandwidth: f32,
    pub setup: u8,
    pub hold: u8,
    pub stage: Stage,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stage {
    /// A new or larger Path was received. Without enough bandwidth, it goes no further. Nothing is
    /// reserved yet, but the session may have a reservation on the link, which it can share.
    Check,
    /// The reservation begins or changes. Shared ones of one session count once on a link.
    Reserve(Style),
}

/// Next hops in the order in which they are preferred. The first one with RSVP which works is taken.
pub type NextHops = SmallVec<[NextHop; 1]>;

/// What the speaker asks while it processes an event. The speaker must not be called from here.
pub trait Outside {
    /// A free label, which is ours until [`Action::FreeLabel`].
    fn new_label(&mut self) -> Option<u32>;
    /// Equal next hops on the way to a router with an address in this network: that address, when it is on a
    /// link of ours, or the gateways of a route of the IGP. Never through a tunnel of our own, and never an
    /// address of ours. When they change, [`crate::Speaker::routes_changed`] is called.
    fn ways(&mut self, to: Prefix) -> NextHops;
    /// Routers on links of ours which are known to have an address in this network, maybe another one than that on
    /// the link.
    fn neighbors(&mut self, to: Prefix) -> NextHops;
    /// Is it known that no neighbor has an address in this network? Otherwise the next router on the way there
    /// refuses the path if it is not meant.
    fn is_far(&mut self, to: Prefix) -> bool {
        let _ = to;
        false
    }
    /// May the LSP have this bandwidth? It replaces what the same LSP had on this interface before, which
    /// stays after an error.
    fn admit(&mut self, demand: &Demand) -> Result<(), Error> {
        let _ = demand;
        Ok(())
    }
    /// The LSP has no reservation on the interface any more.
    fn release(&mut self, iface: u32, session: &Session, sender: &Sender) {
        let _ = (iface, session, sender);
    }
}

/// Where packets of an LSP go. Without a label, ours is removed: the next router has asked for that by an
/// implicit null label.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hop {
    pub to: NextHop,
    pub label: Option<u32>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry {
    /// The LSP ends here.
    Local,
    Forward(Hop),
}

/// One tunnel of the path to an egress router.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct TunnelHop {
    pub tunnel: u16,
    pub hop: Hop,
    /// Share of the traffic, less one, as next hops have it. It follows from the bandwidths of the tunnels.
    pub weight: u8,
    /// The largest packet which the reservation allows. Labels have to be subtracted from it (RFC 3209 2.6).
    /// It is the MTU of our interface, or what the egress knows of the path: our Path has no ADSPEC, so routers
    /// cannot tell a smaller one.
    pub mtu: u32,
}

/// What has to be done outside, in this order.
#[derive(Clone, PartialEq, Debug)]
pub enum Action {
    /// There are messages: call `transmit` for this interface until it returns nothing, or as long as its socket
    /// takes them, and continue when there is space again. Before this, all entries have to be in the
    /// kernel, since neighbors begin to send packets with labels.
    Write {
        iface: u32,
    },
    /// We have common states with a neighbor, or not any more. When BFD is wanted there, this is the other
    /// end of its session.
    Neighbor {
        address: NextHop,
        is_present: bool,
    },
    /// The path to an egress router, for the table of paths. Without next hops, there is none.
    Path {
        to: Ip4,
        hops: Vec<TunnelHop>,
    },
    /// Entry for packets with a label of ours, for the MPLS table. `None` removes it.
    Entry {
        label: u32,
        session: Session,
        sender: Sender,
        entry: Option<Entry>,
    },
    /// The label is not used any more. It should rest for the given time.
    FreeLabel {
        label: u32,
        rest: Btime,
    },
    Report(Report),
}

/// Why an LSP which begins here has ended, or was not established.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cause {
    /// This router has found an error. It may be ourselves.
    Error(ErrorSpec),
    /// There was no answer.
    Timeout,
    /// The reservation has ended.
    Lost,
    /// The next router has failed, or the link to it.
    NeighborLost,
}
impl fmt::Display for Cause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cause::Error(e) => write!(f, "{} (from {})", e.error, e.node),
            Cause::Timeout => f.write_str("No answer"),
            Cause::Lost => f.write_str("Reservation was withdrawn"),
            Cause::NeighborLost => f.write_str("Next router was lost"),
        }
    }
}

/// Events for the log.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Report {
    /// The tunnel uses this path of its list now.
    Up { tunnel: u16, path: usize },
    /// The tunnel has no path.
    Down { tunnel: u16, cause: Cause },
    /// A path could not be used. `retry` is there when all of them were tried and begin again after this
    /// time.
    Failed { tunnel: u16, path: usize, cause: Cause, retry: Option<Btime> },
    /// The neighbor does not answer, or has begun a new life.
    NeighborLost { address: NextHop },
    /// We have no labels for new LSPs.
    NoLabels,
    /// An LSP was refused, as there are too many.
    TooMany,
    /// A message was dropped.
    Malformed { from: NextHop, why: &'static str },
}
impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Report::Up { tunnel, path } => write!(f, "Tunnel {tunnel} is up, path {}", path + 1),
            Report::Down { tunnel, cause } => write!(f, "Tunnel {tunnel} is down: {cause}"),
            Report::Failed { tunnel, path, cause, retry } => {
                write!(f, "Path {} of tunnel {tunnel} cannot be used: {cause}", path + 1)?;
                match retry {
                    Some(t) => write!(f, ", next attempt in {t:.0} s"),
                    None => Ok(()),
                }
            }
            Report::NeighborLost { address } => write!(f, "Neighbor {} is lost", address.address),
            Report::NoLabels => f.write_str("No free labels"),
            Report::TooMany => f.write_str("Too many LSPs, some are refused"),
            Report::Malformed { from, why } => write!(f, "Bad message from {}: {why}", from.address),
        }
    }
}
