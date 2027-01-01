//! The whole of LDP on one router: neighbors with their sessions, and the database of labels.
//! `connections` finds neighbors and connects to them, `messages` processes what they
//! send, `forwarding` makes entries from routes and labels, and `transmit` writes messages.

mod connections;
mod forwarding;
mod messages;
mod transmit;

use crate::database::{ClassRoute, Database, Route, Way};
use crate::discovery::{Acquaintances, Adjacency, Discovery, HelloTimes, Place};
use crate::exchange::Exchange;
use crate::options::{Action, ConnId, Options, Outside, Report, RouteHop};
use crate::packet::*;
use crate::session::{Cause, Proposal, Session, State};
use bird_lib::bits::Bmap;
use bird_lib::{Btime, Ip4, IpAddr, NetAddr};
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

struct Neighbor {
    router: u32,
    transport: IpAddr,
    /// Number of its configuration in its last Hello, and whether it is a new one since the session began.
    sequence: Option<u32>,
    is_renumbered: bool,
    conn: Option<ConnId>,
    is_up: bool,
    /// When to open a connection, on the active side.
    connect_at: Option<Btime>,
    /// When it gets the next Hello for its answer to our Initialization, see [`Speaker::repeat_hello`].
    hello_at: Option<Btime>,
    /// Sessions which one of us has refused, one after another.
    refusals: u32,
    /// Attempts to connect without an answer, one after another, and the beginning of the last one.
    unanswered: u32,
    tried_at: Btime,
    /// A Hello has caused a new attempt already, see [`Speaker::follow_hello`].
    is_hurried: bool,
    /// The present session is up since then, or there is none since then.
    since: Btime,
    /// Why the last session or attempt has ended.
    last_end: Option<Cause>,

    /// Interfaces on which it switches labels.
    links: Vec<u32>,
    addresses: HashSet<IpAddr>,
    /// Addresses which it had before a restart and has not repeated yet.
    old_addresses: HashSet<IpAddr>,
    /// Addresses of ours which it knows, in order.
    told_addresses: Vec<IpAddr>,

    labels: Exchange,
    /// It has announced this for graceful restart.
    restart: Option<Restart>,
    /// Labels and addresses from before the restart are kept until then.
    stale_until: Option<Btime>,
    /// The first labels are complete when none has come until then.
    complete_by: Option<Btime>,
    is_complete: bool,

    /// Requests which had no success are repeated then.
    retry_at: Option<Btime>,
    retry_delay: Btime,
    /// It has no labels for our requests.
    has_no_labels: bool,
    /// Labels were given back for which we have no class.
    has_refused_more: bool,
    /// It was reported that there are too many labels or addresses.
    is_excessive: bool,

    /// Something is to be sent, see [`Speaker::transmit`].
    is_dirty: bool,
    all_labels: AllLabels,
    /// It was told that we have no labels.
    knows_shortage: bool,
}

/// Sending of all labels at the beginning of a session, or because the neighbor has asked for them by
/// the message with this identifier. Requests which come before the first answer are one.
#[derive(Clone, Copy)]
enum AllLabels {
    Wanted(Option<u32>),
    /// They are among those which are pending.
    Pending(Option<u32>),
    Sent,
}

/// First and longest time before a request is repeated.
const MIN_RETRY: Btime = Btime::secs(1);
const MAX_RETRY: Btime = Btime::secs(60);

impl Neighbor {
    fn new(now: Btime, router: u32, transport: IpAddr) -> Neighbor {
        Neighbor {
            router,
            transport,
            sequence: None,
            is_renumbered: false,
            conn: None,
            is_up: false,
            connect_at: None,
            hello_at: None,
            refusals: 0,
            unanswered: 0,
            tried_at: now,
            is_hurried: false,
            since: now,
            last_end: None,
            links: vec![],
            addresses: HashSet::new(),
            old_addresses: HashSet::new(),
            told_addresses: vec![],
            labels: Exchange::default(),
            restart: None,
            stale_until: None,
            complete_by: None,
            is_complete: false,
            retry_at: None,
            retry_delay: MIN_RETRY,
            has_no_labels: false,
            has_refused_more: false,
            is_excessive: false,
            is_dirty: false,
            all_labels: AllLabels::Sent,
            knows_shortage: false,
        }
    }
}

/// Neighbors by their numbers. The number of one which is gone is used again.
#[derive(Default)]
struct Neighbors {
    list: Vec<Option<Neighbor>>,
    by_router: HashMap<u32, u32>,
}
impl Neighbors {
    fn get(&self, n: u32) -> Option<&Neighbor> {
        self.list.get(n as usize)?.as_ref()
    }
    fn get_mut(&mut self, n: u32) -> Option<&mut Neighbor> {
        self.list.get_mut(n as usize)?.as_mut()
    }
    fn find(&self, router: u32) -> Option<u32> {
        self.by_router.get(&router).copied()
    }
    fn iter(&self) -> impl Iterator<Item = &Neighbor> {
        self.list.iter().flatten()
    }
    fn iter_mut(&mut self) -> impl Iterator<Item = &mut Neighbor> {
        self.list.iter_mut().flatten()
    }
    fn numbers(&self) -> Vec<u32> {
        (0..self.list.len() as u32).filter(|n| self.get(*n).is_some()).collect()
    }
    fn add(&mut self, neighbor: Neighbor) -> u32 {
        let n = self.list.iter().position(|n| n.is_none()).unwrap_or(self.list.len());
        self.by_router.insert(neighbor.router, n as u32);
        match self.list.get_mut(n) {
            Some(place) => *place = Some(neighbor),
            None => self.list.push(Some(neighbor)),
        }
        n as u32
    }
    fn remove(&mut self, n: u32) {
        if let Some(neighbor) = self.list.get_mut(n as usize).and_then(Option::take) {
            self.by_router.remove(&neighbor.router);
        }
    }
}

struct Conn {
    session: Session,
    /// `None` until the passive side knows who it is.
    neighbor: Option<u32>,
    remote: IpAddr,
    /// Initialization of somebody from whom we have heard no Hello yet.
    waiting: Option<(LdpId, Message)>,
    is_writing: bool,
    is_paused: bool,
}

/// Classes without a label, as there are none.
#[derive(Default)]
struct Shortage {
    classes: Bmap,
    /// When to try again. `None` when there is no shortage.
    retry: Option<Btime>,
    /// It is this time.
    is_due: bool,
}
const SHORTAGE_RETRY: Btime = Btime::secs(5);

pub struct Speaker {
    options: Options,
    /// Number of our configuration in Hellos, see [`next_sequence`].
    sequence: u32,
    discovery: Discovery,
    /// A new speaker goes on with those of the one before.
    pub(crate) acquaintances: Acquaintances,
    /// Ours, in order.
    addresses: Vec<IpAddr>,
    neighbors: Neighbors,
    conns: BTreeMap<ConnId, Conn>,
    next_conn: u64,
    db: Database,
    /// Addresses or links of neighbors are new.
    links_changed: bool,
    shortage: Shortage,
    actions: VecDeque<Action>,
}

/// Neighbors try again when the number of our configuration changes (RFC 5036 3.5.2.1). It is a time, as an
/// instance with other options does not know the number of the one before.
fn next_sequence(now: Btime, last: u32) -> u32 {
    (now.to_s() as u32).max(last.wrapping_add(1))
}

impl Speaker {
    pub fn new(now: Btime, options: Options) -> Speaker {
        Speaker {
            options,
            sequence: next_sequence(now, 0),
            discovery: Discovery::default(),
            acquaintances: Acquaintances::default(),
            addresses: vec![],
            neighbors: Neighbors::default(),
            conns: BTreeMap::new(),
            next_conn: 0,
            db: Database::default(),
            links_changed: false,
            shortage: Shortage::default(),
            actions: VecDeque::new(),
        }
    }
    fn proposal(&self) -> Proposal {
        Proposal {
            id: LdpId::platform(self.options.router_id),
            keepalive: self.options.keepalive,
            path_limit: self.options.path_limit,
            helps_restart: self.options.restart_help.is_some(),
        }
    }

    /// Apply other options. `false` when that is not possible in a running instance, and
    /// nothing has changed then. Another password or TTL security counts from the next session of a
    /// neighbor, see [`Self::restart_session`].
    pub fn reconfigure(&mut self, now: Btime, options: Options) -> bool {
        let fixed = |o: &Options| {
            (o.router_id, o.transport, o.keepalive, o.explicit_null, o.hop_limit, o.path_limit, o.max_classes)
        };
        if fixed(&options) != fixed(&self.options)
            || options.restart_help.is_some() != self.options.restart_help.is_some()
        {
            return false;
        }
        self.options = options;
        self.sequence = next_sequence(now, self.sequence);
        let refused = |a: &IpAddr| !self.options.accept_targeted.iter().any(|n| n.contains(*a));
        for a in self.discovery.answered().filter(refused).collect::<Vec<_>>() {
            self.set_target(now, a, None);
        }
        for n in self.neighbors.numbers() {
            let Some(neighbor) = self.neighbors.get(n) else { continue };
            if !self.options.is_allowed(neighbor.router, neighbor.transport) {
                self.discovery_lost(now, neighbor.router);
            } else if neighbor.refusals > 0 {
                // The reason may be gone (RFC 5036 2.5.3).
                self.forgive(now, n);
            }
        }
        true
    }
    /// Exchange Hellos on an interface, with other times, or not any more.
    pub fn set_interface(&mut self, now: Btime, iface: u32, times: Option<HelloTimes>) {
        self.set_sender(now, Place::Link(iface), times);
    }
    /// The same with a router which need not be on a common link.
    pub fn set_target(&mut self, now: Btime, addr: IpAddr, times: Option<HelloTimes>) {
        self.set_sender(now, Place::Target(addr), times);
    }
    /// An IPv4 address is there on any interface of ours, or on none. Neighbors have to know all of
    /// them, since they are next hops of their routes. Addresses of the scope host do not belong to them.
    pub fn set_address(&mut self, addr: Ip4, is_present: bool) {
        let addr = addr.into();
        match (self.addresses.binary_search(&addr), is_present) {
            (Err(i), true) => self.addresses.insert(i, addr),
            (Ok(i), false) => drop(self.addresses.remove(i)),
            _ => return,
        }
        self.neighbors.iter_mut().for_each(|n| n.is_dirty = true);
    }
    /// The route of a network which should have a label, `None` when there is none.
    pub fn set_route(&mut self, net: &NetAddr, route: Option<&Route>) {
        self.db.set_route(net, route);
    }

    /// The answer of [`Outside::other_label`] may be another one for a next hop of this network.
    pub fn label_changed(&mut self, net: &NetAddr) {
        if let Some(c) = self.db.find(net) {
            self.db.mark(c);
        }
    }

    /// Tell the outside about all paths and entries again.
    pub fn repeat_routes(&mut self) {
        self.db.iter().map(|(c, _)| c).collect::<Vec<_>>().into_iter().for_each(|c| self.db.mark(c));
    }

    /// Labels of a neighbor change together with the classes.
    fn neighbor_and_db(&mut self, n: u32) -> Option<(&mut Neighbor, &mut Database)> {
        Some((self.neighbors.get_mut(n)?, &mut self.db))
    }
    fn report(&mut self, r: Report) {
        self.actions.push_back(Action::Report(r));
    }

    /// The next thing to be done outside. This is called after every event until there is nothing left.
    pub fn next_action(&mut self, now: Btime, outside: &mut dyn Outside) -> Option<Action> {
        loop {
            if let Some(a) = self.actions.pop_front() {
                return Some(a);
            }
            self.resolve_gateways();
            if std::mem::take(&mut self.shortage.is_due) {
                self.retry_labels(now, outside);
            }
            match self.db.next_changed() {
                Some(c) => self.update_class(now, c, outside),
                None => {
                    self.wake_writers();
                    return self.actions.pop_front();
                }
            }
        }
    }

    /// When to call [`Self::timeout`] at the latest.
    pub fn next_time(&self) -> Btime {
        let neighbors = self.neighbors.iter();
        let times =
            neighbors.flat_map(|n| [n.connect_at, n.hello_at, n.stale_until, n.complete_by, n.retry_at]);
        let conns = self.conns.values().map(|c| c.session.next_time());
        let others = times.chain([self.shortage.retry]).flatten();
        others.chain(conns).fold(self.discovery.next_time(), Btime::min)
    }
    /// Do what is due. Received data should be processed before, otherwise a neighbor could be
    /// taken for dead because of our own delay.
    pub fn timeout(&mut self, now: Btime) {
        for (place, hold, is_configured) in self.discovery.due(now) {
            self.send_hello(place, hold, is_configured);
        }
        self.links_changed |= self.discovery.make_sure(now);
        for (place, router) in self.discovery.expire(now) {
            self.adjacency_lost(now, place, router, Cause::Sent(Status::HOLD_EXPIRED));
        }
        let due = |c: &Conn| c.session.next_time() <= now;
        for id in self.conns.iter().filter(|(_, c)| due(c)).map(|(id, _)| *id).collect::<Vec<_>>() {
            self.session_timeout(now, id);
        }
        for n in self.neighbors.numbers() {
            self.neighbor_timeout(now, n);
        }
        if self.shortage.retry.is_some_and(|t| t <= now) {
            self.shortage.retry = Some(now + SHORTAGE_RETRY);
            self.shortage.is_due = true;
        }
    }
    fn neighbor_timeout(&mut self, now: Btime, n: u32) {
        let is_due = |t: Option<Btime>| t.is_some_and(|t| t <= now);
        let Some(neighbor) = self.neighbors.get_mut(n) else { return };
        if is_due(neighbor.retry_at) {
            neighbor.retry_at = None;
            neighbor.retry_delay = (neighbor.retry_delay * 2).min(MAX_RETRY);
            self.ask_again(n);
        }
        if self.neighbors.get(n).is_some_and(|neighbor| is_due(neighbor.complete_by)) {
            self.labels_complete(n);
        }
        if self.neighbors.get(n).is_some_and(|neighbor| is_due(neighbor.stale_until)) {
            self.end_restart(n);
            self.forget_if_gone(n);
        }
        if self.neighbors.get(n).is_some_and(|neighbor| is_due(neighbor.hello_at)) {
            self.repeat_hello(now, n);
        }
        self.connect_if_due(now, n);
    }
}

/// A neighbor for output.
#[derive(Clone, PartialEq, Debug)]
pub struct NeighborView {
    pub router: u32,
    pub transport: IpAddr,
    /// `None` without a connection.
    pub state: Option<State>,
    pub is_active: bool,
    pub keepalive: Option<Btime>,
    /// The session is up since then, or there is none since then.
    pub since: Btime,
    /// Why the last session or attempt has ended.
    pub last_end: Option<Cause>,
    /// Interfaces with Hellos from it.
    pub links: Vec<u32>,
    /// Its addresses, in order.
    pub addresses: Vec<IpAddr>,
    /// Number of its labels.
    pub labels: usize,
    /// All first labels are here.
    pub is_complete: bool,
    /// Labels from before its restart are kept until then.
    pub stale_until: Option<Btime>,
    pub connect_at: Option<Btime>,
}

/// Why packets are, or are not, sent with a label to a next hop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HopState {
    /// The router ID and the label of the neighbor.
    Labelled {
        router: u32,
        label: u32,
    },
    /// The neighbor has not announced a label.
    NoLabel {
        router: u32,
    },
    /// The router speaks LDP, but there is no session, or no Hello on this link.
    NoSession,
    /// Its first Hello may still come.
    Unknown,
    NotNeighbor,
}

/// A class for output.
#[derive(Clone, PartialEq, Debug)]
pub struct ClassView {
    pub net: NetAddr,
    /// The label which we announce.
    pub label: Option<u32>,
    /// Hop count which we announce with it.
    pub hops: Option<u8>,
    pub next_hops: Vec<(RouteHop, HopState)>,
    /// All neighbors with a label for it: router ID and label.
    pub labels: Vec<(u32, u32)>,
}

impl Speaker {
    /// Who sends Hellos where: router ID and what else is known.
    pub fn adjacencies(&self) -> impl Iterator<Item = (Place, u32, &Adjacency)> {
        self.discovery.all()
    }
    pub fn neighbors(&self) -> impl Iterator<Item = NeighborView> + '_ {
        self.neighbors.iter().map(|n| self.neighbor_view(n))
    }
    pub fn neighbor(&self, router: u32) -> Option<NeighborView> {
        self.neighbors.get(self.neighbors.find(router)?).map(|n| self.neighbor_view(n))
    }
    fn neighbor_view(&self, n: &Neighbor) -> NeighborView {
        let session = n.conn.and_then(|id| self.conns.get(&id)).map(|c| &c.session);
        let mut addresses: Vec<IpAddr> = n.addresses.iter().copied().collect();
        addresses.sort();
        NeighborView {
            router: n.router,
            transport: n.transport,
            state: session.map(|s| s.state()),
            is_active: self.is_active(n),
            keepalive: session.filter(|_| n.is_up).map(|s| s.keepalive()),
            since: n.since,
            last_end: n.last_end,
            links: n.links.clone(),
            addresses,
            labels: n.labels.known().count(),
            is_complete: n.is_complete,
            stale_until: n.stale_until,
            connect_at: n.connect_at,
        }
    }
    /// The neighbor of a connection, once it is known.
    pub fn router_of(&self, conn: ConnId) -> Option<u32> {
        let n = self.conns.get(&conn)?.neighbor?;
        self.neighbors.get(n).map(|n| n.router)
    }
    /// Networks of all classes.
    pub fn nets(&self) -> impl Iterator<Item = &NetAddr> + '_ {
        self.db.iter().map(|(_, class)| &class.net)
    }
    pub fn classes(&self) -> impl Iterator<Item = ClassView> + '_ {
        self.db.iter().map(|(c, _)| c).filter_map(|c| self.view(c))
    }
    pub fn class(&self, net: &NetAddr) -> Option<ClassView> {
        self.view(self.db.find(net)?)
    }
    /// The network of a label of ours.
    pub fn labelled_net(&self, label: u32) -> Option<&NetAddr> {
        self.db.find_label(label).map(|class| &class.net)
    }
    fn view(&self, c: u32) -> Option<ClassView> {
        let class = self.db.get(c)?;
        let hops = match &class.route {
            ClassRoute::Via { hops, .. } => &hops[..],
            ClassRoute::None | ClassRoute::Local => &[],
        };
        let next_hops = hops.iter().map(|h| {
            let to = self.db.gateways.route_hop(h);
            let state = match self.db.gateways.get(h).way {
                Way::Foreign => HopState::NotNeighbor,
                Way::Unknown => HopState::Unknown,
                Way::Closed => HopState::NoSession,
                Way::Open(n) => {
                    self.neighbors.get(n).map_or(HopState::NoSession, |n| match n.labels.learned(c) {
                        Some(l) => HopState::Labelled { router: n.router, label: l.label() },
                        None => HopState::NoLabel { router: n.router },
                    })
                }
            };
            (to, state)
        });
        let labels = self.neighbors.iter();
        Some(ClassView {
            net: class.net.clone(),
            label: class.announced,
            hops: class.attributes.hops,
            next_hops: next_hops.collect(),
            labels: labels.filter_map(|n| Some((n.router, n.labels.learned(c)?.label()))).collect(),
        })
    }
}
