//! Discovery of neighbors by Hellos (RFC 5036 2.4, 2.5.5 and 3.5.2): who sends Hellos where, how often,
//! and how long somebody counts as present after the last one.

use crate::packet::{first_pdu, Body, Hello, DEFAULT_HOLD, INFINITE_HOLD, MAX_PDU};
use bird_lib::{Btime, IpAddr, Scope};
use std::collections::BTreeMap;

/// Hold times which zero stands for, in seconds.
const LINK_HOLD: u16 = 15;
const TARGETED_HOLD: u16 = 45;
/// Hellos are sent three times in a hold time.
const HELLOS_PER_HOLD: i64 = 3;
/// Everybody on a link can invent routers, so there are limits: for all together, for each link, so that others
/// still work, and for routers with targeted Hellos.
const MAX_ADJACENCIES: usize = 4096;
const MAX_ON_LINK: usize = 256;
const MAX_TARGETED: usize = 1024;

/// Where Hellos are exchanged.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum Place {
    /// Interface with this index.
    Link(u32),
    /// Router with this address, which need not be on a common link.
    Target(IpAddr),
}
impl Place {
    pub(crate) fn link(self) -> Option<u32> {
        match self {
            Place::Link(iface) => Some(iface),
            Place::Target(_) => None,
        }
    }
}

/// Time between Hellos and the proposed hold time in seconds, 0xffff is forever.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HelloTimes {
    pub interval: Btime,
    pub hold: u16,
}
impl HelloTimes {
    pub const LINK: HelloTimes = HelloTimes { interval: Btime::secs(5), hold: LINK_HOLD };
    pub const TARGETED: HelloTimes = HelloTimes { interval: Btime::secs(15), hold: TARGETED_HOLD };
}

/// How a datagram with a Hello has arrived.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Arrival {
    pub iface: u32,
    pub from: IpAddr,
    /// It was sent to the group of all routers and not to an address of ours.
    pub is_multicast: bool,
}

/// Hellos from one router in one place.
#[derive(Clone, PartialEq, Debug)]
pub struct Adjacency {
    pub from: IpAddr,
    /// The neighbor supports TTL security. That counts on links only (RFC 6720 2.1).
    pub ttl_security: bool,
    /// The negotiated hold time, and when it ends without another Hello.
    pub hold: Btime,
    pub expires: Btime,
}

struct Sender {
    times: HelloTimes,
    next: Btime,
    /// Until then, a router without a Hello may still be a neighbor, as its first one may have been lost. `None` after that.
    unsure_until: Option<Btime>,
    /// Otherwise it answers somebody who has asked for targeted Hellos.
    is_configured: bool,
}

/// What a Hello says to the rest.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Heard {
    pub place: Place,
    pub router: u32,
    pub transport: IpAddr,
    pub sequence: Option<u32>,
    /// The first Hello of the router in this place, and the first one from this address.
    pub is_new: bool,
    pub is_new_address: bool,
}

/// Next hops by their interface and address, and whether they speak LDP or have done so. Who was silent for a whole hold time is
/// a router without LDP at once when the link or the protocol comes back. Otherwise paths over it would be interrupted for
/// that time again.
#[derive(Default)]
pub struct Acquaintances(BTreeMap<(u32, IpAddr), bool>);

impl Acquaintances {
    pub fn note(&mut self, iface: u32, addr: IpAddr, speaks: bool) {
        if self.0.len() >= MAX_ADJACENCIES {
            // Nobody is taken for a router without LDP by mistake then.
            self.0.clear();
        }
        *self.0.entry((iface, addr)).or_default() |= speaks;
    }
    pub fn is_silent(&self, iface: u32, addr: IpAddr) -> bool {
        self.0.get(&(iface, addr)) == Some(&false)
    }
    /// The interface is not for LDP any more.
    pub fn forget(&mut self, iface: u32) {
        self.0.retain(|(i, _), _| *i != iface);
    }
}

#[derive(Default)]
pub struct Discovery {
    senders: BTreeMap<Place, Sender>,
    adjacencies: BTreeMap<(Place, u32), Adjacency>,
}

/// The Hello of a datagram and the router which has sent it.
pub fn read_hello(data: &[u8], own: u32) -> Result<(u32, Hello), &'static str> {
    let Ok(Some((mut pdu, _))) = first_pdu(data, MAX_PDU.into()) else { return Err("malformed PDU") };
    if pdu.sender.space != 0 {
        return Err("it has label spaces of interfaces");
    }
    let router = pdu.sender.router;
    if router == 0 || router == own {
        return Err("its router ID is zero or ours");
    }
    match pdu.next() {
        Some(Ok(m)) => match m.body {
            Body::Hello(h) => Ok((router, h)),
            _ => Err("not a Hello"),
        },
        _ => Err("malformed message"),
    }
}

/// Smaller one of both proposals (RFC 5036 3.5.2).
fn negotiate(ours: u16, theirs: u16, is_targeted: bool) -> Btime {
    let usual = if is_targeted { TARGETED_HOLD } else { LINK_HOLD };
    let [ours, theirs] = [ours, theirs].map(|t| if t == DEFAULT_HOLD { usual } else { t });
    match ours.min(theirs) {
        INFINITE_HOLD => Btime::INFINITY,
        s => Btime::secs(s.into()),
    }
}

impl Discovery {
    /// Start, change or stop sending. Returns routers which are not heard there any more.
    pub fn set_sender(&mut self, now: Btime, place: Place, times: Option<HelloTimes>) -> Vec<u32> {
        match times {
            Some(times) => {
                // Ours, but not longer than usual
                let wait = negotiate(times.hold, LINK_HOLD, false);
                let unsure_until = self.senders.get(&place).map_or(Some(now + wait), |s| s.unsure_until);
                self.senders.insert(place, Sender { times, next: now, unsure_until, is_configured: true });
                vec![]
            }
            None => {
                self.senders.remove(&place);
                let lost: Vec<u32> = self.at(place).map(|(router, _)| router).collect();
                self.adjacencies.retain(|(p, _), _| *p != place);
                lost
            }
        }
    }
    /// Nothing can be sent or received there for some time. Routers count as present for a usual hold time at most.
    pub fn suspend(&mut self, now: Btime, place: Place) {
        self.senders.remove(&place);
        let end = now + Btime::secs(LINK_HOLD.into());
        for (_, a) in self.adjacencies.range_mut((place, 0)..=(place, u32::MAX)) {
            a.expires = a.expires.min(end);
        }
    }
    /// Can packets be sent there now?
    pub fn is_usable(&self, place: Place) -> bool {
        self.senders.contains_key(&place)
    }
    /// Have we listened there only for a shorter time than neighbors may be silent?
    pub fn is_unsure(&self, place: Place) -> bool {
        self.senders.get(&place).is_some_and(|s| s.unsure_until.is_some())
    }
    /// Returns whether [`Self::is_unsure`] has ended somewhere.
    pub fn make_sure(&mut self, now: Btime) -> bool {
        let mut is_over = false;
        for s in self.senders.values_mut() {
            is_over |= s.unsure_until.take_if(|t| *t <= now).is_some();
        }
        is_over
    }
    /// Places which are there because others have asked.
    pub fn answered(&self) -> impl Iterator<Item = IpAddr> + '_ {
        self.senders.iter().filter(|(_, s)| !s.is_configured).filter_map(|(p, _)| match p {
            Place::Target(a) => Some(*a),
            Place::Link(_) => None,
        })
    }

    /// Process a Hello (RFC 5036 3.5.2.1). `accepted` are times for routers which have not been
    /// configured, but whose targeted Hellos are allowed.
    pub fn receive(
        &mut self,
        now: Btime,
        arrival: &Arrival,
        router: u32,
        hello: &Hello,
        accepted: Option<HelloTimes>,
    ) -> Result<Heard, &'static str> {
        if hello.targeted == arrival.is_multicast {
            // Hellos to our address would come from outside of the link (RFC 5036 5.1).
            return Err("they were sent to a wrong kind of address");
        }
        let transport = hello.transport.map_or(arrival.from, IpAddr::from);
        if !transport.is_ip4() || !transport.host_scope().is_some_and(|s| s > Scope::Host) {
            return Err("its transport address is wrong");
        }
        let place = if hello.targeted { Place::Target(arrival.from) } else { Place::Link(arrival.iface) };
        let is_new = !self.adjacencies.contains_key(&(place, router));
        if is_new && self.is_full(place) {
            return Err("there are too many neighbors");
        }
        let times = match self.senders.get(&place) {
            Some(s) => s.times,
            None => {
                accepted.filter(|_| hello.targeted).ok_or("no 'accept targeted' or 'targeted' is for it")?
            }
        };
        match self.senders.get(&place) {
            None if hello.request => {
                self.senders
                    .insert(place, Sender { times, next: now, unsure_until: None, is_configured: false });
            }
            // Nobody asks any more.
            Some(s) if !s.is_configured && !hello.request => drop(self.senders.remove(&place)),
            _ => {}
        }
        let hold = negotiate(times.hold, hello.hold, hello.targeted);
        let adjacency =
            Adjacency { from: arrival.from, ttl_security: hello.ttl_security, hold, expires: now + hold };
        let old = self.adjacencies.insert((place, router), adjacency);
        let is_new_address = old.is_none_or(|old| old.from != arrival.from);
        let interval = self.interval(place, times);
        if let Some(s) = self.senders.get_mut(&place) {
            // The new one should know us before a connection comes.
            s.next = if is_new { now } else { s.next.min(now + interval) };
        }
        Ok(Heard { place, router, transport, sequence: hello.sequence, is_new, is_new_address })
    }

    /// Is there no space for one more router?
    fn is_full(&self, place: Place) -> bool {
        let is_place_full = match place {
            Place::Link(_) => self.at(place).count() >= MAX_ON_LINK,
            // They are behind all links.
            Place::Target(_) => {
                let first = (Place::Target(IpAddr::default()), 0);
                self.adjacencies.range(first..).count() >= MAX_TARGETED
            }
        };
        is_place_full || self.adjacencies.len() >= MAX_ADJACENCIES
    }

    /// The most impatient neighbor decides.
    fn interval(&self, place: Place, times: HelloTimes) -> Btime {
        let shortest = self.at(place).map(|(_, a)| a.hold / HELLOS_PER_HOLD).min();
        shortest.map_or(times.interval, |t| t.min(times.interval))
    }

    pub fn at(&self, place: Place) -> impl Iterator<Item = (u32, &Adjacency)> {
        self.adjacencies.range((place, 0)..=(place, u32::MAX)).map(|((_, router), a)| (*router, a))
    }
    pub fn all(&self) -> impl Iterator<Item = (Place, u32, &Adjacency)> {
        self.adjacencies.iter().map(|((place, router), a)| (*place, *router, a))
    }
    pub fn of(&self, router: u32) -> impl Iterator<Item = (Place, &Adjacency)> {
        self.all().filter(move |(_, r, _)| *r == router).map(|(place, _, a)| (place, a))
    }

    /// Send the next Hello to this router not later than then.
    pub fn hurry(&mut self, at: Btime, router: u32) {
        let places: Vec<Place> = self.of(router).map(|(place, _)| place).collect();
        for place in places {
            if let Some(s) = self.senders.get_mut(&place) {
                s.next = s.next.min(at);
            }
        }
    }

    /// Time of the next Hello, of the end of an adjacency or of [`Self::make_sure`].
    pub fn next_time(&self) -> Btime {
        let send = self.senders.values().flat_map(|s| [s.next].into_iter().chain(s.unsure_until));
        let expire = self.adjacencies.values().map(|a| a.expires);
        send.chain(expire).min().unwrap_or(Btime::INFINITY)
    }
    /// Places where a Hello has to be sent now, with the hold time to propose.
    pub fn due(&mut self, now: Btime) -> Vec<(Place, u16, bool)> {
        let due: Vec<Place> = self.senders.iter().filter(|(_, s)| s.next <= now).map(|(p, _)| *p).collect();
        due.into_iter()
            .filter_map(|place| {
                let times = self.senders.get(&place)?.times;
                let interval = self.interval(place, times);
                let s = self.senders.get_mut(&place)?;
                s.next = now + interval;
                Some((place, times.hold, s.is_configured))
            })
            .collect()
    }
    /// Remove adjacencies without Hellos and return them.
    pub fn expire(&mut self, now: Btime) -> Vec<(Place, u32)> {
        let is_gone = |a: &Adjacency| a.expires <= now;
        let lost: Vec<_> = self.adjacencies.iter().filter(|(_, a)| is_gone(a)).map(|(k, _)| *k).collect();
        for (place, router) in &lost {
            self.remove(*place, *router);
        }
        lost
    }
    /// Remove an adjacency, and the Hellos which it has asked for. `false` when there is none.
    pub fn remove(&mut self, place: Place, router: u32) -> bool {
        let is_there = self.adjacencies.remove(&(place, router)).is_some();
        if is_there && self.senders.get(&place).is_some_and(|s| !s.is_configured) {
            self.senders.remove(&place);
        }
        is_there
    }
}
