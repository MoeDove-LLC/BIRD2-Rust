//! Neighbors and the cost of links to them (RFC 8966, sections 3.4 and A).

use crate::auth::PeerAuth;
use crate::config::{BabelConfig, IfaceConfig, IfaceType, Smoothing};
use crate::iface::IfaceId;
use crate::packet::{Seqno, INFINITY};
use crate::table::EntrySet;
use crate::Babel;
use bird_core::arena::Id;
use bird_core::log::{Level, RateLimit};
use bird_core::prelude::*;
use std::fmt::Write;

/// A neighbor which does not send valid hellos is forgotten.
const INITIAL_TIMEOUT: Btime = Btime::secs(60);
/// Limit for one interface. Others are ignored, as anybody can send packets from any number of
/// link-local addresses and fill the memory. Usual links have less than a hundred.
const MAX_NEIGHBORS: usize = 4096;
/// Longest believable round trip time.
const MAX_RTT: Btime = Btime::secs(600);
/// How long the last one is used when there are no other timestamps.
const RTT_VALIDITY: Btime = Btime::secs(180);

/// Every change of the cost changes metrics of all routes of the neighbor, and one packet may
/// contain more than a hundred of them. The usual link has a few in a minute.
const COST_CHANGES: RateLimit = RateLimit::new(5, 20);
/// The limit does not matter for a neighbor with fewer routes: its changes are not much more
/// work than any other messages.
const MANY_ROUTES: usize = 100;
/// When a change which came too soon is looked at again.
const COST_DELAY: Btime = Btime::millis(200);

pub type NeighborId = Id<BabelNeighbor>;

pub struct BabelNeighbor {
    pub iface: IfaceId,
    pub addr: IpAddr,
    /// Networks with a route received from the neighbor.
    pub routes: EntrySet,
    /// Those which were not retracted. Only they depend on the cost, so a neighbor which has
    /// retracted many routes does not cause much work by its next packets.
    pub live: EntrySet,

    /// Cost of packets from the neighbor, which is sent to it.
    pub rxcost: u16,
    /// Cost of packets to the neighbor, received from it.
    pub txcost: u16,
    /// Cost used for metrics.
    pub cost: u16,
    pub smoothing: Smoothing,

    pub multicast: HelloHistory,
    pub unicast: HelloHistory,
    /// Expiration of an entry without any planned hello.
    pub initial_expiry: Option<Btime>,
    pub ihu_expiry: Option<Btime>,
    /// Hellos to be sent before the next IHU.
    pub ihu_countdown: i64,
    /// Time of the last IHU sent to it.
    pub last_ihu: Btime,

    /// Timestamp in the last hello and the time when it was received.
    pub last_timestamp: Option<(u32, Btime)>,
    /// Smoothed round trip time, zero when not known.
    pub srtt: Btime,
    /// Time of its last sample.
    rtt_measured: Btime,
    pub auth: PeerAuth,
    /// Limit of changes of the cost, and the time of one which had to be postponed.
    cost_changes: RateLimit,
    cost_change: Option<Btime>,
}

impl BabelNeighbor {
    pub fn new(iface: IfaceId, addr: IpAddr, now: Btime) -> BabelNeighbor {
        BabelNeighbor {
            iface,
            addr,
            routes: EntrySet::default(),
            live: EntrySet::default(),
            rxcost: INFINITY,
            txcost: INFINITY,
            cost: INFINITY,
            smoothing: Smoothing::default(),
            multicast: HelloHistory::default(),
            unicast: HelloHistory::default(),
            initial_expiry: Some(now + INITIAL_TIMEOUT),
            ihu_expiry: None,
            ihu_countdown: 0,
            last_ihu: Btime::ZERO,
            last_timestamp: None,
            srtt: Btime::ZERO,
            rtt_measured: Btime::ZERO,
            auth: PeerAuth::default(),
            cost_changes: COST_CHANGES,
            cost_change: None,
        }
    }
    /// The neighbor was started again and does not know us. What was received from it before
    /// is not valid any more.
    pub fn reset(&mut self, now: Btime) {
        (self.multicast, self.unicast) = (HelloHistory::default(), HelloHistory::default());
        (self.txcost, self.ihu_expiry) = (INFINITY, None);
        (self.last_timestamp, self.srtt) = (None, Btime::ZERO);
        self.initial_expiry = Some(now + INITIAL_TIMEOUT);
    }
    fn histories(&self) -> [&HelloHistory; 2] {
        [&self.multicast, &self.unicast]
    }
    /// Number of the last 16 hellos which were received.
    pub fn hellos(&self) -> u32 {
        self.histories().map(HelloHistory::received).into_iter().max().unwrap_or(0)
    }
    /// Was any hello received recently?
    pub fn is_heard(&self) -> bool {
        self.histories().iter().any(|h| h.count > 0)
    }
    /// Shall the next hello be accompanied by an IHU?
    pub fn wants_ihu(&self) -> bool {
        self.is_heard() && self.ihu_countdown <= 0
    }
    /// Were some of its regular hellos lost?
    pub fn is_lossy(&self) -> bool {
        self.multicast.received() < self.multicast.count
    }
    /// Has it promised another hello?
    fn is_scheduled(&self) -> bool {
        self.histories().iter().any(|h| h.expiry.is_some())
    }
    pub fn next_expiry(&self) -> Btime {
        let hello = self.histories().into_iter().filter_map(|h| h.expiry).min();
        hello.or(self.initial_expiry).unwrap_or(Btime::INFINITY)
    }
    pub fn metric(&self, advertised: u16) -> u16 {
        advertised.saturating_add(self.cost)
    }

    /// `babel_update_hello_history`
    pub fn receive_hello(&mut self, is_unicast: bool, seqno: Seqno, interval: Btime, now: Btime) -> Contact {
        let was_heard = self.is_heard();
        let history = if is_unicast { &mut self.unicast } else { &mut self.multicast };
        let had_history = history.count > 0;
        let is_continued = history.receive(seqno, interval, now);
        self.initial_expiry = (!self.is_scheduled()).then_some(now + INITIAL_TIMEOUT);
        match (was_heard, had_history && !is_continued) {
            (false, _) => Contact::New,
            (true, true) => Contact::Restarted,
            _ => Contact::Known,
        }
    }

    /// Update the round trip time by timestamps from an IHU: when our hello was
    /// sent, and when it was received by the clock of the neighbor.
    pub fn receive_timestamps(&mut self, sent: u32, received: u32, now: Btime, decay: u32) -> Option<Btime> {
        let (hello, _) = self.last_timestamp?;
        // How long the neighbor waited with the reply, and the whole time.
        let difference = |a: u32, b: u32| Btime::micros((a.wrapping_sub(b) as i32).into());
        let (waiting, total) = (difference(hello, received), difference(clock(now), sent));
        if [waiting, total].iter().any(|t| !(Btime::ZERO..=MAX_RTT).contains(t)) {
            return None;
        }
        let sample = (total - waiting).max(Btime::ZERO);
        self.srtt = if self.srtt.is_zero() {
            sample
        } else {
            let decay = i64::from(decay);
            (sample * decay + self.srtt * (256 - decay)) / 256
        };
        self.rtt_measured = now;
        Some(sample)
    }
    /// The neighbor may have stopped to send timestamps.
    pub fn forget_old_rtt(&mut self, now: Btime) {
        if self.rtt_measured + RTT_VALIDITY < now {
            self.srtt = Btime::ZERO;
        }
    }
}

impl BabelNeighbor {
    /// `babel_dump_neighbor`
    pub fn dump(&self, now: Btime, out: &mut Dump<'_>) {
        let after = |t: Option<Btime>| t.map_or(Btime::ZERO, |t| t - now);
        _ = writeln!(
            out,
            " Neighbor {} txcost {} hello_map {:x} next seqno {} expires {}/{}",
            self.addr,
            self.txcost,
            self.multicast.map,
            self.multicast.expected.0,
            after(self.multicast.expiry),
            after(self.ihu_expiry)
        );
    }
}

/// Clock for timestamps.
pub fn clock(t: Btime) -> u32 {
    t.to_us() as u32
}

/// What a hello or an answer to a challenge tells about a neighbor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Contact {
    New,
    Known,
    /// It has a new sequence of numbers or a new index of its packet counter.
    Restarted,
}

/// Which of the last hellos were received (RFC 8966, section A.1).
#[derive(Default, Debug)]
pub struct HelloHistory {
    /// The last one is the lowest bit.
    map: u16,
    /// Number of valid bits.
    count: u32,
    /// Number of the next one.
    expected: Seqno,
    interval: Btime,
    /// When the last one was received.
    last: Btime,
    /// When the next one is late, `None` when no other was promised.
    pub expiry: Option<Btime>,
}

impl HelloHistory {
    pub fn received(&self) -> u32 {
        self.map.count_ones()
    }
    /// Does a wired link work? By default, 2 of the last 3 hellos have to be received (RFC 8966, appendix
    /// B), so it is lost and found in a few intervals. The first hello is enough at the beginning.
    pub fn is_sufficient(&self, limit: Option<u32>) -> bool {
        if let Some(limit) = limit {
            return self.map != 0 && self.received() * 16 >= limit * self.count;
        }
        let last = (self.map & 0b111).count_ones();
        last > 0 && last + 1 >= self.count.min(3)
    }
    fn shift(&mut self, by: u32) {
        self.map = self.map.checked_shl(by).unwrap_or(0);
        self.count = (self.count + by).min(16);
    }

    /// Returns `false` when the number is not related to previous ones.
    fn receive(&mut self, seqno: Seqno, interval: Btime, now: Btime) -> bool {
        let ahead = u32::from(seqno.0.wrapping_sub(self.expected.0));
        let behind = 0x10000 - ahead;
        let is_continued = self.count > 0 && (ahead <= 16 || behind <= 16);
        if self.count == 0 || ahead == 0 {
            // Nothing is missing.
        } else if ahead <= 16 {
            // Some were lost, the sender has a shorter interval now.
            self.shift(ahead);
        } else if behind <= 16 {
            // The sender has a longer interval, so they were not lost.
            self.map = self.map.checked_shr(behind).unwrap_or(0);
            self.count = self.count.saturating_sub(behind);
        } else {
            (self.map, self.count) = (0, 0);
        }
        self.shift(1);
        self.map |= 1;
        (self.expected, self.last) = (seqno.next(), now);
        // Zero is for a hello out of schedule.
        if !interval.is_zero() {
            self.interval = interval;
            self.expiry = Some(now + interval * 3 / 2);
        }
        is_continued
    }

    /// Note hellos which have not come in time (`babel_expire_hello`). `false`
    /// when there are none.
    fn expire(&mut self, now: Btime) -> bool {
        let mut has_expired = false;
        while let Some(t) = self.expiry.filter(|t| *t <= now) {
            self.shift(1);
            self.expected = self.expected.next();
            has_expired = true;
            if self.map == 0 {
                *self = HelloHistory::default();
            } else {
                self.expiry = Some(t + self.interval);
            }
        }
        has_expired
    }
}

/// Costs of a link.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Costs {
    rx: u16,
    /// Without the part caused by the round trip time.
    tx: u16,
}

impl BabelNeighbor {
    /// Compute costs from received hellos.
    fn costs(&self, cf: &IfaceConfig) -> Costs {
        let unusable = Costs { rx: INFINITY, tx: INFINITY };
        if cf.ty == IfaceType::Wireless {
            // ETX, RFC 8966, section A.2.2.
            //
            // alpha  = probability of successful transmission seen by the neighbor
            // beta   = the same for the other direction, seen by us
            // rxcost = our nominal cost / beta
            // txcost = nominal cost of the neighbor / (alpha * beta)
            //        = received txcost / beta
            //
            // Lost unicast packets are repeated by the link layer, so they are used
            // only when there is nothing better.
            let h = if self.multicast.count > 0 { &self.multicast } else { &self.unicast };
            if h.received() == 0 {
                return unusable;
            }
            let by_beta = |c: u16| (u32::from(c) * h.count / h.received()).min(INFINITY.into()) as u16;
            return Costs { rx: by_beta(cf.rxcost), tx: by_beta(self.txcost) };
        }
        // The link is up when one of histories says so (k-out-of-j link sensing,
        // section A.2.1). Hellos out of schedule matter until regular ones come, otherwise
        // they would hide that some of those are missing.
        let regular = self.histories().into_iter().filter(|h| h.expiry.is_some());
        let last_regular = regular.map(|h| h.last).max().unwrap_or(Btime::ZERO);
        let is_good =
            |h: &&HelloHistory| h.is_sufficient(cf.limit) && (h.expiry.is_some() || h.last >= last_regular);
        if self.histories().iter().any(is_good) {
            Costs { rx: cf.rxcost, tx: self.txcost }
        } else {
            unusable
        }
    }
    /// Cost of a long round trip time.
    fn rtt_cost(&self, cf: &IfaceConfig) -> u16 {
        if self.srtt <= cf.rtt_min {
            return 0;
        }
        let part = (self.srtt.min(cf.rtt_max) - cf.rtt_min).to_us();
        let whole = (cf.rtt_max - cf.rtt_min).to_us().max(1);
        (i64::from(cf.rtt_cost) * part / whole) as u16
    }
}

impl Babel {
    pub(crate) fn find_neighbor(&self, ifa: IfaceId, addr: IpAddr) -> Option<NeighborId> {
        self.ifaces.get(ifa)?.by_addr.get(&addr).copied()
    }
    /// `babel_get_neighbor`
    pub(crate) fn get_neighbor(&mut self, core: &mut Core, ifa: IfaceId, addr: IpAddr) -> Option<NeighborId> {
        if let Some(n) = self.find_neighbor(ifa, addr) {
            return Some(n);
        }
        let i = self.ifaces.get_mut(ifa)?;
        if i.neighbors.len() >= MAX_NEIGHBORS {
            let name = i.iface.name.clone();
            self.log_packet(core, Level::Remote, format_args!("Too many neighbors on {name}, {addr} ignored"));
            return None;
        }
        trace!(core, self.id, D_EVENTS, "New neighbor {addr} on {}", i.iface.name);
        let n = self.neighbors.insert(BabelNeighbor::new(ifa, addr, core.now()));
        i.neighbors.push(n);
        i.by_addr.insert(addr, n);
        self.check_at(core, core.now() + INITIAL_TIMEOUT);
        Some(n)
    }
    /// `babel_flush_neighbor`
    pub(crate) fn remove_neighbor(&mut self, core: &mut Core, id: NeighborId) {
        let Some(n) = self.neighbors.get(id) else { return };
        let name = self.ifaces.get(n.iface).map_or("", |i| &i.iface.name);
        trace!(core, self.id, D_EVENTS, "Removing neighbor {} on {name}", n.addr);
        let (ifa, addr, routes) = (n.iface, n.addr, n.routes.to_vec());
        for e in routes {
            self.retract_route(core, e, id);
            self.remove_route(e, id);
        }
        if let Some(i) = self.ifaces.get_mut(ifa) {
            i.neighbors.retain(|n| *n != id);
            i.by_addr.remove(&addr);
        }
        self.neighbors.remove(id);
    }

    /// `babel_update_cost`
    pub(crate) fn update_cost(&mut self, core: &mut Core, id: NeighborId) {
        let Some(n) = self.neighbors.get_mut(id) else { return };
        let Some(ifa) = self.ifaces.get(n.iface) else { return };
        n.smoothing = self.cf.spec::<BabelConfig>().smoothing(ifa.cf.hello_interval);
        let mut costs = Costs { rx: INFINITY, tx: INFINITY };
        if ifa.is_up {
            costs = n.costs(&ifa.cf);
            let rtt_cost = n.rtt_cost(&ifa.cf);
            if rtt_cost > 0 && n.is_heard() {
                costs.tx = costs.tx.saturating_add(rtt_cost);
                trace!(
                    core,
                    self.id,
                    D_EVENTS,
                    "Added RTT cost {rtt_cost} to nbr {} on {} with srtt {} ms",
                    n.addr,
                    ifa.iface.name,
                    n.srtt * 1000
                );
            }
            // The neighbor may tell zero, but a metric has to grow on every link. Otherwise
            // everybody would choose that neighbor, and there could be loops (section 3.4.3).
            costs.tx = costs.tx.max(1);
        }
        // The neighbor has to know about a change, so send IHU with the next hello.
        if costs.rx != n.rxcost {
            n.rxcost = costs.rx;
            n.ihu_countdown = 0;
        }
        n.cost_change = None;
        if costs.tx == n.cost {
            return;
        }
        let later = core.now() + COST_DELAY;
        if n.live.len() >= MANY_ROUTES && n.cost_changes.limit(core.now()) {
            n.cost_change = Some(later);
            return self.check_at(core, later);
        }
        trace!(
            core,
            self.id,
            D_EVENTS,
            "Cost of nbr {} on {} changed from {} to {}",
            n.addr,
            ifa.iface.name,
            n.cost,
            costs.tx
        );
        n.cost = costs.tx;
        for e in n.live.to_vec() {
            self.update_metric(core, e, id);
        }
    }

    /// Find neighbors which were not heard in time. Returns the time of the next
    /// check (`babel_expire_neighbors`).
    pub(crate) fn expire_neighbors(&mut self, core: &mut Core, now: Btime) -> Btime {
        let mut next = Btime::INFINITY;
        let all: Vec<_> = self.iface_order.iter().flat_map(|i| self.ifaces[*i].neighbors.clone()).collect();
        for id in all {
            self.expire_neighbor(core, id, now);
            let Some(n) = self.neighbors.get(id) else { continue };
            let times = [n.multicast.expiry, n.unicast.expiry, n.ihu_expiry, n.initial_expiry, n.cost_change];
            next = times.into_iter().flatten().fold(next, Btime::min);
        }
        next
    }
    fn expire_neighbor(&mut self, core: &mut Core, id: NeighborId, now: Btime) {
        let has_passed = |t: Option<Btime>| t.is_some_and(|t| t <= now);
        let n = &mut self.neighbors[id];
        let name = self.ifaces.get(n.iface).map_or("", |i| &i.iface.name);
        let is_ihu_old = has_passed(n.ihu_expiry);
        if is_ihu_old {
            // `babel_expire_ihu`
            trace!(core, self.id, D_EVENTS, "IHU from nbr {} on {name} expired", n.addr);
            (n.txcost, n.ihu_expiry) = (INFINITY, None);
        }
        let is_hello_old = n.multicast.expire(now) | n.unicast.expire(now);
        if is_hello_old {
            if !n.is_scheduled() {
                // Only hellos out of schedule are left, which do not expire themselves.
                n.initial_expiry = Some(now + INITIAL_TIMEOUT);
            }
            trace!(
                core,
                self.id,
                D_EVENTS,
                "Hello from nbr {} on {name} expired, {} left",
                n.addr,
                n.hellos()
            );
        }
        if has_passed(n.initial_expiry) || is_hello_old && !n.is_heard() {
            self.remove_neighbor(core, id);
        } else if is_ihu_old || is_hello_old || has_passed(n.cost_change) {
            self.update_cost(core, id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Btime = Btime::secs(1);

    fn history(seqnos: &[u16]) -> HelloHistory {
        let mut h = HelloHistory::default();
        for s in seqnos {
            h.receive(Seqno(*s), S, Btime::ZERO);
        }
        h
    }

    #[test]
    fn received_hellos() {
        let h = history(&[0xffff, 0, 1]);
        assert_eq!((h.map, h.count, h.expected), (0b111, 3, Seqno(2)));
        let h = history(&[1, 2, 5]);
        assert_eq!((h.map, h.count), (0b11001, 5));
        // The history is lost when the difference is too large.
        let h = history(&[1, 2, 18 + 1]);
        assert_eq!((h.map, h.count), (1, 16));
        let h = history(&[1, 2, 20]);
        assert_eq!((h.map, h.count), (1, 1));
        let h = history(&[100, 101, 50]);
        assert_eq!((h.map, h.count), (1, 1));
        let h = history(&(1..40).collect::<Vec<_>>());
        assert_eq!((h.map, h.count), (0xffff, 16));
    }

    /// A hello which comes late is counted once, as is one which is lost.
    #[test]
    fn late_and_lost_hellos() {
        let mut h = history(&[1, 2, 3]);
        assert!(!h.expire(S));
        assert!(h.expire(S * 3 / 2));
        assert_eq!((h.map, h.count, h.expected), (0b1110, 4, Seqno(5)));
        assert_eq!(h.expiry, Some(S * 5 / 2));

        h.receive(Seqno(4), S, S * 2);
        assert_eq!((h.map, h.count, h.expected), (0b1111, 4, Seqno(5)));
        assert_eq!(h.expiry, Some(S * 7 / 2));

        assert!(h.expire(S * 7 / 2));
        h.receive(Seqno(6), S, S * 4);
        assert_eq!((h.map, h.count, h.expected), (0b111101, 6, Seqno(7)));
    }

    #[test]
    fn expiration_of_all_hellos() {
        let mut h = history(&[1, 2]);
        assert!(h.expire(S * 10));
        assert_eq!(h.received(), 2);
        assert!(h.expire(S * 100));
        assert_eq!((h.map, h.count, h.expiry), (0, 0, None));
    }

    /// Hellos out of schedule prove connectivity, but the timer is not affected.
    #[test]
    fn unscheduled_hellos() {
        let mut h = history(&[1]);
        h.receive(Seqno(2), Btime::ZERO, S);
        assert_eq!((h.map, h.expiry), (0b11, Some(S * 3 / 2)));

        let mut n = BabelNeighbor::new(IfaceId::NONE, IpAddr::NONE, Btime::ZERO);
        n.receive_hello(false, Seqno(7), Btime::ZERO, S);
        assert_eq!((n.multicast.expiry, n.initial_expiry), (None, Some(S * 61)));
        n.receive_hello(true, Seqno(1), S * 4, S * 2);
        assert_eq!((n.unicast.expiry, n.initial_expiry, n.next_expiry()), (Some(S * 8), None, S * 8));
        assert_eq!(n.hellos(), 1);
    }

    fn neighbor(multicast: &[u16], unicast: &[u16]) -> BabelNeighbor {
        let mut n = BabelNeighbor::new(IfaceId::NONE, IpAddr::NONE, Btime::ZERO);
        (n.multicast, n.unicast, n.txcost) = (history(multicast), history(unicast), 100);
        n
    }

    #[test]
    fn link_sensing() {
        let cf = IfaceConfig { rxcost: 96, ..IfaceConfig::for_tests(IfaceType::Wired) };
        let good = Costs { rx: 96, tx: 100 };
        let bad = Costs { rx: INFINITY, tx: INFINITY };
        // The original wants 12 of 16.
        let old = IfaceConfig { limit: Some(12), ..cf.clone() };
        for (hellos, cost, old_cost) in [
            (&[1][..], good, good),
            (&[1, 3], good, bad),
            (&[1, 4], bad, bad),
            (&[1, 4, 5], good, bad),
            (&[1, 2, 3, 4, 5, 6, 7, 10], bad, good),
            (&[1, 2, 3, 4, 5, 6, 7, 10, 11], good, good),
            (&[1, 2, 3, 4, 6, 8, 10, 12, 14, 16], good, bad),
        ] {
            let n = neighbor(hellos, &[]);
            assert_eq!([n.costs(&cf), n.costs(&old)], [cost, old_cost], "{hellos:?}");
        }
        let cf = old;
        assert_eq!(neighbor(&[], &[]).costs(&cf), bad);
        assert_eq!(neighbor(&[1], &[]).costs(&cf), good);
        assert_eq!(neighbor(&[1, 2, 3, 5], &[]).costs(&cf), good);
        assert_eq!(neighbor(&[1, 2, 5], &[]).costs(&cf), bad);
        // One of histories is enough.
        assert_eq!(neighbor(&[1, 2, 5], &[1]).costs(&cf), good);
        assert_eq!(neighbor(&[], &[1, 2]).costs(&cf), good);
        assert_eq!(neighbor(&[1, 2, 5], &[]).hellos(), 3);
        // One out of schedule matters until the next regular one.
        let mut n = neighbor(&[1, 2, 5], &[]);
        n.unicast.receive(Seqno(1), Btime::ZERO, S);
        assert_eq!(n.costs(&cf), good);
        n.multicast.receive(Seqno(6), S, S * 2);
        assert_eq!(n.costs(&cf), bad);
    }

    #[test]
    fn expected_transmissions() {
        let cf = IfaceConfig { rxcost: 256, ..IfaceConfig::for_tests(IfaceType::Wireless) };
        assert_eq!(neighbor(&[1, 2], &[]).costs(&cf), Costs { rx: 256, tx: 100 });
        assert_eq!(neighbor(&[1, 4], &[]).costs(&cf), Costs { rx: 512, tx: 200 });
        assert_eq!(neighbor(&[1, 4], &[1]).costs(&cf), Costs { rx: 512, tx: 200 });
        assert_eq!(neighbor(&[], &[1]).costs(&cf), Costs { rx: 256, tx: 100 });
        let mut n = neighbor(&[1, 16], &[]);
        n.txcost = INFINITY;
        assert_eq!(n.costs(&cf), Costs { rx: 2048, tx: INFINITY });
    }

    #[test]
    fn round_trip_time() {
        let mut n = neighbor(&[1], &[]);
        assert_eq!(n.receive_timestamps(0, 0, S, 128), None);
        // Clocks are not related and overflow. The neighbor waited for 100 us.
        n.last_timestamp = Some((50, S));
        let now = Btime::micros((1 << 32) + 200);
        assert_eq!(
            n.receive_timestamps(0u32.wrapping_sub(100), 0u32.wrapping_sub(50), now, 128),
            Some(Btime(200))
        );
        assert_eq!(n.receive_timestamps(100, 0u32.wrapping_sub(50), now, 128), Some(Btime(0)));
        assert_eq!(n.srtt, Btime(100));
        assert_eq!(n.receive_timestamps(300, 0, now, 128), None);
        assert_eq!(n.receive_timestamps(0, 100, now, 128), None);
        assert_eq!(n.srtt, Btime(100));

        // Results do not fit into 32 bits.
        n.last_timestamp = Some((0, S));
        n.srtt = Btime::secs(500);
        assert_eq!(n.receive_timestamps(0, 0, Btime::secs(400), 256), Some(Btime::secs(400)));
        assert_eq!(n.srtt, Btime::secs(400));
        n.forget_old_rtt(Btime::secs(400) + RTT_VALIDITY);
        assert_eq!(n.srtt, Btime::secs(400));
        n.forget_old_rtt(Btime::secs(401) + RTT_VALIDITY);
        assert_eq!(n.srtt, Btime::ZERO);
    }

    #[test]
    fn cost_of_round_trip_time() {
        let cf = IfaceConfig {
            rtt_cost: 60000,
            rtt_min: S,
            rtt_max: S * 11,
            ..IfaceConfig::for_tests(IfaceType::Tunnel)
        };
        let cost = |srtt| {
            let mut n = neighbor(&[1], &[]);
            n.srtt = srtt;
            n.rtt_cost(&cf)
        };
        assert_eq!([cost(Btime::ZERO), cost(S), cost(S * 6)], [0, 0, 30000]);
        assert_eq!([cost(S * 11), cost(S * 600)], [60000, 60000]);
    }
}
