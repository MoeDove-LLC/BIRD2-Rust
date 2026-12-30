//! Protocol `aggregator`: explicit aggregation of routes (`proto/aggregator`).
//!
//! Routes exported from the source table are put into groups (buckets) where all
//! attributes and expressions chosen by `aggregate on` have the same values. For
//! each group, the filter `merge by` makes one route from all of its routes, which is
//! imported to the peer table.
//!
//! The merged route has the source of the newest route in the group, as if it came
//! from the same protocol. That is not possible when the peer table has another
//! route from that source: then the aggregator itself is the source. This includes
//! the case when both tables are the same one.
//!
//! Without `aggregate to`, a group has routes of one network and it is merged after
//! every change. Groups of a whole range of networks may be large, so they are
//! merged later in the background, after more changes at once.

mod config;
mod group;
mod networks;
mod store;

use bird_core::aspath;
use bird_core::attrs::{ea_code, EA_BGP_COMMUNITY, EA_BGP_ORIGIN};
use bird_core::filter::{copy_common, KeyBytes, KeyError};
use bird_core::lib::prefetch::prefetch;
use bird_core::log::RateLimit;
use bird_core::log_rl;
use bird_core::prelude::*;
use bird_core::sets;
use config::{AggregatorConfig, DESTINATION, SOURCE};
use group::{Key, Routes};
use hashbrown::{DefaultHashBuilder, HashTable};
use std::collections::VecDeque;
use std::hash::BuildHasher;
use std::num::NonZeroU64;
use store::{Blocks, Store};

/// Class to be registered in the core.
pub static AGGREGATOR: ProtoClass = ProtoClass {
    name: "Aggregator",
    template: "aggregator",
    id: ProtoClassId::Aggregator,
    preference: 1,
    // There are no blocks of channels.
    channel_mask: &[],
    start_keywords: &["aggregator"],
    attrs: &[],
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Aggregator::new(core, pid, cf)),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// A larger group is merged at most once in [`LARGE_GROUP_DELAY`]. The filter reads all of its
/// routes every time, and a neighbor may send any number of paths to one network.
const LARGE_GROUP: usize = 1000;
const LARGE_GROUP_DELAY: Btime = Btime::secs(1);
/// Routes merged in one run of the event.
const BATCH: usize = 4096;

struct Bucket {
    key: Key,
    routes: Routes,
    /// Source of the merged route in the peer table.
    announced: Option<Rc<RteSrc>>,
    /// Waiting to be merged in the background.
    is_waiting: bool,
    /// It was large when it was merged the last time, so the merged route has a source of its own.
    is_large: bool,
}

/// Position of a route from the source table.
#[derive(Clone, Copy)]
struct Place {
    bucket: u32,
    number: NonZeroU64,
}

struct Aggregator {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    source: ChannelId,
    destination: ChannelId,
    buckets: Store<Bucket>,
    /// Buckets with hashes of their keys, which are then not read when the table grows.
    by_key: HashTable<(u32, u32)>,
    hasher: DefaultHashBuilder,
    /// Exported routes by their identifiers in the source table.
    routes: Blocks<Place>,
    /// Number of the last added route.
    last_number: NonZeroU64,
    /// Buckets to be merged by the event now, or when the timer expires.
    waiting: VecDeque<u32>,
    delayed: Vec<u32>,
    event: EventId,
    timer: TimerId,
    log_limit: RateLimit,
}

const EA_BGP_AS_PATH: EaCode = ea_code(ProtoClassId::Bgp, 2);
const EA_BGP_ATOMIC_AGGR: EaCode = ea_code(ProtoClassId::Bgp, 6);
const EA_BGP_AGGREGATOR: EaCode = ea_code(ProtoClassId::Bgp, 7);

fn asns(a: &Rta) -> impl Iterator<Item = u32> + '_ {
    aspath::asns(a.eattrs.get_data(EA_BGP_AS_PATH).map_or(&[], |d| d))
}
fn communities(a: &Rta) -> impl Iterator<Item = u32> + '_ {
    sets::iter(a.eattrs.get_data(EA_BGP_COMMUNITY).map_or(&[], |d| d))
}
/// For quick searches, as a neighbor may send thousands of values with every component.
fn sorted(values: impl Iterator<Item = u32>) -> Vec<u32> {
    let mut list: Vec<u32> = values.collect();
    list.sort_unstable();
    list
}

/// Does an aggregate lack AS numbers or communities of its components, or was one of them such an
/// aggregate itself? It gets ATOMIC_AGGREGATE then (RFC 4271 5.1.6 and 9.2.2.2, RFC 1997).
fn is_atomic(new: &Rta, routes: &Routes) -> bool {
    let (path, list) = (sorted(asns(new)), sorted(communities(new)));
    let is_marked = |a: &Rta| a.eattrs.find(EA_BGP_ATOMIC_AGGR).is_some();
    let lacks_asn = |a| asns(a).any(|n| path.binary_search(&n).is_err());
    let lacks_community = |a| communities(a).any(|c| list.binary_search(&c).is_err());
    routes.iter().map(|r| &*r.attrs).any(|a| is_marked(a) || lacks_asn(a) || lacks_community(a))
}

/// NO_EXPORT, NO_ADVERTISE, NO_EXPORT_SUBCONFED and LLGR_STALE
const RESTRICTIONS: [u32; 4] = [0xffff_ff01, 0xffff_ff02, 0xffff_ff03, 0xffff_0006];

/// A community which forbids to announce the route holds for the merged one when a component received
/// by BGP has it, too (RFC 1997). Otherwise the filter has added it for the neighbor. BGP knows
/// which of both it is by the mark of the attributes, see [`Rta::is_from_bgp_neighbor`].
fn mark_communities(new: &mut Rte, routes: &Routes) {
    let list = |a: &Rta| a.eattrs.get_data(EA_BGP_COMMUNITY).cloned();
    let Some(list) = list(&new.attrs) else { return };
    let present: Vec<u32> = RESTRICTIONS.into_iter().filter(|c| sets::contains(&list, *c)).collect();
    if present.is_empty() {
        return;
    }
    let is_restricted = |a: &Rta| {
        let list = a.eattrs.get_data(EA_BGP_COMMUNITY).filter(|_| a.is_from_bgp_neighbor());
        list.is_some_and(|l| present.iter().any(|c| sets::contains(l, *c)))
    };
    let is_own = !routes.iter().any(|r| is_restricted(&r.attrs));
    let attrs = new.attrs_mut().eattrs.iter_mut();
    attrs.filter(|a| matches!(a.id, EA_BGP_ORIGIN | EA_BGP_COMMUNITY)).for_each(|a| a.originated = is_own);
}

/// Attributes of an aggregate which follow from those of its components, unless the filter has set or
/// unset them.
fn complete_aggregate(new: &mut Rte, routes: &Routes) {
    let is_missing = |id| new.attrs.eattrs.find_any(id).is_none();
    let (needs_origin, needs_mark) = (is_missing(EA_BGP_ORIGIN), is_missing(EA_BGP_ATOMIC_AGGR));
    // One which is less certain has a greater number (RFC 4271 9.2.2.2). BGP adds the least one, IGP.
    let origins = routes.iter().map(|r| r.attrs.eattrs.get_int(EA_BGP_ORIGIN, 0));
    let origin = origins.max().filter(|o| needs_origin && *o != 0);
    let is_atomic = needs_mark && is_atomic(&new.attrs, routes);
    let mut set = |id, ty, val| {
        const TRANSITIVE: u8 = 0x40;
        new.attrs_mut().eattrs.set(Eattr { originated: true, ..Eattr::new(id, TRANSITIVE, ty, val) });
    };
    if let Some(origin) = origin {
        set(EA_BGP_ORIGIN, EaType::Int, origin.into());
    }
    if is_atomic {
        // BGP adds AGGREGATOR, as it knows the number of our AS.
        set(EA_BGP_ATOMIC_AGGR, EaType::Opaque, Adata::from(&[][..]).into());
    }
}

/// Hash for the table from the stored half of it, as the highest bits matter too.
fn spread(hash: u32) -> u64 {
    u64::from(hash).wrapping_mul(0x9e37_79b9_7f4a_7c15)
}

impl Aggregator {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Aggregator {
        let [source, destination] = [SOURCE, DESTINATION].map(|i| {
            let ch = core.proto_add_channel(id, &cf.channels[i]);
            core.channels[ch].reloadable = true;
            ch
        });
        // Both channels are equal, even those of MPLS tables.
        core.protos[id].mpls_channel = None;
        core.protos[id].wants = Wants::ROUTES;
        // Only merged routes, see `preexport`
        core.protos[id].rejects_own = true;
        Aggregator {
            id,
            cf: cf.clone(),
            source,
            destination,
            buckets: Store::new(),
            by_key: HashTable::new(),
            hasher: DefaultHashBuilder::default(),
            routes: Blocks::new(),
            last_number: NonZeroU64::MIN,
            waiting: VecDeque::new(),
            delayed: vec![],
            event: EventId::NONE,
            timer: TimerId::NONE,
            log_limit: RateLimit::log_default(),
        }
    }
    fn config(&self) -> &AggregatorConfig {
        self.cf.spec()
    }

    fn hash(&self, key: &Key) -> u32 {
        self.hasher.hash_one(key) as u32
    }

    /// Values of all keys except the network.
    fn values(&mut self, core: &Core, n: &NetAddr, r: &Rte) -> KeyBytes {
        let mut out = KeyBytes::new();
        let cf = self.cf.clone();
        for k in cf.spec::<AggregatorConfig>().keys.iter().filter(|k| !k.is_net()) {
            let Err(e) = k.write(core, n, r, &mut out) else { continue };
            let from = &r.src.proto_name.borrow();
            let channel = core.channels.get(r.sender(core)).map_or("", |c| &c.name);
            let limit = &mut self.log_limit;
            match e {
                KeyError::ModifiesRoute => {
                    log_rl!(limit, Warn, "Aggregator rule modifies the route, reverting");
                    continue;
                }
                KeyError::Failed => log_rl!(
                    limit,
                    Warn,
                    "{from}.{channel}: Wrong number of items left on stack after evaluation of aggregation list"
                ),
                KeyError::Unsupported(ty) => log_rl!(
                    limit,
                    Warn,
                    "{from}.{channel}: Expression evaluated to type {ty} unsupported by aggregator. Store this value as a custom attribute instead"
                ),
            }
            out.push(0);
        }
        out
    }

    /// Put a route into its bucket.
    fn insert(&mut self, core: &Core, n: &NetAddr, r: Rte) -> Place {
        let key = Key { net: self.config().networks.find(n), values: self.values(core, n, &r) };
        let hash = self.hash(&key);
        let known = self.by_key.find(spread(hash), |e| e.0 == hash && self.buckets[e.1].key == key);
        let bucket = match known {
            Some(e) => e.1,
            None => {
                let new = Bucket { key, routes: Routes::default(), announced: None, is_waiting: false, is_large: false };
                let id = self.buckets.insert(new);
                self.by_key.insert_unique(spread(hash), (hash, id), |e| spread(e.0));
                id
            }
        };
        let number = self.last_number.saturating_add(1);
        self.last_number = number;
        let own_net = self.config().networks.is_used().then(|| n.clone());
        self.buckets[bucket].routes.push(number.get(), own_net, r);
        Place { bucket, number }
    }

    /// Merge the bucket now or later, after its change.
    fn changed(&mut self, core: &mut Core, id: u32) {
        let has_networks = self.config().networks.is_used();
        let b = &mut self.buckets[id];
        // Another group of the same network may choose the source of a route which has moved there,
        // so a group waits only when it does not use such a source.
        if !has_networks && !(b.is_large && b.routes.len() >= LARGE_GROUP) {
            return self.merge(core, id);
        }
        if std::mem::replace(&mut b.is_waiting, true) {
            return;
        }
        if b.routes.len() < LARGE_GROUP {
            self.waiting.push_back(id);
            core.event_schedule(self.event);
        } else {
            self.delayed.push(id);
            if !core.timer_active(self.timer) {
                core.timer_start(self.timer, LARGE_GROUP_DELAY);
            }
        }
    }
    /// Merge all buckets again.
    fn merge_all(&mut self, core: &mut Core) {
        for (id, b) in self.buckets.iter_mut() {
            if !std::mem::replace(&mut b.is_waiting, true) {
                self.waiting.push_back(id);
            }
        }
        core.event_schedule(self.event);
    }
    fn merge_waiting(&mut self, core: &mut Core) {
        let mut done = 0;
        while done < BATCH {
            let Some(id) = self.waiting.pop_front() else { return };
            let Some(b) = self.buckets.get_mut(id) else { continue };
            b.is_waiting = false;
            done += b.routes.len().max(1);
            self.merge(core, id);
        }
        core.event_schedule(self.event);
    }
    fn merge_delayed(&mut self, core: &mut Core) {
        self.waiting.extend(self.delayed.drain(..));
        core.event_schedule(self.event);
    }

    /// Announce a new merged route, or remove the bucket if it is empty
    /// (`aggregator_bucket_update`).
    fn merge(&mut self, core: &mut Core, id: u32) {
        let Some(b) = self.buckets.get(id) else { return };
        let (n, old) = (b.key.net.clone(), b.announced.clone());
        let is_large = b.routes.len() >= LARGE_GROUP;
        let new = b.routes.newest().and_then(|newest| {
            let src = match &old {
                Some(src) if !is_large && Rc::ptr_eq(src, &newest.src) => src.clone(),
                _ if is_large => core.rt_get_source(self.id, id.into()),
                _ => self.source_of(core, id, &n, newest),
            };
            self.make_route(core, &n, newest, &b.routes, &src)
        });
        if b.routes.len() == 0 {
            let hash = self.hash(&b.key);
            if let Ok(e) = self.by_key.find_entry(spread(hash), |e| e.1 == id) {
                e.remove();
            }
            if self.by_key.capacity() > 4 * self.by_key.len() + 1024 {
                self.by_key.shrink_to(2 * self.by_key.len(), |e| spread(e.0));
            }
            self.buckets.remove(id);
        } else {
            let b = &mut self.buckets[id];
            (b.announced, b.is_large) = (new.as_ref().map(|r| r.src.clone()), is_large);
        }
        // The previous source tells which route is replaced.
        if let Some(src) = old.or_else(|| new.as_ref().map(|r| r.src.clone())) {
            core.rte_update_later(self.destination, n, new, src);
        }
    }

    /// Source of the merged route.
    fn source_of(&self, core: &mut Core, id: u32, n: &NetAddr, newest: &Rte) -> Rc<RteSrc> {
        let table = core.channels[self.destination].table;
        // Several groups may choose the same source when they are not merged at once.
        let is_own = self.config().networks.is_used() || table == core.channels[self.source].table;
        if is_own || self.is_source_used(core, table, n, &newest.src) {
            core.rt_get_source(self.id, id.into())
        } else {
            newest.src.clone()
        }
    }
    /// Has anybody else imported a route from the source?
    fn is_source_used(&self, core: &Core, table: TableId, n: &NetAddr, src: &Rc<RteSrc>) -> bool {
        let t = &core.tables[table];
        let imports = |c: &ChannelId| *c != self.destination && core.channels[*c].stats.imp_routes != 0;
        // Usually, this is the only protocol which uses the table.
        if t.channels.len() < 8 && !t.channels.iter().any(imports) {
            return false;
        }
        let is_foreign = |r: &Rte| Rc::ptr_eq(&r.src, src) && r.sender_proto(core) != self.id;
        t.fib.find(n).is_some_and(|net| net.routes.iter().any(is_foreign))
    }

    fn make_route(
        &self,
        core: &Core,
        n: &NetAddr,
        newest: &Rte,
        routes: &Routes,
        src: &Rc<RteSrc>,
    ) -> Option<Rte> {
        let c = self.config();
        let no_dest = if n.net_type().is_in(NetMask::DEST) { Rtd::Unreachable } else { Rtd::None };
        let mut a = Rta::new(Rts::Aggregated, Scope::Universe, no_dest);
        if c.has_preference {
            a.pref = core.channels[self.destination].preference;
        }
        copy_common(&c.keys, &newest.attrs, &mut a);
        let is_aggregate = routes.are_aggregated(n);
        if is_aggregate {
            // It tells who has made a component.
            a.eattrs.remove(EA_BGP_AGGREGATOR);
        }

        let FilterRef::Filter(merge) = &c.merge else { return None };
        let mut new = Rte::new(a, src);
        let args = [Val::RoutesBlock(routes.list(n))];
        if core.f_run_args(merge, n, &mut new, &args, false) != FilterResult::Accept {
            return None;
        }
        // The destination was chosen without a next hop, or the other way round.
        let has_nexthop = new.attrs.nexthop().is_some_and(|nh| nh.iface.is_some());
        if new.attrs.dest == Rtd::Unicast && !has_nexthop {
            new.attrs_mut().dest = no_dest;
        }
        if new.attrs.dest != Rtd::Unicast && !new.attrs.nh.is_empty() {
            new.attrs_mut().nh.clear();
        }
        if is_aggregate {
            complete_aggregate(&mut new, routes);
        }
        mark_communities(&mut new, routes);
        Some(new)
    }
}

impl Proto for Aggregator {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.event = core.event_new(Owner::Proto(self.id), proto_hook(self.id, Aggregator::merge_waiting));
        self.timer = core.timer_new(
            Owner::Proto(self.id),
            Btime(0),
            Btime(0),
            proto_hook(self.id, Aggregator::merge_delayed),
        );
        PState::Up
    }
    fn shutdown(&mut self, _: &mut Core) -> PState {
        self.buckets = Store::new();
        self.by_key = HashTable::new();
        self.routes = Blocks::new();
        self.waiting.clear();
        self.delayed.clear();
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        trace!(core, self.id, D_EVENTS, "Reconfiguring");
        let (old, cf) = (self.config(), new.spec::<AggregatorConfig>());
        let same_keys =
            old.keys.len() == cf.keys.len() && old.keys.iter().zip(&*cf.keys).all(|(a, b)| a.same(b));
        if !same_keys || old.networks != cf.networks {
            return false;
        }
        let is_changed = !old.merge.same(&cf.merge) || old.has_preference != cf.has_preference;
        let (source, destination) = (self.source, self.destination);
        if !core.channel_reconfigure(self, source, &new.channels[SOURCE])
            || !core.channel_reconfigure(self, destination, &new.channels[DESTINATION])
        {
            return false;
        }
        self.cf = new.clone();
        if is_changed {
            self.merge_all(core);
        }
        true
    }

    fn preexport(&mut self, _: &mut Core, ch: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        if r.sender == self.destination {
            return PreExport::Reject;
        }
        if r.attrs.source == Rts::Aggregated && ch == self.source {
            log_rl!(
                &mut self.log_limit,
                Err,
                "Multiple aggregations of the same route not supported in BIRD 2."
            );
            return PreExport::Reject;
        }
        PreExport::Process
    }
    fn prefetch(&self, ch: ChannelId, routes: &mut dyn Iterator<Item = (&NetAddr, &Rte)>) {
        /// Groups of a smaller table are in the cache anyway.
        const MIN: usize = 4096;
        if ch != self.source || self.by_key.len() < MIN {
            return;
        }
        let place = |(_, r): (&NetAddr, &Rte)| self.routes.get(r.id).copied();
        for bucket in routes.filter_map(|r| self.buckets.get(place(r)?.bucket)) {
            prefetch(&bucket.key);
            prefetch(&bucket.routes);
            prefetch(&bucket.announced);
        }
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        let Some(id) = new.or(old).map(|r| r.id).filter(|_| ch == self.source) else { return };
        let new = new.map(|r| {
            let mut r = r.clone();
            r.attrs = core.rta_lookup(r.attrs);
            r
        });
        let old = self.routes.get(id).copied();
        let stored = old.and_then(|p| self.buckets.get(p.bucket)?.routes.get(p.number.get()));
        if stored.zip(new.as_ref()).is_some_and(|(a, b)| Rc::ptr_eq(&a.attrs, &b.attrs)) {
            return;
        }
        let new = new.map(|r| self.insert(core, n, r));
        match new {
            Some(p) => self.routes.set(id, p),
            None => drop(self.routes.take(id)),
        }
        // The source of the route may move from the old bucket to the new one.
        if let Some(p) = old {
            self.buckets[p.bucket].routes.remove(p.number.get());
            self.changed(core, p.bucket);
        }
        if let Some(p) = new.filter(|p| old.is_none_or(|o| o.bucket != p.bucket)) {
            self.changed(core, p.bucket);
        }
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        if ch == self.destination {
            self.merge_all(core);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// There are as many of them as routes.
    #[test]
    fn sizes() {
        assert_eq!((size_of::<Option<Bucket>>(), size_of::<Option<Place>>()), (104, 16));
    }
}
