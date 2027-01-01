//! Protocol `aggregator`: explicit aggregation of routes (`proto/aggregator`).
//!
//! Routes exported from the source table are put into groups (buckets) where all
//! attributes and expressions chosen by `aggregate on` have the same values. For
//! each group, the filter `merge by` makes one route from all of its routes, which is
//! imported to the peer table.
//!
//! Each group owns a distinct source until its last member is gone. Neither a
//! change of member order nor batching may replace it with a member's source.
//!
//! Small groups of one network are merged after every change. Large groups and
//! groups made by `aggregate to` can wait for more changes. An empty group is
//! always withdrawn at once.

mod config;
mod group;
mod input;
mod networks;
mod policy;
mod store;

use bird_core::aspath;
use bird_core::attrs::{ea_code, EA_BGP_COMMUNITY, EA_BGP_ORIGIN};
use bird_core::filter::{copy_common, KeyBytes, KeyError, Line};
use bird_core::lib::prefetch::prefetch;
use bird_core::log::RateLimit;
use bird_core::log_rl;
use bird_core::prelude::*;
use bird_core::sets;
use config::{AggregatorConfig, DESTINATION, SOURCE};
use group::{Key, Routes};
use hashbrown::{DefaultHashBuilder, HashMap, HashTable};
use policy::{Groups, Policy};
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
    rte: RteHooks::EMPTY,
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
    src: Rc<RteSrc>,
    announced: bool,
    /// The only queued merge which may still act on this bucket.
    pending: Option<NonZeroU64>,
}

struct Merge {
    bucket: u32,
    ticket: NonZeroU64,
}

impl Bucket {
    fn schedule(&mut self, bucket: u32, last: &mut NonZeroU64) -> Option<Merge> {
        if self.pending.is_some() {
            return None;
        }
        let ticket = last.checked_add(1).expect("merge ticket overflow");
        *last = ticket;
        self.pending = Some(ticket);
        Some(Merge { bucket, ticket })
    }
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
    /// Siblings which could advertise the same prefix.
    prefixes: HashMap<NetAddr, Groups>,
    /// Exported routes by their identifiers in the source table.
    routes: Blocks<Place>,
    /// Number of the last added route.
    last_number: NonZeroU64,
    /// Tickets outlive recycled slots and even whole blocks. A bucket scheduled
    /// again after a synchronous merge also needs a fresh ticket.
    last_ticket: NonZeroU64,
    waiting: VecDeque<Merge>,
    delayed: Vec<Merge>,
    /// A limited full replay also includes rate-limited groups.
    wait_for_timer: bool,
    /// Collect member changes across the source feed before merging.
    collecting: bool,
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
            prefixes: HashMap::new(),
            routes: Blocks::new(),
            last_number: NonZeroU64::MIN,
            last_ticket: NonZeroU64::MIN,
            waiting: VecDeque::new(),
            delayed: vec![],
            wait_for_timer: false,
            collecting: false,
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
    fn insert(&mut self, core: &mut Core, n: &NetAddr, net: NetAddr, r: Rte) -> Place {
        let key = Key { net, values: self.values(core, n, &r) };
        let hash = self.hash(&key);
        let known = self.by_key.find(spread(hash), |e| e.0 == hash && self.buckets[e.1].key == key);
        let bucket = match known {
            Some(e) => e.1,
            None => {
                // Storage slots are recycled before outstanding withdrawals and
                // exports necessarily release their source, even across restarts.
                while core.rt_find_source(self.id, self.last_number.get()).is_some() {
                    self.last_number = self.last_number.checked_add(1).expect("source number overflow");
                }
                let src = core.rt_get_source(self.id, self.last_number.get());
                let new = Bucket { key, routes: Routes::default(), src, announced: false, pending: None };
                let id = self.buckets.insert(new);
                if self.config().keys.len() > 1 {
                    self.prefixes
                        .entry(self.buckets[id].key.net.clone())
                        .and_modify(|p| p.add(id, &self.buckets))
                        .or_insert(Groups::One(id));
                }
                self.by_key.insert_unique(spread(hash), (hash, id), |e| spread(e.0));
                id
            }
        };
        let number = self.last_number.checked_add(1).expect("route number overflow");
        self.last_number = number;
        let own_net = self.config().networks.is_used().then(|| n.clone());
        self.buckets[bucket].routes.push(number.get(), own_net, r);
        Place { bucket, number }
    }

    /// Merge the bucket now or later, after its change.
    fn changed(&mut self, core: &mut Core, id: u32) {
        let has_networks = self.config().networks.is_used();
        let b = &mut self.buckets[id];
        let size = b.routes.len();
        if size == 0 {
            return self.withdraw(core, id);
        }
        if !self.collecting && !has_networks && size < LARGE_GROUP {
            return self.merge(core, id);
        }
        let Some(job) = b.schedule(id, &mut self.last_ticket) else { return };
        if size < LARGE_GROUP {
            self.waiting.push_back(job);
            core.event_schedule(self.event);
        } else {
            self.delayed.push(job);
            if !core.timer_active(self.timer) {
                core.timer_start(self.timer, LARGE_GROUP_DELAY);
            }
        }
    }
    /// Merge all buckets again.
    fn merge_all(&mut self, core: &mut Core) {
        for (id, b) in self.buckets.iter_mut() {
            if let Some(job) = b.schedule(id, &mut self.last_ticket) {
                self.waiting.push_back(job);
            }
        }
        self.schedule_replay(core);
    }
    fn limited_source_feed(&self, core: &Core) -> bool {
        let c = &core.channels[self.source];
        c.refeeding
            && c.export_state == ExportState::Feeding
            && core.channels[self.destination].has_import_limit()
    }
    fn merge_policy(&self) -> Option<&Line> {
        match &self.config().merge {
            FilterRef::Filter(f) => Some(&f.root),
            _ => None,
        }
    }
    fn group_policy(&self) -> impl Iterator<Item = &Line> {
        self.config().keys.iter().filter_map(|key| key.expression()).chain(self.merge_policy())
    }
    fn schedule_replay(&mut self, core: &mut Core) {
        let ch = self.destination;
        if core.channels[ch].has_import_limit() {
            core.channel_set_import_pending(ch, true);
            if self.limited_source_feed(core) {
                return;
            }
            // A large group may already hold a slot. Include its pending
            // merge but keep the timer deadline for the whole replay.
            self.wait_for_timer |= !self.delayed.is_empty();
            self.waiting.extend(self.delayed.drain(..));
            if core.recheck_imports_first(ch, self.merge_policy()) {
                let buckets = &self.buckets;
                core.order_imports(ch, self.waiting.make_contiguous(), |job| {
                    let b = buckets.get(job.bucket).filter(|b| b.pending == Some(job.ticket))?;
                    Some((&b.key.net, b.src.private_id))
                });
            }
        }
        core.event_schedule(self.event);
    }
    fn merge_waiting(&mut self, core: &mut Core) {
        if self.wait_for_timer || self.limited_source_feed(core) {
            return;
        }
        let mut done = 0;
        while done < BATCH {
            let Some(job) = self.waiting.pop_front() else {
                core.channel_set_import_pending(self.destination, false);
                return;
            };
            let Some(b) = self.buckets.get(job.bucket).filter(|b| b.pending == Some(job.ticket)) else {
                done += 1;
                continue;
            };
            done += b.routes.len();
            self.merge(core, job.bucket);
        }
        core.event_schedule(self.event);
    }
    fn merge_delayed(&mut self, core: &mut Core) {
        self.wait_for_timer = false;
        self.waiting.extend(self.delayed.drain(..));
        core.event_schedule(self.event);
    }

    /// Removing the bucket also invalidates its pending merge.
    fn withdraw(&mut self, core: &mut Core, id: u32) {
        let b = self.buckets.remove(id).expect("the bucket exists");
        if self.prefixes.get_mut(&b.key.net).is_some_and(|p| p.remove_last(id)) {
            self.prefixes.remove(&b.key.net);
            if self.prefixes.capacity() > 4 * self.prefixes.len() + 1024 {
                self.prefixes.shrink_to(2 * self.prefixes.len());
            }
        }
        let hash = self.hash(&b.key);
        if let Ok(e) = self.by_key.find_entry(spread(hash), |e| e.1 == id) {
            e.remove();
        }
        if self.by_key.capacity() > 4 * self.by_key.len() + 1024 {
            self.by_key.shrink_to(2 * self.by_key.len(), |e| spread(e.0));
        }
        if b.announced {
            core.rte_update_later(self.destination, b.key.net, None, b.src);
        }
    }

    /// Announce a new merged route (`aggregator_bucket_update`).
    fn merge(&mut self, core: &mut Core, id: u32) {
        let b = &mut self.buckets[id];
        b.pending = None;
        let b = &self.buckets[id];
        let n = b.key.net.clone();
        let new = self.make_route(core, &n, &b.routes, &b.src);
        if b.announced || new.is_some() {
            let src = b.src.clone();
            self.buckets[id].announced = new.is_some();
            core.rte_update_later(self.destination, n, new, src);
        }
    }

    fn make_route(&self, core: &Core, n: &NetAddr, routes: &Routes, src: &Rc<RteSrc>) -> Option<Rte> {
        let c = self.config();
        let policy = match self.prefixes.get(n) {
            Some(Groups::Shared(prefix)) => prefix.policy()?,
            _ => Policy::single(routes, n.net_type().is_ip())?,
        };
        let no_dest = if n.net_type().is_in(NetMask::DEST) { Rtd::Unreachable } else { Rtd::None };
        let mut a = Rta::new(Rts::Aggregated, Scope::Universe, no_dest);
        if c.has_preference {
            a.pref = core.channels[self.destination].preference;
        }
        copy_common(&c.keys, routes.iter(), &mut a);
        policy.seed(&mut a.eattrs);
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
        policy.finish(&mut new.attrs_mut().eattrs)?;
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
        input::inherit(&mut new, routes);
        // Merge output is input to a separate import filter. Its writes
        // must not look fresh there, or that filter could erase restrictions.
        new.attrs_mut().eattrs.normalize();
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
        self.prefixes = HashMap::new();
        self.routes = Blocks::new();
        self.waiting.clear();
        self.delayed.clear();
        self.wait_for_timer = false;
        self.collecting = false;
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
        } else if self.limited_source_feed(core) {
            core.channel_set_import_pending(destination, true);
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
            prefetch(&bucket.src);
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
        if ch != self.source {
            return;
        }
        let new = new.map(|r| {
            let mut r = r.clone();
            r.attrs = core.rta_lookup(r.attrs);
            r
        });
        let old_id = old.or(new.as_ref()).expect("a change").id;
        let old = self.routes.get(old_id).copied();
        let stored = old.and_then(|p| self.buckets.get(p.bucket)?.routes.get(p.number.get()));
        if stored.zip(new.as_ref()).is_some_and(|(a, b)| {
            a.id == b.id
                && a.sender == b.sender
                && Rc::ptr_eq(&a.src, &b.src)
                && Rc::ptr_eq(&a.attrs, &b.attrs)
        }) {
            return;
        }
        if old.is_none() && new.is_none() {
            return;
        }
        let net = self.config().networks.find(n);
        if new.as_ref().is_none_or(|r| r.id != old_id) {
            self.routes.take(old_id);
        }
        let new = new.map(|r| {
            let id = r.id;
            let place = self.insert(core, n, net.clone(), r);
            self.routes.set(id, place);
            place
        });
        // Insertion can turn a single group into a shared prefix. Account
        // for the replacement together, while both members are accessible.
        let member = |p: Place| self.buckets[p.bucket].routes.get(p.number.get());
        let siblings = match self.prefixes.get_mut(&net) {
            Some(Groups::Shared(prefix)) => prefix
                .replace(net.net_type().is_ip(), old.and_then(member), new.and_then(member))
                .then(|| prefix.groups.iter().copied().collect::<Vec<_>>()),
            _ => None,
        };
        if let Some(p) = old {
            self.buckets[p.bucket].routes.remove(p.number.get());
        }
        if let Some(mut siblings) = siblings {
            // A replacement can reuse a lower slot. Release the old group's
            // import and receive slots before merging any of its siblings.
            if let Some(p) = old.filter(|p| self.buckets[p.bucket].routes.len() == 0) {
                self.withdraw(core, p.bucket);
                siblings.retain(|&id| id != p.bucket);
            }
            for id in siblings {
                self.changed(core, id);
            }
        } else {
            if let Some(p) = old {
                self.changed(core, p.bucket);
            }
            if let Some(p) = new.filter(|p| old.is_none_or(|o| o.bucket != p.bucket)) {
                self.changed(core, p.bucket);
            }
        }
    }
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, initial: bool) {
        if ch == self.source {
            // Multiple paths can move between two groups. Charge the
            // resulting groups once all members have been classified.
            let export = match &core.channels[ch].out_filter {
                FilterRef::Filter(f) => Some(&f.root),
                _ => None,
            };
            let collect =
                !initial && core.recheck_imports_first(self.destination, self.group_policy().chain(export));
            self.collecting = collect;
        }
    }
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        if ch == self.source && core.channels[ch].refeeding {
            self.collecting = false;
            // A previously refused group may have exactly the same
            // members. Retry it even though no member changed this time.
            if core.channels[self.destination].has_refused_imports() {
                core.channel_request_reload(self.destination);
            } else {
                self.schedule_replay(core);
            }
        }
    }
    fn validation_destination(
        &self,
        _: &Core,
        ch: ChannelId,
        reads: &mut Vec<Rc<TableConfig>>,
    ) -> Option<ChannelId> {
        if ch != self.source {
            return None;
        }
        reads.extend(self.group_policy().flat_map(Line::roa_tables));
        Some(self.destination)
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        if ch == self.destination {
            self.merge_all(core);
        }
    }
}
