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

use bird_core::arena::{Arena, Id};
use bird_core::filter::{copy_common, KeyBytes, KeyError};
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use bird_core::log_rl;
use config::{AggregatorConfig, DESTINATION, SOURCE};
use group::{Key, Routes};
use std::collections::{HashMap, VecDeque};

/// Class to be registered in the core.
pub static AGGREGATOR: ProtoClass = ProtoClass {
    name: "Aggregator",
    template: "aggregator",
    id: ProtoClassId::Aggregator,
    preference: 1,
    // There are no blocks of channels.
    channel_mask: &[],
    start_keywords: &["aggregator"],
    keywords: &["aggregator", "peer", "table", "aggregate", "on", "to", "length", "merge", "by", "filter", "routes"],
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

/// A larger group is merged at most once in [`LARGE_GROUP_DELAY`].
const LARGE_GROUP: usize = 1000;
const LARGE_GROUP_DELAY: Btime = Btime::secs(1);
/// Routes merged in one run of the event.
const BATCH: usize = 4096;

struct Bucket {
    key: Rc<Key>,
    routes: Routes,
    /// Source of the merged route in the peer table.
    announced: Option<Rc<RteSrc>>,
    /// Waiting to be merged in the background.
    is_waiting: bool,
}

/// Position of a route from the source table.
#[derive(Clone, Copy)]
struct Place {
    bucket: Id<Bucket>,
    number: u64,
}

struct Aggregator {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    source: ChannelId,
    destination: ChannelId,
    buckets: Arena<Bucket>,
    by_key: HashMap<Rc<Key>, Id<Bucket>>,
    /// Exported routes by their identifiers in the source table.
    routes: HashMap<u32, Place>,
    /// Number of the last added route.
    last_number: u64,
    /// Buckets to be merged by the event now, or when the timer expires.
    waiting: VecDeque<Id<Bucket>>,
    delayed: Vec<Id<Bucket>>,
    event: EventId,
    timer: TimerId,
    log_limit: RateLimit,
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
        Aggregator {
            id,
            cf: cf.clone(),
            source,
            destination,
            buckets: Arena::new(),
            by_key: HashMap::new(),
            routes: HashMap::new(),
            last_number: 0,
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

    /// Values of all keys except the network.
    fn values(&mut self, core: &Core, n: &NetAddr, r: &Rte) -> KeyBytes {
        let mut out = KeyBytes::new();
        let cf = self.cf.clone();
        for k in cf.spec::<AggregatorConfig>().keys.iter().filter(|k| !k.is_net()) {
            let Err(e) = k.write(core, n, r, &mut out) else { continue };
            let from = &r.src.proto_name.borrow();
            let channel = core.channels.get(r.sender).map_or("", |c| &c.name);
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
        let bucket = match self.by_key.get(&key) {
            Some(b) => *b,
            None => {
                let key = Rc::new(key);
                let new = Bucket { key: key.clone(), routes: Routes::default(), announced: None, is_waiting: false };
                let id = self.buckets.insert(new);
                self.by_key.insert(key, id);
                id
            }
        };
        self.last_number += 1;
        let number = self.last_number;
        self.buckets[bucket].routes.push(number, n.clone(), r);
        Place { bucket, number }
    }

    /// Merge the bucket now or later, after its change.
    fn changed(&mut self, core: &mut Core, id: Id<Bucket>) {
        if !self.config().networks.is_used() {
            return self.merge(core, id);
        }
        let b = &mut self.buckets[id];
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
    fn merge(&mut self, core: &mut Core, id: Id<Bucket>) {
        let Some(b) = self.buckets.get(id) else { return };
        let (key, old) = (b.key.clone(), b.announced.clone());
        let new = b.routes.iter().next().and_then(|newest| {
            let src = self.source_of(core, id, &key.net, &newest.1);
            self.make_route(core, &key.net, &newest.1, &b.routes, &src)
        });
        if b.routes.len() == 0 {
            self.by_key.remove(&key);
            self.buckets.remove(id);
        } else {
            self.buckets[id].announced = new.as_ref().map(|r| r.src.clone());
        }
        // The previous source tells which route is replaced.
        if let Some(src) = old.or_else(|| new.as_ref().map(|r| r.src.clone())) {
            core.rte_update(self.destination, &key.net, new, &src);
        }
    }

    /// Source of the merged route.
    fn source_of(&self, core: &mut Core, id: Id<Bucket>, n: &NetAddr, newest: &Rte) -> Rc<RteSrc> {
        let table = core.channels[self.destination].table;
        let is_used = || {
            let routes = core.tables[table].fib.find(n).map_or(&[][..], |net| &net.routes);
            routes.iter().any(|r| Rc::ptr_eq(&r.src, &newest.src) && r.sender_proto != self.id)
        };
        // Several groups may choose the same source when they are not merged at once.
        if self.config().networks.is_used() || table == core.channels[self.source].table || is_used() {
            core.rt_get_source(self.id, id.index().into())
        } else {
            newest.src.clone()
        }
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

        let FilterRef::Filter(merge) = &c.merge else { return None };
        let mut new = Rte::new(a, src);
        let args = [Val::RoutesBlock(routes.iter().cloned().collect())];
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
        Some(new)
    }
}

impl Proto for Aggregator {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.event = core.event_new(Owner::Proto(self.id), proto_hook(self.id, Aggregator::merge_waiting));
        self.timer =
            core.timer_new(Owner::Proto(self.id), Btime(0), Btime(0), proto_hook(self.id, Aggregator::merge_delayed));
        PState::Up
    }
    fn shutdown(&mut self, _: &mut Core) -> PState {
        self.buckets = Arena::new();
        self.by_key.clear();
        self.routes.clear();
        self.waiting.clear();
        self.delayed.clear();
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        trace!(core, self.id, D_EVENTS, "Reconfiguring");
        let (old, cf) = (self.config(), new.spec::<AggregatorConfig>());
        let same_keys = old.keys.len() == cf.keys.len() && old.keys.iter().zip(&*cf.keys).all(|(a, b)| a.same(b));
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

    fn preexport(&mut self, _: &mut Core, ch: ChannelId, _: &NetAddr, r: &mut Rte) -> PreExport {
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
        let old = self.routes.get(&id).copied();
        let stored = old.and_then(|p| self.buckets.get(p.bucket)?.routes.get(p.number));
        if stored.zip(new.as_ref()).is_some_and(|(a, b)| Rc::ptr_eq(&a.attrs, &b.attrs)) {
            return;
        }
        let new = new.map(|r| self.insert(core, n, r));
        match new {
            Some(place) => self.routes.insert(id, place),
            None => self.routes.remove(&id),
        };
        // The source of the route may move from the old bucket to the new one.
        if let Some(p) = old {
            self.buckets[p.bucket].routes.remove(p.number);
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
