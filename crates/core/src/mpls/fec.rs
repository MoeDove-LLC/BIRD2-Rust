//! Forwarding equivalence classes: groups of routes sharing a label.

use super::*;
use crate::attrs::*;
use crate::channel::{ChState, ChannelId};
use crate::hostcache::rta_apply_hostentry;
use crate::iface::Iface;
use crate::log::RateLimit;
use crate::proto::ProtoId;
use crate::table::Rte;
use crate::{log_rl, Core};
use bird_lib::{Btime, NetAddr, Scope};
use hashbrown::HashMap;
use std::hash::{Hash, Hasher};

/// Labels of a protocol and their classes (`struct mpls_fec_map`).
pub struct FecMap {
    /// MPLS channel of the protocol.
    pub channel: ChannelId,
    pub domain: DomainId,
    /// Source of announced MPLS routes.
    pub rts: Rts,
    /// Scope of announced MPLS routes.
    pub scope: Scope,
    /// Destination of routes with the policy `vrf`.
    pub vrf_iface: Option<Rc<Iface>>,
    /// Range for all policies but `static`.
    range: RangeId,
    /// Locked with the first static label.
    static_range: Option<RangeId>,
    by_label: HashMap<u32, Fec>,
    by_key: HashMap<FecKey, u32>,
    /// Announced bindings which may still receive traffic from a peer.
    retired: HashMap<FecKey, (u32, KeyRta)>,
    retry_pending: bool,
    conflict_log: RateLimit,
    /// For messages about refused labels. There may be one for every route of a neighbor.
    refusal_log: RateLimit,
}

/// What routes of a class have in common.
#[derive(Clone, PartialEq, Eq, Hash)]
enum FecKey {
    /// The label is given.
    Static(u32),
    /// Network and private identifier of the source.
    Prefix(NetAddr, u64),
    /// Next hops and the attribute `mpls_class`.
    Aggregate(KeyRta, u32),
    /// All routes of a VRF.
    Vrf,
}
impl FecKey {
    fn policy(&self) -> LabelPolicy {
        match self {
            FecKey::Static(_) => LabelPolicy::Static,
            FecKey::Prefix(..) => LabelPolicy::Prefix,
            FecKey::Aggregate(..) => LabelPolicy::Aggregate,
            FecKey::Vrf => LabelPolicy::Vrf,
        }
    }
}

/// Interned attributes of an MPLS route, compared by identity. For a recursive
/// next hop they contain just the hostentry and original labels.
#[derive(Clone)]
struct KeyRta(Rc<Rta>, u64);
impl PartialEq for KeyRta {
    fn eq(&self, o: &KeyRta) -> bool {
        Rc::ptr_eq(&self.0, &o.0) && self.1 == o.1
    }
}
impl Eq for KeyRta {}
impl Hash for KeyRta {
    fn hash<H: Hasher>(&self, h: &mut H) {
        Rc::as_ptr(&self.0).hash(h);
        self.1.hash(h);
    }
}

/// `struct mpls_fec`
struct Fec {
    /// `None` for a class whose label is out of the range after a
    /// reconfiguration. It gets no more routes.
    key: Option<FecKey>,
    range: RangeId,
    /// Routes in tables, plus one being processed.
    uses: u32,
    /// Attributes of the announced MPLS route.
    announced: Option<KeyRta>,
    /// The MPLS route has to be announced again even if it is the same.
    dirty: bool,
    /// Another route could not use this static label with its new next hop.
    retry: bool,
}

impl FecMap {
    fn range_for(&self, key: &FecKey) -> Option<RangeId> {
        match key {
            FecKey::Static(_) => self.static_range,
            _ => Some(self.range),
        }
    }
    /// Label of the class with the given key, allocated when needed.
    fn get(&mut self, d: &mut MplsDomain, key: FecKey, attrs: Option<&KeyRta>, now: Btime) -> Option<u32> {
        if let Some(label) = self.by_key.get(&key) {
            return Some(*label);
        }
        let wanted = match key {
            FecKey::Static(label) => Some(label),
            _ => None,
        };
        if wanted.is_some() && self.static_range.is_none() {
            let r = d.find_range("static")?;
            d.lock_range(r);
            self.static_range = Some(r);
        }
        let range = self.range_for(&key)?;
        let previous = self.retired.get(&key).filter(|(_, old)| Some(old) == attrs);
        let resumed = previous.and_then(|(l, _)| d.allocate(range, Some(*l), None, now, true));
        let label = resumed.or_else(|| d.new_label(range, wanted, now))?;
        if resumed.is_some() {
            self.retired.remove(&key);
        }
        let key_ref = Some(key.clone());
        self.by_key.insert(key, label);
        let fec = Fec { key: key_ref, range, uses: 0, announced: None, dirty: false, retry: false };
        self.by_label.insert(label, fec);
        Some(label)
    }
    pub(super) fn has_label(&self, label: u32) -> bool {
        self.by_label.contains_key(&label)
    }
    pub(super) fn labels(&self) -> impl Iterator<Item = u32> + '_ {
        self.by_label.keys().copied()
    }
    /// What the label is for, for `show mpls labels`
    pub(super) fn describe(&self, label: u32) -> Option<String> {
        let fec = self.by_label.get(&label)?;
        let what = match &fec.key {
            Some(FecKey::Prefix(net, _)) => return Some(net.to_string()),
            Some(FecKey::Static(_)) => "static".into(),
            Some(FecKey::Aggregate(_, 0)) => "next hop".into(),
            Some(FecKey::Aggregate(_, class)) => format!("next hop, class {class}"),
            Some(FecKey::Vrf) => format!("VRF {}", self.vrf_iface.as_ref().map_or("?", |i| &i.name)),
            None => "former range".into(),
        };
        Some(format!("{what}, {} route{}", fec.uses, if fec.uses == 1 { "" } else { "s" }))
    }
    /// Use new ranges. Classes whose label does not fit keep it until their last
    /// route is gone, but new routes get another label
    /// (`mpls_fec_map_reconfigure`).
    fn change_ranges(&mut self, d: &mut MplsDomain, range: RangeId) {
        let old = (self.range, self.static_range);
        if range != old.0 {
            d.lock_range(range);
            self.range = range;
        }
        if old.1.is_some() {
            let new = d.find_range("static");
            if new != old.1 {
                new.into_iter().for_each(|r| d.lock_range(r));
                self.static_range = new;
            }
        }
        for (label, fec) in &mut self.by_label {
            let Some(key) = &fec.key else { continue };
            let new = match key {
                FecKey::Static(_) => self.static_range,
                _ => Some(self.range),
            };
            if new == Some(fec.range) {
                continue;
            }
            match new.filter(|r| d.range(*r).is_some_and(|r| r.contains(*label))) {
                Some(r) => {
                    d.move_label(fec.range, r);
                    fec.range = r;
                }
                None => {
                    self.by_key.remove(key);
                    fec.key = None;
                }
            }
        }
        if self.range != old.0 {
            d.unlock_range(old.0);
        }
        if self.static_range != old.1 {
            old.1.into_iter().for_each(|r| d.unlock_range(r));
        }
    }
    /// Attributes identifying next hops of a route (`mpls_get_key_rta`).
    fn key_rta(&self, core: &mut Core, src: &Rta) -> KeyRta {
        let mut a = Rta::new(self.rts, self.scope, src.dest);
        if let Some(he) = src.recursive_hostentry() {
            a.hostentry = Some(he.clone());
            a.requires_transport = src.requires_transport;
            a.dest = Rtd::None;
            a.nh.push(Nexthop { labels: original_labels(src).into(), ..Nexthop::default() });
        } else {
            a.nh = src.nh.clone();
        }
        // Interface references are stable across replacement. The newest
        // generation changes if any member acquires a new identity.
        let generation = a.nh.iter().filter_map(|h| h.iface.as_deref().map(Iface::generation)).max();
        KeyRta(core.rta_lookup(Rc::new(a)), generation.unwrap_or_default())
    }
}

/// Labels of a recursive next hop before the hostentry was applied, which are at
/// the bottom of the stack.
fn original_labels(a: &Rta) -> &[u32] {
    a.nexthop().map_or(&[], |nh| &nh.labels[nh.labels.len().saturating_sub(nh.labels_orig.into())..])
}

impl Core {
    /// Create, reconfigure or remove the map of classes of a protocol according to
    /// its MPLS channel (`proto_setup_mpls_map`). To be called from hooks `start`
    /// and `reconfigure` after the channels are reconfigured.
    pub fn proto_setup_mpls_map(&mut self, pid: ProtoId, rts: Rts) {
        let p = &mut self.protos[pid];
        let state = p.mpls_channel.and_then(|c| Some((c, self.channels.get(c)?.mpls?)));
        let map = p.mpls_map.take();
        match (map, state) {
            (None, None) => {}
            (map @ Some(_), None) => {
                self.protos[pid].mpls_map = map;
                self.proto_shutdown_mpls_map(pid);
            }
            (Some(mut m), Some((_, ch))) => {
                m.change_ranges(&mut self.mpls_domains[m.domain], ch.range);
                self.protos[pid].mpls_map = Some(m);
            }
            (None, Some((channel, ch))) => {
                self.mpls_lock_domain(ch.domain);
                self.mpls_domains[ch.domain].lock_range(ch.range);
                self.protos[pid].mpls_map = Some(Box::new(FecMap {
                    channel,
                    domain: ch.domain,
                    rts,
                    scope: Scope::Universe,
                    vrf_iface: None,
                    range: ch.range,
                    static_range: None,
                    by_label: HashMap::new(),
                    by_key: HashMap::new(),
                    retired: HashMap::new(),
                    retry_pending: false,
                    conflict_log: RateLimit::log_default(),
                    refusal_log: RateLimit::log_default(),
                }));
            }
        }
    }
    /// Release all labels (`proto_shutdown_mpls_map`). To be called from the hook
    /// `shutdown`; routes are withdrawn by flushing of channels.
    pub fn proto_shutdown_mpls_map(&mut self, pid: ProtoId) {
        let Some(m) = self.protos[pid].mpls_map.take() else { return };
        self.mpls_setup.waiting.remove(&m.channel);
        let now = self.now();
        let d = &mut self.mpls_domains[m.domain];
        for (label, fec) in &m.by_label {
            d.free_label(fec.range, *label, now);
        }
        d.unlock_range(m.range);
        m.static_range.into_iter().for_each(|r| d.unlock_range(r));
        self.mpls_unlock_domain(m.domain);
        self.mpls_retry_direct();
        self.mpls_retry_ranges(m.labels());
    }
    /// Run a function with the map of a protocol taken out.
    fn with_mpls_map<R>(&mut self, pid: ProtoId, f: impl FnOnce(&mut FecMap, &mut Core) -> R) -> Option<R> {
        let mut m = self.protos.get_mut(pid)?.mpls_map.take()?;
        let r = f(&mut m, self);
        self.protos[pid].mpls_map = Some(m);
        Some(r)
    }

    /// Assign a label to a route of the protocol according to its attributes
    /// `mpls_policy` and `mpls_class`, announce the respective MPLS route and store
    /// the label into `EA_MPLS_LABEL` (`mpls_handle_rte`). Does nothing without an
    /// MPLS channel.
    ///
    /// Called by [`Core::rte_update`] for routes accepted by the import filter
    /// and not suppressed, but never for the MPLS channel itself. The class is
    /// locked until [`Core::mpls_handle_rte_cleanup`], which gets the returned
    /// label. `Err` means that the route is invalid; the reason was logged.
    #[allow(clippy::result_unit_err)]
    pub(crate) fn mpls_handle_rte(&mut self, pid: ProtoId, n: &NetAddr, r: &mut Rte) -> Result<Option<u32>, ()> {
        if matches!(n, NetAddr::Mpls { .. }) {
            return Ok(None);
        }
        self.with_mpls_map(pid, |m, core| m.handle_rte(core, pid, n, r)).unwrap_or(Ok(None))
    }
    /// Unlock a class locked by [`Core::mpls_handle_rte`].
    pub(crate) fn mpls_handle_rte_cleanup(&mut self, pid: ProtoId, label: u32) {
        self.with_mpls_map(pid, |m, core| m.unlock(core, label));
    }
    /// Hooks called by the table for valid routes of protocols with a map of
    /// classes, `remove` of the old version before `insert` of the new one.
    pub(crate) fn mpls_rte_insert(&mut self, n: &NetAddr, r: &Rte) {
        if let Some(label) = counted_label(self, n, r) {
            self.with_mpls_map(r.sender_proto(self), |m, _| m.lock(label));
        }
    }
    pub(crate) fn mpls_rte_remove(&mut self, n: &NetAddr, r: &Rte) {
        if let Some(label) = counted_label(self, n, r) {
            self.with_mpls_map(r.sender_proto(self), |m, core| m.unlock(core, label));
            // A temporary allocation rejected before insertion must not
            // trigger retries. The label may also still have other users.
            self.mpls_retry_ranges([label]);
        }
    }

    /// Import of an MPLS channel is going to be reloaded. Most MPLS routes are
    /// announced again as a side effect of a reload of other routes.
    pub(crate) fn mpls_reload_begin(&mut self, pid: ProtoId) {
        self.with_mpls_map(pid, |m, core| {
            core.mpls_setup.waiting.remove(&m.channel);
            m.by_label.values_mut().for_each(|f| f.dirty = true);
        });
    }
    /// Announce again the rest.
    pub(crate) fn mpls_reload_end(&mut self, pid: ProtoId) {
        self.with_mpls_map(pid, |m, core| {
            let mut labels: Vec<_> = m.by_label.iter().filter(|(_, f)| f.dirty).map(|(l, _)| *l).collect();
            labels.sort_unstable();
            for label in labels {
                if let Some(a) = m.by_label.get(&label).and_then(|f| f.announced.clone()) {
                    m.announce(core, label, a);
                }
            }
        });
    }
}

/// Label of a route which is counted in its class.
fn counted_label(core: &Core, n: &NetAddr, r: &Rte) -> Option<u32> {
    let is_labelled = !matches!(n, NetAddr::Mpls { .. })
        && r.sender_proto(core) == r.src.proto
        && r.attrs.eattrs.get_int(EA_MPLS_POLICY, 0) != 0;
    mpls_label(&r.attrs).filter(|l| is_labelled && *l >= MPLS_FIRST_LABEL)
}

impl FecMap {
    fn handle_rte(&mut self, core: &mut Core, pid: ProtoId, n: &NetAddr, r: &mut Rte) -> Result<Option<u32>, ()> {
        let policy = r.attrs.eattrs.get_int(EA_MPLS_POLICY, 0);
        let is = |p: LabelPolicy| policy == p as u32;
        let key = if is(LabelPolicy::None) {
            None
        } else if is(LabelPolicy::Static) {
            self.static_key(core, pid, n, r)
        } else if is(LabelPolicy::Prefix) {
            Some(FecKey::Prefix(n.clone(), r.src.private_id))
        } else if is(LabelPolicy::Aggregate) {
            let class = r.attrs.eattrs.get_int(EA_MPLS_CLASS, 0);
            Some(FecKey::Aggregate(self.key_rta(core, &r.attrs), class))
        } else if is(LabelPolicy::Vrf) {
            if self.vrf_iface.is_none() {
                r.attrs_mut().eattrs.remove(EA_MPLS_LABEL);
            }
            self.vrf_iface.is_some().then_some(FecKey::Vrf)
        } else {
            log_rl!(&mut self.refusal_log, Warn, "Route {n} has invalid MPLS policy {policy}");
            return Err(());
        };
        let Some(key) = key else { return Ok(None) };

        let now = core.now();
        let forwarding = match &key {
            FecKey::Vrf => None,
            FecKey::Aggregate(attrs, _) => Some(attrs.clone()),
            _ => Some(self.key_rta(core, &r.attrs)),
        };
        let domain = &mut core.mpls_domains[self.domain];
        let Some(label) = self.get(domain, key.clone(), forwarding.as_ref(), now) else {
            let from = &core.protos[pid].name;
            if let FecKey::Static(label) = key {
                if self.static_range.and_then(|r| domain.range(r)).is_some_and(|r| r.contains(label)) {
                    core.mpls_setup.waiting.entry(self.channel).or_default().fixed.set(label);
                }
                log_rl!(&mut self.refusal_log, Warn, "Static label {label} failed for {n} from {from}");
            } else {
                core.mpls_setup.waiting.entry(self.channel).or_default().dynamic = true;
                let range = domain.range(self.range).map_or("?", |r| &r.name);
                let limit = &mut self.refusal_log;
                log_rl!(limit, Warn, "Label allocation in range {range} failed for {n} from {from}");
            }
            return Err(());
        };
        self.apply(r, label, key.policy());
        let attrs = forwarding.unwrap_or_else(|| self.key_rta(core, &r.attrs));
        let fec = self.by_label.get_mut(&label).expect("the class exists");
        let changed = fec.announced.as_ref() != Some(&attrs);
        if changed && is(LabelPolicy::Static) && !fec.may_change(core, n, r, label) {
            fec.retry = true;
            log_rl!(&mut self.conflict_log, Warn, "Static label {label} has a conflicting next hop for {n}");
            return Err(());
        }
        let announce = changed || fec.dirty;
        if changed && std::mem::take(&mut fec.retry) {
            self.retry_static(core);
        }
        self.lock(label);
        if announce {
            self.announce(core, label, attrs);
        }
        Ok(Some(label))
    }
    /// Labels with a special meaning are used without a class. Of these, only
    /// explicit and implicit null may be advertised (RFC 3032).
    fn static_key(&mut self, core: &Core, pid: ProtoId, n: &NetAddr, r: &mut Rte) -> Option<FecKey> {
        let label = mpls_label(&r.attrs)?;
        if label >= MPLS_FIRST_LABEL {
            return Some(FecKey::Static(label));
        }
        if !matches!(label, 0 | 2 | 3) {
            let from = &core.protos[pid].name;
            log_rl!(&mut self.refusal_log, Warn, "Ignoring reserved label {label} of {n} from {from}");
            r.attrs_mut().eattrs.remove(EA_MPLS_LABEL);
        }
        None
    }
    /// `mpls_apply_fec`
    fn apply(&self, r: &mut Rte, label: u32, policy: LabelPolicy) {
        let a = r.attrs_mut();
        a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, label);
        a.eattrs.set_int(EA_MPLS_POLICY, 0, EaType::Int, policy as u32);
        if policy == LabelPolicy::Vrf {
            a.clear_resolution();
            a.dest = Rtd::Unicast;
            a.nh.clear();
            a.nh.push(Nexthop { iface: self.vrf_iface.clone(), ..Nexthop::default() });
        }
    }
    /// A group may move to a new next hop in one reconfiguration. Retry
    /// conflicting static routes once the old binding has changed or gone.
    fn retry_static(&mut self, core: &mut Core) {
        if self.rts != Rts::Static || std::mem::replace(&mut self.retry_pending, true) {
            return;
        }
        let pid = core.channels[self.channel].proto;
        core.defer_for(pid, move |core| {
            let p = &mut core.protos[pid];
            let Some(m) = p.mpls_map.as_mut() else { return };
            if std::mem::take(&mut m.retry_pending) {
                if let Some(ch) = p.main_channel {
                    core.channel_request_reload(ch);
                }
            }
        });
    }

    fn lock(&mut self, label: u32) {
        if let Some(f) = self.by_label.get_mut(&label) {
            f.uses += 1;
        }
    }
    fn unlock(&mut self, core: &mut Core, label: u32) {
        let Some(f) = self.by_label.get_mut(&label) else { return };
        f.uses = f.uses.saturating_sub(1);
        if f.uses > 0 {
            return;
        }
        if let Some(attrs) = f.announced.take() {
            // A recursive dependency may resolve differently while absent.
            let resumable = attrs.0.hostentry.is_none() && !matches!(f.key, Some(FecKey::Vrf));
            if resumable && core.mpls_setup.platform.borrow().advertised.test(label) {
                if let Some(key) = f.key.clone() {
                    self.retired.insert(key, (label, attrs));
                }
            }
            self.import(core, label, None);
        }
        if let Some(f) = self.by_label.remove(&label) {
            if f.retry {
                self.retry_static(core);
            }
            f.key.into_iter().for_each(|k| {
                self.by_key.remove(&k);
            });
            if crate::is_sparse(self.by_label.len(), self.by_label.capacity()) {
                self.by_label.shrink_to(2 * self.by_label.len());
                self.by_key.shrink_to(2 * self.by_key.len());
            }
            let now = core.now();
            core.mpls_domains[self.domain].free_label(f.range, label, now);
            core.mpls_retry_direct();
        }
    }
    /// Announce an MPLS route with the given next hops (`mpls_announce_fec`).
    fn announce(&mut self, core: &mut Core, label: u32, attrs: KeyRta) {
        let mut a = attrs.0.clone();
        if let Some(he) = &attrs.0.hostentry {
            // The same host resolved for another table
            let table = core.channels[self.channel].table;
            let labels = attrs.0.nexthop().map_or(vec![], |nh| nh.labels.to_vec());
            let he = core.rt_copy_hostentry(he, table);
            rta_apply_hostentry(Rta::make_mut(&mut a), &he, &labels);
        }
        if self.import(core, label, Some(a)) {
            if let Some(f) = self.by_label.get_mut(&label) {
                f.announced = Some(attrs);
                f.dirty = false;
            }
        }
    }
    fn import(&self, core: &mut Core, label: u32, attrs: Option<Rc<Rta>>) -> bool {
        let Some(c) = core.channels.get(self.channel) else { return false };
        let src = core.protos.get(c.proto).and_then(|p| p.main_source.clone());
        let Some(src) = src.filter(|_| c.state == ChState::Up) else { return false };
        let new = attrs.map(|a| Rte::new(a, &src));
        core.rte_update(self.channel, &NetAddr::Mpls { label }, new, &src);
        true
    }
}

impl Fec {
    /// A static label may follow its sole user's next hop. The first user
    /// could have left a shared class, so check the actual route being replaced.
    fn may_change(&self, core: &Core, n: &NetAddr, r: &Rte, label: u32) -> bool {
        if self.uses != 1 {
            return self.uses == 0;
        }
        let table = core.channels[r.sender(core)].table;
        let replaces = |old: &Rte| {
            old.sender == r.sender
                && Rc::ptr_eq(&old.src, &r.src)
                && old.is_imported()
                && counted_label(core, n, old) == Some(label)
        };
        core.tables[table].fib.find(n).is_some_and(|net| net.routes.iter().any(replaces))
    }
}
