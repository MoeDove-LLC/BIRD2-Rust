//! Protocol `bridge`: synchronization of an ethernet table with a bridge of the
//! operating system (`proto/bridge` and the related part of `sysdep/linux`).
//!
//! Addresses learned by the bridge are imported, exported routes are installed. For
//! remote addresses, that means an entry of the bridge and one of the tunnel (VXLAN)
//! device, see [`fdb`]. The state of the kernel is regularly compared with the
//! exported routes. With VLAN filtering, the protocol also configures VLANs of
//! tunnel devices on requests of other protocols, see [`vlan`].

mod fdb;
mod scan;
mod vlan;

use bird_core::bus::VlanRequest;
use bird_core::krt::{Accepted, EventKinds, KernelNotice, BATCH_MAX};
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use bird_core::sys::netlink::bridge::{dump_vlans, update_vlan, Fdb, FdbKind, FdbOp};
use bird_core::sys::netlink::{Event, Request};
use bird_core::{log_rl, log_warn, trace};
use bird_vpn::{bgp_better, EA_KBR_SOURCE, KBR_SRC_DYNAMIC, KBR_SRC_LOCAL, KBR_SRC_STATIC};
use fdb::{Database, Entry, Kernel, Tunnel, Wanted};
use hashbrown::HashMap;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::fmt::Write;
use vlan::{Change, Vlans};

/// Local addresses win over remote ones, which get 80 from EVPN by default.
pub const DEF_PREF_BRIDGE: u16 = 100;

/// Class to be registered in the core.
pub static BRIDGE: ProtoClass = ProtoClass {
    name: "Bridge",
    template: "bridge",
    id: ProtoClassId::Bridge,
    preference: DEF_PREF_BRIDGE,
    channel_mask: &[NetType::Eth],
    start_keywords: &["bridge"],
    attrs: &[AttrDef::new("kbr_source", EaType::Int, Ty::EnumKbrSource, EA_KBR_SOURCE)],
    parse_start: |_, cf, _| {
        cf.net_type = Some(NetType::Eth);
        cf.spec = Box::new(BridgeConfig::default());
        Ok(())
    },
    parse_item,
    postconfig,
    init: |core, pid, cf| Box::new(Bridge::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(|_, _, new, old| bgp_better(new, old)),
        route_info: Some(|_, r, out| {
            let source = SOURCES.get(r.attrs.eattrs.get_int(EA_KBR_SOURCE, u32::MAX) as usize);
            let _ = write!(out, " {} ({})", source.map_or('?', |s| s.0), r.attrs.pref);
        }),
        attr_text: Some(|_, a| match a.id {
            EA_KBR_SOURCE => {
                let source = SOURCES.get(a.val.int() as usize);
                AttrText::Full(format!("source: {}", source.map_or("?", |s| s.1)))
            }
            _ => AttrText::Unknown,
        }),
        ..RteHooks::EMPTY
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// Letters and names for values of [`EA_KBR_SOURCE`].
const SOURCES: [(char, &str); 4] = [('B', "bird"), ('L', "local"), ('S', "static"), ('D', "dynamic")];

fn source_code(kind: FdbKind) -> u32 {
    match kind {
        FdbKind::External | FdbKind::Foreign => 0,
        FdbKind::Local => KBR_SRC_LOCAL,
        FdbKind::Static => KBR_SRC_STATIC,
        FdbKind::Dynamic => KBR_SRC_DYNAMIC,
    }
}

/// Delay of a scan after requests for VLANs.
const RESCAN_DELAY: Btime = Btime::millis(100);
/// The same after lost notifications. These are mostly consequences of many own changes,
/// which should be finished first.
const OVERRUN_DELAY: Btime = Btime::secs(1);
/// Scans after lost notifications leave so many times more time for other work than they
/// take. The kernel needs seconds to list a hundred thousand entries.
const SCAN_REST: i64 = 10;

#[derive(Clone, Debug)]
struct BridgeConfig {
    device: Option<Rc<IfaceRef>>,
    vlan_filtering: bool,
    scan_time: Btime,
}
impl Default for BridgeConfig {
    fn default() -> Self {
        BridgeConfig { device: None, vlan_filtering: false, scan_time: Btime::secs(60) }
    }
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if p.eat_kws(&["bridge", "device"])? {
        let name = p.text()?;
        cf.spec_mut::<BridgeConfig>().device = Some(p.iface_ref(name));
    } else if p.eat_kws(&["vlan", "filtering"])? {
        cf.spec_mut::<BridgeConfig>().vlan_filtering = p.bool()?;
    } else if p.eat_kws(&["scan", "time"])? {
        cf.spec_mut::<BridgeConfig>().scan_time = p.expr_us()?;
    } else {
        return p.proto_item(cf);
    }
    Ok(true)
}

fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    for c in &mut cf.channels {
        Rc::make_mut(c).ra_mode = RaMode::Flood;
    }
    if cf.is_template {
        return Ok(());
    }
    if cf.main_channel().is_none() {
        return p.err("Channel not specified");
    }
    match cf.spec::<BridgeConfig>().device {
        Some(_) => Ok(()),
        None => p.err("Bridge device not specified"),
    }
}

/// Entries and what they replace, sent to the kernel together with others.
#[derive(Default)]
struct Requests {
    /// Without an answer
    sent: RefCell<VecDeque<(Entry, Option<Entry>)>>,
    refused: RefCell<Vec<(Entry, Option<Entry>)>>,
}
impl Requests {
    fn answer(&self, is_done: bool) {
        let mut sent = self.sent.borrow_mut();
        let Some((entry, old)) = sent.pop_front().filter(|_| !is_done) else { return };
        // A later request may replace the refused entry. It replaces the previous one then.
        if let Some((_, replaced)) = sent.iter_mut().find(|(_, o)| o.as_ref() == Some(&entry)) {
            replaced.clone_from(&old);
        }
        self.refused.borrow_mut().push((entry, old));
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Withdrawal {
    /// The mapping was unknown. No delete has been issued yet.
    Deferred(u16),
    /// Lookup or deletion failed. A flood destination needs another FDB dump.
    Failed(u16),
    /// Learning moved the untagged master. Only its VLAN copies remain ours.
    Moved,
}

impl Withdrawal {
    fn failed(e: &Entry, moved: bool) -> Self {
        if moved {
            Self::Moved
        } else {
            Self::Failed(e.vid)
        }
    }
    fn vid(self) -> u16 {
        match self {
            Self::Deferred(vid) | Self::Failed(vid) => vid,
            Self::Moved => 0,
        }
    }
}

struct Bridge {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    device: Option<Rc<Iface>>,
    main: Option<ChannelId>,
    timer: Option<TimerId>,
    retry_event: Option<EventId>,
    /// Duration of the last scan.
    scan_cost: Btime,
    /// All routes were exported for the first time.
    ready: bool,
    /// The next complete snapshot must replay local imports.
    reloading: bool,
    db: Database,
    /// Failed withdrawals outlive their route. A VXLAN dump omits the VID,
    /// so keep it separately from the physical key, with the port lifetime.
    withdrawals: HashMap<Entry, Withdrawal>,
    requests: Rc<Requests>,
    /// [`Requests::answer`]
    answer: Rc<dyn Fn(bool)>,
    vlans: Vlans,
    /// First read of unfiltered port memberships since the last scan.
    /// Cache failure too, so a batch of changes shares one retry.
    membership_read: Option<(u64, bool)>,
    /// Why the protocol does not start.
    failure: Option<String>,
    limit: RateLimit,
}

/// What matters about an interface for its entries.
#[derive(Default)]
struct Port {
    index: u32,
    /// `None` when it is not a port of the bridge.
    iface: Option<Rc<Iface>>,
    /// Network identifier of a VXLAN device, zero when there may be more of them.
    vni: Option<u32>,
}

impl Bridge {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Bridge {
        let main = cf.main_channel().map(|c| core.proto_add_channel(id, c));
        if let Some(ch) = main {
            core.channels[ch].reloadable = true;
        }
        core.protos[id].wants = Wants::IFACES | Wants::ROUTES;
        core.protos[id].rejects_own = true;
        core.protos[id].any_order = true;
        let requests = Rc::<Requests>::default();
        let r = requests.clone();
        Bridge {
            id,
            cf: cf.clone(),
            device: cf.spec::<BridgeConfig>().device.as_ref().map(|i| i.published()),
            main,
            timer: None,
            retry_event: None,
            scan_cost: Btime(0),
            ready: false,
            reloading: false,
            db: Database::default(),
            withdrawals: HashMap::new(),
            requests,
            answer: Rc::new(move |is_done| r.answer(is_done)),
            vlans: Vlans::default(),
            membership_read: None,
            failure: None,
            limit: RateLimit::log_default(),
        }
    }
    fn config(&self) -> &BridgeConfig {
        self.cf.spec()
    }
    fn index(&self) -> u32 {
        self.device.as_ref().map_or(0, |i| i.index.get())
    }
    fn is_device(&self, i: &Rc<Iface>) -> bool {
        self.device.as_ref().is_some_and(|d| Rc::ptr_eq(d, i))
    }

    // Start and end

    /// Check the device, `Err` with a message when it can not be used
    /// (`kbr_check_iface`, `kbr_sys_start`).
    fn check(&self, core: &Core) -> Result<(), (bird_core::log::Level, String)> {
        use bird_core::log::Level::{Err as Problem, Warn};
        let Some(i) = &self.device else { return Ok(()) };
        if iface_attr(i, EA_IFACE_TYPE) != Some(IF_TYPE_BRIDGE) {
            return Err((Problem, format!("Interface {} is not a bridge", i.name)));
        }
        if self.config().vlan_filtering && iface_attr(i, EA_IFACE_BRIDGE_VLAN_FILTERING) == Some(0) {
            return Err((Warn, "Mismatch in VLAN filtering".into()));
        }
        let is_owner = |p: &&ProtoId| {
            let is_same = core.proto_ref::<Bridge>(**p).is_some_and(|b| b.is_device(i));
            is_same && core.protos[**p].state == PState::Up
        };
        match core.proto_order.iter().filter(|p| **p != self.id).find(is_owner) {
            Some(p) => {
                let owner = &core.protos[*p].name;
                Err((Problem, format!("Bridge device {} already registered by {owner}", i.name)))
            }
            None => Ok(()),
        }
    }
    /// Begin work if it is possible. The same problem is not logged again when
    /// something else has changed.
    fn try_start(&mut self, core: &mut Core, is_new: bool) {
        let is_up = self.device.as_ref().is_some_and(|i| i.is_up());
        if !is_up || core.protos[self.id].state != PState::Start {
            return;
        }
        match self.check(core) {
            Ok(()) => {
                self.failure = None;
                self.begin(core);
            }
            Err((level, msg)) => {
                if is_new || self.failure.as_ref() != Some(&msg) {
                    bird_core::log::log_msg(level, format_args!("{}: {msg}", core.protos[self.id].name));
                }
                self.failure = Some(msg);
            }
        }
    }
    fn retry_open(&mut self, core: &mut Core) {
        let id = self.id;
        let timer = self.timer.get_or_insert_with(|| {
            let hook = proto_hook(id, |p: &mut Bridge, core| p.try_start(core, false));
            core.timer_new(Owner::Proto(id), Btime::ZERO, Btime::ZERO, hook)
        });
        core.timer_set_min(*timer, core.now() + OVERRUN_DELAY);
    }
    fn start_scans(&mut self, core: &mut Core) {
        if let Some(start) = self.timer.take() {
            core.timer_free(start);
        }
        let id = self.id;
        let hook = proto_hook(id, |p: &mut Bridge, core| p.scan(core));
        self.timer = Some(core.timer_new(Owner::Proto(id), self.config().scan_time, Btime(0), hook));
        let retry = proto_hook(id, |p: &mut Bridge, core| p.rescan(core));
        self.retry_event = Some(core.event_new(Owner::Proto(id), retry));
    }
    /// `kbr_started`
    fn begin(&mut self, core: &mut Core) {
        if !core.krt_open() {
            return self.retry_open(core);
        }
        let id = self.id;
        self.start_scans(core);
        core.proto_notify_state(id, PState::Up);
        let watch = move |core: &mut Core, n: &KernelNotice| {
            core.with_proto::<Bridge, _>(id, |p, core| p.notice(core, n));
        };
        core.krt_watch(id, EventKinds::FDB, Rc::new(watch));
        if let (true, Some(i)) = (self.config().vlan_filtering, &self.device) {
            let topic = format!("vlan:{}", i.name);
            let hook = move |core: &mut Core, msg: &dyn std::any::Any| {
                let Some(msg) = msg.downcast_ref::<VlanRequest>() else { return };
                core.with_proto::<Bridge, _>(id, |p, core| p.vlan_request(core, msg));
            };
            core.bus_subscribe(id, &topic, Rc::new(hook));
        }
    }
    /// Shutdown has a single bounded window for reading and restoring the
    /// port. Even a late successful read must release the FDB first.
    fn finish_writes(
        &mut self,
        core: &mut Core,
        mut read: impl FnMut(&mut Self, &mut Core) -> bool,
        mut delete: impl FnMut(&mut Netlink<'_>, &Entry),
    ) {
        let filtered =
            self.config().vlan_filtering && (self.ready || self.db.synced || !self.withdrawals.is_empty());
        for _ in 0..2 {
            if filtered && !read(self, core) {
                continue;
            }
            if self.db.synced || !self.withdrawals.is_empty() {
                self.flush_fdb(core, &mut delete);
            }
            if !filtered || !self.ready {
                break;
            }
            self.vlans.withdraw_all();
            if self.remove_vlans(core) {
                break;
            }
        }
    }

    fn flush_fdb(&mut self, core: &mut Core, mut delete: impl FnMut(&mut Netlink<'_>, &Entry)) {
        trace!(core, self.id, D_EVENTS, "Flushing bridge routes");
        let (db, mut k) = self.kernel(core);
        db.flush(&mut k);
        k.mode = WriteMode::FinalRetry;
        let mut moves = Vec::new();
        for (mut e, w) in std::mem::take(k.withdrawals) {
            e.vid = w.vid();
            if !k.can_finish(&e, w) {
                continue;
            }
            if w == Withdrawal::Moved
                || (e.is_untagged_master() && matches!(k.lookup(&e), Ok(Some(f)) if e.learned_elsewhere(&f)))
            {
                moves.push(e);
            } else {
                delete(&mut k, &e);
            }
        }
        // Only a proven move warrants checking the old port's individual
        // VLANs, without a wildcard delete. This is the unfiltered case.
        if !moves.is_empty() && self.read_vlans(core) {
            let (_, mut k) = self.kernel(core);
            k.mode = WriteMode::FinalRetry;
            for mut e in moves {
                let Some(members) = k.vlans.members(e.port, e.generation, usize::MAX) else { continue };
                for vid in members {
                    e.vid = vid;
                    delete(&mut k, &e);
                }
            }
        }
    }

    /// `kbr_shutdown`
    fn end(&mut self, core: &mut Core) {
        self.finish_requests(core);
        self.finish_writes(core, Self::read_vlans, |k, e| {
            k.send(FdbOp::Delete, e, None);
        });
        self.db.clear();
        self.withdrawals = HashMap::new();
        self.vlans = Vlans::default();
        self.membership_read = None;
        self.ready = false;
        self.reloading = false;
        if let Some(timer) = self.timer.take() {
            core.timer_free(timer);
        }
        if let Some(event) = self.retry_event.take() {
            core.event_free(event);
        }
        core.krt_unwatch(self.id);

        // Another instance may be waiting for the device.
        for p in core.proto_order.clone() {
            core.defer_proto(p, |p, core| {
                if let Some(p) = p.as_any_mut().downcast_mut::<Bridge>() {
                    p.try_start(core, false);
                }
            });
        }
    }

    // Exchange with the kernel

    /// Scan after the given time unless it is planned sooner.
    fn scan_within(&self, core: &mut Core, delay: Btime) {
        if let (true, Some(t)) = (self.ready, self.timer) {
            let when = core.now() + delay;
            core.timer_set_min(t, when);
        }
    }
    fn kernel<'a>(&'a mut self, core: &'a mut Core) -> (&'a mut Database, Netlink<'a>) {
        let bridge = self.index();
        let members_known = self.membership_read == Some((core.if_generation(), true));
        let mut k = Netlink {
            core,
            id: self.id,
            main: self.main,
            bridge,
            vlan_filtering: self.config().vlan_filtering,
            mode: WriteMode::Live,
            withdrawals: &mut self.withdrawals,
            timer: self.timer,
            retry_event: self.retry_event,
            requests: &self.requests,
            answer: &self.answer,
            vlans: &self.vlans,
            members_known,
            old_copies: HashMap::new(),
            limit: &mut self.limit,
        };
        let refused = std::mem::take(&mut *self.requests.refused.borrow_mut());
        refused.into_iter().for_each(|(e, old)| self.db.refused(&mut k, &e, old));
        (&mut self.db, k)
    }
    /// Wait for answers to all requests and use them.
    fn finish_requests(&mut self, core: &mut Core) {
        core.krt_flush();
        self.kernel(core);
    }

    fn find_port(&self, core: &Core, index: u32) -> Port {
        let iface = core.if_find_by_index(index).filter(|i| self.vlans.is_port(i, self.index()));
        let vxlan = iface.as_ref().filter(|i| iface_attr(i, EA_IFACE_TYPE) == Some(IF_TYPE_VXLAN));
        let vni = vxlan.map(|i| device_vni(i));
        Port { index, iface, vni }
    }
    /// The entry can be a route in the present mode.
    fn is_vlan_valid(&self, vid: u16) -> bool {
        (vid != 0) == self.config().vlan_filtering
    }
    /// Import a local address.
    fn import(&self, core: &mut Core, mac: MacAddr, vid: u16, kind: FdbKind, i: &Rc<Iface>) {
        let Some(ch) = self.main else { return };
        let mut a = Rta::new(Rts::Bridge, Scope::Universe, Rtd::Unicast);
        // Prefer explicit information about remote addresses (e.g. EVPN) to learned traffic.
        let is_remote = kind == FdbKind::Dynamic && iface_attr(i, EA_IFACE_TYPE) == Some(IF_TYPE_VXLAN);
        a.pref = if is_remote { 0 } else { core.channels[ch].preference };
        a.nh.push(Nexthop { iface: Some(i.clone()), ..Nexthop::default() });
        a.eattrs.set_int(EA_KBR_SOURCE, 0, EaType::Int, source_code(kind));
        core.rte_update_main(self.id, &NetAddr::Eth { mac, vid }, Some(a));
    }

    /// A notification of the kernel. Our own changes are not reported, unless that is not
    /// possible.
    fn notice(&mut self, core: &mut Core, n: &KernelNotice) {
        let (new, f) = match n {
            KernelNotice::Event(Event::Fdb { new, fdb }) => (*new, fdb),
            KernelNotice::Event(_) => return,
            KernelNotice::Overrun => return self.rescan(core),
        };
        if f.own || !self.is_vlan_valid(f.vid) || f.master.is_some_and(|m| m != self.index()) {
            return;
        }
        let Some(ch) = self.main else { return };
        let n = NetAddr::Eth { mac: f.mac, vid: f.vid };
        let port = self.find_port(core, f.ifindex);
        let current = || learned(core, self.id, ch, &n);
        if new && !f.kind.is_external() {
            // A queued confirmation may arrive before the complete dump.
            // Keep moves and withdrawals live, but let the dump admit new MACs.
            if self.reloading
                && core.recheck_imports_first(ch, [])
                && !current().is_some_and(Rte::is_imported)
            {
                return;
            }
            if let Some(i) = &port.iface {
                self.import(core, f.mac, f.vid, f.kind, i);
            }
            return;
        }
        let Some(r) = current() else { return };
        // A scan may already have seen a move. Neither a detached port nor a next
        // hop set by the import filter tells us where the address was learned.
        let learned_on = r.attrs.nh.first().and_then(|nh| nh.iface.as_ref());
        if !new
            && !r.flags.contains(RteFlags::WATCHED)
            && learned_on.zip(port.iface.as_ref()).is_some_and(|(a, b)| Rc::ptr_eq(a, b))
            && r.attrs.eattrs.get_int(EA_KBR_SOURCE, 0) == source_code(f.kind)
        {
            core.rte_update_main(self.id, &n, None);
        } else {
            self.scan_within(core, RESCAN_DELAY);
        }
    }

    // VLANs

    /// `kbr_vlan_req_notify`
    fn vlan_request(&mut self, core: &mut Core, r: &VlanRequest) {
        let what = if r.update { "request" } else { "withdraw" };
        trace!(
            core,
            self.id,
            D_EVENTS,
            "VLAN {what} received for {} VLANs on {}",
            r.vlans.len(),
            r.iface.name
        );
        let Some((port, generation)) = r.port(core, self.index()) else { return };
        if r.update && (core.protos.get(r.owner).is_none() || !self.vlans.is_port(&r.iface, self.index())) {
            return;
        }
        let mut is_changed = false;
        if !r.update && r.vlans.is_empty() {
            is_changed = self.vlans.withdraw(port, generation, r.owner, None);
        }
        for (vid, vni) in &r.vlans {
            let vid = *vid as u16;
            is_changed |= if r.update {
                self.vlans.request(port, generation, vid, r.owner, *vni).unwrap_or_else(|c| {
                    let name = |p: ProtoId| core.protos.get(p).map_or("?".into(), |p| p.name.clone());
                    log_warn!(
                        "{}: VLAN {vid} on {} requested by {} with VNI {vni}, but {} uses it with VNI {}",
                        name(self.id),
                        r.iface.name,
                        name(r.owner),
                        name(c.owner),
                        c.vni
                    );
                    true
                })
            } else {
                self.vlans.withdraw(port, generation, r.owner, Some(vid))
            };
        }
        if is_changed {
            self.scan_within(core, RESCAN_DELAY);
        }
    }
    /// Read VLANs of ports; `false` when it is not possible.
    fn read_vlans(&mut self, core: &mut Core) -> bool {
        self.vlans.read_complete = false;
        let Ok((list, true)) = core.krt_dump_all(&dump_vlans()) else { return false };
        self.learn_vlans(core, list);
        true
    }

    fn learn_vlans(&mut self, core: &Core, list: Vec<Event>) {
        let bridge = self.index();
        let mut detached = std::collections::HashMap::new();
        let ports = list.into_iter().filter_map(|e| match e {
            Event::Vlans { new: true, port } if port.master == bridge => Some(port),
            Event::Vlans { port, .. } => {
                if let Some(i) =
                    core.if_find_by_index(port.ifindex).filter(|i| i.master_index.get() == bridge)
                {
                    detached.insert(port.ifindex, i.attachment_generation());
                }
                None
            }
            _ => None,
        });
        self.vlans.scanned(ports.collect(), |index| {
            let i = core.if_find_by_index(index).filter(|i| {
                i.master_index.get() == bridge && bridge != 0 && !detached.contains_key(&index)
            })?;
            Some((i.attachment_generation(), device_vni(&i)))
        });
        self.vlans.detached = detached;
    }
    /// `kbr_prune_vlans0`
    fn add_vlans(&mut self, core: &mut Core, complete_fdb: bool) {
        let list = if complete_fdb { self.vlans.additions() } else { self.vlans.repairs() };
        self.apply_vlans(core, list, true, Self::change_vlan);
        if complete_fdb {
            let failed = self.vlans.failed_ports.iter().map(|(&port, &generation)| (port, generation));
            self.db.defer_initial(failed);
        }
    }
    /// `kbr_prune_vlans1`
    fn remove_vlans(&mut self, core: &mut Core) -> bool {
        self.apply_vlans(core, self.vlans.removals(), false, Self::change_vlan)
    }
    fn apply_vlans(
        &mut self,
        core: &mut Core,
        list: Vec<Change>,
        adding: bool,
        mut write: impl FnMut(&mut Core, &Change) -> bool,
    ) -> bool {
        for c in list {
            if self.vlans.failed_ports.contains_key(&c.port) {
                continue;
            }
            let Some(i) =
                self.find_port(core, c.port).iface.filter(|i| i.attachment_generation() == c.generation)
            else {
                continue;
            };
            if !c.is_partial && adding {
                let what = if c.old.member.is_none() { "Adding" } else { "Updating" };
                let vni = c.new.vni.unwrap_or_else(|| device_vni(&i));
                trace!(core, self.id, D_EVENTS, "{what} VLAN {} VNI {vni} on {}", c.vid, i.name);
            } else if !c.is_partial {
                let what = if c.new.member.is_none() { "Removing" } else { "Restoring" };
                trace!(core, self.id, D_EVENTS, "{what} VLAN {} on {}", c.vid, i.name);
            }
            let ok = write(core, &c);
            self.vlans.done(&c, ok);
        }
        self.vlans.failed_ports.is_empty()
    }
    fn change_vlan(core: &mut Core, c: &Change) -> bool {
        update_vlan(c.port, c.vid, c.old, c.new)
            .into_iter()
            .all(|r| core.krt_request(r.request, r.ignore_missing).is_ok())
    }

    // Exported routes

    /// Entries for a route in both databases. There is the first one always.
    fn wanted(&self, n: &NetAddr, r: &Rte) -> Option<(Wanted, Option<Wanted>)> {
        let NetAddr::Eth { mac, vid } = *n else { return None };
        let nh = r.attrs.nh.first().filter(|_| is_usable(r))?;
        let i = nh.iface.as_ref()?;
        // For now, VLANs are managed only for EVPN.
        let needs_vlan = self.config().vlan_filtering && r.attrs.source == Rts::Evpn;
        let generation = i.attachment_generation();
        let entry = |tunnel| Wanted {
            entry: Entry { mac, vid, port: i.index.get(), generation, tunnel },
            needs_vlan,
        };
        let vni = |v: u32| if v != 0 { v } else { device_vni(i) };
        let tunnel = (!nh.gw.is_zero()).then(|| Tunnel {
            dst: Some(nh.gw),
            vni: vni(nh.labels.first().copied().unwrap_or(0)),
            src_vni: vni(r.attrs.eattrs.get_int(EA_MPLS_LABEL, 0)),
        });
        Some((entry(None), tunnel.map(|t| entry(Some(t)))))
    }
}

/// Include filtered and damped addresses, neither of which counts as imported.
fn learned<'a>(core: &'a Core, id: ProtoId, ch: ChannelId, n: &NetAddr) -> Option<&'a Rte> {
    let net = core.tables[core.channels[ch].table].fib.find(n)?;
    net.routes.iter().find(|r| r.src.proto == id && r.sender(core) == ch)
}

/// Only one next hop with an interface can be installed. A filter may change it.
fn is_usable(r: &Rte) -> bool {
    r.attrs.dest == Rtd::Unicast && r.attrs.nh.len() == 1 && r.attrs.nh[0].iface.is_some()
}
fn iface_attr(i: &Iface, id: EaCode) -> Option<u32> {
    Some(i.attrs.borrow().as_ref()?.eattrs.find(id)?.val.int())
}
fn device_vni(i: &Iface) -> u32 {
    iface_attr(i, EA_IFACE_VXLAN_ID).unwrap_or(0)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum WriteMode {
    Live,
    Snapshot,
    FinalRetry,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Permission {
    Change,
    Moved,
}

/// Changes entries in the kernel.
struct Netlink<'a> {
    core: &'a mut Core,
    id: ProtoId,
    main: Option<ChannelId>,
    bridge: u32,
    vlan_filtering: bool,
    mode: WriteMode,
    withdrawals: &'a mut HashMap<Entry, Withdrawal>,
    timer: Option<TimerId>,
    retry_event: Option<EventId>,
    requests: &'a Requests,
    answer: &'a Rc<dyn Fn(bool)>,
    vlans: &'a Vlans,
    members_known: bool,
    /// External entries outside the new port's VLANs, during reconciliation.
    old_copies: HashMap<(MacAddr, u32, u64), Vec<u16>>,
    limit: &'a mut RateLimit,
}

impl Netlink<'_> {
    fn can_finish(&self, e: &Entry, w: Withdrawal) -> bool {
        let Some(i) = self.core.if_find_by_index(e.port) else { return false };
        if i.attachment_generation() != e.generation || !self.vlans.is_port(&i, self.bridge) {
            return false;
        }
        if !e.mac.is_zero() {
            return true;
        }
        // GET cannot identify individual flood destinations. Issue an
        // exact postponed delete once. A previously failed one must wait
        // for a complete FDB and must not be replayed on shutdown.
        matches!(w, Withdrawal::Deferred(_))
            && e.tunnel.is_some_and(|t| {
                t.dst.is_some() && (e.vid == 0 || self.vlans.mapped(e.port, e.generation, e.vid, t.src_vni))
            })
    }

    fn lookup(&mut self, e: &Entry) -> Result<Option<Fdb>, ()> {
        match self.core.krt_get(e.to_kernel().lookup(self.bridge)) {
            Ok(None) => Ok(None),
            Ok(Some(Event::Fdb { new: true, fdb }))
                if fdb.mac == e.mac
                    && (e.tunnel.is_some() || (!fdb.own && fdb.vid == e.vid))
                    && fdb.master.is_none_or(|master| master == self.bridge) =>
            {
                Ok(Some(fdb))
            }
            _ => Err(()),
        }
    }

    // A lost or empty GET can follow a learned move. The actual import
    // proves it only while its interface still identifies the learning port.
    fn learned_move(&self, e: &Entry) -> bool {
        if !e.is_untagged_master() {
            return false;
        }
        let n = NetAddr::Eth { mac: e.mac, vid: 0 };
        let Some(r) = self.main.and_then(|ch| learned(self.core, self.id, ch, &n)) else { return false };
        !r.flags.contains(RteFlags::WATCHED)
            && r.attrs.eattrs.get_int(EA_KBR_SOURCE, 0) == KBR_SRC_DYNAMIC
            && r.attrs
                .nh
                .first()
                .and_then(|nh| nh.iface.as_ref())
                .is_some_and(|i| i.index.get() != e.port && i.master_index.get() == self.bridge)
    }

    fn retry(&mut self, withdrawal: Option<(&Entry, Withdrawal)>) {
        if self.mode == WriteMode::FinalRetry {
            return;
        }
        if let Some((e, reason)) = withdrawal {
            let key = e.withdrawal_key();
            if matches!(reason, Withdrawal::Deferred(_)) {
                self.withdrawals.entry(key).or_insert(reason);
            } else {
                self.withdrawals.insert(key, reason);
            }
            // During reconciliation, account for the cost of this scan first.
            if self.mode == WriteMode::Snapshot {
                return;
            }
        }
        if let Some(t) = self.timer {
            self.core.timer_set_min(t, self.core.now() + OVERRUN_DELAY);
        }
    }

    fn port_name(&self, e: &Entry) -> Rc<str> {
        self.core.if_find_by_index(e.port).map_or("?".into(), |i| (*i.name).into())
    }

    fn may_write_copies(&mut self, e: &Entry, old: Option<&Entry>, iface: &Iface) -> bool {
        if self.mode == WriteMode::Snapshot || e.tunnel.is_some() || e.vid != 0 {
            return true;
        }
        if !self.members_known {
            return false;
        }
        // Bound extra synchronous probes by the number of requests in
        // one batch. Larger VLAN ranges share a single FDB scan.
        let Some(members) = self.vlans.members(e.port, e.generation, BATCH_MAX) else {
            self.retry(None);
            return false;
        };
        for vid in members {
            let copy = |e: &Entry| Entry { vid, ..e.clone() };
            if self.may_change(&copy(e), old.map(copy).as_ref(), iface, false).is_none() {
                return false;
            }
        }
        true
    }

    /// Between snapshots another writer can take over a key without a
    /// notification. Even NLM_F_EXCL can move an externally learned MAC.
    fn may_change(
        &mut self,
        e: &Entry,
        old: Option<&Entry>,
        iface: &Iface,
        delete: bool,
    ) -> Option<Permission> {
        // Flood destinations are appended and removed individually. A lookup
        // would return just the first destination in the list.
        if self.mode == WriteMode::Snapshot || e.mac.is_zero() {
            return Some(Permission::Change);
        }
        let found = match self.lookup(e) {
            Ok(Some(fdb)) => fdb,
            Ok(None) if !delete => return Some(Permission::Change),
            missing => {
                // The learned address can disappear before GET, leaving
                // just the old VLAN copies. Missing alone proves no move.
                let moved = delete && self.mode == WriteMode::Live && self.learned_move(e);
                if moved || missing.is_err() {
                    self.retry(delete.then_some((e, Withdrawal::failed(e, moved))));
                }
                return None;
            }
        };
        // An untagged master write also created a copy for every VLAN of
        // this port. A learned move can change only the untagged entry. A
        // delete on the old port removes its copies and cannot remove the
        // address on the new port. On a later retry those VLANs may
        // already belong to another writer.
        if delete && e.tunnel.is_none() && e.vid == 0 && found.ifindex != e.port {
            if self.mode != WriteMode::Live {
                return None;
            }
            return Some(if e.learned_elsewhere(&found) { Permission::Moved } else { Permission::Change });
        }
        if !found.kind.is_external() {
            return (!delete).then_some(Permission::Change);
        }
        let old = if delete { Some(e) } else { old };
        let old = old.filter(|_| found.kind == FdbKind::External)?;
        let generation = self.core.if_find_by_index(found.ifindex)?.attachment_generation();
        let actual = if found.own {
            Entry::from_tunnel(&found, device_vni(iface), generation, old.vid)
        } else {
            Entry { mac: found.mac, vid: found.vid, port: found.ifindex, generation, tunnel: None }
        };
        (actual == *old).then_some(Permission::Change)
    }
}

impl Kernel for Netlink<'_> {
    fn send(&mut self, op: FdbOp, e: &Entry, old: Option<&Entry>) -> bool {
        let is_delete = op == FdbOp::Delete;
        // Entries are gone with their interface.
        let Some(i) = self.core.if_find_by_index(e.port) else { return is_delete };
        if i.attachment_generation() != e.generation {
            return is_delete;
        }
        if !self.vlans.is_port(&i, self.bridge) {
            if !is_delete {
                let name = &self.core.protos[self.id].name;
                log_rl!(self.limit, Warn, "{name}: Interface {} is not a port of the bridge", i.name);
            }
            return is_delete;
        }
        if self.vlan_filtering
            && (self.vlan_write_failed(e.port)
                || old.is_some_and(|e| self.vlan_write_failed(e.port))
                || (!self.vlans.read_complete && (is_delete || e.tunnel.is_some() || old.is_some())))
        {
            // A failed VLAN pass already schedules a retry after measuring
            // this scan. Keep its deadline and record outstanding deletes.
            if is_delete {
                self.retry(Some((e, Withdrawal::Deferred(e.vid))));
            } else if self.mode == WriteMode::Live {
                self.retry(None);
            }
            return false;
        }
        let permission = self.may_change(e, old, &i, is_delete);
        if permission.is_none() || (!is_delete && !self.may_write_copies(e, old, &i)) {
            self.trace(e, "skipping unverified change");
            return is_delete;
        }
        let request: Request = e.to_kernel().request(op);
        if is_delete {
            if self.core.krt_request(request, true).is_err() {
                self.retry(Some((e, Withdrawal::failed(e, permission == Some(Permission::Moved)))));
                return false;
            }
            if !self.withdrawals.is_empty() {
                self.withdrawals.remove(&e.withdrawal_key());
            }
            return true;
        }
        // Replace moves only the VLANs of the new port. Leftover copies
        // on the old port would block a move back to that port.
        let mut copies = Vec::new();
        if let Some(old) = old.filter(|_| e.tunnel.is_none() && e.vid == 0) {
            if self.mode == WriteMode::Snapshot {
                copies = self.old_copies.remove(&(e.mac, old.port, old.generation)).unwrap_or_default();
            } else if let Some(members) = self.vlans.members(old.port, old.generation, BATCH_MAX) {
                copies.extend(members.filter(|&vid| !self.vlans.is_member(e.port, e.generation, vid)));
            } else {
                self.retry(None);
                return false;
            }
        }
        if let Some(old) = old.filter(|_| !copies.is_empty()) {
            // Wait for confirmation. Each explicit delete checks the exact
            // port and VLAN, using the snapshot or a fresh lookup.
            if self.core.krt_request(request, false).is_err() {
                self.retry(None);
                return false;
            }
            for vid in copies {
                self.send(FdbOp::Delete, &Entry { vid, ..old.clone() }, None);
            }
        } else {
            self.requests.sent.borrow_mut().push_back((e.clone(), old.cloned()));
            let receipt = match self.retry_event {
                Some(event) => Accepted::HookWithRetry(self.answer.clone(), event),
                None => Accepted::Hook(self.answer.clone()),
            };
            self.core.krt_request_later(request, Some(receipt), false);
        }
        // An address which we take over is not a local one any more.
        if let (None, Some(ch)) = (e.tunnel, self.main) {
            let n = NetAddr::Eth { mac: e.mac, vid: e.vid };
            if learned(self.core, self.id, ch, &n).is_some() {
                self.core.rte_update_main(self.id, &n, None);
            }
        }
        true
    }
    fn has_vlan(&self, e: &Entry, src_vni: Option<u32>) -> bool {
        self.vlans.is_active(e.port, e.generation, e.vid, src_vni)
    }
    fn vlan_write_failed(&self, port: u32) -> bool {
        self.vlans.failed_ports.contains_key(&port)
    }
    /// `kbr_trace`
    fn trace(&mut self, e: &Entry, what: &str) {
        if self.core.protos[self.id].debug & D_PACKETS == 0 {
            return;
        }
        let (n, dev) = (NetAddr::Eth { mac: e.mac, vid: e.vid }, self.port_name(e));
        match e.tunnel {
            None => trace!(self.core, self.id, D_PACKETS, "{n} dev {dev}: {what}"),
            Some(t) => {
                let dst = t.dst.map_or("?".into(), |d| d.to_string());
                trace!(self.core, self.id, D_PACKETS, "{n} dev {dev} dst {dst} vni {}: {what}", t.vni)
            }
        }
    }
    fn trace_ignored(&mut self, e: &Entry, what: &str) {
        let n = NetAddr::Eth { mac: e.mac, vid: e.vid };
        let (vid, dev) = (e.vid, self.port_name(e));
        trace!(self.core, self.id, D_ROUTES, "{n} {what} ignored - vlan {vid} not active on {dev}");
    }
}

impl Proto for Bridge {
    bird_core::proto_common!();

    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {
        self.config().device.iter().for_each(visit);
    }

    fn start(&mut self, _core: &mut Core) -> PState {
        PState::Start
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.end(core);
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let c = new.spec::<BridgeConfig>();
        let id = self.id;
        if c.device != self.config().device || c.vlan_filtering != self.config().vlan_filtering {
            return false;
        }
        if !core.proto_configure_channels(self, id, new) {
            return false;
        }
        let old = std::mem::replace(&mut self.cf, new.clone());
        let running = core.protos[id].state == PState::Up;
        if let (true, Some(t)) = (running && old.spec::<BridgeConfig>().scan_time != c.scan_time, self.timer)
        {
            core.timer_set_recurrent(t, c.scan_time);
            // Preserve a pending retry even when periodic scans are disabled.
            self.scan_within(core, Btime(0));
        }
        true
    }

    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        if !self.is_device(i) {
            return;
        }
        let is_running = core.protos[self.id].state == PState::Up;
        if is_running && (change.contains(IfChange::DOWN) || self.check(core).is_err()) {
            self.end(core);
            core.proto_notify_state(self.id, PState::Down);
        } else if change.intersects(IfChange::UP | IfChange::ATTRS) {
            self.try_start(core, change.contains(IfChange::UP));
        }
    }

    /// Reject what can not be in the bridge, besides our own routes.
    fn preexport(&mut self, _core: &mut Core, _ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        let NetAddr::Eth { vid, .. } = *n else { return PreExport::Reject };
        if r.src.proto == self.id || !is_usable(r) || !self.is_vlan_valid(vid) {
            return PreExport::Reject;
        }
        PreExport::Process
    }
    /// `kbr_rt_notify`
    fn rt_notify(
        &mut self,
        core: &mut Core,
        _: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        let NetAddr::Eth { mac, vid } = *n else { return };
        let Some(source) = new.or(old).map(|r| r.src.global_id) else { return };
        let (bridge, tunnel) = new.and_then(|r| self.wanted(n, r)).map_or((None, None), |w| (Some(w.0), w.1));
        let untagged = vid == 0 && !mac.is_zero() && bridge.is_some();
        if self.db.synced && untagged && self.membership_read.is_none_or(|(g, _)| g != core.if_generation()) {
            let complete = self.read_vlans(core);
            self.membership_read = Some((core.if_generation(), complete));
            if !complete {
                self.rescan(core);
            }
        }
        let (db, mut k) = self.kernel(core);
        if mac.is_zero() {
            db.set_flood(&mut k, vid, source, tunnel);
        } else {
            db.set_route(&mut k, mac, vid, bridge, tunnel);
        }
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        core.damping_refresh(ch);
        self.reloading = true;
        core.channel_set_import_pending(ch, true);
        self.scan_within(core, Btime(0));
    }
    fn feed_begin(&mut self, _core: &mut Core, _ch: ChannelId, initial: bool) {
        if initial {
            // What was installed for an earlier export will be found by a scan.
            self.db.clear();
            self.ready = false;
        }
    }
    fn feed_end(&mut self, core: &mut Core, _ch: ChannelId) {
        self.ready = true;
        self.scan_within(core, Btime(0));
    }
}

#[cfg(test)]
mod tests;
