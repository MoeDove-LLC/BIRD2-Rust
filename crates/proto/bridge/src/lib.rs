//! Protocol `bridge`: synchronization of an ethernet table with a bridge of the
//! operating system (`proto/bridge` and the related part of `sysdep/linux`).
//!
//! Addresses learned by the bridge are imported, exported routes are installed. For
//! remote addresses, that means an entry of the bridge and one of the tunnel (VXLAN)
//! device, see [`fdb`]. The state of the kernel is regularly compared with the
//! exported routes. With VLAN filtering, the protocol also configures VLANs of
//! tunnel devices on requests of other protocols, see [`vlan`].

mod fdb;
mod vlan;

use bird_core::bus::VlanRequest;
use bird_core::krt::{Accepted, EventKinds, KernelNotice};
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use bird_core::sys::netlink::bridge::{dump_fdb, dump_vlans, update_vlan, Fdb, FdbKind, FdbOp};
use bird_core::sys::netlink::{Event, Request};
use bird_core::{log_rl, log_warn, trace};
use bird_vpn::{bgp_better, EA_KBR_SOURCE, KBR_SRC_DYNAMIC, KBR_SRC_LOCAL, KBR_SRC_STATIC};
use fdb::{Database, Entry, Kernel, Tunnel, Wanted};
use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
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
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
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
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// Letters and names for values of [`EA_KBR_SOURCE`].
const SOURCES: [(char, &str); 4] = [('B', "bird"), ('L', "local"), ('S', "static"), ('D', "dynamic")];

fn source_code(kind: FdbKind) -> u32 {
    match kind {
        FdbKind::External => 0,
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
    device: Option<Rc<Iface>>,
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
        let iface = p.core.if_get_by_name(&name);
        cf.spec_mut::<BridgeConfig>().device = Some(iface);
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

struct Bridge {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    main: Option<ChannelId>,
    timer: Option<TimerId>,
    /// Duration of the last scan.
    scan_cost: Btime,
    /// All routes were exported for the first time.
    ready: bool,
    db: Database,
    requests: Rc<Requests>,
    /// [`Requests::answer`]
    answer: Rc<dyn Fn(bool)>,
    vlans: Vlans,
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
impl Port {
    /// The interface, unless the entry belongs to another bridge.
    fn iface_of(&self, f: &Fdb, bridge: u32) -> Option<&Rc<Iface>> {
        self.iface.as_ref().filter(|_| f.master.is_none_or(|m| m == bridge))
    }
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
            main,
            timer: None,
            scan_cost: Btime(0),
            ready: false,
            db: Database::default(),
            requests,
            answer: Rc::new(move |is_done| r.answer(is_done)),
            vlans: Vlans::default(),
            failure: None,
            limit: RateLimit::log_default(),
        }
    }
    fn config(&self) -> &BridgeConfig {
        self.cf.spec()
    }
    fn index(&self) -> u32 {
        self.config().device.as_ref().map_or(0, |i| i.index.get())
    }
    fn is_device(&self, i: &Rc<Iface>) -> bool {
        self.config().device.as_ref().is_some_and(|d| Rc::ptr_eq(d, i))
    }

    // Start and end

    /// Check the device, `Err` with a message when it can not be used
    /// (`kbr_check_iface`, `kbr_sys_start`).
    fn check(&self, core: &Core) -> Result<(), (bird_core::log::Level, String)> {
        use bird_core::log::Level::{Err as Problem, Warn};
        let Some(i) = &self.config().device else { return Ok(()) };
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
        let is_up = self.config().device.as_ref().is_some_and(|i| i.is_up());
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
    /// `kbr_started`
    fn begin(&mut self, core: &mut Core) {
        if !core.krt_open() {
            return;
        }
        let id = self.id;
        let hook = proto_hook(id, |p: &mut Bridge, core| p.scan(core));
        self.timer = Some(core.timer_new(Owner::Proto(id), self.config().scan_time, Btime(0), hook));
        core.proto_notify_state(id, PState::Up);
        let watch = move |core: &mut Core, n: &KernelNotice| {
            core.with_proto::<Bridge, _>(id, |p, core| p.notice(core, n));
        };
        core.krt_watch(id, EventKinds::FDB, Rc::new(watch));
        if let (true, Some(i)) = (self.config().vlan_filtering, &self.config().device) {
            let topic = format!("vlan:{}", i.name);
            let hook = move |core: &mut Core, msg: &dyn std::any::Any| {
                let Some(msg) = msg.downcast_ref::<VlanRequest>() else { return };
                core.with_proto::<Bridge, _>(id, |p, core| p.vlan_request(core, msg));
            };
            core.bus_subscribe(id, &topic, Rc::new(hook));
        }
    }
    /// `kbr_shutdown`
    fn end(&mut self, core: &mut Core) {
        self.finish_requests(core);
        if self.db.synced {
            trace!(core, self.id, D_EVENTS, "Flushing bridge routes");
            let (db, mut k) = self.kernel(core);
            db.flush(&mut k);
        }
        self.db.clear();
        if self.ready && self.config().vlan_filtering {
            self.vlans.withdraw_all();
            if self.read_vlans(core) {
                self.remove_vlans(core);
            }
        }
        self.vlans = Vlans::default();
        self.ready = false;
        self.timer = None;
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
        let mut k = Netlink {
            core,
            id: self.id,
            main: self.main,
            bridge,
            requests: &self.requests,
            answer: &self.answer,
            vlans: &self.vlans,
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

    /// Compare the state of the kernel with what it should be (`kbr_scan`).
    fn scan(&mut self, core: &mut Core) {
        let Some(ch) = self.main.filter(|_| self.ready) else { return };
        trace!(core, self.id, D_EVENTS, "Scanning bridge table");
        let start = Btime::now_mono();
        // VLANs have to exist before entries which belong to them.
        let has_vlans = self.config().vlan_filtering && self.read_vlans(core);
        if has_vlans {
            self.add_vlans(core);
        }
        let t = core.channels[ch].table;
        core.rt_refresh_begin(t, ch);
        // What the kernel has refused before is known from the scan too.
        self.finish_requests(core);
        let by_vni = self.vlans.by_vni();
        // Entries of a port follow one after another.
        let mut port = Port::default();
        let is_complete = core.krt_dump_again(&dump_fdb(self.index()), &mut |core, e| match e {
            None => self.db.scan_begin(),
            Some(Event::Fdb { new: true, fdb }) => {
                if port.index != fdb.ifindex {
                    port = self.find_port(core, fdb.ifindex);
                }
                self.scanned(core, &fdb, &port, &by_vni)
            }
            Some(_) => {}
        });
        // Without the complete list, nothing can be said about missing entries.
        let is_first = !self.db.synced;
        if is_complete.is_ok_and(|c| c) {
            trace!(core, self.id, D_EVENTS, "Prunning bridge table");
            let (db, mut k) = self.kernel(core);
            db.scan_end(&mut k);
            core.rt_refresh_end(t, ch);
            if is_first {
                trace!(core, self.id, D_EVENTS, "Synced");
            }
        } else {
            let (db, mut k) = self.kernel(core);
            db.scan_apply(&mut k);
        }
        if has_vlans {
            self.remove_vlans(core);
        }
        self.scan_cost = Btime::now_mono() - start;
    }

    fn find_port(&self, core: &Core, index: u32) -> Port {
        let iface = core.if_find_by_index(index).filter(|i| i.master_index.get() == self.index());
        let vxlan = iface.as_ref().filter(|i| iface_attr(i, EA_IFACE_TYPE) == Some(IF_TYPE_VXLAN));
        let vni = vxlan.map(|i| device_vni(i));
        Port { index, iface, vni }
    }
    /// The entry can be a route in the present mode.
    fn is_vlan_valid(&self, vid: u16) -> bool {
        (vid != 0) == self.config().vlan_filtering
    }
    /// An entry found by a scan (`nl_parse_fdb`, `kbr_got_fdb`). Entries of others
    /// are imported from the bridge only.
    fn scanned(&mut self, core: &mut Core, f: &Fdb, port: &Port, by_vni: &HashMap<(u32, u32), u16>) {
        let Some(i) = port.iface_of(f, self.index()) else { return };
        let is_ours = f.kind == FdbKind::External;
        if !f.own {
            if !self.is_vlan_valid(f.vid) {
                return;
            }
            let e = Entry { mac: f.mac, vid: f.vid, port: f.ifindex, tunnel: None };
            return if is_ours { self.review(core, &e) } else { self.import(core, f, Some(i)) };
        }
        let Some(vni) = port.vni.filter(|_| is_ours) else { return };
        // The kernel leaves out identifiers which are the same as of the device.
        let tunnel = Tunnel { dst: f.dst, vni: f.vni.unwrap_or(vni), src_vni: f.src_vni.unwrap_or(vni) };
        let mut e = Entry { mac: f.mac, vid: 0, port: f.ifindex, tunnel: Some(tunnel) };
        if self.config().vlan_filtering {
            match self.db.vlan_of(&e).or_else(|| by_vni.get(&(e.port, tunnel.src_vni)).copied()) {
                Some(vid) => e.vid = vid,
                // VLANs of the port are managed here, so nothing else may use it.
                None if self.vlans.is_managed(e.port) => {}
                None => {
                    let (n, vni) = (NetAddr::Eth { mac: f.mac, vid: 0 }, tunnel.src_vni);
                    trace!(core, self.id, D_PACKETS, "FDB {n} unknown vni {vni}");
                    return;
                }
            }
        }
        self.review(core, &e)
    }
    fn review(&mut self, core: &mut Core, e: &Entry) {
        let (db, mut k) = self.kernel(core);
        db.scan(&mut k, e);
    }
    /// Import a local address, or withdraw it.
    fn import(&self, core: &mut Core, f: &Fdb, i: Option<&Rc<Iface>>) {
        let Some(ch) = self.main else { return };
        let a = i.map(|i| {
            let mut a = Rta::new(Rts::Bridge, Scope::Universe, Rtd::Unicast);
            // Whatever else is known about addresses behind a tunnel, as from EVPN, is
            // better than traffic from there.
            let is_remote = f.kind == FdbKind::Dynamic && iface_attr(i, EA_IFACE_TYPE) == Some(IF_TYPE_VXLAN);
            a.pref = if is_remote { 0 } else { core.channels[ch].preference };
            a.nh.push(Nexthop { iface: Some(i.clone()), ..Nexthop::default() });
            a.eattrs.set_int(EA_KBR_SOURCE, 0, EaType::Int, source_code(f.kind));
            a
        });
        core.rte_update_main(self.id, &NetAddr::Eth { mac: f.mac, vid: f.vid }, a);
    }

    /// A notification of the kernel. Our own changes are not reported, unless that is not
    /// possible.
    fn notice(&mut self, core: &mut Core, n: &KernelNotice) {
        let (new, f) = match n {
            KernelNotice::Event(Event::Fdb { new, fdb }) => (*new, fdb),
            KernelNotice::Event(_) => return,
            KernelNotice::Overrun => {
                let delay = OVERRUN_DELAY.max(Btime(self.scan_cost.0.saturating_mul(SCAN_REST)));
                return self.scan_within(core, delay);
            }
        };
        if f.own || !self.is_vlan_valid(f.vid) {
            return;
        }
        let port = self.find_port(core, f.ifindex);
        let Some(i) = port.iface_of(f, self.index()) else { return };
        if new && f.kind != FdbKind::External {
            self.import(core, f, Some(i));
        } else if let Some(ch) = self.main {
            withdraw(core, self.id, ch, f.mac, f.vid);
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
        let port = r.iface.index.get();
        let mut is_changed = false;
        if !r.update && r.vlans.is_empty() {
            is_changed = self.vlans.withdraw(r.owner, None);
        }
        for (vid, vni) in &r.vlans {
            let vid = *vid as u16;
            is_changed |= if r.update {
                self.vlans.request(port, vid, r.owner, *vni).unwrap_or_else(|c| {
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
                self.vlans.withdraw(r.owner, Some((port, vid)))
            };
        }
        if is_changed {
            self.scan_within(core, RESCAN_DELAY);
        }
    }
    /// Read VLANs of ports; `false` when it is not possible.
    fn read_vlans(&mut self, core: &mut Core) -> bool {
        let Ok((list, true)) = core.krt_dump_all(&dump_vlans()) else { return false };
        let bridge = self.index();
        let ports = list.into_iter().filter_map(|e| match e {
            Event::Vlans { new: true, port } if port.master == bridge => Some(port),
            _ => None,
        });
        self.vlans.scanned(ports.collect(), |i| core.if_find_by_index(i).map_or(0, |i| device_vni(&i)));
        true
    }
    /// `kbr_prune_vlans0`
    fn add_vlans(&mut self, core: &mut Core) {
        for c in self.vlans.additions() {
            let Some(i) = core.if_find_by_index(c.port) else { continue };
            if !c.is_partial {
                let what = if c.old.member.is_none() { "Adding" } else { "Updating" };
                let vni = c.new.vni.unwrap_or_else(|| device_vni(&i));
                trace!(core, self.id, D_EVENTS, "{what} VLAN {} VNI {vni} on {}", c.vid, i.name);
            }
            self.change_vlan(core, &c);
        }
    }
    /// `kbr_prune_vlans1`
    fn remove_vlans(&mut self, core: &mut Core) {
        for c in self.vlans.removals() {
            let Some(i) = core.if_find_by_index(c.port) else { continue };
            let what = if c.new.member.is_none() { "Removing" } else { "Restoring" };
            trace!(core, self.id, D_EVENTS, "{what} VLAN {} on {}", c.vid, i.name);
            self.change_vlan(core, &c);
        }
    }
    fn change_vlan(&mut self, core: &mut Core, c: &Change) {
        let mut list = update_vlan(c.port, c.vid, c.old, c.new).into_iter();
        let is_done = list.all(|r| core.krt_request(r.request, r.ignore_missing).is_ok());
        self.vlans.done(c, is_done);
    }

    // Exported routes

    /// Entries for a route in both databases. There is the first one always.
    fn wanted(&self, n: &NetAddr, r: &Rte) -> Option<(Wanted, Option<Wanted>)> {
        let NetAddr::Eth { mac, vid } = *n else { return None };
        let nh = r.attrs.nh.first().filter(|_| is_usable(r))?;
        let i = nh.iface.as_ref()?;
        // For now, VLANs are managed only for EVPN.
        let needs_vlan = self.config().vlan_filtering && r.attrs.source == Rts::Evpn;
        let entry = |tunnel| Wanted { entry: Entry { mac, vid, port: i.index.get(), tunnel }, needs_vlan };
        let vni = |v: u32| if v != 0 { v } else { device_vni(i) };
        let tunnel = (!nh.gw.is_zero()).then(|| Tunnel {
            dst: Some(nh.gw),
            vni: vni(nh.labels.first().copied().unwrap_or(0)),
            src_vni: vni(r.attrs.eattrs.get_int(EA_MPLS_LABEL, 0)),
        });
        Some((entry(None), tunnel.map(|t| entry(Some(t)))))
    }
}

/// Withdraw a local address if it was imported.
fn withdraw(core: &mut Core, id: ProtoId, ch: ChannelId, mac: MacAddr, vid: u16) {
    let c = &core.channels[ch];
    if c.stats.imp_routes == 0 {
        return;
    }
    let n = NetAddr::Eth { mac, vid };
    let net = core.tables[c.table].fib.find(&n);
    if net.is_some_and(|n| n.routes.iter().any(|r| r.src.proto == id)) {
        core.rte_update_main(id, &n, None);
    }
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

/// Changes entries in the kernel.
struct Netlink<'a> {
    core: &'a mut Core,
    id: ProtoId,
    main: Option<ChannelId>,
    bridge: u32,
    requests: &'a Requests,
    answer: &'a Rc<dyn Fn(bool)>,
    vlans: &'a Vlans,
    limit: &'a mut RateLimit,
}

impl Netlink<'_> {
    fn port_name(&self, e: &Entry) -> Rc<str> {
        self.core.if_find_by_index(e.port).map_or("?".into(), |i| (*i.name).into())
    }
}

impl Kernel for Netlink<'_> {
    fn send(&mut self, op: FdbOp, e: &Entry, old: Option<&Entry>) -> bool {
        let is_delete = op == FdbOp::Delete;
        // Entries are gone with their interface.
        let Some(i) = self.core.if_find_by_index(e.port) else { return is_delete };
        if i.master_index.get() != self.bridge && !(is_delete && e.tunnel.is_some()) {
            if !is_delete {
                let name = &self.core.protos[self.id].name;
                log_rl!(self.limit, Warn, "{name}: Interface {} is not a port of the bridge", i.name);
            }
            return is_delete;
        }
        let request: Request = e.to_kernel().request(op);
        if is_delete {
            self.core.krt_request_later(request, None, true);
            return true;
        }
        self.requests.sent.borrow_mut().push_back((e.clone(), old.cloned()));
        self.core.krt_request_later(request, Some(Accepted::Hook(self.answer.clone())), false);
        // An address which we take over is not a local one any more.
        if let (None, Some(ch)) = (e.tunnel, self.main) {
            withdraw(self.core, self.id, ch, e.mac, e.vid);
        }
        true
    }
    fn has_vlan(&self, port: u32, vid: u16) -> bool {
        self.vlans.is_active(port, vid)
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

    fn start(&mut self, _core: &mut Core) -> PState {
        PState::Start
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.end(core);
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let c = new.spec::<BridgeConfig>();
        let is_same = c.device.as_ref().is_some_and(|i| self.is_device(i));
        let id = self.id;
        if !is_same || c.vlan_filtering != self.config().vlan_filtering {
            return false;
        }
        if !core.proto_configure_channels(self, id, new) {
            return false;
        }
        let old = std::mem::replace(&mut self.cf, new.clone());
        if let (true, Some(t)) = (old.spec::<BridgeConfig>().scan_time != c.scan_time, self.timer) {
            core.timer_set_recurrent(t, c.scan_time);
            // The first scan is started later.
            if core.timer_active(t) || self.ready {
                match c.scan_time {
                    Btime(0) => core.timer_stop(t),
                    period => core.timer_start(t, period),
                }
            }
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
        let (db, mut k) = self.kernel(core);
        if mac.is_zero() {
            db.set_flood(&mut k, vid, source, tunnel);
        } else {
            db.set(&mut k, mac, vid, false, bridge);
            db.set(&mut k, mac, vid, true, tunnel);
        }
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        core.damping_refresh(ch);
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
mod tests {
    use super::*;

    /// When entries which replace one another are refused, the first one stays.
    #[test]
    fn refused_requests() {
        let entry = |port| Entry { mac: MacAddr([2, 0, 0, 0, 0, 1]), vid: 0, port, tunnel: None };
        let refused_of = |answers: [bool; 3]| {
            let requests = Requests::default();
            let sent = [(entry(2), Some(entry(1))), (entry(3), Some(entry(2))), (entry(4), Some(entry(3)))];
            requests.sent.borrow_mut().extend(sent);
            answers.into_iter().for_each(|a| requests.answer(a));
            requests.refused.take().into_iter().map(|(e, old)| (e.port, old.unwrap().port)).collect::<Vec<_>>()
        };
        assert!(refused_of([true, true, true]).is_empty());
        assert_eq!(refused_of([false, true, true]), [(2, 1)]);
        assert_eq!(refused_of([true, false, false]), [(3, 2), (4, 2)]);
        assert_eq!(refused_of([false, false, false]), [(2, 1), (3, 1), (4, 1)]);
    }
}
