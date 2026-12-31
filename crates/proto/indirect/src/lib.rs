//! Protocol `indirect`: one local label for each egress router, so that many routes follow a change of the
//! path to it at once.
//!
//! The labels and their routes are made by the core when BGP or static routes with the option `gateway
//! indirect` need them, see `bird_core::egress`. This protocol has the MPLS channel for them and knows
//! when they can be used: the kernel has to accept labels, also from `lo`, and next hop objects with
//! labels. Before that, and without the protocol, routes have their usual next hops.

mod show;

use bird_core::mpls::RangeId;
use bird_core::prelude::*;

/// Class to be registered in the core.
pub static INDIRECT: ProtoClass = ProtoClass {
    name: "Indirect",
    template: "indirect",
    id: ProtoClassId::Indirect,
    preference: DEF_PREF_STATIC,
    channel_mask: &[NetType::Mpls],
    start_keywords: &["indirect"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(IndirectConfig { mtu: DEFAULT_MTU });
        Ok(())
    },
    parse_item,
    postconfig,
    init: |core, id, cf| Box::new(Indirect::new(core, id, cf)),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[show::SHOW_INDIRECT],
    parse_global: None,
    with_copy: None,
};

#[derive(Clone, Debug)]
struct IndirectConfig {
    /// The largest packet with its labels
    mtu: u32,
}
/// That of usual links. Larger packets would get lost silently, so it is not that of `lo`.
const DEFAULT_MTU: u32 = 1500;

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if !p.eat_kw("mtu")? {
        return p.proto_item(cf);
    }
    // IPv6 needs at least so much, and the kernel does not show larger values.
    cf.spec_mut::<IndirectConfig>().mtu = p.expr_range(1280, 65520, "MTU must be in range 1280-65520")?;
    Ok(true)
}

fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.vrf.is_some() {
        return p.err("Protocol indirect works for all VRFs, remove the option 'vrf'");
    }
    if cf.is_template {
        return Ok(());
    }
    if cf.mpls_channel().is_none() {
        return p.err("Protocol indirect needs the channel 'mpls { table <name>; }' for its labels");
    }
    let is_active = |c: &ProtoConfig| c.class.id == ProtoClassId::Indirect && !c.disabled;
    if let Some(other) = p.cf.protos.iter().find(|c| is_active(c) && !cf.disabled) {
        return p.err(format!("There is a protocol indirect already, {}", other.name));
    }
    Ok(())
}

/// Time between two looks at labels, and between two attempts to begin which need nobody's help.
const PERIOD: Btime = Btime::secs(10);
const RETRY: Btime = Btime::secs(1);
/// Warn when so many per cent of the range of labels are used, and again after it was less than the
/// second one.
const FEW_LEFT: u64 = 90;
const ENOUGH_LEFT: u64 = 80;

/// Why labels are not used now
#[derive(Clone, PartialEq, Eq, Debug)]
enum Obstacle {
    /// Something which begins by itself
    Wait(&'static str),
    /// The administrator has to do something.
    Problem(String),
}
impl Obstacle {
    fn text(&self) -> &str {
        match self {
            Obstacle::Wait(text) => text,
            Obstacle::Problem(text) => text,
        }
    }
}

struct Indirect {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    mpls: ChannelId,
    range: Option<RangeId>,
    timer: TimerId,
    /// `None` when routes get labels.
    obstacle: Option<Obstacle>,
    /// Protocol `kernel` for labels was there, and since when it is missing.
    has_kernel: bool,
    missing_since: Option<Btime>,
    /// The last problem which was logged
    logged: Option<Obstacle>,
    /// It was reported that there are few free labels.
    is_short: bool,
}

impl Indirect {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Indirect {
        let mpls = cf.mpls_channel().expect("the configuration was checked");
        let mpls = core.proto_add_channel(id, mpls);
        core.channels[mpls].reloadable = true;
        core.protos[id].wants = Wants::IFACES;
        Indirect {
            id,
            cf: cf.clone(),
            mpls,
            range: None,
            timer: TimerId::NONE,
            obstacle: Some(Obstacle::Wait("Not started")),
            has_kernel: false,
            missing_since: None,
            logged: None,
            is_short: false,
        }
    }

    fn find_obstacle(&self, core: &mut Core) -> Option<Obstacle> {
        let Some(lo) = core.egress_loopback() else {
            return Some(Obstacle::Wait("Interface lo is down"));
        };
        // Protocol `kernel` sees to it, or says what to do.
        core.mpls_use_iface(self.id, &lo, true);
        let problem = |text: &str| Some(Obstacle::Problem(text.into()));
        let Some(kernel) = core.mpls_kernel() else {
            // A daemon without a kernel needs no label routes there.
            let has_kernel = core.protos_iter().any(|p| p.class.id == ProtoClassId::Kernel && !p.disabled);
            return if has_kernel { problem("No protocol kernel has the channel mpls") } else { None };
        };
        if kernel.limit == 0 {
            return problem("Kernel has no MPLS");
        }
        if !kernel.is_ready {
            return Some(Obstacle::Wait("Waiting for protocol kernel"));
        }
        if !kernel.loopback {
            return problem("Kernel drops packets with labels from lo");
        }
        let table = &core.tables[core.channels[self.mpls].table];
        let is_of_kernel =
            |c: &ChannelId| core.protos[core.channels[*c].proto].class.id == ProtoClassId::Kernel;
        if !table.channels.iter().any(is_of_kernel) {
            // Packets would get lost in the kernel, which has label routes of another table only.
            return problem(&format!("No protocol kernel has the table {} for labels", table.name));
        }
        // What works is not tried again.
        let error = self.obstacle.as_ref().and_then(|_| core.krt_try_objects().err())?;
        let help = if error.errno == libc::EOPNOTSUPP { ", run: modprobe mpls_iptunnel" } else { "" };
        Some(Obstacle::Problem(format!("Kernel refuses next hop objects with labels ({error}){help}")))
    }
    /// Look whether labels can be used now, and tell the core. The result says whether they are.
    fn check(&mut self, core: &mut Core) -> bool {
        let was_open = self.obstacle.is_none();
        if self.is_kernel_restarting(core) && was_open {
            core.timer_start(self.timer, RETRY);
            return true;
        }
        let mut obstacle = self.find_obstacle(core);
        if obstacle.is_none() && self.obstacle.is_some() && !self.open(core) {
            obstacle = Some(Obstacle::Wait("Waiting for the end of another protocol"));
        }
        if obstacle.is_some() && was_open {
            core.egress_suspend(self.id);
        }
        if let Some(o @ Obstacle::Problem(text)) = &obstacle {
            if self.logged.as_ref() != Some(o) {
                log_warn!("{}: Routes have usual next hops: {text}", core.protos[self.id].name);
                self.logged = Some(o.clone());
            }
        } else if obstacle.is_none() {
            self.logged = None;
        }
        self.obstacle = obstacle;
        let is_waiting = matches!(self.obstacle, Some(Obstacle::Wait(_)));
        core.timer_start(self.timer, if is_waiting { RETRY } else { PERIOD });
        self.obstacle.is_none()
    }
    /// Protocol `kernel` for labels may be missing just for a moment. To change all routes twice would
    /// take longer.
    fn is_kernel_restarting(&mut self, core: &Core) -> bool {
        if core.mpls_kernel().is_some_and(|k| k.is_ready) {
            (self.has_kernel, self.missing_since) = (true, None);
            return false;
        }
        let since = *self.missing_since.get_or_insert(core.now());
        self.has_kernel &= core.now() - since < RETRY;
        self.has_kernel && core.egress_loopback().is_some()
    }
    /// `false` when another instance is not finished yet.
    fn open(&mut self, core: &mut Core) -> bool {
        if core.protos[self.id].state != PState::Up {
            // It only imports.
            core.channel_disable_export(self.mpls);
            core.proto_notify_state(self.id, PState::Up);
            self.range = core.mpls_range(self.mpls, None);
        }
        let mtu = self.cf.spec::<IndirectConfig>().mtu;
        self.range.is_some_and(|range| core.egress_open(self.id, self.mpls, range, mtu))
    }
    fn on_timer(&mut self, core: &mut Core) {
        if self.check(core) {
            core.egress_tend(self.id);
            self.check_labels(core);
        }
    }
    /// Tell the administrator in time that there will be no labels for new routers.
    fn check_labels(&mut self, core: &Core) {
        let usage = self.range.and_then(|r| core.mpls_range_usage(self.mpls, r));
        let Some((used, size)) = usage else { return };
        let is_above = |percent: u64| u64::from(used) * 100 >= u64::from(size) * percent;
        if is_above(FEW_LEFT) && !self.is_short {
            let name = &core.protos[self.id].name;
            log_warn!(
                "{name}: {used} of {size} labels are used, define a longer 'label range' in the MPLS domain"
            );
        }
        self.is_short = is_above(if self.is_short { ENOUGH_LEFT } else { FEW_LEFT });
    }
}

impl Proto for Indirect {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let hook = proto_hook(self.id, |p: &mut Indirect, core| p.on_timer(core));
        self.timer = core.timer_new(Owner::Proto(self.id), Btime::ZERO, Btime::ZERO, hook);
        core.mpls_watch_kernel(self.id, proto_hook(self.id, |p: &mut Indirect, core| _ = p.check(core)));
        if self.check(core) {
            PState::Up
        } else {
            PState::Start
        }
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        core.egress_close(self.id);
        PState::Down
    }
    fn cleanup(&mut self, core: &mut Core) {
        core.egress_cleanup();
        (self.obstacle, self.logged) = (Some(Obstacle::Wait("Not started")), None);
        (self.range, self.is_short) = (None, false);
        (self.has_kernel, self.missing_since) = (false, None);
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        if !core.proto_configure_channels(self, id, new) {
            return false;
        }
        self.cf = new.clone();
        if core.protos[id].state != PState::Up {
            return true;
        }
        // Another range could not take the new bounds.
        core.mpls_range(self.mpls, None) == self.range && (self.obstacle.is_some() || self.open(core))
    }

    fn if_notify(&mut self, core: &mut Core, _: IfChange, i: &Rc<Iface>) {
        if i.has(IfFlags::LOOPBACK) {
            self.check(core);
        }
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        core.egress_announce(self.id);
    }

    fn get_status(&self, core: &Core) -> String {
        match (&self.obstacle, core.protos[self.id].state) {
            (Some(o), PState::Start | PState::Up) => o.text().into(),
            (None, PState::Up) => {
                let labels = core.egress_routers().iter().filter(|r| r.label.is_some()).count();
                format!("{labels} router{}", if labels == 1 { "" } else { "s" })
            }
            _ => String::new(),
        }
    }
    fn label_describe(&self, core: &Core, label: u32) -> Option<String> {
        let (addr, via) = core.egress_of_label(label)?;
        Some(format!("{addr} in {}", core.rt_table_names(via.tables.into_iter())))
    }
    fn path_describe(&self, core: &Core, a: IpAddr) -> Option<String> {
        let routers = core.egress_routers().into_iter().filter(|r| r.addr == a);
        let labels: Vec<_> = routers.filter_map(|r| Some(format!("label {}", r.label?))).collect();
        (!labels.is_empty()).then(|| labels.join(", "))
    }
}
