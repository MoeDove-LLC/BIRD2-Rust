//! Life cycle of protocol instances: the state machine, reconfiguration and
//! scheduled shutdowns.
//!
//! An instance is *active* from its start until it is down and all its channels
//! are flushed. Only an instance which is not active may be started or replaced.
//!
//! Hooks `start`, `shutdown`, `reconfigure` and `cleanup` are called directly.
//! This is safe, as [`Core::proto_rethink_goal`] runs only from the event of the
//! protocol, from timers, from commands and from a commit of a configuration.

use super::*;
use crate::channel::ChState;
use crate::conf::Config;
use crate::evloop::{Owner, TimerId};
use crate::log::Level;
use crate::{log_info, trace};
use std::collections::HashMap;

/// State of the module besides instances.
#[derive(Default)]
pub struct ProtoState {
    /// Runs [`Core::proto_shutdown_loop`].
    shutdown_timer: Option<TimerId>,
    /// Numbers of the last protocols spawned from templates of names.
    spawned: HashMap<String, u32>,
    /// A soft reconfiguration is running, which reloads no routes.
    pub(crate) soft_reconfig: bool,
    pub(super) recovery: super::recovery::Recovery,
}

/// How long a restart is postponed, so several channels may hit their limits at
/// once.
const RESTART_DELAY: Btime = Btime::millis(250);

impl ProtoConfig {
    fn compatible_with(&self, new: &ProtoConfig) -> bool {
        self.class.id == new.class.id
            && self.net_type == new.net_type
            && IfaceRef::same_for_reconfigure(&self.vrf, &new.vrf)
            && self.vrf_set == new.vrf_set
    }
}

impl ProtoSlot {
    fn can_reconfigure(&self, nc: &ProtoConfig) -> bool {
        self.state != PState::Down && nc.disabled == self.disabled && self.cf.compatible_with(nc)
    }
    /// Down with nothing left to flush (`proto_is_done`).
    fn is_done(&self) -> bool {
        self.state == PState::Down && self.active_channels == 0
    }
    /// State shown to users (`proto_state_name`).
    pub fn state_name(&self) -> &'static str {
        match self.state {
            PState::Down if self.active => "flush",
            PState::Down => "down",
            PState::Start => "start",
            PState::Up => "up",
            PState::Stop => "stop",
        }
    }
    /// While `shutdown` runs: the protocol is going down because of a limit and
    /// will start again at once (`proto_restart`).
    pub fn restart_scheduled(&self) -> bool {
        self.down_sched == Some(DownSched::Restart)
    }
    /// Will a protocol which is down now start again at once, perhaps with another configuration?
    pub(crate) fn will_start_again(&self) -> bool {
        !self.disabled && (!self.reconfiguring || self.cf_new.as_ref().is_some_and(|cf| !cf.disabled))
    }
}

/// Instances.
impl Core {
    /// Create an instance at the given position (`proto_init`).
    fn proto_init(&mut self, cf: &Rc<ProtoConfig>, pos: usize) -> ProtoId {
        let now = self.now();
        self.note_debug(cf.debug);
        let pid = self.protos.insert_with(|id| ProtoSlot {
            id,
            class: cf.class,
            name: cf.name.clone(),
            cf: cf.clone(),
            cf_new: None,
            obstacle: None,
            inst: None,
            channels: vec![],
            main_channel: None,
            main_source: None,
            src_info: None,
            vrf: cf.vrf.as_ref().map(|v| v.published()),
            vrf_set: cf.vrf_set,
            mpls_channel: None,
            mpls_map: None,
            debug: cf.debug,
            mrtdump: cf.mrtdump,
            own_as: OwnAs::default(),
            checks_link: true,
            active_channels: 0,
            net_type: cf.net_type,
            wants: Wants::all(),
            uses_others: false,
            own_calls: 0,
            any_order: false,
            just_listens: false,
            rejects_own: false,
            disabled: cf.disabled,
            state: PState::Down,
            active: false,
            do_start: false,
            do_stop: false,
            reconfiguring: false,
            is_restarting: false,
            gr_recovery: false,
            down_sched: None,
            down_code: DownCode::None,
            last_state_change: now,
            last_state_announced: None,
            message: None,
            event: EventId::NONE,
        });
        let event = self.event_new(Owner::Core, Rc::new(move |core| core.proto_event(pid)));
        self.protos[pid].event = event;
        cf.proto.set(pid);
        self.proto_order.insert(pos, pid);
        let inst = (cf.class.init)(self, pid, cf);
        self.protos[pid].inst = Some(inst);
        let disabled = if self.protos[pid].disabled { " [disabled]" } else { "" };
        trace!(self, pid, D_STATES, "Initializing{disabled}");
        pid
    }
    /// Remove an inactive instance and create its successor if there is one.
    fn proto_replace(&mut self, pid: ProtoId) -> Option<ProtoId> {
        for ch in self.protos[pid].channels.clone() {
            self.proto_remove_channel(pid, ch);
        }
        let pos = self.proto_order.iter().position(|p| *p == pid)?;
        self.proto_order.remove(pos);
        let slot = self.protos.remove(pid)?;
        self.event_free(slot.event);
        if slot.cf.proto.get() == pid {
            slot.cf.proto.set(ProtoId::NONE);
        }
        if let Some(cf) = &slot.obstacle {
            self.config_del_obstacle(cf);
        }
        slot.cf_new.as_ref().map(|cf| self.proto_init(cf, pos))
    }

    /// Start or stop the protocol according to its configuration and commands
    /// (`proto_rethink_goal`). Must not be called from a hook of the same
    /// protocol.
    pub(crate) fn proto_rethink_goal(&mut self, mut pid: ProtoId) {
        let Some(p) = self.protos.get(pid) else { return };
        if p.reconfiguring && !p.active {
            match self.proto_replace(pid) {
                Some(new) => pid = new,
                None => return,
            }
        }
        let is_unwanted = |p: &ProtoSlot| p.disabled || p.reconfiguring || p.is_restarting;
        let is_running = |p: &ProtoSlot| matches!(p.state, PState::Start | PState::Up);
        if is_unwanted(&self.protos[pid]) && is_running(&self.protos[pid]) {
            // The protocol has to know about all changes of tables before it cleans
            // up. `kernel` removes installed routes which are in the table now, so
            // it would leave there those whose withdraws are still waiting.
            self.run_deferred();
        }
        let Some(p) = self.protos.get(pid) else { return };
        if is_unwanted(p) {
            if is_running(p) {
                trace!(self, pid, D_STATES, "Shutting down");
                if let Some(state) = self.with_inst(pid, |p, core| p.shutdown(core)) {
                    self.proto_notify_state(pid, state);
                }
            } else {
                // A disable can supersede a restart while the old instance
                // is already stopping. There will be no second stop hook.
                self.proto_check_recovery(pid);
            }
        } else if !p.active {
            trace!(self, pid, D_STATES, "Starting");
            // A spawned protocol takes part in the recovery of the one which has spawned it.
            let parent = self.protos[pid].cf.parent.as_ref().and_then(|p| self.protos.get(p.proto.get()));
            let is_recovering =
                self.pstate.recovery.is_starting() || parent.is_some_and(|p| p.gr_recovery) || p.gr_recovery;
            let before = (p.class.id == ProtoClassId::Device).then(|| self.if_generation());
            self.protos[pid].gr_recovery = is_recovering;
            if let Some(state) = self.with_inst(pid, |p, core| p.start(core)) {
                // Bind the first scan before the device becomes active. Its
                // start event can run after another configuration has committed.
                if let (Some(before), Some(config)) = (before, &self.config) {
                    config.refresh_ifaces_after_scan(self, before);
                }
                self.proto_notify_state(pid, state);
            }
        }
    }

    /// Second half of a start or shutdown (`proto_event`).
    fn proto_event(&mut self, pid: ProtoId) {
        let Some(p) = self.protos.get_mut(pid) else { return };
        let (start, stop) = (std::mem::take(&mut p.do_start), std::mem::take(&mut p.do_stop));
        let is_device = p.class.id == ProtoClassId::Device;
        if start {
            self.if_feed(pid);
        }
        if stop && is_device {
            self.if_flush(pid);
        }
        let p = &self.protos[pid];
        if p.is_done() && p.active {
            self.with_inst(pid, |p, core| p.cleanup(core));
            self.protos[pid].active = false;
            self.proto_log_state_change(pid);
            self.proto_rethink_goal(pid);
        } else if p.reconfiguring {
            self.proto_rethink_goal(pid);
        }
    }

    /// Create and start an instance outside of the configuration, as for
    /// dynamic BGP (`proto_spawn`). It is identified by [`ProtoConfig::parent`]
    /// during a reconfiguration.
    pub fn proto_spawn(&mut self, cf: Rc<ProtoConfig>, disabled: bool) -> ProtoId {
        let pid = self.proto_init(&cf, self.proto_order.len());
        self.protos[pid].disabled = disabled;
        self.proto_rethink_goal(pid);
        pid
    }
    /// Stop an instance created by [`Core::proto_spawn`] and remove it when it is
    /// down. Instances may ask for their own removal, as it begins later.
    pub fn proto_unspawn(&mut self, pid: ProtoId) {
        let Some(p) = self.protos.get_mut(pid) else { return };
        if p.cf.parent.is_none() || p.reconfiguring {
            return;
        }
        (p.reconfiguring, p.cf_new) = (true, None);
        p.down_code = DownCode::CfRemove;
        let event = p.event;
        self.event_schedule(event);
    }
    /// Name for a protocol spawned from a pattern, such as `dynbgp1`. Numbers are
    /// not repeated as long as some protocol of the same template exists.
    pub fn proto_spawn_name(&mut self, template: &str, digits: usize) -> String {
        let is_ours = |name: &str| {
            name.strip_prefix(template).is_some_and(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
        };
        let exists = self.protos_iter().any(|p| is_ours(&p.name));
        let mut n = if exists { self.pstate.spawned.get(template).copied().unwrap_or(0) } else { 0 };
        let name = loop {
            n = n.wrapping_add(1);
            let name = format!("{template}{n:0digits$}");
            let used = self.config.as_ref().is_some_and(|c| c.root_scope.find(&name).is_some_and(|s| !s.is_void()));
            if !used && self.find_proto(&name).is_none() {
                break name;
            }
        };
        self.pstate.spawned.insert(template.to_string(), n);
        name
    }
    /// All instances in the order of configuration.
    pub fn protos_iter(&self) -> impl Iterator<Item = &ProtoSlot> {
        self.proto_order.iter().map(|p| &self.protos[*p])
    }
}

/// States.
impl Core {
    /// Report a state change not covered by results of `start` and `shutdown`
    /// (`proto_notify_state`).
    ///
    /// The state of the protocol and its channels changes at once, but hooks of
    /// channels are called later. When the protocol goes down, all its timers,
    /// events, sockets, locks, BFD requests and subscriptions are freed after the
    /// current hook, and `cleanup` runs once its channels are flushed.
    pub fn proto_notify_state(&mut self, pid: ProtoId, state: PState) {
        let now = self.now();
        let Some(p) = self.protos.get_mut(pid) else { return };
        let old = p.state;
        if state == old {
            return;
        }
        let valid = match state {
            PState::Start => matches!(old, PState::Down | PState::Up),
            PState::Up => matches!(old, PState::Down | PState::Start),
            PState::Stop => matches!(old, PState::Start | PState::Up),
            PState::Down => true,
        };
        if !valid {
            let (name, old, new) = (&p.name, old.name(), state.name());
            crate::log::log_msg(Level::Bug, format_args!("{name}: Invalid state change {old} -> {new}"));
            return;
        }
        (p.state, p.last_state_change) = (state, now);
        if old == PState::Down {
            (p.active, p.do_start) = (true, true);
            let event = p.event;
            self.event_schedule(event);
        }
        match state {
            PState::Start if old == PState::Up => self.proto_pause_channels(pid),
            PState::Start => {}
            PState::Up => self.proto_do_up(pid),
            PState::Stop => self.proto_do_stop(pid),
            PState::Down => {
                if old != PState::Stop {
                    self.proto_do_stop(pid);
                }
                self.proto_do_down(pid);
            }
        }
        self.proto_log_state_change(pid);
    }
    fn proto_do_up(&mut self, pid: ProtoId) {
        if self.protos[pid].main_source.is_none() {
            let src = self.rt_get_source(pid, 0);
            self.protos[pid].main_source = Some(src);
        }
        for ch in self.protos[pid].channels.clone() {
            if !self.channels[ch].disabled {
                self.channel_set_state(ch, ChState::Up);
            } else if self.channels[ch].state == ChState::Start {
                // The returning peer no longer advertises this family.
                self.channel_discard_input(ch);
            }
        }
    }
    fn proto_active_channels(&self, pid: ProtoId) -> Vec<ChannelId> {
        let active = |ch: &ChannelId| self.channels[*ch].is_active();
        self.protos[pid].channels.iter().copied().filter(active).collect()
    }
    fn proto_pause_channels(&mut self, pid: ProtoId) {
        for ch in self.proto_active_channels(pid) {
            self.channel_set_state(ch, ChState::Start);
        }
    }
    fn proto_check_recovery(&mut self, pid: ProtoId) {
        let p = &self.protos[pid];
        // During replacement it is the successor's configuration that matters.
        let leaving =
            if p.reconfiguring { p.cf_new.as_ref().is_none_or(|cf| cf.disabled) } else { p.disabled };
        if p.gr_recovery && leaving && !self.config.as_ref().is_some_and(|c| c.shutdown) {
            for ch in p.channels.clone() {
                self.channel_graceful_restart_unlock(ch);
            }
            self.protos[pid].gr_recovery = false;
        }
    }
    fn proto_do_stop(&mut self, pid: ProtoId) {
        let p = &mut self.protos[pid];
        p.down_sched = None;
        p.do_stop = true;
        p.main_source = None;
        let event = p.event;
        self.event_schedule(event);
        self.proto_check_recovery(pid);
        for ch in self.proto_active_channels(pid) {
            self.channel_set_state(ch, ChState::Flushing);
        }
        // A restart of the same instance keeps its original deadline.
        let p = &mut self.protos[pid];
        p.gr_recovery = p.channels.iter().any(|ch| self.channels[*ch].gr_lock);
    }
    fn proto_do_down(&mut self, pid: ProtoId) {
        let p = &mut self.protos[pid];
        p.down_code = DownCode::None;
        let (event, done) = (p.event, p.is_done());
        self.neigh_prune(pid);
        self.defer(move |core| core.proto_free_resources(pid));
        // The shutdown is finished in the event.
        if done {
            self.event_schedule(event);
        }
    }
    /// Everything allocated since the start is freed (`rfree(p->pool)`).
    fn proto_free_resources(&mut self, pid: ProtoId) {
        if self.protos.get(pid).is_some_and(|p| p.state == PState::Down) {
            self.free_owned(pid);
            self.bfd_remove_handler(pid);
            self.ls_leave(pid);
            self.mpls_leave(pid);
        }
    }
    /// The last channel of a protocol has been flushed.
    pub(crate) fn proto_channel_flushed(&mut self, pid: ProtoId) {
        let p = &mut self.protos[pid];
        p.active_channels -= 1;
        if p.is_done() {
            let event = p.event;
            self.event_schedule(event);
        }
    }
    fn proto_log_state_change(&mut self, pid: ProtoId) {
        let p = &mut self.protos[pid];
        let name = p.state_name();
        if p.debug & D_STATES == 0 {
            p.last_state_announced = None;
        } else if p.last_state_announced != Some(name) {
            p.last_state_announced = Some(name);
            trace!(self, pid, D_STATES, "State changed to {name}");
        }
    }
    /// Set the message shown in the CLI (`proto_set_message`).
    pub fn proto_set_message(&mut self, pid: ProtoId, msg: Option<String>) {
        self.protos[pid].message = msg.filter(|m| !m.is_empty());
    }
}

/// Shutdown caused by a limit.
impl Core {
    /// Shut the protocol down later and restart or disable it
    /// (`proto_schedule_down`). Only for protocols which are up.
    pub fn proto_schedule_down(&mut self, pid: ProtoId, restart: bool, code: DownCode) {
        let p = &mut self.protos[pid];
        // A scheduled restart may change to a shutdown, but not otherwise.
        if p.state != PState::Up || p.down_sched == Some(DownSched::Disable) {
            return;
        }
        p.down_sched = Some(if restart { DownSched::Restart } else { DownSched::Disable });
        p.down_code = code;
        let timer = match self.pstate.shutdown_timer {
            Some(t) => t,
            None => {
                let hook = Rc::new(Core::proto_shutdown_loop);
                let t = self.timer_new(Owner::Core, Btime::ZERO, Btime::ZERO, hook);
                self.pstate.shutdown_timer = Some(t);
                t
            }
        };
        self.timer_start_max(timer, if restart { RESTART_DELAY } else { Btime::ZERO });
    }
    fn proto_shutdown_loop(&mut self) {
        for pid in self.proto_order.clone() {
            let Some(sched) = self.protos.get(pid).and_then(|p| p.down_sched) else { continue };
            if sched == DownSched::Disable {
                self.protos[pid].disabled = true;
                self.proto_rethink_goal(pid);
                continue;
            }
            self.proto_restart(pid);
        }
    }
    pub(super) fn proto_restart(&mut self, pid: ProtoId) {
        // The protocol may disable itself during shutdown.
        self.protos[pid].is_restarting = true;
        self.proto_rethink_goal(pid);
        if let Some(p) = self.protos.get_mut(pid) {
            p.is_restarting = false;
            self.proto_rethink_goal(pid);
        }
    }
}

/// Reconfiguration.
impl Core {
    /// Switch protocols to a new configuration, which is the running one already
    /// (`protos_commit`). `force_restart` restarts even protocols which could
    /// change their options; `soft` does not reload routes after a change of
    /// filters. Cold startup can still fail after scanning the interfaces.
    pub(crate) fn protos_commit(
        &mut self,
        new: &Rc<Config>,
        old: Option<&Rc<Config>>,
        force_restart: bool,
        soft: bool,
    ) -> Result<(), String> {
        if old.is_none() && self.params.graceful_recovery {
            self.graceful_restart_recovery();
        }
        self.pstate.soft_reconfig = soft;
        if let Some(old) = old {
            let mut order = self.proto_order.clone();
            if new.shutdown {
                // Their sessions go over routes of others. Neighbors have to hear that our labels are not valid
                // any more before these routes are gone.
                order.sort_by_key(|pid| !self.protos[*pid].class.id.makes_paths());
            }
            for pid in order {
                // Enabling or reconfiguring device may scan before later instances switch.
                let before = self.if_generation();
                self.proto_commit(pid, new, old, force_restart);
                new.refresh_ifaces_after_scan(self, before);
                self.run_deferred();
            }
        }
        self.pstate.soft_reconfig = false;

        let device = self.protos_add_new(new, old.is_some());
        // Interfaces have to be known before anything else starts.
        if let Some(pid) = device {
            self.proto_rethink_goal(pid);
        }
        if new.router_id.get() == 0 && !new.shutdown {
            let id = self.if_choose_router_id(new.router_id_from.as_ref(), 0);
            if id == 0 {
                return Err("Cannot determine router ID, please configure it manually".into());
            }
            new.router_id.set(id);
            // Cold startup can only finish automatic RD assignment after the scan.
            self.prepare_rds(new)?;
        }
        for pid in self.proto_order.clone() {
            self.proto_rethink_goal(pid);
            // Its routes have to get through pipes before the next protocol adds
            // its own ones to the same tables.
            self.run_deferred();
        }
        if old.is_none() {
            self.graceful_restart_init();
        }
        Ok(())
    }

    /// New configuration of an existing instance.
    fn proto_new_config(&self, pid: ProtoId, new: &Config) -> Option<Rc<ProtoConfig>> {
        let p = &self.protos[pid];
        if new.shutdown {
            return None;
        }
        let symbol = |name: &str| new.root_scope.find(name).filter(|s| !s.is_void());
        if let Some(sym) = symbol(&p.name) {
            return sym.proto();
        }
        // A spawned protocol follows changes of its parent.
        let parent = symbol(&p.cf.parent.as_ref()?.name)?.proto()?;
        let mut cf = parent.duplicate(&p.name);
        cf.parent = Some(parent);
        Some(Rc::new(cf))
    }
    pub(crate) fn check_soft_reconfiguration(&self, new: &Config, timed: bool) -> Result<(), String> {
        // A soft change can leave old SAFI 129 paths in place, hiding unicast
        // routes even if the VRF is added by a later commit. Undo is soft too.
        if let Some(old) = self.config.as_ref().filter(|old| old.vpn_multicast != new.vpn_multicast) {
            for t in new.tables.iter().filter(|t| t.addr_type.is_vpn()) {
                if old.vpn_multicast.contains(&t.name) == new.vpn_multicast.contains(&t.name) {
                    continue;
                }
                let before = old.root_scope.find(&t.name).and_then(|s| s.table());
                if before.is_some_and(|o| o.addr_type == t.addr_type) {
                    return Err(format!("{}: SAFI 129 role changed, use configure without soft", t.name));
                }
            }
        }
        let router_id =
            std::cell::LazyCell::new(|| self.config_router_id(new, self.config.as_deref(), &|_, _| {}));
        let hostname = std::cell::LazyCell::new(|| {
            new.hostname.borrow().clone().or_else(bird_sys::proc::hostname).unwrap_or_default()
        });
        for &pid in &self.proto_order {
            let p = &self.protos[pid];
            // The slot may still run A after publishing B. A further change
            // would undo to B, even if B has no running instance yet.
            let current = if p.reconfiguring {
                let Some(cf) = &p.cf_new else { continue };
                cf
            } else {
                &p.cf
            };
            let Some(check) = current.check_soft else { continue };
            let live = !p.reconfiguring && !p.disabled && matches!(p.state, PState::Up | PState::Start);
            let check_undo = timed && !current.disabled;
            if !live && !check_undo {
                continue;
            }
            let Some(cf) = self.proto_new_config(pid, new) else { continue };
            if cf.class.id != current.class.id || cf.disabled {
                continue;
            }
            let undo = check_undo.then(|| SoftUndo {
                protos: &new.protos,
                router_id: *router_id,
                hostname: hostname.as_str(),
                restart: if p.reconfiguring {
                    !current.compatible_with(&cf)
                } else {
                    !p.can_reconfigure(&cf)
                        || p.down_sched.is_some()
                        || p.is_restarting
                        || p.state == PState::Stop
                },
            });
            check(self, current, &cf, live.then_some(pid), undo)?;
        }
        Ok(())
    }
    /// Reconfigure, restart or remove one instance.
    fn proto_commit(&mut self, pid: ProtoId, new: &Rc<Config>, old: &Rc<Config>, force_restart: bool) {
        let mut nc = self.proto_new_config(pid, new);
        if let Some(cf) = &nc {
            cf.proto.set(pid);
            if !force_restart && self.proto_reconfigure(pid, cf) {
                return;
            }
            // A spawned protocol cannot be restarted by the core.
            if cf.parent.is_some() {
                nc = None;
            }
        }
        let p = &mut self.protos[pid];
        p.down_code = match &nc {
            Some(nc) => {
                match (p.disabled, nc.disabled) {
                    (false, false) => log_info!("Restarting protocol {}", p.name),
                    (true, false) => log_info!("Enabling protocol {}", p.name),
                    (false, true) => log_info!("Disabling protocol {}", p.name),
                    (true, true) => {}
                }
                if nc.disabled {
                    DownCode::CfDisable
                } else {
                    DownCode::CfRestart
                }
            }
            None if new.gr_down => DownCode::CmdGrDown,
            None if new.shutdown => DownCode::CmdShutdown,
            None => {
                log_info!("Removing protocol {}", p.name);
                DownCode::CfRemove
            }
        };
        p.cf_new = nc;
        p.reconfiguring = true;
        p.obstacle = Some(old.clone());
        self.config_add_obstacle(old);
        self.proto_rethink_goal(pid);
    }
    /// Try to change options of a running protocol; `false` means that it has to
    /// be restarted (`proto_reconfigure`).
    fn proto_reconfigure(&mut self, pid: ProtoId, nc: &Rc<ProtoConfig>) -> bool {
        let p = &mut self.protos[pid];
        if !p.can_reconfigure(nc) {
            return false;
        }
        p.name = nc.name.clone();
        p.debug = nc.debug;
        p.mrtdump = nc.mrtdump;
        self.note_debug(nc.debug);
        if self.with_inst(pid, |p, core| p.reconfigure(core, nc)) != Some(true) {
            return false;
        }
        trace!(self, pid, D_STATES, "Reconfigured");
        self.protos[pid].cf = nc.clone();
        true
    }
    /// Create instances for protocols which have none, keeping the order of the
    /// configuration. Returns a new device protocol.
    fn protos_add_new(&mut self, new: &Config, reconfig: bool) -> Option<ProtoId> {
        let mut device = None;
        let mut pos = 0;
        for cf in &new.protos {
            let pid = cf.proto.get();
            if self.protos.contains(pid) {
                if self.proto_order.get(pos) != Some(&pid) {
                    pos = self.proto_order.iter().position(|p| *p == pid).unwrap_or(pos);
                }
            } else {
                if reconfig {
                    log_info!("Adding protocol {}", cf.name);
                }
                let pid = self.proto_init(cf, pos);
                if cf.class.id == ProtoClassId::Device {
                    device = Some(pid);
                }
            }
            pos += 1;
        }
        device
    }
}
