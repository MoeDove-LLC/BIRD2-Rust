//! Dynamic BGP: an instance with a range of neighbors spawns another one for each
//! neighbor which connects or appears in the table of the neighbor channel.

use crate::config::BgpConfig;
use crate::fsm::start_exact;
use crate::listen::scope_text;
use crate::proto::*;
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;

/// Ends of the session of an instance to be spawned.
struct Ends {
    remote: IpAddr,
    local: IpAddr,
    iface: Option<Rc<Iface>>,
}

impl BgpProto {
    /// Serves many neighbors by spawned instances (`bgp_is_dynamic`).
    pub fn is_dynamic(&self) -> bool {
        self.remote_ip.is_zero()
    }

    /// Is the instance configured by the running configuration, and not by the
    /// previous one during a reconfiguration?
    fn is_current(&self, core: &Core) -> bool {
        let symbol = core.config.as_ref().and_then(|c| c.root_scope.find(&self.cf.name));
        symbol.and_then(|s| s.proto()).is_some_and(|cf| Rc::ptr_eq(&cf, &self.cf))
    }
    /// Instances spawned by this one, except for those which are being removed.
    fn children<'a>(&self, core: &'a Core) -> impl Iterator<Item = &'a BgpProto> {
        let id = self.id;
        let is_child = move |p: &&ProtoSlot| {
            !p.reconfiguring && p.cf.parent.as_ref().is_some_and(|parent| parent.proto.get() == id)
        };
        core.protos_iter().filter(is_child).filter_map(|p| core.proto_ref::<BgpProto>(p.id))
    }

    /// Create an instance for a neighbor (`bgp_spawn`).
    fn spawn(&mut self, core: &mut Core, ends: Ends) -> Option<ProtoId> {
        let limit = self.conf.dynamic_limit as usize;
        let where_ = format!("{}{}", ends.remote, scope_text(ends.remote, ends.iface.as_ref()));
        if limit > 0 && self.children(core).count() >= limit {
            let name = &core.protos[self.id].name;
            log_rl_msg(
                &mut self.limit_log,
                Level::Warn,
                format_args!("{name}: Limit of dynamic protocols reached, ignoring neighbor {where_}"),
            );
            return None;
        }

        let cf = &self.conf;
        let name = core.proto_spawn_name(&cf.dynamic_name, cf.dynamic_name_digits as usize);
        trace!(core, self.id, D_EVENTS, "Spawning BGP instance {name} for neighbor {where_}");
        let mut child = self.cf.duplicate(&name);
        child.parent = Some(self.cf.clone());
        bind_config(&mut child, &ends);
        Some(core.proto_spawn(Rc::new(child), false))
    }
    /// Spawn an instance for an incoming connection (`bgp_spawn_sk`).
    pub(crate) fn spawn_for_connection(
        &mut self,
        core: &mut Core,
        sk: SockId,
        remote: IpAddr,
        local: IpAddr,
        iface: Option<Rc<Iface>>,
    ) {
        match self.spawn(core, Ends { remote, local, iface }) {
            Some(pid) => {
                core.with_proto(pid, |p: &mut BgpProto, core| {
                    // The connection waits until the new instance is ready.
                    core.sk_set_owner(sk, Owner::Proto(pid));
                    p.postponed = Some(sk);
                });
            }
            None => crate::conn::reject(core, sk),
        }
    }

    /// A neighbor has appeared in the table or it was withdrawn
    /// (`bgp_rt_notify_nbr`).
    pub(crate) fn neighbor_changed(&mut self, core: &mut Core, n: &NetAddr, is_present: bool) {
        let NetAddr::Neighbor { addr, ifindex } = *n else { return };
        if !self.is_dynamic() {
            return;
        }
        let child = self
            .children(core)
            .find(|c| c.remote_ip == addr && c.iface.as_ref().is_none_or(|i| i.index.get() == ifindex));
        let child = child.map(|c| (c.id, c.claimed));
        match (is_present, child) {
            (true, Some((_, true))) | (false, None | Some((_, false))) => {}
            (true, Some((pid, false))) => {
                let name = &core.protos[pid].name;
                trace!(core, self.id, D_EVENTS, "Claiming BGP instance {name} for neighbor {n}");
                core.with_proto(pid, BgpProto::claim);
            }
            (true, None) if !self.is_current(core) => {
                // Two generations of the configuration must not be mixed.
                self.missed_neighbors = true;
            }
            (true, None) => {
                let Some(iface) = core.if_find_by_index(ifindex) else { return };
                let ends = Ends { remote: addr, local: self.conf.local_ip, iface: Some(iface) };
                match self.spawn(core, ends) {
                    Some(pid) => drop(core.with_proto(pid, BgpProto::claim)),
                    None => self.missed_neighbors = true,
                }
            }
            (false, Some((pid, true))) => {
                let name = &core.protos[pid].name;
                trace!(core, self.id, D_EVENTS, "Releasing BGP instance {name} for neighbor {n}");
                core.with_proto(pid, BgpProto::release);
            }
        }
    }
    /// May a neighbor be used for a session (`bgp_preexport_nbr`)?
    pub(crate) fn accepts_neighbor(&self, core: &Core, n: &NetAddr) -> bool {
        let NetAddr::Neighbor { addr, ifindex } = *n else { return false };
        let cf = &self.conf;
        let Some(iface) = core.if_find_by_index(ifindex) else { return false };
        self.is_dynamic()
            && cf.remote_range.as_ref().is_none_or(|r| r.contains(addr))
            && self.iface.as_ref().is_none_or(|i| i.index.get() == ifindex)
            && cf.ipatt.as_ref().is_none_or(|p| p.matches(&iface, None))
    }
    /// Neighbors which came during the reconfiguration or above the limit can be used
    /// now.
    pub(crate) fn ask_missed_neighbors(&mut self, core: &mut Core) {
        if let Some(ch) = self.nbr_channel.filter(|_| std::mem::take(&mut self.missed_neighbors)) {
            core.channel_request_feeding(ch);
        }
    }

    /// Spawned instance: the neighbor is in the table.
    fn claim(&mut self, core: &mut Core) {
        (self.claimed, self.is_released) = (true, false);
        core.timer_stop(self.idle_timer);
    }
    /// The neighbor was withdrawn. An existing session may continue, and a restarted
    /// neighbor may come back, but the instance is removed with the end of that.
    fn release(&mut self, core: &mut Core) {
        self.claimed = false;
        let is_used = self.conn.is_some() || self.is_restarting();
        if !is_used || self.conf.dynamic_release {
            core.proto_unspawn(self.id);
        } else {
            self.is_released = true;
        }
    }
    /// The instance ends, so there may be a place for another neighbor.
    pub(crate) fn free_place(&self, core: &mut Core) {
        let parent = self.cf.parent.as_ref().filter(|_| core.protos[self.id].reconfiguring);
        if let Some(pid) = parent.map(|p| p.proto.get()) {
            core.with_proto(pid, BgpProto::ask_missed_neighbors);
        }
    }
    /// Count the time without a session.
    pub(crate) fn start_idle_timer(&self, core: &mut Core) {
        if self.cf.parent.is_some() && !self.claimed {
            start_exact(core, self.idle_timer, self.conf.dynamic_idle_time);
        }
    }
    pub(crate) fn idle_timeout(&mut self, core: &mut Core) {
        let is_opening = Side::BOTH.iter().any(|s| self.conns[*s].state >= ConnState::OpenSent);
        if is_opening || self.is_restarting() {
            return self.start_idle_timer(core);
        }
        trace!(core, self.id, D_EVENTS, "No session for {} seconds", self.conf.dynamic_idle_time);
        core.proto_unspawn(self.id);
    }

    /// Bind a configuration derived from that of the parent to the neighbor of
    /// this instance. `None` when its interface is not allowed any more.
    pub(crate) fn bind_child_config(&self, new: &ProtoConfig) -> Option<ProtoConfig> {
        let (old, conf) = (&self.conf, new.spec::<Rc<BgpConfig>>());
        let iface = self.iface.as_ref();
        let is_allowed = match (&conf.ipatt, &conf.iface) {
            (Some(patt), _) => iface.is_some_and(|i| patt.matches(i, None)),
            (None, Some(_)) => IfaceRef::same_for_reconfigure(&old.iface, &conf.iface),
            (None, None) => true,
        };
        if !is_allowed {
            return None;
        }
        let mut cf = new.duplicate(&new.name);
        cf.proto.set(self.id);
        bind_config(&mut cf, &Ends { remote: old.remote_ip, local: old.local_ip, iface: iface.cloned() });
        Some(cf)
    }
}

/// Change a copy of the configuration of a dynamic instance to that for one
/// neighbor.
fn bind_config(cf: &mut ProtoConfig, ends: &Ends) {
    let c = Rc::make_mut(cf.spec_mut::<Rc<BgpConfig>>());
    (c.remote_ip, c.local_ip) = (ends.remote, ends.local);
    (c.iface, c.ipatt) = (ends.iface.as_ref().map(IfaceRef::bound), None);
    cf.channels.retain(|c| c.net_type != NetType::Neighbor);
}
