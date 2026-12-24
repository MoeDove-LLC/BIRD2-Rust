//! Changes of configuration of interfaces.

use super::*;
use crate::config::GrMode;

fn change_timer(core: &mut Core, timer: Option<TimerId>, secs: u32) {
    let Some(t) = timer else { return };
    core.timer_set_recurrent(t, Btime::secs(secs as i64));
    if core.timer_active(t) {
        core.timer_start(t, Btime::secs(secs as i64));
    }
}

impl OspfProto {
    /// Apply a new configuration (`ospf_iface_reconfigure`). Returns false when the
    /// interface has to be restarted.
    pub fn iface_reconfigure(&mut self, core: &mut Core, ifa: IfaceId, new: &Rc<OspfIfaceConfig>) -> bool {
        let i = &self.ifaces[ifa];
        let old = i.cf.clone();
        if let (Some(dev), Some(a)) = (&i.iface, &i.addr) {
            // The type could be changed in iface_new(), but if values are same then
            // also results are same.
            let ty = classify(new, dev, a);
            if classify(&old, dev, a) != ty || i.stub != is_stubby(new, ty, dev, a) {
                return false;
            }
        }
        // Change of these options would require to reset the socket.
        let options = |c: &OspfIfaceConfig| (c.real_bcast, c.tx_tos, c.tx_priority, c.ttl_security);
        if options(&old) != options(new) {
            return false;
        }

        let i = &mut self.ifaces[ifa];
        i.cf = new.clone();
        i.marked = false;
        if self.gr_mode == GrMode::Off {
            self.cancel_restarts(core, ifa);
        }
        self.change_intervals(core, ifa, new);
        self.change_authentication(core, ifa, new);
        // Remaining options are just for proper interfaces
        if !self.ifaces[ifa].is_vlink() {
            self.change_costs(core, ifa, new);
            self.change_nbma(core, ifa, new);
            self.change_sizes(core, ifa, &old, new);
            self.change_link_options(core, ifa, new);
            self.change_damping(core, ifa, &old);
            self.change_bfd(core, ifa, new);
        }
        // The instance ID is not updated - it is part of key
        true
    }

    /// Trace a change of a numeric option. Returns whether there was any.
    fn is_changed(&self, core: &Core, ifa: IfaceId, what: &str, old: impl Into<u32>, new: impl Into<u32>) -> bool {
        let (old, new) = (old.into(), new.into());
        if old != new {
            ptrace!(self, core, D_EVENTS, "Changing {what} of {} from {old} to {new}", self.ifaces[ifa].name);
        }
        old != new
    }

    fn change_intervals(&mut self, core: &mut Core, ifa: IfaceId, new: &OspfIfaceConfig) {
        if self.is_changed(core, ifa, "hello interval", self.ifaces[ifa].helloint, new.helloint) {
            self.ifaces[ifa].helloint = new.helloint;
            change_timer(core, self.ifaces[ifa].hello_timer, new.helloint);
        }
        if self.is_changed(core, ifa, "retransmit interval", self.ifaces[ifa].rxmtint, new.rxmtint) {
            self.ifaces[ifa].rxmtint = new.rxmtint;
            for n in self.ifaces[ifa].neighbors.clone() {
                self.neigh_change_rxmtint(core, n);
            }
        }
        if self.is_changed(core, ifa, "poll interval", self.ifaces[ifa].pollint, new.pollint) {
            self.ifaces[ifa].pollint = new.pollint;
            change_timer(core, self.ifaces[ifa].poll_timer, new.pollint);
        }
        if self.is_changed(core, ifa, "wait interval", self.ifaces[ifa].waitint, new.waitint) {
            self.ifaces[ifa].waitint = new.waitint;
            if let Some(t) = self.ifaces[ifa].wait_timer.filter(|t| core.timer_active(*t)) {
                core.timer_start(t, Btime::secs(new.waitint as i64));
            }
        }
        if self.is_changed(core, ifa, "dead interval", self.ifaces[ifa].deadint, new.deadint) {
            self.ifaces[ifa].deadint = new.deadint;
        }
        if self.is_changed(core, ifa, "transmit delay", self.ifaces[ifa].inftransdelay, new.inftransdelay) {
            self.ifaces[ifa].inftransdelay = new.inftransdelay;
        }
    }

    fn change_authentication(&mut self, core: &Core, ifa: IfaceId, new: &OspfIfaceConfig) {
        let ospf2 = self.ospf2;
        let i = &mut self.ifaces[ifa];
        let is_changed = i.autype != new.autype;
        i.autype = new.autype;
        i.passwords = new.passwords.clone();
        i.update_tx_hdrlen(ospf2);
        if is_changed {
            ptrace!(self, core, D_EVENTS, "Changing authentication type of {}", self.ifaces[ifa].name);
        }
    }

    fn change_costs(&mut self, core: &mut Core, ifa: IfaceId, new: &OspfIfaceConfig) {
        if self.is_changed(core, ifa, "cost", self.ifaces[ifa].cost, new.cost) {
            self.ifaces[ifa].cost = new.cost;
        }
        if self.is_changed(core, ifa, "priority", self.ifaces[ifa].priority, new.priority) {
            self.ifaces[ifa].priority = new.priority;
            self.iface_sm(core, ifa, IfaceEvent::NeighborChange);
            self.notify_link_lsa(ifa);
        }
        let weight = |w: u8| w as u32 + 1;
        if self.is_changed(core, ifa, "ECMP weight", weight(self.ifaces[ifa].ecmp_weight), weight(new.ecmp_weight)) {
            self.ifaces[ifa].ecmp_weight = new.ecmp_weight;
        }
    }

    fn change_nbma(&mut self, core: &mut Core, ifa: IfaceId, new: &OspfIfaceConfig) {
        if self.is_changed(core, ifa, "NBMA strictness", self.ifaces[ifa].strictnbma, new.strictnbma) {
            self.ifaces[ifa].strictnbma = new.strictnbma;
        }
        let Some(a) = self.ifaces[ifa].addr.clone() else { return };
        let old = std::mem::take(&mut self.ifaces[ifa].nbma);
        let mut list = self.usable_nbma(new, &a);
        let name = &self.ifaces[ifa].name;
        for nb in &old {
            match list.iter().find(|x| x.ip == nb.ip) {
                Some(x) if x.eligible != nb.eligible => {
                    ptrace!(self, core, D_EVENTS, "Changing eligibility of NBMA neighbor {} on {name}", nb.ip)
                }
                Some(_) => {}
                None => ptrace!(self, core, D_EVENTS, "Removing NBMA neighbor {} on {name}", nb.ip),
            }
        }
        for nb in &mut list {
            nb.found = self.find_neigh_by_ip(ifa, nb.ip).is_some();
            if !old.iter().any(|x| x.ip == nb.ip) {
                ptrace!(self, core, D_EVENTS, "Adding NBMA neighbor {} on {name}", nb.ip);
            }
        }
        self.ifaces[ifa].nbma = list;
    }

    fn change_sizes(&mut self, core: &mut Core, ifa: IfaceId, old: &OspfIfaceConfig, new: &OspfIfaceConfig) {
        let tx = self.is_changed(core, ifa, "TX length", old.tx_length, new.tx_length);
        let rx = self.is_changed(core, ifa, "buffer size", old.rx_buffer, new.rx_buffer);
        let i = &mut self.ifaces[ifa];
        i.update_tx_length();
        if let Some(sk) = i.sk.filter(|_| tx || rx) {
            core.sk_set_rbsize(sk, i.rx_size());
        }
    }

    fn change_link_options(&mut self, core: &mut Core, ifa: IfaceId, new: &OspfIfaceConfig) {
        if self.ifaces[ifa].check_link != new.check_link {
            let what = if new.check_link { "Enabling" } else { "Disabling" };
            ptrace!(self, core, D_EVENTS, "{what} link check for {}", self.ifaces[ifa].name);
            self.ifaces[ifa].check_link = new.check_link;
            if !self.ifaces[ifa].has_link() {
                let event = if new.check_link { IfaceEvent::Loop } else { IfaceEvent::Unloop };
                self.iface_sm(core, ifa, event);
            }
        }
        let i = &self.ifaces[ifa];
        let old = i.link_lsa_suppression;
        if matches!(i.ty, IfaceType::Ptp | IfaceType::Ptmp)
            && self.is_changed(core, ifa, "link LSA suppression", old, new.link_lsa_suppression)
        {
            self.ifaces[ifa].link_lsa_suppression = new.link_lsa_suppression;
            self.notify_link_lsa(ifa);
        }

        let Some(a) = self.ifaces[ifa].addr.clone() else { return };
        let (netmask, address) = self.ptp_options(new, &a);
        if self.is_changed(core, ifa, "PtP netmask option", self.ifaces[ifa].ptp_netmask, netmask) {
            self.ifaces[ifa].ptp_netmask = netmask;
        }
        // Keep it silent for implicit changes
        if new.ptp_address.is_some() {
            self.is_changed(core, ifa, "PtP address option", self.ifaces[ifa].ptp_address, address);
        }
        self.ifaces[ifa].ptp_address = address;
    }

    fn change_bfd(&mut self, core: &mut Core, ifa: IfaceId, new: &OspfIfaceConfig) {
        if self.ifaces[ifa].bfd == new.bfd {
            return;
        }
        let what = if new.bfd { "Enabling" } else { "Disabling" };
        ptrace!(self, core, D_EVENTS, "{what} BFD for {}", self.ifaces[ifa].name);
        self.ifaces[ifa].bfd = new.bfd;
        for n in self.ifaces[ifa].neighbors.clone() {
            self.neigh_update_bfd(core, n);
        }
    }

    /// Compare all addresses with configured patterns (`ospf_reconfigure_ifaces`).
    pub fn reconfigure_ifaces(&mut self, core: &mut Core) {
        let slot = &core.protos[self.id];
        let (vrf, vrf_set) = (slot.vrf.clone(), slot.vrf_set);
        for dev in core.ifaces.list.clone() {
            if vrf_set && !dev.in_vrf(vrf.as_ref()) || !dev.is_up() {
                continue;
            }
            for a in dev.addrs.borrow().clone() {
                if !self.is_iface_address(&a) {
                    continue;
                }
                for (oa, cf) in self.matching_configs(&dev, self.ospf2.then_some(&a)) {
                    self.reconfigure_address(core, oa, &dev, &a, &cf);
                }
            }
        }
    }
    fn reconfigure_address(
        &mut self,
        core: &mut Core,
        oa: AreaId,
        dev: &Rc<Iface>,
        a: &Rc<Ifa>,
        cf: &Rc<OspfIfaceConfig>,
    ) {
        let is_wanted = |ifa: &IfaceId| {
            let i = &self.ifaces[*ifa];
            let has_addr = i.addr.as_ref().is_some_and(|b| Rc::ptr_eq(a, b));
            has_addr && i.instance_id == cf.instance_id() && !i.is_vlink()
        };
        if self.is_redundant(dev, a, cf.instance_id()) {
            // It stays marked
            return;
        }
        if let Some(ifa) = self.iface_list.iter().copied().find(is_wanted) {
            if self.ifaces[ifa].oa == oa && self.iface_reconfigure(core, ifa, cf) {
                return;
            }
            // Hard restart
            let i = &self.ifaces[ifa];
            let what = if self.ospf2 {
                format!("{} ({})", i.name, a.prefix)
            } else {
                format!("{} (IID {})", i.name, i.instance_id)
            };
            log_info!("{}: Restarting interface {what} in area {}", self.name, RouterId(self.areas[oa].id));
            self.iface_shutdown(core, ifa);
            self.iface_remove(core, ifa);
        }
        self.iface_add(core, oa, dev, a, cf);
    }
    /// Add, change and restart virtual links. Those which are not configured any more
    /// stay marked.
    pub fn reconfigure_vlinks(&mut self, core: &mut Core, list: &[Rc<OspfIfaceConfig>]) {
        for cf in list {
            let is_wanted = |ifa: &IfaceId| {
                let i = &self.ifaces[*ifa];
                i.is_vlink()
                    && i.marked
                    && (self.areas[i.voa].id, i.vid, i.instance_id) == (cf.voa, cf.vid, cf.instance_id())
            };
            if let Some(ifa) = self.iface_list.iter().copied().find(is_wanted) {
                if self.iface_reconfigure(core, ifa, cf) {
                    continue;
                }
                let (vid, voa) = (RouterId(cf.vid), RouterId(cf.voa));
                log_info!("{}: Restarting vlink to {vid} via area {voa}", self.name);
                self.iface_shutdown(core, ifa);
                self.iface_remove(core, ifa);
                self.schedule_rtcalc(core);
            }
            self.vlink_new(core, cf);
        }
    }
}
