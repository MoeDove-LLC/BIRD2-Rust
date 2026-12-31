//! Changes of configuration of a running instance.

use super::*;

impl OspfProto {
    /// This is a little bit intelligent. The instance survives change of many
    /// constants like hello interval, password change, addition or deletion of some
    /// neighbor on nonbroadcast network, cost of interface, etc. (`ospf_reconfigure`)
    pub(super) fn apply_config(&mut self, core: &mut Core, cf: &Rc<ProtoConfig>) -> bool {
        let new = cf.spec::<OspfConfig>();
        if core.proto_router_id(cf) != self.router_id || !is_compatible(self.config(), new) {
            return false;
        }
        let (id, export_kind) = (self.id, self.export_kind());
        if !core.proto_configure_channels(self, id, cf) {
            return false;
        }
        self.use_options(cf);
        core.timer_set_recurrent(self.disp_timer, Btime::secs(self.tick as i64));
        core.timer_start(self.disp_timer, Btime::millis(10));

        // Mark all areas and ifaces
        self.areas.iter_mut().for_each(|(_, oa)| oa.marked = true);
        self.ifaces.iter_mut().for_each(|(_, i)| i.marked = true);

        // Add and update areas
        for area in &new.areas {
            match self.find_area(area.id) {
                Some(oa) => self.area_reconfigure(core, oa, area),
                None => self.area_add(core, area),
            }
        }
        self.reconfigure_ifaces(core);
        self.reconfigure_vlinks(core, &new.vlinks);

        // Delete remaining ifaces and areas
        for ifa in self.iface_list.clone() {
            if self.ifaces.get(ifa).is_some_and(|i| i.marked) {
                self.iface_shutdown(core, ifa);
                self.iface_remove(core, ifa);
            }
        }
        for oa in self.area_list.clone() {
            if self.areas[oa].marked {
                self.area_remove(core, oa);
            }
        }
        // LSAs of exported routes were flushed together with the old NSSA.
        if let Some(ch) = core.protos[id].main_channel.filter(|_| self.export_kind() != export_kind) {
            core.channel_request_feeding(ch);
        }
        self.schedule_rtcalc(core);
        // New areas and options
        self.ls_review(core);
        true
    }

    /// `ospf_area_reconfigure`
    fn area_reconfigure(&mut self, core: &mut Core, oa: AreaId, cf: &Rc<AreaConfig>) {
        let options = self.area_options(cf);
        let area = &mut self.areas[oa];
        let old = std::mem::replace(&mut area.cf, cf.clone());
        area.options = options;
        if old.ty != cf.ty {
            log_info!("{}: Restarting area {}", self.name, RouterId(cf.id));
            // Remove area interfaces, will be re-added later
            for ifa in self.iface_list.clone() {
                if self.ifaces[ifa].oa == oa {
                    self.iface_shutdown(core, ifa);
                    self.iface_remove(core, ifa);
                }
            }
            self.flush_area(core, cf.id);
            // LSAs of the whole network are used outside of stub areas only.
            self.ls_mark_area(oa);
        }
        let options = |c: &AreaConfig| (c.ty, c.default_nssa, c.import_external);
        if options(&old) != options(cf) {
            // Other LSAs for exported routes may be needed there.
            self.rt.subnets.clear();
            self.rt.has_new_ifaces = true;
        }
        self.area_reconfigure_nets(oa);
        self.areas[oa].marked = false;
        self.notify_rt_lsa(oa);
    }
}

/// Whether an instance can be changed without a restart.
fn is_compatible(old: &OspfConfig, new: &OspfConfig) -> bool {
    let key = |c: &OspfConfig| (c.ospf2, c.rfc1583, c.instance_id.unwrap_or(0), c.abr, c.vpn_pe, c.af_ext, c.af_mc);
    let same_type = || old.areas.first().map(|a| a.ty) == new.areas.first().map(|a| a.ty);
    key(old) == key(new) && (old.areas.len() > 1 || same_type())
}
