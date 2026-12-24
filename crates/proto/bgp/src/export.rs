//! Export of routes: decisions before the export filter, attributes for the
//! neighbor and queues of changes.

use crate::attrs::*;
use crate::config::Role;
use crate::nexthop::Exported;
use crate::proto::{BgpProto, SessionInfo};
use bird_core::aspath::{self, AS_PATH_CONFED_SEQUENCE, AS_PATH_SEQUENCE};
use bird_core::prelude::*;
use bird_core::sets;

/// The route announced last with everything that has decided about attributes sent
/// for it. Networks from one message have the same ones as a rule.
pub(crate) struct LastExport {
    attrs: Rc<Rta>,
    src: Rc<RteSrc>,
    info: Rc<SessionInfo>,
    /// Interfaces and other sessions do not change in one moment.
    time: Btime,
}

impl BgpProto {
    /// Refuse routes which must not be sent to the neighbor (`bgp_preexport`).
    pub(crate) fn preexport_route(
        &mut self,
        _: &mut Core,
        channel: usize,
        n: &NetAddr,
        r: &mut Rte,
    ) -> PreExport {
        if self.is_exportable(channel, n, r) {
            PreExport::Process
        } else {
            PreExport::Reject
        }
    }

    fn is_exportable(&self, channel: usize, n: &NetAddr, r: &Rte) -> bool {
        // Routes received by this session
        if r.src.proto == self.id {
            return false;
        }
        let Some(src) = SessionInfo::of(&r.src) else { return true };
        // Validation of flowspec has failed.
        if n.net_type().is_flow() && r.attrs.dest == Rtd::Unreachable {
            return false;
        }
        let attrs = &r.attrs.eattrs;
        // Route reflection, RFC 4456
        if self.is_internal && src.is_internal && self.local_as == src.local_as {
            if !self.rr_client && !src.rr_client {
                return false;
            }
            // It is checked for received routes too, but the cluster may be another
            // one there.
            if self.rr_cluster_id != 0 && is_in_cluster(&self.info, attrs) {
                return false;
            }
        }
        if self.conf.interpret_communities {
            if let Some(c) = attrs.get_data(bgp_ea(BA_COMMUNITY)) {
                if !self.is_allowed_by_communities(c) {
                    return false;
                }
            }
        }
        // Routes from providers and peers go to customers only, RFC 9234.
        !(self.channels[channel].afi.is_role_applicable()
            && matches!(self.conf.local_role, Some(Role::Customer | Role::Peer | Role::RsClient))
            && attrs.find(bgp_ea(BA_OTC)).is_some())
    }

    /// Well-known communities, RFC 1997 and RFC 9494.
    fn is_allowed_by_communities(&self, list: &[u8]) -> bool {
        let is_llgr_aware = self.established().is_some_and(|c| c.remote_caps.llgr_aware);
        sets::iter::<u32>(list).all(|c| match c {
            COMM_NO_ADVERTISE => false,
            COMM_NO_EXPORT_SUBCONFED => self.is_internal,
            COMM_NO_EXPORT => self.is_interior,
            COMM_LLGR_STALE => is_llgr_aware,
            _ => true,
        })
    }

    /// Put a changed route to the queue (`bgp_rt_notify`).
    pub(crate) fn export_route(
        &mut self,
        core: &mut Core,
        channel: usize,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        let Some(route) = new.or(old) else { return };
        // When the route has to be withdrawn, it is known by its own identifier.
        let path_id = if self.channels[channel].add_path_tx { route.src.global_id } else { 0 };
        if new.is_some_and(|r| self.is_like_last(core, channel, r))
            && self.channels[channel].tx.set_as_last(n, path_id)
        {
            return self.schedule_update(core, channel);
        }
        let attrs = new.and_then(|r| {
            let attrs = self.export_attrs(core, channel, n, r);
            attrs
                .map_err(|e| {
                    log_err!("{}: {e}", self.info.name);
                    log_err!("{}: Invalid route {n} withdrawn", self.info.name);
                })
                .ok()
        });
        let c = &mut self.channels[channel];
        if attrs.is_some() {
            // Checks of labels and an own AIGP metric depend on the network.
            let is_general = !c.desc.mpls && !c.conf.aigp_originate;
            c.last_export = new.filter(|_| is_general).map(|r| LastExport {
                attrs: r.attrs.clone(),
                src: r.src.clone(),
                info: self.info.clone(),
                time: core.now(),
            });
        }
        c.tx.set(n, path_id, attrs);
        self.schedule_update(core, channel);
    }
    /// Is the route sent with the same attributes as the one before it?
    fn is_like_last(&self, core: &Core, channel: usize, r: &Rte) -> bool {
        self.channels[channel].last_export.as_ref().is_some_and(|l| {
            Rc::ptr_eq(&l.attrs, &r.attrs)
                && Rc::ptr_eq(&l.src, &r.src)
                && Rc::ptr_eq(&l.info, &self.info)
                && l.time == core.now()
        })
    }

    /// Attributes of a route in the form sent to the neighbor, for monitoring of
    /// exported routes.
    pub fn exported_attrs(&self, core: &Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> Result<EaList, String> {
        let channel = self.channel_by_id(ch).ok_or("unknown channel")?;
        self.export_attrs(core, channel, n, r)
    }

    /// Attributes of a route for the neighbor (`bgp_update_attrs`). An error means
    /// that the route cannot be sent.
    fn export_attrs(&self, core: &Core, channel: usize, n: &NetAddr, r: &Rte) -> Result<EaList, String> {
        let (s, c) = (&*self.info, &self.channels[channel]);
        let src = SessionInfo::of(&r.src);
        let src = src.as_deref();
        let mut attrs = r.attrs.eattrs.clone();

        if attrs.find(bgp_ea(BA_ORIGIN)).is_none() {
            let origin = if src.is_some() { ORIGIN_INCOMPLETE } else { ORIGIN_IGP };
            set_int(&mut attrs, BA_ORIGIN, 0, origin);
        }
        self.export_path(&mut attrs);

        let exported = Exported { to: s, channel: c, src, route: r };
        let is_local_next_hop = exported.update_next_hop(core, &mut attrs)?;

        if s.is_interior && attrs.find(bgp_ea(BA_LOCAL_PREF)).is_none() {
            set_int(&mut attrs, BA_LOCAL_PREF, 0, s.conf.default_local_pref);
        }
        if is_local_next_hop {
            self.export_aigp(core, channel, n, r, &mut attrs);
        }
        if let Some(src) = src.filter(|src| src.is_internal && s.is_internal && src.local_as == s.local_as) {
            reflect(s, src, &mut attrs);
        }
        if !s.as4_session {
            split_as4_attrs(&mut attrs);
        }
        if c.afi.is_role_applicable()
            && matches!(s.conf.local_role, Some(Role::Provider | Role::Peer | Role::RsServer))
            && attrs.find(bgp_ea(BA_OTC)).is_none()
        {
            set_int(&mut attrs, BA_OTC, 0, s.public_as);
        }

        check_labels(c.desc, n, &attrs)?;
        normalize_exported(s, &mut attrs, c.conf.aigp, src.is_some())?;
        Ok(attrs)
    }

    /// Add our AS number to AS_PATH and decide about MED.
    fn export_path(&self, attrs: &mut EaList) {
        let s = &*self.info;
        let old = attrs.get_data(EA_AS_PATH).cloned();
        let mut path: Adata = old.clone().unwrap_or_else(|| [].into());
        // Segments of the confederation are not visible outside.
        if (s.conf.confederation == 0 || !s.is_interior) && aspath::contains_confed(&path) {
            path = aspath::strip_confed(&path);
        }
        if s.is_internal || s.rs_client {
            // Nothing is added by a route server.
        } else if s.is_interior {
            path = aspath::prepend(&path, AS_PATH_CONFED_SEQUENCE, s.public_as);
        } else {
            path = aspath::prepend(&path, AS_PATH_SEQUENCE, s.public_as);
            // MED is for one neighboring AS, unless it is set for this one.
            let is_received = attrs.find(bgp_ea(BA_MULTI_EXIT_DISC)).is_some_and(|a| !a.fresh);
            if is_received && !s.conf.allow_med {
                attrs.remove(bgp_ea(BA_MULTI_EXIT_DISC));
            }
        }
        if old.is_none_or(|old| old != path) || attrs.find(EA_AS_PATH).is_none() {
            set_data(attrs, BA_AS_PATH, 0, path);
        }
    }

    /// Add our metric to the accumulated one or begin with it, RFC 7311 3.4.
    fn export_aigp(&self, core: &Core, channel: usize, n: &NetAddr, r: &Rte, attrs: &mut EaList) {
        let new = if let Some(metric) = total_aigp(&r.attrs) {
            let old = r.attrs.eattrs.get_data(EA_AIGP).map_or(&[][..], |d| d);
            aigp_set_metric(old, metric)
        } else if self.channels[channel].conf.aigp_originate && r.attrs.source != Rts::Bgp {
            match core.rt_get_igp_metric(n, r) {
                IGP_METRIC_UNKNOWN.. => return,
                metric => aigp_set_metric(&[], metric.into()),
            }
        } else {
            return;
        };
        set_data(attrs, BA_AIGP, 0, new);
    }
}

/// Attributes of a reflected route, RFC 4456 8.
fn reflect(to: &SessionInfo, from: &SessionInfo, attrs: &mut EaList) {
    if attrs.find(bgp_ea(BA_ORIGINATOR_ID)).is_none() {
        set_int(attrs, BA_ORIGINATOR_ID, 0, from.remote_id);
    }
    let mut list = attrs.get_data(bgp_ea(BA_CLUSTER_LIST)).cloned().unwrap_or_else(|| [].into());
    if from.rr_cluster_id != 0 {
        list = sets::prepend(&list, from.rr_cluster_id);
    }
    if to.rr_cluster_id != 0 && to.rr_cluster_id != from.rr_cluster_id {
        list = sets::prepend(&list, to.rr_cluster_id);
    }
    set_data(attrs, BA_CLUSTER_LIST, 0, list);
}
