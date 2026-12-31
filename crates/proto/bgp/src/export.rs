//! Export of routes: decisions before the export filter, attributes for the
//! neighbor and queues of changes.

use crate::attrs::*;
use crate::config::{Interpret, Role};
use crate::nexthop::Exported;
use crate::prefix_sid;
use crate::proto::{BgpProto, SessionInfo};
use crate::txqueue::{BucketId, Source};
use crate::write::UpdateFormat;
use bird_core::aspath::{self, AS_PATH_CONFED_SEQUENCE, AS_PATH_SEQUENCE};
use bird_core::prelude::*;
use bird_core::sets;
use std::any::Any;

/// Everything besides attributes of a route which decides about attributes sent for it,
/// unless they depend on the network. Attributes made once are used again as long as
/// networks with them are waiting. In the feed of a table, that is most of them.
struct Origin {
    src: Rc<RteSrc>,
    /// Properties of both sessions. They are published again after a reconfiguration
    /// too, so options of the channel are the same.
    from: Option<Rc<dyn Any>>,
    to: Rc<SessionInfo>,
    /// The state of the protocol of the route and interfaces of direct sessions
    is_running: bool,
    links: [Option<Rc<Iface>>; 2],
}
impl Origin {
    /// Is it the present state of the origin of a route?
    fn is_present(&self, core: &Core, to: &Rc<SessionInfo>, r: &Rte) -> bool {
        let from = r.src.info.borrow();
        let from = from.as_ref();
        let is_same = |a: Option<&Rc<dyn Any>>| match (a, from) {
            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
            (a, b) => a.is_none() && b.is_none(),
        };
        Rc::ptr_eq(&self.src, &r.src)
            && Rc::ptr_eq(&self.to, to)
            && is_same(self.from.as_ref())
            && self.is_running == is_running(core, r)
            && is_linked(&self.to, self.links[0].as_ref())
            && from
                .and_then(|i| i.downcast_ref::<SessionInfo>())
                .is_none_or(|i| is_linked(i, self.links[1].as_ref()))
    }
}
/// Is it the interface of the direct session, or is there none?
fn is_linked(s: &SessionInfo, link: Option<&Rc<Iface>>) -> bool {
    s.neigh.as_ref().map_or(link.is_none(), |n| same_iface(n.iface.borrow().as_ref(), link))
}
/// Is the protocol which the route comes from still running?
pub(crate) fn is_running(core: &Core, r: &Rte) -> bool {
    core.protos.get(r.src.proto).is_some_and(|p| p.state != PState::Down)
}

/// Numbers of origins of routes waiting in a queue, for [`Source`].
#[derive(Default)]
pub(crate) struct Origins {
    list: Vec<Origin>,
    /// Position of the last one
    last: usize,
    /// Number of the first one
    first: u32,
}
impl Origins {
    /// Lists of more sessions would be slower than to make the attributes.
    const MAX: usize = 64;

    /// Numbers are not used again, so everything made before is forgotten.
    pub fn clear(&mut self) {
        self.first = self.first.wrapping_add(self.list.len() as u32);
        self.list = vec![];
        self.last = 0;
    }
    fn number(&mut self, core: &Core, to: &Rc<SessionInfo>, r: &Rte) -> u32 {
        let is_present = |o: &Origin| o.is_present(core, to, r);
        if !self.list.get(self.last).is_some_and(is_present) {
            self.last = self.list.iter().position(is_present).unwrap_or_else(|| {
                if self.list.len() == Self::MAX {
                    self.clear();
                }
                let from = r.src.info_ref::<SessionInfo>();
                self.list.push(Origin {
                    src: r.src.clone(),
                    from: r.src.info.borrow().clone(),
                    to: to.clone(),
                    is_running: is_running(core, r),
                    links: [to.iface(), from.and_then(|s| s.iface())],
                });
                self.list.len() - 1
            });
        }
        self.first.wrapping_add(self.last as u32)
    }
}

/// No queue entry is allocated until the core accepts the candidate. In
/// particular, the export table stores the attributes before BGP rewrites.
pub(crate) enum Prepared {
    Cached(BucketId),
    New(EaList, Option<Source>),
}

impl BgpProto {
    /// Refuse routes which must not be sent to the neighbor (`bgp_preexport`).
    pub(crate) fn preexport_route(
        &mut self,
        _: &mut Core,
        channel: usize,
        _: &NetAddr,
        r: &Rte,
    ) -> PreExport {
        if self.is_exportable(channel, r) {
            PreExport::Process
        } else {
            PreExport::Reject
        }
    }

    fn is_exportable(&self, channel: usize, r: &Rte) -> bool {
        // Routes received by this session
        if r.src.proto == self.id {
            return false;
        }
        let attrs = &r.attrs.eattrs;
        let src = r.src.info_ref::<SessionInfo>();
        // The neighbor does not get the SID, so it would take a part of it for a label.
        let c = &self.channels[channel];
        if c.desc.mpls && !c.conf.prefix_sid && prefix_sid::has_service(c.afi, attrs) {
            return false;
        }
        // Route reflection, RFC 4456
        let is_internal = |src: &SessionInfo| src.is_internal && self.local_as == src.local_as;
        if let Some(src) = src.as_ref().filter(|src| self.is_internal && is_internal(src)) {
            if !self.rr_client && !src.rr_client {
                return false;
            }
            // It is checked for received routes too, but the cluster may be another
            // one there.
            if self.rr_cluster_id != 0 && is_in_cluster(&[self.rr_cluster_id], attrs) {
                return false;
            }
        }
        // Communities which a user has given to an own route are for the neighbor.
        if self.conf.interprets() != Interpret::None && (src.is_some() || r.attrs.is_from_bgp_neighbor()) {
            if let Some(c) = attrs.get_data(bgp_ea(BA_COMMUNITY)) {
                if !self.is_allowed_by_communities(src.as_deref(), c) {
                    return false;
                }
            }
        }
        // Routes from providers and peers go to customers only, RFC 9234.
        !(matches!(self.conf.local_role, Some(Role::Customer | Role::Peer | Role::RsClient))
            && self.channels[channel].afi.is_role_applicable()
            && attrs.find(bgp_ea(BA_OTC)).is_some())
    }

    /// Well-known communities, RFC 1997 and RFC 9494. The session is absent for routes which other
    /// protocols have made from received ones.
    fn is_allowed_by_communities(&self, src: Option<&SessionInfo>, list: &[u8]) -> bool {
        // Those of routes which are not from another client may be meant for us.
        let is_stale_only = self.conf.interprets() == Interpret::Stale && src.is_some_and(|s| s.rs_client);
        // Usual communities do not begin with this number.
        sets::iter::<u32>(list).filter(|c| c >> 16 == 0xffff).all(|c| match c {
            COMM_LLGR_STALE => self.established().is_some_and(|c| c.remote_caps.llgr_aware),
            _ if is_stale_only => true,
            COMM_NO_ADVERTISE => false,
            COMM_NO_EXPORT_SUBCONFED => self.is_internal,
            COMM_NO_EXPORT => self.is_interior,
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
        let tx = &mut self.channels[channel].tx;
        let projection = self.prepared.take();
        if new.is_some() {
            let bucket = match projection.expect("BGP export without candidate") {
                Prepared::Cached(id) => id,
                Prepared::New(attrs, source) => tx.bucket(attrs, source),
            };
            tx.announce(n, path_id, bucket);
        } else {
            tx.set(n, path_id, None);
        }
        self.schedule_update(core, channel);
    }

    pub(crate) fn prepare_export(
        &mut self,
        core: &Core,
        channel: usize,
        n: &NetAddr,
        r: &Rte,
        silent: bool,
    ) -> bool {
        if silent {
            return self.export_attrs(core, channel, n, r).is_ok();
        }
        self.prepared = None;
        let c = &mut self.channels[channel];
        // Checks of labels and an own AIGP metric depend on the network, and VRFs on
        // more things. Attributes changed by the export filter are not shared.
        let is_general = !c.desc.mpls && !c.conf.aigp_originate && !self.info.vrf_set;
        let source = (is_general && Rc::weak_count(&r.attrs) > 0).then(|| {
            let origin = c.origins.number(core, &self.info, r);
            Source { attrs: r.attrs.clone(), origin }
        });
        let cached = source.as_ref().and_then(|s| c.tx.find_source(s));
        // A longer NLRI may need a reduced projection even when a shorter
        // route with identical input attributes fits in full.
        if let Some(bucket) =
            cached.filter(|&id| self.fits(channel, n, self.channels[channel].tx.attrs_of(id)))
        {
            let known = self.channels[channel].tx.attrs_of(bucket);
            debug_assert_eq!(
                self.export_attrs(core, channel, n, r).as_ref(),
                Ok(known),
                "{}: exported attributes depend on something else",
                self.info.name
            );
            self.prepared = Some(Prepared::Cached(bucket));
            return true;
        }
        match self.export_attrs(core, channel, n, r) {
            Ok(attrs) => {
                // A reduced projection must not become the template for
                // other prefixes. It can still share an output bucket.
                let source = source.filter(|s| {
                    let id = bgp_ea(BA_AGGREGATOR);
                    s.attrs.eattrs.find(id).is_none() || attrs.find(id).is_some()
                });
                self.prepared = Some(Prepared::New(attrs, source));
                true
            }
            Err(e) => {
                log_err!("{}: Cannot export {n}: {e}", self.info.name);
                false
            }
        }
    }

    fn fits(&self, channel: usize, n: &NetAddr, attrs: &EaList) -> bool {
        let Some(conn) = self.established() else { return false };
        UpdateFormat::for_channel(&self.channels[channel], self.as4_session, conn.max_message_length())
            .fits(n, attrs)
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
        let src = r.src.info_ref();
        let src = src.as_deref();
        let mut attrs = r.attrs.eattrs.clone();

        if attrs.find(bgp_ea(BA_ORIGIN)).is_none() {
            let origin = if src.is_some() { ORIGIN_INCOMPLETE } else { ORIGIN_IGP };
            set_int(&mut attrs, BA_ORIGIN, 0, origin);
        }
        self.export_path(r, src.is_some(), &mut attrs);

        let exported = Exported { to: s, channel: c, src, route: r };
        let is_local_next_hop = exported.update_next_hop(core, &mut attrs)?;
        if attrs.find(EA_PREFIX_SID).is_some() {
            let new = attrs.find(EA_NEXT_HOP);
            let is_kept = new.is_some_and(|a| !a.fresh && r.attrs.eattrs.find(EA_NEXT_HOP) == Some(a));
            prefix_sid::finish_sent(c.afi, c.conf.prefix_sid, src.is_some() && !is_kept, &mut attrs)?;
        }

        if s.is_interior && attrs.find(bgp_ea(BA_LOCAL_PREF)).is_none() {
            set_int(&mut attrs, BA_LOCAL_PREF, 0, s.conf.default_local_pref);
        }
        if is_local_next_hop {
            self.export_aigp(core, channel, n, r, &mut attrs);
        }
        if let Some(src) = src.filter(|src| src.is_internal && s.is_internal && src.local_as == s.local_as) {
            reflect(s, src, &mut attrs);
        }
        if src.is_none() && r.attrs.is_from_bgp_neighbor() {
            mark_unknown(&mut attrs);
        }
        // Routes merged here, not those merged elsewhere, RFC 4271 5.1.7. A filter may refuse it.
        let is_own_aggregate = r.attrs.source == Rts::Aggregated
            && attrs.find(bgp_ea(BA_ATOMIC_AGGR)).is_some_and(|a| a.originated);
        if is_own_aggregate && attrs.find_any(bgp_ea(BA_AGGREGATOR)).is_none() {
            // The number of a member is not known outside of the confederation.
            let asn = if s.conf.confederation != 0 { s.conf.confederation } else { s.local_as };
            let value = [asn.to_be_bytes(), s.local_id.to_be_bytes()].concat();
            set_data(&mut attrs, BA_AGGREGATOR, 0, value);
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
        if c.desc.is_labelled() {
            let labels = attrs.get_data(EA_LABEL_STACK).map_or(0, |d| d.len() / 4);
            if labels > c.labels.tx {
                // RFC 8277 3.2.1
                return Err(format!("Too many MPLS labels for the neighbor ({labels})"));
            }
        }
        normalize_exported(s, &mut attrs, c.conf.aigp, src)?;
        if !self.fits(channel, n, &attrs) {
            // RFC 8654 §4. Only an optional learned AGGREGATOR and its
            // AS4 companion can be omitted here. Keep ATOMIC_AGGREGATE,
            // path information and attributes supplied by local policy.
            let learned = src.is_some()
                && !is_own_aggregate
                && r.attrs.eattrs.find(bgp_ea(BA_AGGREGATOR)).is_some_and(|a| !a.originated && !a.fresh);
            if learned && self.established().is_some_and(|c| !c.remote_caps.ext_messages) {
                attrs.remove(bgp_ea(BA_AGGREGATOR));
                attrs.remove(bgp_ea(BA_AS4_AGGREGATOR));
                if self.fits(channel, n, &attrs) {
                    return Ok(attrs);
                }
            }
            return Err("UPDATE exceeds negotiated message length".into());
        }
        Ok(attrs)
    }

    /// Add our AS number to AS_PATH and decide about MED.
    fn export_path(&self, r: &Rte, is_from_bgp: bool, attrs: &mut EaList) {
        let s = &*self.info;
        let old = attrs.get_data(EA_AS_PATH).cloned();
        let mut path: Adata = old.clone().unwrap_or_else(|| [].into());
        // Segments of the confederation are not visible outside. Inside of an AS the path does
        // not change at all, RFC 5065 4.1.
        if !s.is_interior && aspath::contains_confed(&path) {
            path = aspath::strip_confed(&path);
        }
        if s.is_internal || s.rs_client {
            // Nothing is added by a route server.
        } else if s.is_interior {
            path = aspath::prepend(&path, AS_PATH_CONFED_SEQUENCE, s.public_as);
        } else {
            path = aspath::prepend(&path, AS_PATH_SEQUENCE, s.public_as);
            // MED is for one neighboring AS, unless it is set for this one.
            let is_chosen = |a: &Eattr| a.fresh || !is_from_bgp && is_own_attr(r, a);
            if !s.conf.allow_med && attrs.find(bgp_ea(BA_MULTI_EXIT_DISC)).is_some_and(|a| !is_chosen(a)) {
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

/// The attribute of a route which is not from BGP was set by the user, for example by
/// `route 10.0.0.0/8 blackhole { bgp_med = 5; }`. Routes from VPNs may have attributes of
/// neighbors.
pub(crate) fn is_own_attr(r: &Rte, a: &Eattr) -> bool {
    a.originated && r.attrs.source != Rts::L3vpn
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
