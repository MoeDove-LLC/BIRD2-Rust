//! Export of routes: decisions before the export filter, attributes for the
//! neighbor and queues of changes.

use crate::attrs::*;
use crate::config::{Interpret, Role};
use crate::nexthop::{Exported, NextHopChoice};
use crate::prefix_sid;
use crate::proto::{BgpProto, SessionInfo};
use crate::txqueue::{BucketId, Source};
use crate::write::UpdateFormat;
use bird_core::aspath::{self, AS_PATH_CONFED_SEQUENCE, AS_PATH_SEQUENCE};
use bird_core::attrs::{EA_BGP_SENT_NEXT_HOP, EA_OTC_MEMBERS};
use bird_core::prelude::*;
use bird_core::sets;
use std::any::Any;

/// RFC 5065 §4.1. Keep the leading segment separate so origin validation
/// does not have to allocate a new path merely to prepend our AS.
fn projected_path(
    to: &SessionInfo,
    from: Option<&SessionInfo>,
    attrs: &EaList,
) -> (Option<Adata>, Option<u8>) {
    let path = attrs.get_data(EA_AS_PATH).map(|p| {
        if !to.is_interior && aspath::contains_confed(p) {
            aspath::strip_confed(p)
        } else {
            p.clone()
        }
    });
    let prepend = if to.is_internal || to.transparent_to(from) {
        None
    } else if to.is_interior {
        Some(AS_PATH_CONFED_SEQUENCE)
    } else {
        Some(AS_PATH_SEQUENCE)
    };
    (path, prepend)
}

pub(crate) fn roa_origin(session: &RteSrc, candidate: Option<&Rte>) -> Option<u32> {
    let to = session.info_ref::<SessionInfo>()?;
    let Some(r) = candidate else { return Some(to.validation_as()) };
    let from = r.src.info_ref::<SessionInfo>();
    let (path, prepend) = projected_path(&to, from.as_deref(), &r.attrs.eattrs);
    Some(match aspath::origin(path.as_deref().unwrap_or_default()) {
        aspath::Origin::As(asn) => asn,
        aspath::Origin::Unknown => 0,
        aspath::Origin::Own if prepend == Some(AS_PATH_SEQUENCE) => to.public_as,
        aspath::Origin::Own => to.validation_as(),
    })
}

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExportMode {
    Check,
    Prepare,
    Monitor,
}

/// Each of AIGP and Prefix-SID has two bits in the private next-hop attribute.
/// No record is needed for an unchanged value, including an absent one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum AttrChange {
    Keep = 0,
    Rewrite = 1,
    Remove = 2,
}

impl AttrChange {
    fn select(enabled: bool, rewrite: bool) -> Self {
        match (enabled, rewrite) {
            (false, _) => Self::Remove,
            (true, true) => Self::Rewrite,
            (true, false) => Self::Keep,
        }
    }

    fn recorded(bits: u8) -> Self {
        match bits & 3 {
            1 => Self::Rewrite,
            2 => Self::Remove,
            _ => Self::Keep,
        }
    }
}

/// Only these protocols prove local origination. VPN conversion or
/// aggregation may have replaced a learned source.
fn first_hop(r: &Rte) -> bool {
    matches!(r.src.class.id, ProtoClassId::Static | ProtoClassId::Direct)
}

impl BgpProto {
    /// Refuse routes which must not be sent to the neighbor (`bgp_preexport`).
    pub(crate) fn preexport_route(&self, channel: usize, r: &Rte, track: bool) -> PreExport {
        if self.is_exportable(channel, r) && self.is_allowed_by_otc(channel, &r.attrs.eattrs, track) {
            PreExport::Process
        } else {
            PreExport::Reject
        }
    }

    fn is_exportable(&self, channel: usize, r: &Rte) -> bool {
        if !self.aggregate_exportable(r) {
            return false;
        }
        // Routes received by this session
        if r.src.proto == self.id || r.flags.contains(RteFlags::FLOW_INVALID) {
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
        let limits = attrs.propagation();
        self.is_allowed_by_communities(src.as_deref(), limits, first_hop(r))
    }

    fn supports_llgr(&self) -> bool {
        // RFC 9494 sections 4.1 and 4.3. Capability awareness suffices for
        // receiving the mark, even without retention for this particular AF.
        self.established().is_some_and(|c| c.remote_caps.gr_aware && c.remote_caps.llgr_aware)
    }

    fn interprets_communities(&self, src: Option<&SessionInfo>) -> bool {
        match self.conf.interprets() {
            Interpret::None => false,
            Interpret::Stale => !self.info.transparent_to(src),
            Interpret::All => true,
        }
    }

    fn is_allowed_by_communities(
        &self,
        src: Option<&SessionInfo>,
        limits: Propagation,
        first_hop: bool,
    ) -> bool {
        if limits.contains(COMM_LLGR_STALE) && !self.supports_llgr() {
            return false;
        }
        first_hop
            || !self.interprets_communities(src)
            || (!limits.contains(COMM_NO_ADVERTISE)
                && (self.is_internal || !limits.contains(COMM_NO_EXPORT_SUBCONFED))
                && (self.is_interior || !limits.contains(COMM_NO_EXPORT)))
    }

    fn is_allowed_by_otc(&self, channel: usize, attrs: &EaList, track: bool) -> bool {
        if !self.channels[channel].afi.is_role_applicable() {
            return true;
        }
        let Some(asn) = attrs.received_otc() else { return true };
        if attrs.otc_changed()
            || matches!(self.conf.local_role, Some(Role::Customer | Role::Peer | Role::RsClient))
        {
            return false;
        }
        // RFC 9234 section 5. If OTC identifies a member, it cannot cross
        // the border. Replacing the number with the public AS is forbidden.
        let confed = self.conf.confederation;
        // An internal session may omit its confederation.
        if self.is_internal && confed == 0 {
            return true;
        }
        if attrs.otc_confed().is_some_and(|id| !self.is_interior || id != confed) {
            return false;
        }
        // Only consult the exit and the actual sources. Unrelated
        // confederations may reuse the same member number.
        let restricted = |id| {
            if id == 0 || id == asn || self.is_interior && id == confed {
                return false;
            }
            if track {
                self.channels[channel].otc_sources.borrow_mut().insert(id);
            }
            self.info.confed_members.get(&id).is_some_and(|members| members.contains(&asn))
        };
        !restricted(confed)
            && !attrs
                .get_data(EA_OTC_MEMBERS)
                .is_some_and(|pairs| sets::iter::<u64>(pairs).any(|pair| restricted((pair >> 32) as u32)))
    }

    /// Policy can give the neighbor a new ordinary first-hop instruction.
    /// LLGR and OTC restrictions still apply to the final announcement.
    fn check_export_restrictions(
        &self,
        channel: usize,
        r: &Rte,
        attrs: &EaList,
        track: bool,
    ) -> Result<(), String> {
        let policy = &r.attrs.eattrs;
        let stale = attrs.llgr_stale();
        if (stale && !self.supports_llgr()) || (!stale && policy.llgr_stale()) {
            return Err("Cannot advertise LLGR_STALE route".into());
        }
        if self.channels[channel].afi.is_role_applicable() {
            let otc = attrs.bgp_otc();
            // A new OTC must identify the confederation on egress, even without a role.
            let require_own = self.conf.confederation != 0 && !self.is_interior
                || matches!(self.conf.local_role, Some(Role::Provider | Role::Peer | Role::RsServer));
            // A peer can receive a newly generated OTC, never one carried
            // by the candidate. An existing OTC must pass through unchanged.
            if !self.is_allowed_by_otc(channel, policy, track)
                || policy.received_otc().is_some_and(|old| Some(old) != otc)
                || (require_own && policy.otc_added_by_filter() && otc != Some(self.info.public_as))
            {
                return Err("Cannot advertise route with incompatible OTC".into());
            }
        }
        Ok(())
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
            return self.export_attrs(core, channel, n, r, ExportMode::Check).is_ok();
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
                self.export_attrs(core, channel, n, r, ExportMode::Check).as_ref(),
                Ok(known),
                "{}: exported attributes depend on something else",
                self.info.name
            );
            self.prepared = Some(Prepared::Cached(bucket));
            return true;
        }
        match self.export_attrs(core, channel, n, r, ExportMode::Prepare) {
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

    /// The visible NEXT_HOP in the export table is still the filter's value.
    /// Record only effective changes. A fresh assignment of the same address
    /// may change AIGP or Prefix-SID, or have no effect at all.
    pub(crate) fn sent_next_hop(&self, channel: usize, r: &Rte) -> Option<Eattr> {
        let c = &self.channels[channel];
        if !c.scopes_link_address() {
            return None;
        }
        let attrs = match self.prepared.as_ref()? {
            Prepared::Cached(id) => c.tx.attrs_of(*id),
            Prepared::New(attrs, _) => attrs,
        };
        let sent = attrs.get_data(EA_NEXT_HOP)?;
        let change = |id| match attrs.get_data(id) {
            value if value == r.attrs.eattrs.get_data(id) => AttrChange::Keep as u8,
            Some(_) => AttrChange::Rewrite as u8,
            None => AttrChange::Remove as u8,
        };
        let flags = change(EA_AIGP) | (change(EA_PREFIX_SID) << 2);
        (flags != 0 || Some(sent) != r.attrs.eattrs.get_data(EA_NEXT_HOP))
            .then(|| Eattr::new(EA_BGP_SENT_NEXT_HOP, flags, EaType::IpAddress, sent.clone().into()))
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
        let mode = if r.sender == ch && core.channels[ch].out_table.is_some() {
            ExportMode::Monitor
        } else {
            ExportMode::Check
        };
        self.export_attrs(core, channel, n, r, mode)
    }

    /// Attributes of a route for the neighbor (`bgp_update_attrs`). An error means
    /// that the route cannot be sent.
    fn export_attrs(
        &self,
        core: &Core,
        channel: usize,
        n: &NetAddr,
        r: &Rte,
        mode: ExportMode,
    ) -> Result<EaList, String> {
        let (s, c) = (&*self.info, &self.channels[channel]);
        let src = r.src.info_ref();
        let src = src.as_deref();
        let mut attrs = r.attrs.eattrs.clone();
        let ordinary =
            r.attrs.source == Rts::Aggregated || (!first_hop(r) && self.interprets_communities(src));
        attrs.restore_propagation(ordinary);
        self.export_aggregate(&mut attrs)?;

        let learned = src.is_some() || r.attrs.is_from_bgp_neighbor();
        if attrs.find(bgp_ea(BA_ORIGIN)).is_none() {
            let origin = if learned { ORIGIN_INCOMPLETE } else { ORIGIN_IGP };
            set_int(&mut attrs, BA_ORIGIN, 0, origin);
        }
        self.export_path(r, src, &mut attrs);

        let exported = Exported { to: s, channel: c, src, route: r };
        // The export table has normalized away the filter's temporary marks,
        // and the connected subnet or options may have changed since then.
        let recorded = mode == ExportMode::Monitor && c.scopes_link_address();
        let (aigp, sid) = if recorded {
            let record = r.attrs.eattrs.find(EA_BGP_SENT_NEXT_HOP);
            let sent = record.and_then(|a| a.val.adata()).or_else(|| r.attrs.eattrs.get_data(EA_NEXT_HOP));
            exported.update_next_hop(core, &mut attrs, sent)?;
            let flags = record.map_or(0, |a| a.flags);
            (AttrChange::recorded(flags), AttrChange::recorded(flags >> 2))
        } else {
            let next_hop = exported.update_next_hop(core, &mut attrs, None)?;
            let moved = src.is_some() && next_hop != NextHopChoice::Kept;
            (
                AttrChange::select(c.conf.aigp, next_hop == NextHopChoice::Local),
                AttrChange::select(c.conf.prefix_sid, moved),
            )
        };
        if attrs.find(EA_PREFIX_SID).is_some() {
            prefix_sid::finish_sent(
                c.afi,
                sid != AttrChange::Remove,
                sid == AttrChange::Rewrite,
                &mut attrs,
            )?;
        }

        if s.is_interior && attrs.find(bgp_ea(BA_LOCAL_PREF)).is_none() {
            set_int(&mut attrs, BA_LOCAL_PREF, 0, s.conf.default_local_pref);
        }
        if aigp == AttrChange::Rewrite {
            // A recorded addition already passed the origination policy.
            Self::export_aigp(core, n, r, &mut attrs, recorded || c.conf.aigp_originate);
        }
        if let Some(src) = src.filter(|src| src.is_internal && s.is_internal && src.local_as == s.local_as) {
            reflect(s, src.remote_id, src.rr_cluster_id, &mut attrs);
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
        normalize_exported(s, &mut attrs, aigp != AttrChange::Remove, src, learned)?;
        self.check_export_restrictions(channel, r, &attrs, mode == ExportMode::Prepare)?;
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
    fn export_path(&self, r: &Rte, src: Option<&SessionInfo>, attrs: &mut EaList) {
        let s = &*self.info;
        let (path, prepend) = projected_path(s, src, attrs);
        let path = match prepend {
            Some(segment) => aspath::prepend(path.as_deref().unwrap_or_default(), segment, s.public_as),
            None => path.unwrap_or_else(|| [].into()),
        };
        if prepend == Some(AS_PATH_SEQUENCE) {
            // MED is for one neighboring AS, unless it is set for this one.
            let is_chosen = |a: &Eattr| a.fresh || src.is_none() && is_own_attr(r, a);
            if !s.conf.allow_med && attrs.find(bgp_ea(BA_MULTI_EXIT_DISC)).is_some_and(|a| !is_chosen(a)) {
                attrs.remove(bgp_ea(BA_MULTI_EXIT_DISC));
            }
        }
        if attrs.get_data(EA_AS_PATH) != Some(&path) {
            set_data(attrs, BA_AS_PATH, 0, path);
        }
    }

    /// Add our metric to the accumulated one or begin with it, RFC 7311 3.4.
    fn export_aigp(core: &Core, n: &NetAddr, r: &Rte, attrs: &mut EaList, originate: bool) {
        let new = if let Some(metric) = total_aigp(&r.attrs) {
            let old = r.attrs.eattrs.get_data(EA_AIGP).map_or(&[][..], |d| d);
            aigp_set_metric(old, metric)
        } else if originate && r.attrs.source != Rts::Bgp {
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
pub(crate) fn reflect(to: &SessionInfo, remote_id: u32, cluster: u32, attrs: &mut EaList) {
    if attrs.find(bgp_ea(BA_ORIGINATOR_ID)).is_none() {
        set_int(attrs, BA_ORIGINATOR_ID, 0, remote_id);
    }
    let mut list = attrs.get_data(bgp_ea(BA_CLUSTER_LIST)).cloned().unwrap_or_else(|| [].into());
    if cluster != 0 {
        list = sets::prepend(&list, cluster);
    }
    if to.rr_cluster_id != 0 && to.rr_cluster_id != cluster {
        list = sets::prepend(&list, to.rr_cluster_id);
    }
    set_data(attrs, BA_CLUSTER_LIST, 0, list);
}
