//! Received and sent UPDATE messages.
//!
//! Errors in received messages are handled according to RFC 7606. Most of them
//! cause withdrawal of all networks announced by the message; just when it cannot
//! be recognized which ones they are, the session is closed.

use crate::af::{AfDesc, Afi};
use crate::attrs::*;
use crate::error::{BgpError, ERR_HEADER, ERR_UPDATE};
use crate::evpn::check_ip_prefix;
use crate::nexthop::{apply_labels, check_reserved_labels, NextHop};
use crate::nlri::{write_nlri, Nlri, NlriError, NlriReader, OwnAttrs, ERR_MALFORMED};
use crate::prefix_sid::ServiceSids;
use crate::proto::{BgpProto, SessionInfo, HEADER_LENGTH};
use crate::txqueue::{Next, TxQueue};
pub use crate::write::create_end_mark;
use crate::write::UpdateFormat;
use bird_core::hostcache::HostEntry;
use bird_core::lib::bytes::{Reader, Short};
use bird_core::lib::ip::MPLS_NULL;
use bird_core::log::Level;
use bird_core::prelude::*;

/// Parts of a message.
struct Body<'a> {
    withdrawn: &'a [u8],
    attrs: &'a [u8],
    announced: &'a [u8],
}

impl<'a> Body<'a> {
    fn split(body: &'a [u8]) -> Result<Body<'a>, Short> {
        let mut r = Reader::new(body);
        let len = r.u16()?;
        let withdrawn = r.bytes(len.into())?;
        let len = r.u16()?;
        let attrs = r.bytes(len.into())?;
        Ok(Body { withdrawn, attrs, announced: r.rest() })
    }
}

/// Address family of networks in a message, given without its header
/// (`bgp_find_update_afi`). `None` when it cannot be recognized.
pub fn find_family(body: &[u8]) -> Option<Afi> {
    let b = Body::split(body).ok()?;
    if !b.withdrawn.is_empty() || !b.announced.is_empty() || b.attrs.is_empty() {
        return Some(Afi::IPV4);
    }
    find_mp_family(b.attrs)
}

/// Attributes for announced networks of one family.
struct Announcement<'a> {
    attrs: EaList,
    next_hop: &'a [u8],
}

impl BgpProto {
    /// Process a received UPDATE, given with its header (`bgp_rx_update`). The
    /// caller has traced and counted it and checked the state of the session. It calls
    /// [`Core::rte_updates_done`] after the last one.
    pub(crate) fn rx_update(&mut self, core: &mut Core, pkt: &[u8]) -> Result<(), BgpError> {
        let error = |subcode| BgpError::new(ERR_UPDATE, subcode);
        let Some(body) = pkt.get(HEADER_LENGTH..).filter(|b| b.len() >= 4) else {
            return Err(BgpError::with(ERR_HEADER, 2, pkt.get(16..18).unwrap_or(&[])));
        };
        let b = Body::split(body).map_err(|_| error(ERR_MALFORMED))?;
        let has_ip = !b.withdrawn.is_empty() || !b.announced.is_empty();
        if b.attrs.is_empty() && !has_ip {
            self.rx_end_of_rib(core, Afi::IPV4);
            return Ok(());
        }

        let info = self.info.clone();
        let mut d = decode_attrs(&info, b.attrs, !b.announced.is_empty()).map_err(error)?;
        let reach = d.mp_reach.filter(|m| !m.nlri.is_empty());
        let unreach = d.mp_unreach.filter(|m| !m.nlri.is_empty());
        if let Some(m) = d.mp_unreach.filter(|m| m.nlri.is_empty()) {
            if b.attrs.len() < 8 && !has_ip && reach.is_none() {
                self.rx_end_of_rib(core, m.af);
                return Ok(());
            }
        }

        let fail = |e: NlriError| {
            if let NlriError::Flow(e) = e {
                log_remote!("{}: Invalid flow route: {}", info.name, e.text());
            }
            error(e.subcode())
        };
        // Withdrawn networks come first, a network may be in both parts.
        if !b.withdrawn.is_empty() {
            self.rx_withdrawn(core, Afi::IPV4, b.withdrawn).map_err(fail)?;
        }
        if let Some(m) = unreach {
            self.rx_withdrawn(core, m.af, m.nlri).map_err(fail)?;
        }
        if !b.announced.is_empty() {
            let a = d.attrs.clone().map(|attrs| Announcement { attrs, next_hop: d.next_hop });
            self.rx_announced(core, Afi::IPV4, b.announced, a, &mut d.err_withdraw).map_err(fail)?;
        }
        if let Some(m) = reach {
            let a = d.attrs.take().map(|attrs| Announcement { attrs, next_hop: m.next_hop });
            self.rx_announced(core, m.af, m.nlri, a, &mut d.err_withdraw).map_err(fail)?;
        }
        Ok(())
    }

    pub(crate) fn report_unexpected(&self, af: Afi) {
        self.info.report(Level::Remote, format_args!("Unexpected AF <{}/{}> in UPDATE", af.afi(), af.safi()));
    }
    fn find_channel(&self, af: Afi) -> Option<usize> {
        let i = self.active_channel(af);
        if i.is_none() {
            self.report_unexpected(af);
        }
        i
    }

    fn rx_withdrawn(&mut self, core: &mut Core, af: Afi, nlri: &[u8]) -> Result<(), NlriError> {
        let Some(i) = self.find_channel(af) else { return Ok(()) };
        let c = &self.channels[i];
        let mut sources = Sources::new(core, self.id, c.sources);
        for n in NlriReader::new(c.desc, nlri, c.add_path_rx, false) {
            let n = n?;
            let src = sources.get(core, n.path_id);
            core.rte_update_later(c.id, n.net, None, src);
        }
        Ok(())
    }

    /// Import announced networks. Without attributes, or with wrong ones, they are
    /// withdrawn. An error found here applies to the rest of the message too.
    fn rx_announced(
        &mut self,
        core: &mut Core,
        af: Afi,
        nlri: &[u8],
        a: Option<Announcement>,
        err_withdraw: &mut bool,
    ) -> Result<(), NlriError> {
        let Some(i) = self.find_channel(af) else { return Ok(()) };
        let c = &self.channels[i];
        let validates = core.channels[c.id].rt.flow_validation.is_some();
        if validates {
            // Unicast routes from previous messages decide about these ones.
            core.rte_updates_done();
        }
        let base = match a.filter(|_| !*err_withdraw) {
            Some(a) => self.received_base(core, i, a, err_withdraw)?,
            None => None,
        };
        let mut sources = Sources::new(core, self.id, c.sources);
        let channel = &core.channels[c.id];
        // Common attributes are found in the cache only once, unless every route gets a
        // changed copy.
        let is_changed = channel.in_table.is_none() && channel.in_filter.changes_routes();
        let base = match base {
            Some(b) if b.entry.is_none() && !is_changed && !c.desc.mpls => {
                Some(Base { rta: core.rta_lookup(b.rta), ..b })
            }
            b => b,
        };
        // The session ends with its interface, but nobody would tell us about another one.
        let session_iface = self.neigh.as_ref().and_then(|n| n.iface());
        let is_elsewhere = |nh: &Nexthop| !same_iface(nh.iface.as_ref(), session_iface.as_ref());
        let is_watched = base.as_ref().is_some_and(|b| b.rta.nh.iter().any(is_elsewhere));
        let flags = if is_watched { RteFlags::WATCHED } else { RteFlags::empty() };
        let mut routes = Received { info: &self.info, af: c.desc, base, last: None };
        for n in NlriReader::new(c.desc, nlri, c.add_path_rx, true).with_stacks(c.labels.are_used) {
            let n = n?;
            let labels = n.own.as_ref().and_then(|own| own.labels.as_ref()).map_or(0, |l| l.len());
            if labels > c.labels.rx && c.desc.is_labelled() && routes.base.is_some() {
                self.info.report(Level::Remote, format_args!("Too many MPLS labels ({labels})"));
                // All networks of the message are withdrawn, RFC 8277 2.1.
                *err_withdraw = true;
                return self.rx_announced(core, af, nlri, None, err_withdraw);
            }
            let attrs = if validates { routes.validated(core, c.id, &n) } else { routes.attrs(core, &n) };
            if attrs.is_none() && *err_withdraw {
                self.info.report(Level::Remote, format_args!("Invalid route {} withdrawn", n.net));
            }
            let src = sources.get(core, n.path_id);
            core.rte_update_later(c.id, n.net, attrs.map(|a| Rte { flags, ..Rte::new(a, &src) }), src);
        }
        Ok(())
    }

    /// Attributes common to all networks of one family in a message.
    fn received_base(
        &self,
        core: &mut Core,
        i: usize,
        ann: Announcement,
        err_withdraw: &mut bool,
    ) -> Result<Option<Base>, NlriError> {
        let c = &self.channels[i];
        let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::None);
        a.from = self.remote_ip;
        a.pref = core.channels[c.id].preference;
        a.eattrs = ann.attrs;

        // The next hop of flowspec is ignored, RFC 8955 4.
        let mut result = Ok(None);
        if !c.afi.is_flow() {
            let nh = NextHop::decode(ann.next_hop, c.desc.net.is_vpn())?;
            result = self.import_next_hop(core, c, nh, &mut a);
        }
        let entry = result.and_then(|entry| {
            finish_attrs(&self.info, c.afi, &c.conf, &mut a.eattrs)?;
            Ok(entry)
        });
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                self.info.report(Level::Remote, format_args!("{e}"));
                *err_withdraw = true;
                return Ok(None);
            }
        };
        let sids = ServiceSids::read(c.afi, &a.eattrs);
        // Without a label from the neighbor there is nothing which a label of ours could lead to.
        let has_labels = c.desc.mpls && sids.is_none();
        if let Some(mc) = core.protos[self.id].mpls_channel.filter(|_| has_labels) {
            if let Some(m) = &core.channels[mc].mpls {
                a.eattrs.set_int(EA_MPLS_POLICY, 0, EaType::Int, m.label_policy as u32);
            }
        }
        Ok(Some(Base { rta: Rc::new(a), entry, sids }))
    }
}

/// Sources of routes from a message. Usually there is one, or paths alternate.
struct Sources {
    pid: ProtoId,
    /// See [`BgpChannel::sources`](crate::proto::BgpChannel::sources).
    first: u64,
    path_id: u32,
    src: Rc<RteSrc>,
}
impl Sources {
    fn new(core: &mut Core, pid: ProtoId, first: u64) -> Sources {
        let main = core.protos[pid].main_source.clone().filter(|_| first == 0);
        let src = main.unwrap_or_else(|| core.rt_get_source(pid, first));
        Sources { pid, first, path_id: 0, src }
    }
    fn get(&mut self, core: &mut Core, path_id: u32) -> Rc<RteSrc> {
        if path_id != self.path_id {
            self.path_id = path_id;
            self.src = core.rt_get_source(self.pid, self.first | u64::from(path_id));
        }
        self.src.clone()
    }
}

/// Attributes shared by all networks of a message.
struct Base {
    rta: Rc<Rta>,
    /// Entry for a recursive next hop, not applied yet.
    entry: Option<Rc<HostEntry>>,
    /// The networks belong to a service over SRv6, so their label fields have parts of these.
    sids: Option<ServiceSids>,
}

/// What makes attributes of a network different from others in the message: those from
/// its NLRI and the destination.
type Variant = (Option<Box<OwnAttrs>>, Rtd);

/// Attributes of announced networks. Each one is made from the unchanged common
/// part. As many networks have the same ones, they are kept for the next network.
struct Received<'a> {
    info: &'a SessionInfo,
    af: &'static AfDesc,
    base: Option<Base>,
    last: Option<(Variant, Rc<Rta>)>,
}

impl Received<'_> {
    fn attrs(&mut self, core: &mut Core, n: &Nlri) -> Option<Rc<Rta>> {
        if let Err(e) = self.check(n) {
            self.info.report(Level::Remote, format_args!("Invalid route {} withdrawn - {e}", n.net));
            return None;
        }
        self.variant(core, n, None)
    }
    /// Checks which need both the network and attributes.
    fn check(&self, n: &Nlri) -> Result<(), String> {
        let Some(base) = &self.base else { return Ok(()) };
        let attrs = &base.rta.eattrs;
        if let Some(sids) = &base.sids {
            let labels = n.own.as_ref().and_then(|own| own.labels.as_deref()).unwrap_or(&[]);
            sids.check(&n.net, labels, attrs)?;
        }
        match &n.net {
            NetAddr::Evpn(net) => check_ip_prefix(net, n.own.as_deref(), base.sids.is_some(), attrs),
            _ => Ok(()),
        }
    }
    /// The same for a flowspec route in a channel which validates them, RFC 8955 6.
    fn validated(&mut self, core: &mut Core, ch: ChannelId, n: &Nlri) -> Option<Rc<Rta>> {
        let base = self.base.as_ref()?.rta.clone();
        let c = &core.channels[ch];
        let (table, v) = (c.table, c.rt.flow_validation?);
        let is_valid = core.rt_flowspec_check(v.base_table, table, &n.net, &base, v.interior);
        self.variant(core, n, Some(if is_valid { Rtd::None } else { Rtd::Unreachable }))
    }

    fn variant(&mut self, core: &mut Core, n: &Nlri, dest: Option<Rtd>) -> Option<Rc<Rta>> {
        let base = self.base.as_ref()?;
        let dest = dest.unwrap_or(base.rta.dest);
        if n.own.is_none() && dest == base.rta.dest && base.entry.is_none() {
            return Some(base.rta.clone());
        }
        let is_last = |v: &Variant| v.0 == n.own && v.1 == dest;
        if let Some((_, a)) = self.last.as_ref().filter(|(v, _)| is_last(v)) {
            return Some(a.clone());
        }
        let mut a = (*base.rta).clone();
        a.dest = dest;
        self.finish(&mut a, base, n.own.as_deref().unwrap_or(&OwnAttrs::NONE));
        let a = core.rta_lookup(Rc::new(a));
        self.last = Some(((n.own.clone(), dest), a.clone()));
        Some(a)
    }

    fn finish(&self, a: &mut Rta, base: &Base, v: &OwnAttrs) {
        if !v.esi.is_zero() {
            a.eattrs.set_data(EA_EVPN_ESI, 0, EaType::Opaque, &v.esi.0);
        }
        if !v.gateway.is_zero() {
            a.eattrs.set_data(EA_EVPN_GATEWAY, 0, EaType::IpAddress, &v.gateway.octets());
        }
        let labels = v.labels.as_deref().unwrap_or(&[]);
        if v.labels.is_some() {
            set_label_stack(&mut a.eattrs, labels);
        }
        // A single implicit null label means an empty stack. Low values have no such
        // meaning in EVPN, where they may be a VNI.
        let is_vni = self.af.afi == Afi::EVPN;
        let is_srv6 = base.sids.is_some();
        let is_empty = labels == [MPLS_NULL] && !is_vni || is_srv6;
        let applied = if is_empty { &[] } else { labels };
        let entry = base.entry.as_ref();
        if entry.is_some() || v.labels.is_some() {
            let checked = if is_vni || is_srv6 { Ok(()) } else { check_reserved_labels(a, labels) };
            if let Err(e) = checked.and_then(|()| apply_labels(a, entry, applied)) {
                self.info.report(Level::Remote, format_args!("{e}"));
            }
        }
    }
}

// Transmission

impl BgpProto {
    /// Append the body of the next UPDATE of a channel to the buffer, which may
    /// contain other messages already. The body may have at most `max` octets.
    /// Returns false when there is nothing to send. The caller traces and counts
    /// the message (`bgp_create_update`).
    pub(crate) fn create_update(
        &mut self,
        core: &mut Core,
        channel: usize,
        buf: &mut Vec<u8>,
        max: usize,
    ) -> bool {
        let is_early = self.announcements_wait(core, channel);
        let c = &mut self.channels[channel];
        let format = UpdateFormat {
            af: c.desc,
            mp: c.afi != Afi::IPV4 || c.ext_next_hop,
            as4: self.as4_session,
            add_path: c.add_path_tx,
            llnh: c.conf.llnh_format,
            max_length: max + HEADER_LENGTH,
        };
        while let Some(which) = c.tx.select() {
            if which == Next::Announce && is_early {
                return false;
            }
            if write_bucket(&self.info.name, &format, &mut c.tx, which, buf) {
                if which == Next::Announce {
                    self.announcement_sent(channel);
                }
                return true;
            }
        }
        self.announcements_done(core, channel);
        // Nothing refers to them anymore.
        self.channels[channel].origins.clear();
        false
    }
}

/// Write a message with some networks of a bucket and remove them from the queue.
/// Returns false when there is none, because nothing can be sent.
fn write_bucket(name: &str, f: &UpdateFormat, tx: &mut TxQueue, which: Next, out: &mut Vec<u8>) -> bool {
    let start = out.len();
    let attrs = tx.take_attrs(which);
    let mut count = 0;
    let mut is_stuck = false;
    let mut nets = |out: &mut Vec<u8>, labels: crate::nlri::LabelField, room: usize| {
        let end = out.len() + room;
        let mut is_full = false;
        count += tx.send(which, |n, id| {
            is_full = !write_nlri(out, n, f.add_path.then_some(id), labels, &attrs, end - out.len());
            !is_full
        });
        is_stuck = is_full && count == 0;
    };
    let has_space = match which {
        Next::Withdraw => {
            f.write_unreach(out, &mut nets);
            true
        }
        Next::Announce => f.write_reach(out, &attrs, &mut nets),
    };
    tx.return_attrs(which, attrs);
    if !has_space {
        log_err!("{name}: Attribute list too long");
        while let Some((n, id)) = tx.peek(which) {
            log_err!("{name}: - withdrawing {n}");
            tx.set(&n, id, None);
        }
        return false;
    }
    if is_stuck {
        // A long flowspec rule, or a route with nearly as many attributes as a message can have.
        // Without networks the message would be an end mark.
        out.truncate(start);
        if let Some((n, id)) = tx.peek(which) {
            log_err!("{name}: Route {n} does not fit into a message");
            match which {
                Next::Announce => tx.set(&n, id, None),
                Next::Withdraw => tx.pop(which),
            }
        }
        return false;
    }
    if which == Next::Announce && tx.peek(which).is_some() {
        tx.defer();
    }
    count > 0
}
