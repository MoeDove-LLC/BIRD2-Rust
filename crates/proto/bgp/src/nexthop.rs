//! Next hops: their form in messages and in the attribute, the choice of the
//! gateway of received routes and of the next hop of exported ones.

use crate::af::{AfDesc, Afi};
use crate::attrs::*;
use crate::config::{GwMode, LlnhFormat, NhMode, NhPrefer};
use crate::export::{is_own_attr, is_running};
use crate::nlri::{NlriError, ERR_OPTIONAL_ATTR};
use crate::proto::{BgpChannel, BgpProto, SessionInfo};
use bird_core::hostcache::{rta_apply_hostentry, HostEntry};
use bird_core::lib::bytes::{PutBytes, Reader};
use bird_core::lib::ip::{AddrClass, MPLS_NULL};
use bird_core::prelude::*;
use std::cell::RefCell;

#[cfg(test)]
mod tests;

/// Next hop of a route. The first 16 octets of the attribute are always
/// the address read by filters, optionally followed by a link-local address.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NextHop {
    /// May be zero when there is a link-local address.
    pub global: IpAddr,
    /// Link-local address or zero.
    pub link: IpAddr,
    /// IPv4-mapped address received in an IPv6 field (RFC 8950 §5).
    /// A locally chosen or rewritten IPv4 address has no such constraint.
    pub(crate) mapped: bool,
}

impl NextHop {
    // Only a single mapped address needs a discriminator. A pair of
    // addresses already implies IPv6. Keep this in the attribute itself
    // so the route cache and the export queue compare the original family.
    const MAPPED: u8 = 6;

    pub fn new(global: IpAddr) -> NextHop {
        NextHop { global, link: IpAddr::NONE, mapped: false }
    }
    /// From the value of the attribute.
    pub fn from_attr(data: &[u8]) -> NextHop {
        let part = |i: usize| {
            data.get(16 * i..).and_then(|d| d.first_chunk()).map_or(IpAddr::NONE, |b| IpAddr::from_octets(*b))
        };
        let (global, link) = (part(0), part(1));
        let mapped = global.is_ip4() && (!link.is_zero() || data.get(16..) == Some(&[Self::MAPPED]));
        NextHop { global, link, mapped }
    }
    pub fn to_attr(self) -> Adata {
        if !self.link.is_zero() {
            Adata::concat([&self.global.octets(), &self.link.octets()])
        } else if self.mapped {
            Adata::concat([&self.global.octets(), &[Self::MAPPED]])
        } else {
            self.global.octets().into()
        }
    }
    /// Whether this next hop fits the IPv4 NEXT_HOP attribute.
    pub(crate) fn is_ipv4(self) -> bool {
        self.global.is_ip4() && !self.mapped && self.link.is_zero()
    }
    /// Preserve the existing address mapping of the other channel types.
    fn for_channel(self, afi: Afi) -> Self {
        if self.mapped && !afi.is_plain_ipv4() {
            Self::new(self.global)
        } else {
            self
        }
    }
    pub fn is_zero(self) -> bool {
        self.global.is_zero2() && self.link.is_zero()
    }

    /// Decode the field of MP_REACH_NLRI, or the attribute NEXT_HOP.
    pub fn decode(data: &[u8], vpn: bool) -> Result<NextHop, NlriError> {
        const WRONG: NlriError = NlriError::Malformed(ERR_OPTIONAL_ATTR);
        let mut r = Reader::new(data);
        let next = |r: &mut Reader, ip4| {
            if vpn && r.u64()? != 0 {
                return Err(WRONG);
            }
            Ok(if ip4 { IpAddr::from_ip4(r.ip4()?) } else { IpAddr::from_ip6(r.ip6()?) })
        };
        let rd = if vpn { 8 } else { 0 };
        let count = match data.len() {
            n if n == rd + 4 => return Ok(NextHop::new(next(&mut r, true)?)),
            n if n == rd + 16 => 1,
            n if n == 2 * (rd + 16) => 2,
            _ => return Err(WRONG),
        };
        let first = next(&mut r, false)?;
        let second = if count == 2 { next(&mut r, false)? } else { IpAddr::NONE };
        Ok(if first.is_link_local() {
            NextHop { link: first, ..NextHop::new(IpAddr::NONE) }
        } else {
            let link = if second.is_link_local() { second } else { IpAddr::NONE };
            NextHop { global: first, link, mapped: first.is_ip4() }
        })
    }

    /// Value for MP_REACH_NLRI. Native IPv4 next hops use four octets for
    /// IPv4 and EVPN. IPv6 networks use mapped addresses (RFC 4798, RFC 4659).
    pub fn encode(self, out: &mut Vec<u8>, af: &AfDesc, format: LlnhFormat) {
        if af.afi.is_flow() {
            return;
        }
        let vpn = af.net.is_vpn();
        let mut put = |a: IpAddr, short: bool| {
            if vpn {
                out.p64(0);
            }
            if short {
                out.p_ip4(a.to_ip4())
            } else {
                out.p_ip6(a.to_ip6())
            }
        };
        if self.for_channel(af.afi).is_ipv4() && !af.afi.is_ipv6() {
            return put(self.global, true);
        }
        let both = !self.link.is_zero();
        let first = match format {
            _ if !both || !self.global.is_zero() => self.global,
            LlnhFormat::Native => self.global,
            LlnhFormat::Single => return put(self.link, false),
            LlnhFormat::Double => self.link,
        };
        put(first, false);
        if both {
            put(self.link, false);
        }
    }
}

/// Can the address be a next hop of the family? With `ext` both families can
/// (`bgp_channel_match_next_hop_af`). For VPN-IPv6 it depends on the network between the
/// routers, RFC 4659 3.2.1.
pub fn matches_family(af: Afi, ext: bool, global: IpAddr) -> bool {
    match af {
        Afi::VPN6_MPLS => true,
        _ if af.is_ipv4() => global.is_ip4() || ext,
        _ if af.is_ipv6() => global.is_ip6() || ext,
        _ => af == Afi::EVPN,
    }
}

/// Is it an address of a host which can forward packets? RFC 4271 6.3
pub fn is_valid_host(a: IpAddr) -> bool {
    matches!(a.classify(), Some((AddrClass::Host, scope)) if scope > Scope::Host)
}

/// Can the address be a next hop of routes in the channel?
fn is_usable(c: &BgpChannel, nh: NextHop) -> bool {
    if c.afi.is_plain_ipv4() && nh.mapped {
        return c.ext_next_hop;
    }
    matches_family(c.afi, c.ext_next_hop, nh.global)
}

const INVALID: &str = "Invalid NEXT_HOP attribute";

fn mismatched_family(c: &BgpChannel, nh: NextHop) -> String {
    let mapped = if c.afi.is_ipv4() && nh.mapped { "::ffff:" } else { "" };
    format!("{INVALID} - mismatched address family ({mapped}{} for {})", nh.global, c.desc.name)
}

// Received routes

/// The last next hop as an attribute. Most routes of a neighbor have the same one, so
/// they share it.
#[derive(Default)]
pub struct NextHopCache(RefCell<Option<(NextHop, Adata)>>);
impl NextHopCache {
    fn attr(&self, nh: NextHop) -> Adata {
        let mut last = self.0.borrow_mut();
        match &*last {
            Some((x, attr)) if *x == nh => attr.clone(),
            _ => last.insert((nh, nh.to_attr())).1.clone(),
        }
    }
}

/// The last direct next hop as a list for routes, shared by them for the same reason.
#[derive(Default)]
pub struct DirectCache(RefCell<Nexthops>);
impl DirectCache {
    pub(crate) fn list(&self, gw: IpAddr, iface: Option<Rc<Iface>>, onlink: bool) -> Nexthops {
        let mut last = self.0.borrow_mut();
        let is_same =
            |n: &Nexthop| n.gw == gw && n.onlink == onlink && same_iface(n.iface.as_ref(), iface.as_ref());
        if !last.first().is_some_and(is_same) {
            *last = [Nexthop { gw, iface, onlink, ..Nexthop::default() }].into();
        }
        last.clone()
    }
}

impl BgpProto {
    /// Fill the next hop of received routes in. Returns the entry which resolves a
    /// recursive one; it is not applied to the attributes yet. An error means that
    /// the routes are withdrawn (`bgp_decode_next_hop_ip`, `bgp_apply_next_hop`).
    pub(crate) fn import_next_hop(
        &self,
        core: &mut Core,
        c: &BgpChannel,
        nh: NextHop,
        a: &mut Rta,
    ) -> Result<Option<Rc<HostEntry>>, String> {
        let nh = nh.for_channel(c.afi);
        if !is_usable(c, nh) {
            return Err(mismatched_family(c, nh));
        }
        if !nh.global.is_zero2() && !is_valid_host(nh.global) {
            return Err(format!("{INVALID} - invalid address {}", nh.global));
        }
        set_data(&mut a.eattrs, BA_NEXT_HOP, 0, c.received_next_hop.attr(nh));
        match c.conf.gw_mode {
            GwMode::Direct => self.import_direct(core, c, nh, a).map(|()| None),
            GwMode::Recursive | GwMode::Indirect => self.import_recursive(core, c, nh).map(Some),
        }
    }

    fn import_direct(&self, core: &Core, c: &BgpChannel, nh: NextHop, a: &mut Rta) -> Result<(), String> {
        let iface = self.neigh.as_ref().and_then(|n| n.iface());
        let mut flags = NeighFlags::empty();
        flags.set(NeighFlags::ONLINK, self.conf.onlink);
        let use_global =
            !nh.global.is_zero2() && (c.conf.next_hop_prefer == NhPrefer::Global || nh.link.is_zero());
        // No entry is made for the address: a neighbor may use any number of them, and nobody
        // waits for their changes.
        let (addr, found) = if use_global {
            let iface = iface.as_ref().filter(|_| self.conf.onlink);
            (nh.global, core.neigh_lookup(self.id, nh.global, iface, flags))
        } else if !nh.link.is_zero() {
            (nh.link, core.neigh_lookup(self.id, nh.link, iface.as_ref(), flags))
        } else {
            return Err(format!("{INVALID} - zero address"));
        };
        let Some((scope, iface)) = found else {
            let addr = if nh.global.is_zero() { nh.link } else { nh.global };
            return Err(format!("{INVALID} - address {addr} not directly reachable"));
        };
        if scope == Scope::Host {
            return Err(format!("{INVALID} - address {addr} is local"));
        }
        a.dest = Rtd::Unicast;
        a.igp_metric = c.conf.cost;
        a.nh = c.direct_next_hop.list(addr, iface, self.conf.onlink);
        Ok(())
    }

    fn import_recursive(
        &self,
        core: &mut Core,
        c: &BgpChannel,
        nh: NextHop,
    ) -> Result<Rc<HostEntry>, String> {
        if nh.global.is_zero2() {
            return Err(format!("{INVALID} - zero address"));
        }
        // RFC 4271 6.3
        if nh.global == self.local_ip {
            return Err(format!("{INVALID} - address {} is local", nh.global));
        }
        let link = if c.conf.next_hop_prefer == NhPrefer::Local { nh.link } else { IpAddr::NONE };
        let dep = core.channels[c.id].table;
        let entry = core.rt_get_hostentry_via(c.igp.of(nh.global), nh.global, link, dep);
        entry.ok_or_else(|| format!("{INVALID} - no IGP table for {}", nh.global))
    }
}

/// Finish the destination of a received route with its own labels
/// (`bgp_apply_mpls_labels`). An error means that the route is unreachable.
pub fn apply_labels(a: &mut Rta, entry: Option<&Rc<HostEntry>>, labels: &[u32]) -> Result<(), String> {
    if labels.len() > bird_core::lib::MAX_LABEL_STACK {
        make_unreachable(a);
        return Err(format!("Too many MPLS labels ({})", labels.len()));
    }
    match entry {
        Some(he) => rta_apply_hostentry(a, he, labels),
        None => a.nh.iter_mut().for_each(|nh| nh.labels = labels.into()),
    }
    Ok(())
}

/// Labels with a special meaning (RFC 3032, RFC 7274) do not lead to a network, except
/// for explicit and implicit null.
pub fn check_reserved_labels(a: &mut Rta, labels: &[u32]) -> Result<(), String> {
    match labels.iter().find(|l| matches!(l, 1 | 4..=15)) {
        Some(l) => {
            make_unreachable(a);
            Err(format!("Reserved MPLS label ({l})"))
        }
        None => Ok(()),
    }
}
fn make_unreachable(a: &mut Rta) {
    a.clear_resolution();
    a.dest = Rtd::Unreachable;
    a.resolution_failed = true;
    a.eattrs.remove(EA_MPLS_POLICY);
    a.nh.clear();
}

// Exported routes

/// `bgp_match_src`
fn matches_source(mode: NhMode, src: Option<&SessionInfo>) -> bool {
    match mode {
        NhMode::No => false,
        NhMode::All => true,
        NhMode::Ibgp => src.is_some_and(|s| s.is_internal),
        NhMode::Ebgp => src.is_some_and(|s| !s.is_internal),
        NhMode::RsClient => src.is_some_and(|s| s.rs_client),
    }
}

/// Is the interface the one of a direct session?
fn is_on_link(s: &SessionInfo, iface: Option<&Rc<Iface>>) -> bool {
    s.iface().zip(iface).is_some_and(|(a, b)| Rc::ptr_eq(&a, b))
}

/// All subnets containing the receiver are nested. The widest one
/// covers their union, even if a longer prefix wins for reachability.
fn watch_next_hop_subnet(n: &Neighbor) -> Option<Rc<Ifa>> {
    if !n.addr.is_ip6() || n.scope.get()? == Scope::Host {
        return None;
    }
    let iface = n.iface().filter(|i| i.is_up())?;
    let addrs = iface.addrs.borrow();
    let subnet = addrs
        .iter()
        .filter(|a| {
            !a.flags.get().intersects(IfFlags::IA_PEER | IfFlags::IA_HOST)
                && a.scope > Scope::Host
                && a.prefix.contains(n.addr)
                && a.prefix.contains(a.ip)
        })
        .min_by_key(|a| a.prefix.pxlen());
    n.watch_subnets(subnet.map_or(n.addr.max_pxlen(), |a| a.prefix.pxlen()));
    subnet.cloned()
}

impl BgpChannel {
    pub(crate) fn scopes_link_address(&self) -> bool {
        self.afi.is_plain_ipv6() || self.afi.is_plain_ipv4() && self.ext_next_hop
    }

    pub(crate) fn update_next_hop_subnet(&mut self, neighbor: Option<&Neighbor>) -> bool {
        if !self.scopes_link_address() {
            return false;
        }
        let next = neighbor.and_then(watch_next_hop_subnet);
        let previous = std::mem::replace(&mut self.next_hop_ifa, next);
        previous.as_ref().map(|a| &a.prefix) != self.next_hop_ifa.as_ref().map(|a| &a.prefix)
    }
}

/// Removing a link-local companion does not move the remote service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum NextHopChoice {
    Kept,
    Replaced,
    Local,
}

/// Only stacks generated from this router's binding carry this mark. The
/// queue compares it along with the value, but it is never sent on the wire.
pub(crate) fn local_label(attrs: &EaList) -> Option<u32> {
    let stack = attrs.find(EA_LABEL_STACK).filter(|a| a.originated)?;
    stack.val.data().first_chunk().copied().map(u32::from_be_bytes)
}

/// An exported route.
pub(crate) struct Exported<'a> {
    pub to: &'a SessionInfo,
    pub channel: &'a BgpChannel,
    /// Session from which the route was received.
    pub src: Option<&'a SessionInfo>,
    pub route: &'a Rte,
}

impl Exported<'_> {
    /// May the present attribute be sent (`bgp_use_next_hop`)?
    fn keeps_next_hop(&self, core: &Core, a: &Eattr, nh: NextHop) -> bool {
        let Exported { to, channel: c, src, route } = *self;
        let global = nh.global;
        if matches_source(c.conf.next_hop_self, src) {
            return false;
        }
        // It may be set by the export filter, or for an own route.
        let is_chosen = a.fresh || src.is_none() && is_own_attr(route, a);
        if matches_source(c.conf.next_hop_keep, src) || is_chosen {
            return true;
        }
        if !is_usable(c, nh) {
            // A reflector cannot use a resolved IPv4 gateway in place of
            // the received IPv6 encoding for a client without RFC 8950.
            return c.afi.is_plain_ipv4()
                && to.is_internal
                && src.is_some_and(|s| {
                    s.is_internal && s.local_as == to.local_as && (s.rr_client || to.rr_client)
                });
        }
        let Some(src) = src else {
            // Local EVPN routes come with their own next hop.
            return to.is_interior && !global.is_zero() || c.afi == Afi::EVPN;
        };
        // Next hops do not make sense in another VRF.
        if to.vrf_set && src.vrf_set && !same_iface(to.vrf.as_ref(), src.vrf.as_ref()) {
            return false;
        }
        if to.is_interior && !global.is_zero() {
            return true;
        }
        // Between neighbors on the same link.
        is_running(core, route) && is_on_link(to, src.iface().as_ref())
    }

    /// RFC 2545 §3. The sender, receiver and global next hop must share
    /// a subnet. A received link-local address also belongs to its input link.
    fn link_in_scope(&self, nh: NextHop, local: bool) -> bool {
        if !self.channel.scopes_link_address() {
            return true;
        }
        if !local && !self.src.is_some_and(|s| is_on_link(self.to, s.iface().as_ref())) {
            return false;
        }
        nh.global.is_zero()
            || self.channel.next_hop_ifa.as_ref().is_some_and(|a| a.prefix.contains(nh.global))
    }

    /// Does a gateway need labels which the neighbor would not get? That of a path is not its end, and it has
    /// given the label to us only. The neighbor needs one which belongs to the next hop, RFC 8277 3.2.2. It gets
    /// those of the route itself when the channel has labels.
    fn is_through_path(&self) -> bool {
        let Exported { channel: c, route, .. } = *self;
        let passed = |nh: &Nexthop| match route.attrs.hostentry {
            _ if !c.desc.mpls => 0,
            Some(_) => nh.labels_orig as usize,
            None => nh.labels.len(),
        };
        route.attrs.source.is_path() || route.attrs.nh.iter().any(|nh| nh.labels.len() > passed(nh))
    }

    /// Gateway of the route which can be used by the neighbor
    /// (`bgp_use_gateway`).
    fn gateway(&self) -> Option<&Nexthop> {
        let Exported { to, channel: c, src, route } = *self;
        let [nh] = &route.attrs.nh[..] else { return None };
        // The way to a site of a VPN leads through this router and has its label, RFC 4364 4.3.2.
        let is_site = route.attrs.source == Rts::L3vpn && !matches_source(c.conf.next_hop_keep, src);
        let is_wanted = !is_site
            && !self.is_through_path()
            && !matches_source(c.conf.next_hop_self, src)
            && route.attrs.dest == Rtd::Unicast
            && !nh.gw.is_zero()
            && !nh.gw.is_link_local()
            && is_usable(c, NextHop::new(nh.gw))
            && (!to.vrf_set || nh.iface.as_ref().is_none_or(|i| i.in_vrf(to.vrf.as_ref())))
            && (to.is_interior || is_on_link(to, nh.iface.as_ref()));
        is_wanted.then_some(nh)
    }

    /// Choose the next hop and labels sent to the neighbor, or explain
    /// why the route cannot be sent
    /// (`bgp_update_next_hop_ip`).
    pub fn update_next_hop(
        &self,
        core: &Core,
        attrs: &mut EaList,
        sent: Option<&Adata>,
    ) -> Result<NextHopChoice, String> {
        let Exported { to, channel: c, route, .. } = *self;
        if c.afi.is_flow() {
            attrs.remove(EA_NEXT_HOP);
            return Ok(NextHopChoice::Replaced);
        }
        let kept = attrs.find(EA_NEXT_HOP).and_then(|a| {
            let nh = NextHop::from_attr(a.val.data());
            let choice = if a.fresh || a.originated { NextHopChoice::Replaced } else { NextHopChoice::Kept };
            self.keeps_next_hop(core, a, nh).then_some((nh, choice))
        });
        let (mut nh, choice) = if let Some(value) = kept {
            value
        } else {
            let (nh, labels, choice) = match self.gateway() {
                Some(nh) => (NextHop::new(nh.gw), nh.labels.clone(), NextHopChoice::Replaced),
                None => {
                    let label = route.attrs.eattrs.find(EA_MPLS_LABEL).map(|a| a.val.int());
                    // Packets of the VPN would come without any label (implicit null) and get to our own table.
                    if label.is_none() && c.desc.net.is_vpn() && self.is_through_path() {
                        return Err("This router has no MPLS label for the route of a VPN".into());
                    }
                    let nh = NextHop { link: c.link_addr, ..NextHop::new(c.next_hop_addr) };
                    (nh, label.into_iter().collect(), NextHopChoice::Local)
                }
            };
            // Labels of EVPN identify a virtual network. They are not replaced on the
            // way, unlike labels of tunnels.
            if !c.desc.mpls {
                attrs.remove(EA_LABEL_STACK);
            } else if c.afi != Afi::EVPN {
                set_label_stack(attrs, if labels.is_empty() { &[MPLS_NULL] } else { &labels });
            } else if attrs.find(EA_LABEL_STACK).is_none() && !labels.is_empty() {
                set_label_stack(attrs, &labels);
            }
            (nh, choice)
        };

        // An observer of a plain IP export uses the already validated next
        // hop, including its original family and optional second address.
        if let Some(sent) = sent {
            set_data(attrs, BA_NEXT_HOP, 0, sent.clone());
            return Ok(choice);
        }
        let is_local = choice == NextHopChoice::Local;
        let trim = !nh.link.is_zero() && !self.link_in_scope(nh, is_local);
        if trim {
            nh.link = IpAddr::NONE;
        }
        if nh.is_zero() {
            return Err(format!("{INVALID} - zero address"));
        }
        if to.remote_ip == nh.global || to.remote_ip == nh.link {
            return Err(format!("{INVALID} - neighbor address {}", to.remote_ip));
        }
        if !is_usable(c, nh) {
            return Err(mismatched_family(c, nh));
        }
        if trim || kept.is_none() {
            set_data(attrs, BA_NEXT_HOP, 0, c.sent_next_hop.attr(nh));
        }
        if c.desc.is_labelled() {
            // A remote label can have the same number. Likewise, neither PHP
            // nor SRv6 service bits refer to a local MPLS forwarding entry.
            let ours = is_local
                && bird_core::mpls::mpls_label(&route.attrs)
                    .is_some_and(|l| l >= bird_core::mpls::MPLS_FIRST_LABEL)
                && !crate::prefix_sid::has_service(c.afi, attrs);
            let stack = attrs.iter_mut().find(|a| a.id == EA_LABEL_STACK && !a.undef);
            stack.ok_or("Missing MPLS stack")?.originated = ours;
            if let Some(label) = local_label(attrs).filter(|&l| !core.mpls_label_usable(l)) {
                return Err(format!("Local MPLS label {label} is unavailable"));
            }
        }
        Ok(choice)
    }
}
