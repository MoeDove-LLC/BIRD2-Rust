//! Protocol `evpn`: ethernet VPN over VXLAN (RFC 7432, RFC 8365, `proto/evpn`).
//!
//! The protocol connects a table with addresses in broadcast domains of one bridge
//! with a table of EVPN routes, which is distributed by BGP. Local addresses, usually
//! from protocol `bridge`, are *exported* as routes of type 2 (MAC/IP advertisement).
//! Such routes of other routers are *imported* as ethernet routes through a tunnel.
//! For traffic to many destinations, every router announces a route of type 3
//! (inclusive multicast), imported as a route of the zero address.
//!
//! Broadcast domains (VLANs) are identified by a tag in EVPN routes, by a VNI in the
//! tunnel and by a VLAN ID in ethernet, see [`vlan`]. The protocol asks `bridge` for
//! VLANs on the tunnel device.
//!
//! An address may move between routers, see [`mobility`]. Routes of other types are
//! not used here: procedures of multihoming (RFC 7432 8) are not supported.

mod config;
mod convert;
mod macs;
mod mobility;
mod vlan;

use bird_core::bus::VlanRequest;
use bird_core::lib::evpn::EvpnNet;
use bird_core::log::RateLimit;
use bird_core::prelude::*;
use bird_core::{log_err, log_info, log_rl, log_warn, trace};
use bird_proto_bgp::prefix_sid::is_srv6_service;
use bird_vpn::*;
use config::{Encap, EvpnConfig};
use convert::{communities, Announcer, Receiver};
use hashbrown::hash_map::Entry;
use macs::{Address, Key, Local, Location, Stored};
use mobility::Owner as Holder;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use vlan::{Vlan, VlanMap};

/// Class to be registered in the core.
pub static EVPN: ProtoClass = ProtoClass {
    name: "EVPN",
    template: "evpn",
    id: ProtoClassId::Evpn,
    preference: 0,
    channel_mask: &[NetType::Eth, NetType::Evpn, NetType::Mpls],
    start_keywords: &["evpn"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(EvpnConfig::default());
        Ok(())
    },
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Evpn::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(|_, _, new, old| {
            let mobility = |r: &Rte| Mobility::new(communities(&r.attrs));
            // Routes of one router usually share their attributes.
            !Rc::ptr_eq(&new.attrs, &old.attrs)
                && macs::compare(&new.attrs, mobility(new), &old.attrs, mobility(old)).is_lt()
        }),
        route_info: Some(|_, r, out| out.push_str(&format_metric(r))),
        ..RteHooks::EMPTY
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// VLANs in one request.
const REQUEST_SIZE: usize = 32;
/// Sources of flooding routes are numbered from here. No route distinguisher, which
/// is the source of other routes, has such a type.
const FLOOD_SOURCES: u64 = 0xffff << 48;

/// What was found out about interfaces.
struct Tunnel {
    bridge: Rc<Iface>,
    /// Address of this router.
    router: IpAddr,
    root: Option<Vlan>,
}

impl Tunnel {
    fn is_same_device(&self, other: &Tunnel) -> bool {
        Rc::ptr_eq(&self.bridge, &other.bridge) && self.router == other.router
    }
}

/// Changes of an address with more routes than this wait for others, see [`Evpn::postpone`].
const LARGE: usize = 1024;
const LARGE_DELAY: Btime = Btime::millis(100);

/// What has changed about an address. Nothing when it is only time or limits.
#[derive(Default)]
struct Changes {
    is_local: bool,
    /// Distinguishers of changed routes
    remote: BTreeSet<Rd>,
}

/// The last results of conversions. Many routes in a row usually have the same
/// attributes.
#[derive(Default)]
struct Recent {
    exported: Option<(Vlan, Mobility, Rc<Rta>)>,
    /// With the attributes from which it was made
    imported: Option<(Vlan, Rc<Rta>, Rc<Rta>)>,
}

struct Flood {
    src: Rc<RteSrc>,
    /// Unlike MAC locations, IMET attributes are normally not retained.
    pending: Option<Rc<Rta>>,
}

struct Evpn {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    device: Option<Rc<Iface>>,
    eth: Option<ChannelId>,
    evpn: Option<ChannelId>,
    rd: Rd,
    /// Copy of the option. An EVPN route is compared with those of all instances, of which there
    /// may be hundreds.
    import_target: Option<Targets>,
    /// Communities attached to exported routes.
    export_targets: Vec<u64>,
    /// Present in the state `Up`.
    tunnel: Option<Tunnel>,
    vlans: VlanMap,
    addresses: hashbrown::HashMap<Key, Stored>,
    /// Those of them which are considered duplicate, by VLAN ID
    duplicates: BTreeSet<(u16, MacAddr)>,
    /// Changes of addresses with many routes, to be reviewed by the event or the timer
    postponed: BTreeMap<Key, Changes>,
    event: Option<EventId>,
    review_timer: Option<TimerId>,
    recent: Recent,
    replay_local: bool,
    replay_remote: bool,
    /// Sources of flooding routes by the tag of a VLAN, distinguisher and router.
    floods: HashMap<(u32, Rd, IpAddr), Flood>,
    last_flood: u64,
    /// End of the hold time of duplicate addresses.
    timer: Option<TimerId>,
    /// Why the protocol does not start.
    failure: Option<String>,
    limit: RateLimit,
    /// The same for warnings about addresses which are static elsewhere.
    intruder_limit: RateLimit,
}

impl Evpn {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Evpn {
        let mut add = |c: &Rc<ChannelConfig>| {
            let ch = core.proto_add_channel(id, c);
            core.channels[ch].reloadable = true;
            ch
        };
        let (eth, evpn) = (cf.channel(NetType::Eth).map(&mut add), cf.channel(NetType::Evpn).map(&mut add));
        cf.mpls_channel().map(&mut add);
        core.protos[id].wants = Wants::IFACES | Wants::ROUTES;
        core.protos[id].rejects_own = true;
        core.protos[id].any_order = true;
        let encap = cf.spec::<EvpnConfig>().encaps.first();
        Evpn {
            id,
            cf: cf.clone(),
            device: encap.and_then(|e| e.device.as_ref()).map(|i| i.published()),
            eth,
            evpn,
            rd: Rd::NONE,
            import_target: None,
            export_targets: vec![],
            tunnel: None,
            vlans: VlanMap::default(),
            addresses: Default::default(),
            duplicates: BTreeSet::new(),
            postponed: BTreeMap::new(),
            event: None,
            review_timer: None,
            recent: Recent::default(),
            replay_local: false,
            replay_remote: false,
            floods: HashMap::new(),
            last_flood: FLOOD_SOURCES,
            timer: None,
            failure: None,
            limit: RateLimit::log_default(),
            intruder_limit: RateLimit::log_default(),
        }
    }
    fn config(&self) -> &EvpnConfig {
        self.cf.spec()
    }
    /// The only encapsulation.
    fn encap(&self) -> Option<&Encap> {
        self.config().encaps.first()
    }
    fn device(&self) -> Option<&Rc<Iface>> {
        self.device.as_ref()
    }

    // Start and end

    /// Check the devices and learn what is not configured
    /// (`evpn_validate_iface_attrs`).
    fn validate(&self) -> Result<Tunnel, String> {
        let Some(i) = self.device() else { return Err("Tunnel device not specified".into()) };
        let c = self.config();
        let Some(bridge) = i.master.borrow().clone() else {
            return Err(format!("Interface {} has no master bridge", i.name));
        };
        if iface_attr(i, EA_IFACE_TYPE) != Some(IF_TYPE_VXLAN) {
            return Err(format!("Interface {} is not VXLAN", i.name));
        }
        if iface_attr(&bridge, EA_IFACE_TYPE) != Some(IF_TYPE_BRIDGE) {
            return Err(format!("Interface {} is not a bridge", bridge.name));
        }

        // More VLANs need a device without its own VNI. Then it can not be learned.
        let learned = iface_attr(i, EA_IFACE_VXLAN_ID).unwrap_or(0);
        let vni = match c.vni {
            None if c.vlans.is_empty() && learned == 0 => return Err("Unknown VNI".into()),
            None => learned,
            Some(vni) => vni,
        };
        let expected = if c.vlans.is_empty() { vni } else { 0 };
        if learned != 0 && learned != expected {
            return Err("VNI mismatch".into());
        }

        let learned =
            i.attrs.borrow().as_ref().and_then(|a| Some(a.eattrs.find(EA_IFACE_VXLAN_IP_ADDR)?.val.ip()));
        let learned = learned.unwrap_or(IpAddr::NONE);
        let configured = self.encap().map_or(IpAddr::NONE, |e| e.router);
        let router = match (configured.is_zero(), learned.is_zero()) {
            (true, true) => return Err("Unknown router IP".into()),
            (false, false) if configured != learned => return Err("Router IP mismatch".into()),
            (true, _) => learned,
            (false, _) => configured,
        };
        let root = if c.has_root() { self.root_vlan(&bridge, vni) } else { None };
        if root.is_none() && c.vlans.is_empty() {
            return Err(no_untagged(&bridge));
        }
        Ok(Tunnel { bridge, router, root })
    }
    /// VLAN of untagged traffic. A bridge with VLANs has it in the one which is the
    /// default for its ports, unless there is none or it is configured otherwise.
    fn root_vlan(&self, bridge: &Iface, vni: u32) -> Option<Vlan> {
        let c = self.config();
        let mut vid = c.vid.unwrap_or(0);
        if vid == 0 && iface_attr(bridge, EA_IFACE_BRIDGE_VLAN_FILTERING) == Some(1) {
            vid = iface_attr(bridge, EA_IFACE_BRIDGE_PVID).unwrap_or(0);
            let is_used = c.vlans.iter().any(|v| (v.vid..v.vid.saturating_add(v.count)).contains(&vid));
            if vid == 0 || is_used {
                return None;
            }
        }
        // The parser and the kernel allow no more than 12 bits.
        Some(Vlan { tag: c.tag.unwrap_or(0), vni, vid: vid as u16 })
    }
    /// Begin work if it is possible. The same problem is not logged again when
    /// something else has changed.
    fn try_start(&mut self, core: &mut Core) {
        let is_up = self.device().is_some_and(|i| i.is_up());
        if !is_up || core.protos[self.id].state != PState::Start {
            return;
        }
        match self.validate() {
            Ok(tunnel) => {
                self.failure = None;
                self.begin(core, tunnel);
            }
            Err(msg) => {
                if self.failure.as_ref() != Some(&msg) {
                    log_err!("{}: {msg}", core.protos[self.id].name);
                }
                self.failure = Some(msg);
            }
        }
    }
    /// `evpn_started`
    fn begin(&mut self, core: &mut Core, tunnel: Tunnel) {
        let id = self.id;
        if self.config().has_root() && tunnel.root.is_none() {
            log_warn!("{}: {}", core.protos[id].name, no_untagged(&tunnel.bridge));
        }
        self.vlans = VlanMap::new(self.config(), tunnel.root);
        let topic = format!("vlan:{}", tunnel.bridge.name);
        self.tunnel = Some(tunnel);
        core.proto_notify_state(id, PState::Up);
        let hook = proto_hook(id, |p: &mut Evpn, core| p.review_duplicates(core));
        self.timer = Some(core.timer_new(Owner::Proto(id), Btime(0), Btime(0), hook));
        let hook = proto_hook(id, |p: &mut Evpn, core| p.review_postponed(core, false));
        self.event = Some(core.event_new(Owner::Proto(id), hook));
        let hook = proto_hook(id, |p: &mut Evpn, core| p.review_postponed(core, true));
        self.review_timer = Some(core.timer_new(Owner::Proto(id), Btime(0), Btime(0), hook));
        // Whoever comes later wants to know all VLANs.
        let hook = move |core: &mut Core| {
            core.with_proto::<Evpn, _>(id, |p, core| p.request_vlans(core, true, p.vlans.iter()));
        };
        core.bus_attach(id, &topic, Rc::new(hook));
        self.request_vlans(core, true, self.vlans.iter());
        self.announce_floods(core, self.vlans.iter(), true);
    }
    /// `evpn_shutdown`
    fn end(&mut self, core: &mut Core) {
        if self.tunnel.is_some() {
            // No VLAN means all of them.
            self.publish(core, false, vec![]);
        }
        self.tunnel = None;
        (self.timer, self.event, self.review_timer) = (None, None, None);
        self.addresses = Default::default();
        self.postponed.clear();
        self.duplicates.clear();
        self.recent = Recent::default();
        self.replay_local = false;
        self.replay_remote = false;
        self.floods.clear();
    }

    // VLANs

    /// `evpn_publish_vlan_request`
    fn publish(&self, core: &mut Core, update: bool, vlans: Vec<(u32, u32)>) {
        let (Some(t), Some(iface)) = (&self.tunnel, self.device().cloned()) else { return };
        let what = if update { "request" } else { "withdraw" };
        trace!(core, self.id, D_EVENTS, "VLAN {what} published for {} VLANs on {}", vlans.len(), iface.name);
        let request = VlanRequest::new(iface, self.id, update, vlans);
        core.bus_publish(&format!("vlan:{}", t.bridge.name), Rc::new(request));
    }
    fn request_vlans(&self, core: &mut Core, update: bool, vlans: impl Iterator<Item = Vlan>) {
        let list: Vec<_> = vlans.filter(|v| v.vid != 0).map(|v| (v.vid.into(), v.vni)).collect();
        for part in list.chunks(REQUEST_SIZE) {
            self.publish(core, update, part.to_vec());
        }
    }
    /// Apply changes of VLANs. Routes which belong to changed ones come again after
    /// that (`evpn_reconfigure_vlans`).
    fn change_vlans(&mut self, core: &mut Core, new: VlanMap) -> Option<Vec<Vlan>> {
        let (removed, added) = (self.vlans.without(&new), new.without(&self.vlans));
        if removed.is_empty() && added.is_empty() {
            return None;
        }
        trace!(core, self.id, D_EVENTS, "VLANs changed");
        self.request_vlans(core, false, removed.iter().copied());
        self.announce_floods(core, removed.iter().copied(), false);
        if !removed.is_empty() {
            self.forget(core, &removed);
        }
        self.vlans = new;
        self.request_vlans(core, true, added.iter().copied());
        Some(added)
    }
    /// Withdraw everything in the given VLANs.
    fn forget(&mut self, core: &mut Core, vlans: &[Vlan]) {
        let by_vid: HashMap<u16, Vlan> = vlans.iter().map(|v| (v.vid, *v)).collect();
        let list: Vec<_> = self.addresses.extract_if(|k, _| by_vid.contains_key(&k.vid())).collect();
        self.duplicates.retain(|(vid, _)| !by_vid.contains_key(vid));
        for (key, a) in list {
            let (v, mac, mut a) = (by_vid[&key.vid()], key.mac(), Address::from(a));
            let list = a.distinguishers();
            a.locations.clear();
            for rd in list {
                self.announce_remote(core, v, mac, &a, rd);
            }
            if a.state.announced.is_some() {
                self.announce_local(core, v, mac, None);
            }
        }
        let by_tag: HashMap<u32, Vlan> = vlans.iter().map(|v| (v.tag, *v)).collect();
        let floods: Vec<_> = self.floods.extract_if(|k, _| by_tag.contains_key(&k.0)).collect();
        let Some(eth) = self.eth else { return };
        for ((tag, ..), f) in floods {
            core.rte_update_later(eth, flood_net(by_tag[&tag]), None, f.src);
        }
    }

    // Local addresses

    fn announcer(&self, core: &Core) -> Option<(ChannelId, Announcer<'_>)> {
        let (evpn, t) = (self.evpn?, self.tunnel.as_ref()?);
        let preference = core.channels[evpn].preference;
        Some((evpn, Announcer { router: t.router, targets: &self.export_targets, preference }))
    }
    fn announce(&self, core: &mut Core, ch: ChannelId, n: EvpnNet, a: Option<Rc<Rta>>) {
        let Some(src) = core.protos[self.id].main_source.clone() else { return };
        core.rte_update_later(ch, NetAddr::Evpn(Rc::new(n)), a.map(|a| Rte::new(a, &src)), src);
    }
    /// Attributes for a local address.
    fn mac_attrs(&mut self, core: &mut Core, v: Vlan, m: Mobility) -> Option<Rc<Rta>> {
        if let Some((v1, m1, a)) = &self.recent.exported {
            if (*v1, *m1) == (v, m) {
                return Some(a.clone());
            }
        }
        let a = self.announcer(core)?.1.mac(v, m);
        let a = core.rta_lookup(a.into());
        self.recent.exported = Some((v, m, a.clone()));
        Some(a)
    }
    /// `evpn_announce_mac`
    fn announce_local(&mut self, core: &mut Core, v: Vlan, mac: MacAddr, m: Option<Mobility>) {
        let Some(ch) = self.evpn.filter(|_| self.tunnel.is_some()) else { return };
        if self.replay_local && m.is_some() {
            return;
        }
        let attrs = m.and_then(|m| self.mac_attrs(core, v, m));
        let n = EvpnNet::Mac { rd: self.rd, tag: v.tag, mac, ip: None };
        self.announce(core, ch, n, attrs);
    }
    /// `evpn_announce_imet`
    fn announce_floods(&self, core: &mut Core, vlans: impl Iterator<Item = Vlan>, is_new: bool) {
        if self.replay_local && is_new {
            return;
        }
        for v in vlans {
            let Some((ch, announcer)) = self.announcer(core) else { return };
            let n = EvpnNet::Imet { rd: self.rd, tag: v.tag, rtr: announcer.router };
            self.announce(core, ch, n, is_new.then(|| announcer.imet(v).into()));
        }
    }
    /// Such addresses are not local, even when the kernel has learned them from
    /// traffic. The address of the device itself is.
    fn is_behind_tunnel(&self, a: &Rta) -> bool {
        let is_tunnel =
            |nh: &Nexthop| nh.iface.as_ref().zip(self.device()).is_some_and(|(a, b)| Rc::ptr_eq(a, b));
        a.nh.iter().any(is_tunnel) && a.eattrs.get_int(EA_KBR_SOURCE, KBR_SRC_DYNAMIC) != KBR_SRC_LOCAL
    }
    fn take_address(&mut self, v: Vlan, mac: MacAddr) -> Address {
        self.addresses.remove(&Key::new(v.vid, mac)).map_or(Address::default(), Address::from)
    }
    /// A route of the ethernet table has changed.
    fn local_changed(&mut self, core: &mut Core, n: &NetAddr, new: Option<&Rte>, source: u32) {
        let NetAddr::Eth { mac, vid } = *n else { return };
        let Some(v) = self.vlans.by_vid(vid) else { return };
        let new = new.map(|r| Local { source, preference: r.attrs.pref, is_static: is_static(&r.attrs) });
        // Nothing else is known about the address in most cases.
        match (self.addresses.entry(Key::new(vid, mac)), new) {
            (Entry::Vacant(_), None) => return,
            (Entry::Vacant(e), Some(l)) => {
                e.insert(Stored::Local(l));
                return self.announce_local(core, v, mac, Some(l.first_mobility()));
            }
            (Entry::Occupied(e), None) if matches!(e.get(), Stored::Local(l) if l.source == source) => {
                e.remove();
                return self.announce_local(core, v, mac, None);
            }
            _ => {}
        }
        if let Some(a) = self.large_address(v, mac) {
            a.set_local(source, new);
            return self.postpone(core, v, mac, |c| c.is_local = true);
        }
        let mut a = self.take_address(v, mac);
        a.set_local(source, new);
        self.review(core, v, mac, a, &Changes { is_local: true, ..Changes::default() });
    }

    // Remote addresses

    fn receiver(&self) -> Option<Receiver<'_>> {
        let encap = self.encap()?;
        Some(Receiver { device: self.device()?, is_default: encap.is_default })
    }
    /// Convert a route which can be used.
    fn receive(
        &mut self,
        core: &Core,
        new: Option<&Rte>,
        convert: impl FnOnce(&Receiver<'_>, &Rta) -> Result<Rta, String>,
    ) -> Option<Rta> {
        // Routes of another instance in this router have no next hop.
        let r = new.filter(|r| r.attrs.dest != Rtd::Unreachable)?;
        match convert(&self.receiver()?, &r.attrs) {
            Ok(a) => Some(a),
            Err(msg) => {
                log_rl!(&mut self.limit, Err, "{}: {msg}", core.protos[self.id].name);
                None
            }
        }
    }
    /// Attributes of a remote address, interned and with the preference of the channel.
    fn receive_mac(&mut self, core: &mut Core, n: &NetAddr, new: Option<&Rte>, v: Vlan) -> Option<Rc<Rta>> {
        let from = &new?.attrs;
        if let Some((v1, from1, a)) = &self.recent.imported {
            if *v1 == v && Rc::ptr_eq(from, from1) {
                return Some(a.clone());
            }
        }
        let mut a = self.receive(core, new, |r, a| r.mac(n, a, v))?;
        a.pref = core.channels[self.eth?].preference;
        let a = core.rta_lookup(a.into());
        self.recent.imported = Some((v, from.clone(), a.clone()));
        Some(a)
    }
    /// A route of the EVPN table has changed.
    fn remote_changed(&mut self, core: &mut Core, n: &NetAddr, new: Option<&Rte>) {
        let NetAddr::Evpn(net) = n else { return };
        let Some(v) = self.vlans.by_tag(net.tag()) else { return };
        match **net {
            EvpnNet::Mac { rd, mac, ip, .. } => {
                let new = self.receive_mac(core, n, new, v).map(|attrs| Location { rd, ip, attrs });
                // This is the only route for the address in most cases.
                match (self.addresses.entry(Key::new(v.vid, mac)), new) {
                    (Entry::Vacant(_), None) => {}
                    (Entry::Vacant(e), Some(l)) => {
                        let attrs = l.attrs.clone();
                        e.insert(Stored::remote(l));
                        self.announce_location(core, v, mac, rd, Some(attrs));
                    }
                    (Entry::Occupied(mut e), new) if e.get().is_just(rd, ip) => {
                        let attrs = new.as_ref().map(|l| l.attrs.clone());
                        match new {
                            Some(l) => drop(e.insert(Stored::remote(l))),
                            None => drop(e.remove()),
                        }
                        self.announce_location(core, v, mac, rd, attrs);
                    }
                    (_, new) => {
                        if let Some(a) = self.large_address(v, mac) {
                            a.set_location(rd, ip, new);
                            return self.postpone(core, v, mac, |c| _ = c.remote.insert(rd));
                        }
                        let mut a = self.take_address(v, mac);
                        a.set_location(rd, ip, new);
                        let remote = BTreeSet::from([rd]);
                        self.review(core, v, mac, a, &Changes { remote, ..Changes::default() });
                    }
                }
            }
            EvpnNet::Imet { rd, tag, rtr } => {
                let a = self.receive(core, new, |r, a| r.imet(n, a, v));
                self.flood_changed(core, v, (tag, rd, rtr), a);
            }
            _ => {}
        }
    }
    /// Every router is a separate destination of flooded traffic.
    fn flood_changed(&mut self, core: &mut Core, v: Vlan, key: (u32, Rd, IpAddr), new: Option<Rta>) {
        let Some(eth) = self.eth else { return };
        let src = match (self.floods.get(&key), &new) {
            (Some(f), _) => f.src.clone(),
            (None, None) => return,
            (None, Some(_)) => {
                self.last_flood += 1;
                core.rt_get_source(self.id, self.last_flood)
            }
        };
        let preference = core.channels[eth].preference;
        let new = new.map(|a| Rc::new(Rta { pref: preference, ..a }));
        if new.is_some() {
            if self.replay_remote {
                self.floods.insert(key, Flood { src, pending: new });
                return;
            }
            self.floods.insert(key, Flood { src: src.clone(), pending: None });
        } else {
            self.floods.remove(&key);
        }
        core.rte_update_later(eth, flood_net(v), new.map(|a| Rte::new(a, &src)), src);
    }
    fn remote_attrs(a: &Address, rd: Rd) -> Option<Rc<Rta>> {
        a.best(rd).map(|attrs| match a.state.raised {
            Some(pref) => Rc::new(Rta { pref, ..(**attrs).clone() }),
            None => attrs.clone(),
        })
    }
    /// Announce the best route with a distinguisher.
    fn announce_remote(&self, core: &mut Core, v: Vlan, mac: MacAddr, a: &Address, rd: Rd) {
        self.announce_location(core, v, mac, rd, Self::remote_attrs(a, rd));
    }
    fn announce_location(&self, core: &mut Core, v: Vlan, mac: MacAddr, rd: Rd, new: Option<Rc<Rta>>) {
        let Some(eth) = self.eth else { return };
        if self.replay_remote && new.is_some() {
            return;
        }
        let src = core.rt_get_source(self.id, rd.0);
        let new = new.map(|a| Rte::new(a, &src));
        core.rte_update_later(eth, NetAddr::Eth { mac, vid: v.vid }, new, src);
    }

    /// The address, if it has more routes than usual.
    fn large_address(&mut self, v: Vlan, mac: MacAddr) -> Option<&mut Address> {
        self.addresses.get_mut(&Key::new(v.vid, mac))?.as_large()
    }
    /// Review an address with many routes together with following changes. All of its routes
    /// are read then, so a neighbor which announces one address with ever new IP addresses or
    /// distinguishers would keep the daemon busy otherwise.
    fn postpone(&mut self, core: &mut Core, v: Vlan, mac: MacAddr, note: impl FnOnce(&mut Changes)) {
        let key = Key::new(v.vid, mac);
        note(self.postponed.entry(key).or_default());
        if self.is_very_large(key) {
            if let Some(t) = self.review_timer.filter(|t| !core.timer_active(*t)) {
                core.timer_start(t, LARGE_DELAY);
            }
        } else if let Some(ev) = self.event {
            core.event_schedule(ev);
        }
    }
    fn is_very_large(&self, key: Key) -> bool {
        matches!(self.addresses.get(&key), Some(Stored::Other(a)) if a.locations.len() > LARGE)
    }
    /// Review addresses whose changes were postponed; the very large ones only when their time
    /// has come.
    fn review_postponed(&mut self, core: &mut Core, is_timer: bool) {
        let mut list = std::mem::take(&mut self.postponed);
        if !is_timer {
            self.postponed = list.extract_if(.., |key, _| self.is_very_large(*key)).collect();
        }
        for (key, changes) in list {
            if let Some(v) = self.vlans.by_vid(key.vid()) {
                let a = self.take_address(v, key.mac());
                self.review(core, v, key.mac(), a, &changes);
            }
        }
        self.finish_replays(core);
    }
    /// Decide where an address is and announce what has changed.
    fn review(&mut self, core: &mut Core, v: Vlan, mac: MacAddr, mut a: Address, changes: &Changes) {
        let (Some(eth), Some(t)) = (self.eth, &self.tunnel) else { return };
        let remote = a.remote();
        // Remote routes may be preferred by the configuration.
        let preference = core.channels[eth].preference;
        let local = a.local().filter(|l| remote.is_none() || l.preference >= preference);
        let limits = self.config().limits;
        let tracker = &mut a.state.tracker;
        let was_duplicate = tracker.duplicate.is_some();
        let owner = tracker.update(local.map(|l| l.is_static), remote, t.router, &limits, core.now());
        if tracker.duplicate.is_some() != was_duplicate {
            match was_duplicate {
                true => self.duplicates.remove(&(v.vid, mac)),
                false => self.duplicates.insert((v.vid, mac)),
            };
            self.report_duplicate(core, v, mac, &a);
        }
        let is_learned = a.local().is_some_and(|l| !l.is_static);
        let fixed = remote.filter(|r| is_learned && r.mobility.is_static);
        let was_intruder = std::mem::replace(&mut a.state.is_intruder, fixed.is_some());
        if let Some(r) = fixed.filter(|_| !was_intruder) {
            let (name, n) = (&core.protos[self.id].name, NetAddr::Eth { mac, vid: v.vid });
            let limit = &mut self.intruder_limit;
            log_rl!(limit, Warn, "{name}: Address {n} was learned here, but it is static at {}", r.router);
        }

        // The remote route has to be better also in the ethernet table, so the local
        // address is replaced by it in the bridge.
        let raised = local.filter(|_| owner == Holder::Remote).map(|l| l.preference.saturating_add(1));
        let mut list = if raised != a.state.raised { a.distinguishers() } else { vec![] };
        // The list is sorted.
        let is_new = |rd: &&Rd| list.binary_search(rd).is_err();
        let more: Vec<Rd> = changes.remote.iter().filter(is_new).copied().collect();
        list.extend(more);
        a.state.raised = raised;
        for rd in list {
            self.announce_remote(core, v, mac, &a, rd);
        }
        let announced = match owner {
            Holder::Local(m) => Some(m),
            _ => None,
        };
        if announced != a.state.announced || changes.is_local && announced.is_some() {
            self.announce_local(core, v, mac, announced);
        }
        a.state.announced = announced;
        if !a.is_unused() {
            self.addresses.insert(Key::new(v.vid, mac), a.into());
        }
    }

    // Duplicate addresses

    fn report_duplicate(&self, core: &mut Core, v: Vlan, mac: MacAddr, a: &Address) {
        let name = &core.protos[self.id].name;
        let n = NetAddr::Eth { mac, vid: v.vid };
        if a.state.tracker.duplicate.is_none() {
            log_info!("{name}: Address {n} is not duplicate any more");
            return;
        }
        let limits = self.config().limits;
        let router = a.remote().map_or(IpAddr::NONE, |r| r.router);
        let (moves, time) = (limits.moves, limits.time.to_s());
        log_warn!(
            "{name}: Duplicate address {n}, moved {moves} times in {time} s between {router} and this router"
        );
        if let (false, Some(t)) = (limits.hold.is_zero(), self.timer) {
            if !core.timer_active(t) {
                core.timer_start(t, limits.hold);
            }
        }
    }
    /// Try again with addresses whose hold time is over.
    fn review_duplicates(&mut self, core: &mut Core) {
        for (vid, mac) in self.duplicates.clone() {
            if let Some(v) = self.vlans.by_vid(vid) {
                let a = self.take_address(v, mac);
                self.review(core, v, mac, a, &Changes::default());
            }
        }
        let (hold, now) = (self.config().limits.hold, core.now());
        let since = |(vid, mac): &(u16, MacAddr)| self.addresses.get(&Key::new(*vid, *mac))?.duplicate();
        let next = self.duplicates.iter().filter_map(since).min();
        if let (false, Some(since), Some(t)) = (hold.is_zero(), next, self.timer) {
            core.timer_start(t, (since + hold - now).max(Btime(0)));
        }
    }

    // Reconfiguration

    /// A feed can change several MAC/IP routes for one ethernet route.
    /// Local MACs also share a limit with locally generated IMET routes.
    /// Withdraw immediately, but admit the final destinations together.
    fn begin_replays(&mut self, core: &mut Core) {
        let (Some(eth), Some(evpn)) = (self.eth, self.evpn) else { return };
        let pairs = [(eth, evpn, &mut self.replay_local), (evpn, eth, &mut self.replay_remote)];
        for (from, to, pending) in pairs {
            let c = &core.channels[from];
            if !*pending
                && c.refeeding
                && c.export_state == ExportState::Feeding
                && core.recheck_imports_first(to, [])
            {
                *pending = true;
                core.channel_set_import_pending(to, true);
            }
        }
    }

    fn finish_replays(&mut self, core: &mut Core) {
        let (Some(eth), Some(evpn)) = (self.eth, self.evpn) else { return };
        // A mobility review can still change either side of an address.
        let busy = |ch| core.channels[ch].export_state == ExportState::Feeding;
        if !self.postponed.is_empty() || busy(eth) || busy(evpn) {
            return;
        }
        if std::mem::take(&mut self.replay_local) {
            self.replay(core, evpn);
        }
        if std::mem::take(&mut self.replay_remote) {
            self.replay(core, eth);
        }
    }

    /// Build the batch only once the feed has settled. Repeated feeds
    /// before a mobility review neither queue nor publish interim routes.
    fn replay(&mut self, core: &mut Core, ch: ChannelId) {
        enum Output {
            Local(Vlan, Mobility),
            Converted(Rc<Rta>),
        }
        let mut routes = Vec::new();
        if Some(ch) == self.evpn {
            for (key, a) in &self.addresses {
                let m = match a {
                    Stored::Local(l) => Some(l.first_mobility()),
                    Stored::Other(a) => a.state.announced,
                    Stored::Remote { .. } => None,
                };
                let (Some(m), Some(v)) = (m, self.vlans.by_vid(key.vid())) else { continue };
                let n = EvpnNet::Mac { rd: self.rd, tag: v.tag, mac: key.mac(), ip: None };
                routes.push(Some((NetAddr::Evpn(Rc::new(n)), 0, Output::Local(v, m))));
            }
            if let Some((_, announcer)) = self.announcer(core) {
                for v in self.vlans.iter() {
                    let n = EvpnNet::Imet { rd: self.rd, tag: v.tag, rtr: announcer.router };
                    let a = Output::Converted(announcer.imet(v).into());
                    routes.push(Some((NetAddr::Evpn(Rc::new(n)), 0, a)));
                }
            }
        } else {
            for (key, a) in &self.addresses {
                let mut add = |rd: Rd, attrs| {
                    let n = NetAddr::Eth { mac: key.mac(), vid: key.vid() };
                    routes.push(Some((n, rd.0, Output::Converted(attrs))));
                };
                match a {
                    Stored::Local(_) => {}
                    Stored::Remote { rd, attrs, .. } => add(*rd, attrs.clone()),
                    Stored::Other(a) => {
                        for rd in a.distinguishers() {
                            if let Some(attrs) = Self::remote_attrs(a, rd) {
                                add(rd, attrs);
                            }
                        }
                    }
                }
            }
            for ((tag, ..), f) in &mut self.floods {
                if let (Some(v), Some(a)) = (self.vlans.by_tag(*tag), f.pending.take()) {
                    routes.push(Some((flood_net(v), f.src.private_id, Output::Converted(a))));
                }
            }
        }
        let mut order: Vec<_> = (0..routes.len()).collect();
        core.order_imports(ch, &mut order, |i| routes[*i].as_ref().map(|(net, id, _)| (net, *id)));
        for i in order {
            let (net, id, route) = routes[i].take().unwrap();
            let attrs = match route {
                Output::Local(v, m) => self.mac_attrs(core, v, m),
                Output::Converted(a) => Some(a),
            };
            let src = core.rt_get_source(self.id, id);
            core.rte_update_later(ch, net, attrs.map(|a| Rte::new(a, &src)), src);
        }
        core.channel_set_import_pending(ch, false);
    }

    /// Can the instance go on without a restart?
    fn is_same_tunnel(&self, old: &EvpnConfig, new: &EvpnConfig) -> bool {
        let number = |v: Option<u32>| v.unwrap_or(0);
        let root = self.tunnel.as_ref().and_then(|t| t.root);
        let router = self.tunnel.as_ref().map(|t| t.router);
        let is_same_encap =
            |a: &Encap, b: &Encap| a.device == b.device && (a.router == b.router || Some(b.router) == router);
        old.rd == new.rd
            && (old.vni == new.vni || new.vni.is_some() && new.vni == root.map(|r| r.vni))
            && number(old.vid) == number(new.vid)
            && number(old.tag) == number(new.tag)
            && old.encaps.iter().zip(&new.encaps).all(|(a, b)| is_same_encap(a, b))
    }
    /// Tell the EVPN table which routes are imported. They are exported to us again.
    fn want_targets(&self, core: &mut Core) {
        if let Some(ch) = self.evpn {
            core.channel_want_targets(ch, Targets::wanted(self.import_target.as_ref()));
        }
    }
    fn refeed(&self, core: &mut Core, ch: Option<ChannelId>) {
        if let (Some(ch), true) = (ch, self.tunnel.is_some()) {
            core.channel_request_feeding(ch);
        }
    }
    /// Apply new options, which were already stored.
    fn apply(&mut self, core: &mut Core, old: &EvpnConfig) -> bool {
        let new = self.cf.clone();
        let new = new.spec::<EvpnConfig>();
        let (mut local, mut remote) = (false, false);
        let mut added = None;
        self.recent = Recent::default();
        if old.import_target != new.import_target {
            trace!(core, self.id, D_EVENTS, "Import target changed");
            self.import_target = new.import_target.clone();
        }
        if old.export_target != new.export_target {
            trace!(core, self.id, D_EVENTS, "Export target changed");
            self.export_targets = new.export_target.as_ref().map_or(vec![], Targets::exported);
            local = true;
        }
        let is_default = |c: &EvpnConfig| c.encaps.first().is_some_and(|e| e.is_default);
        remote |= is_default(old) != is_default(new);

        if let Some(t) = &self.tunnel {
            let tunnel = self.validate().ok().filter(|n| n.is_same_device(t));
            let Some(tunnel) = tunnel else { return false };
            let vlans = VlanMap::new(new, tunnel.root);
            self.tunnel = Some(tunnel);
            added = self.change_vlans(core, vlans);
            if added.is_some() {
                (local, remote) = (true, true);
            }
        }
        if old.import_target != new.import_target {
            self.want_targets(core);
            remote = false;
        }
        for (is_changed, ch) in [(local, self.eth), (remote, self.evpn)] {
            if is_changed {
                self.refeed(core, ch);
            }
        }
        self.begin_replays(core);
        if old.export_target != new.export_target {
            self.announce_floods(core, self.vlans.iter(), true);
        } else if let Some(added) = added {
            self.announce_floods(core, added.into_iter(), true);
        }
        if old.limits != new.limits {
            self.review_duplicates(core);
        }
        true
    }
}

fn iface_attr(i: &Iface, id: EaCode) -> Option<u32> {
    Some(i.attrs.borrow().as_ref()?.eattrs.find(id)?.val.int())
}
fn no_untagged(bridge: &Iface) -> String {
    format!("Bridge {} has no VLAN for untagged traffic", bridge.name)
}
fn flood_net(v: Vlan) -> NetAddr {
    NetAddr::Eth { mac: MacAddr::default(), vid: v.vid }
}
/// Was an address configured? Such one does not move.
fn is_static(a: &Rta) -> bool {
    match a.eattrs.find(EA_KBR_SOURCE) {
        Some(e) => matches!(e.val.int(), KBR_SRC_LOCAL | KBR_SRC_STATIC),
        None => a.source == Rts::Static,
    }
}

impl Proto for Evpn {
    bird_core::proto_common!();

    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {
        self.config().encaps.iter().filter_map(|e| e.device.as_ref()).for_each(visit);
    }

    /// Wait for the tunnel device (`evpn_start`).
    fn start(&mut self, core: &mut Core) -> PState {
        self.rd = core.proto_rd(&self.cf);
        if self.rd.is_zero() {
            log_err!("{}: No free route distinguisher", core.protos[self.id].name);
            return PState::Down;
        }
        self.import_target = self.config().import_target.clone();
        self.export_targets = self.config().export_target.as_ref().map_or(vec![], Targets::exported);
        self.want_targets(core);
        self.failure = None;
        PState::Start
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.end(core);
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        if !self.is_same_tunnel(self.config(), new.spec()) {
            return false;
        }
        let id = self.id;
        let (mut eth, mut evpn) = (self.eth, self.evpn);
        let is_done = core.proto_configure_channel(self, id, &mut eth, new.channel(NetType::Eth))
            && core.proto_configure_channel(self, id, &mut evpn, new.channel(NetType::Evpn))
            && core.proto_configure_channels(self, id, new);
        if !is_done {
            return false;
        }
        (self.eth, self.evpn) = (eth, evpn);
        let old = std::mem::replace(&mut self.cf, new.clone());
        if !self.apply(core, old.spec()) {
            return false;
        }
        if self.tunnel.is_none() {
            // The cause of the last failure may be gone.
            core.defer_proto(id, |p, core| {
                if let Some(p) = p.as_any_mut().downcast_mut::<Evpn>() {
                    p.try_start(core);
                }
            });
        }
        true
    }

    /// `evpn_if_notify`
    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        let is_tunnel = self.device().is_some_and(|d| Rc::ptr_eq(d, i));
        let is_bridge = |b: &Rc<Iface>| Rc::ptr_eq(b, i);
        if let Some(t) = &self.tunnel {
            if !is_tunnel && !is_bridge(&t.bridge) {
                return;
            }
            let is_same = |n: Tunnel| n.is_same_device(t) && n.root == t.root;
            let is_gone = is_tunnel && change.contains(IfChange::DOWN);
            if is_gone || !self.validate().is_ok_and(is_same) {
                self.end(core);
                core.proto_notify_state(self.id, PState::Down);
            }
        } else if is_tunnel && change.contains(IfChange::DOWN) {
            self.failure = None;
        } else if change.intersects(IfChange::UP | IfChange::ATTRS) {
            let is_master = self.device().is_some_and(|d| d.master.borrow().as_ref().is_some_and(is_bridge));
            if is_tunnel || is_master {
                self.try_start(core);
            }
        }
    }

    /// `evpn_preexport`
    fn is_unwanted(&self, _: ChannelId, n: &NetAddr, r: &Rte) -> bool {
        // Flooding and multicast do not have routes for single addresses.
        let is_single = |mac: &MacAddr| !mac.is_zero() && mac.is_unicast();
        let is_accepted = match n {
            NetAddr::Eth { mac, vid } => {
                is_single(mac) && self.vlans.by_vid(*vid).is_some() && !self.is_behind_tunnel(&r.attrs)
            }
            NetAddr::Evpn(net) => {
                let is_known = match &**net {
                    EvpnNet::Mac { mac, .. } => is_single(mac),
                    EvpnNet::Imet { .. } => true,
                    _ => false,
                };
                is_known
                    && self.import_target.as_ref().is_some_and(|t| t.matches(communities(&r.attrs)))
                    && self.vlans.by_tag(net.tag()).is_some()
                    // Packets can be sent with a VNI only.
                    && !is_srv6_service(&r.attrs.eattrs)
            }
            _ => false,
        };
        // Avoid local loops automatically.
        !is_accepted || [self.eth, self.evpn].iter().flatten().any(|ch| r.sender == *ch)
    }
    fn preexport(&mut self, _: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> PreExport {
        if self.is_unwanted(ch, n, r) {
            PreExport::Reject
        } else {
            PreExport::Process
        }
    }
    fn prefetch(&self, _: ChannelId, routes: &mut dyn Iterator<Item = (&NetAddr, &Rte)>) {
        /// Smaller tables are in the cache anyway.
        const MIN: usize = 4096;
        if self.addresses.len() < MIN {
            return;
        }
        // The processor does several searches at the same time.
        for (n, _) in routes {
            let key = match n {
                NetAddr::Eth { mac, vid } => Some(Key::new(*vid, *mac)),
                NetAddr::Evpn(net) => match (&**net, self.vlans.by_tag(net.tag())) {
                    (EvpnNet::Mac { mac, .. }, Some(v)) => Some(Key::new(v.vid, *mac)),
                    _ => None,
                },
                _ => None,
            };
            std::hint::black_box(key.is_some_and(|k| self.addresses.contains_key(&k)));
        }
    }
    fn rt_notify(
        &mut self,
        core: &mut Core,
        _: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        match n {
            NetAddr::Eth { .. } => {
                let Some(source) = new.or(old).map(|r| r.src.global_id) else { return };
                self.local_changed(core, n, new, source)
            }
            _ => self.remote_changed(core, n, new),
        }
    }
    /// Routes imported by a channel are exported by the opposite one. They come
    /// again after changes of the configuration, which are not flaps.
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, _initial: bool) {
        self.begin_replays(core);
        let other = if Some(ch) == self.eth { self.evpn } else { self.eth };
        if let Some(other) = other {
            core.damping_refresh(other);
        }
    }
    fn feed_end(&mut self, core: &mut Core, _: ChannelId) {
        self.finish_replays(core);
    }
    /// `evpn_reload_routes`
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        if Some(ch) == self.evpn {
            core.damping_refresh(ch);
            self.refeed(core, self.eth);
            self.begin_replays(core);
            self.announce_floods(core, self.vlans.iter(), true);
        } else if Some(ch) == self.eth {
            self.refeed(core, self.evpn);
            self.begin_replays(core);
        }
    }

    fn show_proto_info(&self, core: &Core, cli: &CliRef) {
        let c = self.config();
        if c.rd == RdOption::Auto && !self.rd.is_zero() {
            cli_msg!(cli, -1006, "  Route distinguisher: {}", self.rd);
        }
        if let Some(t) = &self.tunnel {
            if let (None, Some(root)) = (c.vni, t.root) {
                cli_msg!(cli, -1006, "  VNI: {}", root.vni);
            }
            if self.encap().is_some_and(|e| e.router.is_zero()) {
                cli_msg!(cli, -1006, "  Router address: {}", t.router);
            }
        }
        if !self.duplicates.is_empty() {
            cli_msg!(cli, -1006, "  Duplicate addresses: {}", self.duplicates.len());
        }
        core.show_channels(cli, self.id);
    }
}
