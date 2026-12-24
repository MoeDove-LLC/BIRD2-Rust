//! Protocol `device`: interfaces and their addresses (`kif_*`).

use bird_core::conf::{SymClass, SymRef};
use bird_core::krt::{EventKinds, KernelNotice};
use bird_core::prelude::*;
use bird_core::sys::netlink::link::{dump_addrs, dump_links};
use bird_core::sys::netlink::{Address, Event, Link, LinkKind};

/// Class to be registered in the core.
pub static DEVICE: ProtoClass = ProtoClass {
    name: "Device",
    template: "device",
    id: ProtoClassId::Device,
    preference: 0,
    channel_mask: &[],
    start_keywords: &["device"],
    keywords: &["device", "scan", "time", "interface", "preferred"],
    attrs: &[],
    parse_start,
    parse_item,
    postconfig: |_, _| Ok(()),
    init: |core, id, cf| {
        // No hooks for routes and interfaces.
        core.protos[id].wants = Wants::empty();
        Box::new(Device { id, cf: cf.clone(), timer: None, last_scan: Btime(0) })
    },
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};

/// `struct kif_config`
#[derive(Clone, Debug)]
struct DeviceConfig {
    ifaces: Vec<Rc<PreferredAddrs>>,
    /// Zero means to scan on startup only.
    scan_time: Btime,
}

/// `kif_init_config`
fn parse_start(p: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    // Applies to templates too, and there is no way to use a template then.
    let is_device = |s: &SymRef| match &*s.class.borrow() {
        SymClass::Proto(Some(c)) | SymClass::Template(Some(c)) => c.class.id == ProtoClassId::Device,
        _ => false,
    };
    if p.scope.order.borrow().iter().any(is_device) {
        return p.err("Kernel device protocol already defined");
    }
    cf.spec = Box::new(DeviceConfig { ifaces: vec![], scan_time: Btime::secs(60) });
    Ok(())
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<DeviceConfig>();
    if p.eat_kws(&["scan", "time"])? {
        c.scan_time = Btime::secs(p.expr()?.into());
    } else if p.eat_kw("interface")? {
        let mut i = PreferredAddrs { patt: p.iface_patt(false)?, ..Default::default() };
        p.opt_block(|p| {
            p.expect_kw("preferred")?;
            let a = p.ipa()?;
            if a.is_ip4() {
                i.ip4 = a;
            } else if !a.is_link_local() {
                i.ip6 = a;
            } else {
                i.ll6 = a;
            }
            Ok(())
        })?;
        c.ifaces.push(Rc::new(i));
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Interfaces are not scanned again when it was done within this time.
const FRESH: Btime = Btime::secs(2);
/// Delay of a scan after lost notifications.
const RESCAN_DELAY: Btime = Btime::secs(1);

struct Device {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    timer: Option<TimerId>,
    last_scan: Btime,
}

/// Scan interfaces before a scan of routes unless it was done just now
/// (`kif_force_scan`). Returns whether it was done, consequences are waiting in
/// the queue of the core then.
pub(crate) fn force_scan(core: &mut Core) -> bool {
    let device = core.proto_order.iter().copied().find(|p| {
        let slot = &core.protos[*p];
        slot.class.id == ProtoClassId::Device && slot.state == PState::Up
    });
    let scan = |d: &mut Device, core: &mut Core| {
        let old = d.last_scan + FRESH < core.now();
        if old {
            d.scan(core);
            d.restart_timer(core);
        }
        old
    };
    device.and_then(|d| core.with_proto(d, scan)).unwrap_or(false)
}

impl Device {
    fn config(&self) -> &DeviceConfig {
        self.cf.spec()
    }
    fn restart_timer(&self, core: &mut Core) {
        let period = self.config().scan_time;
        if let Some(t) = self.timer {
            core.timer_set_recurrent(t, period);
            if period.is_zero() {
                core.timer_stop(t);
            } else {
                core.timer_start(t, period);
            }
        }
    }
    fn rescan_soon(&self, core: &mut Core) {
        if let Some(t) = self.timer {
            let when = core.now() + RESCAN_DELAY;
            core.timer_set_min(t, when);
        }
    }

    /// `kif_do_scan`
    fn scan(&mut self, core: &mut Core) {
        trace!(core, self.id, D_EVENTS, "Scanning interfaces");
        self.last_scan = core.now();
        let mut links = vec![];
        let mut complete = true;
        for req in [dump_links(), dump_addrs(true), dump_addrs(false)] {
            match core.krt_dump_all(&req) {
                Ok((list, all)) => {
                    links.extend(list);
                    complete &= all;
                }
                // Interfaces have not disappeared just because of that.
                Err(_) => return self.rescan_soon(core),
            }
        }
        if complete {
            core.if_start_update();
        }
        let mut updated = vec![];
        for e in &links {
            updated.extend(update(core, e));
        }
        if complete {
            core.if_end_update();
        } else {
            updated.iter().for_each(|i| core.if_end_partial_update(i));
            self.rescan_soon(core);
        }
    }
}

/// Apply information from the kernel and return the interface it belongs to.
fn update(core: &mut Core, e: &Event) -> Option<Rc<Iface>> {
    match e {
        Event::Link { new, link } => update_link(core, *new, link),
        Event::Addr { new, addr } => update_addr(core, *new, addr),
        _ => None,
    }
}

/// `nl_parse_link`
fn update_link(core: &mut Core, new: bool, l: &Link) -> Option<Rc<Iface>> {
    let known = core.if_find_by_index(l.index);
    if !new {
        core.if_delete(&known?);
        return None;
    }
    if let Some(i) = known.filter(|i| i.name != l.name) {
        // Renamed, which is handled as another interface.
        core.if_delete(&i);
    }
    Some(core.if_update(IfaceUpdate {
        name: l.name.clone(),
        index: l.index,
        flags: link_flags(l),
        mtu: l.mtu,
        master_index: l.master,
        lladdr: l.mac.unwrap_or_default(),
        attrs: link_attrs(&l.kind),
    }))
}

fn link_flags(l: &Link) -> IfFlags {
    let has = |f: libc::c_int| l.flags & f as u32 != 0;
    let mut f = if has(libc::IFF_LOOPBACK) {
        IfFlags::MULTIACCESS | IfFlags::LOOPBACK | IfFlags::IGNORE
    } else if has(libc::IFF_POINTOPOINT) {
        IfFlags::MULTICAST
    } else if has(libc::IFF_BROADCAST) {
        IfFlags::MULTIACCESS | IfFlags::BROADCAST | IfFlags::MULTICAST
    } else {
        IfFlags::MULTIACCESS
    };
    f.set(IfFlags::MULTICAST, f.contains(IfFlags::MULTICAST) || has(libc::IFF_MULTICAST));
    f.set(IfFlags::ADMIN_UP, has(libc::IFF_UP));
    f.set(IfFlags::LINK_UP, has(libc::IFF_LOWER_UP));
    f.set(IfFlags::VRF, l.kind == LinkKind::Vrf);
    f
}

/// Attributes for protocols `bridge` and `evpn`.
fn link_attrs(kind: &LinkKind) -> Option<Rta> {
    let mut a = Rta::new(Rts::None, Scope::Host, Rtd::None);
    let mut int = |id, v: u32| a.eattrs.set_int(id, 0, EaType::Int, v);
    match kind {
        LinkKind::Bridge { vlan_filtering, default_pvid } => {
            int(EA_IFACE_TYPE, IF_TYPE_BRIDGE);
            if let Some(v) = default_pvid {
                int(EA_IFACE_BRIDGE_PVID, u32::from(*v));
            }
            if let Some(v) = vlan_filtering {
                int(EA_IFACE_BRIDGE_VLAN_FILTERING, *v as u32);
            }
        }
        LinkKind::Vxlan(v) => {
            int(EA_IFACE_TYPE, IF_TYPE_VXLAN);
            if let Some(id) = v.id {
                int(EA_IFACE_VXLAN_ID, id);
            }
            if let Some(l) = v.learning {
                int(EA_IFACE_VXLAN_LEARNING, l as u32);
            }
            if let Some(ip) = v.local {
                a.eattrs.set_data(EA_IFACE_VXLAN_IP_ADDR, 0, EaType::IpAddress, &ip.octets());
            }
        }
        LinkKind::Other | LinkKind::Vrf => return None,
    }
    Some(a)
}

/// `nl_parse_addr`
fn update_addr(core: &mut Core, new: bool, a: &Address) -> Option<Rc<Iface>> {
    // IFA_LOCAL can be unset for IPv6.
    if a.v4 && a.local.is_none() {
        log_err!("KIF: Malformed message received (missing IFA_LOCAL)");
        return None;
    }
    let Some(address) = a.address else {
        log_err!("KIF: Malformed message received (missing IFA_ADDRESS)");
        return None;
    };
    let Some(i) = core.if_find_by_index(a.index) else {
        log_err!("KIF: Received address message for unknown interface {}", a.index);
        return None;
    };
    // Not usable yet.
    if !a.v4 && a.flags & libc::IFA_F_TENTATIVE != 0 {
        return None;
    }
    match iface_addr(&i, a, a.local.unwrap_or(address), address) {
        Ok(ifa) if new => {
            core.ifa_update(&i, ifa);
        }
        Ok(ifa) => core.ifa_delete(&i, &ifa.prefix, ifa.ip),
        Err(msg) => {
            log_err!("KIF: {msg}");
            return None;
        }
    }
    Some(i)
}

/// Prefix, opposite and broadcast address of an interface address.
fn iface_addr(i: &Iface, a: &Address, ip: IpAddr, address: IpAddr) -> Result<IfaUpdate, String> {
    let max = address.max_pxlen();
    if a.prefix_len > max {
        return Err(format!("Invalid prefix length for interface {}: {}", i.name, a.prefix_len));
    }
    let Some((_, scope)) = ip.classify() else {
        return Err(format!("Invalid interface address {ip} for {}", i.name));
    };
    let mut ifa = IfaUpdate {
        prefix: NetAddr::from_ipa(ip, a.prefix_len),
        ip,
        brd: IpAddr::NONE,
        opposite: IpAddr::NONE,
        scope,
        flags: IfFlags::empty(),
    };
    ifa.flags.set(IfFlags::IA_SECONDARY, a.flags & libc::IFA_F_SECONDARY != 0);
    if a.prefix_len == max {
        // It is either a host address or a peer address.
        ifa.prefix = NetAddr::from_ipa(address, max);
        ifa.brd = address;
        if ip == address {
            ifa.flags |= IfFlags::IA_HOST;
        } else {
            ifa.flags |= IfFlags::IA_PEER;
            ifa.opposite = address;
        }
        return Ok(ifa);
    }
    ifa.prefix.normalize();
    if a.prefix_len == max - 1 {
        ifa.opposite = ip.opposite_m1();
    } else if a.v4 && a.prefix_len == max - 2 {
        ifa.opposite = ip.opposite_m2();
    }
    if a.v4 && i.has(IfFlags::BROADCAST) {
        let computed = || ip.to_ip4().or(Ip4::mkmask(a.prefix_len).not()).into();
        // There is none for /31.
        ifa.brd = a.broadcast.or_else(|| (a.prefix_len < max - 1).then(computed)).unwrap_or(IpAddr::NONE);
    }
    Ok(ifa)
}

impl Proto for Device {
    proto_common!();

    /// `kif_start`
    fn start(&mut self, core: &mut Core) -> PState {
        core.krt_open();
        let id = self.id;
        let watch = move |core: &mut Core, n: &KernelNotice| match n {
            KernelNotice::Event(e) => {
                if let Some(i) = update(core, e) {
                    core.if_end_partial_update(&i);
                }
            }
            KernelNotice::Overrun => {
                core.with_proto::<Device, _>(id, |p, core| p.rescan_soon(core));
            }
        };
        core.krt_watch(id, EventKinds::LINK | EventKinds::ADDR, Rc::new(watch));
        core.if_set_preferred(Rc::new(self.config().ifaces.clone()));

        let scan = proto_hook(id, |p: &mut Device, core| p.scan(core));
        self.timer = Some(core.timer_new(Owner::Proto(id), self.config().scan_time, Btime(0), scan));
        self.restart_timer(core);
        self.scan(core);
        PState::Up
    }

    /// `kif_shutdown`. Interfaces stay as they are.
    fn shutdown(&mut self, core: &mut Core) -> PState {
        if let Some(t) = self.timer.take() {
            core.timer_free(t);
        }
        core.krt_unwatch(self.id);
        PState::Down
    }

    /// `kif_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let old = std::mem::replace(&mut self.cf, new.clone());
        let (o, n) = (old.spec::<DeviceConfig>(), new.spec::<DeviceConfig>());
        if o.ifaces != n.ifaces {
            core.if_set_preferred(Rc::new(n.ifaces.clone()));
        }
        if o.scan_time != n.scan_time {
            self.restart_timer(core);
            self.scan(core);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        IpAddr::parse(s).unwrap()
    }
    fn eth(core: &mut Core, flags: libc::c_int) -> Rc<Iface> {
        let link = Link {
            index: 5,
            name: "eth0".into(),
            flags: flags as u32,
            mtu: 1500,
            master: 0,
            mac: None,
            kind: LinkKind::Other,
        };
        update_link(core, true, &link).unwrap()
    }
    /// Prefix, opposite and broadcast address and flags.
    fn addr(i: &Iface, local: &str, len: u8, peer: Option<&str>, brd: Option<&str>) -> String {
        let local = ip(local);
        let address = peer.map_or(local, ip);
        let a = Address {
            index: 5,
            v4: local.is_ip4(),
            prefix_len: len,
            flags: 0,
            address: Some(address),
            local: Some(local),
            broadcast: brd.map(ip),
        };
        match iface_addr(i, &a, local, address) {
            Ok(a) => {
                let kind = a.flags & (IfFlags::IA_HOST | IfFlags::IA_PEER);
                let show = |a: IpAddr| if a.is_zero() { "-".to_string() } else { a.to_string() };
                format!(
                    "{} {} {} {:?} {:?}",
                    a.prefix,
                    show(a.opposite),
                    show(a.brd),
                    a.scope,
                    kind.bits() >> 18
                )
            }
            Err(e) => e,
        }
    }

    #[test]
    fn addresses() {
        let core = &mut Core::new(vec![]);
        let i = eth(core, libc::IFF_BROADCAST | libc::IFF_UP);
        assert_eq!(addr(&i, "10.0.0.5", 24, None, None), "10.0.0.0/24 - 10.0.0.255 Site 0");
        assert_eq!(addr(&i, "10.0.0.5", 24, None, Some("10.0.0.0")), "10.0.0.0/24 - 10.0.0.0 Site 0");
        assert_eq!(addr(&i, "10.0.0.5", 30, None, None), "10.0.0.4/30 10.0.0.6 10.0.0.7 Site 0");
        assert_eq!(addr(&i, "10.0.0.5", 31, None, None), "10.0.0.4/31 10.0.0.4 - Site 0");
        assert_eq!(addr(&i, "10.0.0.5", 32, None, None), "10.0.0.5/32 - 10.0.0.5 Site 2");
        assert_eq!(addr(&i, "10.0.0.5", 32, Some("10.0.9.9"), None), "10.0.9.9/32 10.0.9.9 10.0.9.9 Site 1");
        assert_eq!(addr(&i, "2001:db8::5", 64, None, None), "2001:db8::/64 - - Universe 0");
        assert_eq!(addr(&i, "2001:db8::5", 126, None, None), "2001:db8::4/126 - - Universe 0");
        assert_eq!(addr(&i, "2001:db8::5", 127, None, None), "2001:db8::4/127 2001:db8::4 - Universe 0");
        assert_eq!(addr(&i, "fe80::5", 64, None, None), "fe80::/64 - - Link 0");
        assert_eq!(
            addr(&i, "2001:db8::5", 128, Some("2001:db8::9"), None),
            "2001:db8::9/128 2001:db8::9 2001:db8::9 Universe 1"
        );
        assert_eq!(addr(&i, "10.0.0.5", 33, None, None), "Invalid prefix length for interface eth0: 33");
        assert_eq!(addr(&i, "0.0.0.0", 8, None, None), "Invalid interface address 0.0.0.0 for eth0");

        let i = eth(&mut Core::new(vec![]), libc::IFF_UP);
        assert_eq!(addr(&i, "10.0.0.5", 24, None, None), "10.0.0.0/24 - - Site 0");
    }

    #[test]
    fn flags_of_interfaces() {
        let flags = |f| {
            eth(&mut Core::new(vec![]), f).flags.get()
                - IfFlags::JUST_CREATED
                - IfFlags::TMP_DOWN
                - IfFlags::UPDATED
        };
        use IfFlags as F;
        let up = libc::IFF_UP | libc::IFF_LOWER_UP;
        assert_eq!(
            flags(up | libc::IFF_LOOPBACK),
            F::MULTIACCESS | F::LOOPBACK | F::IGNORE | F::ADMIN_UP | F::LINK_UP
        );
        assert_eq!(flags(libc::IFF_UP | libc::IFF_POINTOPOINT), F::MULTICAST | F::ADMIN_UP);
        assert_eq!(flags(libc::IFF_BROADCAST), F::MULTIACCESS | F::BROADCAST | F::MULTICAST);
        assert_eq!(flags(0), F::MULTIACCESS);
        assert_eq!(flags(libc::IFF_MULTICAST), F::MULTIACCESS | F::MULTICAST);
    }

    #[test]
    fn renamed_interface_is_a_new_one() {
        let core = &mut Core::new(vec![]);
        let old = eth(core, libc::IFF_UP);
        let mut link = Link {
            index: 5,
            name: "lan".into(),
            flags: 1,
            mtu: 1500,
            master: 0,
            mac: None,
            kind: LinkKind::Vrf,
        };
        let new = update_link(core, true, &link).unwrap();
        assert!(old.has(IfFlags::SHUTDOWN) && !Rc::ptr_eq(&old, &new) && new.has(IfFlags::VRF));
        assert!(Rc::ptr_eq(&core.if_find_by_index(5).unwrap(), &new));
        assert!(update_link(core, false, &link).is_none() && new.has(IfFlags::SHUTDOWN));
        // Unknown interface.
        link.index = 77;
        assert!(update_link(core, false, &link).is_none());
    }
}
