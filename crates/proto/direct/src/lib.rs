//! Protocol `direct`: device routes for networks connected to interfaces
//! (`nest/rt-dev.c`).

use bird_core::prelude::*;
use std::collections::{BTreeMap, HashMap};

/// Class to be registered in the core.
pub static DIRECT: ProtoClass = ProtoClass {
    name: "Direct",
    template: "direct",
    id: ProtoClassId::Direct,
    preference: DEF_PREF_DIRECT,
    channel_mask: &[NetType::Ip4, NetType::Ip6, NetType::Ip6Sadr],
    start_keywords: &["direct"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(DirectConfig::default());
        Ok(())
    },
    parse_item,
    postconfig,
    init: |core, pid, cf| Box::new(Direct::new(core, pid, cf)),
    rte: RteHooks::EMPTY,
    commands: &[],
    parse_global: None,
    with_copy: None,
};

#[derive(Clone, Debug)]
struct DirectConfig {
    /// No patterns match everything.
    ifaces: Vec<Rc<IfacePatt>>,
    check_link: bool,
    host_routes: bool,
    prefix_routes: bool,
}

impl Default for DirectConfig {
    fn default() -> Self {
        // RFC 1812 5.3.12.3. The original does not check the link by default.
        DirectConfig { ifaces: vec![], check_link: true, host_routes: false, prefix_routes: true }
    }
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<DirectConfig>();
    if p.eat_kw("interface")? {
        c.ifaces.push(Rc::new(p.iface_patt(true)?));
    } else if p.eat_kws(&["check", "link"])? {
        c.check_link = p.bool()?;
    } else if p.eat_kw("host")? {
        c.host_routes = p.bool()?;
    } else if p.eat_kw("prefix")? {
        c.prefix_routes = p.bool()?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.channel(NetType::Ip6).is_some() && cf.channel(NetType::Ip6Sadr).is_some() {
        return p.err("Both ipv6 and ipv6-sadr channels");
    }
    Ok(())
}

fn channel4(cf: &ProtoConfig) -> Option<&Rc<ChannelConfig>> {
    cf.channel(NetType::Ip4)
}
fn channel6(cf: &ProtoConfig) -> Option<&Rc<ChannelConfig>> {
    cf.channel(NetType::Ip6).or_else(|| cf.channel(NetType::Ip6Sadr))
}

/// Announced route: its network and the index of its interface, which is the
/// source identifier.
type RouteKey = (NetAddr, u32);

/// Address of an interface which is up, with routes it is responsible for.
struct Address {
    ifa: Rc<Ifa>,
    routes: Vec<RouteKey>,
}

struct Direct {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    ip4: Option<ChannelId>,
    /// IPv6 or IPv6 SADR channel.
    ip6: Option<ChannelId>,
    /// Known addresses by the address of the object.
    addrs: HashMap<*const Ifa, Address>,
    /// Interfaces of announced routes and numbers of addresses which share the
    /// route, as there may be more addresses in one network.
    routes: BTreeMap<RouteKey, (Rc<Iface>, usize)>,
}

impl Direct {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Direct {
        let mut add = |ch: Option<&Rc<ChannelConfig>>| {
            let ch = core.proto_add_channel(id, ch?);
            core.channels[ch].reloadable = true;
            Some(ch)
        };
        let (ip4, ip6) = (add(channel4(cf)), add(channel6(cf)));
        core.protos[id].wants = Wants::IFACES | Wants::ADDRS;
        core.proto_set_check_link(id, cf.spec::<DirectConfig>().check_link);
        Direct { id, cf: cf.clone(), ip4, ip6, addrs: HashMap::new(), routes: BTreeMap::new() }
    }

    fn channel(&self, n: &NetAddr) -> Option<ChannelId> {
        if n.net_type() == NetType::Ip4 {
            self.ip4
        } else {
            self.ip6
        }
    }

    /// Routes which should exist because of an address.
    fn wanted(&self, core: &Core, a: &Rc<Ifa>, cf: &DirectConfig) -> Vec<RouteKey> {
        let Some(i) = a.iface.upgrade() else { return vec![] };
        let matches = cf.ifaces.is_empty() || iface_patt_find(&cf.ifaces, &i, Some(a)).is_some();
        if !matches || a.scope <= Scope::Link || cf.check_link && !core.if_has_link(&i) {
            return vec![];
        }
        let Some(ch) = self.channel(&a.prefix) else { return vec![] };
        let sadr = core.channels[ch].net_type == NetType::Ip6Sadr;

        let secondary = a.flags.get().contains(IfFlags::IA_SECONDARY);
        let prefix = (cf.prefix_routes && !secondary).then(|| a.prefix.clone());
        let host = cf.host_routes.then(|| NetAddr::host(a.ip));
        let nets = prefix.into_iter().chain(host).map(|n| match n {
            NetAddr::Ip6 { prefix, pxlen } if sadr => NetAddr::sadr(prefix, pxlen, Ip6::NONE, 0),
            n => n,
        });
        let mut routes: Vec<RouteKey> = nets.map(|n| (n, i.index.get())).collect();
        routes.dedup();
        routes
    }

    /// Set routes caused by an address and announce what has changed.
    fn set_routes(&mut self, core: &mut Core, a: &Rc<Ifa>, new: Vec<RouteKey>) {
        let Some(slot) = self.addrs.get_mut(&Rc::as_ptr(a)) else { return };
        let old = std::mem::replace(&mut slot.routes, new.clone());
        for key in new.iter().filter(|k| !old.contains(k)) {
            let Some(i) = a.iface.upgrade() else { continue };
            let users = &mut self.routes.entry(key.clone()).or_insert((i, 0)).1;
            *users += 1;
            if *users == 1 {
                self.announce(core, key);
            }
        }
        for key in old.iter().filter(|k| !new.contains(k)) {
            let Some((_, users)) = self.routes.get_mut(key) else { continue };
            *users -= 1;
            if *users == 0 {
                self.routes.remove(key);
                self.announce(core, key);
            }
        }
    }
    fn refresh(&mut self, core: &mut Core, a: &Rc<Ifa>) {
        let routes = self.wanted(core, a, self.cf.spec());
        self.set_routes(core, a, routes);
    }

    /// Withdraw obsolete keys before checking channel limits. The free
    /// slots can trigger a retry of remaining, previously refused routes.
    fn retain_routes(&mut self, core: &mut Core, cf: &DirectConfig) -> Vec<Rc<Ifa>> {
        let mut addrs: Vec<_> = self.addrs.values().map(|a| a.ifa.clone()).collect();
        addrs.sort_by(|a, b| (&a.prefix, a.ip).cmp(&(&b.prefix, b.ip)));
        for a in &addrs {
            let old = &self.addrs[&Rc::as_ptr(a)].routes;
            let mut kept = self.wanted(core, a, cf);
            kept.retain(|key| old.contains(key));
            if kept.len() != old.len() {
                self.set_routes(core, a, kept);
            }
        }
        addrs
    }

    /// Announce a route, or withdraw it when it is not wanted (`dev_update_route`).
    fn announce(&self, core: &mut Core, key: &RouteKey) {
        let Some(ch) = self.channel(&key.0) else { return };
        let src = core.rt_get_source(self.id, key.1 as u64);
        let route = self.routes.get(key).map(|(iface, _)| {
            let mut a = Rta::new(Rts::Device, Scope::Universe, Rtd::Unicast);
            a.pref = core.channels[ch].preference;
            a.nh.push(Nexthop { iface: Some(iface.clone()), ..Nexthop::default() });
            Rte::new(a, &src)
        });
        core.rte_update(ch, &key.0, route, &src);
    }
}

impl Proto for Direct {
    proto_common!();

    /// `dev_ifa_notify`
    fn ifa_notify(&mut self, core: &mut Core, change: IfChange, a: &Rc<Ifa>) {
        if change.contains(IfChange::DOWN) {
            self.set_routes(core, a, vec![]);
            self.addrs.remove(&Rc::as_ptr(a));
        } else if change.contains(IfChange::UP) {
            self.addrs.entry(Rc::as_ptr(a)).or_insert(Address { ifa: a.clone(), routes: vec![] });
            self.refresh(core, a);
        }
    }
    /// `dev_if_notify`
    fn if_notify(&mut self, core: &mut Core, change: IfChange, i: &Rc<Iface>) {
        // Otherwise there are notifications about addresses.
        if !change.intersects(IfChange::UPDOWN) && change.contains(IfChange::LINK) {
            let addrs = i.addrs.borrow().clone();
            addrs.iter().for_each(|a| self.refresh(core, a));
        }
    }

    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        let keys = self.routes.keys().filter(|k| self.channel(&k.0) == Some(ch));
        if core.recheck_imports_first(ch, []) {
            let mut keys: Vec<_> = keys.collect();
            core.order_imports(ch, &mut keys, |k| Some((&k.0, k.1.into())));
            keys.into_iter().for_each(|key| self.announce(core, key));
        } else {
            keys.for_each(|key| self.announce(core, key));
        }
    }

    fn cleanup(&mut self, _core: &mut Core) {
        self.addrs.clear();
        self.routes.clear();
    }

    /// `dev_reconfigure`
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let (o, n) = (self.cf.spec::<DirectConfig>(), new.spec::<DirectConfig>());
        if o.ifaces != n.ifaces || o.check_link != n.check_link {
            return false;
        }
        let routes_changed = (o.host_routes, o.prefix_routes) != (n.host_routes, n.prefix_routes);

        let refresh = routes_changed.then(|| self.retain_routes(core, n));
        let (id, mut ip4, mut ip6) = (self.id, self.ip4, self.ip6);
        let ok = core.proto_configure_channel(self, id, &mut ip4, channel4(new))
            && core.proto_configure_channel(self, id, &mut ip6, channel6(new));
        (self.ip4, self.ip6) = (ip4, ip6);
        if !ok {
            return false;
        }
        self.cf = new.clone();
        if let Some(addrs) = refresh {
            // Recheck retained routes under the new policy before adding
            // any new host or prefix, even one from another interface.
            core.defer_proto(id, move |p, core| {
                if let Some(dev) = p.as_any_mut().downcast_mut::<Direct>() {
                    addrs.iter().for_each(|a| dev.refresh(core, a));
                }
            });
        }
        true
    }
}
