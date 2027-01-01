//! Configuration of static routes and its grammar.

use bird_core::conf::IgpTables;
use bird_core::lib::list::CompactVec;
use bird_core::mpls::MPLS_FIRST_LABEL;
use bird_core::prelude::*;
use hashbrown::{DefaultHashBuilder, HashMap, HashTable};
use std::hash::{BuildHasher, Hash, Hasher};

/// `struct static_config`
#[derive(Clone, Default)]
pub struct StaticConfig {
    /// In the order of configuration.
    pub routes: Vec<StaticRoute>,
    /// A next hop is usable only when the link of its interface is up.
    pub check_link: bool,
    /// Tables for recursive next hops.
    pub igp_tables: IgpTables,
    /// Recursive next hops get local labels from protocol `indirect`.
    pub is_indirect: bool,
    known_hops: KnownHops,
}

impl StaticConfig {
    /// Default values of options. The original does not check the link, but RFC 1812 5.3.12.3
    /// wants it.
    pub fn new() -> StaticConfig {
        StaticConfig { check_link: true, ..StaticConfig::default() }
    }
}

/// Lists of next hops of routes read so far. Most routes go to a few neighbors.
#[derive(Clone, Default)]
struct KnownHops {
    lists: HashTable<Rc<[Hop]>>,
    hasher: DefaultHashBuilder,
}
impl KnownHops {
    /// They are not worth the memory when all routes have different ones.
    const MAX: usize = 4096;

    /// Replace the list by an equal one if there is any.
    fn share(&mut self, new: &mut Rc<[Hop]>) {
        let hash = |l: &Rc<[Hop]>| {
            // The other options seldom differ.
            let mut h = self.hasher.build_hasher();
            l.iter().for_each(|n| (n.via, n.weight, n.iface.as_ref().map(|i| &i.name)).hash(&mut h));
            h.finish()
        };
        let number = hash(new);
        if let Some(known) = self.lists.find(number, |l| l == new) {
            *new = known.clone();
        } else if self.lists.len() < Self::MAX {
            self.lists.insert_unique(number, new.clone(), hash);
        }
    }
}

/// `struct static_route` without the state.
#[derive(Clone)]
pub struct StaticRoute {
    pub net: NetAddr,
    /// Distinguishes routes with the same network.
    pub index: u32,
    pub dest: Dest,
    /// Local MPLS label.
    pub mpls_label: Option<u32>,
    /// Commands setting attributes.
    pub cmds: Option<bird_core::filter::Line>,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Dest {
    /// Nothing, for networks which have no destination.
    None,
    /// ASPA providers, zero alone stands for `transit`.
    Providers(Vec<u32>),
    /// Shared by routes with the same ones
    Unicast(Rc<[Hop]>),
    Recursive(Box<Recursive>),
    /// `Rtd::Blackhole`, `Rtd::Unreachable` or `Rtd::Prohibit`
    Special(Rtd),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Recursive {
    pub via: IpAddr,
    pub labels: Vec<u32>,
}

/// Next hop of a unicast route.
#[derive(Clone, Debug)]
pub struct Hop {
    /// `NONE` for a device route.
    pub via: IpAddr,
    pub iface: Option<Rc<IfaceRef>>,
    pub labels: CompactVec<u32>,
    pub onlink: bool,
    /// Weight minus one.
    pub weight: u8,
    pub bfd: bool,
}
impl PartialEq for Hop {
    fn eq(&self, o: &Hop) -> bool {
        self.via == o.via
            && self.iface == o.iface
            && self.labels.len() == o.labels.len()
            && (self.labels.is_empty() || self.labels == o.labels)
            && self.onlink == o.onlink
            && self.weight == o.weight
            && self.bfd == o.bfd
    }
}

impl Dest {
    /// Equality of destinations in one configuration, where most of equal ones are shared
    pub fn is_same(&self, o: &Dest) -> bool {
        matches!((self, o), (Dest::Unicast(a), Dest::Unicast(b)) if Rc::ptr_eq(a, b)) || self == o
    }
}

impl StaticRoute {
    pub fn key(&self) -> (&NetAddr, u32) {
        (&self.net, self.index)
    }
    pub fn hops(&self) -> &[Hop] {
        match &self.dest {
            Dest::Unicast(hops) => hops,
            _ => &[],
        }
    }
    /// Does this route of the old configuration give the same result as `new`?
    /// (`static_same_rte`)
    pub fn same(&self, new: &StaticRoute) -> bool {
        self.mpls_label == new.mpls_label
            && self.dest == new.dest
            && match (&new.cmds, &self.cmds) {
                (Some(a), Some(b)) => a.same(b),
                (None, None) => true,
                _ => false,
            }
    }
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<StaticConfig>();
    if p.eat_kw("route")? {
        let mut r = route(p)?;
        if let Dest::Unicast(new) = &mut r.dest {
            match c.routes.last().map(|r| &r.dest) {
                Some(Dest::Unicast(last)) if new == last => *new = last.clone(),
                _ => c.known_hops.share(new),
            }
        }
        c.routes.push(r);
    } else if p.eat_kws(&["check", "link"])? {
        c.check_link = p.bool()?;
    } else if p.eat_kws(&["igp", "table"])? {
        c.igp_tables.parse(p, "Incompatible IGP table type")?;
    } else if p.eat_kw("gateway")? {
        c.is_indirect = match p.one_of(&["recursive", "indirect"])? {
            Some(i) => i == 1,
            None => return p.syntax_error(),
        };
    } else {
        return common_item(p, cf);
    }
    Ok(true)
}

/// Common options. The last channel except for that of MPLS is the main one.
fn common_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let before = cf.channels.clone();
    if !p.proto_item(cf)? {
        return Ok(false);
    }
    let is_new = |c: &&Rc<ChannelConfig>| !before.iter().any(|b| Rc::ptr_eq(b, c));
    if let Some(c) = cf.channels.iter().find(is_new).filter(|c| c.net_type != NetType::Mpls) {
        cf.net_type = Some(c.net_type);
    }
    Ok(true)
}

/// Route after the keyword.
fn route(p: &mut Parser<'_>) -> CfResult<StaticRoute> {
    let net = p.net_any()?;
    let mut mpls_label = None;
    if p.eat_kw("mpls")? {
        let msg = "MPLS label must be less than 2^20";
        mpls_label = Some(p.expr_range(0, bird_core::mpls::MPLS_MAX_LABEL - 1, msg)?);
    }
    let dest = dest(p, &net)?;
    let cmds = if p.at("{") { Some(p.command_block()?) } else { None };
    let is_needed = net.net_type().is_in(NetMask::DEST);
    if is_needed == matches!(dest, Dest::None | Dest::Providers(_)) {
        if !p.at(";") {
            return p.syntax_error();
        }
        return p.err("Unexpected or missing nexthop/type");
    }
    Ok(StaticRoute { net, index: 0, dest, mpls_label, cmds })
}

fn dest(p: &mut Parser<'_>, net: &NetAddr) -> CfResult<Dest> {
    const SPECIAL: [(&str, Rtd); 5] = [
        ("drop", Rtd::Blackhole),
        ("blackhole", Rtd::Blackhole),
        ("reject", Rtd::Unreachable),
        ("unreachable", Rtd::Unreachable),
        ("prohibit", Rtd::Prohibit),
    ];
    let is_aspa = net.net_type() == NetType::Aspa;
    if let Some(i) = p.one_of(&SPECIAL.map(|s| s.0))? {
        return Ok(Dest::Special(SPECIAL[i].1));
    }
    if p.eat_kw("recursive")? {
        let via = p.ipa()?;
        let labels = if p.eat_kw("mpls")? { p.label_stack()? } else { vec![] };
        return Ok(Dest::Recursive(Box::new(Recursive { via, labels })));
    }
    if p.eat_kw("providers")? {
        if !is_aspa {
            return p.err("Provider settings available only for ASPA");
        }
        let mut list = vec![p.expr()?];
        while p.eat(",")? {
            list.push(p.expr()?);
        }
        return Ok(Dest::Providers(list));
    }
    if p.eat_kw("transit")? {
        if !is_aspa {
            return p.err("Transit settings available only for ASPA");
        }
        return Ok(Dest::Providers(vec![0]));
    }
    let mut hops = smallvec::SmallVec::<[Hop; 4]>::new();
    while p.eat_kw("via")? {
        hops.push(hop(p)?);
    }
    Ok(if hops.is_empty() { Dest::None } else { Dest::Unicast(hops.into_iter().collect()) })
}

/// Next hop after the keyword `via` (`stat_nexthop`).
fn hop(p: &mut Parser<'_>) -> CfResult<Hop> {
    let labels = CompactVec::default();
    let mut h = Hop { via: IpAddr::NONE, iface: None, labels, onlink: false, weight: 0, bfd: false };
    match p.text_or_ipa()? {
        Val::Ip(a) => {
            h.via = a;
            h.iface = p.ipa_scope()?;
        }
        Val::String(s) => {
            h.iface = Some(p.iface_ref(s));
            if p.at("%") {
                return p.syntax_error();
            }
        }
        _ => return p.syntax_error(),
    }
    loop {
        if p.eat_kw("dev")? {
            let name = p.text()?;
            h.iface = Some(p.iface_ref(name));
        } else if p.eat_kw("mpls")? {
            h.labels = p.label_stack()?.into_iter().collect();
        } else if p.eat_kw("onlink")? {
            h.onlink = p.bool()?;
        } else if p.eat_kw("weight")? {
            h.weight = (p.expr_range(1, 256, "Weight must be in range 1-256")? - 1) as u8;
        } else if p.eat_kw("bfd")? {
            h.bfd = p.bool()?;
        } else {
            break;
        }
        if h.bfd && h.onlink {
            return p.err("Options 'bfd' and 'onlink' cannot be combined");
        }
    }
    Ok(h)
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    // An MPLS channel alone is the main one.
    if cf.net_type.is_none() && cf.mpls_channel().is_some() {
        cf.net_type = Some(NetType::Mpls);
    }
    let has_mpls = cf.mpls_channel().is_some();
    let Some(main) = cf.main_channel().cloned() else { return p.err("Channel not specified") };

    let igp_table = |ty: NetType| {
        let own = main.table.clone().filter(|t| t.addr_type == ty);
        own.or_else(|| p.cf.def_tables[ty as usize].clone())
    };
    let (ip4, ip6) = (igp_table(NetType::Ip4), igp_table(NetType::Ip6));
    let c = cf.spec_mut::<StaticConfig>();
    c.known_hops = KnownHops::default();
    if c.is_indirect && main.net_type == NetType::Ip6Sadr {
        return p.err("Indirect gateway mode is not possible for source-specific routes");
    }
    for (list, default) in [(&mut c.igp_tables.ip4, ip4), (&mut c.igp_tables.ip6, ip6)] {
        if list.is_empty() {
            list.extend(default);
        }
    }

    for r in &c.routes {
        if r.net.net_type() != main.net_type {
            return p.err(format!("Route {} incompatible with channel type", r.net));
        }
        if r.mpls_label.is_some() && !has_mpls {
            return p.err(format!("Route {} has MPLS label, but MPLS channel not specified", r.net));
        }
        if r.hops().iter().any(|h| h.bfd && h.via.is_zero()) {
            p.warn(format!("Route {}: BFD is not used for a next hop without an address", r.net));
        }
        // Such a next hop does not have to be in a network of any interface.
        let is_onlink = |h: &Hop| h.onlink || main.net_type == NetType::Eth;
        if r.hops().iter().any(|h| is_onlink(h) && !h.via.is_zero() && h.iface.is_none()) {
            p.warn(format!("Route {}: Next hop on link without an interface is ignored", r.net));
        }
        if r.net.net_type() == NetType::Aspa && r.dest == Dest::None {
            p.warn(format!("Route {}: No ASPA providers specified, the route is ignored", r.net));
        }
    }
    index_routes(&mut c.routes);
    check_labels(p, cf)
}

/// A configured local label has one owner and one forwarding action. Filters
/// can change the latter, so the FEC map also checks the installed next hops.
fn check_labels(p: &Parser<'_>, cf: &ProtoConfig) -> CfResult {
    if cf.channel(NetType::Mpls).is_none() {
        return Ok(());
    }
    let plain = cf.main_channel().is_some_and(|c| matches!(c.in_filter, FilterRef::Accept));
    let local = |r: &StaticRoute| match r.net {
        NetAddr::Mpls { label } => Some(label),
        _ => r.mpls_label.filter(|l| *l >= MPLS_FIRST_LABEL),
    };
    let mut labels = HashMap::<u32, Option<&StaticRoute>>::new();
    for r in &cf.spec::<StaticConfig>().routes {
        let Some(label) = local(r) else { continue };
        let first = labels.entry(label).or_default();
        // Direct MPLS routes are candidates for the same destination. Only
        // labels shared by IP routes require identical forwarding actions.
        if matches!(r.net, NetAddr::Mpls { .. }) || !plain || r.cmds.is_some() {
            continue;
        }
        let first = first.get_or_insert(r);
        if !first.dest.is_same(&r.dest) && !same_hops(first.hops(), r.hops()) {
            return p.err(format!(
                "Static label {label} has conflicting next hops for {} and {}",
                first.net, r.net
            ));
        }
    }
    if labels.is_empty() || cf.is_template || cf.disabled {
        return Ok(());
    }
    for other in p.cf.protos.iter().filter(|o| o.class.id == ProtoClassId::Static && !o.disabled) {
        if other.channel(NetType::Mpls).is_none() {
            continue;
        }
        for r in &other.spec::<StaticConfig>().routes {
            if let Some(label) = local(r).filter(|l| labels.contains_key(l)) {
                return p.err(format!("Static label {label} is already assigned to {}", other.name));
            }
        }
    }
    Ok(())
}

/// The order of configured next hops is immaterial to forwarding.
fn same_hops(a: &[Hop], b: &[Hop]) -> bool {
    !a.is_empty() && a.len() == b.len() && a.iter().all(|h| b.contains(h)) && b.iter().all(|h| a.contains(h))
}

/// Number routes with the same network (`static_index_routes`).
fn index_routes(routes: &mut Vec<StaticRoute>) {
    routes.shrink_to_fit();
    let hasher = DefaultHashBuilder::default();
    // Position of the last route for each network
    let mut last = HashTable::<u32>::with_capacity(routes.len());
    for i in 0..routes.len() {
        let hash = hasher.hash_one(&routes[i].net);
        match last.find_mut(hash, |j| routes[*j as usize].net == routes[i].net) {
            Some(j) => {
                routes[i].index = routes[*j as usize].index + 1;
                *j = i as u32;
            }
            None => {
                last.insert_unique(hash, i as u32, |j| hasher.hash_one(&routes[*j as usize].net));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_testkit::Lab;

    #[test]
    fn named_next_hops_are_shared_by_declaration() {
        let mut core = Core::new(vec![&crate::STATIC]);
        let text = r#"protocol static s {
            disabled; ipv4;
            route 10.0.0.0/8 via 192.0.2.1%port0;
            route 11.0.0.0/8 via 192.0.2.1 dev "port1";
            route 12.0.0.0/8 via 192.0.2.1 dev "port0";
            route 13.0.0.0/8 via "port0";
        }"#;
        let cf = core.config_parse_str("test.conf", text).unwrap();
        let routes = &cf.protos[0].spec::<StaticConfig>().routes;
        let hops = |i: usize| routes[i].hops();
        assert!(!std::ptr::eq(hops(0), hops(1)));
        assert!(std::ptr::eq(hops(0), hops(2)));
        let iface = |i| hops(i)[0].iface.as_ref().unwrap();
        assert!(Rc::ptr_eq(iface(0), iface(3)));
        assert_ne!(iface(0), iface(1));
        assert!(core.ifaces.list.is_empty());
    }

    /// Next hops of routes are kept once when they are the same.
    #[test]
    fn shared_next_hops() {
        let mut lab = Lab::new(&[&crate::STATIC]);
        lab.configure(
            "protocol static s { ipv4; route 10.0.0.0/8 via 1.1.1.1; route 11.0.0.0/8 via 1.1.1.1;
             route 12.0.0.0/8 via 1.1.1.1 weight 5; route 13.0.0.0/8 via 1.1.1.1 weight 5;
             route 14.0.0.0/8 via 1.1.1.1 onlink dev \"eth0\"; route 15.0.0.0/8 via 1.1.1.1;
             route 16.0.0.0/8 via 1.1.1.1 dev \"eth0\"; route 17.0.0.0/8 via 1.1.1.1 mpls 100;
             route 18.0.0.0/8 via 1.1.1.1 weight 5; }",
        );
        let cf = lab.proto("s").cf.clone();
        let hops: Vec<&[Hop]> = cf.spec::<StaticConfig>().routes.iter().map(StaticRoute::hops).collect();
        let shared: Vec<bool> = hops.windows(2).map(|w| std::ptr::eq(w[0], w[1])).collect();
        assert_eq!(shared, [true, false, true, false, false, false, false, false]);
        assert_eq!((hops[1][0].weight, hops[2][0].weight), (0, 4));
        assert!(std::ptr::eq(hops[2], hops[8]) && hops[6][0].iface.is_some() && !hops[6][0].onlink);
        assert!(std::ptr::eq(hops[5], hops[0]) && hops[7][0].labels[..] == [100]);
    }
}
