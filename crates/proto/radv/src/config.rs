//! Configuration of the protocol and its grammar (`proto/radv/config.Y`).

use crate::packet::{encode_domain, route_option, MAX_CUSTOM_LEN, OPT_ROUTE};
use bird_core::prelude::*;
use std::collections::BTreeMap;

const DEFAULT_MAX_RA_INT: u32 = 600;
const DEFAULT_MIN_DELAY: u32 = 3;
const DEFAULT_VALID_LIFETIME: u32 = 86400;
const DEFAULT_PREFERRED_LIFETIME: u32 = 14400;
const DEFAULT_DNS_LIFETIME: DnsLifetime = DnsLifetime::Mult(3);

/// `struct radv_config`
#[derive(Default)]
pub struct RadvConfig {
    pub ifaces: Vec<Rc<IfaceConfig>>,
    pub options: OptionLists,
    /// The protocol waits until there is a route to this network.
    pub trigger: Option<NetAddr>,
    /// Advertise more specific routes (RFC 4191).
    pub propagate_routes: bool,
}

/// Instances share everything with their template except for interfaces, as in
/// the original.
impl Clone for RadvConfig {
    fn clone(&self) -> Self {
        let options = self.options.clone();
        RadvConfig {
            ifaces: vec![],
            options,
            trigger: self.trigger.clone(),
            propagate_routes: self.propagate_routes,
        }
    }
}

/// Definitions which may be both global and local.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct OptionLists {
    pub prefixes: Vec<Rc<PrefixConfig>>,
    pub rdnss: Vec<(DnsLifetime, Ip6)>,
    /// Domains are in the format used in packets.
    pub dnssl: Vec<(DnsLifetime, Rc<[u8]>)>,
    pub custom: Vec<(u8, Rc<[u8]>)>,
    /// Custom type 24 options, keyed by destination just like learned routes.
    pub routes: BTreeMap<NetAddr, (Preference, u32)>,
}

impl OptionLists {
    fn add_route(&mut self, p: &Parser<'_>, net: NetAddr, value: (Preference, u32)) -> CfResult {
        if self.routes.get(&net).is_some_and(|old| *old != value) {
            return p.err(format!("Conflicting RA route information options for {net}"));
        }
        self.routes.insert(net, value);
        Ok(())
    }
}

/// Validity of information about DNS.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DnsLifetime {
    Secs(u32),
    /// Multiple of the longest interval between advertisements.
    Mult(u32),
}

/// Lifetime in seconds.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Lifetime {
    pub secs: u32,
    /// Advertised as zero while the trigger is missing.
    pub sensitive: bool,
}

/// `RA_PREF_*`, values of the attribute and in packets as well.
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub enum Preference {
    Medium = 0,
    High = 0x08,
    Low = 0x18,
}
impl Preference {
    pub fn from_attr(v: u32) -> Option<Preference> {
        [Preference::Medium, Preference::High, Preference::Low].into_iter().find(|p| *p as u32 == v)
    }
    /// `radv_pref_str`
    pub fn name(self) -> &'static str {
        match self {
            Preference::Low => "low",
            Preference::Medium => "medium",
            Preference::High => "high",
        }
    }
}

/// `struct radv_prefix_config`
#[derive(Clone, PartialEq, Debug)]
pub struct PrefixConfig {
    pub prefix: NetAddr,
    /// Do not advertise it.
    pub skip: bool,
    pub flags: PrefixFlags,
    pub valid: Lifetime,
    pub preferred: Lifetime,
}
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct PrefixFlags {
    pub onlink: bool,
    pub autonomous: bool,
    /// Hosts should prefer prefix delegation by DHCPv6 (RFC 9762).
    pub pd_preferred: bool,
}
impl PrefixConfig {
    pub fn new(prefix: NetAddr) -> PrefixConfig {
        PrefixConfig {
            prefix,
            skip: false,
            flags: PrefixFlags { onlink: true, autonomous: true, pd_preferred: false },
            valid: Lifetime { secs: DEFAULT_VALID_LIFETIME, sensitive: false },
            preferred: Lifetime { secs: DEFAULT_PREFERRED_LIFETIME, sensitive: false },
        }
    }
}

/// `struct radv_iface_config`
#[derive(Clone, PartialEq, Debug)]
pub struct IfaceConfig {
    patt: IfacePatt,
    pub options: OptionLists,
    /// Global definitions are not used.
    pub rdnss_local: bool,
    pub dnssl_local: bool,
    pub custom_local: bool,

    /// Intervals between advertisements, in seconds.
    pub min_ra_int: u32,
    pub max_ra_int: u32,
    pub min_delay: Btime,
    /// Answer solicitations by unicast.
    pub solicited_ra_unicast: bool,
    /// How long withdrawn prefixes and routes are advertised with no lifetime.
    pub prefix_linger: Btime,
    pub route_linger: Btime,

    pub managed: bool,
    pub other_config: bool,
    pub link_mtu: u32,
    pub reachable_time: u32,
    pub retrans_timer: u32,
    pub current_hop_limit: u8,
    pub default_lifetime: Lifetime,
    pub default_preference: Preference,
    /// Defaults for routes without attributes.
    pub route_lifetime: Lifetime,
    pub route_preference: Preference,

    /// Create routes for routers which are heard here.
    pub router_discovery: bool,
}
impl HasIfacePatt for IfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}

/// Options whose defaults depend on `max ra interval`.
#[derive(Default)]
struct Undefined {
    min_ra_int: Option<u32>,
    default_lifetime: Option<u32>,
    route_lifetime: Option<u32>,
    prefix_linger: Option<u32>,
    route_linger: Option<u32>,
}

/// One item of the protocol block (`radv_proto_item`).
pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<RadvConfig>();
    if p.eat_kw("interface")? {
        let i = interface(p)?;
        c.ifaces.push(Rc::new(i));
    } else if p.eat_kw("trigger")? {
        c.trigger = Some(p.net_ip6()?);
    } else if p.eat_kws(&["propagate", "routes"])? {
        c.propagate_routes = p.bool()?;
    } else {
        return option_list_item(p, &mut c.options);
    }
    Ok(true)
}

/// `radv_postconfig`
pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    // It is needed also when there is a channel for neighbors.
    if cf.main_channel().is_none() {
        let ch = p.channel_new(cf, NetType::Ip6.label(), NetType::Ip6)?;
        p.channel_end(cf, ch)?;
    }
    let discovers = cf.spec::<RadvConfig>().ifaces.iter().any(|i| i.router_discovery);
    if discovers && cf.channel(NetType::Neighbor).is_none() {
        return p.err("Router discovery requires neighbor channel");
    }
    // Global options can follow interface definitions. Validate the
    // combined set now, before replacing any running configuration.
    let c = cf.spec_mut::<RadvConfig>();
    for i in c.ifaces.iter_mut().filter(|i| !i.custom_local) {
        for (net, value) in &c.options.routes {
            Rc::make_mut(i).options.add_route(p, net.clone(), *value)?;
        }
    }
    Ok(())
}

/// Items which are the same in the protocol and in the interface.
fn option_list_item(p: &mut Parser<'_>, o: &mut OptionLists) -> CfResult<bool> {
    if p.eat_kw("prefix")? {
        o.prefixes.push(Rc::new(prefix(p)?));
    } else if p.eat_kw("rdnss")? {
        let ns = |p: &mut Parser<'_>| {
            let a = p.ipa()?;
            if a.is_ip4() {
                p.warn(format!("RDNSS address must be IPv6, {a} is ignored"));
            }
            Ok((!a.is_ip4()).then(|| a.to_ip6()))
        };
        dns_list(p, &mut o.rdnss, "ns", "No nameserver in RDNSS section", ns)?;
    } else if p.eat_kw("dnssl")? {
        let domain = |p: &mut Parser<'_>| {
            let s = p.text()?;
            encode_domain(&s).map(Some).ok_or_else(|| p.error("Invalid domain name"))
        };
        dns_list(p, &mut o.dnssl, "domain", "No domain in DNSSL section", domain)?;
    } else if p.eat_kws(&["custom", "option", "type"])? {
        let ty = p.expr()?;
        p.expect_kw("value")?;
        let val = p.bytestring()?;
        let Ok(ty) = u8::try_from(ty) else {
            return p.err("RA custom type must be in range 0-255");
        };
        if ty == OPT_ROUTE {
            let Some((net, pref, lifetime)) = route_option(&val) else {
                return p.err("Invalid RA route information option");
            };
            o.add_route(p, net, (pref, lifetime))?;
        } else if val.len() > MAX_CUSTOM_LEN {
            p.warn(format!("RA custom option must have at most {MAX_CUSTOM_LEN} octets, it is ignored"));
        } else {
            o.custom.push((ty, val));
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// A single value or a block of values with a common lifetime (`radv_rdnss`,
/// `radv_dnssl`).
///
/// Values which cannot be used, but are not errors, are `None`.
fn dns_list<T>(
    p: &mut Parser<'_>,
    list: &mut Vec<(DnsLifetime, T)>,
    keyword: &str,
    when_empty: &str,
    value: impl Fn(&mut Parser<'_>) -> CfResult<Option<T>>,
) -> CfResult {
    if !p.at("{") {
        list.extend(value(p)?.map(|v| (DEFAULT_DNS_LIFETIME, v)));
        return Ok(());
    }
    let mut lifetime = DEFAULT_DNS_LIFETIME;
    let mut values = vec![];
    p.block(|p| {
        if p.eat_kw(keyword)? {
            values.push(value(p)?);
        } else if p.eat_kws(&["lifetime", "mult"])? {
            lifetime = DnsLifetime::Mult(p.expr_range(1, 254, "Multiplier must be in range 1-254")?);
        } else if p.eat_kw("lifetime")? {
            lifetime = DnsLifetime::Secs(p.expr()?);
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    if values.is_empty() {
        return p.err(when_empty);
    }
    list.extend(values.into_iter().flatten().map(|v| (lifetime, v)));
    Ok(())
}

/// `radv_prefix`
fn prefix(p: &mut Parser<'_>) -> CfResult<PrefixConfig> {
    let mut c = PrefixConfig::new(p.net_ip6()?);
    p.opt_block(|p| {
        if p.eat_kw("skip")? {
            c.skip = p.bool()?;
        } else if p.eat_kw("onlink")? {
            c.flags.onlink = p.bool()?;
        } else if p.eat_kw("autonomous")? {
            c.flags.autonomous = p.bool()?;
        } else if p.eat_kws(&["pd", "preferred"])? {
            c.flags.pd_preferred = p.bool()?;
        } else if p.eat_kws(&["valid", "lifetime"])? {
            c.valid.secs = p.expr()?;
            sensitive(p, &mut c.valid)?;
        } else if p.eat_kws(&["preferred", "lifetime"])? {
            c.preferred.secs = p.expr()?;
            sensitive(p, &mut c.preferred)?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    if c.preferred.secs > c.valid.secs {
        return p.err("Preferred lifetime must be at most Valid lifetime");
    }
    if c.valid.sensitive && !c.preferred.sensitive {
        return p.err("Valid lifetime sensitive requires that Preferred lifetime is sensitive too");
    }
    Ok(c)
}

/// `radv_sensitive`
fn sensitive(p: &mut Parser<'_>, l: &mut Lifetime) -> CfResult {
    if p.eat_kw("sensitive")? {
        l.sensitive = p.bool()?;
    }
    Ok(())
}

/// `radv_iface`
fn interface(p: &mut Parser<'_>) -> CfResult<IfaceConfig> {
    let mut c = IfaceConfig {
        patt: p.iface_patt(false)?,
        options: OptionLists::default(),
        rdnss_local: false,
        dnssl_local: false,
        custom_local: false,
        min_ra_int: 0,
        max_ra_int: DEFAULT_MAX_RA_INT,
        min_delay: Btime::secs(DEFAULT_MIN_DELAY.into()),
        solicited_ra_unicast: false,
        prefix_linger: Btime::ZERO,
        route_linger: Btime::ZERO,
        managed: false,
        other_config: false,
        link_mtu: 0,
        reachable_time: 0,
        retrans_timer: 0,
        current_hop_limit: 64,
        default_lifetime: Lifetime { secs: 0, sensitive: true },
        default_preference: Preference::Medium,
        route_lifetime: Lifetime { secs: 0, sensitive: false },
        route_preference: Preference::Medium,
        router_discovery: false,
    };
    let mut u = Undefined::default();
    p.opt_block(|p| {
        let done = switch(p, &mut c)?
            || number(p, &mut c)?
            || timing(p, &mut c, &mut u)?
            || option_list_item(p, &mut c.options)?;
        if done {
            Ok(())
        } else {
            p.syntax_error()
        }
    })?;
    finish(p, &mut c, &u)?;
    Ok(c)
}

fn switch(p: &mut Parser<'_>, c: &mut IfaceConfig) -> CfResult<bool> {
    let switches: [(&[&str], &mut bool); 7] = [
        (&["solicited", "ra", "unicast"], &mut c.solicited_ra_unicast),
        (&["managed"], &mut c.managed),
        (&["other", "config"], &mut c.other_config),
        (&["rdnss", "local"], &mut c.rdnss_local),
        (&["dnssl", "local"], &mut c.dnssl_local),
        (&["custom", "option", "local"], &mut c.custom_local),
        (&["router", "discovery"], &mut c.router_discovery),
    ];
    for (kws, var) in switches {
        if p.eat_kws(kws)? {
            *var = p.bool()?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn number(p: &mut Parser<'_>, c: &mut IfaceConfig) -> CfResult<bool> {
    if p.eat_kws(&["link", "mtu"])? {
        c.link_mtu = p.expr()?;
    } else if p.eat_kws(&["reachable", "time"])? {
        c.reachable_time = p.expr_range(0, 3_600_000, "Reachable time must be in range 0-3600000")?;
    } else if p.eat_kws(&["retrans", "timer"])? {
        c.retrans_timer = p.expr()?;
    } else if p.eat_kws(&["current", "hop", "limit"])? {
        c.current_hop_limit = p.expr_range(0, 255, "Current hop limit must be in range 0-255")? as u8;
    } else if p.eat_kws(&["default", "preference"])? {
        c.default_preference = preference(p)?;
    } else if p.eat_kws(&["route", "preference"])? {
        c.route_preference = preference(p)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn timing(p: &mut Parser<'_>, c: &mut IfaceConfig, u: &mut Undefined) -> CfResult<bool> {
    if p.eat_kws(&["min", "ra", "interval"])? {
        // The greatest number means the default value in the original.
        let v = p.expr_range(3, u32::MAX, "Min RA interval must be at least 3")?;
        u.min_ra_int = Some(v).filter(|v| *v != u32::MAX);
    } else if p.eat_kws(&["max", "ra", "interval"])? {
        c.max_ra_int = p.expr_range(4, 1800, "Max RA interval must be in range 4-1800")?;
    } else if p.eat_kws(&["min", "delay"])? {
        c.min_delay = Btime::secs(p.expr_range(1, u32::MAX, "Min delay must be positive")?.into());
    } else if p.eat_kws(&["default", "lifetime"])? {
        u.default_lifetime = Some(p.expr_range(0, 9000, "Default lifetime must be in range 0-9000")?);
        sensitive(p, &mut c.default_lifetime)?;
    } else if p.eat_kws(&["route", "lifetime"])? {
        u.route_lifetime = Some(p.expr()?);
        sensitive(p, &mut c.route_lifetime)?;
    } else if p.eat_kws(&["prefix", "linger", "time"])? {
        u.prefix_linger = Some(p.expr()?);
    } else if p.eat_kws(&["route", "linger", "time"])? {
        u.route_linger = Some(p.expr()?);
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// `radv_preference`
fn preference(p: &mut Parser<'_>) -> CfResult<Preference> {
    match p.one_of(&["low", "medium", "high"])? {
        Some(0) => Ok(Preference::Low),
        Some(1) => Ok(Preference::Medium),
        Some(_) => Ok(Preference::High),
        None => p.syntax_error(),
    }
}

/// Set defaults and check relations between options (`radv_iface_finish`).
fn finish(p: &Parser<'_>, c: &mut IfaceConfig, u: &Undefined) -> CfResult {
    let max = c.max_ra_int;
    c.min_ra_int = u.min_ra_int.unwrap_or((max / 3).max(3));
    if c.min_ra_int > 3 && c.min_ra_int > max * 3 / 4 {
        return p.err("Min RA interval must be at most 3/4 * Max RA interval");
    }
    let checked = |val: Option<u32>, name: &str| match val {
        Some(n) if n > 0 && n < max => p.err(format!("{name} must be either 0 or at least Max RA interval")),
        n => Ok(n.unwrap_or(3 * max)),
    };
    c.default_lifetime.secs = checked(u.default_lifetime, "Default lifetime")?;
    c.route_lifetime.secs = checked(u.route_lifetime, "Route lifetime")?;
    c.prefix_linger = Btime::secs(checked(u.prefix_linger, "Prefix linger time")?.into());
    c.route_linger = Btime::secs(checked(u.route_linger, "Route linger time")?.into());
    Ok(())
}
