//! Grammar of OSPF (`config.Y`).

use super::*;
use crate::lsa::{LSA_EXT3_EBIT, LSINFINITY};
use bird_core::damping::parse_damping;
use bird_core::lib::ip::RouterId;
use bird_core::lib::mac::MacAlg;
use bird_te::{parse_groups, parse_numbers};

/// All of them have to fit to one LSA.
const MAX_SRLG: usize = 256;
const TE_NEEDS_V2: &str = "Traffic engineering requires OSPFv2";

pub fn parse_start(p: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    let version = p.one_of(&["v2", "v3"])?;
    let c = OspfConfig { version_set: version.is_some(), ..OspfConfig::new(version != Some(1)) };
    cf.net_type = c.ospf2.then_some(NetType::Ip4);
    cf.spec = Box::new(c);
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    check_template(p, cf)?;
    if let Some(ty) = p.net_type()? {
        channel(p, cf, ty)?;
        return Ok(true);
    }
    let c = cf.spec_mut::<OspfConfig>();
    if p.eat_kw("rfc1583compat")? {
        c.rfc1583 = p.bool()?;
        if c.rfc1583 {
            need_v2(p, c, "RFC1583 compatibility requires OSPFv2")?;
        }
    } else if p.eat_kw("rfc5838")? {
        c.af_ext = p.bool()?;
        need_v3(p, c, "RFC5838 option requires OSPFv3")?;
    } else if p.eat_kws(&["vpn", "pe"])? {
        c.vpn_pe = p.bool()?;
    } else if p.eat_kws(&["stub", "router"])? {
        c.stub_router = p.bool()?;
    } else if p.eat_kws(&["router", "information"])? {
        c.router_information = p.bool()?;
    } else if p.eat_kws(&["traffic", "engineering"])? {
        c.traffic_engineering = p.bool()?;
        need_v2(p, c, TE_NEEDS_V2)?;
    } else if p.eat_kws(&["graceful", "restart"])? {
        graceful_restart(p, c)?;
    } else if p.eat_kw("ecmp")? {
        let on = p.bool()?;
        let limit = if p.eat_kw("limit")? { p.expr()? } else { DEFAULT_ECMP_LIMIT };
        c.ecmp = if on { limit } else { 0 };
    } else if p.eat_kws(&["merge", "external"])? {
        c.merge_external = p.bool()?;
    } else if p.eat_kws(&["discard", "routes"])? {
        c.discard_routes = p.bool()?;
    } else if p.eat_kws(&["count", "inactive", "areas"])? {
        c.count_inactive_areas = p.bool()?;
    } else if p.eat_kw("tick")? {
        c.tick = p.expr_range(1, u32::MAX, "Tick must be greater than zero")?;
    } else if p.eat_kws(&["instance", "id"])? {
        c.instance_id = Some(instance_id(p)?);
    } else if p.eat_kws(&["spf", "delay"])? {
        c.spf_delay = spf_delay(p)?;
    } else if p.eat_kw("area")? {
        area(p, c)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// A template determines the version unless there is another one in the protocol
/// itself.
fn check_template(p: &Parser<'_>, cf: &ProtoConfig) -> CfResult {
    let start = p.replaced_spec.as_ref().and_then(|s| (**s).as_any().downcast_ref::<OspfConfig>());
    if start.is_some_and(|s| s.version_set && s.ospf2 != cf.spec::<OspfConfig>().ospf2) {
        return p.err("Can't copy configuration from a different version of OSPF");
    }
    Ok(())
}

/// Channel with the flag of multicast. An instance serves just one address
/// family.
fn channel(p: &mut Parser<'_>, cf: &mut ProtoConfig, ty: NetType) -> CfResult {
    let af_mc = p.eat_kw("multicast")?;
    let c = cf.spec_mut::<OspfConfig>();
    c.af_mc = af_mc;
    let name = match (ty, af_mc && !c.ospf2) {
        (NetType::Ip4, true) => "ipv4-mc",
        (NetType::Ip6, true) => "ipv6-mc",
        _ => ty.label(),
    };
    match cf.channels.iter_mut().find(|c| c.net_type == ty && c.name != name) {
        Some(other) if other.copy => Rc::make_mut(other).name = name.into(),
        Some(_) => return p.err(format!("Multiple {} channels", ty.label())),
        None => {}
    }
    let mut ch = p.channel_start(cf, name, ty)?;
    p.opt_block(|p| if p.channel_item(cf, &mut ch)? { Ok(()) } else { p.syntax_error() })?;
    p.channel_end(cf, ch)?;
    cf.net_type = Some(ty);
    Ok(())
}

fn graceful_restart(p: &mut Parser<'_>, c: &mut OspfConfig) -> CfResult {
    if p.eat_kw("aware")? {
        c.gr_mode = GrMode::Aware;
    } else if p.eat_kw("time")? {
        c.gr_time = p.expr_range(1, MAX_GR_TIME, "Graceful restart time must be in range 1-1800")?;
    } else if p.eat_kws(&["max", "time"])? {
        c.gr_max_time =
            p.expr_range(1, MAX_GR_TIME, "Graceful restart max time must be in range 1-1800")?;
    } else {
        c.gr_mode = if p.bool()? { GrMode::Able } else { GrMode::Off };
    }
    Ok(())
}

fn spf_delay(p: &mut Parser<'_>) -> CfResult<Option<SpfDelayConfig>> {
    if !p.at("{") {
        return Ok(p.bool()?.then(SpfDelayConfig::default));
    }
    let mut c = SpfDelayConfig::default();
    p.block(|p| {
        let Some(i) = p.one_of(&["initial", "short", "long", "learn", "holddown"])? else {
            return p.syntax_error();
        };
        let t = p.expr_us()?;
        if t > Btime::secs(3600) {
            return p.err("SPF delay must be at most one hour");
        }
        *[&mut c.initial, &mut c.short, &mut c.long, &mut c.learn, &mut c.holddown][i] = t;
        Ok(())
    })?;
    Ok(Some(c))
}

fn instance_id(p: &mut Parser<'_>) -> CfResult<u8> {
    Ok(p.expr_range(0, 255, "Instance ID must be in range 0-255")? as u8)
}
fn need_v2(p: &Parser<'_>, c: &OspfConfig, msg: &str) -> CfResult {
    if c.ospf2 { Ok(()) } else { p.err(msg) }
}
fn need_v3(p: &Parser<'_>, c: &OspfConfig, msg: &str) -> CfResult {
    if c.ospf2 { p.err(msg) } else { Ok(()) }
}

// Areas

/// Area after the keyword. Repeated blocks of one area, or a block of an area from
/// the template, continue the previous definition.
fn area(p: &mut Parser<'_>, c: &mut OspfConfig) -> CfResult {
    let id = p.idval()?;
    let pos = c.areas.iter().position(|a| a.id == id);
    let mut a = pos.map_or_else(|| AreaConfig::new(id), |i| (*c.areas[i]).clone());
    let old_type = a.ty_set.then_some(a.ty);
    p.block(|p| area_item(p, c, &mut a))?;
    if let Some(ty) = old_type.filter(|t| *t != a.ty) {
        p.warn(format!("Area {} has two different types, using the first one", RouterId(id)));
        a.ty = ty;
    }
    area_finish(p, &mut a)?;
    match pos {
        Some(i) => c.areas[i] = Rc::new(a),
        None => c.areas.push(Rc::new(a)),
    }
    Ok(())
}

fn area_item(p: &mut Parser<'_>, c: &mut OspfConfig, a: &mut AreaConfig) -> CfResult {
    if p.eat_kw("stub")? {
        if p.eat_kw("cost")? {
            a.default_cost = default_cost(p)?;
        } else {
            (a.ty, a.ty_set) = (if p.bool()? { AreaType::Stub } else { AreaType::Normal }, true);
        }
    } else if p.eat_kw("nssa")? {
        (a.ty, a.ty_set) = (AreaType::Nssa, true);
    } else if p.eat_kw("summary")? {
        a.summary_set = Some(p.bool()?);
    } else if p.eat_kws(&["default", "nssa"])? {
        a.default_nssa_set = Some(p.bool()?);
    } else if p.eat_kws(&["import", "external"])? {
        a.import_external = p.bool()?;
    } else if p.eat_kws(&["default", "cost"])? {
        a.default_cost = default_cost(p)?;
    } else if p.eat_kws(&["default", "cost2"])? {
        a.default_cost = default_cost(p)? | LSA_EXT3_EBIT;
    } else if p.eat_kws(&["translator", "stability"])? {
        a.transint = p.expr()?;
    } else if p.eat_kw("translator")? {
        a.translator = p.bool()?;
    } else if p.eat_kw("networks")? {
        p.block(|p| area_net(p, &mut a.networks))?;
    } else if p.eat_kw("external")? {
        p.block(|p| area_net(p, &mut a.external))?;
    } else if p.eat_kws(&["aggregate", "equal", "networks"])? {
        a.aggregate_equal = p.bool()?;
    } else if p.eat_kw("stubnet")? {
        let n = stubnet(p)?;
        a.stubnets.push(n);
    } else if p.eat_kw("interface")? {
        let i = iface(p, c)?;
        // Before those of the template; there may be thousands of them in front of the place.
        let pos = a.ifaces.iter().rposition(|i| !i.inherited).map_or(0, |i| i + 1);
        a.ifaces.insert(pos, Rc::new(i));
    } else if p.eat_kws(&["virtual", "link"])? {
        let v = vlink(p, c, a.id)?;
        // A vlink of the protocol replaces the same one of its template.
        let key = |v: &OspfIfaceConfig| (v.voa, v.vid, v.instance_id);
        c.vlinks.retain(|x| !x.inherited || key(x) != key(&v));
        c.vlinks.push(Rc::new(v));
    } else {
        return p.syntax_error();
    }
    Ok(())
}

fn default_cost(p: &mut Parser<'_>) -> CfResult<u32> {
    p.expr_range(1, LSINFINITY - 1, &format!("Default cost must be in range 1-{}", LSINFINITY - 1))
}

/// Aggregate of an area (`pref_item`).
fn area_net(p: &mut Parser<'_>, list: &mut Vec<AreaNetConfig>) -> CfResult {
    let mut n = AreaNetConfig { prefix: p.net_ip()?, tag: 0, hidden: false };
    if p.eat_kw("hidden")? {
        n.hidden = true;
    } else if p.eat_kw("tag")? {
        n.tag = p.expr()?;
    }
    list.push(n);
    Ok(())
}

fn stubnet(p: &mut Parser<'_>) -> CfResult<StubnetConfig> {
    let mut n = StubnetConfig { prefix: p.net_ip()?, cost: 10, hidden: false, summary: false };
    p.opt_block(|p| {
        if p.eat_kw("hidden")? {
            n.hidden = p.bool()?;
        } else if p.eat_kw("summary")? {
            n.summary = p.bool()?;
        } else if p.eat_kw("cost")? {
            n.cost = p.expr_clamped(0, 0xffff, "Stubnet cost")?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    Ok(n)
}

fn area_finish(p: &Parser<'_>, a: &mut AreaConfig) -> CfResult {
    // RFC 3101 2.7 and appendix D: summaries are imported to NSSAs by default. The default route
    // is a type 7 LSA then (2.4), otherwise a summary.
    a.summary = a.summary_set.unwrap_or(a.ty == AreaType::Nssa);
    a.default_nssa = a.default_nssa_set.unwrap_or(a.ty == AreaType::Nssa && a.summary);
    if a.id == 0 && a.ty != AreaType::Normal {
        return p.err("Backbone area cannot be stub/NSSA");
    }
    if a.summary && a.ty == AreaType::Normal {
        return p.err("Only stub/NSSA areas can use summary propagation");
    }
    if a.default_nssa && (a.ty != AreaType::Nssa || !a.summary) {
        return p.err("Only NSSA areas with summary propagation can use NSSA default route");
    }
    if a.default_cost & LSA_EXT3_EBIT != 0 && !a.default_nssa {
        return p.err("Only NSSA default route can use type 2 metric");
    }
    Ok(())
}

// Interfaces

fn iface(p: &mut Parser<'_>, c: &OspfConfig) -> CfResult<OspfIfaceConfig> {
    let mut i = OspfIfaceConfig { patt: p.iface_patt(c.ospf2)?, ..OspfIfaceConfig::new() };
    if p.eat_kw("instance")? {
        i.instance_id = Some(instance_id(p)?);
    }
    let mut passwords = vec![];
    p.opt_block(|p| {
        if iface_item(p, c, &mut i)? || common_iface_item(p, c, &mut i, &mut passwords)? {
            Ok(())
        } else {
            p.syntax_error()
        }
    })?;
    iface_finish(p, c, &mut i, passwords)?;
    Ok(i)
}

fn vlink(p: &mut Parser<'_>, c: &OspfConfig, area: u32) -> CfResult<OspfIfaceConfig> {
    let id = p.idval()?;
    if area == 0 {
        return p.err("Virtual link cannot be in backbone");
    }
    let mut v = OspfIfaceConfig::new_vlink(area, id);
    if p.eat_kw("instance")? {
        v.instance_id = Some(instance_id(p)?);
    }
    let mut passwords = vec![];
    p.opt_block(|p| {
        if common_iface_item(p, c, &mut v, &mut passwords)? || tx_class_item(p, &mut v)? {
            Ok(())
        } else {
            p.syntax_error()
        }
    })?;
    iface_finish(p, c, &mut v, passwords)?;
    Ok(v)
}

/// Options of both interfaces and virtual links.
fn common_iface_item(
    p: &mut Parser<'_>,
    c: &OspfConfig,
    i: &mut OspfIfaceConfig,
    passwords: &mut Vec<Password>,
) -> CfResult<bool> {
    if p.eat_kw("hello")? {
        i.helloint = p.expr_range(1, 65535, "Hello interval must be in range 1-65535")?;
    } else if p.eat_kw("retransmit")? {
        i.rxmtint = p.expr_range(2, u32::MAX, "Retransmit int must be greater than one")?;
    } else if p.eat_kws(&["transmit", "delay"])? {
        i.inftransdelay = p.expr_range(1, 65535, "Transmit delay must be in range 1-65535")?;
    } else if p.eat_kw("wait")? {
        i.waitint = p.expr_range(2, u32::MAX, "Wait interval must be greater than one")?;
    } else if p.eat_kws(&["dead", "count"])? {
        i.deadc = p.expr_range(2, u32::MAX, "Dead count must be greater than one")?;
    } else if p.eat_kw("dead")? {
        i.deadint = p.expr_range(2, u32::MAX, "Dead interval must be greater than one")?;
    } else if p.eat_kw("authentication")? {
        i.autype = match p.one_of(&["none", "simple", "cryptographic"])? {
            Some(0) => AuthType::None,
            Some(1) => {
                need_v2(p, c, "Plaintext authentication not supported in OSPFv3")?;
                AuthType::Simple
            }
            Some(_) => AuthType::Crypt,
            None => return p.syntax_error(),
        };
    } else if p.at_password_list() {
        p.password_list(passwords)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Properties of sent packets.
fn tx_class_item(p: &mut Parser<'_>, i: &mut OspfIfaceConfig) -> CfResult<bool> {
    if !p.eat_kw("tx")? {
        return Ok(false);
    }
    if p.eat_kw("priority")? {
        i.tx_priority = p.expr()? as i32;
    } else {
        let Some(tos) = p.tos()? else { return p.syntax_error() };
        i.tx_tos = tos;
    }
    Ok(true)
}

fn iface_item(p: &mut Parser<'_>, c: &OspfConfig, i: &mut OspfIfaceConfig) -> CfResult<bool> {
    if p.eat_kw("cost")? {
        i.cost = p.expr_range(1, 65535, "Cost must be in range 1-65535")?;
    } else if p.eat_kw("poll")? {
        i.pollint = p.expr_range(1, u32::MAX, "Poll int must be greater than zero")?;
    } else if p.eat_kw("type")? {
        i.ty = Some(iface_type(p)?);
    } else if p.eat_kws(&["real", "broadcast"])? {
        i.real_bcast = p.bool()?;
        need_v2(p, c, "Real broadcast option requires OSPFv2")?;
    } else if p.eat_kws(&["ptp", "netmask"])? {
        i.ptp_netmask = Some(p.bool()?);
        need_v2(p, c, "PtP netmask option requires OSPFv2")?;
    } else if p.eat_kws(&["ptp", "address"])? {
        i.ptp_address = Some(p.bool()?);
        need_v2(p, c, "PtP address option requires OSPFv2")?;
    } else if p.eat_kws(&["ptp", "peer"])? {
        i.ptp_peer = p.bool()?;
    } else if p.eat_kw("priority")? {
        i.priority = p.expr_range(0, 255, "Priority must be in range 0-255")? as u8;
    } else if p.eat_kws(&["strict", "nonbroadcast"])? {
        i.strictnbma = p.bool()?;
    } else if p.eat_kw("stub")? {
        i.stub = p.bool()?;
    } else if p.eat_kws(&["check", "link"])? {
        i.check_link = p.bool()?;
    } else if p.eat_kws(&["ecmp", "weight"])? {
        i.ecmp_weight = (p.expr_range(1, 256, "ECMP weight must be in range 1-256")? - 1) as u8;
    } else if p.eat_kws(&["link", "lsa", "suppression"])? {
        i.link_lsa_suppression = p.bool()?;
        need_v3(p, c, "Link LSA suppression option requires OSPFv3")?;
    } else if p.eat_kws(&["link", "damping"])? {
        i.link_damping = parse_damping(p)?;
    } else if p.eat_kws(&["neighbor", "damping"])? {
        i.neighbor_damping = parse_damping(p)?;
    } else if p.eat_kw("neighbors")? {
        p.block(|p| {
            let ip = p.ipa()?;
            i.nbma.push(NbmaConfig { ip, eligible: p.eat_kw("eligible")? });
            Ok(())
        })?;
    } else if p.eat_kws(&["rx", "buffer"])? {
        i.rx_buffer = match p.one_of(&["normal", "large"])? {
            Some(0) => 0,
            Some(_) => MAX_PKT_SIZE,
            None => p.expr_range(MIN_PKT_SIZE, MAX_PKT_SIZE, "Buffer size must be in range 256-65535")?,
        };
    } else if p.eat_kws(&["tx", "length"])? {
        i.tx_length = p.expr_range(MIN_PKT_SIZE, MAX_PKT_SIZE, "TX length must be in range 256-65535")?;
    } else if p.eat_kws(&["ttl", "security"])? {
        i.ttl_security = if p.eat_kws(&["tx", "only"])? {
            TtlSecurity::TxOnly
        } else if p.bool()? {
            TtlSecurity::On
        } else {
            TtlSecurity::Off
        };
    } else if p.eat_kw("bfd")? {
        i.bfd = p.bool()?;
    } else if p.eat_kw("secondary")? {
        i.secondary = p.bool()?;
    } else {
        return Ok(te_item(p, c, i)? || tx_class_item(p, i)?);
    }
    Ok(true)
}

/// Attributes for traffic engineering
fn te_item(p: &mut Parser<'_>, c: &OspfConfig, i: &mut OspfIfaceConfig) -> CfResult<bool> {
    if p.eat_kws(&["te", "metric"])? {
        i.te_metric = Some(p.expr_range(1, u32::MAX, "TE metric must be greater than zero")?);
    } else if p.eat_kws(&["admin", "group"])? {
        i.admin_groups = Groups::default();
        parse_groups(p, &mut i.admin_groups)?;
    } else if p.eat_kw("srlg")? {
        i.srlg = parse_numbers(p, |p| p.expr())?;
        if i.srlg.len() > MAX_SRLG {
            return p.err(format!("At most {MAX_SRLG} shared risk link groups are possible"));
        }
    } else {
        return Ok(false);
    }
    need_v2(p, c, TE_NEEDS_V2)?;
    Ok(true)
}

fn iface_type(p: &mut Parser<'_>) -> CfResult<IfaceType> {
    const TYPES: [(&str, IfaceType); 8] = [
        ("broadcast", IfaceType::Bcast),
        ("bcast", IfaceType::Bcast),
        ("nonbroadcast", IfaceType::Nbma),
        ("nbma", IfaceType::Nbma),
        ("pointopoint", IfaceType::Ptp),
        ("ptp", IfaceType::Ptp),
        ("pointomultipoint", IfaceType::Ptmp),
        ("ptmp", IfaceType::Ptmp),
    ];
    match p.one_of(&TYPES.map(|t| t.0))? {
        Some(i) => Ok(TYPES[i].1),
        None => p.syntax_error(),
    }
}

/// `ospf_iface_finish`
fn iface_finish(
    p: &Parser<'_>,
    c: &OspfConfig,
    i: &mut OspfIfaceConfig,
    mut passwords: Vec<Password>,
) -> CfResult {
    let from_hello = i.deadc.saturating_mul(i.helloint);
    if i.deadint == 0 {
        i.deadint = from_hello;
    }
    if !c.ospf2 && i.deadint > 0xffff {
        p.warn(format!("Dead interval {} does not fit to OSPFv3 packets, using 65535", i.deadint));
        i.deadint = 0xffff;
    }
    // RFC 2328 9, Wait Timer
    if i.waitint == 0 {
        i.waitint = i.deadint;
    }
    let crypt = i.autype == AuthType::Crypt;
    if c.ospf2 && crypt && i.helloint < 5 {
        p.warn(
            "Hello or poll interval less that 5 makes cryptographic authentication prone to replay attacks",
        );
    }
    match (i.autype, passwords.is_empty()) {
        (AuthType::None, false) => {
            p.warn("Password option without authentication option does not make sense")
        }
        (AuthType::Simple | AuthType::Crypt, true) => {
            p.warn("Authentication option without password option does not make sense")
        }
        _ => {}
    }
    for pass in &mut passwords {
        if pass.alg.is_some() && !crypt {
            return p.err("Password algorithm option requires cryptographic authentication");
        }
        if crypt {
            let default = if c.ospf2 { MacAlg::Md5 } else { MacAlg::HmacSha256 };
            let alg = *pass.alg.get_or_insert(default);
            if !c.ospf2 && !alg.is_hmac() {
                return p.err("Keyed hash algorithms are not allowed, use HMAC algorithms");
            }
        }
    }
    i.passwords = Rc::new(passwords);
    Ok(())
}

// Protocol

/// `ospf_proto_finish`
pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    check_template(p, cf)?;
    if !cf.is_template {
        proto_finish(p, cf)?;
    }
    let c = cf.spec_mut::<OspfConfig>();
    for a in &mut c.areas {
        let a = Rc::make_mut(a);
        a.ty_set = false;
        a.ifaces.iter_mut().for_each(|i| Rc::make_mut(i).inherited = true);
    }
    c.vlinks.iter_mut().for_each(|v| Rc::make_mut(v).inherited = true);
    Ok(())
}

fn proto_finish(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    let ospf2 = cf.spec::<OspfConfig>().ospf2;
    if cf.main_channel().is_none() {
        let ty = if ospf2 { NetType::Ip4 } else { NetType::Ip6 };
        cf.net_type = Some(ty);
        p.default_channel(cf, ty)?;
    }
    let net_type = cf.net_type;
    let exports = cf.main_channel().is_some_and(|c| !matches!(c.out_filter, FilterRef::Reject));

    let c = cf.spec_mut::<OspfConfig>();
    if let Some(id) = c.instance_id {
        each_iface(c, |i| _ = i.instance_id.get_or_insert(id));
    }
    if !ospf2 {
        check_address_family(p, c, net_type == Some(NetType::Ip4))?;
    }
    each_iface(c, |i| _ = i.instance_id.get_or_insert(0));

    if c.areas.is_empty() {
        return p.err("No configured areas in OSPF");
    }
    let is_single = c.areas.len() == 1;
    c.abr = !is_single;
    // Route export or NSSA translation (RFC 3101 3.1)
    c.asbr = exports || (c.abr && c.areas.iter().any(|a| a.ty == AreaType::Nssa));
    if c.abr && !c.areas.iter().any(|a| a.id == 0) {
        c.areas.insert(0, Rc::new(AreaConfig::new(0)));
    }
    if is_single && !c.vlinks.is_empty() {
        return p.err("Vlinks cannot be used on single area router");
    }
    if c.asbr && is_single && c.areas[0].ty == AreaType::Stub {
        return p.err("ASBR must be in non-stub area");
    }
    let has_te =
        |i: &Rc<OspfIfaceConfig>| i.te_metric.is_some() || !i.admin_groups.is_empty() || !i.srlg.is_empty();
    if !c.traffic_engineering && c.areas.iter().flat_map(|a| &a.ifaces).any(has_te) {
        p.warn("Metric, groups and SRLG of links do not make sense without option traffic engineering");
    }
    check_prefixes(p, c, net_type);
    check_vlinks(p, c);
    // OSPFv3 has no link states for others yet.
    cf.ls_areas = ospf2.then(|| cf.spec::<OspfConfig>().areas.iter().map(|a| a.id).collect());
    Ok(())
}

fn each_iface(c: &mut OspfConfig, mut f: impl FnMut(&mut OspfIfaceConfig)) {
    let ifaces = c.areas.iter_mut().flat_map(|a| Rc::make_mut(a).ifaces.iter_mut());
    ifaces.chain(&mut c.vlinks).for_each(|i| f(Rc::make_mut(i)));
}

/// Rules of RFC 5838 for instance IDs.
fn check_address_family(p: &Parser<'_>, c: &mut OspfConfig, ipv4: bool) -> CfResult {
    if !c.af_ext {
        if ipv4 || c.af_mc {
            return p.err("Different channel type");
        }
        return Ok(());
    }
    // 2.1 - instance IDs based on AFs
    let base = if ipv4 { 64 } else { 0 } + if c.af_mc { 32 } else { 0 };
    let is_valid = |id: u8| (base..base + 32).contains(&id);
    for i in c.areas.iter_mut().flat_map(|a| Rc::make_mut(a).ifaces.iter_mut()) {
        match i.instance_id {
            None => Rc::make_mut(i).instance_id = Some(base),
            Some(id @ 128..) => p.warn(format!("Instance ID {id} from unassigned/private range")),
            Some(id) if !is_valid(id) => {
                return p.err(format!("Instance ID {id} invalid for given channel type"));
            }
            Some(_) => {}
        }
    }
    // 2.8 - vlinks limited to IPv6 unicast
    if (ipv4 || c.af_mc) && !c.vlinks.is_empty() {
        return p.err("Vlinks not supported in AFs other than IPv6 unicast");
    }
    for id in c.vlinks.iter().filter_map(|v| v.instance_id) {
        if id >= 128 {
            p.warn(format!("Instance ID {id} from unassigned/private range"));
        } else if !is_valid(id) {
            p.warn(format!("Instance ID {id} of a virtual link invalid for given channel type"));
        }
    }
    Ok(())
}

/// Networks of the other family have no meaning, but the original accepts them.
fn check_prefixes(p: &Parser<'_>, c: &mut OspfConfig, ty: Option<NetType>) {
    for a in c.areas.iter_mut().map(Rc::make_mut) {
        let area = RouterId(a.id);
        let is_usable = |n: &NetAddr| {
            let ok = Some(n.net_type()) == ty;
            if !ok {
                p.warn(format!("Network {n} in area {area} ignored, incompatible with channel type"));
            }
            ok
        };
        a.networks.retain(|n| is_usable(&n.prefix));
        a.external.retain(|n| is_usable(&n.prefix));
        a.stubnets.retain(|n| is_usable(&n.prefix));
    }
}

/// Packets of virtual links are not accepted from stub areas.
fn check_vlinks(p: &Parser<'_>, c: &mut OspfConfig) {
    let areas = &c.areas;
    c.vlinks.retain(|v| {
        let ok = areas.iter().any(|a| a.id == v.voa && a.ty == AreaType::Normal);
        if !ok {
            let (vid, voa) = (RouterId(v.vid), RouterId(v.voa));
            p.warn(format!("Virtual link to {vid} ignored, area {voa} is a stub/NSSA one"));
        }
        ok
    });
}
