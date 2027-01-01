//! Grammar of the BGP protocol block (`proto/bgp/config.Y`).

use super::*;
use bird_core::bfd::BFD_MODE_GRACEFUL;

/// Symbols are at most 64 characters long, including digits of the counter.
const MAX_DYNAMIC_NAME: usize = 64 - 16;
/// Times of graceful restarts have 12 and 24 bits in capabilities.
const GR_TIME_MAX: u32 = (1 << 12) - 1;
const LLGR_TIME_MAX: u32 = (1 << 24) - 1;

type Words = &'static [&'static str];
/// Options with the common syntax `words value;`.
type Flag = (Words, fn(&mut BgpConfig) -> &mut bool);
type Number = (Words, fn(&mut BgpConfig) -> &mut u32);
/// Options with a limited range and the message for other values.
type Ranged = (Words, u32, u32, &'static str, fn(&mut BgpConfig) -> &mut u32);

const FLAGS: &[Flag] = &[
    (&["onlink"], |c| &mut c.onlink),
    (&["rr", "client"], |c| &mut c.rr_client),
    (&["rs", "client"], |c| &mut c.rs_client),
    (&["confederation", "member"], |c| &mut c.confederation_member),
    (&["strict", "bind"], |c| &mut c.strict_bind),
    (&["free", "bind"], |c| &mut c.free_bind),
    (&["path", "metric"], |c| &mut c.compare_path_lengths),
    (&["med", "metric"], |c| &mut c.med_metric),
    (&["igp", "metric"], |c| &mut c.igp_metric),
    (&["prefer", "older"], |c| &mut c.prefer_older),
    (&["disable", "after", "error"], |c| &mut c.disable_after_error),
    (&["refusal", "damping"], |c| &mut c.refusal_damping),
    (&["enable", "route", "refresh"], |c| &mut c.enable_refresh),
    (&["enable", "enhanced", "route", "refresh"], |c| &mut c.enable_enhanced_refresh),
    (&["enable", "as4"], |c| &mut c.enable_as4),
    (&["enable", "extended", "messages"], |c| &mut c.enable_extended_messages),
    (&["advertise", "hostname"], |c| &mut c.enable_hostname),
    (&["require", "route", "refresh"], |c| &mut c.require_refresh),
    (&["require", "enhanced", "route", "refresh"], |c| &mut c.require_enhanced_refresh),
    (&["require", "as4"], |c| &mut c.require_as4),
    (&["require", "extended", "messages"], |c| &mut c.require_extended_messages),
    (&["require", "hostname"], |c| &mut c.require_hostname),
    (&["require", "graceful", "restart"], |c| &mut c.require_gr),
    (&["require", "long", "lived", "graceful", "restart"], |c| &mut c.require_llgr),
    (&["require", "roles"], |c| &mut c.require_roles),
    (&["setkey"], |c| &mut c.setkey),
    (&["passive"], |c| &mut c.passive),
    (&["allow", "local", "cluster", "id"], |c| &mut c.allow_local_cluster),
    (&["allow", "bgp_local_pref"], |c| &mut c.allow_local_pref),
    (&["allow", "bgp_med"], |c| &mut c.allow_med),
    (&["allow", "as", "sets"], |c| &mut c.allow_as_sets),
    (&["allow", "missing", "keepalive"], |c| &mut c.allow_missing_keepalive),
    (&["graceful", "restart", "notification"], |c| &mut c.gr_notification),
    (&["hold", "timer", "graceful"], |c| &mut c.hold_timer_graceful),
    (&["ttl", "security"], |c| &mut c.ttl_security),
    (&["enforce", "first", "as"], |c| &mut c.enforce_first_as),
    (&["dynamic", "release"], |c| &mut c.dynamic_release),
];

const NUMBERS: &[Number] = &[
    (&["confederation"], |c| &mut c.confederation),
    (&["min", "hold", "time"], |c| &mut c.min_hold_time),
    (&["startup", "hold", "time"], |c| &mut c.initial_hold_time),
    (&["default", "bgp_med"], |c| &mut c.default_med),
    (&["default", "bgp_local_pref"], |c| &mut c.default_local_pref),
    (&["connect", "delay", "time"], |c| &mut c.connect_delay_time),
    (&["connect", "retry", "time"], |c| &mut c.connect_retry_time),
    (&["min", "keepalive", "time"], |c| &mut c.min_keepalive_time),
    (&["error", "forget", "time"], |c| &mut c.error_amnesia_time),
    (&["dynamic", "limit"], |c| &mut c.dynamic_limit),
    (&["dynamic", "idle", "time"], |c| &mut c.dynamic_idle_time),
];

const RANGED: &[Ranged] = &[
    (&["dynamic", "name", "digits"], 0, 10, "Dynamic name digits must be at most 10", |c| {
        &mut c.dynamic_name_digits
    }),
    (&["keepalive", "time"], 1, 0xffff, "Keepalive time must be in range 1-65535", |c| {
        &mut c.keepalive_time
    }),
    (
        &["graceful", "restart", "time"],
        0,
        GR_TIME_MAX,
        "Graceful restart time must be less than 4096",
        |c| &mut c.gr_time,
    ),
    (
        &["min", "graceful", "restart", "time"],
        0,
        GR_TIME_MAX,
        "Min graceful restart time must be less than 4096",
        |c| &mut c.min_gr_time,
    ),
    (
        &["max", "graceful", "restart", "time"],
        0,
        GR_TIME_MAX,
        "Max graceful restart time must be less than 4096",
        |c| &mut c.max_gr_time,
    ),
    (
        &["long", "lived", "stale", "time"],
        0,
        LLGR_TIME_MAX,
        "Long-lived stale time must be less than 2^24",
        |c| &mut c.llgr_time,
    ),
    (
        &["min", "long", "lived", "stale", "time"],
        0,
        LLGR_TIME_MAX,
        "Min long-lived stale time must be less than 2^24",
        |c| &mut c.min_llgr_time,
    ),
    (
        &["max", "long", "lived", "stale", "time"],
        0,
        LLGR_TIME_MAX,
        "Max long-lived stale time must be less than 2^24",
        |c| &mut c.max_llgr_time,
    ),
];

const CEASE_FLAGS: &[(Words, CeaseMask)] = &[
    (&["cease"], CeaseMask::OTHER),
    (&["prefix", "limit", "hit"], CeaseMask::PREFIX_LIMIT),
    (&["administrative", "shutdown"], CeaseMask::ADMIN_SHUTDOWN),
    (&["peer", "deconfigured"], CeaseMask::DECONFIGURED),
    (&["administrative", "reset"], CeaseMask::ADMIN_RESET),
    (&["connection", "rejected"], CeaseMask::REJECTED),
    (&["configuration", "change"], CeaseMask::CONFIG_CHANGE),
    (&["connection", "collision"], CeaseMask::COLLISION),
    (&["out", "of", "resources"], CeaseMask::OUT_OF_RESOURCES),
    (&["hard", "reset"], CeaseMask::HARD_RESET),
    (&["bfd", "down"], CeaseMask::BFD_DOWN),
];

const ROLES: &[(&str, Role)] = &[
    ("peer", Role::Peer),
    ("provider", Role::Provider),
    ("customer", Role::Customer),
    ("rs_server", Role::RsServer),
    ("rs_client", Role::RsClient),
];

/// Longer sequences go first.
const FAMILIES: &[(Words, Afi)] = &[
    (&["ipv4", "multicast"], Afi::IPV4_MC),
    (&["ipv4", "mpls"], Afi::IPV4_MPLS),
    (&["ipv4"], Afi::IPV4),
    (&["ipv6", "multicast"], Afi::IPV6_MC),
    (&["ipv6", "mpls"], Afi::IPV6_MPLS),
    (&["ipv6"], Afi::IPV6),
    (&["vpn4", "mpls"], Afi::VPN4_MPLS),
    (&["vpn4", "multicast"], Afi::VPN4_MC),
    (&["vpn6", "mpls"], Afi::VPN6_MPLS),
    (&["vpn6", "multicast"], Afi::VPN6_MC),
    (&["flow4"], Afi::FLOW4),
    (&["flow6"], Afi::FLOW6),
    (&["evpn"], Afi::EVPN),
];

pub fn parse_start(_: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    cf.spec = Box::new(Rc::new(BgpConfig::default()));
    cf.check_soft = Some(crate::reconf::check_soft_import);
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if let Some(desc) = family(p)? {
        channel(p, cf, desc)?;
        return Ok(true);
    }
    // Channels of other types would be taken by common items.
    const OTHER_TYPES: &[&str] = &["roa4", "roa6", "vpn4", "vpn6", "eth", "aspa"];
    if OTHER_TYPES.iter().any(|k| p.at_kw(k)) {
        return p.syntax_error();
    }
    let name = cf.name.clone();
    session_item(p, &name, Rc::make_mut(cf.spec_mut::<Rc<BgpConfig>>()))
}

fn session_item(p: &mut Parser<'_>, name: &str, c: &mut BgpConfig) -> CfResult<bool> {
    Ok(neighbor_item(p, c)? || special_item(p, name, c)? || table_item(p, c)?)
}

/// Options described by tables.
fn table_item(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult<bool> {
    for (words, field) in FLAGS {
        if p.eat_kws(words)? {
            *field(c) = p.bool()?;
            return Ok(true);
        }
    }
    for (words, lo, hi, msg, field) in RANGED {
        if p.eat_kws(words)? {
            *field(c) = p.expr_range(*lo, *hi, msg)?;
            return Ok(true);
        }
    }
    for (words, field) in NUMBERS {
        if p.eat_kws(words)? {
            *field(c) = p.expr()?;
            return Ok(true);
        }
    }
    Ok(false)
}

/// Addresses, ports and AS numbers of both sides.
fn neighbor_item(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult<bool> {
    if p.eat_kw("local")? {
        if p.eat_kw("role")? {
            c.local_role = Some(role(p)?);
        } else {
            if at_ipa(p) {
                c.local_ip = p.ipa()?;
                if let Some(i) = p.ipa_scope()? {
                    c.iface = Some(i);
                }
            }
            local_options(p, c)?;
        }
    } else if p.eat_kw("neighbor")? {
        if p.eat_kw("range")? {
            let range = p.net_ip()?;
            neighbor_options(p, c)?;
            check_one_neighbor(p, c)?;
            c.remote_range = Some(range);
        } else if at_ipa(p) {
            let ip = p.ipa()?;
            // Only an omitted address may leave the neighbor open for a later declaration.
            if ip.is_zero2() {
                return p.err("Unspecified neighbor address");
            }
            let iface = p.ipa_scope()?;
            neighbor_options(p, c)?;
            check_one_neighbor(p, c)?;
            c.remote_ip = ip;
            if iface.is_some() {
                c.iface = iface;
            }
        } else {
            neighbor_options(p, c)?;
        }
    } else if p.eat_kws(&["source", "address"])? {
        c.local_ip = p.ipa()?;
    } else if p.eat_kws(&["interface", "range"])? {
        c.ipatt = Some(Rc::new(p.iface_patt(false)?));
    } else if p.eat_kw("interface")? {
        let name = p.text()?;
        c.iface = Some(p.iface_ref(name));
    } else {
        return Ok(false);
    }
    Ok(true)
}
fn at_ipa(p: &Parser<'_>) -> bool {
    matches!(p.peek(), Tok::Ip4(_) | Tok::Ip6(_)) || p.at_conf_expr()
}
fn check_one_neighbor(p: &Parser<'_>, c: &BgpConfig) -> CfResult {
    if !c.remote_ip.is_zero() || c.remote_range.is_some() {
        return p.err("Only one neighbor per BGP instance is allowed");
    }
    Ok(())
}
fn port(p: &mut Parser<'_>) -> CfResult<u16> {
    Ok(p.expr_range(1, 0xffff, "Invalid port number")? as u16)
}
fn local_options(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult {
    loop {
        if p.eat_kw("port")? {
            c.local_port = port(p)?;
        } else if p.eat_kw("as")? {
            c.local_as = p.expr()?;
        } else {
            return Ok(());
        }
    }
}
fn neighbor_options(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult {
    loop {
        if p.eat_kw("port")? {
            c.remote_port = port(p)?;
        } else if p.eat_kw("as")? {
            c.remote_as = p.expr()?;
        } else if p.eat_kw("internal")? {
            c.peer_type = Some(PeerType::Internal);
        } else if p.eat_kw("external")? {
            c.peer_type = Some(PeerType::External);
        } else if p.eat_kw("onlink")? {
            c.onlink = true;
        } else {
            return Ok(());
        }
    }
}
fn role(p: &mut Parser<'_>) -> CfResult<Role> {
    match p.one_of(&ROLES.iter().map(|r| r.0).collect::<Vec<_>>())? {
        Some(i) => Ok(ROLES[i].1),
        None => p.syntax_error(),
    }
}

/// Options with a syntax of their own.
fn special_item(p: &mut Parser<'_>, name: &str, c: &mut BgpConfig) -> CfResult<bool> {
    if p.eat_kws(&["rr", "cluster", "id"])? {
        c.rr_cluster_id = p.idval()?;
    } else if p.eat_kws(&["hold", "time"])? {
        let t = p.expr()?;
        if matches!(t, 1 | 2) || t > 0xffff {
            return p.err("Hold time must be in range 3-65535 or zero");
        }
        c.hold_time = t;
    } else if p.eat_kws(&["send", "hold", "time"])? {
        c.send_hold_time = match p.one_of(&["standard", "double"])? {
            Some(0) => SendHold::Standard,
            Some(_) => SendHold::Double,
            // The original stores it as a signed number.
            None => i32::try_from(p.expr()?).map_or(SendHold::Double, |t| SendHold::Time(t as u32)),
        };
    } else if p.eat_kw("direct")? {
        (c.multihop, c.multihop_is_set) = (None, true);
    } else if p.eat_kw("multihop")? {
        let msg = "Multihop must be in range 1-255";
        let hops = if p.at_expr() { p.expr_range(1, 255, msg)? as u8 } else { DEFAULT_MULTIHOP };
        (c.multihop, c.multihop_is_set) = (Some(hops), true);
    } else if p.at_kws(&["dynamic", "name"])? && !p.at_kws(&["dynamic", "name", "digits"])? {
        p.eat_kws(&["dynamic", "name"])?;
        c.dynamic_name = dynamic_name(p)?;
    } else if p.eat_kws(&["start", "delay", "time"])? {
        c.connect_delay_time = p.expr()?;
        p.warn(format!("{name}: Start delay time option is deprecated, use connect delay time"));
    } else if p.eat_kws(&["error", "wait", "time"])? {
        c.error_delay_time_min = p.expr()?;
        p.expect(",")?;
        c.error_delay_time_max = p.expr()?;
    } else if p.eat_kws(&["disable", "after", "cease"])? {
        c.disable_after_cease = cease_mask(p)?;
    } else if p.eat_kws(&["disable", "rx"])? {
        c.disable_rx = p.bool()?;
        if c.disable_rx {
            p.warn(format!("{name}: Option 'disable rx' is intended only for testing"));
        }
    } else if p.eat_kw("capabilities")? {
        c.capabilities = if p.bool()? { CapMode::On } else { CapMode::Off };
    } else if p.eat_kws(&["advertise", "domain"])? {
        c.domain = Some(p.text()?);
    } else if p.eat_kws(&["allow", "local", "as"])? {
        c.allow_local_as = if p.at_expr() { p.expr()? } else { u32::MAX };
    } else if p.eat_kws(&["deterministic", "med"])? {
        (c.deterministic_med, c.deterministic_med_is_set) = (p.bool()?, true);
    } else if p.eat_kws(&["interpret", "communities"])? {
        c.interpret_communities = Some(p.bool()?);
    } else if p.eat_kws(&["check", "link"])? {
        (c.check_link, c.check_link_is_set) = (p.bool()?, true);
    } else {
        return Ok(restart_item(p, c)? || auth_item(p, c)? || bfd_item(p, c)?);
    }
    Ok(true)
}

fn dynamic_name(p: &mut Parser<'_>) -> CfResult<Rc<str>> {
    let name = p.text()?;
    if name.contains('%') {
        return p.err("Forbidden character '%' in dynamic name");
    }
    if name.len() > MAX_DYNAMIC_NAME {
        return p.err("Dynamic name too long");
    }
    Ok(name)
}

fn cease_mask(p: &mut Parser<'_>) -> CfResult<CeaseMask> {
    if !p.eat("{")? {
        // A collision is a part of normal operation.
        let all = CeaseMask::all() - CeaseMask::COLLISION;
        return Ok(if p.bool()? { all } else { CeaseMask::empty() });
    }
    let mut mask = CeaseMask::empty();
    'list: loop {
        for (words, flag) in CEASE_FLAGS {
            if p.eat_kws(words)? {
                mask |= *flag;
                if p.eat(",")? {
                    continue 'list;
                }
                break 'list;
            }
        }
        return p.syntax_error();
    }
    p.expect("}")?;
    Ok(mask)
}

/// Modes of the graceful restart.
fn restart_item(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult<bool> {
    // Longer options with the same beginning are in tables.
    let has_value = |p: &mut Parser<'_>, words: &[&str]| -> CfResult<bool> {
        let Tok::Ident(w) = p.peek_nth(words.len())?.clone() else { return Ok(true) };
        Ok(!matches!(&*w, "time" | "stale" | "notification") || p.lookup(&w).is_some())
    };
    let regular = &["graceful", "restart"];
    let long_lived = &["long", "lived", "graceful", "restart"];
    if p.at_kws(regular)? && has_value(p, regular)? {
        p.eat_kws(regular)?;
        c.gr_mode = restart_mode(p)?;
    } else if p.eat_kws(long_lived)? {
        (c.llgr_mode, c.llgr_mode_is_set) = (restart_mode(p)?, true);
    } else if p.eat_kws(&["graceful", "restart", "stale", "time"])? {
        c.stale_time = Some(p.expr()?);
    } else {
        return Ok(false);
    }
    Ok(true)
}
fn restart_mode(p: &mut Parser<'_>) -> CfResult<GrMode> {
    if p.eat_kw("aware")? {
        return Ok(GrMode::Aware);
    }
    Ok(if p.bool()? { GrMode::Able } else { GrMode::Off })
}

fn bfd_item(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult<bool> {
    if !p.eat_kw("bfd")? {
        return Ok(false);
    }
    if p.eat_kw("graceful")? {
        c.bfd.get_or_insert_default().mode = BFD_MODE_GRACEFUL;
    } else if p.at("{") {
        p.bfd_options(c.bfd.get_or_insert_default())?;
    } else if p.bool()? {
        c.bfd.get_or_insert_default();
    } else {
        c.bfd = None;
    }
    Ok(true)
}

fn auth_item(p: &mut Parser<'_>, c: &mut BgpConfig) -> CfResult<bool> {
    if p.eat_kw("authentication")? {
        c.auth_type = match p.one_of(&["none", "md5", "ao"])? {
            Some(0) => AuthType::None,
            Some(1) => AuthType::Md5,
            Some(_) => AuthType::Ao,
            None => return p.syntax_error(),
        };
    } else if p.eat_kw("password")? {
        c.password = Some(p.text()?);
    } else if p.eat_kw("keys")? {
        let keys = p.ao_keys()?;
        if !keys.is_empty() {
            c.ao_keys = keys;
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}

// Channels

fn family(p: &mut Parser<'_>) -> CfResult<Option<&'static AfDesc>> {
    for (words, afi) in FAMILIES {
        if p.eat_kws(words)? {
            return Ok(afi.desc());
        }
    }
    Ok(None)
}

fn channel(p: &mut Parser<'_>, cf: &mut ProtoConfig, desc: &'static AfDesc) -> CfResult {
    let mut ch = p.channel_start(cf, desc.name, desc.net)?;
    if ch.spec.is_none() {
        // Policy has to be explicit for EBGP, see `postconfig`.
        ch.in_filter = FilterRef::Undef;
        ch.out_filter = FilterRef::Undef;
        ch.ra_mode = RaMode::Undef;
        ch.spec = Some(Box::new(Rc::new(BgpChannelConfig::new(desc))));
    }
    p.opt_block(|p| {
        // Options of a template are copied when the first one is changed.
        let c = Rc::make_mut(ch.spec_mut::<Rc<BgpChannelConfig>>());
        if channel_item(p, (&cf.name, desc.name), c)? || p.channel_item(cf, &mut ch)? { Ok(()) } else { p.syntax_error() }
    })?;
    p.channel_end(cf, ch)
}

fn channel_item(p: &mut Parser<'_>, (proto, name): (&str, &str), c: &mut BgpChannelConfig) -> CfResult<bool> {
    if p.eat_kw("mandatory")? {
        c.mandatory = p.bool()?;
    } else if p.eat_kws(&["missing", "lladdr"])? {
        if p.one_of(&["self", "drop", "ignore"])?.is_none() {
            return p.syntax_error();
        }
        p.warn(format!("{proto}.{name}: Missing lladdr option is deprecated and ignored, remove it"));
    } else if p.eat_kw("gateway")? {
        c.given.gw_mode = Some(match p.one_of(&["direct", "recursive", "indirect"])? {
            Some(0) => GwMode::Direct,
            Some(1) => GwMode::Recursive,
            Some(_) => GwMode::Indirect,
            None => return p.syntax_error(),
        });
    } else if p.eat_kw("secondary")? {
        c.secondary = p.bool()?;
    } else if p.eat_kw("validate")? {
        c.given.validate = Some(p.bool()?);
        if !c.afi.is_flow() {
            return p.err("Validate option limited to flowspec channels");
        }
    } else if p.eat_kws(&["add", "paths"])? {
        c.add_path = add_paths(p)?;
    } else if p.eat_kws(&["require", "add", "paths"])? {
        c.require_add_path = p.bool()?;
    } else if at_multiple_labels(p)? {
        p.advance()?;
        p.advance()?;
        c.multiple_labels = multiple_labels(p)?;
        if !c.desc.is_labelled() {
            return p.err("Multiple labels option limited to channels with labels");
        }
    } else if p.eat_kws(&["ignore", "otc"])? {
        c.ignore_otc = p.bool()?;
    } else if p.eat_kws(&["import", "table"])? {
        c.given.import_table = Some(p.bool()?);
    } else if p.eat_kws(&["export", "table"])? {
        c.export_table = p.bool()?;
    } else if p.eat_kws(&["aigp", "originate"])? {
        (c.given.aigp, c.aigp_originate) = (Some(true), true);
    } else if p.eat_kw("aigp")? {
        (c.given.aigp, c.aigp_originate) = (Some(p.bool()?), false);
    } else if p.eat_kws(&["prefix", "sid"])? {
        c.given.prefix_sid = Some(p.bool()?);
    } else if p.eat_kws(&["advertisement", "interval"])? {
        c.adv_interval = p.expr_s_or_us()?;
    } else if p.eat_kw("cost")? {
        c.cost = p.expr_range(1, u32::MAX, "Cost must be positive")?;
    } else {
        return Ok(next_hop_item(p, c)? || restart_channel_item(p, c)? || table_channel_item(p, c)?);
    }
    Ok(true)
}

fn add_paths(p: &mut Parser<'_>) -> CfResult<AddPath> {
    Ok(match p.one_of(&["rx", "tx"])? {
        Some(0) => AddPath { rx: true, tx: false },
        Some(_) => AddPath { rx: false, tx: true },
        None if p.bool()? => AddPath::FULL,
        None => AddPath::NONE,
    })
}

/// Domains are likely to have the name `labels`, which must not hide this option.
fn at_multiple_labels(p: &mut Parser<'_>) -> CfResult<bool> {
    Ok(p.at_kw("multiple") && matches!(p.peek_nth(1)?, Tok::Ident(w) if w.eq_ignore_ascii_case("labels")))
}
fn multiple_labels(p: &mut Parser<'_>) -> CfResult<MultipleLabels> {
    if p.eat_kw("always")? {
        return Ok(MultipleLabels::Always);
    }
    if p.at_expr() {
        let msg = "Number of labels must be in range 2-8";
        return Ok(MultipleLabels::Negotiated(p.expr_range(2, MAX_LABELS as u32, msg)? as u8));
    }
    Ok(if p.bool()? { MultipleLabels::Negotiated(MAX_LABELS as u8) } else { MultipleLabels::Off })
}

fn next_hop_item(p: &mut Parser<'_>, c: &mut BgpChannelConfig) -> CfResult<bool> {
    if p.eat_kws(&["next", "hop", "address"])? {
        c.next_hop_addr = p.ipa()?;
    } else if p.eat_kws(&["next", "hop", "self"])? {
        c.next_hop_self = nh_mode(p)?;
    } else if p.eat_kws(&["next", "hop", "keep"])? {
        c.given.next_hop_keep = Some(nh_mode(p)?);
    } else if p.eat_kws(&["next", "hop", "prefer"])? {
        c.given.next_hop_prefer = Some(match p.one_of(&["global", "local"])? {
            Some(0) => NhPrefer::Global,
            Some(_) => NhPrefer::Local,
            None => return p.syntax_error(),
        });
    } else if p.eat_kws(&["link", "local", "next", "hop", "format"])? {
        c.llnh_format = match p.one_of(&["native", "single", "double"])? {
            Some(0) => LlnhFormat::Native,
            Some(1) => LlnhFormat::Single,
            Some(_) => LlnhFormat::Double,
            None => return p.syntax_error(),
        };
    } else if p.eat_kws(&["allow", "unresolved", "next", "hop"])? {
        c.allow_unresolved = p.bool()?;
    } else if p.eat_kws(&["allow", "uninstalled", "routes"])? {
        c.allow_uninstalled = p.bool()?;
    } else if p.eat_kws(&["extended", "next", "hop"])? {
        c.ext_next_hop = p.bool()?;
    } else if p.eat_kws(&["require", "extended", "next", "hop"])? {
        let applicable = c.afi.supports_ext_next_hop();
        c.require_ext_next_hop = p.bool()? && applicable;
        if !applicable {
            p.warn(if c.afi.is_ipv4() {
                "Require extended next hop option ignored for FlowSpec channels"
            } else {
                "Require extended next hop option ignored for non-IPv4 channels"
            });
        }
    } else {
        return Ok(false);
    }
    Ok(true)
}
fn nh_mode(p: &mut Parser<'_>) -> CfResult<NhMode> {
    Ok(match p.one_of(&["ibgp", "ebgp"])? {
        Some(0) => NhMode::Ibgp,
        Some(_) => NhMode::Ebgp,
        None if p.bool()? => NhMode::All,
        None => NhMode::No,
    })
}

fn restart_channel_item(p: &mut Parser<'_>, c: &mut BgpChannelConfig) -> CfResult<bool> {
    let g = &mut c.given;
    if p.eat_kws(&["graceful", "restart"])? {
        g.gr_able = Some(p.bool()?);
    } else if p.eat_kws(&["long", "lived", "graceful", "restart"])? {
        g.llgr_mode = Some(restart_mode(p)?);
    } else if p.eat_kws(&["long", "lived", "stale", "time"])? {
        g.llgr_time = Some(p.expr_range(0, LLGR_TIME_MAX, "Long-lived stale time must be less than 2^24")?);
    } else if p.eat_kws(&["min", "long", "lived", "stale", "time"])? {
        let msg = "Min long-lived stale time must be less than 2^24";
        g.min_llgr_time = Some(p.expr_range(0, LLGR_TIME_MAX, msg)?);
    } else if p.eat_kws(&["max", "long", "lived", "stale", "time"])? {
        let msg = "Max long-lived stale time must be less than 2^24";
        g.max_llgr_time = Some(p.expr_range(0, LLGR_TIME_MAX, msg)?);
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn table_channel_item(p: &mut Parser<'_>, c: &mut BgpChannelConfig) -> CfResult<bool> {
    if p.eat_kws(&["igp", "table"])? {
        if c.desc.no_igp {
            p.rtable()?;
            return p.err("IGP table not allowed here");
        }
        c.igp_tables.parse(p, "Mismatched IGP table type")?;
    } else if p.eat_kws(&["base", "table"])? {
        let t = p.rtable()?;
        if !c.afi.is_flow() {
            return p.err("Base table option limited to flowspec channels");
        }
        let expected = if c.afi == Afi::FLOW4 { NetType::Ip4 } else { NetType::Ip6 };
        if t.addr_type != expected {
            return p.err("Mismatched base table type");
        }
        c.base_table = Some(t);
    } else {
        return Ok(false);
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extended_next_hop_requirements() {
        let text = "flow4 table flows;
                    protocol bgp A { local as 65001; neighbor 192.0.2.2 as 65001;
                      ipv4 { extended next hop; require extended next hop; };
                      ipv6 { require extended next hop; };
                      flow4 { table flows; extended next hop; require extended next hop; };
                    }";
        let (cf, warnings) = bird_core::log::log_capture(|| {
            Core::new(vec![&crate::BGP]).config_parse_str("test.conf", text).unwrap()
        });
        let required = bgp_channels(&cf.protos[0]).filter(|(_, c)| c.require_ext_next_hop);
        assert_eq!(required.map(|(_, c)| c.afi).collect::<Vec<_>>(), [Afi::IPV4]);
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        assert!(warnings.iter().all(|(_, w)| w.contains("Require extended next hop option ignored")));
    }

    #[test]
    fn inherited_next_hop_keep() {
        for (option, implicit, plain) in
            [("", NhMode::RsClient, NhMode::No), ("next hop keep;", NhMode::All, NhMode::All)]
        {
            let common = format!(
                "disabled; local as 65001; neighbor 192.0.2.2 as 65002;
                 ipv6 {{ import all; export all; {option} }};"
            );
            let text = format!(
                "template bgp T {{ {common} rs client; }}
                 protocol bgp A from T {{ }}
                 protocol bgp B from A {{ rs client off; }}
                 protocol bgp C from T {{ rs client off; }}
                 protocol bgp D {{ {common} }}"
            );
            let cf = Core::new(vec![&crate::BGP]).config_parse_str("test.conf", &text).unwrap();
            let modes = cf.protos.iter().flat_map(|p| bgp_channels(p)).map(|(_, c)| c.next_hop_keep);
            assert_eq!(modes.collect::<Vec<_>>(), [implicit, plain, plain, plain]);
        }
    }

    #[test]
    fn reject_unspecified_neighbor_at_the_address() {
        let core = Core::new(vec![&crate::BGP]);
        for items in [
            "neighbor :: as 65002;",
            "neighbor 0.0.0.0 as 65002;",
            "neighbor ::ffff:0.0.0.0 as 65002;",
            "neighbor :: as 65002; neighbor 192.0.2.2;",
            "neighbor :: external; neighbor range ::/0;",
            "neighbor 192.0.2.2 as 65002; neighbor ::;",
            "neighbor range ::/0 as 65002; neighbor ::;",
            "neighbor ::%eth0 port 0;",
        ] {
            let text = format!("protocol bgp {{ local as 65001; {items} }}");
            let e = core.config_parse_str("test.conf", &text).unwrap_err();
            assert_eq!(e.msg, "Unspecified neighbor address", "{items}");
        }
        let text = "define IP0 = ::;
                    template bgp T { local as 65001; neighbor IP0 as 65002; }
                    protocol bgp A from T { neighbor 192.0.2.2; }";
        let e = core.config_parse_str("test.conf", text).unwrap_err();
        assert_eq!(e.line, 2);
        assert_eq!(e.msg, "Unspecified neighbor address");
    }

    #[test]
    fn split_neighbor_and_wildcard_addresses() {
        let text = "define IP1 = ::ffff:192.0.2.2;
                    template bgp T { local as 65001; neighbor as 65002; }
                    protocol bgp A from T { neighbor IP1; }
                    protocol bgp B { local as 65001; neighbor as 65002; neighbor 192.0.2.2; }
                    protocol bgp C from T { local ::; neighbor range ::/0; }
                    protocol bgp D from T { local 0.0.0.0; neighbor range 0.0.0.0/0; }";
        let cf = Core::new(vec![&crate::BGP]).config_parse_str("test.conf", text).unwrap();
        let peer = |i: usize| cf.protos[i].spec::<Rc<BgpConfig>>();
        for i in [0, 1] {
            assert_eq!(peer(i).remote_ip, IpAddr::parse("192.0.2.2").unwrap());
            assert_eq!(peer(i).remote_as, 65002);
        }
        for (i, addr) in [(2, IpAddr::NONE), (3, IpAddr::NONE4)] {
            assert_eq!(peer(i).local_ip, addr);
            assert_eq!(peer(i).remote_as, 65002);
            assert_eq!(peer(i).remote_range, Some(NetAddr::from_ipa(addr, 0)));
        }
    }
}
