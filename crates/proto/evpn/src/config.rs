//! Options of protocol `evpn` (`proto/evpn/config.Y`).

use crate::mobility::Limits;
use bird_core::lib::evpn::{EVPN_TAG_MAX, EVPN_VID_MAX, EVPN_VNI_MAX};
use bird_core::prelude::*;
use bird_vpn::{parse_rd, parse_targets, Direction, RdOption, Targets};

#[derive(Clone, Default)]
pub struct EvpnConfig {
    pub rd: RdOption,
    pub import_target: Option<Targets>,
    pub export_target: Option<Targets>,
    /// Options of the root VLAN, which has untagged traffic when there are others.
    pub vni: Option<u32>,
    pub vid: Option<u32>,
    pub tag: Option<u32>,
    pub encaps: Vec<Encap>,
    pub vlans: Vec<VlanRange>,
    pub limits: Limits,
}

/// Encapsulation in VXLAN, the only one which is supported.
#[derive(Clone)]
pub struct Encap {
    pub device: Option<Rc<Iface>>,
    /// Zero when it is to be learned from the device.
    pub router: IpAddr,
    /// Use it for routes which do not specify any.
    pub is_default: bool,
}

/// VLANs with consecutive numbers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct VlanRange {
    pub tag: u32,
    pub vni: u32,
    pub vid: u32,
    pub count: u32,
}

impl EvpnConfig {
    /// VLAN of untagged traffic besides others needs a network identifier, which can
    /// not be learned from a device with more of them.
    pub fn has_root(&self) -> bool {
        self.vlans.is_empty() || self.vni.is_some()
    }
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<EvpnConfig>();
    if p.eat_kw("rd")? || p.eat_kws(&["route", "distinguisher"])? {
        c.rd = parse_rd(p)?;
    } else if p.eat_kws(&["import", "target"])? {
        c.import_target = Some(parse_targets(p, Direction::Import)?);
    } else if p.eat_kws(&["export", "target"])? {
        c.export_target = Some(parse_targets(p, Direction::Export)?);
    } else if p.eat_kws(&["route", "target"])? {
        c.import_target = Some(parse_targets(p, Direction::Both)?);
        c.export_target = c.import_target.clone();
    } else if p.eat_kw("vni")? {
        c.vni = Some(p.expr_clamped(0, EVPN_VNI_MAX, "VNI")?);
    } else if p.eat_kw("vid")? {
        c.vid = Some(p.expr_range(0, EVPN_VID_MAX, "VID must be in range 0-4095")?);
    } else if p.eat_kw("tag")? {
        c.tag = Some(p.expr()?);
    } else if p.eat_kws(&["encapsulation", "vxlan"])? {
        c.encaps.push(parse_encap(p)?);
    } else if p.eat_kw("vlan")? {
        c.vlans.push(parse_vlan(p)?);
    } else if p.eat_kws(&["duplicate", "detection"])? {
        c.limits = parse_limits(p)?;
    } else {
        return channel(p, cf);
    }
    Ok(true)
}

fn parse_encap(p: &mut Parser<'_>) -> CfResult<Encap> {
    let mut e = Encap { device: None, router: IpAddr::NONE, is_default: false };
    p.opt_block(|p| {
        if p.eat_kws(&["tunnel", "device"])? {
            let name = p.text()?;
            e.device = Some(p.core.if_get_by_name(&name));
        } else if p.eat_kws(&["router", "address"])? {
            e.router = p.ipa()?;
        } else if p.eat_kw("default")? {
            e.is_default = p.bool()?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    Ok(e)
}

fn parse_vlan(p: &mut Parser<'_>) -> CfResult<VlanRange> {
    let tag = p.expr()?;
    let (mut vni, mut vid, mut count) = (None, None, 1);
    p.opt_block(|p| {
        if p.eat_kw("range")? {
            count = p.expr()?;
        } else if p.eat_kw("vni")? {
            vni = Some(p.expr_range(0, EVPN_VNI_MAX, "VNI must be less than 2^24")?);
        } else if p.eat_kw("vid")? {
            vid = Some(p.expr_range(0, EVPN_VID_MAX, "VID must be less than 2^12")?);
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    let v = VlanRange { tag, vni: vni.unwrap_or(tag), vid: vid.unwrap_or(tag), count };
    for (first, max, msg) in [
        (v.tag, EVPN_TAG_MAX, "Last tag in range must be less than 2^32"),
        (v.vni, EVPN_VNI_MAX, "Last VNI in range must be less than 2^24"),
        (v.vid, EVPN_VID_MAX, "Last VID in range must be less than 2^12"),
    ] {
        if u64::from(first) + u64::from(count).saturating_sub(1) > u64::from(max) {
            return p.err(msg);
        }
    }
    if count == 0 {
        p.warn("VLAN range is empty");
    }
    Ok(v)
}

/// `duplicate detection <switch> | { moves <number>; time <time>; hold time <time>; }`
fn parse_limits(p: &mut Parser<'_>) -> CfResult<Limits> {
    let mut l = Limits::default();
    if !p.at("{") {
        if !p.bool()? {
            l.moves = 0;
        }
        return Ok(l);
    }
    p.opt_block(|p| {
        if p.eat_kw("moves")? {
            l.moves = p.expr_range(1, u32::MAX, "Number of moves must not be zero")?;
        } else if p.eat_kw("time")? {
            l.time = p.expr_us()?;
        } else if p.eat_kws(&["hold", "time"])? {
            l.hold = p.expr_us()?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    Ok(l)
}

/// Channels have other default values than usual.
fn channel(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if p.at_kw("mpls") {
        p.warn("MPLS channel is not used by protocol evpn");
        return p.proto_item(cf);
    }
    let Some(ty) = p.net_type()? else { return p.proto_item(cf) };
    let is_new = !cf.channels.iter().any(|c| c.name == ty.label());
    let mut ch = p.channel_start(cf, ty.label(), ty)?;
    if is_new {
        ch.out_filter = FilterRef::Accept;
        ch.preference = if ty == NetType::Eth { DEF_PREF_L3VPN_IMPORT } else { DEF_PREF_L3VPN_EXPORT };
    }
    if ty == NetType::Eth {
        // Local addresses have to be known also when the remote ones are better.
        ch.ra_mode = RaMode::Any;
    }
    p.opt_block(|p| if p.channel_item(cf, &mut ch)? { Ok(()) } else { p.syntax_error() })?;
    p.channel_end(cf, ch)?;
    Ok(true)
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.is_template {
        return Ok(());
    }
    if cf.channel(NetType::Eth).is_none() {
        return p.err("Ethernet channel not specified");
    }
    if cf.channel(NetType::Evpn).is_none() {
        return p.err("EVPN channel not specified");
    }
    let c = cf.spec::<EvpnConfig>();
    if c.rd == RdOption::Unset {
        return p.err("Route distinguisher not specified");
    }
    match (&c.import_target, &c.export_target) {
        (None, None) => return p.err("Route target not specified"),
        (None, _) => return p.err("Import target not specified"),
        (_, None) => return p.err("Export target not specified"),
        _ => {}
    }
    match &c.encaps[..] {
        [] => return p.err("There must be at least one encapsulation"),
        [e] if e.device.is_none() => p.warn("Tunnel device not specified, the protocol will not start"),
        [_] => {}
        _ => return p.err("Only one encapsulation of each type is allowed"),
    }
    if !c.has_root() && (c.vid.is_some() || c.tag.is_some()) {
        p.warn("Options vid and tag have no effect besides VLANs without option vni");
    }
    check_vlans(p, c)
}

/// Every tag, VNI and VID may belong to one VLAN only (`evpn_postconfig_vlans`).
/// The original does not examine the VLAN given by options of the protocol, so its
/// collision is not an error.
fn check_vlans(p: &Parser<'_>, c: &EvpnConfig) -> CfResult {
    let mut list: Vec<_> = c.vlans.iter().filter(|v| v.count != 0).cloned().collect();
    if let Some(msg) = find_collision(&mut list) {
        return p.err(msg);
    }
    if let (false, Some(vni)) = (list.is_empty(), c.vni) {
        list.insert(0, VlanRange { tag: c.tag.unwrap_or(0), vni, vid: c.vid.unwrap_or(0), count: 1 });
        if let Some(msg) = find_collision(&mut list) {
            p.warn(msg);
        }
    }
    Ok(())
}
/// `evpn_check_intersections`
fn find_collision(list: &mut [VlanRange]) -> Option<String> {
    type Key = fn(&VlanRange) -> u32;
    let keys: [(&str, Key); 3] = [("tag", |v| v.tag), ("VNI", |v| v.vni), ("VID", |v| v.vid)];
    for (name, key) in keys {
        list.sort_by_key(key);
        for w in list.windows(2) {
            let ([a, b], first) = ([&w[0], &w[1]], key(&w[1]));
            if u64::from(first) >= u64::from(key(a)) + u64::from(a.count) {
                continue;
            }
            if (a.count, b.count) == (1, 1) {
                return Some(format!("VLAN {name} {first} defined multiple times"));
            }
            let range = |v: &VlanRange| format!("vlan {}-{}", v.tag, v.tag + (v.count - 1));
            return Some(format!("VLAN {name} {first} collision between {} and {}", range(a), range(b)));
        }
    }
    None
}
