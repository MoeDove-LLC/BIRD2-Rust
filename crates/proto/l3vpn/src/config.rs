//! Options of protocol `l3vpn` (`proto/l3vpn/config.Y`).

use bird_core::filter::parse::ec_items;
use bird_core::mpls::{LabelPolicy, MplsChannelSpec};
use bird_core::prelude::*;
use bird_vpn::{parse_rd, parse_targets, Direction, RdOption, Targets};

#[derive(Clone, Default)]
pub struct L3vpnConfig {
    pub rd: RdOption,
    pub import_target: Option<Targets>,
    pub export_target: Option<Targets>,
    /// Extended community attached to exported routes without one of this type.
    pub route_origin: Option<u64>,
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<L3vpnConfig>();
    if p.eat_kw("rd")? || p.eat_kws(&["route", "distinguisher"])? {
        c.rd = parse_rd(p)?;
    } else if p.eat_kws(&["import", "target"])? {
        c.import_target = Some(parse_targets(p, Direction::Import)?);
    } else if p.eat_kws(&["export", "target"])? {
        c.export_target = Some(parse_targets(p, Direction::Export)?);
    } else if p.eat_kws(&["route", "target"])? {
        c.import_target = Some(parse_targets(p, Direction::Both)?);
        c.export_target = c.import_target.clone();
    } else if p.eat_kws(&["route", "origin"])? {
        c.route_origin = parse_origin(p)?;
    } else {
        return channel(p, cf);
    }
    Ok(true)
}

/// Is the community a route origin, regardless of the type of its administrator?
pub fn is_origin(ec: u64) -> bool {
    matches!(ec >> 48, 0x0003 | 0x0103 | 0x0203)
}
fn parse_origin(p: &mut Parser<'_>) -> CfResult<Option<u64>> {
    if p.eat_kw("none")? {
        return Ok(None);
    }
    match ec_items(p)?[..] {
        [(from, to)] if from == to && is_origin(from) => Ok(Some(from)),
        [(from, to)] if from == to => p.err("Extended community is not route origin"),
        _ => p.err("Route origin must be a single extended community"),
    }
}

/// Channel of a VRF or VPN table, which has other default values than usual.
fn channel(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let Some(ty) = p.net_type()? else { return Ok(false) };
    let is_new = !cf.channels.iter().any(|c| c.name == ty.label());
    let mut ch = p.channel_start(cf, ty.label(), ty)?;
    if is_new {
        ch.out_filter = FilterRef::Accept;
        ch.preference = if ty.is_ip() { DEF_PREF_L3VPN_IMPORT } else { DEF_PREF_L3VPN_EXPORT };
    }
    p.opt_block(|p| if p.channel_item(cf, &mut ch)? { Ok(()) } else { p.syntax_error() })?;
    p.channel_end(cf, ch)?;
    Ok(true)
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    let has = |ty| cf.channel(ty).is_some();
    if has(NetType::Ip4) != has(NetType::Vpn4) {
        return p.err("For IPv4 L3VPN, both IPv4 and VPNv4 channels must be specified");
    }
    if has(NetType::Ip6) != has(NetType::Vpn6) {
        return p.err("For IPv6 L3VPN, both IPv6 and VPNv6 channels must be specified");
    }
    let Some(mpls) = cf.mpls_channel() else { return p.err("MPLS channel not specified") };
    let c = cf.spec::<L3vpnConfig>();
    c.rd.register(p, cf)?;
    match (&c.import_target, &c.export_target) {
        (None, None) => return p.err("Route target not specified"),
        (None, _) => return p.err("Import target not specified"),
        (_, None) => return p.err("Export target not specified"),
        _ => {}
    }
    if !cf.is_template && !matches!(&c.import_target, Some(Targets::Some(items)) if items.is_empty()) {
        for (family, vrf) in [(NetType::Vpn4, NetType::Ip4), (NetType::Vpn6, NetType::Ip6)] {
            let (Some(vpn), Some(ip)) = (cf.channel(family), cf.channel(vrf)) else { continue };
            if matches!(vpn.out_filter, FilterRef::Reject) || matches!(ip.in_filter, FilterRef::Reject) {
                continue;
            }
            if let Some(table) = &vpn.table {
                p.vpn_to_vrf(cf, table);
            }
        }
    }
    if mpls.spec::<MplsChannelSpec>().label_policy == LabelPolicy::Vrf && cf.vrf.is_none() {
        p.warn("Label policy vrf needs option vrf, VPN routes will have no label");
    }
    Ok(())
}
