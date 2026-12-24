//! Parts of protocols which are not available yet, enough to test options shared
//! by more protocols.

use bird_core::attrs::{ea_code, EaType};
use bird_core::bfd::BfdOptions;
use bird_core::filter::{AttrDef, Ty};
use bird_core::prelude::*;

const NO_RTE_HOOKS: RteHooks = RteHooks {
    better: None,
    mergable: None,
    recalculate: None,
    modify: None,
    igp_metric: None,
    route_info: None,
    attr_text: None,
};

/// Interface patterns, traffic classes and passwords.
pub static RIP: ProtoClass = ProtoClass {
    name: "RIP",
    template: "rip",
    id: ProtoClassId::Rip,
    preference: 120,
    channel_mask: &[NetType::Ip4],
    start_keywords: &["rip"],
    keywords: &["rip"],
    attrs: &[
        AttrDef::new("rip_metric", EaType::Int, Ty::Int, ea_code(ProtoClassId::Rip, 0)),
        AttrDef::new("ospf_tag", EaType::Int, Ty::Int, ea_code(ProtoClassId::Ospf, 2)),
    ],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(());
        Ok(())
    },
    parse_item: |p, _| {
        if !p.eat_kw("interface")? {
            return Ok(false);
        }
        p.iface_patt(false)?;
        let mut passwords = vec![];
        p.opt_block(|p| {
            if p.eat_kw("authentication")? {
                p.expect_kw("cryptographic")
            } else if p.eat_kw("tx")? {
                p.tos()?.map_or_else(|| p.syntax_error(), |_| Ok(()))
            } else if p.at_password_list() {
                p.password_list(&mut passwords)
            } else {
                p.syntax_error()
            }
        })?;
        Ok(true)
    },
    postconfig: |_, _| Ok(()),
    init: |_, _, _| unreachable!(),
    rte: NO_RTE_HOOKS,
    commands: &[],
    parse_global: None,
};

const fn bgp_attr(name: &'static str, ty: EaType, f_type: Ty, id: u8, flags: u8) -> AttrDef {
    AttrDef::new(name, ty, f_type, ea_code(ProtoClassId::Bgp, id)).flags(flags)
}

/// Options of BFD, and attributes for filters.
pub static BGP: ProtoClass = ProtoClass {
    name: "BGP",
    template: "bgp",
    id: ProtoClassId::Bgp,
    preference: 100,
    channel_mask: &[],
    start_keywords: &["bgp"],
    keywords: &["bgp"],
    attrs: &[
        bgp_attr("bgp_origin", EaType::Int, Ty::EnumBgpOrigin, 1, 0x40),
        bgp_attr("bgp_path", EaType::AsPath, Ty::Path, 2, 0x40),
        bgp_attr("bgp_next_hop", EaType::IpAddress, Ty::Ip, 3, 0x40),
        bgp_attr("bgp_med", EaType::Int, Ty::Int, 4, 0x80),
        bgp_attr("bgp_local_pref", EaType::Int, Ty::Int, 5, 0x40),
        bgp_attr("bgp_atomic_aggr", EaType::Opaque, Ty::EnumEmpty, 6, 0x40),
        bgp_attr("bgp_community", EaType::IntSet, Ty::Clist, 8, 0xc0),
        bgp_attr("bgp_originator_id", EaType::RouterId, Ty::Quad, 9, 0x80),
        bgp_attr("bgp_ext_community", EaType::EcSet, Ty::Eclist, 16, 0xc0),
        bgp_attr("bgp_large_community", EaType::LcSet, Ty::Lclist, 32, 0xc0),
    ],
    parse_item: |p, _| {
        if p.eat_kw("local")? || p.eat_kw("neighbor")? {
            if p.at_expr() || matches!(p.peek(), Tok::Ip4(_)) {
                p.idval()?;
            }
            p.expect_kw("as")?;
            p.expr()?;
        } else if p.eat_kw("bfd")? {
            if p.at("{") {
                p.bfd_options(&mut BfdOptions::default())?;
            } else {
                p.bool()?;
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    },
    ..RIP
};
