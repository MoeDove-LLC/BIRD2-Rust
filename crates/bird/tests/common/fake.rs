//! Parts of protocols which are not available yet, enough to test options shared
//! by more protocols.

use bird_core::attrs::{ea_code, EaType};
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
