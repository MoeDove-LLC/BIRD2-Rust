//! Parts of protocols which are not available yet, enough to test options shared
//! by more protocols.

use bird_core::bfd::BfdOptions;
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
    attrs: &[],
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

/// Options of BFD.
pub static BGP: ProtoClass = ProtoClass {
    name: "BGP",
    template: "bgp",
    id: ProtoClassId::Bgp,
    preference: 100,
    channel_mask: &[],
    start_keywords: &["bgp"],
    keywords: &["bgp"],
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
