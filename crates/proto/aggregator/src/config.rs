//! Options of the aggregator (`proto/aggregator/config.Y`).

use crate::networks::Networks;
use bird_core::filter::parse::body_with_args;
use bird_core::filter::{route_key, Filter, RouteKey, Ty};
use bird_core::prelude::*;

#[derive(Clone)]
pub struct AggregatorConfig {
    /// Options of both channels as seen by the user, whose network type has no
    /// meaning.
    channel: ChannelConfig,
    peer: Option<Rc<TableConfig>>,
    pub keys: Rc<[RouteKey]>,
    pub networks: Networks,
    /// Filter which makes the merged route. `Undef` when it is missing.
    pub merge: FilterRef,
    /// Merged routes have the preference zero unless the user has chosen another.
    pub has_preference: bool,
    /// The keys are not from a template.
    has_own_keys: bool,
}

/// Channels in the final configuration.
pub const SOURCE: usize = 0;
pub const DESTINATION: usize = 1;

pub fn parse_start(p: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    cf.spec = Box::new(AggregatorConfig {
        channel: p.channel_basic(cf, "source", NetType::Ip4),
        peer: None,
        keys: [].into(),
        networks: Networks::default(),
        merge: FilterRef::Undef,
        has_preference: false,
        has_own_keys: false,
    });
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<AggregatorConfig>();
    if p.eat_kws(&["peer", "table"])? {
        c.peer = Some(p.rtable()?);
    } else if p.eat_kws(&["aggregate", "on"])? {
        let keys = parse_keys(p)?;
        p.look_ahead();
        if c.has_own_keys {
            return p.err("Only one aggregate on clause allowed");
        }
        if !keys.iter().any(RouteKey::is_net) {
            return p.err("'NET' must be present");
        }
        (c.keys, c.has_own_keys) = (keys.into(), true);
    } else if p.eat_kws(&["aggregate", "to"])? {
        c.networks = Networks::parse(p)?;
    } else if p.eat_kws(&["merge", "by"])? {
        c.merge = if p.eat_kw("filter")? {
            p.filter()?
        } else {
            let root = body_with_args(p, &[("routes", Ty::RoutesBlock)])?;
            FilterRef::Filter(Rc::new(Filter { sym: None, root }))
        };
    } else {
        c.has_preference |= p.at_kw("preference");
        // The option `debug` is that of the protocol.
        return Ok(!p.at_kw("debug") && p.channel_item_basic(&mut c.channel, None)?);
    }
    Ok(true)
}

fn parse_keys(p: &mut Parser<'_>) -> CfResult<Vec<RouteKey>> {
    let mut keys = vec![];
    loop {
        keys.extend(route_key(p)?);
        if !p.eat(",")? {
            return Ok(keys);
        }
    }
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    let c = cf.spec_mut::<AggregatorConfig>();
    c.has_own_keys = false;
    if cf.is_template {
        return Ok(());
    }
    let c = cf.spec::<AggregatorConfig>().clone();
    let Some(peer) = c.peer else { return p.err("Destination table not specified") };
    let Some(table) = c.channel.table.clone() else { return p.err("Source table not specified") };
    if peer.addr_type != table.addr_type {
        return p.err("Both tables must be of the same type");
    }
    if c.keys.is_empty() {
        return p.err("Aggregate on clause not specified");
    }
    if matches!(c.merge, FilterRef::Undef) {
        return p.err("Merge by clause not specified");
    }
    c.networks.check(p, peer.addr_type)?;

    // Options of import belong to the destination, those of export to the source.
    let base = ChannelConfig {
        net_type: table.addr_type,
        ra_mode: RaMode::Any,
        ..c.channel
    };
    let source = ChannelConfig {
        in_filter: FilterRef::Reject,
        in_keep_filtered: false,
        rx_limit: Limit::default(),
        in_limit: Limit::default(),
        damping: None,
        ..base.clone()
    };
    let destination = ChannelConfig {
        name: "destination".into(),
        table: Some(peer),
        out_filter: FilterRef::Reject,
        out_limit: Limit::default(),
        ..base
    };
    cf.channels = vec![Rc::new(source), Rc::new(destination)];
    Ok(())
}
