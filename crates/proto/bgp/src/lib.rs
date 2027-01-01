//! Border Gateway Protocol, RFC 4271 and many extensions (`proto/bgp`).
//!
//! | module | contents |
//! |---|---|
//! | [`af`] | address families |
//! | [`config`] | options, their grammar and checks |
//! | [`caps`], [`error`] | capabilities and error codes |
//! | [`proto`] | the instance, its connections and channels, hooks of the core |
//! | `fsm` | states of connections and of the instance, errors, timers |
//! | `conn` | sockets of connections, framing and scheduling of messages |
//! | `listen`, `auth` | shared listening sockets, MD5 and TCP-AO keys |
//! | `open`, `session` | OPEN messages and negotiation, begin and end of a session |
//! | `graceful` | graceful restart of the neighbor and route refresh |
//! | `dynamic` | instances spawned for neighbors of dynamic BGP |
//! | `reconf`, `show` | reconfiguration, output of commands |
//! | [`attrs`], [`prefix_sid`], [`nlri`], [`nexthop`] | parts of UPDATE messages |
//! | [`update`] | received and sent UPDATE messages |
//! | [`write`] | their bodies, also for MRT and BMP |
//! | [`export`], [`txqueue`] | exported routes and their queues |
//! | [`compare`] | selection of the best route |

pub mod af;
mod aggregate;
pub mod attrs;
mod auth;
pub mod caps;
pub mod compare;
pub mod config;
mod conn;
mod dynamic;
pub mod error;
mod evpn;
pub mod export;
mod fsm;
mod graceful;
mod interval;
mod listen;
pub mod nexthop;
pub mod nlri;
mod open;
pub mod prefix_sid;
pub mod proto;
mod reconf;
mod session;
mod show;
#[cfg(test)]
mod tests;
pub mod txqueue;
pub mod update;
pub mod write;

use bird_core::prelude::*;
use proto::BgpProto;

/// Class to be registered in the core.
pub static BGP: ProtoClass = ProtoClass {
    name: "BGP",
    template: "bgp",
    id: ProtoClassId::Bgp,
    preference: DEF_PREF_BGP,
    channel_mask: &[
        NetType::Ip4,
        NetType::Ip6,
        NetType::Vpn4,
        NetType::Vpn6,
        NetType::Flow4,
        NetType::Flow6,
        NetType::Evpn,
        NetType::Mpls,
        NetType::Neighbor,
    ],
    start_keywords: &["bgp"],
    attrs: attrs::ATTRS,
    parse_start: config::parse_start,
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(BgpProto::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(compare::better),
        retain_best: Some(compare::retain_best),
        mergable: Some(compare::mergable),
        recalculate: Some(Recalculate::Groups(GroupSelection {
            is_needed: compare::is_group_needed,
            select: compare::recalculate,
        })),
        modify: Some(compare::modify),
        igp_metric: Some(compare::igp_metric),
        route_info: Some(compare::route_info),
        roa_origin: Some(export::roa_origin),
        attr_text: Some(attrs::attr_text),
    },
    commands: &[show::STATISTICS],
    parse_global: None,
    with_copy: None,
};
