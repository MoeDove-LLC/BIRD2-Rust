//! What protocols of label switched paths (`ldp`, `rsvp`, `sr`) have in common, see
//! `docs/LABELS.md`.
//!
//! Such a protocol follows the routes of an IGP and announces paths to routers. A path may get
//! to the table of the IGP, where it is better than the route on which it depends. Therefore the
//! protocol has two channels: one imports paths, the other one follows the IGP and has the mode
//! `Any`, which tells about all routes and not just about the best ones. Paths are refused there
//! ([`path_preexport`]), whichever protocol they are from, so that two protocols cannot keep each
//! other alive. The best of the remaining routes is [`Core::rt_best_exported`].
//!
//! `ldp` and `sr` beside each other need one thing of their paths: a next hop which has no label of one of them may have one
//! of the other ([`Core::path_label_of`], RFC 8661 3). It is used in entries only, never in a path, so neither of them
//! passes on what it has from the other one.

mod gateways;
mod hop;
mod numbers;
mod own;
mod recovery;
mod show;
mod tables;
mod way;

pub use gateways::{Gateway, GatewayHop, Gateways};
pub use hop::{PathEntry, PathHop, RouteHop};
pub use numbers::{KeyIndex, Keyed, Slab, WorkList};
pub use own::{is_in_vrf, OwnAddresses};
pub use recovery::{PathRecovery, RecoveryStep};
pub use show::label_text;
pub use tables::{path_attributes, PathTables};
pub use way::Way;

use crate::attrs::{Nexthop, Rts, EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN};
use crate::channel::{ChannelConfig, ChannelId};
use crate::conf::{CfResult, Config, Parser, ProtoConfig};
use crate::filter::FilterRef;
use crate::proto::{rte_better, PreExport, Proto, ProtoClassId, ProtoId, RteHooks};
use crate::table::{RaMode, Rte, TableConfig};
use crate::Core;
use bird_lib::ip::MPLS_NULL;
use bird_lib::{Ip4, NetAddr, NetType, Scope};
use std::fmt::Write;
use std::rc::Rc;

/// Name of the channel which follows the IGP.
fn igp_channel(ty: NetType) -> String {
    format!("{}-igp", ty.label())
}

/// Parse the channel of a path protocol, `false` when there is another item. The user sees one channel,
/// whose options go to two of them: `table`, `import` and `preference` to that for paths, `igp table`
/// and `export` to that which follows the IGP.
///
/// Without the option `export`, the filter of the latter is [`FilterRef::Undef`]. The protocol has to
/// decide about all routes in its hook `preexport` then.
pub fn path_channel(p: &mut Parser<'_>, cf: &mut ProtoConfig, ty: NetType) -> CfResult<bool> {
    let (name, igp_name) = (ty.label(), igp_channel(ty));
    if !p.eat_kw(name)? {
        return Ok(false);
    }
    let mut paths = p.channel_start(cf, name, ty)?;
    // Labels of another protocol matter also when its path is not the best one.
    paths.ra_mode = RaMode::Any;
    let mut igp = match cf.channels.iter().find(|c| c.name == igp_name) {
        Some(c) => ChannelConfig { copy: false, ..(**c).clone() },
        None => {
            // There is no good default: an existing VPN would be resolved in another way.
            let default = paths.table.take();
            ChannelConfig {
                table: default,
                in_filter: FilterRef::Reject,
                out_filter: FilterRef::Undef,
                ra_mode: RaMode::Any,
                ..p.channel_basic(cf, &igp_name, ty)
            }
        }
    };
    p.opt_block(|p| {
        if p.eat_kws(&["igp", "table"])? {
            let t = p.rtable()?;
            if t.addr_type != ty {
                return p.err("Incompatible type of the IGP table");
            }
            igp.table = Some(t);
        } else if p.at_kw("debug") {
            p.channel_item(cf, &mut paths)?;
            igp.debug = paths.debug;
        } else {
            let ch = if p.at_kw("export") { &mut igp } else { &mut paths };
            if !p.channel_item(cf, ch)? {
                return p.syntax_error();
            }
        }
        Ok(())
    })?;
    if paths.table.is_none() {
        return p.err(format!(
            "Table for paths not specified: define `{name} table <name>;` and use `table <name>;` in the channel"
        ));
    }
    p.channel_end(cf, paths)?;
    p.channel_end(cf, igp)?;
    Ok(true)
}

/// An address by which other routers know this one or another router.
pub fn path_address(p: &mut Parser<'_>, what: &str) -> CfResult<Ip4> {
    let a = p.ipa()?;
    match a.is_ip4() && a.host_scope().is_some_and(|s| s > Scope::Host) {
        true => Ok(a.to_ip4()),
        false => p.err(format!("{what} must be an IPv4 address of one router")),
    }
}
/// What the hook `postconfig` of each path protocol checks first. `false` for a template, where something may
/// still be missing.
pub fn path_postconfig(p: &mut Parser<'_>, cf: &ProtoConfig) -> CfResult<bool> {
    let name = cf.class.template;
    if cf.vrf.is_some() {
        return p.err(format!("Protocol {name} works outside of VRFs only, remove the option 'vrf'"));
    }
    if cf.is_template {
        return Ok(false);
    }
    let needs = |channel, what| {
        format!("Protocol {name} needs the channel '{channel} {{ table <name>; }}' for its {what}")
    };
    if cf.channel(NetType::Ip4).is_none() {
        return p.err(needs("ipv4", "paths"));
    }
    if cf.mpls_channel().is_none() {
        return p.err(needs("mpls", "labels"));
    }
    Ok(true)
}

/// Table with the routes which a protocol follows.
pub fn path_igp_table(cf: &ProtoConfig, ty: NetType) -> Option<&Rc<TableConfig>> {
    PathChannels::configs(cf, ty)?[1].table.as_ref()
}

/// Refuse routes which cannot be followed: paths, routes with labels of somebody else, routes of
/// BGP, whose next hops are not on a link and which may be a million, and others whose next hops are looked for.
/// These may be found by the very path which would follow them, and then both would stay whatever the IGP says. How
/// such a route gets its next hops now does not matter: nobody hears of it when only that changes.
pub fn path_preexport(r: &Rte) -> PreExport {
    let a = &r.attrs;
    let is_of_bgp = a.source == Rts::Bgp || a.is_from_bgp_neighbor();
    let is_labelled = || a.nh.iter().any(|nh| !nh.labels.is_empty());
    if a.source.is_path() || is_of_bgp || a.hostentry.is_some() || is_labelled() {
        PreExport::Reject
    } else {
        PreExport::Process
    }
}

/// Channels made by [`path_channel`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PathChannels {
    /// It imports paths.
    pub paths: ChannelId,
    /// It follows the IGP.
    pub igp: ChannelId,
}
impl PathChannels {
    /// Refuse what the protocol does not want to hear: paths of others than one partner, whose labels it may need
    /// ([`Core::path_label_of`]), and routes of the IGP which cannot be followed.
    pub fn is_unwanted(&self, ch: ChannelId, r: &Rte, partner: Rts) -> bool {
        match ch == self.igp {
            true => path_preexport(r) == PreExport::Reject,
            false => ch != self.paths || r.attrs.source != partner,
        }
    }
    /// Both configurations: that of paths, and that which follows the IGP.
    fn configs(cf: &ProtoConfig, ty: NetType) -> Option<[&Rc<ChannelConfig>; 2]> {
        let find = |name: &str| cf.channels.iter().find(|c| c.name == name);
        Some([find(ty.label())?, find(&igp_channel(ty))?])
    }
}

impl Core {
    /// Create the channels in the hook `init`, `None` when the configuration does not have them.
    pub fn path_channels_add(&mut self, pid: ProtoId, cf: &ProtoConfig, ty: NetType) -> Option<PathChannels> {
        let [paths, igp] = PathChannels::configs(cf, ty)?.map(|c| self.proto_add_channel(pid, c));
        self.channels[paths].reloadable = true;
        // Nothing is imported there.
        self.channels[igp].reloadable = true;
        Some(PathChannels { paths, igp })
    }
    /// The same in the hook `reconfigure`, also for the MPLS channel. `false` means that the protocol has to be
    /// restarted.
    pub fn path_channels_configure(
        &mut self,
        inst: &mut dyn Proto,
        channels: PathChannels,
        cf: &ProtoConfig,
        ty: NetType,
    ) -> bool {
        let Some(configs) = PathChannels::configs(cf, ty) else { return false };
        let pid = inst.id();
        let mut channels = [channels.paths, channels.igp].into_iter().zip(configs);
        channels.all(|(ch, c)| self.proto_configure_channel(inst, pid, &mut Some(ch), Some(c)))
            && self.proto_configure_channels(inst, pid, cf)
    }

    /// Hear of labels of another path protocol, which are in its paths, for next hops without one of our own. They have to
    /// be in the same table as ours. `false` when there is no such protocol in the configuration. Then we do not want to
    /// hear about each change of the table, which may be the main one with all routes of BGP.
    pub fn path_follow_labels(&mut self, channels: PathChannels, partner: ProtoClassId) -> bool {
        let has_partner = |c: &Rc<Config>| c.protos.iter().any(|p| p.class.id == partner);
        let is_there = self.config.as_ref().is_some_and(has_partner);
        if is_there {
            self.channel_enable_export(channels.paths);
        }
        is_there
    }
    /// The label which another path protocol has for a next hop of a network, [`MPLS_NULL`] for none on the packet. For
    /// entries only: the path itself belongs to the other protocol.
    pub fn path_label_of(
        &self,
        channels: PathChannels,
        partner: Rts,
        n: &NetAddr,
        to: &RouteHop,
    ) -> Option<u32> {
        let table = &self.tables[self.channels[channels.paths].table];
        let routes = table.fib.find(n)?.valid().filter(|r| r.attrs.source == partner);
        let is_it = |nh: &&Nexthop| {
            nh.gw == to.gateway && nh.iface.as_ref().is_some_and(|i| i.index.get() == to.iface)
        };
        let hop = routes.flat_map(|r| &r.attrs.nh).find(is_it)?;
        Some(hop.labels.first().copied().unwrap_or(MPLS_NULL))
    }

    /// The best route of the network among those exported to a channel of the mode `Any`. It is
    /// as it is in the table, without changes made by the export filter.
    pub fn rt_best_exported(&self, ch: ChannelId, n: &NetAddr) -> Option<&Rte> {
        let c = self.channels.get(ch)?;
        let routes = self.tables[c.table].fib.find(n)?.valid();
        let exported = routes.filter(|r| c.export_map.test(r.id));
        exported.reduce(|best, r| if rte_better(self, n, r, Some(best)) { r } else { best })
    }
    /// The way to addresses in this network: the same for the longest one which contains it and has such a
    /// route.
    pub fn rt_way_exported(&self, ch: ChannelId, to: &NetAddr) -> Option<(&NetAddr, &Rte)> {
        let table = &self.tables[self.channels.get(ch)?.table];
        table.longest_match(to, |n| Some((&n.addr, self.rt_best_exported(ch, &n.addr)?)))
    }
    /// Why there is none with a next hop, in words for users. When only routes of one protocol are followed, it
    /// is given by `igp`.
    pub fn rt_why_no_way(&self, ch: ChannelId, to: &NetAddr, igp: Option<&str>) -> String {
        let mut routes = vec![];
        self.tables[self.channels[ch].table].longest_match(to, |n| {
            routes.extend(n.valid());
            None::<()>
        });
        self.why_not_followed(ch, &routes, igp, self.rt_way_exported(ch, to).is_some())
    }
    /// The same for a protocol which follows the route of exactly this network.
    pub fn rt_why_not_exported(&self, ch: ChannelId, n: &NetAddr) -> String {
        let routes: Vec<_> =
            self.tables[self.channels[ch].table].fib.find(n).into_iter().flat_map(|n| n.valid()).collect();
        self.why_not_followed(ch, &routes, None, self.rt_best_exported(ch, n).is_some())
    }
    fn why_not_followed(
        &self,
        ch: ChannelId,
        routes: &[&Rte],
        igp: Option<&str>,
        is_exported: bool,
    ) -> String {
        let c = &self.channels[ch];
        let is_from = |r: &Rte, name: &str| self.protos.get(r.src.proto).is_some_and(|p| *p.name == *name);
        let of_others = || routes.iter().filter(|r| r.sender_proto(self) != c.proto);
        let mut of_igp = of_others().filter(|r| igp.is_none_or(|name| is_from(r, name))).peekable();
        let why = match igp {
            _ if of_others().next().is_none() => "no route in".into(),
            Some(name) if of_igp.peek().is_none() => format!("no route of {name} in"),
            _ if is_exported => "packets are dropped by the route in".into(),
            _ if of_igp.all(|r| path_preexport(r) == PreExport::Reject) => {
                "only routes of BGP, with a recursive next hop or with labels of others are in".into()
            }
            _ => String::from("the export filter refuses its routes in"),
        };
        format!("{why} {}", self.tables[c.table].name)
    }
}

/// Paths of several instances of a class are compared by the metric of the IGP.
pub const PATH_HOOKS: RteHooks = RteHooks {
    better: Some(|_, _, new, old| igp_metric(new) < igp_metric(old)),
    mergable: None,
    recalculate: None,
    modify: None,
    igp_metric: None,
    route_info: Some(route_info),
    attr_text: None,
};
fn igp_metric(r: &Rte) -> u32 {
    r.attrs.eattrs.get_int(EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN)
}
fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let _ = match r.attrs.eattrs.find(EA_GEN_IGP_METRIC) {
        Some(e) => write!(out, " ({}/{})", r.attrs.pref, e.val.int()),
        None => write!(out, " ({})", r.attrs.pref),
    };
}
