//! Commands `show ospf`, `show ospf topology`, `show ospf state` and `show ospf
//! lsadb` (`ospf.c`). Commands for interfaces and neighbors are in their modules.

use crate::body::*;
use crate::lsa::*;
use crate::lsdb::{LsaEntry, LsaId};
use crate::proto::{OspfArea, OspfProto};
use crate::rt::{Aggregates, Translation};
use crate::*;
use std::cmp::Reverse;

/// Number of LSAs shown without a pause for other work.
const LSAS_IN_STEP: usize = 256;

pub const SHOW_OSPF: CliCommand = CliCommand {
    path: "show ospf",
    args: "[<name>]",
    help: "Show information about OSPF protocol",
    parse: |p| {
        let name = p.opt_proto_name()?;
        Ok(Box::new(move |core, cli| {
            core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Ospf, |core, pid| {
                if let Some(p) = running(core, cli, pid, 1014) {
                    p.show(cli)
                }
            });
        }))
    },
};
pub const SHOW_OSPF_TOPOLOGY: CliCommand = CliCommand {
    path: "show ospf topology",
    args: "[<name>]",
    help: "Show information about reachable OSPF network topology",
    parse: |p| show_state(p, StateFilter { is_verbose: false, is_reachable: true }),
};
pub const SHOW_OSPF_TOPOLOGY_ALL: CliCommand = CliCommand {
    path: "show ospf topology all",
    args: "[<name>]",
    help: "Show information about all OSPF network topology",
    parse: |p| show_state(p, StateFilter { is_verbose: false, is_reachable: false }),
};
pub const SHOW_OSPF_STATE: CliCommand = CliCommand {
    path: "show ospf state",
    args: "[<name>]",
    help: "Show information about reachable OSPF network state",
    parse: |p| show_state(p, StateFilter { is_verbose: true, is_reachable: true }),
};
pub const SHOW_OSPF_STATE_ALL: CliCommand = CliCommand {
    path: "show ospf state all",
    args: "[<name>]",
    help: "Show information about all OSPF network state",
    parse: |p| show_state(p, StateFilter { is_verbose: true, is_reachable: false }),
};
pub const SHOW_OSPF_LSADB: CliCommand = CliCommand {
    path: "show ospf lsadb",
    args: "[global | area <id> | link] [type <num>] [lsid <id>] [self | router <id>] [<proto>]",
    help: "Show content of OSPF LSA database",
    parse: |p| {
        let (filter, name) = LsadbFilter::parse(p)?;
        Ok(Box::new(move |core, cli| {
            let Some(pid) = core.proto_get_named(cli, name.as_deref(), ProtoClassId::Ospf) else { return };
            let Some(p) = running(core, cli, pid, 1017) else { return cli.end() };
            let list = p.lsas_to_show(&filter);
            let mut last = None;
            show_list(cli, pid, list, move |p, core, cli, id| p.show_lsadb_line(core, cli, *id, &mut last));
        }))
    },
};

/// The instance when it is running, otherwise a message with the given code.
fn running<'a>(core: &'a Core, cli: &CliRef, pid: ProtoId, code: i32) -> Option<&'a OspfProto> {
    let slot = &core.protos[pid];
    let p = core.proto_ref::<OspfProto>(pid).filter(|_| slot.state == PState::Up);
    if p.is_none() {
        cli_msg!(cli, -code, "{}: is not up", slot.name);
    }
    p
}

/// Show items by parts, so that a large database does not block other work, and end
/// the reply. LSAs may disappear meanwhile.
fn show_list<T: 'static>(
    cli: &CliRef,
    pid: ProtoId,
    list: Vec<T>,
    mut show: impl FnMut(&OspfProto, &Core, &CliRef, &T) + 'static,
) {
    let mut pos = 0;
    cli.set_cont(Box::new(move |core, cli| {
        let end = list.len().min(pos + LSAS_IN_STEP);
        let p = core.proto_ref::<OspfProto>(pid);
        if let Some(p) = p {
            list[pos..end].iter().for_each(|item| show(p, core, cli, item));
        }
        pos = end;
        let is_done = p.is_none() || pos == list.len();
        if is_done {
            cli.end();
        }
        is_done
    }));
}

fn yes_no(b: bool) -> &'static str {
    if b {
        "Yes"
    } else {
        "No"
    }
}

impl OspfProto {
    /// `ospf_sh`
    fn show(&self, cli: &CliRef) {
        cli_msg!(cli, -1014, "{}:", self.name);
        cli_msg!(cli, -1014, "RFC1583 compatibility: {}", if self.rfc1583 { "enabled" } else { "disabled" });
        cli_msg!(cli, -1014, "Stub router: {}", yes_no(self.stub_router));
        cli_msg!(cli, -1014, "RT scheduler tick: {}", self.tick);
        cli_msg!(cli, -1014, "Number of areas: {}", self.area_list.len());
        cli_msg!(cli, -1014, "Number of LSAs in DB:\t{}", self.lsdb.len());
        for oa in &self.area_list {
            self.show_area(cli, &self.areas[*oa]);
        }
    }
    fn show_area(&self, cli: &CliRef, area: &OspfArea) {
        let ifaces = || self.iface_list.iter().filter(|i| self.areas[self.ifaces[**i].oa].id == area.id);
        let neighbors = || ifaces().flat_map(|i| self.neighbors_of(*i));
        let adjacent = neighbors().filter(|n| n.state == neighbor::NeighState::Full);
        let backbone = if area.id == 0 { "[BACKBONE]" } else { "" };
        cli_msg!(cli, -1014, "\tArea: {} ({}) {backbone}", RouterId(area.id), area.id);
        cli_msg!(cli, -1014, "\t\tStub:\t{}", yes_no(area.is_stub()));
        cli_msg!(cli, -1014, "\t\tNSSA:\t{}", yes_no(area.is_nssa()));
        cli_msg!(cli, -1014, "\t\tTransit:\t{}", yes_no(area.rt.is_transit));
        if area.is_nssa() {
            let end = if area.rt.translation == Translation::Ending { " (run down)" } else { "" };
            cli_msg!(cli, -1014, "\t\tNSSA translation:\t{}{end}", yes_no(area.rt.is_translating()));
        }
        cli_msg!(cli, -1014, "\t\tNumber of interfaces:\t{}", ifaces().count());
        cli_msg!(cli, -1014, "\t\tNumber of neighbors:\t{}", neighbors().count());
        cli_msg!(cli, -1014, "\t\tNumber of adjacent neighbors:\t{}", adjacent.count());
        // Active denotes aggregation at the area border. A router which
        // loses that role may still protect a range in its local table.
        let abr = self.is_abr();
        show_aggregates(cli, "Area networks:", &area.rt.nets, abr);
        show_aggregates(cli, "Area external networks:", &area.rt.ext_nets, abr);
    }
}
fn show_aggregates(cli: &CliRef, title: &str, nets: &Aggregates, abr: bool) {
    for (i, a) in nets.iter().enumerate() {
        if i == 0 {
            cli_msg!(cli, -1014, "\t\t{title}");
        }
        // Length of the longest network
        let width = if a.net.net_type() == NetType::Ip4 { 18 } else { 43 };
        let action = if a.is_hidden { "Hidden" } else { "Advertise" };
        let state = if abr && a.is_active() { "Active" } else { "" };
        cli_msg!(cli, -1014, "\t\t\t{:>width$}\t{action}\t{state}", a.net.to_string());
    }
}

// Topology and state

#[derive(Clone, Copy)]
struct StateFilter {
    /// Show also networks of other areas and external ones.
    is_verbose: bool,
    is_reachable: bool,
}

/// One item of the output of `show ospf state`.
enum StateItem {
    Area(u32),
    /// An LSA which begins a new node, or adds something to the last one.
    Lsa(LsaId),
    OtherRouters,
    OtherRouter(u32),
}

/// `ospf_sh_state`
fn show_state(p: &mut Parser<'_>, filter: StateFilter) -> CfResult<CliAction> {
    let name = p.opt_proto_name()?;
    // Accepted by the original, but not used
    p.opttext()?;
    Ok(Box::new(move |core, cli| {
        let Some(pid) = core.proto_get_named(cli, name.as_deref(), ProtoClassId::Ospf) else { return };
        let Some(p) = running(core, cli, pid, 1016) else { return cli.end() };
        let items = p.state_items(filter);
        show_list(cli, pid, items, move |p, _, cli, item| match item {
            StateItem::Area(id) => {
                cli_msg!(cli, -1016, "");
                cli_msg!(cli, -1016, "area {}", RouterId(*id));
            }
            StateItem::Lsa(id) => p.show_lsa(cli, *id, filter.is_verbose),
            StateItem::OtherRouters => {
                cli_msg!(cli, -1016, "");
                cli_msg!(cli, -1016, "other ASBRs");
            }
            StateItem::OtherRouter(id) => {
                cli_msg!(cli, -1016, "");
                cli_msg!(cli, -1016, "\trouter {}", RouterId(*id));
            }
        });
    }))
}

/// Node of the graph which an LSA describes. The order is that of the output:
/// routers by their IDs, then networks by addresses (OSPFv2) or by the designated
/// router and its interface.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Node {
    Router(u32),
    Net(u32, u32),
}

/// Order of LSAs which belong to one node: what they describe, and those which differ just in
/// that by their sequence numbers and IDs.
type PlaceInNode = (LsaType, u32, bool, i32, u32);

impl OspfProto {
    /// Node with an area-scoped LSA and the position of the LSA in it. Prefix-LSAs
    /// belong to nodes which they refer to.
    fn node_of(&self, e: &LsaEntry) -> Option<(Node, PlaceInNode)> {
        let net = |id, rt| if self.ospf2 { Node::Net(0, id) } else { Node::Net(rt, id) };
        let is_prefix = e.ty == LsaType::PREFIX;
        let (ty, id, rt) = if is_prefix {
            let px = PrefixLsa::parse(e.body(), self.af);
            (px.ref_type, px.ref_id, px.ref_rt)
        } else {
            (e.ty, e.lsa.id, e.lsa.rt)
        };
        let node = match ty {
            LsaType::NET => net(id, rt),
            // Prefix-LSAs of routers refer to the first router-LSA.
            LsaType::RT if is_prefix && id != 0 => return None,
            _ if is_prefix && ty != LsaType::RT => return None,
            _ => Node::Router(rt),
        };
        Some((node, (ty, id, is_prefix, e.lsa.sn, e.lsa.id)))
    }
    fn state_items(&self, filter: StateFilter) -> Vec<StateItem> {
        let is_wanted = |ty| match ty {
            LsaType::RT | LsaType::NET => true,
            LsaType::SUM_NET | LsaType::SUM_RT | LsaType::NSSA | LsaType::PREFIX => filter.is_verbose,
            _ => filter.is_verbose && self.ospf2 && ls::USED.contains(&ty) && ty.scope() == LsaScope::Area,
        };
        let is_external =
            |ty| ty == LsaType::EXT || self.ospf2 && ls::USED.contains(&ty) && ty.scope() == LsaScope::As;
        let live = || self.lsdb.iter().filter(|(_, e)| !e.is_max_age() && e.has_body());
        let nodes = live().filter(|(_, e)| is_wanted(e.ty));
        let mut nodes: Vec<_> = nodes.filter_map(|(id, e)| Some((e.domain, self.node_of(e)?, id))).collect();
        nodes.sort_unstable_by_key(|(domain, key, _)| (*domain, *key));

        let mut externals = Externals::new(live().filter(|(_, e)| filter.is_verbose && is_external(e.ty)));
        let mut items = vec![];
        let mut area = None;
        for part in nodes.chunk_by(|a, b| (a.0, a.1 .0) == (b.0, b.1 .0)) {
            let (domain, (node, _), _) = part[0];
            let is_primary = |id: &LsaId| matches!(self.lsdb[*id].ty, LsaType::RT | LsaType::NET);
            let is_visible = |id: &LsaId| !filter.is_reachable || self.lsdb[*id].is_reachable;
            let list: Vec<LsaId> = part.iter().map(|(.., id)| *id).collect();
            let Some(first) = list.iter().position(|id| is_primary(id) && is_visible(id)) else { continue };
            if area != Some(domain) {
                area = Some(domain);
                items.push(StateItem::Area(domain));
            }
            items.push(StateItem::Lsa(list[first]));
            // Other LSAs of the router are shown as parts of the first one, but another
            // network-LSA with the same address is one more node.
            let is_part =
                |id: &&LsaId| self.lsdb[**id].ty != LsaType::RT && (!is_primary(id) || is_visible(id));
            items.extend(list[first + 1..].iter().filter(is_part).map(|id| StateItem::Lsa(*id)));
            if let Node::Router(rid) = node {
                items.extend(externals.of_router(rid).iter().map(|id| StateItem::Lsa(*id)));
            }
        }

        // Routers which are not in any of our areas
        let is_visible = |id: &LsaId| {
            let e = &self.lsdb[*id];
            // The calculation of routes marks only the LSAs which it has used.
            !filter.is_reachable
                || e.is_reachable
                || e.ty != LsaType::EXT && self.has_boundary_router(e.lsa.rt)
        };
        let mut last = None;
        for (rid, id) in externals.unused().filter(|(_, id)| is_visible(id)) {
            if last.is_none() {
                items.push(StateItem::OtherRouters);
            }
            if last != Some(rid) {
                items.push(StateItem::OtherRouter(rid));
                last = Some(rid);
            }
            items.push(StateItem::Lsa(id));
        }
        items
    }

    fn show_lsa(&self, cli: &CliRef, id: LsaId, is_verbose: bool) {
        let Some(e) = self.lsdb.get(id).filter(|e| e.has_body()) else { return };
        match e.ty {
            LsaType::RT => self.show_router(cli, e, is_verbose),
            LsaType::NET => self.show_network(cli, e),
            LsaType::SUM_NET => {
                let sum = parse_sum_net(&e.lsa, e.body(), self.ospf2, self.af);
                cli_msg!(cli, -1016, "\t\txnetwork {} metric {}", sum.net, sum.metric);
            }
            LsaType::SUM_RT => {
                let sum = parse_sum_rt(&e.lsa, e.body(), self.ospf2);
                cli_msg!(cli, -1016, "\t\txrouter {} metric {}", RouterId(sum.drid), sum.metric);
            }
            LsaType::EXT | LsaType::NSSA => self.show_external(cli, e),
            LsaType::PREFIX => self.show_prefixes(cli, e),
            _ => {
                let lines = ls::describe(e).unwrap_or_default();
                lines.iter().for_each(|l| cli_msg!(cli, -1016, "\t\t{l}"));
            }
        }
    }
    fn show_router(&self, cli: &CliRef, e: &LsaEntry, is_verbose: bool) {
        cli_msg!(cli, -1016, "");
        cli_msg!(cli, -1016, "\trouter {}", RouterId(e.lsa.rt));
        show_distance(cli, e);
        let id = self.lsdb.find_any(e.key());
        let fragments = id.map(|id| self.lsdb.router_fragments(id)).unwrap_or_default();
        let links = |ty| {
            let all = fragments.iter().flat_map(|f| rt_links(self.lsdb[*f].body(), self.ospf2));
            all.filter(move |l| l.ty == ty)
        };
        for l in links(LinkType::Vlink) {
            cli_msg!(cli, -1016, "\t\tvlink {} metric {}", RouterId(l.id), l.metric);
        }
        for l in links(LinkType::Ptp) {
            cli_msg!(cli, -1016, "\t\trouter {} metric {}", RouterId(l.id), l.metric);
        }
        for l in links(LinkType::Net) {
            cli_msg!(cli, -1016, "\t\tnetwork {} metric {}", self.link_target(e.domain, &l), l.metric);
        }
        if self.ospf2 && is_verbose {
            for l in links(LinkType::Stub) {
                let pxlen = net_from_mask(l.id, l.data).pxlen();
                cli_msg!(cli, -1016, "\t\tstubnet {}/{pxlen} metric {}", Ip4(l.id), l.metric);
            }
        }
    }
    /// Name of a network a link leads to. In OSPFv2, its address is in the
    /// network-LSA.
    fn link_target(&self, domain: u32, l: &RtLink) -> String {
        if !self.ospf2 {
            return format!("[{}-{}]", RouterId(l.id), l.nif);
        }
        let net = self.lsdb.find_net(domain, l.id, 0).map(|id| &self.lsdb[id]);
        match net.filter(|e| !e.is_max_age()) {
            Some(e) => net2_prefix(e.lsa.id, e.body()).to_string(),
            None => format!("[{}]", RouterId(l.id)),
        }
    }
    fn show_network(&self, cli: &CliRef, e: &LsaEntry) {
        cli_msg!(cli, -1016, "");
        if self.ospf2 {
            cli_msg!(cli, -1016, "\tnetwork {}", net2_prefix(e.lsa.id, e.body()));
            cli_msg!(cli, -1016, "\t\tdr {}", RouterId(e.lsa.rt));
        } else {
            cli_msg!(cli, -1016, "\tnetwork [{}-{}]", RouterId(e.lsa.rt), e.lsa.id);
        }
        show_distance(cli, e);
        for rid in net_routers(e.body()) {
            cli_msg!(cli, -1016, "\t\trouter {}", RouterId(rid));
        }
    }
    fn show_external(&self, cli: &CliRef, e: &LsaEntry) {
        let ext = ExtLsa::parse(&e.lsa, e.body(), self.ospf2, self.af);
        let kind = if e.ty == LsaType::NSSA { "nssa-ext" } else { "external" };
        let via = if ext.has_fwaddr() { format!(" via {}", ext.fwaddr) } else { String::new() };
        let tag = if ext.tag != 0 { format!(" tag {:08x}", ext.tag) } else { String::new() };
        let metric_type = if ext.ebit { "2" } else { "" };
        cli_msg!(cli, -1016, "\t\t{kind} {} metric{metric_type} {}{via}{tag}", ext.net, ext.metric);
    }
    fn show_prefixes(&self, cli: &CliRef, e: &LsaEntry) {
        let lsa = PrefixLsa::parse(e.body(), self.af);
        for px in lsa.prefixes {
            if lsa.ref_type == LsaType::RT {
                cli_msg!(cli, -1016, "\t\tstubnet {} metric {}", px.net, px.rest);
            } else {
                cli_msg!(cli, -1016, "\t\taddress {}", px.net);
            }
        }
    }
}
fn show_distance(cli: &CliRef, e: &LsaEntry) {
    if e.is_reachable {
        cli_msg!(cli, -1016, "\t\tdistance {}", e.dist());
    } else {
        cli_msg!(cli, -1016, "\t\tunreachable");
    }
}

/// External LSAs sorted by routers. They are shown with every node of the router,
/// it may have one in each area.
struct Externals {
    keys: Vec<(u32, u32, i32)>,
    ids: Vec<LsaId>,
    is_used: Vec<bool>,
}
impl Externals {
    fn new<'a>(lsas: impl Iterator<Item = (LsaId, &'a LsaEntry)>) -> Externals {
        let mut list: Vec<_> = lsas.map(|(id, e)| ((e.lsa.rt, e.lsa.id, e.lsa.sn), id)).collect();
        list.sort_unstable_by_key(|(key, _)| *key);
        let (keys, ids): (Vec<_>, Vec<_>) = list.into_iter().unzip();
        Externals { is_used: vec![false; ids.len()], keys, ids }
    }
    fn of_router(&mut self, rid: u32) -> &[LsaId] {
        let start = self.keys.partition_point(|(rt, ..)| *rt < rid);
        let end = self.keys.partition_point(|(rt, ..)| *rt <= rid);
        self.is_used[start..end].fill(true);
        &self.ids[start..end]
    }
    fn unused(&self) -> impl Iterator<Item = (u32, LsaId)> + '_ {
        let all = self.keys.iter().zip(&self.ids).zip(&self.is_used);
        all.filter(|(_, is_used)| !**is_used).map(|(((rt, ..), id), _)| (*rt, *id))
    }
}

// Database

/// Which LSAs should be shown (`struct lsadb_show_data`). Unlike in the original,
/// zero is not the same as nothing.
#[derive(Default)]
struct LsadbFilter {
    scope: Option<LsaScope>,
    area: u32,
    ty: Option<u32>,
    lsid: Option<u32>,
    router: Option<Router>,
}
#[derive(Clone, Copy)]
enum Router {
    Own,
    Id(u32),
}

impl LsadbFilter {
    /// `lsadb_args`: later arguments replace earlier ones.
    fn parse(p: &mut Parser<'_>) -> CfResult<(LsadbFilter, Option<Rc<str>>)> {
        let mut f = LsadbFilter::default();
        let mut name = None;
        loop {
            match p.one_of(&["global", "area", "link", "type", "lsid", "self", "router"])? {
                Some(0) => f.scope = Some(LsaScope::As),
                Some(1) => {
                    f.scope = Some(LsaScope::Area);
                    f.area = p.idval()?;
                }
                Some(2) => f.scope = Some(LsaScope::Link),
                Some(3) => f.ty = Some(p.expr()?),
                Some(4) => f.lsid = Some(p.idval()?),
                Some(5) => f.router = Some(Router::Own),
                Some(_) => f.router = Some(Router::Id(p.idval()?)),
                None => match p.opt_proto_name()? {
                    Some(n) => name = Some(n),
                    None => return Ok((f, name)),
                },
            }
        }
    }
    fn accepts(&self, p: &OspfProto, e: &LsaEntry) -> bool {
        // For user convenience, the scope is ignored in types.
        let same_type = |ty: u32| e.lsa.etype(p.ospf2) as u32 & 0x0fff == ty & 0x0fff;
        let router = self.router.map(|r| match r {
            Router::Own => p.router_id,
            Router::Id(id) => id,
        });
        self.scope.is_none_or(|s| s == e.ty.scope())
            && (self.scope != Some(LsaScope::Area) || e.domain == self.area)
            && self.ty.is_none_or(same_type)
            && self.lsid.is_none_or(|id| id == e.lsa.id)
            && router.is_none_or(|r| r == e.lsa.rt)
    }
}

impl OspfProto {
    /// Accepted LSAs sorted for `show ospf lsadb` (`lsa_compare_for_lsadb`).
    fn lsas_to_show(&self, filter: &LsadbFilter) -> Vec<LsaId> {
        let list = self.lsdb.iter().filter(|(_, e)| e.has_body() && filter.accepts(self, e));
        let mut list: Vec<LsaId> = list.map(|(id, _)| id).collect();
        list.sort_by_cached_key(|id| {
            let e = &self.lsdb[*id];
            (Reverse(e.ty.scope()), e.domain, e.lsa.rt, e.lsa.id, e.ty, e.lsa.sn)
        });
        list
    }
    /// One LSA, with a header when it is in another domain than the last one.
    fn show_lsadb_line(&self, core: &Core, cli: &CliRef, id: LsaId, last: &mut Option<(LsaScope, u32)>) {
        let Some(e) = self.lsdb.get(id).filter(|e| e.has_body()) else { return };
        let domain = (e.ty.scope(), e.domain);
        if last.replace(domain) != Some(domain) {
            cli_msg!(cli, -1017, "");
            match e.ty.scope() {
                LsaScope::As => cli_msg!(cli, -1017, "Global"),
                LsaScope::Area => cli_msg!(cli, -1017, "Area {}", RouterId(e.domain)),
                LsaScope::Link => cli_msg!(cli, -1017, "Link {}", self.link_name(core, e.domain)),
                LsaScope::Reserved => {}
            }
            cli_msg!(cli, -1017, "");
            cli_msg!(cli, -1017, " Type   LS ID           Router          Sequence   Age  Checksum");
        }
        let l = e.header(core.now());
        let (id, rt) = (RouterId(l.id).to_string(), RouterId(l.rt).to_string());
        let ty = l.etype(self.ospf2);
        let words = ls::describe(e).filter(|w| self.ospf2 && !w.is_empty());
        let end = words.map_or(String::new(), |w| format!("  {}", w.join("; ")));
        let sum = l.checksum;
        cli_msg!(cli, -1017, " {ty:04x}  {id:<15} {rt:<15}  {:08x} {:>5}    {sum:04x}{end}", l.sn, l.age);
    }
    /// Name of the interface with LSAs of link scope.
    fn link_name(&self, core: &Core, iface_id: u32) -> String {
        let own = self.ifaces.iter().find(|(_, i)| i.iface_id == iface_id).and_then(|(_, i)| i.iface.clone());
        own.or_else(|| core.if_find_by_index(iface_id)).map_or("?".into(), |i| i.name.clone())
    }
}

#[cfg(test)]
mod tests;
