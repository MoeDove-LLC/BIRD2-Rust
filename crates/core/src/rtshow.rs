//! `show route` (`nest/rt-show.c`).

use crate::channel::{ChannelId, ExportState};
use crate::cli::CliRef;
use crate::fib::{FibCursor, FibWalk};
use crate::filter::{FilterRef, FilterResult};
use crate::proto::{PreExport, ProtoId};
use crate::table::{Net, RaMode, Routes, Rte, RteFlags, TableId};
use crate::trie::TrieWalk;
use crate::{attrs, cli_msg, Core};
use bird_lib::digits::{pad, push_num};
use bird_lib::time::{TimeFormat, TimeFormatter};
use bird_lib::{NetAddr, NetType};
use std::cell::RefCell;
use std::fmt::Write;
use std::rc::Rc;

/// Networks shown by one step of a long listing.
const NETS_PER_STEP: usize = 256;
/// Networks examined by one step, when most of them are not to be shown.
const NETS_EXAMINED: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AddrMode {
    Equal,
    For,
    In,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExportMode {
    None,
    Preexport,
    Export,
    Noexport,
    Exported,
}

/// Arguments of the command (`struct rt_show_data`).
#[derive(Clone)]
pub struct RtShow {
    pub addr: Option<(AddrMode, NetAddr)>,
    pub tables: Vec<TableId>,
    /// Tables were named explicitly, so show even empty ones.
    pub tables_set: bool,
    /// Tables which are not suitable for the other arguments are an error;
    /// otherwise they are left out (`RSD_TDB_NMN`).
    pub need_net: bool,
    pub verbose: bool,
    pub filter: FilterRef,
    pub show_protocol: Option<ProtoId>,
    pub export_protocol: Option<ProtoId>,
    pub export_channel: Option<ChannelId>,
    pub export_mode: ExportMode,
    pub primary_only: bool,
    pub filtered: bool,
    /// Show routes suppressed by damping.
    pub damped: bool,
    /// 0 none, 1 stats, 2 count only.
    pub stats: u8,
}

impl Default for RtShow {
    /// `show route` without arguments.
    fn default() -> Self {
        RtShow {
            addr: None,
            tables: vec![],
            tables_set: false,
            need_net: false,
            verbose: false,
            filter: FilterRef::Accept,
            show_protocol: None,
            export_protocol: None,
            export_channel: None,
            export_mode: ExportMode::None,
            primary_only: false,
            filtered: false,
            damped: false,
            stats: 0,
        }
    }
}

/// Table to be shown with the channel for export modes.
#[derive(Clone, Copy)]
struct ShownTable {
    table: TableId,
    export_channel: Option<ChannelId>,
    clear_seq: u64,
}

#[derive(Clone, Copy, Default)]
struct Counters {
    nets: u32,
    routes: u32,
    shown: u32,
}

/// What is known about previous routes of a network.
#[derive(Default)]
struct Counted {
    /// There was one.
    any: bool,
    /// MPLS label of the last shown one.
    label: Option<Option<u32>>,
}

/// Position in the current table. It stays valid when the table changes.
enum Walk {
    Fib(FibWalk),
    /// Ordered walk through a part of the table.
    Trie(TrieWalk),
    /// Just the longest match, unless it is done.
    Route { done: bool },
    /// Only numbers are wanted, so networks may go in the order of memory.
    Count(FibCursor),
}

/// `in` and `for` accept an IP network also for some other tables, where it is
/// compared with the destination. The original refuses that.
fn is_searchable(mode: AddrMode, addr: &NetAddr, ty: NetType) -> bool {
    use NetType::*;
    matches!(
        (mode, addr.net_type(), ty),
        (AddrMode::In, Ip4, Vpn4 | Roa4 | Flow4)
            | (AddrMode::In, Ip6, Vpn6 | Roa6 | Flow6 | Ip6Sadr)
            | (AddrMode::For, Ip4, Roa4 | Flow4)
            | (AddrMode::For, Ip6, Roa6 | Flow6)
    )
}
/// Is the network of a table chosen by the argument? For `for` in tables without the
/// longest match, these are all networks which contain the address.
fn is_chosen(mode: AddrMode, addr: &NetAddr, n: &NetAddr) -> bool {
    if let (AddrMode::In, NetAddr::Ip4 { .. }, NetAddr::Ip4 { .. }) = (mode, addr, n) {
        return n.is_in(addr);
    }
    let same_type = n.net_type() == addr.net_type();
    match mode {
        AddrMode::Equal => n == addr,
        AddrMode::In if same_type => n.is_in(addr) && n.rd() == addr.rd(),
        AddrMode::In => n.ip_net().is_some_and(|n| n.is_in(addr)),
        AddrMode::For => n.ip_net().is_some_and(|n| addr.is_in(&n)),
    }
}

/// Command in progress.
struct Show {
    d: RtShow,
    tables: Vec<ShownTable>,
    /// Index of the current table.
    cur: usize,
    /// Position in the current table, `None` before its beginning.
    walk: Option<Walk>,
    /// Table with the last printed heading.
    headed: Option<usize>,
    total: Counters,
    /// Counters at the beginning of the current table.
    before: Counters,
    tables_done: u32,
    config_generation: u64,
    /// Made when it is needed.
    times: Option<Rc<RefCell<TimeFormatter>>>,
}

impl Core {
    /// Start the command as a continuation of the session. Queries for a single
    /// network are answered at once.
    pub fn rt_show(&mut self, cli: &CliRef, d: RtShow) {
        // Filtered routes are neither exported nor have sensible ordering.
        let invalid_routes = d.filtered || d.damped;
        if invalid_routes && (d.export_mode != ExportMode::None || d.primary_only) || d.filtered && d.damped {
            return cli_msg!(cli, 9001, "Incompatible show route options");
        }
        let tables = match self.rt_show_tables(&d) {
            Ok(t) => t,
            Err(msg) => return cli_msg!(cli, 9001, "{}", msg),
        };
        let mut show = Show {
            d,
            tables,
            cur: 0,
            walk: None,
            headed: None,
            total: Counters::default(),
            before: Counters::default(),
            tables_done: 0,
            config_generation: self.config_generation(),
            times: None,
        };
        // Results of requests to the kernel are shown, too.
        self.krt_flush();
        let is_longest_match =
            |a: &NetAddr| show.tables.iter().all(|t| self.tables[t.table].addr_type == a.net_type());
        match show.d.addr.clone() {
            Some((AddrMode::Equal, addr)) => show.single_net(self, cli, AddrMode::Equal, &addr),
            Some((AddrMode::For, addr)) if is_longest_match(&addr) => {
                show.single_net(self, cli, AddrMode::For, &addr)
            }
            _ => {
                let locked: Vec<TableId> = show.tables.iter().map(|t| t.table).collect();
                locked.iter().for_each(|t| self.rt_lock_table(*t));
                cli.set_locked_tables(locked.clone());
                let unlock = move |core: &mut Core| locked.iter().for_each(|t| core.rt_unlock_table(*t));
                cli.set_cont_cleanup(Box::new(move |core, cli| show.step(core, cli)), Box::new(unlock));
            }
        }
    }

    /// Tables given by arguments or implied by them (`rt_show_prepare_tables`).
    fn rt_show_tables(&self, d: &RtShow) -> Result<Vec<ShownTable>, String> {
        let mut out = vec![];
        for mut t in self.rt_show_candidates(d) {
            let table = &self.tables[t.table];
            if d.export_mode != ExportMode::None && t.export_channel.is_none() {
                t.export_channel =
                    d.export_channel.filter(|c| self.channels[*c].table == t.table).or_else(|| {
                        d.export_protocol.and_then(|p| self.proto_find_channel_by_table(p, t.table))
                    });
                if t.export_channel.is_none() {
                    if d.need_net {
                        return Err(format!("No export channel for table {}", table.name));
                    }
                    continue;
                }
            }
            let suits = |(mode, a): &(AddrMode, NetAddr)| {
                a.net_type() == table.addr_type || d.need_net && is_searchable(*mode, a, table.addr_type)
            };
            if !d.addr.as_ref().is_none_or(suits) {
                if d.need_net {
                    return Err(format!("Incompatible type of prefix/ip for table {}", table.name));
                }
                continue;
            }
            out.push(t);
        }
        if out.is_empty() {
            return Err("No valid tables".into());
        }
        Ok(out)
    }
    /// `rt_show_get_default_tables`
    fn rt_show_candidates(&self, d: &RtShow) -> Vec<ShownTable> {
        let plain =
            |table| ShownTable { table, export_channel: None, clear_seq: self.tables[table].clear_seq };
        let of_channel =
            |c: ChannelId| ShownTable { export_channel: Some(c), ..plain(self.channels[c].table) };
        if !d.tables.is_empty() {
            d.tables.iter().copied().map(plain).collect()
        } else if let Some(c) = d.export_channel {
            vec![of_channel(c)]
        } else if let Some(p) = d.export_protocol {
            let list = self.protos[p].channels.iter().copied();
            list.filter(|c| self.channels[*c].export_state != ExportState::Down).map(of_channel).collect()
        } else if let Some(p) = d.show_protocol {
            self.protos[p].channels.iter().map(|c| plain(self.channels[*c].table)).collect()
        } else {
            let defaults = self.config.iter().flat_map(|c| c.def_tables.iter().flatten());
            defaults.map(|t| t.table.get()).filter(|t| self.tables.contains(*t)).map(plain).collect()
        }
    }
}

impl Show {
    fn table(&self) -> ShownTable {
        self.tables[self.cur]
    }

    /// Show one network in all tables (`rt_show`).
    fn single_net(mut self, core: &mut Core, cli: &CliRef, mode: AddrMode, addr: &NetAddr) {
        while self.cur < self.tables.len() {
            self.begin_table();
            let t = &core.tables[self.table().table];
            let found = if mode == AddrMode::For { t.route(addr) } else { t.fib.find(addr) };
            if let Some(slot) = found.and_then(|n| t.fib.find_slot(&n.addr)) {
                self.show_net(core, cli, slot);
            }
            // The original prints no statistics here.
            if self.total.routes > self.before.routes {
                self.show_stats(core, cli);
            }
            self.cur += 1;
        }
        if self.total.routes == 0 {
            cli_msg!(cli, 8001, "Network not found");
        } else {
            self.finish(cli);
        }
    }

    /// Continue with a part of the listing; returns `true` at the end
    /// (`rt_show_cont`).
    fn step(&mut self, core: &mut Core, cli: &CliRef) -> bool {
        // Undo can publish the same configuration again.
        if self.config_generation != core.config_generation() {
            cli_msg!(cli, 8004, "Stopped due to reconfiguration");
            return true;
        }
        core.krt_flush();
        let target = self.table();
        // Dynamic protocols can disappear without a commit. Export modes
        // are already bound to a specific channel of the selected instance.
        if self.d.show_protocol.is_some_and(|p| !core.protos.contains(p))
            || target.export_channel.is_some_and(|c| !core.channels.contains(c))
        {
            cli_msg!(cli, 8004, "Stopped because the protocol or channel was removed");
            return true;
        }
        let table = &core.tables[target.table];
        if target.clear_seq != table.clear_seq {
            cli_msg!(cli, 8004, "Stopped because table {} was cleared", table.name);
            return true;
        }
        if self.walk.is_none() {
            self.begin_table();
            self.walk = Some(self.begin_walk(core));
            if self.d.tables_set {
                self.show_heading(core, cli);
            }
        }
        if let Some(Walk::Count(cursor)) = &self.walk {
            return self.count_routes(core, *cursor) && self.end_table(core, cli);
        }
        let mut shown = 0;
        for _ in 0..NETS_EXAMINED {
            if shown == NETS_PER_STEP {
                break;
            }
            match self.next_net(core) {
                None => return self.end_table(core, cli),
                Some(slot) => shown += slot.is_some_and(|i| self.show_net(core, cli, i)) as usize,
            }
        }
        false
    }

    fn begin_table(&mut self) {
        self.tables_done += 1;
        self.before = self.total;
    }
    fn begin_walk(&self, core: &Core) -> Walk {
        let t = &core.tables[self.table().table];
        match (&self.d.addr, &t.trie) {
            // An index kept only for retiring channels can disappear between steps.
            // Start in FIB order in that case, as we cannot switch orders mid-walk.
            (Some((AddrMode::In, addr)), Some(trie))
                if t.addr_type == addr.net_type() && t.is_ip() && t.config.opts.borrow().needs_trie() =>
            {
                Walk::Trie(trie.walk(Some(addr)))
            }
            (Some((AddrMode::For, addr)), _) if t.addr_type == addr.net_type() => Walk::Route { done: false },
            (Some(_), _) => Walk::Fib(FibWalk::of_addresses()),
            _ if self.is_plain_count() => Walk::Count(t.fib.cursor_of_slots()),
            _ if self.reads_attributes() => Walk::Fib(FibWalk::of_attributes()),
            _ => Walk::Fib(FibWalk::default()),
        }
    }
    /// Exports get slower with prefetched attributes.
    fn reads_attributes(&self) -> bool {
        let RtShow { filter, export_mode, stats, .. } = &self.d;
        *export_mode == ExportMode::None && (*stats != 2 || !matches!(filter, FilterRef::Accept))
    }
    /// All routes of the table are counted.
    fn is_plain_count(&self) -> bool {
        let RtShow { addr, filter, show_protocol, export_mode, primary_only, stats, .. } = &self.d;
        let has_all = addr.is_none() && show_protocol.is_none() && matches!(filter, FilterRef::Accept);
        *stats == 2 && has_all && *export_mode == ExportMode::None && !primary_only
    }
    /// Continue counting; returns `true` at the end of the table.
    fn count_routes(&mut self, core: &Core, mut cursor: FibCursor) -> bool {
        let Some(t) = core.tables.get(self.table().table) else { return true };
        for _ in 0..NETS_EXAMINED {
            let Some(net) = t.fib.next(&mut cursor).and_then(|i| t.fib.slot(i)) else { return true };
            let count = net.routes.iter().filter(|r| self.is_selected(r)).count() as u32;
            self.total.nets += (count > 0) as u32;
            self.total.routes += count;
            self.total.shown += count;
        }
        self.walk = Some(Walk::Count(cursor));
        false
    }
    /// Advance the walk and return the slot of the network. `None` is the end of the table,
    /// `Some(None)` a network which is not to be shown.
    fn next_net(&mut self, core: &Core) -> Option<Option<u32>> {
        let t = core.tables.get(self.tables[self.cur].table)?;
        match self.walk.as_mut()? {
            Walk::Fib(c) => {
                let (slot, net) = t.fib.next_node(c)?;
                let is_wanted = |(mode, a): &(AddrMode, NetAddr)| is_chosen(*mode, a, &net.addr);
                Some(self.d.addr.as_ref().is_none_or(is_wanted).then_some(slot))
            }
            Walk::Route { done } => {
                if std::mem::replace(done, true) {
                    return None;
                }
                let net = self.d.addr.as_ref().and_then(|(_, a)| t.route(a));
                Some(net.and_then(|n| t.fib.find_slot(&n.addr)))
            }
            Walk::Trie(w) => Some(t.fib.find_slot(&t.trie.as_ref()?.walk_next(w)?)),
            Walk::Count(_) => None,
        }
    }
    /// Close the current table and go to the next one; returns `true` after the
    /// last one.
    fn end_table(&mut self, core: &Core, cli: &CliRef) -> bool {
        self.show_stats(core, cli);
        self.walk = None;
        self.cur += 1;
        let done = self.cur == self.tables.len();
        if done {
            self.finish(cli);
        }
        done
    }
    fn finish(&self, cli: &CliRef) {
        if self.d.stats == 0 || self.tables_done < 2 {
            return cli.end();
        }
        if self.headed.is_some() {
            cli_msg!(cli, -1007, "");
        }
        let c = &self.total;
        cli_msg!(
            cli,
            14,
            "Total: {} of {} routes for {} networks in {} tables",
            c.shown,
            c.routes,
            c.nets,
            self.tables_done
        );
    }

    /// Heading of the current table (`rt_show_table`).
    fn show_heading(&mut self, core: &Core, cli: &CliRef) {
        // There are none in `show route count`.
        if self.d.stats == 2 || self.headed == Some(self.cur) {
            return;
        }
        if self.headed.is_some() {
            cli_msg!(cli, -1007, "");
        }
        cli_msg!(cli, -1007, "Table {}:", core.tables[self.table().table].name);
        self.headed = Some(self.cur);
    }
    fn show_stats(&mut self, core: &Core, cli: &CliRef) {
        if self.d.stats == 0 {
            return;
        }
        self.show_heading(core, cli);
        cli_msg!(
            cli,
            -1007,
            "{} of {} routes for {} networks in table {}",
            self.total.shown - self.before.shown,
            self.total.routes - self.before.routes,
            self.total.nets - self.before.nets,
            core.tables[self.table().table].name
        );
    }

    fn is_selected(&self, r: &Rte) -> bool {
        if self.d.filtered {
            r.is_filtered()
        } else if self.d.damped {
            r.is_damped() && !r.is_filtered()
        } else {
            // Routes waiting for a next hop or for validation are still visible.
            let has_waiting = self.d.export_mode == ExportMode::None && !self.d.primary_only;
            r.is_valid() || has_waiting && r.is_imported()
        }
    }

    /// Show routes of one network (`rt_show_net`). Tells whether there was any output.
    fn show_net(&mut self, core: &mut Core, cli: &CliRef, slot: u32) -> bool {
        let shown = self.total.shown;
        if matches!(self.d.export_mode, ExportMode::None | ExportMode::Exported) {
            if let Some(net) = core.tables[self.table().table].fib.slot(slot) {
                self.show_present(core, cli, net);
            }
        } else if let Some(net) = core.tables[self.table().table].fib.slot(slot) {
            // Hooks of the protocol may change anything.
            let (net, routes) = (net.addr.clone(), net.routes.clone());
            self.show_exports(core, cli, &net, &routes);
        }
        self.d.stats < 2 && self.total.shown != shown
    }
    /// Show routes as they are in the table.
    fn show_present(&mut self, core: &Core, cli: &CliRef, net: &Net) {
        // A channel may be gone, as those of dynamic protocols.
        let channel = self.table().export_channel.filter(|_| self.d.export_mode == ExportMode::Exported);
        let state = channel.map(|c| core.channels.get(c).filter(|c| c.export_state != ExportState::Down));
        let is_exported = |r: &Rte| state.is_none_or(|c| c.is_some_and(|c| c.export_map.test(r.id)));
        let mut counted = Counted::default();
        for (i, r) in net.routes.iter().enumerate() {
            if !self.is_selected(r) {
                continue;
            }
            self.count(&mut counted);
            if is_exported(r) && self.is_from_protocol(r) {
                // Filters may change the route.
                let mut copy = match self.d.filter {
                    FilterRef::Accept => None,
                    _ => Some(r.clone()),
                };
                if copy.as_mut().is_none_or(|r| self.is_accepted(core, &net.addr, r)) {
                    let is_primary = i == 0 && r.is_valid();
                    self.show_route(core, cli, &net.addr, copy.as_ref().unwrap_or(r), is_primary, &mut counted);
                }
            }
            if self.d.primary_only {
                break;
            }
        }
    }
    /// Show routes which are or are not exported.
    fn show_exports(&mut self, core: &mut Core, cli: &CliRef, net: &NetAddr, routes: &Routes) {
        // Set when the remaining routes are not subject to export.
        let mut pass = false;
        let mut counted = Counted::default();
        for (i, orig) in routes.iter().enumerate() {
            if !self.is_selected(orig) {
                continue;
            }
            self.count(&mut counted);
            if pass {
                continue;
            }
            let mut r = orig.clone();
            if self.is_exported(core, net, routes, &mut r, &mut pass)
                && self.is_from_protocol(&r)
                && self.is_accepted(core, net, &mut r)
            {
                self.show_route(core, cli, net, &r, i == 0, &mut counted);
            }
            if self.d.primary_only {
                break;
            }
        }
    }
    fn is_from_protocol(&self, r: &Rte) -> bool {
        self.d.show_protocol.is_none_or(|p| p == r.src.proto)
    }
    fn is_accepted(&self, core: &Core, net: &NetAddr, r: &mut Rte) -> bool {
        core.f_run(&self.d.filter, net, r, false) == FilterResult::Accept
    }
    fn count(&mut self, c: &mut Counted) {
        self.total.routes += 1;
        self.total.nets += !std::mem::replace(&mut c.any, true) as u32;
    }

    /// Whether the route passes to the export channel as asked by the export mode.
    /// The route becomes what the channel would get.
    fn is_exported(
        &self,
        core: &mut Core,
        net: &NetAddr,
        routes: &Routes,
        r: &mut Rte,
        pass: &mut bool,
    ) -> bool {
        let mode = self.d.export_mode;
        let Some(ch) = self.table().export_channel else { return true };
        // A channel may be gone, as those of dynamic protocols.
        let Some(c) = core.channels.get(ch).filter(|c| c.export_state != ExportState::Down) else {
            return false;
        };
        let (pid, ra_mode, out_filter) = (c.proto, c.ra_mode.for_net(net), c.out_filter.clone());

        if mode == ExportMode::Export && ra_mode == RaMode::Merged {
            *pass = true;
            let merged = core.with_inst(pid, |p, core| core.rt_export_merged(p, ch, net, routes, true));
            let Some(m) = merged.flatten() else { return false };
            *r = m.into_owned();
            return true;
        }
        let verdict = match core.is_kept_from(ch, net) {
            true => PreExport::Reject,
            false => core
                .with_inst(pid, |p, core| core.ask_preexport(p, ch, net, r, true))
                .unwrap_or(PreExport::Reject),
        };
        *pass |= matches!(ra_mode, RaMode::Optimal | RaMode::Merged);
        if matches!(verdict, PreExport::Reject | PreExport::Drop) {
            return false;
        }
        if mode == ExportMode::Preexport {
            return true;
        }
        // This is what should be exported by the present filter. It may differ
        // from what was exported, which is shown by `exported`.
        let accepted = verdict == PreExport::Accept
            || core.f_with_export(ch, |core| core.f_run(&out_filter, net, r, true)) == FilterResult::Accept
                && core.with_inst(pid, |p, core| p.postexport(core, ch, net, r, true)).unwrap_or(false);
        *pass |= accepted && mode == ExportMode::Export && ra_mode == RaMode::Accepted;
        accepted == (mode == ExportMode::Export)
    }

    /// Show one route (`rt_show_rte`).
    fn show_route(&mut self, core: &Core, cli: &CliRef, net: &NetAddr, r: &Rte, primary: bool, before: &mut Counted) {
        self.total.shown += 1;
        if self.d.stats == 2 {
            return;
        }
        self.show_heading(core, cli);
        let a = &r.attrs;
        let label = a.eattrs.find(attrs::EA_MPLS_LABEL).map(|a| a.val.int());
        let is_named = before.label.replace(label) != Some(label);
        let sync_error = primary && has_sync_error(core, self.table().table, r);
        let times = self.times.get_or_insert_with(|| time_formatter(core, cli));
        cli.msg_with(-1007, |out| {
            let start = out.len();
            if is_named {
                net.push_to(out);
            }
            if let Some(l) = label.filter(|_| is_named) {
                let _ = write!(out, " mpls {l}");
            }
            pad(out, start, 20);
            [" ", a.dest.name(), " [", &r.src.proto_name.borrow(), " "].iter().for_each(|s| out.push_str(s));
            times.borrow_mut().push(r.lastmod(), core.now(), core.now_real(), out);
            if !a.from.is_zero() && a.nexthop().map(|n| n.gw) != Some(a.from) {
                let _ = write!(out, " from {}", a.from);
            }
            out.push(']');
            out.push_str(match (primary, sync_error) {
                (true, true) => " !",
                (true, false) => " *",
                _ => "",
            });
            match r.src.class.rte.route_info {
                Some(f) => f(core, r, out),
                None => {
                    out.push_str(" (");
                    push_num(out, a.pref.into());
                    out.push(')');
                }
            }
            true
        });
        if a.is_reachable() {
            a.nh.iter().for_each(|n| show_nexthop(cli, -1007, n, a.nh.len() > 1));
        }
        if r.flags.contains(RteFlags::FLOW_INVALID) {
            cli_msg!(cli, -1007, "\tnot used: unreachable (FlowSpec validation failed)");
        }
        if r.is_unresolved() && core.tables[self.table().table].gateway_needs_input(r.id) {
            cli_msg!(cli, -1007, "\tnot used: gateway policy needs the original input");
        } else if r.is_unresolved() && core.tables[self.table().table].gateway_blocked(r.id) {
            cli_msg!(cli, -1007, "\tnot used: no eligible next hop under the import policy");
        } else if r.is_unresolved() {
            let addr = a.hostentry.as_ref().map(|he| he.addr).or(a.nexthop().map(|n| n.gw));
            let addr = addr.filter(|a| !a.is_zero()).map_or(String::new(), |a| format!("{a} "));
            let place = a.hostentry.as_ref().map_or(String::new(), |he| {
                let tables = he.via().tables;
                let s = if tables.len() > 1 { "s" } else { "" };
                format!(" in table{s} {}", core.rt_table_names(tables.into_iter()))
            });
            cli_msg!(cli, -1007, "\tnot used: next hop {addr}is not reachable{place}");
        }
        if self.d.verbose {
            core.rta_show(cli, a);
            core.damping_show_route(cli, net, r);
        }
    }
}

/// A kernel protocol failed to install the route.
pub(crate) fn has_sync_error(core: &Core, table: TableId, r: &Rte) -> bool {
    let attached = core.tables[table].config.krt_attached.borrow();
    attached.iter().any(|name| {
        let inst = core.find_proto(name).and_then(|p| core.protos[p].inst.as_deref());
        inst.is_some_and(|p| p.sync_error(core, r))
    })
}

fn time_formatter(core: &Core, cli: &CliRef) -> Rc<RefCell<TimeFormatter>> {
    let own = cli.time_format.borrow();
    let configured = core.config.as_ref().map(|c| &c.tf_route);
    let default = TimeFormat::iso_long_ms();
    core.cli.formatter(own.as_ref().or(configured).unwrap_or(&default))
}

/// A line about a next hop, as in `show route`
pub fn show_nexthop(cli: &CliRef, code: i32, n: &attrs::Nexthop, multipath: bool) {
    cli.msg_with(code, |out| {
        if n.gw.is_zero() {
            out.push_str("\tdev ");
        } else {
            let _ = write!(out, "\tvia {} on ", n.gw);
        }
        out.push_str(n.iface.as_ref().map_or("???", |i| &i.name));
        if !n.labels.is_empty() {
            let _ = write!(out, " mpls {}", attrs::format_labels(&n.labels));
        }
        out.push_str(if n.onlink { " onlink" } else { "" });
        if multipath {
            let _ = write!(out, " weight {}", n.weight as u32 + 1);
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::{Nexthop, Rta, Rtd, Rts};
    use crate::cli::Cli;
    use crate::conf::{symbols, CommitResult, Config, Reconfig};
    use crate::table::{TableConfig, TableOpts};
    use crate::testutil::{add_channel, add_proto, table_config, DUMMY};
    use bird_lib::{Btime, Ip4, IpAddr, Rd, Scope};

    struct Idle {
        id: ProtoId,
    }
    impl crate::proto::Proto for Idle {
        crate::proto_common!();
    }

    struct World {
        core: Core,
        ch: ChannelId,
        t: TableId,
    }

    fn net(i: u32) -> NetAddr {
        NetAddr::ip4(Ip4(0x0a00_0000 | i << 8), 24)
    }

    fn config(tables: Vec<Rc<TableConfig>>) -> Config {
        let mut cf = Config::new("test", Btime::ZERO, symbols::Scope::root());
        cf.router_id.set(1);
        cf.tables = tables;
        cf
    }

    impl World {
        fn new(change: impl FnOnce(&mut TableOpts)) -> World {
            let mut core = Core::new(vec![]);
            core.evloop.now = Btime::secs(1000);
            let (t, ch) = World::table(&mut core, "t", change);
            World { core, ch, t }
        }
        fn table(core: &mut Core, name: &str, change: impl FnOnce(&mut TableOpts)) -> (TableId, ChannelId) {
            let t = core.rt_setup(&table_config(name, NetType::Ip4, change));
            core.rt_lock_table(t);
            let p = add_proto(core, &DUMMY, &format!("p_{name}"), |id| Box::new(Idle { id }));
            (t, add_channel(core, p, t, RaMode::Any))
        }
        fn update(&mut self, i: u32, present: bool) {
            let src = self.core.rt_get_source(self.core.channels[self.ch].proto, 0);
            let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Blackhole);
            a.pref = 100;
            self.core.rte_update(self.ch, &net(i), present.then(|| Rte::new(a, &src)), &src);
        }
        fn show(&mut self, change: impl FnOnce(&mut RtShow)) -> CliRef {
            let cli = Cli::detached();
            let mut d = RtShow { tables: vec![self.t], tables_set: true, need_net: true, ..RtShow::default() };
            change(&mut d);
            self.core.rt_show(&cli, d);
            cli
        }
        /// Finish the command.
        fn finish(&mut self, cli: &CliRef) -> String {
            while self.core.cli_continue(cli) {}
            cli.take_output()
        }
    }

    /// Networks in the output.
    fn nets(text: &str) -> Vec<&str> {
        text.lines().filter_map(|l| l.split(' ').find(|w| w.ends_with("/24")).map(|w| w.trim_start_matches("1007-"))).collect()
    }

    #[test]
    fn long_listing_is_divided() {
        let mut w = World::new(|_| {});
        (0..800).for_each(|i| w.update(i, true));
        let cli = w.show(|_| {});
        let mut steps = vec![];
        while w.core.cli_continue(&cli) {
            steps.push(nets(&cli.take_output()).len());
        }
        assert_eq!(steps, [256, 256, 256, 32]);
    }

    #[test]
    fn last_trie_user_retires_during_listing() {
        let n = (2 * NETS_PER_STEP + 1) as u32;
        for keep in [false, true] {
            let mut w = World::new(|o| o.trie_needed = true);
            let t = w.t;
            (0..n).for_each(|i| w.update(i, true));
            let locks = w.core.tables[t].use_count;
            let dep = w.core.rt_setup(&table_config("dep", NetType::Flow4, |_| {}));
            w.core.rt_flowspec_link(t, dep);
            let old = Rc::new(config(vec![w.core.tables[t].config.clone()]));
            let new = Rc::new(config(vec![table_config("t", NetType::Ip4, |o| o.trie_needed = keep)]));
            w.core.rt_commit(&new, Some(&old));
            assert_eq!(new.tables[0].table.get(), t);
            w.core.config = Some(new);
            assert!(w.core.tables[t].trie.is_some());
            let cli = w.show(|d| d.addr = Some((AddrMode::In, NetAddr::ip4(Ip4(0x0a00_0000), 8))));
            assert!(w.core.cli_continue(&cli));
            let mut out = cli.take_output();
            assert!((1..n as usize).contains(&nets(&out).len()));
            w.core.rt_flowspec_unlink(t, dep);
            assert_eq!(w.core.tables[t].trie.is_some(), keep);
            out += &w.finish(&cli);
            assert_eq!(w.core.tables[t].use_count, locks);
            assert!(out.ends_with("0000 \n"));
            let mut shown = nets(&out);
            let mut expected: Vec<_> = (0..n).map(|i| net(i).to_string()).collect();
            if !keep {
                shown.sort_unstable();
                expected.sort_unstable();
            }
            assert_eq!(shown, expected);
        }
    }

    #[test]
    fn undo_during_listing() {
        let mut core = Core::new(vec![]);
        let commit = |core: &mut Core| {
            let tables = ["a", "b"].map(|name| table_config(name, NetType::Ip4, |_| {}));
            let cf = config(tables.into());
            assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
        };
        commit(&mut core);
        let original = core.config.clone().unwrap();
        let tables = core.table_order.clone();
        let cli = Cli::detached();
        core.rt_show(&cli, RtShow { tables: tables.clone(), tables_set: true, ..RtShow::default() });
        assert!(core.cli_continue(&cli));
        assert_eq!(cli.take_output(), "1007-Table a:\n");
        commit(&mut core);
        assert_eq!(core.config_undo(), CommitResult::Done);
        assert!(Rc::ptr_eq(core.config.as_ref().unwrap(), &original));
        assert!(core.cli_continue(&cli));
        assert_eq!(cli.take_output(), "8004 Stopped due to reconfiguration\n");
        assert!(!core.cli_continue(&cli));
        assert!(tables.into_iter().all(|t| core.tables[t].use_count == 0));
    }

    /// Networks which are there all the time are listed exactly once, whatever
    /// happens to others.
    #[test]
    fn table_changes_during_listing() {
        for sorted in [false, true] {
            let mut w = World::new(|o| o.trie = Some(sorted));
            (0..1200).filter(|i| i % 3 != 2).for_each(|i| w.update(i, true));
            let cli = w.show(|d| {
                if sorted {
                    d.addr = Some((AddrMode::In, NetAddr::ip4(Ip4(0x0a00_0000), 8)))
                }
            });
            let mut out = String::new();
            let mut step = 0;
            // The table grows faster than the listing goes.
            while w.core.cli_continue(&cli) {
                out += &cli.take_output();
                // Remove a part of routes which come and go, add others.
                (0..1200).filter(|i| i % 3 == 1 && i % 5 == step % 5).for_each(|i| w.update(i, false));
                (0..1200).filter(|i| i % 3 == 2 && i % 5 == step % 5).for_each(|i| w.update(i, true));
                (4000..4400).filter(|_| step < 20).for_each(|i| w.update(i + 400 * step, true));
                w.core.rt_prune_sync(w.t, false);
                step += 1;
            }
            out += &cli.take_output();
            assert!(step >= 3 && (sorted || step < 10), "{step} steps");
            let shown = nets(&out);
            for i in (0..1200).step_by(3) {
                let name = net(i).to_string();
                assert_eq!(shown.iter().filter(|n| **n == name).count(), 1, "{name}, sorted: {sorted}");
            }
            let mut unique = shown.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), shown.len(), "a network was listed twice");
            assert!(out.ends_with("0000 \n"), "{}", &out[out.len() - 80..]);
        }
    }

    /// Texts of times are remembered from one command to another, but each session may have its
    /// own format, and the configuration may change it too.
    #[test]
    fn formats_of_times() {
        let mut w = World::new(|_| {});
        w.update(1, true);
        let format = |fmt1: &'static str| TimeFormat { fmt1: fmt1.into(), fmt2: None, limit: Btime::ZERO };
        let cli = Cli::detached();
        let show = |w: &mut World, cli: &CliRef| {
            let d = RtShow { tables: vec![w.t], tables_set: true, need_net: true, ..RtShow::default() };
            w.core.rt_show(cli, d);
            w.finish(cli).split(['[', ']']).nth(1).unwrap().to_owned()
        };
        let default = show(&mut w, &cli);
        assert_eq!(show(&mut w, &cli), default);
        cli.set_time_format(format("first %s"));
        let first = show(&mut w, &cli);
        assert!(first.starts_with("p_t first ") && first == show(&mut w, &cli), "{first}");
        assert_eq!(show(&mut w, &Cli::detached()), default);
        cli.set_time_format(format("second"));
        assert_eq!(show(&mut w, &cli), "p_t second");
        // The route is five seconds older now.
        w.core.evloop.now -= Btime::secs(5);
        w.update(1, false);
        w.update(1, true);
        w.core.evloop.now += Btime::secs(5);
        cli.set_time_format(format("first %s"));
        assert_ne!(show(&mut w, &cli), first);
    }

    /// Counting goes through the table in another way than output of routes.
    #[test]
    fn counts() {
        let mut w = World::new(|_| {});
        (0..10_000).for_each(|i| w.update(i, true));
        (0..10_000).filter(|i| i % 7 == 0).for_each(|i| w.update(i, false));
        for i in 0..100 {
            // Some networks have only a filtered route, or a filtered one in addition.
            let r = &mut w.core.tables[w.t].fib.find_mut(&net(i * 70 + 1)).unwrap().routes[0];
            r.flags |= crate::table::RteFlags::FILTERED;
        }
        let end = |w: &mut World, change: &dyn Fn(&mut RtShow)| {
            let cli = w.show(|d| change(d));
            let mut steps = 0;
            while w.core.cli_continue(&cli) {
                steps += 1;
            }
            let out = cli.take_output();
            (out.lines().find(|l| l.contains(" networks in ")).unwrap()[5..].to_string(), steps)
        };
        // There is only one protocol, so just the way is different.
        let only = Some(w.core.channels[w.ch].proto);
        for (filtered, routes) in [(false, 8471), (true, 100)] {
            let quick = end(&mut w, &|d| (d.stats, d.filtered) = (2, filtered));
            let slow = end(&mut w, &|d| (d.stats, d.filtered, d.show_protocol) = (2, filtered, only));
            let want = format!("{routes} of {routes} routes for {routes} networks in table t");
            assert_eq!((&quick.0, quick.1), (&want, 3));
            assert_eq!(slow.0, want);
        }
        let primary = end(&mut w, &|d| (d.stats, d.primary_only) = (2, true)).0;
        assert_eq!(primary, "8471 of 8471 routes for 8471 networks in table t");
    }

    #[test]
    fn lock_of_tables_is_released() {
        let mut w = World::new(|_| {});
        (0..400).for_each(|i| w.update(i, true));
        let locks = |w: &World| w.core.tables[w.t].use_count;
        let before = locks(&w);
        let cli = w.show(|_| {});
        w.core.cli_continue(&cli);
        assert_eq!(locks(&w), before + 1);
        w.finish(&cli);
        assert_eq!(locks(&w), before);
        // The session is closed in the middle of the listing.
        let cli = w.show(|_| {});
        w.core.cli_continue(&cli);
        w.core.cli_close(&cli);
        assert_eq!(locks(&w), before);
    }

    /// Marking a table for removal does not invalidate its contents.
    #[test]
    fn private_table_is_dropped_during_listing() {
        let mut w = World::new(|o| o.internal = true);
        (0..400).for_each(|i| w.update(i, true));
        let cli = w.show(|d| d.stats = 1);
        w.core.cli_continue(&cli);
        // Locks of this test, of the channel and of the listing
        let t = w.t;
        assert_eq!(w.core.tables[t].use_count, 3);
        (0..2).for_each(|_| w.core.rt_unlock_table(t));
        w.core.rt_drop_internal(t);
        assert!(w.core.tables.contains(t), "it is still being listed");
        let out = w.finish(&cli);
        assert_eq!(nets(&out).len(), 400);
        assert!(out.ends_with("0000 \n") && out.contains(" networks in table t\n"), "{out}");
        assert!(!w.core.tables.contains(t), "nobody needs the table now");
    }

    #[test]
    fn removed_dynamic_target_interrupts_a_shared_table_listing() {
        use crate::evloop::Class;
        use crate::proto::ProtoClass;
        static CHILD: ProtoClass = ProtoClass {
            init: |core, id, cf| {
                core.proto_add_channel(id, &cf.channels[0]);
                Box::new(Idle { id })
            },
            ..crate::testutil::DUMMY_CLASS
        };

        let mut w = World::new(|_| {});
        let locks = w.core.tables[w.t].use_count;
        let parent = w.core.protos[w.core.channels[w.ch].proto].cf.clone();
        let mut cf = parent.duplicate("dyn1");
        cf.class = &CHILD;
        cf.parent = Some(parent);
        cf.channels.push(w.core.channels[w.ch].cf.clone());
        let pid = w.core.proto_spawn(Rc::new(cf), false);

        let n = (NETS_PER_STEP + 1) as u32;
        (0..n).for_each(|i| w.update(i, true));
        w.ch = w.core.protos[pid].channels[0];
        (n..2 * n).for_each(|i| w.update(i, true));
        let [source, export, live] = ["protocol dyn1", "export dyn1.ipv4", "export dyn1"].map(|args| {
            let cmd = format!("show route {args}");
            let cli = Cli::detached();
            w.core.cli_parse(&cli, &cmd).unwrap()(&mut w.core, &cli);
            assert!(w.core.cli_continue(&cli));
            assert!((1..n as usize).contains(&nets(&cli.take_output()).len()));
            cli
        });
        let settle = |core: &mut Core| {
            while core.run_events(Class::Normal, usize::MAX) | core.run_events(Class::Work, usize::MAX) {}
        };
        w.core.channel_close(w.ch);
        settle(&mut w.core);
        assert!(w.finish(&live).ends_with("0000 \n"));

        w.core.proto_unspawn(pid);
        settle(&mut w.core);
        assert!(!w.core.protos.contains(pid));
        assert_eq!(w.core.tables[w.t].rt_count, n);
        let replies = [source, export].map(|cli| w.finish(&cli));
        assert!(replies.iter().all(|r| r.lines().last().unwrap().starts_with("8004 ")), "{replies:?}");
        assert_eq!(w.core.tables[w.t].use_count, locks);
    }

    #[test]
    fn channel_close_clears_a_locked_import_table() {
        let mut w = World::new(|_| {});
        w.core.channel_setup_in_table(w.ch);
        let t = w.core.channels[w.ch].in_table.unwrap();
        let n = (NETS_EXAMINED + 1) as u32;
        (0..n).for_each(|i| w.update(i, true));
        let [listing, count] = ["stats", "count"].map(|arg| {
            let cli = Cli::detached();
            let cmd = format!("show route import table p_t.ipv4 {arg}");
            w.core.cli_parse(&cli, &cmd).unwrap()(&mut w.core, &cli);
            assert!(w.core.cli_continue(&cli));
            cli
        });
        assert!((1..n as usize).contains(&nets(&listing.take_output()).len()));
        assert!(count.take_output().is_empty());
        w.core.channel_close(w.ch);
        assert_eq!(w.core.tables[t].rt_count, 0);
        for (cli, locks) in [(listing, 2), (count, 1)] {
            assert_eq!(w.core.tables[t].use_count, locks);
            assert_eq!(w.finish(&cli), "8004 Stopped because table import was cleared\n");
        }
        assert!(!w.core.tables.contains(t));
    }

    #[test]
    fn device_next_hop_has_weight() {
        let mut w = World::new(|_| {});
        let iface = w.core.if_get_by_name("eth0");
        let src = w.core.rt_get_source(w.core.channels[w.ch].proto, 0);
        let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Unicast);
        let hop = |gw: &str, weight| Nexthop {
            gw: IpAddr::parse(gw).unwrap_or(IpAddr::NONE),
            iface: Some(iface.clone()),
            weight,
            ..Nexthop::default()
        };
        a.nh.push(hop("", 4));
        a.nh.push(hop("10.0.0.1", 1));
        w.core.rte_update(w.ch, &net(1), Some(Rte::new(a, &src)), &src);
        let cli = w.show(|d| d.addr = Some((AddrMode::Equal, net(1))));
        let out = w.finish(&cli);
        assert!(out.contains("\tdev eth0 weight 5\n"), "{out}");
        assert!(out.contains("\tvia 10.0.0.1 on eth0 weight 2\n"), "{out}");
    }

    #[test]
    fn statistics_of_a_single_network() {
        let mut w = World::new(|_| {});
        let (t2, _) = World::table(&mut w.core, "t2", |_| {});
        w.update(1, true);
        let ask = |w: &mut World, stats, tables: Vec<TableId>| {
            let cli = w.show(|d| {
                d.addr = Some((AddrMode::Equal, net(1)));
                (d.stats, d.tables) = (stats, tables);
            });
            w.finish(&cli)
        };
        let (t, row) = (w.t, "1007-1 of 1 routes for 1 networks in table t\n");
        assert_eq!(ask(&mut w, 2, vec![t]), format!("{row}0000 \n"));
        let out = ask(&mut w, 1, vec![t]);
        assert!(out.starts_with("1007-Table t:\n 10.0.1.0/24 "), "{out}");
        assert!(out.ends_with(" 1 of 1 routes for 1 networks in table t\n0000 \n"), "{out}");
        let out = ask(&mut w, 2, vec![t, t2]);
        assert_eq!(out, format!("{row}0014 Total: 1 of 1 routes for 1 networks in 2 tables\n"));
        assert_eq!(ask(&mut w, 2, vec![t2]), "8001 Network not found\n");
    }

    /// An IP prefix is good also for tables of other types.
    #[test]
    fn destinations_in_other_tables() {
        let mut w = World::new(|_| {});
        (0..3).for_each(|i| w.update(i << 4, true));
        let ip = |s: &str| Ip4::parse(s).unwrap();
        let mut table = |name: &str, nets: Vec<NetAddr>| {
            let core = &mut w.core;
            let t = core.rt_setup(&table_config(name, nets[0].net_type(), |_| {}));
            core.rt_lock_table(t);
            let p = add_proto(core, &DUMMY, &format!("p_{name}"), |id| Box::new(Idle { id }));
            let ch = add_channel(core, p, t, RaMode::Any);
            let src = core.rt_get_source(p, 0);
            for n in nets {
                let dest = if n.net_type().is_roa() { Rtd::None } else { Rtd::Blackhole };
                let a = Rta::new(Rts::Static, Scope::Universe, dest);
                core.rte_update(ch, &n, Some(Rte::new(a, &src)), &src);
            }
            t
        };
        let roa = |p, pxlen, asn| NetAddr::Roa4 { prefix: ip(p), pxlen, max_pxlen: 24, asn };
        let r = table("r", vec![roa("10.0.0.0", 8, 1), roa("10.0.16.0", 20, 2), roa("11.0.0.0", 8, 3)]);
        let vpn = |rd, p, pxlen| NetAddr::Vpn4 { rd: Rd(rd), prefix: ip(p), pxlen };
        let v = table("v", vec![vpn(1, "10.0.0.0", 8), vpn(2, "10.0.16.0", 20), vpn(1, "10.0.16.0", 20)]);
        let master = w.t;
        let mut ask = |mode, addr: NetAddr, tables: Vec<TableId>| {
            let cli = w.show(|d| (d.addr, d.tables) = (Some((mode, addr)), tables));
            let out = w.finish(&cli);
            let shown = |l: &str| {
                let net = l.trim_start_matches("1007-").split_once(" [")?.0;
                Some(net.trim_end_matches("blackhole").trim().to_owned())
            };
            let mut list: Vec<_> = out.lines().filter_map(shown).collect();
            list.sort();
            if list.is_empty() {
                out
            } else {
                list.join(", ")
            }
        };
        let net = |p, l| NetAddr::ip4(ip(p), l);
        assert_eq!(ask(AddrMode::In, net("10.0.0.0", 16), vec![r]), "10.0.16.0/20-24 AS2");
        assert_eq!(ask(AddrMode::For, net("10.0.16.5", 32), vec![r]), "10.0.0.0/8-24 AS1, 10.0.16.0/20-24 AS2");
        assert_eq!(ask(AddrMode::For, net("10.0.0.0", 16), vec![r]), "10.0.0.0/8-24 AS1");
        assert_eq!(ask(AddrMode::In, net("10.0.0.0", 16), vec![v]), "0:1 10.0.16.0/20, 0:2 10.0.16.0/20");
        assert_eq!(ask(AddrMode::In, vpn(1, "10.0.0.0", 16), vec![v]), "0:1 10.0.16.0/20");
        assert_eq!(
            ask(AddrMode::For, net("10.0.16.1", 32), vec![master, r]),
            "10.0.0.0/8-24 AS1, 10.0.16.0/20-24 AS2, 10.0.16.0/24"
        );
        // Not all combinations have a meaning.
        let e = "9001 Incompatible type of prefix/ip for table v\n";
        assert_eq!(ask(AddrMode::For, net("10.0.16.1", 32), vec![v]), e);
        assert_eq!(ask(AddrMode::Equal, net("10.0.0.0", 8), vec![v]), e);
    }

    #[test]
    fn selection_of_routes() {
        let mut w = World::new(|_| {});
        // Another protocol has a route to the first network.
        let p = add_proto(&mut w.core, &DUMMY, "other", |id| Box::new(Idle { id }));
        let ch = add_channel(&mut w.core, p, w.t, RaMode::Any);
        let src = w.core.rt_get_source(p, 0);
        let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Prohibit);
        a.pref = 50;
        w.core.rte_update(ch, &net(1), Some(Rte::new(a, &src)), &src);
        (1..=2).for_each(|i| w.update(i, true));
        let count = |w: &mut World, change: fn(&mut RtShow), show_protocol| {
            let cli = w.show(|d| {
                change(d);
                (d.show_protocol, d.stats) = (show_protocol, 1);
            });
            let out = w.finish(&cli);
            let end = out.lines().find(|l| l.contains(" routes for ")).unwrap().trim_start().to_string();
            (out.matches(['[']).count(), end)
        };
        let end = |n| format!("{n} of 3 routes for 2 networks in table t");
        assert_eq!(count(&mut w, |_| {}, None), (3, end(3)));
        assert_eq!(count(&mut w, |_| {}, Some(p)), (1, end(1)));
        assert_eq!(count(&mut w, |d| d.filter = FilterRef::Reject, Some(p)), (0, end(0)));
        let primary = |d: &mut RtShow| d.primary_only = true;
        assert_eq!(count(&mut w, primary, None).1, "2 of 2 routes for 2 networks in table t");
        assert_eq!(count(&mut w, primary, Some(p)).0, 0);
    }

    #[test]
    fn arguments_which_exclude_each_other() {
        let mut w = World::new(|_| {});
        let mut refused = |change: fn(&mut RtShow)| {
            let cli = w.show(change);
            w.finish(&cli) == "9001 Incompatible show route options\n"
        };
        assert!(refused(|d| (d.filtered, d.primary_only) = (true, true)));
        assert!(refused(|d| (d.damped, d.primary_only) = (true, true)));
        assert!(refused(|d| (d.damped, d.filtered) = (true, true)));
        assert!(refused(|d| (d.damped, d.export_mode) = (true, ExportMode::Export)));
        assert!(!refused(|d| d.damped = true));
    }
}
