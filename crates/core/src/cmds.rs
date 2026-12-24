//! CLI commands of the core: grammar of their arguments and most handlers
//! (`nest/config.Y`, `nest/cmds.c`, `sysdep/unix/config.Y`,
//! `sysdep/unix/main.c`).

mod pending;
mod usage;

use crate::channel::ChannelId;
use crate::cli::{CliAction, CliCommand, CliRef, CORE_COMMANDS};
use crate::conf::{CfResult, CommitResult, Parser, ReadError, Reconfig, SymClass, SymRef, Tok};
use crate::damping::DampingSelect;
use crate::filter::{FilterRef, Val};
use crate::proto::{ProtoId, ProtoPatt};
use pending::{ProtoCmd, ReloadDir};
use crate::rtshow::{AddrMode, ExportMode, RtShow};
use crate::{cli_msg, Core};
use bird_lib::time::TimeFormat;
use bird_lib::{Btime, NetAddr};
use std::io::Write;
use std::path::PathBuf;
use std::rc::Rc;

/// Timeout of `configure timeout` in seconds.
const DEFAULT_CONFIGURE_TIMEOUT: u32 = 300;
/// Longest format of time accepted from a session.
const MAX_TIME_FORMAT: usize = 31;
const DEFAULT_ECHO_BUFFER: u32 = 4096;

const PROTOCOLS: &str = "[<protocol> | \"<pattern>\"]";
const PROTOCOLS_MSG: &str = "(<protocol> | \"<pattern>\" | all) [message]";
const PROTOCOLS_ALL: &str = "<protocol> | \"<pattern>\" | all";
const SHOW_ROUTE_ARGS: &str = "[<prefix>|for <prefix>|for <ip>|in <prefix>] [table <t>] \
    [(import|export) table <p>.<c>] [filter <f>|where <cond>] [all] [primary] [filtered|damped] \
    [(export|preexport|noexport) <p>] [protocol <p>] [stats|count]";
const DEBUG_ARGS: &str = "(<protocol> | <channel> | \"<pattern>\" | all) \
    (all | off | { states|routes|filters|interfaces|events|packets [, ...] })";
const ECHO_ARGS: &str = "(all | off | { debug|trace|info|remote|warning|error|auth [, ...] }) [<buffer-size>]";

macro_rules! commands {
    ($($path:literal, $args:expr, $help:literal, $parse:expr;)*) => {
        &[$(CliCommand { path: $path, args: $args, help: $help, parse: $parse }),*]
    };
}

/// Commands of the core; those of protocols are in their classes.
pub(crate) const COMMANDS: &[CliCommand] = commands! {
    "help", "", "Description of the help system", |_| Ok(Box::new(Core::cmd_help));
    "show status", "", "Show router status", |_| Ok(Box::new(Core::cmd_show_status));
    "show memory", "", "Show memory usage", |_| Ok(Box::new(Core::cmd_show_memory));
    "show protocols", PROTOCOLS, "Show routing protocols", |p| show_protocols(p, false);
    "show protocols all", PROTOCOLS, "Show routing protocol details", |p| show_protocols(p, true);
    "show interfaces", "", "Show network interfaces", |_| Ok(Box::new(|c, cli| c.if_show(cli)));
    "show interfaces summary", "", "Show summary of network interfaces",
        |_| Ok(Box::new(|c, cli| c.if_show_summary(cli)));
    "show route", SHOW_ROUTE_ARGS, "Show routing table", show_route;
    "show damping", "[<protocol>[.<channel>]] [<prefix>]", "Show routes with a history of flaps",
        |p| damping(p, Core::show_damping);
    "clear damping", "[<protocol>[.<channel>]] [<prefix>]", "Forget flaps and release suppressed routes",
        |p| damping(p, Core::clear_damping);
    "show symbols", "[table|filter|function|protocol|template|<symbol>]", "Show all known symbolic names",
        show_symbols;
    "show mpls ranges", "[<MPLS domain> | <MPLS range>]", "Show MPLS ranges", show_mpls_ranges;
    "dump resources", "", "Dump all allocated resource", |p| dump(p, "resources", Core::dump_resources);
    "dump sockets", "", "Dump open sockets", |p| dump(p, "sockets", Core::sk_dump_all);
    "dump ao keys", "", "Dump TCP-AO keys on sockets", |p| dump(p, "AO keys", Core::sk_dump_ao_all);
    "dump events", "", "Dump event log", |p| dump(p, "event log", Core::events_dump);
    "dump interfaces", "", "Dump interface information", |p| dump(p, "interfaces", Core::if_dump_all);
    "dump neighbors", "", "Dump neighbor cache", |p| dump(p, "neighbor cache", Core::neigh_dump_all);
    "dump attributes", "", "Dump attribute cache", |p| dump(p, "attribute cache", Core::rta_dump_all);
    "dump routes", "", "Dump routing table", |p| dump(p, "routing tables", Core::rt_dump_all);
    "dump protocols", "", "Dump protocol information", |p| dump(p, "protocols", Core::protos_dump_all);
    "dump filter all", "", "Dump all filters in linearized form",
        |p| dump(p, "filter bytecode", Core::filters_dump_all);
    "eval", "<expr>", "Evaluate an expression", eval;
    "echo", ECHO_ARGS, "Control echoing of log messages", echo;
    "disable", PROTOCOLS_MSG, "Disable protocol", |p| proto_message(p, ProtoCmd::Disable);
    "enable", PROTOCOLS_MSG, "Enable protocol", |p| proto_message(p, ProtoCmd::Enable);
    "restart", PROTOCOLS_MSG, "Restart protocol", |p| proto_message(p, ProtoCmd::Restart);
    "reload", PROTOCOLS_ALL, "Reload protocol", |p| reload(p, ReloadDir::Both);
    "reload in", PROTOCOLS_ALL, "Reload protocol (just imported routes)", |p| reload(p, ReloadDir::In);
    "reload out", PROTOCOLS_ALL, "Reload protocol (just exported routes)", |p| reload(p, ReloadDir::Out);
    "debug", DEBUG_ARGS, "Control protocol debugging via BIRD logs", debug;
    "mrtdump", "(<protocol> | \"<pattern>\" | all) (all | off | { states|messages [, ...] })",
        "Control protocol debugging via MRTdump format", mrtdump;
    "restrict", "", "Restrict current CLI session to safe commands", |_| Ok(Box::new(Core::cmd_restrict));
    "timeformat", "\"<format1>\" [limit \"format2\"] | iso (short | long) [ ms | us ]",
        "Set time format for this CLI session", timeformat;
    "configure", "[\"<file>\"] [timeout [<sec>]]", "Reload configuration", |p| configure(p, Reconfig::Hard);
    "configure soft", "[\"<file>\"] [timeout [<sec>]]",
        "Reload configuration and ignore changes in filters", |p| configure(p, Reconfig::Soft);
    "configure confirm", "", "Confirm last configuration change - deactivate undo timeout",
        |_| Ok(Box::new(Core::cmd_reconfig_confirm));
    "configure undo", "", "Undo last configuration change", |_| Ok(Box::new(Core::cmd_reconfig_undo));
    "configure status", "", "Show configuration status", |_| Ok(Box::new(Core::cmd_reconfig_status));
    "configure check", "[\"<file>\"]", "Parse configuration and check its validity", configure_check;
    "down", "", "Shut the daemon down", |_| Ok(Box::new(|c, cli| c.cmd_shutdown(cli, false)));
    "graceful restart", "", "Shut the daemon down for graceful restart",
        |_| Ok(Box::new(|c, cli| c.cmd_shutdown(cli, true)));
};

// Parsing

/// Primitives for commands.
impl Parser<'_> {
    /// Parse a whole command except for the end of the line.
    pub(crate) fn command(&mut self) -> CfResult<CliAction> {
        let of_classes: Vec<_> = self.core.classes.iter().map(|c| c.commands).collect();
        let mut best: Option<(usize, &'static CliCommand)> = None;
        // Names defined in the configuration hide keywords, but not when the
        // command would not be recognized at all.
        for respect_names in [true, false] {
            for c in CORE_COMMANDS.iter().chain(of_classes.iter().copied().flatten()) {
                let len = c.path.split(' ').count();
                if best.is_none_or(|b| len > b.0) && self.at_command(c.path, respect_names)? {
                    best = Some((len, c));
                }
            }
            if best.is_some() {
                break;
            }
        }
        let Some((len, command)) = best else { return self.skip_command() };
        for _ in 0..len {
            self.advance()?;
        }
        (command.parse)(self)
    }
    fn at_command(&mut self, path: &str, respect_names: bool) -> CfResult<bool> {
        for (i, word) in path.split(' ').enumerate() {
            match self.peek_nth(i)? {
                Tok::Ident(n) if **n == *word => {}
                _ => return Ok(false),
            }
            if respect_names && self.lookup(word).is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }
    /// Report the first word which does not belong to any command.
    fn skip_command(&mut self) -> CfResult<CliAction> {
        let of_classes: Vec<_> = self.core.classes.iter().map(|c| c.commands).collect();
        let paths: Vec<Vec<&str>> = CORE_COMMANDS
            .iter()
            .chain(of_classes.iter().copied().flatten())
            .map(|c| c.path.split(' ').collect())
            .collect();
        let mut words: Vec<Rc<str>> = vec![];
        while let Tok::Ident(n) = self.peek().clone() {
            words.push(n);
            let prefix = |p: &Vec<&str>| p.len() >= words.len() && p.iter().zip(&words).all(|(a, b)| **a == **b);
            if !paths.iter().any(prefix) {
                break;
            }
            self.advance()?;
        }
        self.syntax_error()
    }

    /// Name of a protocol. Protocols created at run time have no symbols.
    pub fn proto_name_arg(&mut self) -> CfResult<Rc<str>> {
        let Tok::Ident(name) = self.peek().clone() else { return self.syntax_error() };
        match self.lookup(&name) {
            Some(s) if matches!(*s.class.borrow(), SymClass::Proto(_)) => {}
            None if self.core.find_proto(&name).is_some() => {}
            None => return self.syntax_error(),
            Some(_) => {
                self.advance()?;
                return self.err("Protocol name required");
            }
        }
        self.advance()?;
        Ok(name)
    }
    /// `[<protocol>]`, the last argument of many commands (`optproto`).
    pub fn opt_proto_name(&mut self) -> CfResult<Option<Rc<str>>> {
        if matches!(self.peek(), Tok::Ident(_)) {
            Ok(Some(self.proto_name_arg()?))
        } else {
            Ok(None)
        }
    }
    /// Name of a protocol which must exist now.
    fn proto_arg(&mut self) -> CfResult<ProtoId> {
        let name = self.proto_name_arg()?;
        match self.core.find_proto(&name) {
            Some(p) => Ok(p),
            None => self.err(format!("{name} is not a protocol")),
        }
    }
    /// Does `<protocol>.<channel>` follow?
    fn at_channel_arg(&mut self) -> CfResult<bool> {
        Ok(matches!(self.peek(), Tok::Ident(_)) && *self.peek_nth(1)? == Tok::Op("."))
    }
    /// `<protocol>.<channel>` (`channel_arg`)
    fn channel_arg(&mut self) -> CfResult<ChannelId> {
        let Tok::Ident(proto) = self.peek().clone() else { return self.syntax_error() };
        let pid = self.proto_arg()?;
        self.expect(".")?;
        let Tok::Ident(name) = self.peek().clone() else { return self.syntax_error() };
        self.advance()?;
        // Dashes cannot be written in names.
        let name = name.replace('_', "-");
        match self.core.proto_find_channel_by_name(pid, &name) {
            Some(c) => Ok(c),
            None => self.err(format!("Channel {proto}.{name} not found")),
        }
    }
    /// Protocol, pattern or `all` (`proto_patt`).
    fn proto_patt(&mut self) -> CfResult<ProtoPatt> {
        if self.eat_kw("all")? {
            return Ok(ProtoPatt::All);
        }
        match self.opttext()? {
            Some(s) => Ok(ProtoPatt::Pattern(s.to_string())),
            None => Ok(ProtoPatt::Name(self.proto_name_arg()?)),
        }
    }
    /// Protocol or pattern (`proto_patt2`). No argument means all protocols.
    fn proto_patt2(&mut self) -> CfResult<ProtoPatt> {
        Ok(match self.peek() {
            Tok::End => ProtoPatt::All,
            Tok::Ident(_) => ProtoPatt::Name(self.proto_name_arg()?),
            _ => ProtoPatt::Pattern(self.text()?.to_string()),
        })
    }
}

fn show_protocols(p: &mut Parser<'_>, verbose: bool) -> CfResult<CliAction> {
    let patt = p.proto_patt2()?;
    Ok(proto_command(patt, ProtoCmd::Show { verbose }))
}

fn proto_command(patt: ProtoPatt, cmd: ProtoCmd) -> CliAction {
    Box::new(move |core, cli| core.proto_apply_cmd(cli, &patt, &cmd))
}

fn proto_message(p: &mut Parser<'_>, cmd: fn(Option<String>) -> ProtoCmd) -> CfResult<CliAction> {
    let patt = p.proto_patt()?;
    let msg = p.opttext()?.map(|s| s.to_string());
    Ok(proto_command(patt, cmd(msg)))
}

fn reload(p: &mut Parser<'_>, dir: ReloadDir) -> CfResult<CliAction> {
    Ok(proto_command(p.proto_patt()?, ProtoCmd::Reload(dir)))
}

fn debug(p: &mut Parser<'_>) -> CfResult<CliAction> {
    if p.at_channel_arg()? {
        let ch = p.channel_arg()?;
        let mask = p.debug_mask()?;
        return Ok(Box::new(move |core, cli| core.channel_cmd_debug(cli, ch, mask)));
    }
    let patt = p.proto_patt()?;
    Ok(proto_command(patt, ProtoCmd::Debug(p.debug_mask()?)))
}

fn mrtdump(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let patt = p.proto_patt()?;
    Ok(proto_command(patt, ProtoCmd::Mrtdump(p.mrtdump_mask()?)))
}

fn show_symbols(p: &mut Parser<'_>) -> CfResult<CliAction> {
    const CLASSES: [&str; 5] = ["table", "filter", "function", "protocol", "template"];
    let (mut class, mut symbol) = (None, None);
    loop {
        if let Some(i) = p.one_of(&CLASSES)? {
            class = Some(i);
        } else if p.at_symbol_known() {
            symbol = Some(p.symbol_known()?);
        } else {
            break;
        }
    }
    let is_shown = move |s: &SymRef| {
        let i = match &*s.class.borrow() {
            SymClass::Void => return false,
            SymClass::Table(_) => 0,
            SymClass::Filter(_) => 1,
            SymClass::Function(_) => 2,
            SymClass::Proto(_) => 3,
            SymClass::Template(_) => 4,
            _ => return class.is_none(),
        };
        class.is_none_or(|c| c == i)
    };
    Ok(Box::new(move |core, cli| {
        if let Some(s) = symbol {
            return cli_msg!(cli, 1010, "{:<8}\t{}", s.name, s.class.borrow().name());
        }
        if let Some(cf) = &core.config {
            for s in cf.root_scope.order.borrow().iter().filter(|s| is_shown(s)) {
                cli_msg!(cli, -1010, "{:<8}\t{}", s.name, s.class.borrow().name());
            }
        }
        cli.end();
    }))
}

fn show_mpls_ranges(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let domains = p.core.config.as_ref().map(|c| c.mpls_domains.clone()).unwrap_or_default();
    let Some(default) = domains.first() else { return p.err("No MPLS domain defined") };
    let (mut domain, mut range): (Option<String>, Option<String>) = (None, None);
    loop {
        if let Some(i) = p.one_of(&["static", "dynamic"])? {
            if range.is_some() {
                return p.err("Only one MPLS label range expected");
            }
            domain.get_or_insert_with(|| default.name.clone());
            range = Some(["static", "dynamic"][i].into());
        } else if p.at_symbol_known() {
            let s = p.symbol_known()?;
            if let Some(d) = s.mpls_domain() {
                if domain.is_some() {
                    return p.err("Only one MPLS domain expected");
                }
                domain = Some(d.name.clone());
            } else if let Some(r) = s.mpls_range() {
                if range.is_some() {
                    return p.err("Only one MPLS label range expected");
                }
                if domain.is_some_and(|d| d != r.domain) {
                    return p.err("MPLS label range from different MPLS domain");
                }
                domain = Some(r.domain.clone());
                range = Some(r.name.clone());
            } else {
                return p.err("MPLS domain or label range expected");
            }
        } else {
            break;
        }
    }
    Ok(Box::new(move |core, cli| core.cmd_show_mpls_ranges(cli, domain.as_deref(), range.as_deref())))
}

/// `[<protocol>[.<channel>]] [<prefix>]`
fn damping(p: &mut Parser<'_>, run: fn(&mut Core, &CliRef, DampingSelect)) -> CfResult<CliAction> {
    let mut sel = DampingSelect::default();
    if p.at_channel_arg()? {
        sel.channel = Some(p.channel_arg()?);
    } else if matches!(p.peek(), Tok::Ident(_)) && !p.at_net()? && !at_net_constant(p) {
        sel.proto = Some(p.proto_arg()?);
    }
    if *p.peek() != Tok::End {
        sel.net = Some(p.net_any()?);
    }
    Ok(Box::new(move |core, cli| run(core, cli, sel)))
}
fn at_net_constant(p: &Parser<'_>) -> bool {
    let Tok::Ident(n) = p.peek() else { return false };
    p.lookup(n).is_some_and(|s| matches!(s.constant(), Some(Val::Net(_))))
}

/// Arguments of `show route` (`r_args`).
fn show_route(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let mut d = RtShow::default();
    while *p.peek() != Tok::End {
        show_route_arg(p, &mut d)?;
    }
    Ok(Box::new(move |core, cli| core.rt_show(cli, d)))
}

fn show_route_arg(p: &mut Parser<'_>, d: &mut RtShow) -> CfResult {
    // Tables given by name have to match other arguments.
    let use_table = |d: &mut RtShow, t| {
        d.tables.push(t);
        (d.tables_set, d.need_net) = (true, true);
    };
    if p.at_net()? || p.at_symbol_known() {
        let n = p.net_any()?;
        set_addr(p, d, AddrMode::Equal, n)
    } else if p.eat_kw("for")? {
        let n = p.net_for()?;
        set_addr(p, d, AddrMode::For, n)
    } else if p.eat_kw("in")? {
        let n = p.net_any()?;
        if d.addr.is_none() && !n.net_type().is_ip() {
            return p.err("Only IP networks accepted for 'in' argument");
        }
        set_addr(p, d, AddrMode::In, n)
    } else if p.eat_kws(&["table", "all"])? {
        let tables = p.core.config.as_ref().map(|c| c.tables.clone()).unwrap_or_default();
        d.tables.extend(tables.iter().map(|t| t.table.get()));
        (d.tables_set, d.need_net) = (true, false);
        Ok(())
    } else if p.eat_kw("table")? {
        let t = p.rtable()?.table.get();
        use_table(d, t);
        Ok(())
    } else if p.eat_kws(&["import", "table"])? {
        let (name, ch) = channel_with_name(p)?;
        match p.core.channels[ch].in_table {
            Some(t) => use_table(d, t),
            None => return p.err(format!("No import table in channel {name}")),
        }
        Ok(())
    } else if p.eat_kws(&["export", "table"])? {
        let (name, ch) = channel_with_name(p)?;
        match p.core.channels[ch].out_table {
            Some(t) => use_table(d, t),
            None => return p.err(format!("No export table in channel {name}")),
        }
        Ok(())
    } else if p.at_kw("filter") || p.at_kw("where") {
        let f = p.imexport()?;
        if !matches!(d.filter, FilterRef::Accept) {
            return p.err("Filter specified twice");
        }
        d.filter = f;
        Ok(())
    } else if p.eat_kw("protocol")? {
        let twice = d.show_protocol.is_some();
        d.show_protocol = Some(p.proto_arg()?);
        (d.tables_set, d.need_net) = (false, false);
        if twice { p.err("Protocol specified twice") } else { Ok(()) }
    } else {
        show_route_flag(p, d)
    }
}

fn show_route_flag(p: &mut Parser<'_>, d: &mut RtShow) -> CfResult {
    const FLAGS: [&str; 6] = ["all", "primary", "filtered", "damped", "stats", "count"];
    const MODES: [(&str, ExportMode); 4] = [
        ("preexport", ExportMode::Preexport),
        ("export", ExportMode::Export),
        ("noexport", ExportMode::Noexport),
        ("exported", ExportMode::Exported),
    ];
    if let Some(i) = p.one_of(&FLAGS)? {
        match i {
            0 => d.verbose = true,
            1 => d.primary_only = true,
            2 => d.filtered = true,
            3 => d.damped = true,
            4 => d.stats = 1,
            _ => d.stats = 2,
        }
        return Ok(());
    }
    let Some(i) = p.one_of(&MODES.map(|m| m.0))? else { return p.syntax_error() };
    let twice = d.export_mode != ExportMode::None;
    d.export_mode = MODES[i].1;
    if p.at_channel_arg()? {
        d.export_channel = Some(p.channel_arg()?);
    } else {
        d.export_protocol = Some(p.proto_arg()?);
    }
    (d.tables_set, d.need_net) = (false, false);
    if twice { p.err("Export specified twice") } else { Ok(()) }
}

fn channel_with_name(p: &mut Parser<'_>) -> CfResult<(String, ChannelId)> {
    let ch = p.channel_arg()?;
    let c = &p.core.channels[ch];
    Ok((format!("{}.{}", p.core.protos[c.proto].name, c.name), ch))
}

fn set_addr(p: &Parser<'_>, d: &mut RtShow, mode: AddrMode, n: NetAddr) -> CfResult {
    if d.addr.is_some() {
        return p.err("Only one prefix expected");
    }
    d.addr = Some((mode, n));
    Ok(())
}

fn eval(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let (line, _) = p.term_line()?;
    Ok(Box::new(move |core, cli| match core.f_eval(&line) {
        Ok(v) => cli_msg!(cli, 23, "{v}"),
        Err(_) => cli_msg!(cli, 8008, "runtime error"),
    }))
}

fn echo(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let mask = match p.one_of(&["all", "off"])? {
        Some(0) => !0,
        Some(_) => 0,
        None => p.log_mask_list()?,
    };
    let size = if p.at_expr() { p.expr()? } else { DEFAULT_ECHO_BUFFER };
    if !(256..=65536).contains(&size) {
        return p.err("Invalid log buffer size");
    }
    Ok(Box::new(move |core, cli| {
        core.cli_set_log_echo(cli, mask, size as usize);
        cli.end();
    }))
}

fn timeformat(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let tf = p.timeformat_spec()?;
    Ok(Box::new(move |_, cli| {
        if tf.fmt1.len() > MAX_TIME_FORMAT || tf.fmt2.as_ref().is_some_and(|f| f.len() > MAX_TIME_FORMAT) {
            return cli_msg!(cli, 9003, "Format string too long");
        }
        cli.set_time_format(tf);
        cli.end();
    }))
}

fn dump(p: &mut Parser<'_>, what: &'static str, f: fn(&Core, &mut String)) -> CfResult<CliAction> {
    let name = p.text()?;
    Ok(Box::new(move |core, cli| core.cmd_dump(cli, &name, what, f)))
}

/// `["<file>"]`
fn config_name(p: &mut Parser<'_>) -> CfResult<Option<PathBuf>> {
    let given = matches!(p.peek(), Tok::Text(_)) || p.at_conf_expr();
    Ok(if given { Some(PathBuf::from(&*p.text()?)) } else { None })
}
fn configure(p: &mut Parser<'_>, ty: Reconfig) -> CfResult<CliAction> {
    let name = config_name(p)?;
    let mut timeout = 0;
    if p.eat_kw("timeout")? {
        timeout = if p.at_expr() { p.expr()? } else { DEFAULT_CONFIGURE_TIMEOUT };
    }
    Ok(Box::new(move |core, cli| core.cmd_reconfig(cli, name, ty, timeout)))
}
fn configure_check(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let name = config_name(p)?;
    Ok(Box::new(move |core, cli| {
        if !cli.access_restricted() && core.cmd_read_config(cli, name).is_some() {
            cli_msg!(cli, 20, "Configuration OK");
        }
    }))
}

// Handlers

impl Core {
    /// Time formatted for a session, by `default` when it has not chosen another
    /// format.
    pub fn cli_time(&self, cli: &CliRef, default: impl Fn(&crate::conf::Config) -> &TimeFormat, t: Btime) -> String {
        match cli.time_format().as_ref().or(self.config.as_deref().map(default)) {
            Some(tf) => tf.format(t, self.now(), self.now_real()),
            None => String::new(),
        }
    }

    fn cmd_help(&mut self, cli: &CliRef) {
        let commands = CORE_COMMANDS.iter().chain(self.classes.iter().flat_map(|c| c.commands));
        let mut lines: Vec<_> = commands.map(|c| (format!("{} {}", c.path, c.args), c.help)).collect();
        lines.sort_unstable();
        for (command, help) in lines {
            cli_msg!(cli, -1000, "{:<45}  {help}", command.trim_end());
        }
        cli.end();
    }

    fn cmd_show_status(&mut self, cli: &CliRef) {
        cli_msg!(cli, -1000, "BIRD {}", crate::VERSION);
        if let Some(cf) = &self.config {
            let time = |t| self.cli_time(cli, |c| &c.tf_base, t);
            cli_msg!(cli, -1011, "Router ID is {}", bird_lib::ip::RouterId(cf.router_id.get()));
            cli_msg!(cli, -1011, "Hostname is {}", cf.hostname.borrow().as_deref().unwrap_or("(null)"));
            cli_msg!(cli, -1011, "Current server time is {}", time(self.now()));
            cli_msg!(cli, -1011, "Last reboot on {}", time(self.evloop.boot_time));
            cli_msg!(cli, -1011, "Last reconfiguration on {}", time(cf.load_time));
        }
        self.graceful_restart_show_status(cli);
        let state = if self.conf.shutting_down {
            "Shutdown in progress"
        } else if self.conf.configuring {
            "Reconfiguration in progress"
        } else {
            "Daemon is up and running"
        };
        cli_msg!(cli, 13, "{state}");
    }

    fn cmd_show_mpls_ranges(&mut self, cli: &CliRef, domain: Option<&str>, range: Option<&str>) {
        let domains = self.mpls_domains.iter().filter(|(_, d)| domain.is_none_or(|n| d.cf.name == n));
        for (i, (_, d)) in domains.enumerate() {
            if i > 0 {
                cli_msg!(cli, -1026, "");
            }
            cli_msg!(cli, -1026, "MPLS domain {}:", d.cf.name);
            let head = ["Start", "Length", "End", "Labels", "Last"].map(|s| format!(" {s:>7}")).concat();
            cli_msg!(cli, -1026, "{:<11}{head}", "Range");
            for r in d.ranges.iter().filter(|r| !r.removed && range.is_none_or(|n| r.cf.name == n)) {
                let last = d.labels.last_one_in_range(r.lo, r.hi).unwrap_or(0);
                let row = [r.lo, r.hi - r.lo, r.hi, r.label_count, last].map(|n| format!(" {n:>7}")).concat();
                cli_msg!(cli, -1026, "{:<11}{row}", r.cf.name);
            }
        }
        cli.end();
    }

    fn cmd_restrict(&mut self, cli: &CliRef) {
        cli.restricted.set(true);
        cli_msg!(cli, 16, "Access restricted");
    }

    fn cmd_dump(&mut self, cli: &CliRef, name: &str, what: &str, f: fn(&Core, &mut String)) {
        if cli.access_restricted() {
            return;
        }
        let mut options = std::fs::OpenOptions::new();
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o400);
        let mut file = match options.write(true).create_new(true).open(name) {
            Ok(f) => f,
            Err(e) => return cli_msg!(cli, 8009, "Failed to open file {name}: {}", crate::conf::errno_text(&e)),
        };
        cli_msg!(cli, -13, "Dumping {what} to {name}");
        let begin = Btime::now_mono();
        let mut text = String::new();
        f(self, &mut text);
        match file.write_all(text.as_bytes()) {
            Ok(()) => cli_msg!(cli, 13, "Dumped {} bytes in {} s", text.len(), Btime::now_mono() - begin),
            Err(e) => cli_msg!(cli, 8009, "Failed to write file {name}: {}", crate::conf::errno_text(&e)),
        }
    }

    // Reconfiguration

    /// Read a configuration, the default file if `name` is `None`; errors are
    /// reported to the session.
    fn cmd_read_config(&mut self, cli: &CliRef, name: Option<PathBuf>) -> Option<crate::conf::Config> {
        let name = name.unwrap_or_else(|| self.params.config_name.clone());
        cli_msg!(cli, -2, "Reading configuration from {}", name.display());
        match self.config_read_file(&name) {
            Ok(cf) => return Some(cf),
            Err(ReadError::Parse(e)) => cli_msg!(cli, 8002, "{e}"),
            Err(ReadError::Open(e)) => {
                cli_msg!(cli, 8002, "{}: {}", name.display(), crate::conf::errno_text(&e))
            }
        }
        None
    }
    fn cmd_reconfig(&mut self, cli: &CliRef, name: Option<PathBuf>, ty: Reconfig, timeout: u32) {
        if cli.access_restricted() {
            return;
        }
        let Some(cf) = self.cmd_read_config(cli, name) else { return };
        let r = self.config_commit(cf, ty, Btime::secs(timeout as i64));
        if r != CommitResult::Shutdown && timeout > 0 {
            self.conf.undo_session = Rc::downgrade(cli);
            cli_msg!(cli, -22, "Undo scheduled in {timeout} s");
        }
        reconfig_msg(cli, r);
    }
    fn cmd_reconfig_confirm(&mut self, cli: &CliRef) {
        if !cli.access_restricted() {
            reconfig_msg(cli, self.config_confirm());
        }
    }
    fn cmd_reconfig_undo(&mut self, cli: &CliRef) {
        if !cli.access_restricted() {
            cli_msg!(cli, -21, "Undo requested");
            reconfig_msg(cli, self.config_undo());
        }
    }
    fn cmd_reconfig_status(&mut self, cli: &CliRef) {
        let (status, undo) = self.config_status();
        match status {
            CommitResult::Progress => cli_msg!(cli, -4, "Reconfiguration in progress"),
            CommitResult::Queued => cli_msg!(cli, -5, "Reconfiguration in progress, next one enqueued"),
            CommitResult::Shutdown => cli_msg!(cli, -6, "Shutdown in progress"),
            _ => cli_msg!(cli, -3, "Daemon is up and running"),
        }
        if let Some(t) = undo {
            cli_msg!(cli, -22, "Configuration unconfirmed, undo in {t} s");
        }
        cli.end();
    }
    fn cmd_shutdown(&mut self, cli: &CliRef, graceful: bool) {
        if cli.access_restricted() {
            return;
        }
        if graceful {
            cli_msg!(cli, 25, "Graceful restart requested");
        } else {
            cli_msg!(cli, 7, "Shutdown requested");
        }
        self.order_shutdown(graceful);
    }
}

fn reconfig_msg(cli: &CliRef, r: CommitResult) {
    match r {
        CommitResult::Done => cli_msg!(cli, 3, "Reconfigured"),
        CommitResult::Progress => cli_msg!(cli, 4, "Reconfiguration in progress"),
        CommitResult::Queued => {
            cli_msg!(cli, 5, "Reconfiguration already in progress, queueing new config")
        }
        CommitResult::Unqueued => {
            cli_msg!(cli, 17, "Reconfiguration already in progress, removing queued config")
        }
        CommitResult::Confirm => cli_msg!(cli, 18, "Reconfiguration confirmed"),
        CommitResult::Shutdown => cli_msg!(cli, 6, "Reconfiguration ignored, shutting down"),
        CommitResult::Nothing => cli_msg!(cli, 19, "Nothing to do"),
    }
}
