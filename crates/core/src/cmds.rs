//! CLI commands of the core: grammar of their arguments and most handlers
//! (`nest/config.Y`, `nest/cmds.c`, `sysdep/unix/config.Y`,
//! `sysdep/unix/main.c`).

mod usage;

use crate::channel::ChannelId;
use crate::cli::{CliAction, CliCommand, CliRef, ConfigReport, CORE_COMMANDS};
use crate::conf::symbols::{hash_of, Name};
use crate::conf::{CfResult, CommitResult, Parser, ReadError, ReadMode, Reconfig, SymClass, SymRef, Tok};
use crate::damping::DampingSelect;
use crate::filter::{FilterRef, Val};
use crate::proto::{ProtoCmd, ProtoId, ProtoPatt, ReloadDir};
use crate::rtshow::{AddrMode, ExportMode, RtShow};
use crate::sysdep::DumpFn;
use crate::{cli_msg, Core};
use bird_lib::time::TimeFormat;
use bird_lib::{text, Btime, NetAddr};
use std::os::unix::ffi::OsStrExt;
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
const ECHO_ARGS: &str =
    "(all | off | { debug|trace|info|remote|warning|error|auth [, ...] }) [<buffer-size>]";

macro_rules! commands {
    ($($path:literal, $args:expr, $help:literal, $parse:expr;)* use $($other:expr),*) => {
        &[$($other,)* $(CliCommand { path: $path, args: $args, help: $help, parse: $parse }),*]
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
        |p| config_write(p, false, Core::cmd_reconfig_confirm);
    "configure undo", "", "Undo last configuration change", |p| config_write(p, false, Core::cmd_reconfig_undo);
    "configure status", "", "Show configuration status", |_| Ok(Box::new(Core::cmd_reconfig_status));
    "configure check", "[\"<file>\"]", "Parse configuration and check its validity", configure_check;
    "down", "", "Shut the daemon down", |_| Ok(Box::new(|c, cli| c.cmd_shutdown(cli, false)));
    "graceful restart", "", "Shut the daemon down for graceful restart",
        |_| Ok(Box::new(|c, cli| c.cmd_shutdown(cli, true)));
    use crate::mpls::SHOW_MPLS_RANGES, crate::mpls::SHOW_MPLS_LABELS, crate::mpls::SHOW_MPLS_PATH
};

/// Tree of keywords of all commands
#[derive(Default)]
pub(crate) struct CommandIndex {
    /// The command which consists of the keywords from the root to this one
    command: Option<&'static CliCommand>,
    /// Keywords which may follow, with hashes of their names
    next: Vec<(u64, &'static str, CommandIndex)>,
}
impl CommandIndex {
    fn new(commands: impl Iterator<Item = &'static CliCommand>) -> Rc<CommandIndex> {
        let mut root = CommandIndex::default();
        for command in commands {
            let end = command.path.split(' ').fold(&mut root, CommandIndex::add);
            end.command.get_or_insert(command);
        }
        Rc::new(root)
    }
    fn add(&mut self, word: &'static str) -> &mut CommandIndex {
        let i = self.next.iter().position(|n| n.1 == word).unwrap_or_else(|| {
            self.next.push((hash_of(word), word, CommandIndex::default()));
            self.next.len() - 1
        });
        &mut self.next[i].2
    }
    fn after(&self, word: &Name) -> Option<&CommandIndex> {
        self.next.iter().find(|n| n.0 == word.hash() && n.1 == &**word).map(|n| &n.2)
    }
}

// Parsing

/// Primitives for commands.
impl Parser<'_> {
    /// Parse a whole command, including the end of the line.
    pub(crate) fn command(&mut self, cli: &CliRef) -> CfResult<CliAction> {
        let core = &*self.core;
        let index = core.cli.commands.get_or_init(|| CommandIndex::new(core.all_commands())).clone();
        // Names defined in the configuration hide keywords, but not when the
        // command would not be recognized at all.
        let best = match self.find_command(&index, true)? {
            None => self.find_command(&index, false)?,
            found => found,
        };
        let Some((len, command)) = best else { return self.skip_command() };
        // File names and timeouts can evaluate filter expressions while parsing.
        // Reject before parsing either argument.
        let submit = matches!(command.path, "configure" | "configure soft");
        if (submit || command.path == "configure check") && cli.restricted.get() {
            return Ok(Box::new(|_, cli| {
                cli.access_restricted();
            }));
        }
        if submit && (self.core.conf.shutting_down || self.core.config_commit_pending().is_some()) {
            return Ok(Box::new(|core, cli| {
                if !core.reject_reconfig(cli) {
                    // No arguments were parsed. A later change cannot admit this request.
                    cli_msg!(cli, 8010, "Configuration state changed");
                }
            }));
        }
        for _ in 0..len {
            self.advance()?;
        }
        let action = (command.parse)(self)?;
        if *self.peek() != Tok::End {
            return self.syntax_error();
        }
        Ok(action)
    }
    /// Identifiers are ASCII. The lexer includes apostrophes in the span but
    /// leaves them out of the name, so `'status'` can still name a file.
    fn bare_ident(&self, n: usize) -> Option<&str> {
        let Tok::Ident(name) = self.nth(n) else { return None };
        let pos = if n == 0 { self.pos } else { self.ahead[n - 1].1 };
        ((pos.end - pos.start) as usize == name.len()).then_some(name)
    }
    /// The command with the most keywords which are here, and the number of them.
    fn find_command(&mut self, index: &CommandIndex, respect_names: bool) -> CfResult<Option<(usize, &'static CliCommand)>> {
        let (mut best, mut node) = (None, index);
        for n in 0.. {
            if node.next.is_empty() {
                break;
            }
            self.peek_nth(n)?;
            let Tok::Ident(name) = self.nth(n) else { break };
            let Some(next) = node.after(name) else { break };
            // A complete configure subcommand must never turn into a file
            // argument. Other commands still allow names like `reload out`.
            if node.command.is_some_and(|c| c.path == "configure") {
                if self.bare_ident(n).is_none() {
                    break;
                }
            } else if respect_names && self.lookup(name).is_some() {
                break;
            }
            node = next;
            best = node.command.map(|c| (n + 1, c)).or(best);
        }
        Ok(best)
    }
    /// Report the first word which does not belong to any command.
    fn skip_command(&mut self) -> CfResult<CliAction> {
        let paths: Vec<Vec<&str>> = self.core.all_commands().map(|c| c.path.split(' ').collect()).collect();
        let mut words: Vec<Rc<str>> = vec![];
        while let Tok::Ident(n) = self.peek().clone() {
            words.push(n.into());
            let prefix =
                |p: &Vec<&str>| p.len() >= words.len() && p.iter().zip(&words).all(|(a, b)| **a == **b);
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
        Ok(name.into())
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
        if d.addr.is_none() && !n.net_type().is_ip() && !n.net_type().is_vpn() {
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
        if twice {
            p.err("Protocol specified twice")
        } else {
            Ok(())
        }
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
    if twice {
        p.err("Export specified twice")
    } else {
        Ok(())
    }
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

fn dump(p: &mut Parser<'_>, what: &'static str, f: DumpFn) -> CfResult<CliAction> {
    let name = p.text()?;
    Ok(Box::new(move |core, cli| core.cmd_dump_file(cli, &name, what, f)))
}

/// `["<file>"]`
fn config_name(p: &mut Parser<'_>) -> CfResult<Option<PathBuf>> {
    let given = matches!(p.peek(), Tok::Text(_)) || p.at_conf_expr();
    Ok(if given { Some(text::path(&p.text()?)) } else { None })
}

/// The CLI normally runs the action immediately, but cli_parse also permits
/// the caller to hold it across another command or a timer expiry.
fn config_write(
    p: &Parser<'_>,
    submit: bool,
    write: impl FnOnce(&mut Core, &CliRef) + 'static,
) -> CfResult<CliAction> {
    let target = p.core.config_target();
    Ok(Box::new(move |core, cli| {
        let refused = if submit { core.reject_reconfig(cli) } else { cli.access_restricted() };
        if refused {
            return;
        }
        if core.config_reject_stale(target) {
            return cli_msg!(cli, 8010, "Configuration state changed");
        }
        write(core, cli);
    }))
}

fn configure(p: &mut Parser<'_>, ty: Reconfig) -> CfResult<CliAction> {
    let report = p.report.get_or_insert_default().clone();
    let name = if p.bare_ident(0) == Some("timeout") { None } else { config_name(p)? };
    let mut timeout = 0;
    if p.bare_ident(0) == Some("timeout") {
        p.advance()?;
        timeout = if p.at_expr() { p.expr()? } else { DEFAULT_CONFIGURE_TIMEOUT };
    }
    config_write(p, true, move |core, cli| core.cmd_reconfig(cli, name, ty, timeout, report))
}
fn configure_check(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let report = p.report.get_or_insert_default().clone();
    let name = config_name(p)?;
    Ok(Box::new(move |core, cli| {
        if cli.access_restricted() {
            return;
        }
        if let Some(cf) = core.cmd_read_config(cli, name, ReadMode::Check, &report) {
            cli_msg!(cli, 20, "Configuration OK");
            if cf.is_large() {
                core.trim_after_configuration();
            }
        }
    }))
}

// Handlers

impl Core {
    /// Time formatted for a session, by `default` when it has not chosen another
    /// format.
    pub fn cli_time(
        &self,
        cli: &CliRef,
        default: impl Fn(&crate::conf::Config) -> &TimeFormat,
        t: Btime,
    ) -> String {
        match cli.time_format.borrow().as_ref().or(self.config.as_deref().map(default)) {
            Some(tf) => {
                let mut text = String::new();
                self.cli.formatter(tf).borrow_mut().push(t, self.now(), self.now_real(), &mut text);
                text
            }
            None => String::new(),
        }
    }

    fn all_commands(&self) -> impl Iterator<Item = &'static CliCommand> {
        let of_classes: Vec<_> = self.classes.iter().map(|c| c.commands).collect();
        [CORE_COMMANDS].into_iter().chain(of_classes).chain(self.libraries.iter().copied()).flatten()
    }
    fn cmd_help(&mut self, cli: &CliRef) {
        let commands = self.all_commands();
        let mut lines: Vec<_> = commands.map(|c| (format!("{} {}", c.path, c.args), c.help)).collect();
        lines.sort_unstable();
        for (command, help) in lines {
            cli_msg!(cli, -1000, "{:<45}  {help}", command.trim_end());
        }
        cli.end();
    }

    fn cmd_show_status(&mut self, cli: &CliRef) {
        // Programs such as birdwatcher expect a number behind the name.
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

    fn cmd_restrict(&mut self, cli: &CliRef) {
        cli.restricted.set(true);
        cli_msg!(cli, 16, "Access restricted");
    }

    // Reconfiguration

    /// Read a configuration, the default file if `name` is `None`; errors are
    /// reported to the session.
    fn cmd_read_config(
        &mut self,
        cli: &CliRef,
        name: Option<PathBuf>,
        mode: ReadMode,
        report: &ConfigReport,
    ) -> Option<crate::conf::Config> {
        let name = name.unwrap_or_else(|| self.params.config_name.clone());
        let shown = text::decode(name.as_os_str().as_bytes());
        cli.config_msg(-2, format_args!("Reading configuration from {shown}"));
        let result = self.read_sources(&name, mode, Some(report.clone()));
        if mode == ReadMode::Check || result.is_err() {
            report.borrow().finish(Some(cli));
        }
        match result {
            Ok((cf, _)) => return Some(cf),
            Err(ReadError::Parse(e)) => cli.config_msg(8002, format_args!("{e}")),
            Err(ReadError::Open(e)) => {
                cli.config_msg(8002, format_args!("{shown}: {}", crate::conf::errno_text(&e)))
            }
        }
        None
    }
    /// Recheck at execution, when a deadline may have elapsed.
    fn reject_reconfig(&mut self, cli: &CliRef) -> bool {
        if cli.access_restricted() {
            return true;
        }
        if self.conf.shutting_down {
            reconfig_msg(cli, CommitResult::Shutdown);
            return true;
        }
        if let Some(reason) = self.config_commit_blocked() {
            cli_msg!(cli, 8010, "{reason}");
            return true;
        }
        false
    }
    fn cmd_reconfig(
        &mut self,
        cli: &CliRef,
        name: Option<PathBuf>,
        ty: Reconfig,
        timeout: u32,
        report: ConfigReport,
    ) {
        let Some(cf) = self.cmd_read_config(cli, name, ReadMode::Load, &report) else { return };
        let result = self.try_config_commit(cf, ty, Btime::secs(timeout as i64));
        report.borrow().finish(result.is_err().then_some(cli.as_ref()));
        let r = match result {
            Ok(r) => r,
            Err(msg) => return cli.config_msg(8002, format_args!("{msg}")),
        };
        if r != CommitResult::Shutdown && timeout > 0 {
            self.conf.undo_session = Rc::downgrade(cli);
            if r != CommitResult::Queued {
                cli_msg!(cli, -22, "Undo scheduled in {timeout} s");
            }
        }
        reconfig_msg(cli, r);
    }
    fn cmd_reconfig_confirm(&mut self, cli: &CliRef) {
        reconfig_msg(cli, self.config_confirm());
    }
    fn cmd_reconfig_undo(&mut self, cli: &CliRef) {
        cli_msg!(cli, -21, "Undo requested");
        match self.try_config_undo() {
            Ok(r) => reconfig_msg(cli, r),
            Err(msg) => cli.config_msg(8002, format_args!("{msg}")),
        }
    }
    fn cmd_reconfig_status(&mut self, cli: &CliRef) {
        let (status, undo) = self.config_status();
        match status {
            CommitResult::Progress => cli_msg!(cli, -4, "Reconfiguration in progress"),
            CommitResult::Queued => cli_msg!(cli, -5, "Reconfiguration in progress, next one enqueued"),
            CommitResult::Shutdown => cli_msg!(cli, -6, "Shutdown in progress"),
            CommitResult::Rejected => (),
            _ => cli_msg!(cli, -3, "Daemon is up and running"),
        }
        if let Some(t) = undo {
            cli_msg!(cli, -22, "Configuration unconfirmed, undo in {t} s");
        }
        if status == CommitResult::Rejected {
            return cli_msg!(cli, 8002, "Configuration undo failed");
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
        CommitResult::Rejected => cli_msg!(cli, 8002, "Configuration rejected"),
        CommitResult::Nothing => cli_msg!(cli, 19, "Nothing to do"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conf::lexer::Lexer;
    use crate::conf::symbols::{Scope, Symbol};

    /// The index finds the same commands as a comparison with every one of them.
    #[test]
    fn search_for_commands() {
        let mut core = Core::new(vec![]);
        let hidden = ["all", "route", "dump", "protocols"];
        let names = Scope::root();
        hidden.iter().for_each(|n| names.insert(&Symbol::new(*n, SymClass::Constant(Val::Int(1)), 0, true)));
        let index = CommandIndex::new(core.all_commands());
        let mut words: Vec<&str> = CORE_COMMANDS.iter().flat_map(|c| c.path.split(' ')).chain(["sho", "x", "7"]).collect();
        words.sort_unstable();
        words.dedup();
        let mut seed = 3u64;
        let mut random = |n: usize| {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (seed >> 33) as usize % n
        };
        let mut found = [0, 0];
        for i in 0..20_000 {
            let mut line: Vec<&str> = CORE_COMMANDS[i % CORE_COMMANDS.len()].path.split(' ').collect();
            for _ in 0..random(3) {
                let (place, word) = (random(line.len() + 1), words[random(words.len())]);
                if place < line.len() && random(2) == 0 {
                    line[place] = word;
                } else {
                    line.insert(place, word);
                }
            }
            for respect_names in [true, false] {
                let usable = line.iter().take_while(|w| **w != "7" && !(respect_names && hidden.contains(w))).count();
                let is_here = |c: &&CliCommand| {
                    let len = c.path.split(' ').count();
                    len <= usable && c.path.split(' ').eq(line[..len].iter().copied())
                };
                let want = CORE_COMMANDS.iter().filter(is_here).max_by_key(|c| c.path.split(' ').count()).map(|c| c.path);
                let scope = names.child(None, false);
                let text = line.join(" ").into_bytes();
                let new = crate::conf::Config::new("", Btime(0), scope);
                let mut p = Parser::new(&mut core, new, Lexer::new("", text[..].into(), true)).unwrap();
                let got = p.find_command(&index, respect_names).unwrap();
                assert_eq!(got.map(|c| c.1.path), want, "{line:?} {respect_names}");
                assert!(got.is_none_or(|(len, c)| len == c.path.split(' ').count()));
                found[respect_names as usize] += got.is_some() as u32;
            }
        }
        assert!(found[0] > found[1] && found[1] > 2000, "{found:?}");
    }
}
