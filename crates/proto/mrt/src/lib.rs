//! Protocol `mrt`: dumps of tables and logs of BGP messages in the format MRT
//! (`proto/mrt`), RFC 6396 and RFC 8050.
//!
//! | module | contents |
//! |---|---|
//! | [`dump`] | table dumps, also for the command `mrt dump` |
//! | [`file`] | output files of dumps |
//! | [`log`] | messages and changes of states of BGP |

pub mod dump;
pub mod file;
pub mod log;

use bird_core::bus::TOPIC_BGP_MESSAGES;
use bird_core::lib::time::format_real_time;
use bird_core::prelude::*;
use dump::{table_family, unsupported, Options, TableDump, Tables};
use log::{Log, LogConfig};
use std::cell::RefCell;

/// Class to be registered in the core.
pub static MRT: ProtoClass = ProtoClass {
    name: "MRT",
    template: "mrt",
    id: ProtoClassId::Mrt,
    preference: 0,
    channel_mask: &[],
    start_keywords: &["mrt"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(MrtConfig::default());
        Ok(())
    },
    parse_item,
    postconfig,
    init: |_, id, cf| Box::new(Mrt { id, cf: cf.clone(), timer: None, event: None, dump: None, log: None }),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[CliCommand {
        path: "mrt dump",
        args: "[table <name>|\"<pattern>\"] [to \"<file>\"] [always add path] [multicast] [filter <filter>|where <where filter>]",
        help: "Save mrt table dump v2 of table name <t> right now",
        parse: parse_command,
    }],
    parse_global: None,
    with_copy: None,
};

/// `struct mrt_config`
#[derive(Clone)]
struct MrtConfig {
    tables: Tables,
    filter: FilterRef,
    filename: Option<Rc<str>>,
    /// Seconds, zero when not set.
    period: u32,
    always_add_path: bool,
    multicast: bool,
    dump_on_start: bool,
    log: Option<LogConfig>,
}
impl Default for MrtConfig {
    fn default() -> MrtConfig {
        MrtConfig {
            tables: Tables::Default,
            filter: FilterRef::Accept,
            filename: None,
            period: 0,
            always_add_path: false,
            multicast: false,
            dump_on_start: false,
            log: None,
        }
    }
}
impl MrtConfig {
    fn options(&self) -> Option<Options> {
        Some(Options {
            tables: self.tables.clone(),
            filter: self.filter.clone(),
            filename: self.filename.clone()?,
            always_add_path: self.always_add_path,
            multicast: self.multicast,
        })
    }
}

/// `table <name>` or `table "<pattern>"`. When both are given, the name is valid.
fn parse_table(p: &mut Parser<'_>, old: &Tables) -> CfResult<Tables> {
    match p.opttext()? {
        None => Ok(Tables::One(p.rtable()?)),
        Some(_) if matches!(old, Tables::One(_)) => Ok(old.clone()),
        Some(pattern) => Ok(Tables::Pattern(pattern)),
    }
}
/// Why tables cannot be dumped. Those chosen by a pattern are of the right types.
fn table_problem(tables: &Tables) -> Option<String> {
    match tables {
        Tables::One(t) if table_family(t.addr_type, false).is_none() => {
            Some(unsupported(&t.name, t.addr_type))
        }
        _ => None,
    }
}
fn parse_filter(p: &mut Parser<'_>) -> CfResult<Option<FilterRef>> {
    let is_filter = p.at_kw("filter") || p.at_kw("where");
    is_filter.then(|| p.imexport()).transpose()
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if let Some(f) = parse_filter(p)? {
        cf.spec_mut::<MrtConfig>().filter = f;
        return Ok(true);
    }
    let c = cf.spec_mut::<MrtConfig>();
    if p.eat_kw("table")? {
        c.tables = parse_table(p, &c.tables)?;
        if let Some(text) = table_problem(&c.tables) {
            p.warn(text);
        }
    } else if p.eat_kw("filename")? {
        c.filename = Some(p.text()?);
    } else if p.eat_kw("period")? {
        c.period = p.expr()?;
    } else if p.eat_kws(&["always", "add", "path"])? {
        c.always_add_path = p.bool()?;
    } else if p.eat_kw("multicast")? {
        c.multicast = p.bool()?;
    } else if p.eat_kws(&["dump", "on", "start"])? {
        c.dump_on_start = p.bool()?;
    } else if p.eat_kws(&["messages", "to"])? {
        c.log = Some(parse_log(p)?);
    } else {
        return p.proto_item(cf);
    }
    Ok(true)
}
fn parse_log(p: &mut Parser<'_>) -> CfResult<LogConfig> {
    let filename = p.text()?;
    if format_real_time(&filename, Btime::now_real()).is_none() {
        return p.err(format!("Invalid filename '{filename}'"));
    }
    let mut c = LogConfig::new(filename);
    p.opt_block(|p| {
        if p.eat_kw("protocols")? {
            c.protocols = p.text()?;
        } else if p.eat_kw("received")? {
            c.received = p.bool()?;
        } else if p.eat_kw("sent")? {
            c.sent = p.bool()?;
        } else if p.eat_kw("states")? {
            c.states = p.bool()?;
        } else if p.eat_kws(&["extended", "timestamp"])? {
            c.extended_time = p.bool()?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    Ok(c)
}

/// `mrt_check_config`
fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    let c = cf.spec::<MrtConfig>();
    let has_dump = c.filename.is_some() || c.period != 0 || c.dump_on_start;
    if cf.is_template || (c.log.is_some() && !has_dump) {
        return Ok(());
    }
    if c.filename.is_none() {
        return p.err("File not specified");
    }
    if c.period == 0 && !c.dump_on_start {
        return p.err("Period not specified");
    }
    Ok(())
}

/// Instance of the protocol (`struct mrt_proto`).
struct Mrt {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    timer: Option<TimerId>,
    event: Option<EventId>,
    dump: Option<TableDump>,
    log: Option<Log>,
}

impl Mrt {
    fn config(&self) -> &MrtConfig {
        self.cf.spec()
    }
    /// `mrt_timer`
    fn start_dump(&mut self, core: &mut Core) {
        let Some(options) = self.config().options() else { return };
        if self.dump.is_some() {
            let name = &core.protos[self.id].name;
            log_warn!("{name}: Earlier RIB table dump still not finished, skipping next one");
            return;
        }
        trace!(core, self.id, D_EVENTS, "RIB table dump started");
        self.dump = Some(TableDump::new(core, options));
        self.event.iter().for_each(|e| core.event_schedule_work(*e));
    }
    /// `mrt_event`
    fn continue_dump(&mut self, core: &mut Core) {
        let Some(d) = &mut self.dump else { return };
        let is_done = d.step(core);
        for e in d.errors.drain(..) {
            log_err!("{}: {e}", core.protos[self.id].name);
        }
        if !is_done {
            self.event.iter().for_each(|e| core.event_schedule_work(*e));
            return;
        }
        if let Some(d) = self.dump.take() {
            d.free(core);
        }
        trace!(core, self.id, D_EVENTS, "RIB table dump done");
        if core.protos[self.id].state == PState::Stop {
            core.proto_notify_state(self.id, PState::Down);
        }
    }
    fn set_timer(&self, core: &mut Core, period: u32, after: Btime) {
        let Some(t) = self.timer else { return };
        core.timer_set_recurrent(t, Btime::secs(period.into()));
        if period != 0 {
            core.timer_start(t, after);
        } else {
            core.timer_stop(t);
        }
    }
    fn set_log(&mut self, core: &mut Core, config: Option<LogConfig>) {
        if self.log.is_some() {
            core.bus_leave(self.id, Some(TOPIC_BGP_MESSAGES));
        }
        self.log = config.map(Log::new);
        if self.log.is_some() {
            let pid = self.id;
            let hook = move |core: &mut Core, item: &dyn std::any::Any| {
                core.with_proto(pid, |p: &mut Mrt, core| {
                    if let Some(l) = &mut p.log {
                        l.receive(core, item);
                    }
                });
            };
            core.bus_subscribe(self.id, TOPIC_BGP_MESSAGES, Rc::new(hook));
        }
    }
}

impl Proto for Mrt {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        let owner = Owner::Proto(self.id);
        let hook = proto_hook(self.id, Mrt::start_dump);
        self.timer = Some(core.timer_new(owner, Btime::ZERO, Btime::ZERO, hook));
        self.event = Some(core.event_new(owner, proto_hook(self.id, Mrt::continue_dump)));
        let c = self.config().clone();
        self.set_timer(core, c.period, Btime::secs(c.period.into()));
        self.set_log(core, c.log);
        if c.dump_on_start {
            self.start_dump(core);
        }
        PState::Up
    }
    /// A running dump is finished.
    fn shutdown(&mut self, core: &mut Core) -> PState {
        self.set_log(core, None);
        if self.dump.is_some() {
            PState::Stop
        } else {
            PState::Down
        }
    }
    fn cleanup(&mut self, core: &mut Core) {
        if let Some(d) = self.dump.take() {
            d.free(core);
        }
        (self.timer, self.event) = (None, None);
    }
    fn reconfigure(&mut self, core: &mut Core, cf: &Rc<ProtoConfig>) -> bool {
        let (old, new) = (self.config().clone(), cf.spec::<MrtConfig>().clone());
        if old.period != new.period {
            trace!(core, self.id, D_EVENTS, "Changing period from {} to {} s", old.period, new.period);
            // The time from the last dump counts.
            let passed = match self.timer.filter(|_| old.period != 0) {
                Some(t) => Btime::secs(old.period.into()) - core.timer_remains(t),
                None => Btime::ZERO,
            };
            let after = Btime::secs(new.period.into()) - passed;
            self.set_timer(core, new.period, after.max(Btime::ZERO));
        }
        if old.log != new.log {
            self.set_log(core, new.log);
        }
        self.cf = cf.clone();
        true
    }
}

/// `mrt dump` (`mrt_dump_cmd`)
fn parse_command(p: &mut Parser<'_>) -> CfResult<CliAction> {
    let mut c = MrtConfig::default();
    loop {
        if let Some(f) = parse_filter(p)? {
            c.filter = f;
        } else if p.eat_kw("table")? {
            c.tables = parse_table(p, &c.tables)?;
            if let Some(text) = table_problem(&c.tables) {
                return p.err(text);
            }
        } else if p.eat_kw("to")? {
            c.filename = Some(p.text()?);
        } else if p.eat_kws(&["always", "add", "path"])? {
            c.always_add_path = true;
        } else if p.eat_kw("multicast")? {
            c.multicast = true;
        } else {
            break;
        }
    }
    Ok(Box::new(move |core, cli| {
        if cli.access_restricted() {
            return;
        }
        let Some(options) = c.options() else { return cli_msg!(cli, 9001, "File not specified") };
        let dump = TableDump::new(core, options);
        cli.set_locked_tables(dump.locked_tables().to_vec());
        // Shared by both functions, only one of them runs at a time.
        let dump = Rc::new(RefCell::new(Some(dump)));
        let step = {
            let dump = dump.clone();
            move |core: &mut Core, cli: &CliRef| {
                let mut d = dump.borrow_mut();
                let Some(d) = &mut *d else { return true };
                let before = d.locked_tables().len();
                let is_done = d.step(core);
                if !is_done && d.locked_tables().len() != before {
                    cli.set_locked_tables(d.locked_tables().to_vec());
                }
                for e in d.errors.drain(..) {
                    cli_msg!(cli, -8009, "{e}");
                }
                if is_done {
                    cli.end();
                }
                is_done
            }
        };
        let cleanup = move |core: &mut Core| {
            let d = dump.borrow_mut().take();
            if let Some(d) = d {
                d.free(core);
            }
        };
        cli.set_cont_cleanup(Box::new(step), Box::new(cleanup));
    }))
}
