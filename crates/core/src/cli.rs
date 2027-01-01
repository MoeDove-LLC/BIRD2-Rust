//! Command line interface: sessions and commands (`nest/cli.c`,
//! `nest/cmds.c`, CLI sockets of `sysdep/unix/main.c`).
//!
//! A session does one step at a time: it runs a command or continues with a long
//! output only when everything written before was accepted by the socket. Other
//! sessions and protocols run between the steps.

use crate::cmds::CommandIndex;
use crate::conf::{CfResult, CliConfig, Config, Parser};
use crate::evloop::{EventId, Owner};
use crate::log::{EchoRing, Level};
use crate::sock::{SkSend, SkType, SockHooks, SockId, SockParams};
use crate::table::TableId;
use crate::Core;
use bird_lib::text;
use bird_lib::time::{TimeFormat, TimeFormatter};
use bird_sys::{errno_of, strerror, unix};
use std::cell::{Cell, OnceCell, RefCell};
use std::fmt;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;

/// Called repeatedly to produce long output in parts, until it returns `true`.
pub type CliCont = Box<dyn FnMut(&mut Core, &CliRef) -> bool>;
/// Parsed command ready to run. Its output ends by [`Cli::end`] or by the end
/// of a continuation set by [`Cli::set_cont`].
pub type CliAction = Box<dyn FnOnce(&mut Core, &CliRef)>;
/// Releases resources of a continuation, see [`Cli::set_cont_cleanup`].
pub type CliCleanup = Box<dyn FnOnce(&mut Core)>;

/// Code of messages which are not a part of a reply.
pub const CLI_ASYNC_CODE: i32 = 10000;
/// Limit of a line of output, including the code. Clients have a buffer of 4096
/// octets.
const LINE_SIZE: usize = 4096;
/// Longest command.
const COMMAND_SIZE: usize = 4093;
/// Input is not read when there are more octets waiting.
const INPUT_MAX: usize = 8192;
/// Memory for output which a session keeps
const OUTPUT_KEPT: usize = 1 << 16;
/// Number of formats of times which are remembered. A configuration has three for commands.
const FORMATS_KEPT: usize = 4;
/// Limit of log messages written at once.
const ASYNC_MAX: usize = 4096;

/// File expressions and the configuration they select share one budget. A
/// successful load logs the messages, a check or failure replies to its caller.
pub(crate) type ConfigReport = Rc<RefCell<ConfigMessages>>;

#[derive(Default)]
pub(crate) struct ConfigMessages {
    items: Vec<(Level, String)>,
    used: usize,
    truncated: bool,
}

impl ConfigMessages {
    // Reading and final lines can double in size with embedded newlines.
    // Reserve one more line for the notice and two for a later VM error.
    fn budget(level: Level) -> usize {
        OUTPUT_KEPT - (if level == Level::Err { 5 } else { 7 }) * LINE_SIZE
    }

    pub(crate) fn push(&mut self, level: Level, msg: fmt::Arguments<'_>) {
        // Charge for an empty message too. Each embedded newline may need
        // another continuation prefix. Keep space for the code and level.
        let cost = std::mem::size_of::<(Level, String)>();
        let room = Self::budget(level).saturating_sub(self.used + cost) / 2;
        if room == 0 {
            self.truncated = true;
            return;
        }
        let (text, cut) = config_text(msg, room.min(LINE_SIZE - 16));
        self.used += cost + 2 * text.len();
        self.truncated |= cut;
        self.items.push((level, text));
    }

    pub(crate) fn finish(&self, cli: Option<&Cli>) {
        let send = |level: Level, msg: &str| match cli {
            Some(cli) => cli.msg(-1000, format_args!("<{}> {msg}", level.name())),
            None => crate::log::diagnostic(level, format_args!("{msg}")),
        };
        for (level, text) in &self.items {
            send(*level, text);
        }
        if self.truncated {
            send(Level::Warn, "Configuration diagnostics truncated");
        }
    }
}

/// Bound formatting itself, including paths and values supplied by the config.
fn config_text(msg: fmt::Arguments<'_>, limit: usize) -> (String, bool) {
    struct Line(String, usize);
    impl fmt::Write for Line {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            let part = line_prefix(s, self.1 - self.0.len());
            self.0.push_str(part);
            if part.len() == s.len() {
                Ok(())
            } else {
                Err(fmt::Error)
            }
        }
    }
    let mut line = Line(String::new(), limit);
    let cut = fmt::write(&mut line, msg).is_err();
    (line.0, cut)
}

/// Received commands.
#[derive(Default)]
struct Input {
    buf: Vec<u8>,
    /// The beginning of the current line was dropped as too long.
    too_long: bool,
    /// Nothing more will come.
    eof: bool,
}

impl Input {
    /// Take the next line (`cli_get_command`), an error is a too long one.
    fn next(&mut self) -> Option<Result<String, ()>> {
        let end = self.buf.iter().position(|c| *c == b'\n');
        let mut line: Vec<u8> = self.buf.drain(..end.map_or(self.buf.len(), |i| i + 1)).collect();
        line.retain(|c| *c != b'\r');
        if end.is_none() {
            // Wait for the rest, unless it cannot be valid.
            self.too_long |= line.len() > COMMAND_SIZE;
            self.buf = if self.too_long { vec![] } else { line };
            return None;
        }
        line.pop();
        if std::mem::take(&mut self.too_long) || line.len() > COMMAND_SIZE {
            return Some(Err(()));
        }
        Some(Ok(text::decode(&line).into_owned()))
    }
}

/// Control session. Output methods work with a shared reference, so they can be
/// used while anything of [`Core`] is borrowed.
pub struct Cli {
    /// `NONE` for a closed or detached session.
    pub sock: Cell<SockId>,
    pub restricted: Cell<bool>,
    pub(crate) out: RefCell<String>,
    last_reply: Cell<i32>,
    cont: RefCell<Option<CliCont>>,
    /// Called when the session is closed during a continuation.
    cleanup: RefCell<Option<CliCleanup>>,
    /// Tables which cannot be removed before that.
    tables: RefCell<Vec<TableId>>,
    pub(crate) time_format: RefCell<Option<TimeFormat>>,
    input: RefCell<Input>,
    /// Runs the next step.
    event: Cell<EventId>,
    /// Log messages to be shown.
    echo: RefCell<Option<Arc<EchoRing>>>,
    /// Amount of them written since the output was empty.
    async_size: Cell<usize>,
}
pub type CliRef = Rc<Cli>;

impl Cli {
    /// Session without a connection, collecting its output.
    pub fn detached() -> CliRef {
        Rc::new(Cli {
            sock: Cell::new(SockId::NONE),
            restricted: Cell::new(false),
            out: Default::default(),
            last_reply: Cell::new(0),
            cont: Default::default(),
            cleanup: Default::default(),
            tables: Default::default(),
            time_format: Default::default(),
            input: Default::default(),
            event: Cell::new(EventId::NONE),
            echo: Default::default(),
            async_size: Cell::new(0),
        })
    }
    /// Reply with a code (`cli_printf`): negative codes mean that more lines
    /// follow. Newlines split the text to more lines with the same code.
    pub fn msg(&self, code: i32, text: fmt::Arguments<'_>) {
        self.msg_with(code, |out| {
            let _ = fmt::Write::write_fmt(out, text);
            true
        });
    }
    /// Keep the original reply code even for a long path or parser error.
    pub(crate) fn config_msg(&self, code: i32, msg: fmt::Arguments<'_>) {
        const CUT: &str = " [truncated]";
        const TEXT_LIMIT: usize = LINE_SIZE - 7;
        let (mut text, cut) = config_text(msg, TEXT_LIMIT);
        if cut {
            text.truncate(line_prefix(&text, TEXT_LIMIT - CUT.len()).len());
            text.push_str(CUT);
        }
        self.msg(code, format_args!("{text}"));
    }
    /// The same for a text which is appended to the output by a function. Nothing is
    /// printed when it returns `false`.
    pub fn msg_with(&self, code: i32, write: impl FnOnce(&mut String) -> bool) {
        let mut out = self.out.borrow_mut();
        let start = out.len();
        let reply = self.push_code(&mut out, code);
        let body = out.len();
        if !write(&mut out) {
            return out.truncate(start);
        }
        if out.len() - start < LINE_SIZE - 1 && !out[body..].contains('\n') {
            out.push('\n');
            return self.last_reply.set(reply);
        }
        let text = out.split_off(body);
        out.truncate(start);
        drop(out);
        let text = text.strip_suffix('\n').unwrap_or(&text);
        let mut lines = text.split('\n').peekable();
        while let Some(l) = lines.next() {
            let last = lines.peek().is_none();
            self.line(if last || code == CLI_ASYNC_CODE { code } else { -code.abs() }, l);
        }
    }
    fn line(&self, code: i32, text: &str) {
        let mut out = self.out.borrow_mut();
        let start = out.len();
        self.last_reply.set(self.push_code(&mut out, code));
        if out.len() - start + text.len() >= LINE_SIZE - 1 {
            out.truncate(start);
            drop(out);
            let code = match code {
                CLI_ASYNC_CODE => code,
                c if c < 0 => -8000,
                _ => 8000,
            };
            return self.line(code, "<line overflow>");
        }
        out.push_str(text);
        out.push('\n');
    }
    /// Append the beginning of a line. Returns the new value of `last_reply`.
    fn push_code(&self, out: &mut String, code: i32) -> i32 {
        let mut number = |c: u32, end: char| {
            for unit in [1000, 100, 10, 1] {
                out.push((b'0' + (c / unit % 10) as u8) as char);
            }
            out.push(end);
        };
        match code {
            CLI_ASYNC_CODE => out.push('+'),
            c if c < 0 && -c == self.last_reply.get() => out.push(' '),
            c if c < 0 => number(c.unsigned_abs(), '-'),
            c => number(c as u32, ' '),
        }
        if code == CLI_ASYNC_CODE || code < 0 { code.abs() } else { 0 }
    }
    /// Final empty reply `0000`.
    pub fn end(&self) {
        self.msg(0, format_args!(""))
    }
    /// Empty line between parts of output (`cli_separator`).
    pub fn separator(&self) {
        let c = self.last_reply.get();
        if c != 0 {
            self.msg(-c.abs(), format_args!(""))
        }
    }
    pub fn set_cont(&self, cont: CliCont) {
        *self.cont.borrow_mut() = Some(cont);
    }
    /// Set a continuation with a function which releases its resources, whether it
    /// finishes or the session is closed before. The function runs exactly once.
    pub fn set_cont_cleanup(&self, mut cont: CliCont, cleanup: CliCleanup) {
        *self.cleanup.borrow_mut() = Some(cleanup);
        self.set_cont(Box::new(move |core, cli| {
            let done = cont(core, cli);
            if done {
                cli.clean(core);
            }
            done
        }));
    }
    /// Tables locked by the present continuation, which are unlocked by its cleanup.
    pub fn set_locked_tables(&self, tables: Vec<TableId>) {
        *self.tables.borrow_mut() = tables;
    }
    /// The continuation will not run any more.
    fn clean(&self, core: &mut Core) {
        self.tables.borrow_mut().clear();
        let cleanup = self.cleanup.borrow_mut().take();
        if let Some(f) = cleanup {
            f(core)
        }
    }
    /// Refuse the command in a restricted session.
    pub fn access_restricted(&self) -> bool {
        if self.restricted.get() {
            self.msg(8007, format_args!("Access denied"));
        }
        self.restricted.get()
    }
    /// Take the collected output of a detached session.
    pub fn take_output(&self) -> String {
        std::mem::take(&mut self.out.borrow_mut())
    }
    /// Format of times chosen for this session by `timeformat`.
    pub fn time_format(&self) -> Option<TimeFormat> {
        self.time_format.borrow().clone()
    }
    pub fn set_time_format(&self, tf: TimeFormat) {
        *self.time_format.borrow_mut() = Some(tf);
    }

    /// Copy messages of the log to the output (`cli_copy_message`).
    fn copy_echo(&self) {
        let Some(ring) = self.echo.borrow().clone() else { return };
        while self.async_size.get() < ASYNC_MAX {
            let lost = ring.take_lost();
            let mut out = self.out.borrow_mut();
            if lost > 0 {
                out.push_str(&format!("+<{lost} messages lost>\n"));
            }
            let Some(msg) = ring.pop() else { return };
            // A line without the mark would look like a reply.
            for l in msg.split('\n').flat_map(short_lines) {
                out.push('+');
                out.push_str(l);
                out.push('\n');
                self.async_size.set(self.async_size.get() + l.len() + 2);
            }
        }
    }
}

fn line_prefix(line: &str, max: usize) -> &str {
    let mut end = line.len().min(max);
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    &line[..end]
}

/// Parts of a line which fit to the limit together with the mark and the end.
fn short_lines(line: &str) -> impl Iterator<Item = &str> {
    let mut rest = Some(line);
    std::iter::from_fn(move || {
        let line = rest?;
        let part = line_prefix(line, LINE_SIZE - 2);
        let next = &line[part.len()..];
        rest = (!next.is_empty()).then_some(next);
        Some(part)
    })
}

/// `cli_msg!(cli, -1002, "{} up", name)`
#[macro_export]
macro_rules! cli_msg {
    ($cli:expr, $code:expr, $($a:tt)*) => { $cli.msg($code, format_args!($($a)*)) };
}

/// Definition of a command (`CF_CLI`).
pub struct CliCommand {
    /// Keywords separated by spaces, e.g. `show ospf state`.
    pub path: &'static str,
    /// Arguments as shown in the help.
    pub args: &'static str,
    pub help: &'static str,
    /// Parse the arguments after the keywords, without the end of the command.
    pub parse: fn(&mut Parser<'_>) -> CfResult<CliAction>,
}

/// Listening control socket.
struct Listener {
    sock: SockId,
    cf: CliConfig,
}

#[derive(Default)]
pub struct CliState {
    /// Connected sessions.
    pub sessions: Vec<CliRef>,
    listeners: Vec<Listener>,
    /// The socket given by the command line. It is open until the daemon ends.
    main: Option<CliConfig>,
    /// Used formats of times, the last ones behind
    formatters: RefCell<Vec<Rc<RefCell<TimeFormatter>>>>,
    /// Made for the first command
    pub(crate) commands: OnceCell<Rc<CommandIndex>>,
}

impl CliState {
    /// Formatters are used again, as they remember texts of times: what is shown by one command
    /// and the following ones is often from the same second.
    pub(crate) fn formatter(&self, wanted: &TimeFormat) -> Rc<RefCell<TimeFormatter>> {
        let mut list = self.formatters.borrow_mut();
        let known = list.iter().position(|f| f.borrow().format() == wanted);
        let i = known.unwrap_or_else(|| {
            if list.len() == FORMATS_KEPT {
                list.remove(0);
            }
            list.push(Rc::new(RefCell::new(TimeFormatter::new(wanted))));
            list.len() - 1
        });
        list[i].clone()
    }
    fn debug_level(core: &Core) -> u32 {
        core.config.as_ref().map_or(0, |c| c.cli_debug)
    }
}

impl Core {
    /// Open the main control socket (`cli_init_unix`).
    pub fn cli_init(&mut self, cf: CliConfig) -> Result<(), String> {
        self.cli_listen(&cf)?;
        self.cli.main = Some(cf);
        Ok(())
    }

    /// Start listening on a control socket.
    fn cli_listen(&mut self, cf: &CliConfig) -> Result<(), String> {
        let path = text::path(&cf.name);
        let mut par = SockParams::new(SkType::UnixPassive);
        par.path = Some(path.clone());
        par.rbsize = 4096;
        par.fast_rx = true;
        par.hooks = SockHooks {
            accept: Some(Rc::new(Core::cli_connect)),
            err: Some(Rc::new(|core: &mut Core, _, errno| {
                if CliState::debug_level(core) > 0 {
                    crate::log_info!("Failed to accept CLI connection: {}", strerror(errno));
                }
            })),
            ..SockHooks::default()
        };
        let sock = self
            .sk_open(Owner::Core, par)
            .map_err(|e| format!("Cannot create control socket {}: {}", cf.name, strerror(e.errno)))?;
        if let Err(e) = set_permissions(cf) {
            self.sk_close(sock);
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        self.cli.listeners.push(Listener { sock, cf: cf.clone() });
        Ok(())
    }

    /// `cli_deafen`
    fn cli_deafen(&mut self, l: Listener) {
        self.sk_close(l.sock);
        let _ = std::fs::remove_file(text::path(&l.cf.name));
    }

    /// Open and close control sockets according to a new configuration
    /// (`cli_commit`). Existing ones and their sessions are kept.
    pub(crate) fn cli_commit(&mut self, new: &Config) {
        // The main socket may be configured again to change its options.
        let mut wanted: Vec<CliConfig> = self.cli.main.clone().into_iter().collect();
        for c in &new.cli {
            match wanted.iter_mut().find(|w| same_place(w, c)) {
                Some(w) => *w = c.clone(),
                None => wanted.push(c.clone()),
            }
        }
        for mut l in std::mem::take(&mut self.cli.listeners) {
            match wanted.iter().position(|w| same_place(w, &l.cf)) {
                Some(i) => {
                    let cf = wanted.remove(i);
                    let old = std::mem::replace(&mut l.cf, cf);
                    if (old.uid, old.gid, old.mode) != (l.cf.uid, l.cf.gid, l.cf.mode) {
                        if let Err(e) = set_permissions(&l.cf) {
                            crate::log_err!("{e}");
                        }
                    }
                    self.cli.listeners.push(l);
                }
                None => self.cli_deafen(l),
            }
        }
        for c in wanted {
            if let Err(e) = self.cli_listen(&c) {
                crate::log_err!("{e}");
            }
        }
    }

    /// Close all control sockets when the daemon ends.
    pub fn cli_shutdown(&mut self) {
        for s in self.cli.sessions.clone() {
            self.cli_flush(&s);
        }
        for l in std::mem::take(&mut self.cli.listeners) {
            self.cli_deafen(l);
        }
    }

    /// New connection.
    fn cli_connect(&mut self, listener: SockId, sock: SockId) {
        if CliState::debug_level(self) > 0 {
            crate::log_info!("CLI connect");
        }
        let restricted = self.cli.listeners.iter().any(|l| l.sock == listener && l.cf.restricted);
        self.cli_new(sock, restricted);
    }

    /// Start a session on a connected socket (`cli_new`).
    pub fn cli_new(&mut self, sock: SockId, restricted: bool) -> CliRef {
        let cli = Cli::detached();
        cli.sock.set(sock);
        cli.restricted.set(restricted);
        cli.set_cont(Box::new(|_, cli| {
            cli_msg!(cli, 1, "BIRD Rust {} ready.", crate::VERSION);
            true
        }));
        self.cli.sessions.push(cli.clone());
        let weak = Rc::downgrade(&cli);
        let session = move |f: fn(&mut Core, &CliRef)| {
            let weak = weak.clone();
            move |core: &mut Core| {
                if let Some(c) = weak.upgrade() {
                    f(core, &c)
                }
            }
        };
        let step = self.event_new(Owner::Core, Rc::new(session(Core::cli_step)));
        cli.event.set(step);
        let (written, weak_rx, weak_err) =
            (session(Core::cli_written), Rc::downgrade(&cli), Rc::downgrade(&cli));
        let hooks = SockHooks {
            rx: Some(Rc::new(move |core: &mut Core, _, data: &[u8], _: &_| {
                if let Some(c) = weak_rx.upgrade() {
                    core.cli_receive(&c, data);
                }
                data.len()
            })),
            tx: Some(Rc::new(move |core: &mut Core, _| written(core))),
            err: Some(Rc::new(move |core: &mut Core, _, errno| {
                if let Some(c) = weak_err.upgrade() {
                    core.cli_disconnected(&c, errno);
                }
            })),
            accept: None,
        };
        self.sk_set_hooks(sock, hooks);
        self.event_schedule(step);
        cli
    }

    fn cli_receive(&mut self, cli: &CliRef, data: &[u8]) {
        let mut input = cli.input.borrow_mut();
        input.buf.extend_from_slice(data);
        if input.buf.len() > INPUT_MAX {
            self.sk_pause_rx(cli.sock.get(), true);
        }
        drop(input);
        self.cli_kick(cli);
    }

    /// Continue when there is nothing to wait for (`cli_kick`).
    fn cli_kick(&mut self, cli: &CliRef) {
        if cli.cont.borrow().is_none() && self.sk_tx_buffer_empty(cli.sock.get()) {
            self.event_schedule(cli.event.get());
        }
    }

    /// The connection ended. When it was only closed for writing by the client,
    /// commands sent before are still executed.
    fn cli_disconnected(&mut self, cli: &CliRef, errno: i32) {
        let first = !std::mem::replace(&mut cli.input.borrow_mut().eof, true);
        let work = cli.cont.borrow().is_some()
            || !cli.input.borrow().buf.is_empty()
            || !self.sk_tx_buffer_empty(cli.sock.get());
        if errno == 0 && first && work && self.sk_can_send(cli.sock.get()) {
            return self.cli_kick(cli);
        }
        if CliState::debug_level(self) > 0 {
            if errno != 0 {
                crate::log_info!("CLI connection dropped: {}", strerror(errno));
            } else {
                crate::log_info!("CLI connection closed");
            }
        }
        self.cli_close(cli);
    }

    /// End a session (`cli_free`).
    pub fn cli_close(&mut self, cli: &CliRef) {
        self.sk_close(cli.sock.replace(SockId::NONE));
        self.event_free(cli.event.replace(EventId::NONE));
        self.cli.sessions.retain(|c| !Rc::ptr_eq(c, cli));
        *cli.echo.borrow_mut() = None;
        cli.clean(self);
        *cli.cont.borrow_mut() = None;
    }

    /// End only sessions blocked on output while holding a removed table.
    /// A long-running dump may still be making progress without CLI output.
    pub(crate) fn cli_end_blocking(&mut self) {
        let is_removed = |t: &TableId| self.tables.get(*t).is_some_and(|t| t.deleted.is_some());
        let is_blocking =
            |c: &&CliRef| !self.sk_tx_buffer_empty(c.sock.get()) && c.tables.borrow().iter().any(is_removed);
        let blocking: Vec<CliRef> = self.cli.sessions.iter().filter(is_blocking).cloned().collect();
        for c in blocking {
            crate::log_warn!("CLI: Client reads routes of a removed table too slowly, connection closed");
            self.cli_close(&c);
        }
    }

    /// Do one step of a session (`cli_event`).
    fn cli_step(&mut self, cli: &CliRef) {
        // Nobody waits for the end of a command, which may be long and without output.
        let is_working = cli.cont.borrow().is_some();
        if is_working && cli.input.borrow().eof && self.sk_is_hung_up(cli.sock.get()) {
            return self.cli_disconnected(cli, 0);
        }
        cli.copy_echo();
        let writing = !cli.out.borrow().is_empty() || !self.sk_tx_buffer_empty(cli.sock.get());
        if !writing && !self.cli_continue(cli) {
            let line = cli.input.borrow_mut().next();
            if cli.input.borrow().buf.len() <= INPUT_MAX {
                self.sk_pause_rx(cli.sock.get(), false);
            }
            match line {
                Some(Ok(l)) => self.cli_command(cli, &l),
                Some(Err(())) => cli_msg!(cli, 9000, "Command too long"),
                None if cli.input.borrow().eof => return self.cli_disconnected(cli, 0),
                None => return,
            }
        }
        self.cli_flush(cli);
    }

    /// Run the continuation; `false` when there is none.
    pub(crate) fn cli_continue(&mut self, cli: &CliRef) -> bool {
        let Some(mut cont) = cli.cont.take() else { return false };
        let done = cont(self, cli);
        let mut slot = cli.cont.borrow_mut();
        if !done && slot.is_none() {
            *slot = Some(cont);
        }
        true
    }

    /// Parse and run a command; its output may be finished by a continuation.
    fn cli_command(&mut self, cli: &CliRef, line: &str) {
        if CliState::debug_level(self) > 1 {
            crate::log_trace!("CLI: {line}");
        }
        match self.cli_parse(cli, line) {
            Ok(action) => action(self, cli),
            Err(e) => cli_msg!(cli, 9001, "{}", e.msg),
        }
    }

    /// Pass collected output to the socket (`cli_write_trigger`).
    fn cli_flush(&mut self, cli: &CliRef) {
        let sock = cli.sock.get();
        if sock.is_none() {
            return;
        }
        let mut out = cli.take_output();
        let is_sent = out.is_empty() && self.sk_tx_buffer_empty(sock);
        if is_sent || self.sk_send(sock, &text::encode(&out)) == SkSend::Done {
            self.cli_written(cli);
        } else {
            // The client reads slowly, perhaps never, and there may be many such ones.
            out = String::new();
        }
        // Its memory is good for the next part of a long output, a session which waits for
        // commands does not need much.
        let mut next = cli.out.borrow_mut();
        if next.is_empty() && out.capacity() <= OUTPUT_KEPT {
            out.clear();
            if cli.cont.borrow().is_none() {
                out.shrink_to(LINE_SIZE);
            }
            *next = out;
        }
    }

    /// All output is written, go on. When there is nothing to do, the next data wake the
    /// session up.
    fn cli_written(&mut self, cli: &CliRef) {
        cli.async_size.set(0);
        let input = cli.input.borrow();
        let is_idle = cli.cont.borrow().is_none() && input.buf.is_empty() && !input.eof && cli.echo.borrow().is_none();
        if !is_idle {
            self.event_schedule(cli.event.get());
        }
    }

    /// Send a message which is not a reply to a command. Nothing happens when the
    /// session is closed.
    pub fn cli_async(&mut self, cli: &CliRef, text: fmt::Arguments<'_>) {
        if !cli.sock.get().is_none() {
            cli.msg(CLI_ASYNC_CODE, text);
            self.cli_flush(cli);
        }
    }

    /// Show messages of the log in a session, with a buffer of the given size.
    /// Zero mask turns it off.
    pub fn cli_set_log_echo(&mut self, cli: &CliRef, mask: u32, size: usize) {
        let ring = (mask != 0 && size != 0).then(|| EchoRing::new(mask, size, self.waker()));
        *cli.echo.borrow_mut() = ring;
    }

    /// Wake up sessions which have log messages to show.
    pub(crate) fn cli_kick_echo(&mut self) {
        for i in 0..self.cli.sessions.len() {
            let c = &self.cli.sessions[i];
            if c.echo.borrow().as_ref().is_some_and(|r| !r.is_empty()) {
                let e = c.event.get();
                self.event_schedule(e);
            }
        }
    }

    /// Run one command and collect its whole output; for tests.
    pub fn cli_run(&mut self, line: &str) -> String {
        let cli = Cli::detached();
        self.cli_command(&cli, line);
        self.run_deferred();
        while self.cli_continue(&cli) {
            self.run_deferred();
        }
        cli.take_output()
    }
}

/// Do both names belong to one socket? A directory may have more names, as `/var/run` and
/// `/run`.
fn same_place(a: &CliConfig, b: &CliConfig) -> bool {
    let place = |cf: &CliConfig| {
        let path = text::path(&cf.name);
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        Some(dir.canonicalize().ok()?.join(path.file_name()?))
    };
    a.name == b.name || place(a).is_some_and(|p| Some(p) == place(b))
}

fn set_permissions(cf: &CliConfig) -> Result<(), String> {
    let path = &text::path(&cf.name);
    let err = |what| {
        move |e: std::io::Error| format!("Cannot {what} control socket {}: {}", cf.name, strerror(errno_of(&e)))
    };
    if cf.uid != 0 || cf.gid != 0 {
        unix::chown(path, cf.uid, cf.gid).map_err(err("chown"))?;
    }
    unix::chmod(path, cf.mode).map_err(err("chmod"))
}

/// Commands of the core; those of protocols are in their classes.
pub const CORE_COMMANDS: &[CliCommand] = crate::cmds::COMMANDS;

#[cfg(test)]
mod tests;
