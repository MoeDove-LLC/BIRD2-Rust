//! Logging (`sysdep/unix/log.c`).
//!
//! The logger is global and usable from any thread, as the BFD thread logs
//! too. Messages go to all configured targets and to CLI sessions which
//! requested an echo ([`EchoRing`]). Kinds of targets are in [`target`].

mod prepare;
mod target;

#[cfg(test)]
use prepare::Prepared;
pub use prepare::{log_switch, test_open};
pub(crate) use prepare::{prepare, report_switch_errors, FixedFiles};

use bird_lib::text::{self, encode};
use bird_lib::{
    time::{format_real_time, TimeFormat},
    Btime,
};
use bird_sys::poll::Waker;
use bird_sys::syslog;
use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::fmt;
use std::fs::File;
use std::io::{self, Write};
use std::sync::{Arc, Mutex, MutexGuard, TryLockError, Weak};
use target::{FileLog, RingLog, UdpLog};

/// Message class, numerically equal to `L_*` without the marker.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum Level {
    Debug = 1,
    Trace = 2,
    Info = 3,
    Remote = 4,
    Warn = 5,
    Err = 6,
    Auth = 7,
    Fatal = 8,
    Bug = 9,
}

impl Level {
    /// Text put between angle brackets in log files.
    pub fn name(self) -> &'static str {
        ["???", "DBG", "TRACE", "INFO", "RMT", "WARN", "ERR", "AUTH", "FATAL", "BUG"][self as usize]
    }
    pub const fn mask(self) -> u32 {
        1 << self as u32
    }
    fn syslog_priority(self) -> i32 {
        match self {
            Level::Debug | Level::Trace => syslog::LOG_DEBUG,
            Level::Info => syslog::LOG_INFO,
            Level::Warn => syslog::LOG_WARNING,
            Level::Remote | Level::Err | Level::Auth => syslog::LOG_ERR,
            Level::Fatal | Level::Bug => syslog::LOG_CRIT,
        }
    }
}

/// Smallest nonempty fixed-size log that can be reopened.
const MIN_FIXED_LOG_SIZE: u64 = 4096;

/// Check only what is known before opening a fixed-size log. The writer
/// checks the position marker when it acquires a nonempty file.
pub fn check_fixed_log(meta: &std::fs::Metadata) -> io::Result<()> {
    if !meta.is_file() {
        return Err(io::Error::other("Not a regular file"));
    }
    if (1..MIN_FIXED_LOG_SIZE).contains(&meta.len()) {
        return Err(io::Error::other("Unrecognized fixed-size log"));
    }
    Ok(())
}

/// Destination of one `log` statement.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum LogTarget {
    Stderr,
    Syslog,
    /// Regular file, renamed to `backup` when it grows over `limit`; zero means
    /// no limit.
    File {
        name: String,
        limit: u64,
        backup: String,
    },
    /// File of a constant size overwritten in a circle.
    FixedSize {
        name: String,
        limit: u64,
    },
    /// Remote syslog server. A nonempty `host` is resolved in the background,
    /// otherwise `addr` is used.
    Udp {
        host: String,
        addr: bird_lib::IpAddr,
        port: u16,
    },
}

impl LogTarget {
    /// Only a rotating writer replaces its backup on reaching the limit.
    pub fn rotation_backup(&self) -> Option<&str> {
        match self {
            Self::File { limit, backup, .. } if *limit != 0 => Some(backup),
            _ => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogConfig {
    pub target: LogTarget,
    /// Bitmask of [`Level::mask`].
    pub mask: u32,
    /// Short form `bird: message` instead of time and class, used on terminal
    /// when no logging is configured.
    pub terminal: bool,
}

/// Open target of messages.
enum Output {
    Stderr,
    /// The debug file given by the option `-D`.
    Debug,
    Syslog,
    File(FileLog),
    Ring(RingLog),
    Udp(UdpLog),
}

struct Target {
    mask: u32,
    terminal: bool,
    /// Statement it was created from, `None` for default targets.
    cf: Option<LogTarget>,
    out: Output,
}

/// Where the debugging output goes.
#[derive(Default)]
enum DebugOut {
    #[default]
    Off,
    Stderr,
    File {
        name: String,
        file: File,
    },
}

struct Logger {
    /// Name of the program for syslog.
    name: Cow<'static, str>,
    hostname: Option<String>,
    time_format: Cow<'static, str>,
    debug: DebugOut,
    /// `None` before the first [`log_switch`].
    targets: Option<Vec<Target>>,
    /// Name the system logger was opened with.
    syslog_name: Option<String>,
}

const INITIAL_LOGGER: Logger = Logger {
    name: Cow::Borrowed("bird"),
    hostname: None,
    time_format: Cow::Borrowed("%F %T.%3f"),
    debug: DebugOut::Off,
    targets: None,
    syslog_name: None,
};

#[cfg(not(test))]
static LOGGER: Mutex<Logger> = Mutex::new(INITIAL_LOGGER);
#[cfg(test)]
use switch_tests::LOGGER;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Logging must work even after a panic of a thread which was logging.
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn real_time(fmt: &str) -> String {
    format_real_time(fmt, Btime::now_real()).unwrap_or_else(|| "<error>".into())
}

fn write_stderr(line: &str) {
    #[cfg(test)]
    if switch_tests::ISOLATED.get() {
        return switch_tests::STDERR.with_borrow_mut(|s| s.push_str(line));
    }
    let _ = io::stderr().write_all(&encode(line));
}

impl Logger {
    fn write(&mut self, level: Level, msg: &str, require_stderr: bool) {
        let Some(targets) = &mut self.targets else {
            // Before initialisation, which happens in tests only.
            eprintln!("bird: {msg}");
            return;
        };
        let mut line = String::new();
        let mut wrote_stderr = false;
        for t in targets.iter_mut().filter(|t| t.mask & level.mask() != 0) {
            line.clear();
            match t.out {
                Output::Syslog => {
                    syslog::log(level.syslog_priority(), msg);
                    continue;
                }
                // Legacy format of RFC 3164, but with microseconds.
                Output::Udp(_) => {
                    let pri = syslog::LOG_DAEMON | level.syslog_priority();
                    let host = self.hostname.as_deref().unwrap_or("<none>");
                    line += &format!("<{pri}>{} {host} {}: {msg}\n", real_time("%b %d %T.%6f"), self.name);
                }
                _ if t.terminal => line += &format!("bird: {msg}\n"),
                _ => line += &format!("{} <{}> {msg}\n", real_time(&self.time_format), level.name()),
            }
            // There is nowhere to report failures of logging.
            match &mut t.out {
                Output::Stderr if require_stderr && wrote_stderr => {}
                Output::Stderr => {
                    write_stderr(&line);
                    wrote_stderr = true;
                }
                Output::Debug => self.debug.write(&line),
                Output::File(f) => f.write(&line, &self.time_format),
                Output::Ring(f) => f.write(&line),
                Output::Udp(u) => u.write(&line),
                Output::Syslog => {}
            }
        }
        if require_stderr && !wrote_stderr {
            write_stderr(&format!("bird: {msg}\n"));
        }
    }

    /// Targets used when none are configured (`default_log_list`).
    fn default_targets(&self, initial: bool) -> Vec<Target> {
        let target = |out, terminal| Target { mask: !0, terminal, cf: None, out };
        let mut list = Vec::new();
        match self.debug {
            DebugOut::Off => list.push(target(Output::Syslog, false)),
            DebugOut::File { .. } => list.push(target(Output::Debug, false)),
            DebugOut::Stderr => {}
        }
        if initial || matches!(self.debug, DebugOut::Stderr) {
            list.push(target(Output::Stderr, true));
        }
        list
    }

    fn set_syslog_name(&mut self, name: Option<String>) {
        if self.syslog_name != name {
            syslog::open(name.as_deref());
            self.syslog_name = name;
        }
    }
}

impl DebugOut {
    fn write(&mut self, text: &str) {
        let _ = match self {
            DebugOut::Off => Ok(()),
            DebugOut::Stderr => io::stderr().write_all(&encode(text)),
            DebugOut::File { file, .. } => file.write_all(&encode(text)),
        };
    }
}

thread_local! {
    /// Messages of this thread collected by [`log_capture`].
    static CAPTURE: RefCell<Option<Vec<(Level, String)>>> = const { RefCell::new(None) };
    static BUG_LOGGED: Cell<bool> = const { Cell::new(false) };
}

/// Log one message to all targets accepting its class.
pub fn log_msg(level: Level, args: fmt::Arguments<'_>) {
    log_text(level, &args.to_string(), false);
}

/// The new log targets may filter out the error which prevented startup
/// or degraded an output during handover. Keep stderr in that case.
pub(crate) fn log_text(level: Level, msg: &str, require_stderr: bool) {
    write_targets(level, msg, require_stderr);
    echo(level, msg);
}

/// Startup and file readers report diagnostics to their usual destinations,
/// without broadcasting a candidate's messages to running sessions.
pub(crate) fn diagnostic(level: Level, args: fmt::Arguments<'_>) {
    write_targets(level, &args.to_string(), false);
}

fn write_targets(level: Level, msg: &str, require_stderr: bool) {
    let captured = CAPTURE.with_borrow_mut(|c| match c {
        Some(list) => {
            list.push((level, msg.to_owned()));
            true
        }
        None => false,
    });
    if !captured {
        lock(&LOGGER).write(level, msg, require_stderr);
    }
}

/// Run a function and return messages it logged in this thread. They do not
/// reach the usual targets. For tests.
pub fn log_capture<R>(f: impl FnOnce() -> R) -> (R, Vec<(Level, String)>) {
    CAPTURE.set(Some(vec![]));
    let r = f();
    (r, CAPTURE.take().unwrap_or_default())
}

/// Set format of timestamps.
pub fn log_set_time_format(tf: &TimeFormat) {
    lock(&LOGGER).time_format = tf.fmt1.clone();
}

/// Set the name of the program and of the machine used in syslog messages.
pub fn log_set_names(program: Option<&str>, hostname: Option<&str>) {
    let mut l = lock(&LOGGER);
    if let Some(p) = program {
        l.name = Cow::Owned(p.to_owned());
    }
    if let Some(h) = hostname {
        l.hostname = Some(h.to_owned());
    }
}

/// Direct the debugging output to a file or, for an empty name, to the
/// terminal (`log_init_debug`).
pub fn debug_init(file: &str) -> io::Result<()> {
    let out = if file.is_empty() {
        DebugOut::Stderr
    } else {
        DebugOut::File {
            name: file.into(),
            file: File::options().append(true).create(true).open(text::path(file))?,
        }
    };
    lock(&LOGGER).debug = out;
    Ok(())
}

/// Write to the debugging output, without a newline at the end (`debug`).
pub fn debug(args: fmt::Arguments<'_>) {
    let mut l = lock(&LOGGER);
    if !matches!(l.debug, DebugOut::Off) {
        l.debug.write(&args.to_string());
    }
}

/// Buffer of messages for a CLI session with echo of the log.
pub struct EchoRing {
    mask: u32,
    /// Capacity in octets.
    size: usize,
    /// Wakes the thread which reads the buffer.
    waker: Waker,
    state: Mutex<EchoState>,
}

#[derive(Default)]
struct EchoState {
    lines: VecDeque<String>,
    used: usize,
    lost: u32,
}

static ECHO: Mutex<Vec<Weak<EchoRing>>> = Mutex::new(Vec::new());

impl EchoRing {
    /// Start to collect messages; they are collected until the buffer is
    /// dropped.
    pub fn new(mask: u32, size: usize, waker: Waker) -> Arc<EchoRing> {
        let ring = Arc::new(EchoRing { mask, size, waker, state: Mutex::default() });
        let mut list = lock(&ECHO);
        list.retain(|r| r.strong_count() > 0);
        list.push(Arc::downgrade(&ring));
        ring
    }
    fn push(&self, level: Level, msg: &str) {
        let mut s = lock(&self.state);
        let free = self.size.saturating_sub(s.used + 1);
        let len = msg.len() + 1;
        // The last eighth is reserved for more important messages.
        if len > free || free < self.size / 8 && level < Level::Info {
            s.lost += 1;
            return;
        }
        if s.lines.is_empty() {
            self.waker.wake();
        }
        s.used += len;
        s.lines.push_back(msg.to_owned());
    }
    pub fn is_empty(&self) -> bool {
        lock(&self.state).lines.is_empty()
    }
    /// Take the oldest message.
    pub fn pop(&self) -> Option<String> {
        let mut s = lock(&self.state);
        let line = s.lines.pop_front()?;
        s.used -= line.len() + 1;
        Some(line)
    }
    /// Number of messages lost since the last call.
    pub fn take_lost(&self) -> u32 {
        std::mem::take(&mut lock(&self.state).lost)
    }
}

/// Pass a message to CLI sessions (`cli_echo`).
fn echo(level: Level, msg: &str) {
    let list = lock(&ECHO);
    list.iter()
        .filter_map(Weak::upgrade)
        .filter(|r| r.mask & level.mask() != 0)
        .for_each(|r| r.push(level, msg));
}

/// Token bucket limiting frequency of messages (`struct tbf`).
#[derive(Clone, Debug)]
pub struct RateLimit {
    pub rate: u16,
    pub burst: u16,
    timestamp: Btime,
    /// Available micro-tokens.
    count: u64,
    /// Messages dropped since the last printed one.
    pub drop: u32,
}

impl RateLimit {
    /// `rate` is in messages per second.
    pub const fn new(rate: u16, burst: u16) -> RateLimit {
        RateLimit { rate, burst, timestamp: Btime(0), count: 0, drop: 0 }
    }
    /// `TBF_DEFAULT_LOG_LIMITS`
    pub const fn log_default() -> RateLimit {
        RateLimit::new(1, 5)
    }
    /// Account one event and return whether it exceeds the limit
    /// (`tbf_limit`).
    pub fn limit(&mut self, now: Btime) -> bool {
        const TOKEN: u64 = 1_000_000;
        let delta = (now - self.timestamp).0;
        if delta > 0 {
            let new = (delta as u64).saturating_mul(self.rate as u64);
            self.count = self.count.saturating_add(new).min(self.burst as u64 * TOKEN);
            self.timestamp = now;
        }
        if self.count < TOKEN {
            self.drop = self.drop.saturating_add(1);
            return true;
        }
        self.count -= TOKEN;
        self.drop = 0;
        false
    }
}

/// Log a message unless there are too many of them. The first suppressed one is
/// replaced by `...` (`log_rl`).
pub fn log_rl_msg(rl: &mut RateLimit, level: Level, args: fmt::Arguments<'_>) {
    if !rl.limit(Btime::now_mono()) {
        log_msg(level, args)
    } else if rl.drop == 1 {
        log_msg(level, format_args!("..."))
    }
}

/// Log an internal error and panic (`bug`).
#[track_caller]
pub fn bug(args: fmt::Arguments<'_>) -> ! {
    log_msg(Level::Bug, args);
    BUG_LOGGED.set(true);
    panic!("{args}")
}

/// Log a message before the end of the process. Unlike other functions, it may be
/// called when anything has failed, even logging itself.
fn log_last_words(level: Level, text: &str) {
    match LOGGER.try_lock() {
        Ok(mut l) => l.write(level, text, false),
        Err(TryLockError::Poisoned(l)) => l.into_inner().write(level, text, false),
        Err(TryLockError::WouldBlock) => eprintln!("bird: {text}"),
    }
}

/// Make every panic a logged internal error which aborts the process and
/// leaves a core dump. Lack of memory is logged as well.
pub fn abort_on_panic() {
    bird_sys::proc::on_out_of_memory(|| {
        log_last_words(Level::Fatal, "Unable to allocate memory");
        bird_sys::proc::exit_now(1)
    });
    std::panic::set_hook(Box::new(|info| {
        if !BUG_LOGGED.get() {
            let text = info.payload_as_str().unwrap_or("internal error");
            let place = info.location().map_or(String::new(), |l| format!(" ({}:{})", l.file(), l.line()));
            log_last_words(Level::Bug, &format!("{text}{place}"));
        }
        let trace = std::backtrace::Backtrace::force_capture();
        if let Ok(mut l) = LOGGER.try_lock() {
            l.debug.write(&format!("{trace}\n"));
        }
        std::process::abort();
    }));
}

#[macro_export]
macro_rules! log_debug { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Debug, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_trace { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Trace, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_info { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Info, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_remote { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Remote, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_warn { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Warn, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_err { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Err, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_auth { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Auth, format_args!($($a)*)) } }
#[macro_export]
macro_rules! log_fatal { ($($a:tt)*) => { $crate::log::log_msg($crate::log::Level::Fatal, format_args!($($a)*)) } }

/// `log_rl!(&mut limit, Warn, "format", ...)` logs unless the [`RateLimit`]
/// is exceeded.
///
/// [`RateLimit`]: crate::log::RateLimit
#[macro_export]
macro_rules! log_rl {
    ($rl:expr, $level:ident, $($a:tt)*) => {
        $crate::log::log_rl_msg($rl, $crate::log::Level::$level, format_args!($($a)*))
    };
}

/// Write to the debugging output (options `-d` and `-D`).
#[macro_export]
macro_rules! debug { ($($a:tt)*) => { $crate::log::debug(format_args!($($a)*)) } }

/// Log an internal error and abort (`bug()`).
#[macro_export]
macro_rules! bug { ($($a:tt)*) => { $crate::log::bug(format_args!($($a)*)) } }

/// Log a fatal error and exit with status 1 (`die()`).
#[macro_export]
macro_rules! die {
    ($($a:tt)*) => {{
        $crate::log::log_msg($crate::log::Level::Fatal, format_args!($($a)*));
        std::process::exit(1)
    }};
}

/// `trace!(core, proto_id, D_EVENTS, "format", ...)` logs a trace message
/// prefixed by the protocol name when the debug flag is set.
#[macro_export]
macro_rules! trace {
    ($core:expr, $pid:expr, $flag:expr, $fmt:literal $($a:tt)*) => {{
        let slot = &$core.protos[$pid];
        if slot.debug & $flag != 0 {
            $crate::log::log_msg(
                $crate::log::Level::Trace,
                format_args!("{}: {}", slot.name, format_args!($fmt $($a)*)),
            );
        }
    }};
}

#[cfg(test)]
mod switch_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets_and_masks() {
        let _guard = switch_tests::isolate();
        let dir = crate::testutil::temp_dir("log-targets");
        let path = |n: &str| dir.join(n).to_str().unwrap().to_owned();
        let file = |n: &str, mask| LogConfig {
            target: LogTarget::File { name: path(n), limit: 0, backup: String::new() },
            mask,
            terminal: false,
        };
        let read = |n: &str| std::fs::read_to_string(path(n)).unwrap();
        let errors = file("err", Level::Err.mask() | Level::Fatal.mask());
        log_switch(false, &[file("all", !0), errors.clone()], None).unwrap();
        log_set_time_format(&TimeFormat { fmt1: "test%%".into(), fmt2: None, limit: Btime::ZERO });
        crate::log_info!("hello {}", 1);
        crate::log_err!("problem");
        let long = "a".repeat(5000);
        crate::log_warn!("{long}");
        let all = read("all");
        assert!(all.starts_with("test% <INFO> hello 1\ntest% <ERR> problem\n"), "{all}");
        assert!(all.contains(&long));
        assert_eq!(read("err"), "test% <ERR> problem\n");

        // An impossible set leaves the old one in effect.
        let bad = file("missing/log", !0);
        let e = log_switch(false, &[errors.clone(), bad], None).unwrap_err();
        assert_eq!(
            e,
            format!("Unable to open log file '{}': No such file or directory", path("missing/log"))
        );
        crate::log_info!("still here");
        assert!(read("all").contains("still here"));

        // Files moved away by others are opened again.
        std::fs::rename(path("err"), path("err.1")).unwrap();
        log_switch(false, &[errors], None).unwrap();
        crate::log_err!("new file");
        assert_eq!(read("err"), "test% <ERR> new file\n");
    }

    /// A panic of the logger must not wait for the logger.
    #[test]
    fn last_words_do_not_wait() {
        let _busy = lock(&LOGGER);
        log_last_words(Level::Bug, "this line belongs to a test");
    }

    #[test]
    fn rate_limit() {
        let mut rl = RateLimit::log_default();
        let t = Btime::secs(100);
        let burst = |rl: &mut RateLimit, t| (0..10).filter(|_| !rl.limit(t)).count();
        assert_eq!(burst(&mut rl, t), 5);
        assert_eq!(rl.drop, 5);
        assert_eq!(burst(&mut rl, t + Btime::millis(500)), 0);
        assert_eq!(burst(&mut rl, t + Btime::millis(1000)), 1);
        assert_eq!(burst(&mut rl, t + Btime::millis(3200)), 2);

        let mut rl = RateLimit::new(1, 2);
        let ((), msgs) = log_capture(|| (0..5).for_each(|i| crate::log_rl!(&mut rl, Warn, "m{i}")));
        let msgs: Vec<_> = msgs.iter().map(|(_, m)| m.as_str()).collect();
        assert_eq!(msgs, ["m0", "m1", "..."]);
    }

    #[test]
    fn echo_ring() {
        let w = Waker::new().unwrap();
        let r = EchoRing::new(Level::Debug.mask() | Level::Auth.mask(), 80, w.clone());
        let ((), _) = log_capture(|| {
            crate::log_info!("not wanted");
            crate::log_debug!("{}", "x".repeat(70));
            // Less than an eighth is free.
            crate::log_debug!("y");
            crate::log_auth!("z");
            crate::log_auth!("too long");
        });
        assert!(bird_sys::poll::readable(w.fd()));
        assert_eq!(r.pop().unwrap().len(), 70);
        assert_eq!(r.pop().unwrap(), "z");
        assert_eq!(r.pop(), None);
        assert_eq!(r.take_lost(), 2);
        assert_eq!(r.take_lost(), 0);
    }
}
