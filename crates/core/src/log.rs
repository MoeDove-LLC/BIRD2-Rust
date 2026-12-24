//! Logging (`sysdep/unix/log.c`).
//!
//! The logger is global and usable from any thread, as the BFD thread logs
//! too. Messages go to all configured targets and to CLI sessions which
//! requested an echo.

use bird_lib::{time::TimeFormat, Btime};
use std::fmt;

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
    pub fn mask(self) -> u32 {
        1 << self as u32
    }
}

/// Destination of one `log` statement.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LogTarget {
    Stderr,
    Syslog,
    File { name: String, limit: u64, backup: String },
    FixedSize { name: String, limit: u64 },
    Udp { host: String, addr: bird_lib::IpAddr, port: u16 },
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LogConfig {
    pub target: LogTarget,
    /// Bitmask of [`Level::mask`].
    pub mask: u32,
    /// Print timestamps into terminal output.
    pub terminal: bool,
}

/// Log one message to all targets accepting its class.
pub fn log_msg(level: Level, args: fmt::Arguments<'_>) {
    let _ = (level, args);
    todo!()
}

/// Switch to a new set of targets (`log_switch`). On failure to open a file
/// the old targets are kept and the error is returned.
pub fn log_switch(debug: bool, targets: &[LogConfig], syslog_name: Option<&str>) -> Result<(), String> {
    let _ = (debug, targets, syslog_name);
    todo!()
}

/// Set format of timestamps.
pub fn log_set_time_format(tf: &TimeFormat) {
    let _ = tf;
    todo!()
}

/// Register the function called for every message in the main thread, which
/// passes messages to CLI sessions with `echo` enabled.
pub fn log_set_echo(hook: Option<fn(Level, &str)>) {
    let _ = hook;
    todo!()
}

/// Token bucket limiting frequency of messages (`struct tbf`).
#[derive(Clone, Debug)]
pub struct RateLimit {
    pub rate: u16,
    pub burst: u16,
    timestamp: Btime,
    count: u32,
    /// Messages dropped since the last printed one.
    pub drop: u32,
}

impl RateLimit {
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
        let delta = (now - self.timestamp).0.max(0);
        let step = 1_000_000 / self.rate.max(1) as i64;
        let tokens = delta / step;
        if tokens > 0 {
            self.timestamp += Btime(step * tokens);
            self.count = (self.count as i64 + tokens).min(self.burst as i64) as u32;
        }
        if self.count == 0 {
            self.drop += 1;
            return true;
        }
        self.count -= 1;
        self.drop = 0;
        false
    }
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

/// Log an internal error and abort (`bug()`).
#[macro_export]
macro_rules! bug {
    ($($a:tt)*) => {{
        $crate::log::log_msg($crate::log::Level::Bug, format_args!($($a)*));
        panic!($($a)*)
    }};
}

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
                format_args!(concat!("{}: ", $fmt), slot.name $($a)*),
            );
        }
    }};
}
