//! Reactions to signals, use of global options by the main loop, logs and
//! control sockets, dumps to files (`sysdep/unix/main.c`).

use crate::bgpwatch::PreparedMrt;
use crate::cli::{CliRef, PreparedCli};
use crate::conf::{Config, OutputTarget, Reconfig};
use crate::dump::Dump;
use crate::evloop::LoopLimits;
use crate::log::{FixedFiles, Level};
use crate::Core;
use bird_lib::time::format_real_time;
use bird_lib::{text, Btime};
use bird_sys::{errno_of, strerror};
use std::fmt;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

/// Owned resources carried straight into publication, never into a queue.
pub(crate) struct PreparedOutputs {
    mrt: PreparedMrt,
    cli: Option<PreparedCli>,
    hostname: Option<String>,
    pub(crate) previous: FixedFiles,
    log_errors: Vec<String>,
}

/// Describes a part of the state.
pub type DumpFn = fn(&Core, &mut Dump<'_>);

pub(crate) fn log_ignored_reload(generation: u64, reason: &str) {
    crate::log_warn!("SIGHUP ignored for configuration generation {generation}: {reason}");
}

impl Core {
    /// Reload the configuration after `SIGHUP`.
    pub fn async_config(&mut self) {
        if self.conf.shutting_down {
            return;
        }
        let generation = self.config_generation();
        if let Some(reason) = self.config_commit_blocked() {
            log_ignored_reload(generation, reason);
            return;
        }
        crate::log_info!("Reconfiguration requested by SIGHUP");
        let name = self.params.config_name.clone();
        match self.config_parse_file(&name) {
            Ok(cf) => {
                self.config_commit(cf, Reconfig::Hard, Btime::ZERO);
            }
            Err(e) => crate::log::diagnostic(Level::Err, format_args!("{e}")),
        }
    }

    /// Dump everything to `bird.dump` after `SIGUSR1`. Time is added to the name when
    /// there is an older one.
    pub fn async_dump(&mut self) {
        const NAME: &str = "bird.dump";
        let with_time = || format_real_time("bird.dump.%Y%m%d-%H%M%S", self.now_real());
        let name = Path::new(NAME).exists().then(with_time).flatten();
        self.dump_to_file(name.as_deref().unwrap_or(NAME), "async dump", Core::dump_all, |code, text| {
            let level = if code > 1000 { Level::Err } else { Level::Info };
            crate::log::log_msg(level, text)
        });
    }

    /// Shut down after `SIGTERM`.
    pub fn async_shutdown(&mut self) {
        self.order_shutdown(false);
    }

    /// Whole state for debugging (`async_dump_run`).
    pub fn dump_all(&self, out: &mut Dump<'_>) {
        *out += "ASYNC STATE DUMP\n";
        self.sk_dump_all(out);
        self.events_dump(out);
        self.if_dump_all(out);
        self.neigh_dump_all(out);
        self.olock_dump_all(out);
        self.rta_dump_all(out);
        self.rt_dump_all(out);
        self.protos_dump_all(out);
    }

    /// Acquire outputs only once the configuration can be published. The logger
    /// revalidates its writers under its lock as the very last fallible step.
    pub(crate) fn prepare_outputs(
        &self,
        cf: &Config,
        hostname: Option<String>,
        undo: Option<&FixedFiles>,
    ) -> Result<PreparedOutputs, String> {
        cf.check_output_files().map_err(|e| e.to_string())?;
        let mrt = match &cf.mrtdump_file {
            None => PreparedMrt::Disabled,
            Some(name) => PreparedMrt::prepare(self.mrtdump.as_ref(), name).map_err(|e| {
                let msg = format_args!("Unable to open MRTDump file '{name}': {e}");
                cf.output_error(&OutputTarget::Mrt(name.clone()), msg).to_string()
            })?,
        };
        if !self.sysdep.manage_outputs {
            return Ok(PreparedOutputs {
                mrt,
                cli: None,
                hostname,
                previous: FixedFiles::new(),
                log_errors: vec![],
            });
        }
        let fail = |(i, msg)| cf.output_error(&OutputTarget::Log(i), msg).to_string();
        let logs =
            crate::log::prepare(&cf.logs, cf.syslog_name.as_deref(), hostname.as_deref(), &cf.tf_log, undo)
                .map_err(fail)?;
        if let Some(current) = &self.mrtdump {
            logs.check_mrt(current.name(), current.identity()).map_err(fail)?;
        }
        let pending_mrt = mrt.target();
        if let Some((name, key)) = pending_mrt {
            if logs.active_log(key) {
                let msg = format_args!("MRTDump file '{name}' conflicts with an active log");
                return Err(cf.output_error(&OutputTarget::Mrt(name.into()), msg).to_string());
            }
            logs.check_mrt(name, Some(key)).map_err(fail)?;
        }
        for socket in self.cli.listener_configs().chain(&cf.cli) {
            logs.check_cli(&socket.name).map_err(fail)?;
        }
        let cli = self.cli_prepare(cf).map_err(|(index, msg)| match index {
            Some(i) => cf.output_error(&OutputTarget::Cli(i), msg).to_string(),
            None => msg,
        })?;
        let (previous, log_errors) =
            logs.apply(pending_mrt).map_err(|(target, msg)| cf.output_error(&target, msg).to_string())?;
        Ok(PreparedOutputs { mrt, cli: Some(cli), hostname, previous, log_errors })
    }

    /// Install the rest of the prepared settings without yielding to the event loop.
    pub(crate) fn sysdep_commit(&mut self, new: &Config, outputs: PreparedOutputs) {
        outputs.mrt.apply(&mut self.mrtdump);
        if outputs.hostname.is_none() {
            crate::log_warn!("Cannot determine hostname");
        }
        *new.hostname.borrow_mut() = outputs.hostname;
        let Some(cli) = outputs.cli else { return };
        self.set_loop_limits(LoopLimits {
            latency_debug: new.latency_debug,
            latency_limit: new.latency_limit,
            watchdog_warning: new.watchdog_warning,
            watchdog_timeout: new.watchdog_timeout,
        });
        let mut problems = outputs.log_errors;
        self.cli_publish(cli, &mut problems);
        crate::log::report_switch_errors(problems, Some(self.config_generation()));
    }

    /// Everything is down after a request for shutdown, so leave the main loop.
    pub fn sysdep_shutdown_done(&mut self) {
        self.request_exit();
    }

    /// Commands `dump ...`.
    pub fn cmd_dump_file(&mut self, cli: &CliRef, file: &str, what: &str, dump: DumpFn) {
        if !cli.access_restricted() {
            self.dump_to_file(file, what, dump, |code, text| cli.msg(code, text));
        }
    }

    /// Create a file and write a dump to it, reporting the progress by messages
    /// with codes as in the CLI (`dump_to_file_run`).
    fn dump_to_file(&self, file: &str, what: &str, dump: DumpFn, report: impl Fn(i32, fmt::Arguments<'_>)) {
        let begin = Btime::now_mono();
        let errno = |e: std::io::Error| strerror(errno_of(&e));
        // Never overwrite anything, the daemon may be privileged.
        let opened = std::fs::File::options().write(true).create_new(true).mode(0o400).open(text::path(file));
        let mut f = match opened {
            Ok(f) => f,
            Err(e) => return report(8009, format_args!("Failed to open file {file}: {}", errno(e))),
        };
        report(-13, format_args!("Dumping {what} to {file}"));
        let (mut size, mut reported, mut failure) = (0, 0, None);
        let mut write = |part: &str| {
            if failure.is_some() {
                return;
            }
            let data = text::encode(part);
            if let Err(e) = f.write_all(&data) {
                failure = Some(e);
                return;
            }
            size += data.len();
            // Every time the size is doubled.
            if size.ilog2() > reported {
                reported = size.ilog2();
                let time = Btime::now_mono() - begin;
                report(-13, format_args!("... dumped {size} bytes in {time} s"));
            }
        };
        Dump::run(&mut write, |out| dump(self, out));
        match failure {
            Some(e) => report(8009, format_args!("Failed to write data: {}", errno(e))),
            None => report(13, format_args!("Dumped {size} bytes in {} s", Btime::now_mono() - begin)),
        }
    }
}
