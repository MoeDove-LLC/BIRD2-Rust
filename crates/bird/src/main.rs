//! The routing daemon (`sysdep/unix/main.c`).

#![cfg_attr(all(not(test), target_env = "gnu"), no_main)]

mod classes;
mod libraries;
mod options;
mod preflight;

use bird_core::conf::{CliConfig, CommitResult, Reconfig, SysdepHooks};
use bird_core::lib::{text, Btime};
use bird_core::sys::{errno_of, proc, signal, strerror, unix};
use bird_core::{die, log, log_info, log_warn, Core, Params};
use classes::CLASSES;
use options::{Exit, Options};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

#[cfg(feature = "mimalloc")]
#[global_allocator]
static ALLOCATOR: bird_sys::alloc::MiMalloc = bird_sys::alloc::MiMalloc;

bird_sys::program!(start);

fn start() -> i32 {
    let huge_pages = proc::disable_huge_pages();
    #[cfg(feature = "mimalloc")]
    bird_sys::alloc::return_memory_early();
    log::abort_on_panic();
    let args: Vec<String> = std::env::args_os().map(|a| text::decode(a.as_bytes()).into_owned()).collect();
    let (path, args) = args.split_first().map_or(("bird", &[][..]), |(p, a)| (p, a));
    let name = Path::new(path).file_name().map_or("bird".into(), |n| n.to_string_lossy());
    let opts = match options::parse(args) {
        Ok(o) => o,
        Err(e) => refuse(e, path, &name),
    };
    let hostname = proc::hostname();
    log::log_set_names(Some(&name), hostname.as_deref());
    if let Some(file) = opts.debug.as_ref().filter(|_| opts.check.is_none()) {
        if let Err(e) = log::debug_init(file) {
            eprintln!("{name}: Unable to open debug file {file}: {}", strerror(errno_of(&e)));
            std::process::exit(1);
        }
    }
    // The terminal is used until the configuration is read.
    log::log_switch(true, &[], None).unwrap_or_else(|e| die!("{e}"));
    if let Err(e) = huge_pages {
        log_warn!("Cannot disable transparent huge pages: {e}");
    }
    run(opts);
    0
}

/// Exit without starting.
fn refuse(e: Exit, path: &str, name: &str) -> ! {
    let status = match e {
        Exit::Version => {
            eprintln!("BIRD version {}", bird_core::VERSION);
            0
        }
        Exit::Help => {
            eprint!("{}", options::help(name));
            0
        }
        Exit::Usage(why) => {
            if let Some(why) = why {
                eprintln!("{path}: {why}");
            }
            eprint!("\n{}", options::usage(name));
            1
        }
        Exit::Extra => {
            eprint!("{}", options::usage(name));
            1
        }
    };
    std::process::exit(status)
}

fn run(opts: Options) {
    let params = Params {
        config_name: opts.config.clone(),
        control_socket: opts.socket.clone(),
        debug: opts.debug.is_some(),
        parse_only: opts.parse_only,
        graceful_recovery: opts.graceful_recovery,
        signals: true,
    };
    let mut core = Core::new(CLASSES.to_vec());
    core.libraries = libraries::LIBRARIES;
    core.params = params;
    core.sysdep =
        SysdepHooks { commit: Some(Core::sysdep_commit), shutdown_done: Some(Core::sysdep_shutdown_done) };

    let user = opts.user.as_deref().map(|u| {
        proc::find_user(u).unwrap_or_else(|| die!("Cannot find user '{u}'"))
    });
    let group = opts.group.as_deref().map(|g| {
        proc::find_group(g).unwrap_or_else(|| die!("Cannot find group '{g}'"))
    });
    // Without an explicit group, the user is not to keep the groups of root.
    let uid = user.map_or(0, |u| u.uid);
    let gid = group.or(user.filter(|u| u.uid != 0).and_then(|u| u.gid)).unwrap_or(0);

    let outputs = opts.check.map(|_| preflight::before_drop(&opts).unwrap_or_else(|e| die!("{e}")));
    if !opts.parse_only {
        if unix::is_served(&opts.socket) {
            die!("I found another BIRD running.");
        }
        let main = CliConfig {
            name: text::decode(opts.socket.as_os_str().as_bytes()).into_owned(),
            restricted: false,
            uid,
            gid,
            mode: 0o660,
        };
        if let Err(e) = core.cli_init(main) {
            bird_core::log_err!("{e}");
            die!("Won't run without control socket");
        }
    }
    let mut pid_file = None;
    let mut startup = None;
    // From here on every failure must release the control socket and any PID
    // file we created, before the launcher receives the failure.
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        if gid != 0 {
            proc::drop_gid(gid)?;
        }
        if uid != 0 {
            proc::drop_uid(uid)?;
        }

        if let Some(outputs) = outputs {
            let (cf, files) = core.config_parse_sources(&opts.config).map_err(|e| e.to_string())?;
            preflight::report(outputs, &opts, &cf, &files)?;
            return Ok(());
        }
        if let Some(p) = opts.pid_file.as_ref().filter(|_| !opts.parse_only) {
            pid_file = Some(proc::PidFile::open(p).map_err(|e| {
                format!("Cannot create PID file {}: {}", p.display(), strerror(errno_of(&e)))
            })?);
        }
        let config = core.config_parse_file(&opts.config).map_err(|e| e.to_string())?;
        if opts.parse_only {
            return Ok(());
        }

        proc::raise_max_files();
        if !opts.foreground {
            startup = Some(proc::daemonize()?);
        }
        if let Some(f) = &mut pid_file {
            f.write()?;
        }
        signal::signal_init(core.waker()).map_err(|e| format!("sigaction: {e}"))?;

        let result = core.config_commit(config, Reconfig::Hard, Btime::ZERO);
        finish_startup(result, &mut startup)?;
        core.run();
        Ok(())
    })();

    if let Some(f) = pid_file {
        f.unlink();
    }
    if !opts.parse_only {
        core.cli_shutdown();
    }
    if let Err(e) = result {
        if core.exit {
            // The fatal error was sent to the newly configured log, which
            // need not include the launcher's stderr.
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "bird: {e}");
        } else {
            bird_core::log_fatal!("{e}");
        }
        if let Some(child) = startup {
            child.failed();
        }
        std::process::exit(1);
    }
    if !opts.parse_only {
        bird_core::log_fatal!("Shutdown completed");
    }
}

fn finish_startup(result: CommitResult, startup: &mut Option<proc::Startup>) -> Result<(), String> {
    // The first configuration has no earlier generation to retire.
    if result == CommitResult::Shutdown {
        return Err("Startup failed after applying the initial configuration. See the BIRD log".into());
    }
    if result != CommitResult::Done {
        return Err("Initial configuration rejected".into());
    }
    if let Some(child) = startup.take() {
        child.ready().map_err(|e| e.to_string())?;
    }
    log_info!("Started");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_failure_after_publication() {
        use bird_core::conf::{symbols::Scope, Config};
        let mut lab = bird_testkit::Lab::new(&[]);
        let error = lab.run(|core| {
            let cf = Config::new("initial", core.now(), Scope::root());
            let result = core.config_commit(cf, Reconfig::Hard, Btime::ZERO);
            assert_eq!(result, CommitResult::Shutdown);
            finish_startup(result, &mut None).unwrap_err()
        });
        assert!(error.contains("after applying"));
        assert_eq!(lab.log(), ["Cannot determine router ID, please configure it manually"]);
        assert!(lab.core.exit);
        assert_eq!(lab.core.config_status(), (CommitResult::Shutdown, None));
        assert_eq!(lab.core.config_generation(), 1);
        assert_eq!(lab.core.config.as_ref().unwrap().file_name, "initial");
    }

    #[test]
    fn startup_requires_a_completed_initial_commit() {
        use CommitResult::*;
        let finish = |result| log::log_capture(|| finish_startup(result, &mut None));
        let (status, messages) = finish(Done);
        assert!(status.is_ok());
        assert_eq!(messages, [(log::Level::Info, "Started".to_owned())]);
        for result in [Rejected, Shutdown, Queued, Progress, Unqueued, Confirm, Nothing] {
            let (status, messages) = finish(result);
            assert!(status.is_err() && messages.is_empty(), "{result:?}");
        }
    }
}
