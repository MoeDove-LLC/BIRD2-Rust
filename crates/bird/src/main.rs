//! The routing daemon (`sysdep/unix/main.c`).

#![cfg_attr(all(not(test), target_env = "gnu"), no_main)]

mod classes;
mod libraries;
mod options;
mod preflight;

use bird_core::conf::{CliConfig, Reconfig, SysdepHooks};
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
    if let Some(file) = opts.debug.as_ref().filter(|_| !opts.check_start) {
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

    let outputs = opts.check_start.then(|| preflight::before_drop(&opts).unwrap_or_else(|e| die!("{e}")));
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
    let dropped = (|| {
        if gid != 0 {
            proc::drop_gid(gid)?;
        }
        if uid != 0 {
            proc::drop_uid(uid)?;
        }
        Ok::<(), proc::CallError>(())
    })();
    dropped.unwrap_or_else(|e| die!("{e}"));

    if let Some(outputs) = outputs {
        let (cf, files) = core.config_parse_sources(&opts.config).unwrap_or_else(|e| die!("{e}"));
        preflight::report(outputs, &opts, &cf, &files).unwrap_or_else(|e| die!("{e}"));
        return;
    }

    let mut pid_file = opts.pid_file.filter(|_| !opts.parse_only).map(|p| {
        proc::PidFile::open(&p)
            .unwrap_or_else(|e| die!("Cannot create PID file {}: {}", p.display(), strerror(errno_of(&e))))
    });

    // Errors are reported to the terminal and by the exit status.
    let config = core.config_parse_file(&opts.config).unwrap_or_else(|e| die!("{e}"));
    if opts.parse_only {
        return;
    }

    proc::raise_max_files();
    if !opts.foreground {
        proc::daemonize().unwrap_or_else(|e| die!("{e}"));
    }
    if let Some(Err(e)) = pid_file.as_mut().map(|f| f.write()) {
        die!("{e}");
    }
    signal::signal_init(core.waker()).unwrap_or_else(|e| die!("sigaction: {e}"));

    core.config_commit(config, Reconfig::Hard, Btime::ZERO);
    log_info!("Started");
    core.run();

    if let Some(f) = pid_file {
        f.unlink();
    }
    core.cli_shutdown();
    bird_core::log_fatal!("Shutdown completed");
}
