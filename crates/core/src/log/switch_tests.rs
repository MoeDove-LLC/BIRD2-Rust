use super::*;
use crate::conf::{symbols::Scope, CommitResult::*, Config, OutputTarget, Reconfig, SysdepHooks};
use crate::Core;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::Path;

// Serializing the tests that change targets still lets an unrelated test
// write to their files. Give the thread inspecting file contents its own logger.
thread_local! {
    pub(super) static ISOLATED: Cell<bool> = const { Cell::new(false) };
    pub(super) static STDERR: RefCell<String> = const { RefCell::new(String::new()) };
}

pub(super) struct TestLogger;
pub(super) static LOGGER: TestLogger = TestLogger;

impl std::ops::Deref for TestLogger {
    type Target = Mutex<Logger>;

    fn deref(&self) -> &Self::Target {
        static DEFAULT: Mutex<Logger> = Mutex::new(INITIAL_LOGGER);
        static FILES: Mutex<Logger> = Mutex::new(INITIAL_LOGGER);
        if ISOLATED.get() {
            &FILES
        } else {
            &DEFAULT
        }
    }
}

pub(super) fn isolate() -> impl Drop {
    static SERIAL: Mutex<()> = Mutex::new(());
    struct Guard {
        _serial: MutexGuard<'static, ()>,
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            *lock(&LOGGER) = INITIAL_LOGGER;
            STDERR.take();
            ISOLATED.set(false);
        }
    }
    let guard = Guard { _serial: lock(&SERIAL) };
    ISOLATED.set(true);
    lock(&LOGGER).debug = DebugOut::Stderr;
    guard
}

fn with_logger(name: &str, run: impl FnOnce(&Path)) {
    let _guard = isolate();
    run(&crate::testutil::temp_dir(name));
}

fn file(path: &Path) -> LogConfig {
    let name = path.to_str().unwrap().into();
    LogConfig { target: LogTarget::File { name, limit: 0, backup: String::new() }, mask: !0, terminal: false }
}

fn rotating(path: &Path, backup: &Path) -> LogConfig {
    let name = path.to_str().unwrap().into();
    let backup = backup.to_str().unwrap().into();
    LogConfig { target: LogTarget::File { name, limit: 64, backup }, mask: !0, terminal: false }
}

fn ring(path: &Path, limit: u64) -> LogConfig {
    let name = path.to_str().unwrap().into();
    LogConfig { target: LogTarget::FixedSize { name, limit }, mask: !0, terminal: false }
}

fn stage(config: &[LogConfig], hostname: Option<&str>) -> Result<Prepared, (usize, String)> {
    prepare(config, None, hostname, &TimeFormat::iso_long_s(), None)
}

#[track_caller]
fn install(prepared: Prepared) {
    let (_, problems) = prepared.apply(None).unwrap();
    assert!(problems.is_empty(), "{problems:?}");
}

fn output_core() -> Core {
    let mut core = Core::new(vec![&crate::testutil::DUMMY]);
    core.sysdep = SysdepHooks::daemon();
    core
}

fn log_config(host: &str, logs: Vec<LogConfig>) -> Config {
    let mut cf = Config::new("test", Btime::ZERO, Scope::root());
    cf.router_id.set(1);
    *cf.hostname.borrow_mut() = Some(host.into());
    cf.logs = logs;
    cf
}

#[track_caller]
fn commit_logs(core: &mut Core, host: &str, logs: Vec<LogConfig>) {
    let cf = log_config(host, logs);
    assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), Done);
}

fn publish(core: &mut Core, outputs: &str) -> Result<(), String> {
    let text = format!("{outputs}\nprotocol dummy {{ disabled; }}");
    let config = core.config_parse_str("outputs.conf", &text).unwrap();
    let prepared = core.prepare_outputs(&config, Some("test".into()), None)?;
    core.sysdep_commit(&config, prepared);
    Ok(())
}

#[test]
fn startup_failure_reaches_the_launcher() {
    with_logger("startup-failure", |dir| {
        let reason = "Cannot determine router ID, please configure it manually";
        let (fatal, err) = (Level::Fatal.mask(), Level::Err.mask());
        let logged = format!("now <FATAL> {reason}\n");
        let fallback = format!("bird: {reason}\n");
        for (mask, stderr) in [(fatal, Some(fatal)), (fatal, None), (err, Some(err))] {
            let mut core = output_core();
            let path = dir.join(format!("{mask}-{stderr:?}"));
            let mut logs = vec![LogConfig { mask, ..file(&path) }];
            if let Some(mask) = stderr {
                let terminal = LogConfig { target: LogTarget::Stderr, mask, terminal: false };
                logs.extend([terminal.clone(), terminal]);
            }
            let mut cf = log_config("startup", logs);
            cf.tf_log.fmt1 = "now".into();
            cf.router_id.set(0);
            assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), Shutdown);
            assert_eq!(fs::read_to_string(path).unwrap(), if mask == fatal { &logged } else { "" });
            assert_eq!(&STDERR.take(), if stderr == Some(fatal) { &logged } else { &fallback });
        }
        // An embedded core leaves the existing masks alone.
        let errors = LogConfig { target: LogTarget::Stderr, mask: err, terminal: true };
        log_switch(false, &[errors], None).unwrap();
        let mut embedded = Core::new(vec![]);
        let cf = Config::new("embedded", Btime::ZERO, Scope::root());
        assert_eq!(embedded.config_commit(cf, Reconfig::Hard, Btime::ZERO), Shutdown);
        assert!(STDERR.take().is_empty());
    });
}

#[test]
fn handover_errors_reach_stderr_once() {
    let _guard = isolate();
    for mask in [Level::Fatal.mask(), Level::Err.mask()] {
        log_switch(false, &[LogConfig { target: LogTarget::Stderr, mask, terminal: true }], None).unwrap();
        report_switch_errors(vec!["Listener disabled".into()], Some(3));
        assert_eq!(STDERR.take(), "bird: Configuration generation 3: Listener disabled\n");
    }
}

#[test]
fn active_log_cannot_become_mrtdump() {
    with_logger("log-to-mrt", |dir| {
        let mut core = output_core();
        let (path, alias, fixed) = (dir.join("log"), dir.join("alias"), dir.join("fixed"));
        publish(&mut core, &format!("log {path:?} all; log fixed {fixed:?} 16384 all;")).unwrap();
        crate::log_info!("before");
        fs::hard_link(&path, &alias).unwrap();
        let old = fds();
        for target in [&path, &alias, &fixed] {
            let err = publish(&mut core, &format!("\nmrtdump {target:?};")).unwrap_err();
            assert!(err.starts_with("outputs.conf:2:") && err.contains("MRTDump"), "{err}");
            assert!(core.mrtdump.is_none());
            assert_eq!(old, fds());
        }
        crate::log_info!("after");
        assert!(fs::read_to_string(&alias).unwrap().contains("after"));

        // A fresh file at the old name does not alias the open descriptor.
        fs::remove_file(&path).unwrap();
        publish(&mut core, &format!("mrtdump {alias:?}; mrtdump {path:?};")).unwrap();
        core.mrtdump.as_mut().unwrap().write(b"new", Btime::secs(10));
        assert_eq!(fs::read(&path).unwrap(), b"new");
    });
}

#[test]
fn active_mrtdump_cannot_become_log() {
    with_logger("mrt-to-log", |dir| {
        let mut core = output_core();
        let (path, alias, scratch) = (dir.join("mrt"), dir.join("alias"), dir.join("scratch"));
        publish(&mut core, &format!("log stderr all; mrtdump {path:?};")).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        for target in [format!("fixed {alias:?} 16384"), format!("{path:?}")] {
            let err = publish(&mut core, &format!("log {scratch:?} all;\nlog {target} all;")).unwrap_err();
            assert!(err.starts_with("outputs.conf:2:") && err.contains("MRTDump"), "{err}");
            assert!(!scratch.exists());
            assert!(fs::read(&path).unwrap().is_empty());
        }
        core.mrtdump.as_mut().unwrap().write(b"still active", Btime::secs(10));
        assert_eq!(fs::read(&alias).unwrap(), b"still active");
        fs::remove_file(&path).unwrap();
        publish(&mut core, &format!("log {path:?} all;")).unwrap();
        crate::log_info!("new");
        assert_eq!(fs::read(&alias).unwrap(), b"still active");
    });
}

#[test]
fn backups_preserve_current_and_pending_log_names() {
    with_logger("log-backups", |dir| {
        let (plain, fixed, scratch) = (dir.join("plain"), dir.join("fixed"), dir.join("scratch"));
        let (link, alias, other) = (dir.join("link"), dir.join("alias"), dir.join("other"));
        let via = dir.join("via");
        fs::write(&fixed, "").unwrap();
        symlink(".", &via).unwrap();
        symlink("via/fixed", &link).unwrap();
        fs::hard_link(&fixed, &alias).unwrap();
        let list = [file(&plain), ring(&link, 4096)];
        for backup in [&plain, &link, &alias, &via] {
            assert!(stage(&[list[0].clone(), list[1].clone(), rotating(&scratch, backup)], None).is_err());
            assert!(!plain.exists() && !scratch.exists());
            assert!(fs::read(&fixed).unwrap().is_empty());
        }
        log_switch(false, &list, None).unwrap();
        for backup in [&plain, &link, &alias, &via] {
            assert!(stage(&[rotating(&scratch, backup)], None).is_err());
            assert!(!scratch.exists());
        }
        symlink(&fixed, &other).unwrap();
        let original = fs::read(&fixed).unwrap();
        log_switch(false, &[rotating(&scratch, &other)], None).unwrap();
        crate::log_info!("{}", "rotate".repeat(20));
        assert!(!other.is_symlink() && link.is_symlink());
        assert_eq!(fs::read(&fixed).unwrap(), original);
    });
}

#[test]
fn backups_preserve_current_and_pending_mrtdump_names() {
    with_logger("mrt-backups", |dir| {
        let mut core = output_core();
        let (path, link, other) = (dir.join("mrt"), dir.join("link"), dir.join("other"));
        let (scratch, via) = (dir.join("scratch"), dir.join("via"));
        fs::write(&path, "keep").unwrap();
        symlink("middle", &link).unwrap();
        symlink("mrt", dir.join("middle")).unwrap();
        // Even another name for the same symlink is an independent rename target.
        fs::hard_link(&link, &other).unwrap();
        symlink(dir, &via).unwrap();
        let mrt = format!("mrtdump {link:?};");
        let backups = [via.join("link"), via.join("middle")];
        for backup in &backups {
            let rotate = format!("log {scratch:?} 16384 {backup:?} all;");
            assert!(publish(&mut core, &format!("{rotate} {mrt}")).unwrap_err().contains("MRTDump"));
            assert!(!scratch.exists());
        }
        let mut active = log_config("active", vec![]);
        active.mrtdump_file = Some(link.to_str().unwrap().into());
        assert_eq!(core.config_commit(active, Reconfig::Hard, Btime::ZERO), Done);
        let generation = core.config_generation();
        for backup in &backups {
            let cf = log_config("new", vec![rotating(&scratch, backup)]);
            assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), Rejected);
            assert_eq!(core.config_generation(), generation);
            assert!(!scratch.exists());
        }
        publish(&mut core, &format!("log {scratch:?} 16384 {other:?} all; {mrt}")).unwrap();
        crate::log_info!("{}", "rotate".repeat(3000));
        assert!(!other.is_symlink() && link.is_symlink());
        assert_eq!(fs::read(&link).unwrap(), b"keep");
    });
}

#[test]
fn debug_file_is_protected_but_never_reused() {
    with_logger("debug-output", |dir| {
        let mut core = output_core();
        let (path, link) = (dir.join("debug"), dir.join("link"));
        fs::write(&path, "").unwrap();
        symlink(&path, &link).unwrap();
        debug_init(link.to_str().unwrap()).unwrap();
        assert!(publish(&mut core, &format!("mrtdump {path:?};")).unwrap_err().contains("MRTDump"));
        assert!(stage(&[ring(&path, 4096)], None).is_err());
        assert!(stage(&[rotating(&path, &dir.join("backup"))], None).is_err());
        assert!(stage(&[rotating(&dir.join("scratch"), &link)], None).is_err());
        assert!(fs::read(&path).unwrap().is_empty());
        log_switch(false, &[file(&path)], None).unwrap();
        let fd = fds()[0];
        let l = lock(&LOGGER);
        let DebugOut::File { file, .. } = &l.debug else { panic!("lost debug file") };
        assert_ne!(fd, file.as_raw_fd());
    });
}

#[test]
fn failure_keeps_every_old_destination() {
    with_logger("log-failure", |dir| {
        let (a, b, c, d, e) = (dir.join("a"), dir.join("b"), dir.join("c"), dir.join("d"), dir.join("e"));
        install(stage(&[file(&a), ring(&b, 4096)], Some("old")).unwrap());
        crate::log_info!("before");
        let original = [fs::read(&a).unwrap(), fs::read(&b).unwrap()];
        fs::write(&e, "keep").unwrap();
        let mut list = vec![ring(&b, 8192), file(&c), ring(&d, 8192), file(&e)];
        test_open(&list[1].target).unwrap();
        test_open(&list[2].target).unwrap();
        assert!(!c.exists() && !d.exists());
        list.push(file(&dir.join("missing/log")));
        assert_eq!(stage(&list, Some("new")).err().unwrap().0, 4);
        assert!(!c.exists() && !d.exists());
        assert_eq!(fs::read(&e).unwrap(), b"keep");
        list.pop();

        let prepared = stage(&list, Some("new")).unwrap();
        fs::rename(&e, dir.join("moved")).unwrap();
        fs::write(&e, "replacement").unwrap();
        assert_eq!(prepared.apply(None).unwrap_err().0, OutputTarget::Log(3));
        assert!(!c.exists() && !d.exists());
        assert_eq!(fs::read(&e).unwrap(), b"replacement");
        assert_eq!(original, [fs::read(&a).unwrap(), fs::read(&b).unwrap()]);
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("old"));

        let pending = stage(&list, Some("new")).unwrap();
        fs::write(&c, "external").unwrap();
        drop(pending);
        assert_eq!(fs::read(&c).unwrap(), b"external");
        assert!(!d.exists());
        crate::log_info!("after rejection");
        for path in [&a, &b] {
            assert!(fs::read_to_string(path).unwrap().contains("after rejection"));
        }
    });
}

fn fds() -> Vec<i32> {
    lock(&LOGGER)
        .targets
        .as_ref()
        .unwrap()
        .iter()
        .map(|t| match &t.out {
            Output::File(f) => f.file.as_raw_fd(),
            Output::Ring(f) => f.file.as_raw_fd(),
            _ => panic!("unexpected target"),
        })
        .collect()
}

#[test]
fn fixed_log_alias_must_identify_one_writer() {
    with_logger("log-alias", |dir| {
        let other = dir.join("other");
        let via = dir.join("via");
        fs::create_dir(&other).unwrap();
        symlink(&other, &via).unwrap();
        let first = ring(&dir.join("ring"), 4096);
        install(stage(&[first.clone(), ring(&via.join("ring"), 4096)], None).unwrap());
        fs::remove_file(&via).unwrap();
        symlink(".", &via).unwrap();
        assert!(stage(&[ring(&dir.join("./ring"), 8192)], None).is_err());
        assert_eq!(fs::metadata(dir.join("ring")).unwrap().len(), 4096);
        install(stage(&[first], None).unwrap());
    });
}

#[test]
fn consumes_live_handles_once_and_resizes_at_handover() {
    with_logger("log-resize", |dir| {
        let (a, alias, b) = (dir.join("a"), dir.join("alias"), dir.join("b"));
        install(stage(&[file(&a), ring(&b, 4096)], Some("old")).unwrap());
        fs::hard_link(&a, &alias).unwrap();
        let old = fds();
        let mut list = [ring(&b, 8192), file(&alias), file(&a)];
        list[1].mask = Level::Err.mask();
        list[2].mask = Level::Info.mask();
        let tf = TimeFormat { fmt1: "NEW".into(), fmt2: None, limit: Btime::ZERO };
        let prepared = prepare(&list, None, Some("effective"), &tf, None).unwrap();
        assert!(stage(&list, None).is_err());
        assert_eq!(fs::metadata(&b).unwrap().len(), 4096);
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("old"));
        // Simulate a writer running between the snapshot and installation.
        crate::log_info!("during");
        install(prepared);
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("effective"));
        let new = fds();
        assert_eq!(new[..2], [old[1], old[0]]);
        assert_ne!(new[1], new[2]);
        crate::log_info!("after");
        let text = fs::read_to_string(&b).unwrap();
        assert_eq!(text.len(), 8192);
        assert!(text.contains("during\nNEW <INFO> after\n"));
        assert_eq!(fs::read_to_string(&a).unwrap().matches("NEW <INFO> after").count(), 1);

        crate::log_info!("{}", "x".repeat(5000));
        install(stage(&[ring(&b, 4096)], None).unwrap());
        assert_eq!(lock(&LOGGER).hostname, None);
        crate::log_info!("smaller");
        let text = fs::read_to_string(&b).unwrap();
        assert_eq!(text.len(), 4096);
        assert!(text.contains("smaller"));
        assert_eq!(text.matches("end of log, older messages follow").count(), 1);
    });
}

#[test]
fn legacy_blank_ring_gets_a_marker_only_at_handover() {
    with_logger("log-legacy", |dir| {
        let path = dir.join("ring");
        let config = [ring(&path, 16384)];
        let blank = vec![b'\n'; 16384];
        fs::write(&path, &blank).unwrap();
        assert!(stage(&[ring(&path, 32768)], None).is_err());
        assert_eq!(fs::read(&path).unwrap(), blank);
        let pending = stage(&config, None).unwrap();
        assert_eq!(fs::read(&path).unwrap(), blank);
        let mut changed = blank.clone();
        *changed.last_mut().unwrap() = b'X';
        fs::write(&path, &changed).unwrap();
        assert!(pending.apply(None).is_err());
        assert!(stage(&config, None).is_err());
        assert_eq!(fs::read(&path).unwrap(), changed);

        fs::write(&path, &blank).unwrap();
        install(stage(&config, None).unwrap());
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), blank.len());
        assert!(text.starts_with("------ end of log, older messages follow ------\n"));
        install(stage(&[ring(&path, 32768)], None).unwrap());
        crate::log_info!("first");
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 32768);
        assert!(text.contains("first"));
    });
}

#[test]
fn foreign_fixed_logs_are_untouched_including_after_first_write() {
    with_logger("log-replaced", |dir| {
        let (path, moved) = (dir.join("log"), dir.join("log.old"));
        let config = [ring(&path, 16384)];
        for bytes in [vec![b'Z'; 200], vec![b'\n'; 200], vec![0; 16384], vec![b'Z'; 16384]] {
            fs::write(&path, &bytes).unwrap();
            assert!(stage(&config, None).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::remove_file(&path).unwrap();
        log_switch(false, &config, None).unwrap();
        crate::log_info!("original");
        fs::rename(&path, &moved).unwrap();
        for payload in
            [vec![], vec![b'Z'; 200], vec![b'Z'; 16384], vec![b'\n'; 16384], fs::read(&moved).unwrap()]
        {
            fs::write(&path, &payload).unwrap();
            for size in [16384, 32768] {
                assert!(log_switch(false, &[ring(&path, size)], None).is_err());
                crate::log_info!("still old");
                assert_eq!(fs::read(&path).unwrap(), payload);
            }
        }
        fs::remove_file(&path).unwrap();
        let original = fs::read(&moved).unwrap();
        log_switch(false, &config, None).unwrap();
        crate::log_info!("rotated");
        assert_eq!(fs::read(&moved).unwrap(), original);
        assert!(fs::read_to_string(&path).unwrap().contains("rotated"));
    });
}

#[test]
fn only_the_undo_point_pins_retired_ring_files() {
    with_logger("log-undo-lifetime", |dir| {
        let mut core = output_core();
        let path = dir.join("ring");
        let other = dir.join("other");
        for retry in [false, true] {
            commit_logs(&mut core, "original", vec![ring(&path, 4096)]);
            let held = core.config.clone().unwrap();
            let original = {
                let logger = lock(&LOGGER);
                let Output::Ring(ring) = &logger.targets.as_ref().unwrap()[0].out else { unreachable!() };
                Arc::downgrade(&ring.file)
            };
            commit_logs(&mut core, "other", vec![file(&other)]);
            // A pinned writer already had a marker, even if it logged nothing.
            let blank = [b'\n'; 4096];
            fs::write(&path, blank).unwrap();
            assert_eq!(core.config_undo(), Rejected);
            assert_eq!(fs::read(&path).unwrap(), blank);
            fs::remove_file(&path).unwrap();
            assert!(original.upgrade().is_some());
            fs::write(&path, []).unwrap();
            assert_eq!(core.config_undo(), Rejected);
            assert!(original.upgrade().is_some());
            fs::remove_file(&path).unwrap();
            if retry {
                assert_eq!(core.config_undo(), Done);
            } else {
                commit_logs(&mut core, "other", vec![file(&other)]);
            }
            assert!(original.upgrade().is_none());
            drop(held);
        }
    });
}

#[test]
fn precreated_file_must_still_be_empty_and_unshared() {
    with_logger("log-precreated", |dir| {
        let (a, b) = (dir.join("a"), dir.join("b"));
        fs::write(&a, "").unwrap();
        fs::hard_link(&a, &b).unwrap();
        let cf = [ring(&a, 4096)];
        let pending = stage(&cf, None).unwrap();
        let m = fs::metadata(&b).unwrap();
        assert_eq!(pending.check_mrt(b.to_str().unwrap(), Some((m.dev(), m.ino()))).unwrap_err().0, 0);
        assert_eq!(fs::metadata(&a).unwrap().len(), 0);
        fs::write(&b, "external").unwrap();
        assert!(pending.apply(None).is_err());
        assert_eq!(fs::read(&a).unwrap(), b"external");

        fs::write(&a, "").unwrap();
        assert!(stage(&[ring(&a, 4096), file(&b)], None).is_err());
        assert!(stage(&[ring(&a, 4096), ring(&b, 4096)], None).is_err());
        install(stage(&cf, None).unwrap());
        assert_eq!(fs::metadata(&a).unwrap().len(), 4096);
        assert!(stage(&[file(&b)], None).is_err());
        crate::log_info!("before undo");
        log_switch(false, &[file(&dir.join("temporary"))], None).unwrap();
        install(stage(&cf, None).unwrap());
        crate::log_info!("after undo");
        let content = fs::read_to_string(&a).unwrap();
        assert!(content.contains("before undo") && content.contains("after undo"));
    });
}

#[test]
fn rotation_needs_its_own_writer_and_backup() {
    with_logger("log-multiple", |dir| {
        let (path, alias, scratch) = (dir.join("log"), dir.join("alias"), dir.join("scratch"));
        let (backup, old, via) = (dir.join("backup"), dir.join("old"), dir.join("via"));
        symlink(dir, &via).unwrap();
        let rotate = rotating(&path, &backup);
        log_switch(false, &[file(&path)], None).unwrap();
        fs::hard_link(&path, &alias).unwrap();
        for pair in [
            [rotate.clone(), file(&path)],
            [file(&alias), rotate.clone()],
            [rotate.clone(), rotating(&alias, &old)],
            [rotate.clone(), rotating(&scratch, &via.join("backup"))],
            [rotating(&path, &via), rotating(&scratch, &via.join("old"))],
        ] {
            assert!(log_switch(false, &pair, None).is_err());
        }
        assert!(!scratch.exists() && !backup.exists());
        crate::log_err!("after rejection");
        assert!(fs::read_to_string(&path).unwrap().contains("after rejection"));

        fs::write(&backup, "prior").unwrap();
        fs::hard_link(&backup, &old).unwrap();
        log_switch(false, &[rotate, rotating(&scratch, &old)], None).unwrap();
        crate::log_info!("{}", "first".repeat(20));
        crate::log_info!("{}", "second".repeat(20));
        for name in [&backup, &old] {
            assert!(fs::read_to_string(name).unwrap().contains("first"));
        }
        for name in [&path, &scratch] {
            assert!(fs::read_to_string(name).unwrap().contains("second"));
        }
    });
}

#[test]
fn rotation_must_not_replace_a_pending_mrtdump() {
    with_logger("log-rotate-mrt", |dir| {
        let (path, backup, scratch) = (dir.join("log"), dir.join("backup"), dir.join("scratch"));
        install(stage(&[rotating(&path, &backup)], Some("current")).unwrap());
        crate::log_info!("before");
        let before = fs::read(&path).unwrap();
        assert!(!before.is_empty() && !backup.exists());
        let name = backup.to_str().unwrap();
        let fixed = dir.join("fixed");
        let blank = [b'\n'; 4096];
        fs::write(&fixed, blank).unwrap();
        let mrt = crate::bgpwatch::PreparedMrt::prepare(None, name).unwrap();
        let pending = stage(&[file(&scratch), ring(&fixed, 4096)], Some("candidate")).unwrap();
        let (_, id) = mrt.target().unwrap();
        pending.check_mrt(name, Some(id)).unwrap();
        crate::log_info!("{}", "rotate".repeat(20));
        let (target, msg) = pending.apply(mrt.target()).unwrap_err();
        assert_eq!(target, OutputTarget::Mrt(name.into()));
        assert!(msg.contains("changed during preparation"));
        drop(mrt);
        assert_eq!(fs::read(&backup).unwrap(), before);
        assert_eq!(fs::read(&fixed).unwrap(), blank);
        assert!(!scratch.exists());
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("current"));
    });
}

#[test]
fn mrtdump_can_take_an_unused_backup_name() {
    with_logger("log-retire-backup", |dir| {
        let mut core = output_core();
        let (path, backup) = (dir.join("log"), dir.join("backup"));
        commit_logs(&mut core, "current", vec![rotating(&path, &backup)]);
        publish(&mut core, &format!("mrtdump {backup:?};")).unwrap();
        core.mrtdump.as_mut().unwrap().write(b"new", Btime::secs(10));
        assert_eq!(fs::read(&backup).unwrap(), b"new");
    });
}

#[test]
fn detects_rotation_during_preparation_and_backup_aliases() {
    with_logger("log-rotation", |dir| {
        let (path, backup, scratch) = (dir.join("log"), dir.join("backup"), dir.join("scratch"));
        let cf = rotating(&path, &backup);
        let list = [cf.clone(), file(&scratch)];
        log_switch(false, std::slice::from_ref(&cf), None).unwrap();
        let pending = stage(&list, None).unwrap();
        crate::log_info!("{}", "rotate".repeat(20));
        assert!(pending.apply(None).is_err());
        assert!(!scratch.exists());
        let m = fs::metadata(&backup).unwrap();
        assert!(stage(&list, None)
            .unwrap()
            .check_mrt(backup.to_str().unwrap(), Some((m.dev(), m.ino())))
            .is_err());
        assert!(stage(&[cf, ring(&backup, 4096)], None).is_err());
        install(stage(&list, None).unwrap());
        crate::log_info!("retry");
        assert!(fs::read_to_string(&path).unwrap().contains("retry"));
    });
}

#[test]
fn damaged_ring_stays_untouched_until_repaired() {
    with_logger("log-damaged", |dir| {
        let path = dir.join("log");
        let config = [ring(&path, 4096)];
        log_switch(false, &config, None).unwrap();
        crate::log_info!("before");
        let original = fs::read(&path).unwrap();
        let pending = stage(&config, None).unwrap();
        let data = vec![b'Z'; 4096];
        fs::write(&path, &data).unwrap();
        assert!(pending.apply(None).is_err());
        crate::log_info!("fallback");
        assert_eq!(fs::read(&path).unwrap(), data);
        fs::write(&path, original).unwrap();
        log_switch(false, &config, None).unwrap();
        crate::log_info!("repaired");
        assert!(fs::read_to_string(&path).unwrap().contains("repaired"));
    });
}

#[test]
fn resize_io_error_after_handover_is_reported_on_new_targets() {
    with_logger("log-resize-failure", |dir| {
        let (path, report) = (dir.join("log"), dir.join("report"));
        let mut core = output_core();
        commit_logs(&mut core, "old", vec![ring(&path, 4096)]);
        // Simulate a device that still passes identity and access checks
        // but fails the actual resize.
        if let Output::Ring(f) = &mut lock(&LOGGER).targets.as_mut().unwrap()[0].out {
            f.file = Arc::new(File::open(&path).unwrap());
        }
        commit_logs(&mut core, "new", vec![ring(&path, 8192), file(&report)]);
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("new"));
        assert!(matches!(lock(&LOGGER).targets.as_ref().unwrap()[0].out, Output::Stderr));
        let text = fs::read_to_string(&report).unwrap();
        let mut notices = text.lines().filter(|line| line.contains("Unable to resize log file"));
        assert!(notices.next().unwrap().contains(&format!("generation {}", core.config_generation())));
        assert!(notices.next().is_none());

        // The failed output had no live ring to identify on a later undo.
        commit_logs(&mut core, "last", vec![file(&report)]);
        fs::remove_file(&path).unwrap();
        fs::write(&path, []).unwrap();
        assert_eq!(core.config_undo(), Rejected);
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
    });
}
