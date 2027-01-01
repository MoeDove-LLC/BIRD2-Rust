use super::*;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

// Serializing the tests that change targets still lets an unrelated test
// write to their files. Give the thread inspecting file contents its own logger.
thread_local! {
    static ISOLATED: Cell<bool> = const { Cell::new(false) };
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

fn ring(path: &Path, limit: u64) -> LogConfig {
    let name = path.to_str().unwrap().into();
    LogConfig { target: LogTarget::FixedSize { name, limit }, mask: !0, terminal: false }
}

fn stage(config: &[LogConfig], hostname: Option<&str>) -> Result<Prepared, (usize, String)> {
    prepare(config, None, hostname, &TimeFormat::iso_long_s())
}

#[test]
fn failure_keeps_every_old_destination() {
    with_logger("log-failure", |dir| {
        let (a, b, c, d, e) = (dir.join("a"), dir.join("b"), dir.join("c"), dir.join("d"), dir.join("e"));
        stage(&[file(&a), ring(&b, 4096)], Some("old")).unwrap().apply().unwrap();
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
        assert_eq!(prepared.apply().unwrap_err().0, 3);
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
fn consumes_live_handles_once_and_resizes_at_handover() {
    with_logger("log-resize", |dir| {
        let (a, alias, b) = (dir.join("a"), dir.join("alias"), dir.join("b"));
        stage(&[file(&a), ring(&b, 4096)], Some("old")).unwrap().apply().unwrap();
        fs::hard_link(&a, &alias).unwrap();
        let old = fds();
        let mut list = [ring(&b, 8192), file(&alias), file(&a)];
        list[1].mask = Level::Err.mask();
        list[2].mask = Level::Info.mask();
        let tf = TimeFormat { fmt1: "NEW".into(), fmt2: None, limit: Btime::ZERO };
        let prepared = prepare(&list, None, Some("effective"), &tf).unwrap();
        assert!(stage(&list, None).is_err());
        assert_eq!(fs::metadata(&b).unwrap().len(), 4096);
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("old"));
        // Simulate a writer running between the snapshot and installation.
        crate::log_info!("during");
        prepared.apply().unwrap();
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
        stage(&[ring(&b, 4096)], None).unwrap().apply().unwrap();
        assert_eq!(lock(&LOGGER).hostname, None);
        crate::log_info!("smaller");
        let text = fs::read_to_string(&b).unwrap();
        assert_eq!(text.len(), 4096);
        assert!(text.contains("smaller"));
        assert_eq!(text.matches("end of log, older messages follow").count(), 1);
    });
}

#[test]
fn foreign_fixed_logs_are_untouched_including_after_first_write() {
    with_logger("log-replaced", |dir| {
        let (path, moved) = (dir.join("log"), dir.join("log.old"));
        let config = [ring(&path, 16384)];
        for len in [200, 16384] {
            let bytes = vec![b'Z'; len];
            fs::write(&path, &bytes).unwrap();
            assert!(stage(&config, None).is_err());
            assert_eq!(fs::read(&path).unwrap(), bytes);
        }
        fs::remove_file(&path).unwrap();
        log_switch(false, &config, None).unwrap();
        crate::log_info!("original");
        fs::rename(&path, &moved).unwrap();
        for payload in [vec![], vec![b'Z'; 200], vec![b'Z'; 16384], fs::read(&moved).unwrap()] {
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
fn precreated_file_must_still_be_empty_and_unshared() {
    with_logger("log-precreated", |dir| {
        let (a, b) = (dir.join("a"), dir.join("b"));
        fs::write(&a, "").unwrap();
        fs::hard_link(&a, &b).unwrap();
        let cf = [ring(&a, 4096)];
        let pending = stage(&cf, None).unwrap();
        let m = fs::metadata(&b).unwrap();
        assert_eq!(pending.check_mrt((m.dev(), m.ino())).unwrap_err().0, 0);
        assert_eq!(fs::metadata(&a).unwrap().len(), 0);
        fs::write(&b, "external").unwrap();
        assert!(pending.apply().is_err());
        assert_eq!(fs::read(&a).unwrap(), b"external");

        fs::write(&a, "").unwrap();
        assert!(stage(&[ring(&a, 4096), file(&b)], None).is_err());
        assert!(stage(&[ring(&a, 4096), ring(&b, 4096)], None).is_err());
        stage(&cf, None).unwrap().apply().unwrap();
        assert_eq!(fs::metadata(&a).unwrap().len(), 4096);
        assert!(stage(&[file(&b)], None).is_err());
        crate::log_info!("before undo");
        log_switch(false, &[file(&dir.join("temporary"))], None).unwrap();
        stage(&cf, None).unwrap().apply().unwrap();
        crate::log_info!("after undo");
        let content = fs::read_to_string(&a).unwrap();
        assert!(content.contains("before undo") && content.contains("after undo"));
    });
}

#[test]
fn detects_rotation_during_preparation_and_backup_aliases() {
    with_logger("log-rotation", |dir| {
        let (path, backup, scratch) = (dir.join("log"), dir.join("backup"), dir.join("scratch"));
        let mut cf = file(&path);
        if let LogTarget::File { limit, backup: name, .. } = &mut cf.target {
            *limit = 64;
            *name = backup.to_str().unwrap().into();
        }
        let list = [cf.clone(), file(&scratch)];
        log_switch(false, std::slice::from_ref(&cf), None).unwrap();
        let pending = stage(&list, None).unwrap();
        crate::log_info!("{}", "rotate".repeat(20));
        assert!(pending.apply().is_err());
        assert!(!scratch.exists());
        let m = fs::metadata(&backup).unwrap();
        assert!(stage(&list, None).unwrap().check_mrt((m.dev(), m.ino())).is_err());
        assert!(stage(&[cf, ring(&backup, 4096)], None).is_err());
        stage(&list, None).unwrap().apply().unwrap();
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
        assert!(pending.apply().is_err());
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
        stage(&[ring(&path, 4096)], None).unwrap().apply().unwrap();
        // Simulate a device that still passes identity and access checks
        // but fails the actual resize.
        if let Output::Ring(f) = &mut lock(&LOGGER).targets.as_mut().unwrap()[0].out {
            f.file = File::open(&path).unwrap();
        }
        stage(&[ring(&path, 8192), file(&report)], Some("new")).unwrap().apply().unwrap();
        assert_eq!(lock(&LOGGER).hostname.as_deref(), Some("new"));
        assert!(matches!(lock(&LOGGER).targets.as_ref().unwrap()[0].out, Output::Stderr));
        assert!(fs::read_to_string(&report).unwrap().contains("Unable to resize log file"));
    });
}
