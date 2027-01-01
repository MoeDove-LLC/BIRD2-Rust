//! Admission, retirement and timeout of configurations in a single core.

use bird_core::conf::{CommitResult, CommitResult::*, Config, Reconfig, Reconfig::*, SysdepHooks};
use bird_core::log::{log_switch, Level, LogConfig, LogTarget};
use bird_core::prelude::*;
use bird_core::sys::signal::{self, Request};
use bird_testkit::{Lab, DUMMY};
use std::cell::Cell;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};

const LIMIT: Btime = Btime::secs(60);
const PLAIN: &str = "protocol dummy d {}";
const EXTRA: &str = "ipv4 table spare; protocol dummy d {}";
const CHANGED: &str = "8010 Configuration state changed\n";

// An in-place change can become inadmissible while another table retires.
static PROBE: ProtoClass = ProtoClass {
    init: |_, id, _| Box::new(Probe { id, reject: false }),
    parse_start: |_, cf, _| {
        cf.check_soft = Some(|core, _, _, id, _| {
            if id.and_then(|id| core.proto_ref::<Probe>(id)).is_some_and(|p| p.reject) {
                return Err("probe refused".into());
            }
            Ok(())
        });
        Ok(())
    },
    ..DUMMY
};
struct Probe {
    id: ProtoId,
    reject: bool,
}
impl Proto for Probe {
    proto_common!();
    fn reconfigure(&mut self, _: &mut Core, _: &Rc<ProtoConfig>) -> bool {
        true
    }
}

fn refuse_soft(lab: &mut Lab, reject: bool) {
    let id = lab.proto("d").id;
    lab.core.with_proto::<Probe, _>(id, |p, _| p.reject = reject).unwrap();
}

fn commit(lab: &mut Lab, text: &str, ty: Reconfig, timeout: Btime) -> CommitResult {
    lab.run(|core| {
        let cf = core.config_parse_str("test.conf", text).unwrap();
        core.config_commit(cf, ty, timeout)
    })
}

fn lock_spare(lab: &mut Lab) -> TableId {
    let t = lab.table("spare").config.table.get();
    lab.core.rt_lock_table(t);
    t
}

fn blocked(timeout: Btime) -> (Lab, TableId, Rc<Config>) {
    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(EXTRA), Done);
    let old = lab.core.config.clone().unwrap();
    let t = lock_spare(&mut lab);
    assert_eq!(commit(&mut lab, PLAIN, Soft, timeout), Progress);
    lab.settle();
    (lab, t, old)
}

#[track_caller]
fn assert_active(lab: &Lab, expected: &Rc<Config>, generation: u64) {
    assert_eq!(lab.core.config_generation(), generation);
    assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), expected));
}

// The normal CLI calls the action immediately. Other callers can hold it.
fn parsed(lab: &mut Lab, line: &str) -> impl FnOnce(&mut Lab) -> String {
    let cli = Cli::detached();
    let action = lab.run(|core| core.cli_parse(&cli, line).unwrap());
    move |lab| {
        lab.run(|core| action(core, &cli));
        cli.take_output()
    }
}

#[test]
fn delayed_writes_do_not_follow_another_publication() {
    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(PLAIN), Done);
    let original = lab.core.config.clone().unwrap();
    let apply = parsed(&mut lab, "configure soft");
    assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Done);
    let confirm = parsed(&mut lab, "configure confirm");
    let undo = parsed(&mut lab, "configure undo");
    assert_eq!(lab.run(Core::config_undo), Done);
    assert_active(&lab, &original, 3);
    assert_eq!(apply(&mut lab), CHANGED);

    assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Done);
    assert_eq!(confirm(&mut lab), CHANGED);
    assert_eq!(undo(&mut lab), CHANGED);
    assert_eq!(lab.core.config_generation(), 4);
    assert_eq!(lab.run(Core::config_confirm), Confirm);
    assert_eq!(lab.run(Core::config_undo), Done);
}

#[test]
fn delayed_writes_expire_with_their_core() {
    let early = parsed(&mut Lab::new(&[&PROBE]), "configure undo");
    assert_eq!(early(&mut Lab::new(&[&PROBE])), CHANGED);

    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(PLAIN), Done);
    let retired = Rc::downgrade(lab.core.config.as_ref().unwrap());
    let apply = parsed(&mut lab, "configure");
    drop(lab);
    assert!(retired.upgrade().is_none());

    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(PLAIN), Done);
    assert_eq!(apply(&mut lab), CHANGED);
}

#[test]
fn delayed_writes_do_not_follow_a_replaced_or_cancelled_candidate() {
    let (mut lab, t, _) = blocked(Btime::ZERO);
    let before = parsed(&mut lab, "configure undo");
    assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Queued);
    let first = lab.core.config_queue_id().unwrap();
    let cancel = parsed(&mut lab, "configure undo");
    let replace = parsed(&mut lab, "configure timeout");
    assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Queued);
    let second = lab.core.config_queue_id().unwrap();
    assert_ne!(first, second);
    assert_eq!(cancel(&mut lab), CHANGED);
    assert_eq!(replace(&mut lab), CHANGED);
    assert_eq!(lab.core.config_queue_id(), Some(second));
    let cancelled = parsed(&mut lab, "configure undo");
    assert_eq!(lab.run(Core::config_undo), Unqueued);
    assert_eq!(lab.core.config_queue_id(), None);
    assert_eq!(cancelled(&mut lab), CHANGED);
    assert_eq!(before(&mut lab), CHANGED);
    assert_eq!(lab.core.config_status(), (Progress, None));
    lab.core.rt_unlock_table(t);
    lab.settle();
    assert_eq!(lab.core.config_generation(), 2);
    assert_eq!(lab.run(Core::config_undo), Done);
}

#[test]
fn delayed_writes_check_access_then_expire_due_undo() {
    for stale in [false, true] {
        let mut lab = Lab::new(&[&PROBE]);
        assert_eq!(lab.configure(PLAIN), Done);
        let cli = Cli::detached();
        let restricted = lab.run(|core| core.cli_parse(&cli, "configure undo").unwrap());
        let earlier = parsed(&mut lab, "configure confirm");
        assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Done);
        let confirm = if stale { earlier } else { parsed(&mut lab, "configure confirm") };
        cli.restricted.set(true);
        Lab::skip_time(LIMIT + Btime::secs(1));
        lab.run(|core| restricted(core, &cli));
        assert_eq!(cli.take_output(), "8007 Access denied\n");
        assert_eq!(lab.core.config_status(), (Done, Some(Btime::ZERO)));
        assert_eq!(confirm(&mut lab), if stale { CHANGED } else { "0019 Nothing to do\n" });
        assert_eq!(lab.core.config_generation(), 3);
    }
}

#[test]
fn expired_before_dispatch() {
    for action in ["confirm", "undo", "apply", "reload", "timer"] {
        let mut lab = Lab::new(&[&PROBE]);
        assert_eq!(lab.configure(PLAIN), Done);
        let old = lab.core.config.clone().unwrap();
        assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Done);
        let cached = lab.core.now();
        Lab::skip_time(LIMIT + Btime::secs(1));
        assert_eq!(lab.core.now(), cached);
        match action {
            "confirm" => assert_eq!(lab.run(Core::config_confirm), Nothing),
            "undo" => assert_eq!(lab.run(Core::config_undo), Nothing),
            "apply" => assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Rejected),
            "reload" => lab.run(Core::async_config),
            _ => lab.settle(),
        }
        assert_eq!(lab.core.config_generation(), 3, "{action}");
        assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
        assert_eq!(lab.core.config_status(), (Done, None));
        lab.settle();
        assert_eq!(lab.log().iter().filter(|s| s.contains("Config timeout expired")).count(), 1);
        assert_eq!(lab.run(Core::config_undo), Nothing);
    }
}

#[test]
fn ordinary_event_before_timeout_cannot_confirm() {
    let (mut lab, t, _) = blocked(LIMIT);
    let observed = Rc::new(Cell::new(None));
    let during = observed.clone();
    let event = lab.core.event_new(
        Owner::Core,
        Rc::new(move |core| during.set(Some((core.config_status(), core.cli_run("configure confirm"))))),
    );
    lab.core.event_schedule(event);
    lab.advance(LIMIT + Btime::secs(1));
    assert_eq!(observed.take(), Some(((Progress, Some(Btime::ZERO)), "0019 Nothing to do\n".into())));
    assert_eq!(lab.core.config_status(), (Queued, None));
    lab.core.rt_unlock_table(t);
    lab.settle();
    assert_eq!(lab.core.config_generation(), 3);
    assert_eq!(lab.run(Core::config_undo), Nothing);
}

#[test]
fn reload_preserves_the_deadline() {
    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(PLAIN), Done);
    let old = lab.core.config.clone().unwrap();
    let path = std::env::temp_dir().join(format!("bird-reload-{}.conf", std::process::id()));
    lab.core.params.config_name = path.clone();
    fs::write(&path, "router id 2; protocol dummy d {}").unwrap();
    assert!(lab.cli("configure timeout 60").contains("0022-Undo scheduled"));
    Lab::skip_time(Btime::secs(30));
    fs::write(&path, "router id 3; protocol dummy d {}").unwrap();
    lab.run(Core::async_config);
    assert_eq!(lab.core.config_generation(), 2);
    lab.advance(Btime::secs(31));
    assert_active(&lab, &old, 3);
    lab.run(Core::async_config);
    assert_eq!(lab.core.config_generation(), 4);
    assert_eq!(lab.core.config.as_ref().unwrap().router_id.get(), 3);
    fs::remove_file(path).unwrap();
}

#[test]
fn blocked_undo_cannot_be_replaced() {
    for manual in [true, false] {
        let (mut lab, t, old) = blocked(LIMIT);
        lab.log();
        lab.run(Core::async_config);
        assert_eq!(
            lab.log(),
            ["SIGHUP ignored for configuration generation 2: Configuration pending confirmation"]
        );
        assert!(lab.core.config_status().1.is_some());
        if manual {
            assert_eq!(lab.run(Core::config_undo), Queued);
        } else {
            lab.advance(LIMIT + Btime::secs(1));
        }
        assert_eq!(lab.core.config_status(), (Queued, None));
        let undo = lab.core.config_queue_id().unwrap();
        lab.log();
        lab.run(Core::async_config);
        assert_eq!(lab.log(), ["SIGHUP ignored for configuration generation 2: Configuration undo pending"]);
        assert_eq!(commit(&mut lab, PLAIN, Soft, LIMIT), Rejected);
        assert_eq!(lab.run(Core::config_undo), Nothing);
        assert_eq!(lab.run(Core::config_confirm), Nothing);
        assert_eq!(lab.core.config_queue_id(), Some(undo));
        lab.core.rt_unlock_table(t);
        lab.settle();
        assert_eq!(lab.core.config_queue_id(), None);
        assert_active(&lab, &old, 3);
        assert_eq!(lab.core.config_status(), (Done, None));
        assert_eq!(lab.run(Core::config_undo), Nothing);
    }
}

#[test]
fn queued_timeout_can_be_replaced_or_cancelled() {
    for cancel in [false, true] {
        let (mut lab, t, old) = blocked(Btime::ZERO);
        assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Queued);
        lab.advance(LIMIT + Btime::secs(1));
        assert_eq!(lab.run(Core::config_confirm), Nothing);
        assert_eq!(commit(&mut lab, "router id 3; protocol dummy d {}", Soft, LIMIT), Queued);
        assert_eq!(lab.core.config_status(), (Queued, None));
        if cancel {
            assert_eq!(lab.run(Core::config_undo), Unqueued);
        }
        lab.core.rt_unlock_table(t);
        lab.settle();
        if cancel {
            assert_eq!(lab.core.config_generation(), 2);
            assert_eq!(lab.run(Core::config_undo), Done);
            assert_active(&lab, &old, 3);
        } else {
            assert_eq!(lab.core.config_generation(), 3);
            assert_eq!(lab.core.config.as_ref().unwrap().router_id.get(), 3);
            assert_eq!(lab.run(Core::config_confirm), Confirm);
        }
    }
}

#[test]
fn rejected_undo_stops_the_timer_and_allows_retry() {
    for queued in [false, true] {
        for manual in [false, true] {
            let (mut lab, t, old) = blocked(LIMIT);
            let undo = parsed(&mut lab, "configure undo");
            if !queued {
                lab.core.rt_unlock_table(t);
                lab.settle();
                refuse_soft(&mut lab, true);
            }
            if manual {
                assert_eq!(lab.run(Core::config_undo), if queued { Queued } else { Rejected });
            } else {
                lab.advance(LIMIT + Btime::secs(1));
            }
            if queued {
                refuse_soft(&mut lab, true);
                lab.core.rt_unlock_table(t);
                lab.settle();
            }
            let errors = lab.log_level(Level::Err);
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert!(errors[0].contains("probe refused"));
            assert_eq!(lab.core.config_status(), (Rejected, None));
            assert_eq!(lab.run(Core::config_confirm), Nothing);
            refuse_soft(&mut lab, false);
            assert_eq!(undo(&mut lab), CHANGED);
            lab.advance(LIMIT + Btime::secs(1));
            assert_eq!(lab.core.config_generation(), 2);
            assert_eq!(lab.run(Core::config_undo), Done);
            assert_active(&lab, &old, 3);
            assert_eq!(lab.run(Core::config_undo), Nothing);
        }
    }
}

#[test]
fn failed_dequeue_keeps_only_an_available_undo() {
    for consumed in [false, true] {
        let mut lab = Lab::new(&[&PROBE]);
        if consumed {
            assert_eq!(lab.configure(PLAIN), Done);
        }
        assert_eq!(lab.configure(EXTRA), Done);
        let old = Rc::downgrade(lab.core.config.as_ref().unwrap());
        let t = lock_spare(&mut lab);
        assert_eq!(if consumed { lab.run(Core::config_undo) } else { lab.configure(PLAIN) }, Progress);
        assert_eq!(commit(&mut lab, PLAIN, Soft, LIMIT), Queued);
        refuse_soft(&mut lab, true);
        lab.core.rt_unlock_table(t);
        lab.settle();
        assert_eq!(lab.core.config_status(), (Done, None));
        assert_eq!(lab.log_level(Level::Err), ["Cannot apply queued configuration: probe refused"]);
        assert_eq!(old.upgrade().is_none(), consumed);
        assert_eq!(lab.run(Core::config_undo), if consumed { Nothing } else { Done });
    }
}

fn check_shutdown(mut lab: Lab, locked: Option<TableId>) {
    lab.core.params.signals = true;
    let observed = Rc::new(Cell::new(None));
    let during = observed.clone();
    lab.core.defer(move |core| {
        during.set(Some((core.config_status(), core.config_generation(), core.config_confirm())));
    });
    signal::inject(Request::Configure);
    signal::inject(Request::Shutdown);
    if let Some(t) = locked {
        lab.core.rt_unlock_table(t);
    }
    lab.settle();
    // Pending work sees shutdown before the empty configuration is published.
    assert_eq!(observed.take(), Some(((Shutdown, None), 2, Nothing)));
    // One signal per turn. A later HUP must not read another file either.
    lab.settle();
    assert_eq!(lab.core.config_status(), (Shutdown, None));
    assert_eq!(lab.core.config_generation(), 3);
    assert!(lab.core.config.as_ref().unwrap().shutdown);
    assert!(!signal::take(Request::Shutdown) && !signal::take(Request::Configure));
    assert!(!lab.log().iter().any(|s| s.contains("SIGHUP") || s.contains("timeout expired")));
}

#[test]
fn shutdown_precedes_last_unlock_and_reload() {
    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(PLAIN), Done);
    assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Done);
    check_shutdown(lab, None);

    for action in ["undo", "queued", "timeout"] {
        let (mut lab, t, _) = blocked(if action == "timeout" { LIMIT } else { Btime::ZERO });
        match action {
            "undo" => assert_eq!(lab.run(Core::config_undo), Queued),
            "queued" => assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Queued),
            _ => Lab::skip_time(LIMIT + Btime::secs(1)),
        }
        check_shutdown(lab, Some(t));
    }
}

// Lab captures messages per thread, but switching the daemon's targets affects the whole process.
struct Outputs {
    dir: PathBuf,
    _logger: MutexGuard<'static, ()>,
}

impl Drop for Outputs {
    fn drop(&mut self) {
        let stderr = LogConfig { target: LogTarget::Stderr, mask: !0, terminal: true };
        let _ = log_switch(false, &[stderr], None);
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn output_lab() -> (Lab, Outputs) {
    static LOGGER: Mutex<()> = Mutex::new(());
    let guard = LOGGER.lock().unwrap_or_else(|e| e.into_inner());
    let mut n = 0;
    let dir = loop {
        let path = std::env::temp_dir().join(format!("bird-outputs-{}-{n}", std::process::id()));
        match fs::create_dir(&path) {
            Ok(()) => break path,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            Err(e) => panic!("{}: {e}", path.display()),
        }
    };
    let mut lab = Lab::new(&[&PROBE]);
    lab.core.sysdep = SysdepHooks::daemon();
    (lab, Outputs { dir, _logger: guard })
}

#[test]
fn queued_files_wait_for_publication() {
    let (mut lab, files) = output_lab();
    assert_eq!(lab.configure(&format!("log stderr all; {EXTRA}")), Done);
    let t = lock_spare(&mut lab);
    let active = files.dir.join("active.log");
    assert_eq!(lab.configure(&format!(r#"log "{}" all; {PLAIN}"#, active.display())), Progress);
    let current = lab.core.config.clone().unwrap();

    let pending = files.dir.join("pending");
    fs::create_dir(&pending).unwrap();
    let log = pending.join("new.log");
    let mrt = files.dir.join("new.mrt");
    let input = files.dir.join("bird.conf");
    let text = format!(r#"log "{}" all; mrtdump "{}"; {PLAIN}"#, log.display(), mrt.display());
    fs::write(&input, text).unwrap();
    let cf = lab.run(|core| core.config_read_file(&input).unwrap());
    assert!(!log.exists() && !mrt.exists());
    assert_eq!(lab.run(|core| core.config_commit(cf, Hard, LIMIT)), Queued);
    assert!(!log.exists() && !mrt.exists());
    assert_eq!(lab.run(Core::config_undo), Unqueued);
    assert!(!log.exists() && !mrt.exists());

    lab.core.params.config_name = input;
    lab.run(Core::async_config);
    assert_eq!(lab.core.config_status(), (Queued, None));
    assert!(!log.exists() && !mrt.exists());
    fs::remove_file(&lab.core.params.config_name).unwrap();
    fs::remove_dir(pending).unwrap();
    lab.core.rt_unlock_table(t);
    lab.settle();
    assert!(lab.log_level(Level::Err).iter().any(|s| s.contains("new.log")));
    assert_eq!(lab.core.config_status(), (Done, None));
    assert_active(&lab, &current, 2);
    assert!(!log.exists() && !mrt.exists());
    log_info!("after failed dequeue");
    assert!(fs::read_to_string(active).unwrap().contains("after failed dequeue"));
    assert_eq!(lab.run(Core::config_undo), Done);
}

#[test]
fn failed_log_preparation_discards_only_new_files() {
    let (mut lab, files) = output_lab();
    let active = files.dir.join("active.log");
    assert_eq!(lab.configure(&format!(r#"log "{}" all; {PLAIN}"#, active.display())), Done);
    let mrt = files.dir.join("new.mrt");
    let log = files.dir.join("new.log");
    let ring = files.dir.join("ring");
    let text = format!(
        r#"mrtdump "{}"; log "{}" all; log fixed "{}" 16384 all; {PLAIN}"#,
        mrt.display(),
        log.display(),
        ring.display()
    );
    // Pass the read-only size check, then fail when the writer looks for its marker.
    let original = [b'X'; 4096];
    fs::write(&ring, original).unwrap();
    let cf = lab.run(|core| core.config_parse_str("test.conf", &text).unwrap());
    assert!(!mrt.exists() && !log.exists());
    assert_eq!(lab.run(|core| core.config_commit(cf, Hard, LIMIT)), Rejected);
    assert!(lab.log_level(Level::Err).iter().any(|s| s.contains("Unrecognized fixed-size log")));
    assert_eq!(lab.core.config_generation(), 1);
    assert_eq!(lab.core.config_status(), (Done, None));
    assert_eq!(fs::read(ring).unwrap(), original);
    assert!(!mrt.exists() && !log.exists());
    log_info!("after failed preparation");
    assert!(fs::read_to_string(active).unwrap().contains("after failed preparation"));
}

#[test]
fn missing_log_directory_allows_explicit_undo_retry() {
    for manual in [true, false] {
        let (mut lab, files) = output_lab();
        let dir = files.dir.join("original");
        let moved = files.dir.join("moved");
        fs::create_dir(&dir).unwrap();
        let log = dir.join("old.log");
        let mrt = files.dir.join("old.mrt");
        let text = format!(
            r#"router id 10.0.0.1; log "{}" all; mrtdump "{}"; {PLAIN}"#,
            log.display(),
            mrt.display()
        );
        // A source location can make the failure longer than a CLI line.
        let source = "𐐷界".repeat(700);
        let cf = lab.run(|core| core.config_parse_str(&source, &text).unwrap());
        assert_eq!(lab.run(|core| core.config_commit(cf, Hard, Btime::ZERO)), Done);
        lab.settle();
        assert!(log.is_file() && mrt.is_file());
        let old = lab.core.config.clone().unwrap();
        let active = files.dir.join("active.log");
        let text = format!(r#"log "{}" all; {PLAIN}"#, active.display());
        assert_eq!(commit(&mut lab, &text, Hard, LIMIT), Done);
        let current = lab.core.config.clone().unwrap();
        fs::remove_file(&mrt).unwrap();
        fs::rename(&dir, &moved).unwrap();
        if manual {
            let reply = lab.cli("configure undo");
            let error = reply.lines().last().unwrap();
            assert!(error.starts_with("8002 ") && error.ends_with("[truncated]"));
            assert!(lab.log_level(Level::Err).is_empty());
        } else {
            lab.advance(LIMIT + Btime::secs(1));
            let errors = lab.log_level(Level::Err);
            assert_eq!(errors.len(), 1);
            assert!(errors[0].ends_with("[truncated]"));
        }
        assert_eq!(lab.core.config_status(), (Rejected, None));
        assert_active(&lab, &current, 2);
        assert!(!mrt.exists());
        log_info!("after failed undo");
        assert!(fs::read_to_string(&active).unwrap().contains("after failed undo"));

        fs::rename(moved, dir).unwrap();
        lab.advance(LIMIT + Btime::secs(1));
        assert_eq!(lab.core.config_generation(), 2);
        assert_eq!(lab.run(Core::config_undo), Done);
        assert_active(&lab, &old, 3);
        assert!(mrt.is_file());
        log_info!("after successful retry");
        let restored = fs::read_to_string(log).unwrap();
        assert!(restored.contains("after successful retry") && !restored.contains("after failed undo"));
        assert!(!fs::read_to_string(active).unwrap().contains("after successful retry"));
        assert_eq!(lab.run(Core::config_undo), Nothing);
    }
}

#[test]
fn fixed_log_undo_rejects_empty_replacement() {
    check_fixed_log_undo(0, UndoRequest::Manual);
}

#[test]
fn fixed_log_undo_rejects_identical_copy_on_timeout() {
    check_fixed_log_undo(16384, UndoRequest::Timeout);
}

#[test]
fn fixed_log_undo_rejects_resized_copy_after_queueing() {
    check_fixed_log_undo(32768, UndoRequest::Queued);
}

enum UndoRequest {
    Manual,
    Timeout,
    Queued,
}

fn check_fixed_log_undo(replacement: usize, request: UndoRequest) {
    let (mut lab, files) = output_lab();
    let path = files.dir.join("ring");
    let moved = files.dir.join("ring.old");
    let active = files.dir.join("active.log");
    fs::write(&path, []).unwrap();
    assert_eq!(lab.configure(&format!(r#"log fixed "{}" 16384 all; {EXTRA}"#, path.display())), Done);
    log_info!("before switch");
    let old = lab.core.config.clone().unwrap();
    let spare = matches!(request, UndoRequest::Queued).then(|| lock_spare(&mut lab));
    let text = format!(r#"log "{}" all; {PLAIN}"#, active.display());
    assert_eq!(commit(&mut lab, &text, Hard, LIMIT), if spare.is_some() { Progress } else { Done });
    let current = lab.core.config.clone().unwrap();
    if spare.is_some() {
        assert_eq!(lab.run(Core::config_undo), Queued);
    }

    fs::rename(&path, &moved).unwrap();
    let original = fs::read(&moved).unwrap();
    assert_eq!(original.len(), 16384);
    let mut bytes = original.clone();
    bytes.resize(replacement, b'\n');
    fs::write(&path, &bytes).unwrap();
    match request {
        UndoRequest::Manual => assert_eq!(lab.run(Core::config_undo), Rejected),
        UndoRequest::Timeout => lab.advance(LIMIT + Btime::secs(1)),
        UndoRequest::Queued => {
            lab.core.rt_unlock_table(spare.unwrap());
            lab.settle();
        }
    }
    log_info!("after rejected undo");
    assert!(lab.log_level(Level::Err).iter().any(|s| s.contains("has been replaced")));
    assert!(fs::read(&path).unwrap() == bytes, "undo modified the {replacement}-byte replacement");
    assert!(fs::read(&moved).unwrap() == original);
    assert!(fs::read_to_string(&active).unwrap().contains("after rejected undo"));
    assert_eq!(lab.core.config_status(), (Rejected, None));
    assert_active(&lab, &current, 2);

    fs::rename(&moved, &path).unwrap();
    assert_eq!(lab.run(Core::config_undo), Done);
    assert_active(&lab, &old, 3);
    log_info!("after successful retry");
    let restored = fs::read_to_string(&path).unwrap();
    assert!(restored.contains("before switch") && restored.contains("after successful retry"));
    assert!(!restored.contains("after rejected undo"));
    assert_eq!(lab.run(Core::config_undo), Nothing);
}

#[test]
fn fixed_log_undo_allows_rotation() {
    for reuse in [None, Some("ring"), Some("./ring"), Some("via/ring")] {
        let (mut lab, files) = output_lab();
        let path = files.dir.join("ring");
        let moved = files.dir.join("ring.old");
        std::os::unix::fs::symlink(&files.dir, files.dir.join("via")).unwrap();
        let fixed = |name: &str, size| format!("log fixed {:?} {size} all; {PLAIN}", files.dir.join(name));
        assert_eq!(lab.configure(&fixed("ring", 16384)), Done);
        fs::rename(&path, &moved).unwrap();
        let original = fs::read(&moved).unwrap();
        if let Some(name) = reuse {
            let next = fixed(name, 32768);
            // Only an empty slot permits rotation, even through a parent alias.
            fs::write(&path, &original).unwrap();
            assert_eq!(lab.configure(&next), Rejected, "{name}");
            assert!(lab.log_level(Level::Err).iter().any(|s| s.contains("has been replaced")));
            assert!(fs::read(&path).unwrap() == original, "modified copy via {name}");
            fs::remove_file(&path).unwrap();
            assert_eq!(lab.configure(&next), Done);
            log_info!("live ring");
        } else {
            assert_eq!(lab.configure(&format!("log stderr all; {PLAIN}")), Done);
            assert!(!path.exists());
        }
        assert_eq!(lab.run(Core::config_undo), Done, "{reuse:?}");
        log_info!("after undo");
        let text = fs::read_to_string(&path).unwrap();
        assert_eq!(text.len(), 16384);
        assert_eq!(text.contains("live ring"), reuse.is_some());
        assert!(text.contains("after undo"));
        assert_eq!(fs::read(&moved).unwrap(), original);
    }
}

#[test]
fn shutdown_does_not_reopen_the_log() {
    let (mut lab, files) = output_lab();
    let path = files.dir.join("shutdown.log");
    assert_eq!(lab.configure(&format!("log \"{}\" all; {PLAIN}", path.display())), Done);
    fs::remove_file(&path).unwrap();
    lab.run(Core::async_shutdown);
    lab.settle();
    assert_eq!(lab.core.config_status(), (Shutdown, None));
    assert!(!path.exists());
}
