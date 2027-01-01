//! Admission, retirement and timeout of configurations in a single core.

use bird_core::conf::{CommitResult, CommitResult::*, Reconfig, Reconfig::*};
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_core::sys::signal::{self, Request};
use bird_testkit::{Lab, DUMMY};
use std::cell::Cell;
use std::fs;

const LIMIT: Btime = Btime::secs(60);
const PLAIN: &str = "protocol dummy d {}";
const EXTRA: &str = "ipv4 table spare; protocol dummy d {}";

// An in-place change can become inadmissible while another table retires.
static PROBE: ProtoClass = ProtoClass { init: |_, id, _| Box::new(Probe { id, reject: false }), ..DUMMY };
struct Probe {
    id: ProtoId,
    reject: bool,
}
impl Proto for Probe {
    proto_common!();
    fn reconfigure(&mut self, _: &mut Core, _: &Rc<ProtoConfig>) -> bool {
        true
    }
    fn check_soft_reconfigure(&self, _: &Core, _: &ProtoConfig) -> Result<(), String> {
        if self.reject {
            return Err("probe refused".into());
        }
        Ok(())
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

fn blocked(timeout: Btime) -> (Lab, TableId) {
    let mut lab = Lab::new(&[&PROBE]);
    assert_eq!(lab.configure(EXTRA), Done);
    let t = *lab.core.table_order.iter().find(|&&t| lab.core.tables[t].name == "spare").unwrap();
    lab.core.rt_lock_table(t);
    assert_eq!(commit(&mut lab, PLAIN, Soft, timeout), Progress);
    lab.settle();
    (lab, t)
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
    let (mut lab, t) = blocked(LIMIT);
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
    assert_eq!(lab.core.config_generation(), 3);
    assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
    lab.run(Core::async_config);
    assert_eq!(lab.core.config_generation(), 4);
    assert_eq!(lab.core.config.as_ref().unwrap().router_id.get(), 3);
    fs::remove_file(path).unwrap();
}

#[test]
fn blocked_undo_cannot_be_replaced() {
    for manual in [true, false] {
        let (mut lab, t) = blocked(LIMIT);
        let old = lab.core.conf.old.clone().unwrap();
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
        lab.log();
        lab.run(Core::async_config);
        assert_eq!(lab.log(), ["SIGHUP ignored for configuration generation 2: Configuration undo pending"]);
        assert_eq!(commit(&mut lab, PLAIN, Soft, LIMIT), Rejected);
        assert_eq!(lab.run(Core::config_undo), Nothing);
        assert_eq!(lab.run(Core::config_confirm), Nothing);
        lab.core.rt_unlock_table(t);
        lab.settle();
        assert_eq!(lab.core.config_generation(), 3);
        assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
        assert_eq!(lab.core.config_status(), (Done, None));
        assert_eq!(lab.run(Core::config_undo), Nothing);
    }
}

#[test]
fn queued_timeout_can_be_replaced_or_cancelled() {
    for cancel in [false, true] {
        let (mut lab, t) = blocked(Btime::ZERO);
        let old = lab.core.conf.old.clone().unwrap();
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
            assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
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
            let (mut lab, t) = blocked(LIMIT);
            let old = lab.core.conf.old.clone().unwrap();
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
            assert_eq!(lab.core.config_status(), (Rejected, None));
            assert_eq!(lab.run(Core::config_confirm), Nothing);
            refuse_soft(&mut lab, false);
            lab.advance(LIMIT + Btime::secs(1));
            assert_eq!(lab.core.config_generation(), 2);
            assert_eq!(lab.run(Core::config_undo), Done);
            assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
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
        let t = *lab.core.table_order.iter().find(|&&t| lab.core.tables[t].name == "spare").unwrap();
        lab.core.rt_lock_table(t);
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
        let (mut lab, t) = blocked(if action == "timeout" { LIMIT } else { Btime::ZERO });
        match action {
            "undo" => assert_eq!(lab.run(Core::config_undo), Queued),
            "queued" => assert_eq!(commit(&mut lab, PLAIN, Hard, LIMIT), Queued),
            _ => Lab::skip_time(LIMIT + Btime::secs(1)),
        }
        check_shutdown(lab, Some(t));
    }
}

#[test]
fn shutdown_does_not_reopen_the_log() {
    let mut lab = Lab::new(&[&PROBE]);
    lab.core.sysdep.commit = Some(Core::sysdep_commit);
    let path = std::env::temp_dir().join(format!("bird-shutdown-{}.log", std::process::id()));
    assert_eq!(lab.configure(&format!("log \"{}\" all; {PLAIN}", path.display())), Done);
    fs::remove_file(&path).unwrap();
    lab.run(Core::async_shutdown);
    lab.settle();
    assert_eq!(lab.core.config_status(), (Shutdown, None));
    assert!(!path.exists());
}
