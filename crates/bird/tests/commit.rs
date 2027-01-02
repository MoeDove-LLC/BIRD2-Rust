//! Commits of configurations: queueing, undo, timeouts and shutdown.

use bird_core::conf::{CommitResult, Reconfig, SysdepHooks};
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;

/// Protocol which goes down only when it is told to.
static SLOW: ProtoClass = ProtoClass { init: |_, id, _| Box::new(Slow { id }), ..DUMMY };

struct Slow {
    id: ProtoId,
}
impl Proto for Slow {
    proto_common!();
    fn shutdown(&mut self, _: &mut Core) -> PState {
        PState::Stop
    }
    fn reconfigure(&mut self, _: &mut Core, _: &Rc<ProtoConfig>) -> bool {
        true
    }
}

/// Configuration with some protocols.
fn config(names: &str) -> String {
    names.split(' ').map(|n| format!("protocol dummy {n} {{ }}\n")).collect()
}

fn start(names: &str) -> Lab {
    let mut lab = Lab::new(&[&SLOW]);
    assert_eq!(lab.configure(&config(names)), CommitResult::Done);
    lab.log();
    lab
}

fn finish(lab: &mut Lab, name: &str) {
    let pid = lab.proto(name).id;
    lab.run(|core| core.proto_notify_state(pid, PState::Down));
    lab.settle();
}

fn protocols(lab: &Lab) -> Vec<String> {
    lab.core.protos_iter().map(|p| p.name.to_string()).collect()
}

fn undo(lab: &mut Lab) -> CommitResult {
    let r = lab.run(Core::config_undo);
    lab.settle();
    r
}

#[test]
fn immediate() {
    let mut lab = start("a");
    assert_eq!(lab.configure(&config("a b")), CommitResult::Done);
    assert_eq!(lab.log(), ["Reconfiguring", "Adding protocol b", "Reconfigured"]);
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert_eq!(lab.core.config_status(), (CommitResult::Done, None));
}

#[test]
fn undo_once() {
    let mut lab = start("a");
    assert_eq!(undo(&mut lab), CommitResult::Nothing);
    lab.configure(&config("a b"));
    let r = undo(&mut lab);
    assert_eq!(r, CommitResult::Progress);
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a"]);
    // There is only one step back.
    assert_eq!(undo(&mut lab), CommitResult::Nothing);
}

#[test]
fn waits_for_protocols() {
    let mut lab = start("a b");
    assert_eq!(lab.configure(&config("a")), CommitResult::Progress);
    assert_eq!(lab.core.config_status().0, CommitResult::Progress);
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert!(lab.cli("show status").contains("Reconfiguration in progress"));
    assert!(!lab.log().contains(&"Reconfigured".to_string()));
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a"]);
    assert!(lab.log().contains(&"Reconfigured".to_string()));
    assert_eq!(lab.core.config_status().0, CommitResult::Done);
}

#[test]
fn queue_of_one() {
    let mut lab = start("a b");
    lab.configure(&config("a"));
    lab.log();
    assert_eq!(lab.configure(&config("a c")), CommitResult::Queued);
    assert_eq!(lab.configure(&config("a d")), CommitResult::Queued);
    assert_eq!(lab.core.config_status().0, CommitResult::Queued);
    assert_eq!(
        lab.log(),
        ["Queueing new configuration", "Queueing new configuration, ignoring the one already queued"]
    );
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a", "d"]);
    assert_eq!(lab.core.config_status().0, CommitResult::Done);
}

#[test]
fn undo_of_a_queued_one() {
    let mut lab = start("a b");
    lab.configure(&config("a"));
    lab.configure(&config("a c"));
    assert_eq!(undo(&mut lab), CommitResult::Unqueued);
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a"]);
}

#[test]
fn undo_while_running() {
    let mut lab = start("a b");
    lab.configure(&config("a"));
    assert_eq!(undo(&mut lab), CommitResult::Queued);
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert_eq!(lab.state("b"), "up");
}

fn commit_with_timeout(lab: &mut Lab, names: &str, timeout: Btime) {
    lab.run(|core| {
        let cf = core.config_parse_str("t.conf", &config(names)).unwrap();
        assert_eq!(core.config_commit(cf, Reconfig::Hard, timeout), CommitResult::Done);
    });
}

#[test]
fn timeout_reverts() {
    let mut lab = start("a");
    commit_with_timeout(&mut lab, "a b", Btime::millis(20));
    assert!(lab.core.config_status().1.is_some_and(|t| t > Btime::ZERO && t <= Btime::millis(20)));
    lab.run_until("undo", |core| core.config_status().0 == CommitResult::Progress);
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a"]);
    assert!(lab.log().contains(&"Config timeout expired, starting undo".to_string()));
    assert_eq!(lab.core.config_status(), (CommitResult::Done, None));
}

#[test]
fn confirmation() {
    let mut lab = start("a");
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Nothing);
    commit_with_timeout(&mut lab, "a b", Btime::millis(20));
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Confirm);
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Nothing);
    lab.wait(Btime::millis(50));
    assert_eq!(protocols(&lab), ["a", "b"]);
}

#[test]
fn another_commit_replaces_the_timeout() {
    let mut lab = start("a");
    commit_with_timeout(&mut lab, "a b", Btime::millis(20));
    lab.configure(&config("a b c"));
    assert_eq!(lab.core.config_status().1, None);
}

thread_local! {
    /// Calls of hooks of the process.
    static CALLS: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
}
fn note(s: String) {
    CALLS.with_borrow_mut(|c| c.push(s));
}

#[test]
fn shutdown() {
    let mut lab = Lab::new(&[&SLOW]);
    lab.core.sysdep = SysdepHooks {
        commit: Some(|core, new, old| {
            // Logs and sockets are switched before protocols start.
            note(format!("commit {} {} {}", new.protos.len(), old.is_some(), core.protos_iter().count()));
        }),
        shutdown_done: Some(|core| {
            note(format!("done {}", core.protos_iter().count()));
        }),
    };
    lab.configure(&config("a b"));
    lab.run(|core| core.order_shutdown(false));
    lab.settle();
    assert_eq!(CALLS.take(), ["commit 2 false 0", "commit 0 true 2"]);
    assert_eq!(lab.core.config_status().0, CommitResult::Shutdown);
    assert_eq!(lab.configure(&config("a")), CommitResult::Shutdown);
    assert_eq!(undo(&mut lab), CommitResult::Shutdown);
    assert!(lab.cli("show status").contains("Shutdown in progress"));
    lab.log();
    finish(&mut lab, "a");
    assert_eq!(CALLS.take(), [""; 0]);
    finish(&mut lab, "b");
    assert_eq!(CALLS.take(), ["done 0"]);
    assert!(!lab.log().contains(&"Reconfigured".to_string()));
}

#[test]
fn shutdown_during_reconfiguration() {
    let mut lab = Lab::new(&[&SLOW]);
    lab.core.sysdep.shutdown_done = Some(|_| note("done".into()));
    lab.configure(&config("a b"));
    lab.configure(&config("a"));
    lab.run(|core| core.order_shutdown(true));
    finish(&mut lab, "b");
    assert_eq!(CALLS.take(), [""; 0]);
    finish(&mut lab, "a");
    assert_eq!(CALLS.take(), ["done"]);
}

#[test]
fn router_id_is_kept() {
    let mut lab = Lab::new(&[&SLOW]);
    lab.run(|core| {
        for (text, id) in [("router id 1.2.3.4;", 0x0102_0304), ("", 0x0102_0304), ("router id 5;", 5)] {
            let cf = core.config_parse_str("t.conf", &format!("{text} protocol dummy a {{ }}")).unwrap();
            core.config_commit(cf, Reconfig::Hard, Btime::ZERO);
            assert_eq!(core.config.as_ref().unwrap().router_id.get(), id);
        }
    });
}

#[test]
fn commands() {
    let mut lab = start("a b");
    let dir = std::env::temp_dir().join(format!("bird-commit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bird.conf");
    lab.core.params.config_name = file.clone();
    let write = |text: &str| std::fs::write(&file, text).unwrap();

    write(&config("a"));
    let reading = format!("0002-Reading configuration from {}", file.display());
    let reply = |s: &str| format!("{reading}\n{s}\n");
    assert_eq!(lab.command("configure check"), reply("0020 Configuration OK"));
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert_eq!(lab.command("configure"), reply("0004 Reconfiguration in progress"));
    assert_eq!(
        lab.command("configure"),
        reply("0005 Reconfiguration already in progress, queueing new config")
    );
    assert_eq!(
        lab.command("configure status"),
        "0005-Reconfiguration in progress, next one enqueued\n0000 \n"
    );
    assert_eq!(
        lab.command("configure undo"),
        "0021-Undo requested\n0017 Reconfiguration already in progress, removing queued config\n"
    );
    finish(&mut lab, "b");

    write("protocol dummy a {\n  foo;\n}");
    let error = format!("8002 {}:2:3 syntax error, unknown symbol foo", file.display());
    assert_eq!(lab.command("configure"), reply(&error));
    assert_eq!(protocols(&lab), ["a"]);

    // A request which has failed is not reverted by an undo of an older one.
    write(&config("a d"));
    assert_eq!(lab.command("configure"), reply("0003 Reconfigured"));
    write("foo");
    lab.command("configure");
    assert_eq!(lab.command("configure undo"), "0021-Undo requested\n0019 Nothing to do\n");
    assert_eq!(protocols(&lab), ["a", "d"]);
    write(&config("a"));
    lab.command("configure");
    finish(&mut lab, "d");

    // An undo which is scheduled does not get lost by an error.
    write(&config("a c"));
    let scheduled = "0022-Undo scheduled in 100 s\n0003 Reconfigured";
    assert_eq!(lab.command("configure timeout 100"), reply(scheduled));
    write("foo");
    lab.command("configure");
    assert!(lab.core.config_status().1.is_some());
    lab.command("configure undo");
    finish(&mut lab, "c");
    assert_eq!(protocols(&lab), ["a"]);

    assert_eq!(lab.command("down"), "0007 Shutdown requested\n");
    write(&config("a"));
    assert_eq!(lab.command("configure"), reply("0006 Reconfiguration ignored, shutting down"));
    assert!(lab.log_level(Level::Err).is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

bird_core::sys::netns_tests! {
    /// The system did not want to open a socket, but another attempt succeeds. Protocols which wait
    /// for others go on waiting.
    fn sockets_are_opened_by_a_reload() {
        use bird_core::sys::testns::cmd;
        let mut lab = Lab::new(&[&bird_proto_rip::RIP, &bird_proto_babel::BABEL, &bird_proto_radv::RADV]);
        let list = |name: &str, more: &str| format!(
            "protocol rip r{name} {{ ipv4; {more} }} protocol babel b{name} {{ ipv6; {more} }} protocol radv a{name} {{ {more} }}"
        );
        let config = list("1", r#"interface "v0"; debug { events };"#) + &list("2", r#"interface "v0"; debug { events };"#);
        // The daemon knows the interface earlier than the system.
        lab.iface("v0", 70, &["10.0.0.1/24", "fe80::1/64"]);
        lab.configure(&config);
        let started = |lab: &mut Lab| {
            let log = lab.log();
            let is_start = |l: &&String| l.ends_with(": Starting interface v0") || l.ends_with(": Event Init on v0");
            let mut names: Vec<_> = log.iter().filter(is_start).map(|l| l.split(':').next().unwrap().to_string()).collect();
            names.sort();
            (names, log.iter().filter(|l| l.contains("ocket") && l.ends_with(" v0")).count())
        };
        let nobody = Vec::<String>::new();
        assert_eq!(started(&mut lab), (nobody.clone(), 3));
        for c in ["link add v0 index 70 type dummy", "addr add 10.0.0.1/24 dev v0", "addr add fe80::1/64 dev v0 nodad", "link set v0 up"] {
            cmd(&format!("ip {c}"));
        }
        lab.configure(&config);
        assert_eq!(started(&mut lab), (["a1", "b1", "r1"].map(String::from).to_vec(), 0));
        lab.configure(&config);
        assert_eq!(started(&mut lab), (nobody, 0));
    }
}
