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
fn reapplying_the_same_configuration_replaces_undo() {
    let mut lab = start("a");
    lab.configure(&config("a b"));
    let active = lab.core.config_generation();
    lab.configure(&config("a b"));
    assert!(lab.core.config_generation() > active);
    assert_eq!(undo(&mut lab), CommitResult::Done);
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert_eq!(undo(&mut lab), CommitResult::Nothing);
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
    let active = lab.core.config_generation();
    lab.configure(&config("a c"));
    assert_eq!(undo(&mut lab), CommitResult::Unqueued);
    assert_eq!(lab.core.config_generation(), active);
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a"]);
    assert_eq!(undo(&mut lab), CommitResult::Done);
    assert_eq!(protocols(&lab), ["a", "b"]);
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

fn commit_with_timeout(lab: &mut Lab, names: &str) -> CommitResult {
    let cf = lab.run(|core| core.config_parse_str("t.conf", &config(names))).unwrap();
    lab.run(|core| core.config_commit(cf, Reconfig::Hard, Btime::secs(60)))
}

#[test]
fn timeout_starts_at_publication() {
    let mut lab = start("a b");
    lab.configure(&config("a"));
    let active = lab.core.config_generation();
    assert_eq!(commit_with_timeout(&mut lab, "a c"), CommitResult::Queued);
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Nothing);
    Lab::skip_time(Btime::secs(90));
    lab.settle();
    assert_eq!(lab.core.config_status(), (CommitResult::Queued, None));
    assert_eq!(lab.core.config_generation(), active);

    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a", "c"]);
    assert!(lab.core.config_generation() > active);
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Confirm);
}

#[test]
fn timeout_reverts() {
    let mut lab = start("a");
    assert_eq!(commit_with_timeout(&mut lab, "a b"), CommitResult::Done);
    assert!(lab.core.config_status().1.is_some());
    Lab::skip_time(Btime::secs(61));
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
    assert_eq!(commit_with_timeout(&mut lab, "a b"), CommitResult::Done);
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Confirm);
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Nothing);
    Lab::skip_time(Btime::secs(61));
    lab.settle();
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert_eq!(undo(&mut lab), CommitResult::Progress);
    finish(&mut lab, "b");
    assert_eq!(protocols(&lab), ["a"]);
}

#[test]
fn another_commit_cannot_replace_the_timeout() {
    let mut lab = start("a");
    assert_eq!(commit_with_timeout(&mut lab, "a b"), CommitResult::Done);
    assert_eq!(lab.configure(&config("a b c")), CommitResult::Rejected);
    assert!(lab.core.config_status().1.is_some());
    assert_eq!(protocols(&lab), ["a", "b"]);
    assert_eq!(lab.run(Core::config_confirm), CommitResult::Confirm);
    assert_eq!(lab.configure(&config("a b c")), CommitResult::Done);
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
        ..SysdepHooks::default()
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
    lab.core.sysdep.commit = Some(|core, new, old| {
        note(new.router_id.get().to_string());
        let vrps = new.root_scope.find("vrps").unwrap().table().unwrap();
        assert!(core.tables.contains(vrps.table.get()));
        assert_eq!(new.root_scope.find("valid").unwrap().same.get(), old.is_some());
    });
    let config = "roa4 table vrps;
        filter valid { if roa_check(vrps, net, 1) = ROA_VALID then accept; reject; }
        protocol dummy a {}";
    lab.run(|core| {
        for (text, id) in [("router id 1.2.3.4;", 0x0102_0304), ("", 0x0102_0304), ("router id 5;", 5)] {
            let cf = core.config_parse_str("t.conf", &format!("{text} {config}")).unwrap();
            assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
            assert_eq!(CALLS.take(), [id.to_string()]);
            assert_eq!(core.config.as_ref().unwrap().router_id.get(), id);
        }
        assert_eq!(core.config_undo(), CommitResult::Done);
        assert_eq!(CALLS.take(), [0x0102_0304_u32.to_string()]);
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

    // Do not read another file while waiting for confirmation.
    write(&config("a c"));
    let scheduled = "0022-Undo scheduled in 100 s\n0003 Reconfigured";
    assert_eq!(lab.command("configure timeout 100"), reply(scheduled));
    write("foo");
    assert_eq!(lab.command("configure"), "8010 Configuration pending confirmation\n");
    assert!(lab.core.config_status().1.is_some());
    lab.command("configure undo");
    finish(&mut lab, "c");
    assert_eq!(protocols(&lab), ["a"]);

    assert_eq!(lab.command("down"), "0007 Shutdown requested\n");
    std::fs::remove_file(file).unwrap();
    assert_eq!(lab.command("configure (1 / 0)"), "0006 Reconfiguration ignored, shutting down\n");
    assert!(lab.log_level(Level::Err).is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn failed_reload_preserves_undo() {
    let dir = std::env::temp_dir().join(format!("bird-undo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bird.conf");
    let routes = |x| format!("protocol static s {{ ipv4; route {x}.0.0.0/8 blackhole; }}");
    let bad_log = format!("log \"{}\" all; {}", dir.display(), routes(12));
    for sighup in [false, true] {
        for bad in [None, Some("foo"), Some(bad_log.as_str())] {
            let mut lab = Lab::new(&[&bird_proto_static::STATIC]);
            lab.core.params.config_name = file.clone();
            lab.configure(&routes(10));
            lab.configure(&routes(11));
            let active = lab.core.config_generation();
            if let Some(text) = bad {
                std::fs::write(&file, text).unwrap();
            }
            if sighup {
                lab.run(Core::async_config);
                assert!(!lab.log_level(Level::Err).is_empty());
            } else {
                assert!(lab.command("configure check").contains("8002 "));
                assert!(lab.command("configure").contains("8002 "));
            }
            assert_eq!(lab.core.config_generation(), active);
            assert!(lab.routes("master4")[0].starts_with("11.0.0.0/8 "));
            assert_eq!(undo(&mut lab), CommitResult::Done);
            assert!(lab.core.config_generation() > active);
            assert!(lab.routes("master4")[0].starts_with("10.0.0.0/8 "));
            assert_eq!(undo(&mut lab), CommitResult::Nothing);
            if bad.is_some() {
                std::fs::remove_file(&file).unwrap();
            }
        }
    }
    std::fs::remove_dir(dir).unwrap();
}

#[test]
fn ignored_interfaces_stay_inactive_across_reload() {
    let mut lab = Lab::new(&[&bird_proto_babel::BABEL, &bird_proto_radv::RADV]);
    let conf = r#"
        protocol babel { vrf default; ipv6; interface "test0"; }
        protocol radv { vrf default; interface "test0"; }
    "#;
    let usable = IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST;
    let present = |lab: &mut Lab, expected: bool| {
        for cmd in ["show babel interfaces", "show radv interfaces"] {
            let listed = lab.cli(cmd);
            let count = listed.split_whitespace().filter(|s| *s == "test0").count();
            assert_eq!(count, usize::from(expected), "{listed}");
        }
    };
    let addr = ["fe80::1/64"];
    lab.iface_flags("test0", 70, usable | IfFlags::IGNORE, &addr);
    lab.configure(conf);
    present(&mut lab, false);
    lab.configure(conf);
    present(&mut lab, false);
    lab.iface_flags("test0", 70, usable, &addr);
    present(&mut lab, true);
    lab.iface_flags("test0", 70, usable | IfFlags::IGNORE, &addr);
    present(&mut lab, false);
    lab.iface_delete("test0");
    lab.iface_flags("test0", 71, usable, &addr);
    lab.configure(conf);
    present(&mut lab, true);
}

bird_core::sys::netns_tests! {
    fn reload_after_failed_interface_open() {
        use bird_core::sys::sock::{self, IfRef, SockKind, SockSpec};
        use bird_core::sys::testns::cmd;
        use std::os::fd::AsFd;

        let mut lab = Lab::new(&[&bird_proto_babel::BABEL, &bird_proto_radv::RADV]);
        let conf = r#"
            protocol babel owner_b { ipv6; interface "v0"; }
            protocol babel standby_b { ipv6; interface "v0"; }
            protocol radv { interface "v0"; }
        "#;
        // The device is known to BIRD but not yet available for binding.
        lab.iface("v0", 70, &["fe80::1/64"]);
        lab.configure(conf);
        let up = |lab: &mut Lab, name| {
            let text = lab.cli(&format!("show babel interfaces {name}"));
            text.split_whitespace().any(|s| s == "Up")
        };
        assert!(!up(&mut lab, "owner_b"));

        cmd("ip link add v0 index 70 type veth peer name v1");
        cmd("ip addr add fe80::1/64 dev v0 nodad");
        cmd("ip link set v0 up");
        cmd("ip link set v1 up");
        let index = cmd("ip -o link show v1").split(':').next().unwrap().parse().unwrap();
        let listen = |kind, port| {
            let mut s = SockSpec::new(kind, Af::Ip6);
            s.sport = port;
            s.iface = Some(IfRef { name: "v1".into(), index });
            sock::open(&mut s).unwrap().fd
        };
        let udp = listen(SockKind::Udp, 6696);
        sock::join_group(udp.as_fd(), Af::Ip6, index, IpAddr::parse("ff02::1:6").unwrap()).unwrap();
        let icmp = listen(SockKind::Ip(58), 0);
        sock::set_icmp6_filter(icmp.as_fd(), &[134]).unwrap();

        // No new interface notification. Only the lock owner may retry.
        lab.configure(conf);
        assert!(up(&mut lab, "owner_b"));
        assert!(!up(&mut lab, "standby_b"));
        lab.run_until("a Babel Hello", |_| {
            let mut pkt = [0; 1500];
            let Ok((n, _)) = sock::recv_datagram(udp.as_fd(), &mut pkt) else { return false };
            let [42, 2, hi, lo, body @ ..] = &pkt[..n] else { return false };
            let mut tlvs = &body[..usize::from(u16::from_be_bytes([*hi, *lo]))];
            while let Some((&kind, rest)) = tlvs.split_first() {
                if kind == 4 && rest[0] >= 6 {
                    return true; // Hello, with or without sub-TLVs
                }
                tlvs = if kind == 0 { rest } else { &rest[1 + usize::from(rest[0])..] };
            }
            false
        });
        lab.run_until("a Router Advertisement", |_| {
            let mut pkt = [0; 1500];
            sock::recv_datagram(icmp.as_fd(), &mut pkt).is_ok_and(|(n, _)| n >= 16 && pkt[0] == 134)
        });
        lab.command("disable owner_b");
        assert!(up(&mut lab, "standby_b"));
    }
}
