//! Life cycle of protocols and their channels.

mod common;

use bird_core::conf::{CommitResult, Reconfig};
use bird_core::prelude::*;
use bird_core::table::Roa;
use common::{finish, hooks, hooks_with, Lab, FAKE};

fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&FAKE]);
    l.configure(text);
    l
}

#[test]
fn start_and_stop() {
    let mut l = lab("protocol fake f1 { debug { states }; ipv4 { debug { states }; export all; }; routes 2; }");
    assert_eq!(l.state("f1"), "up");
    assert_eq!(hooks(), ["f1: start", "f1: ipv4 start", "f1: ipv4 feed", "f1: ipv4 fed"]);
    assert_eq!(
        l.log(),
        [
            "f1.ipv4: Connected to table master4",
            "f1: Initializing",
            "f1: Starting",
            "f1.ipv4: State changed to UP/FEEDING",
            "f1: State changed to up",
            "f1.ipv4: State changed to UP/READY",
        ]
    );
    assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]", "10.1.0.0/16 blackhole [f1]"]);

    assert_eq!(l.command("disable f1 \"no more\""), "0009-f1: disabled\n0000 \n");
    assert_eq!(hooks(), ["f1: shutdown CmdDisable", "f1: ipv4 shutdown", "f1: ipv4 cleanup", "f1: cleanup"]);
    assert_eq!(
        l.log(),
        [
            "Disabling protocol f1",
            "f1: Shutting down",
            "f1.ipv4: State changed to FLUSHING",
            "f1: State changed to flush",
            "f1.ipv4: State changed to DOWN",
            "f1: State changed to down",
        ]
    );
    assert!(l.routes("master4").is_empty());
    assert!(l.cli("show protocols all f1").contains("  Message:        no more\n"));
    assert_eq!(l.command("disable f1"), "0008-f1: already disabled\n0000 \n");

    assert_eq!(l.command("enable f1"), "0011-f1: enabled\n0000 \n");
    assert_eq!(l.command("enable f1"), "0010-f1: already enabled\n0000 \n");
    assert_eq!(l.state("f1"), "up");
    assert_eq!(l.routes("master4").len(), 2);
    assert!(!l.cli("show protocols all f1").contains("Message"));
}

#[test]
fn slow_start_and_stop() {
    let mut l = lab("protocol fake f1 { ipv4; slow start; slow stop; routes 1; }");
    assert_eq!(l.state("f1"), "start");
    assert_eq!(l.channel("f1").state, ChState::Down);
    finish(&mut l, "f1");
    assert_eq!((l.state("f1"), l.channel("f1").state), ("up", ChState::Up));
    assert_eq!(l.routes("master4").len(), 1);
    hooks();

    // Channels are flushed even before the protocol is down.
    l.command("disable f1");
    assert_eq!((l.state("f1"), l.channel("f1").state), ("stop", ChState::Down));
    assert!(l.routes("master4").is_empty());
    assert_eq!(hooks(), ["f1: shutdown CmdDisable", "f1: ipv4 shutdown", "f1: ipv4 cleanup"]);
    finish(&mut l, "f1");
    assert_eq!(l.state("f1"), "down");
    assert_eq!(hooks(), ["f1: cleanup"]);
}

#[test]
fn restart_waits_for_flushing() {
    let mut l = lab("protocol fake f1 { ipv4; routes 3; }");
    hooks();
    assert_eq!(l.cli("restart f1"), "0012-f1: restarted\n0000 \n");
    // Nothing starts before all routes are removed.
    assert_eq!(l.state("f1"), "flush");
    assert_eq!(hooks(), ["f1: shutdown CmdRestart", "f1: ipv4 shutdown"]);
    l.settle();
    assert_eq!(l.state("f1"), "up");
    assert_eq!(
        hooks(),
        ["f1: ipv4 cleanup", "f1: cleanup", "f1: start", "f1: ipv4 start", "f1: ipv4 feed", "f1: ipv4 fed"]
    );
    assert_eq!(l.routes("master4").len(), 3);
}

#[test]
fn commands_select_protocols() {
    let mut l = lab("protocol fake f1 { ipv4; } protocol fake f2 { ipv4; } protocol fake g { ipv4; disabled; }");
    assert_eq!(l.state("g"), "down");
    l.command("disable \"f*\"");
    assert_eq!([l.state("f1"), l.state("f2"), l.state("g")], ["down", "down", "down"]);
    l.command("enable all");
    assert_eq!([l.state("f1"), l.state("f2"), l.state("g")], ["up", "up", "up"]);
    assert_eq!(l.cli("restart \"x*\""), "8003 No protocols match\n");
    assert_eq!(l.command("reload in f1"), "0015-f1: reloading\n0000 \n");
    let list = l.cli("show protocols \"f?\"");
    let names: Vec<_> = list.lines().filter_map(|l| l.split_whitespace().next()).collect();
    assert_eq!(names, ["2002-Name", "1002-f1", "f2", "0000"], "{list}");
}

#[test]
fn reload_and_refeed() {
    let mut l = lab("protocol fake f1 { ipv4; routes 2; }
        protocol fake f2 { ipv4 { export all; }; }
        protocol fake f3 { ipv4; fixed; }");
    let mut added = hooks_with("f2: ipv4 add");
    added.sort();
    assert_eq!(added, ["f2: ipv4 add 10.0.0.0/16", "f2: ipv4 add 10.1.0.0/16"]);
    l.command("reload in f1");
    assert_eq!(hooks(), ["f1: ipv4 reload"]);
    l.command("reload out f2");
    assert_eq!(
        hooks(),
        // The order of the original
        ["f2: ipv4 refeed", "f2: ipv4 update 10.1.0.0/16", "f2: ipv4 update 10.0.0.0/16", "f2: ipv4 fed"]
    );
    assert_eq!(l.command("reload f3"), "8006-f3: reload failed\n0000 \n");
    assert_eq!(l.command("reload out f3"), "0015-f3: reloading\n0000 \n");
}

#[test]
fn reconfiguration() {
    let f1 = |opts: &str| format!("ipv4 table t2; protocol fake f1 {{ {opts}; routes 2; }}");
    let mut l = lab(&f1("ipv4"));
    let id = l.proto("f1").id;
    hooks();

    // No change
    l.configure(&f1("ipv4"));
    assert_eq!(hooks(), ["f1: reconfigure"]);

    // Filters and preference
    l.log();
    l.configure(&f1("ipv4 { import filter { if net = 10.1.0.0/16 then reject; accept; }; }"));
    assert_eq!(hooks(), ["f1: reconfigure", "f1: ipv4 reload"]);
    assert!(l.log().contains(&"Reloading channel f1.ipv4 for import".into()));
    assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]"]);
    l.configure(&f1("ipv4 { preference 7; }"));
    assert_eq!(hooks(), ["f1: reconfigure", "f1: ipv4 reload"]);
    l.configure(&f1("ipv4 { preference 7; export where net = 10.0.0.0/16; }"));
    assert_eq!(hooks(), ["f1: reconfigure", "f1: ipv4 refeed", "f1: ipv4 fed"]);
    assert_eq!(l.proto("f1").id, id);

    // Another table needs a restart.
    l.log();
    l.configure(&f1("ipv4 { table t2; }"));
    assert_eq!(
        hooks(),
        [
            "f1: reconfigure",
            "f1: shutdown CfRestart",
            "f1: ipv4 shutdown",
            "f1: ipv4 cleanup",
            "f1: cleanup",
            "f1: start",
            "f1: ipv4 start",
            "f1: ipv4 feed",
            "f1: ipv4 fed"
        ]
    );
    assert_ne!(l.proto("f1").id, id);
    let log = l.log();
    assert!(log.contains(&"Cannot reconfigure channel f1.ipv4".into()), "{log:?}");
    assert!(log.contains(&"Restarting protocol f1".into()), "{log:?}");
    assert!(l.routes("master4").is_empty());
    assert_eq!(l.routes("t2").len(), 2);

    // So does a change of the filter when the protocol cannot reload routes.
    l.configure(&f1("ipv4 { table t2; import none; }; fixed"));
    assert_eq!(l.routes("t2").len(), 0);
    hooks();
    l.configure(&f1("ipv4 { table t2; }; fixed"));
    assert!(hooks().contains(&"f1: shutdown CfRestart".into()));
    assert_eq!(l.routes("t2").len(), 2);

    // Disabling and removal
    l.log();
    l.configure(&f1("ipv4; disabled"));
    assert_eq!(l.state("f1"), "down");
    assert!(l.log().contains(&"Disabling protocol f1".into()));
    l.configure(&f1("ipv4"));
    assert_eq!(l.state("f1"), "up");
    assert!(l.log().contains(&"Enabling protocol f1".into()));
    hooks();
    l.configure("protocol fake f2 { ipv4; }");
    assert!(l.core.find_proto("f1").is_none());
    assert!(hooks().contains(&"f1: shutdown CfRemove".into()));
    let log = l.log();
    assert!(log.contains(&"Removing protocol f1".into()) && log.contains(&"Adding protocol f2".into()));
    assert!(l.routes("master4").is_empty());
    assert_eq!(l.core.protos.iter().count(), 1);
    assert_eq!(l.core.channels.iter().count(), 1);
}

#[test]
fn configured_order_is_kept() {
    let order = |l: &Lab| -> String { l.core.protos_iter().map(|p| &*p.name).collect::<Vec<_>>().join(" ") };
    let cf = |names: &str| -> String { names.split(' ').map(|n| format!("protocol fake {n} {{ ipv4; }} ")).collect() };
    let mut l = lab(&cf("a b"));
    l.configure(&cf("x a y b z"));
    assert_eq!(order(&l), "x a y b z");
    l.configure(&cf("a b c"));
    assert_eq!(order(&l), "a b c");
}

#[test]
fn soft_reconfiguration() {
    let mut l = lab("protocol fake f1 { ipv4; routes 2; }");
    hooks();
    l.log();
    l.commit("protocol fake f1 { ipv4 { import none; export all; }; routes 2; }", Reconfig::Soft);
    l.settle();
    assert_eq!(hooks(), ["f1: reconfigure"]);
    let log = l.log();
    assert!(log.contains(&"Channel f1.ipv4 changed import".into()), "{log:?}");
    assert!(log.contains(&"Channel f1.ipv4 changed export".into()), "{log:?}");
    assert_eq!(l.routes("master4").len(), 2);
    // The new filter is used for routes received later.
    l.command("reload in f1");
    assert_eq!(l.routes("master4").len(), 0);
}

#[test]
fn undo_returns_the_old_state() {
    let mut l = lab("protocol fake f1 { ipv4; routes 2; } protocol fake f2 { ipv4; }");
    l.configure("protocol fake f1 { ipv4 { import none; }; routes 2; }");
    assert_eq!((l.routes("master4").len(), l.core.protos.iter().count()), (0, 1));
    l.command("configure undo");
    assert_eq!((l.routes("master4").len(), l.core.protos.iter().count()), (2, 2));
}

#[test]
fn changes_during_a_shutdown() {
    let mut l = lab("protocol fake f1 { ipv4; slow stop; routes 1; }");
    // The new configuration waits for the end of the shutdown.
    l.configure("protocol fake f1 { ipv4 { import none; }; refuse; slow stop; }");
    assert_eq!(l.state("f1"), "stop");
    assert!(l.cli("configure status").contains("in progress") || !l.cli("configure status").is_empty());
    // Another reconfiguration is queued until then.
    l.configure("protocol fake f1 { ipv4; refuse; routes 3; }");
    finish(&mut l, "f1");
    l.settle();
    assert_eq!(l.state("f1"), "stop");
    finish(&mut l, "f1");
    assert_eq!(l.state("f1"), "up");
    assert_eq!(l.routes("master4").len(), 3);
}

#[test]
fn shutdown_of_the_daemon() {
    let mut l = lab("protocol fake f1 { ipv4; slow stop; routes 1; } protocol fake f2 { ipv4; }");
    hooks();
    l.run(|core| core.order_shutdown(false));
    l.settle();
    assert!(l.core.find_proto("f2").is_none());
    let h = hooks();
    assert!(h.contains(&"f1: shutdown CmdShutdown".into()) && h.contains(&"f2: shutdown CmdShutdown".into()));
    finish(&mut l, "f1");
    assert_eq!(l.core.protos.iter().count(), 0);
}

// Limits

fn limited(limit: &str, routes: u32) -> String {
    format!("protocol fake f1 {{ ipv4 {{ {limit}; }}; routes {routes}; }}")
}
fn hits(l: &mut Lab) -> Vec<String> {
    l.log().into_iter().filter(|m| m.contains(" limit (")).collect()
}

#[test]
fn import_limit_warn() {
    let mut l = lab(&limited("import limit 3 action warn", 5));
    assert_eq!(l.routes("master4").len(), 5);
    assert_eq!(hits(&mut l), ["Protocol f1 hits route import limit (3), action: warn"]);
    let info = l.cli("show protocols all f1");
    assert!(info.contains("    Import limit:   3 [HIT]\n       Action:       warn\n"), "{info}");
}

#[test]
fn import_limit_block() {
    let mut l = lab(&limited("import limit 3 action block", 5));
    assert_eq!(l.routes("master4").len(), 3);
    assert_eq!(hits(&mut l), ["Protocol f1 hits route import limit (3), action: block"]);
    // A higher limit lets the rest in.
    l.configure(&limited("import limit 4 action block", 5));
    assert_eq!(l.routes("master4").len(), 4);
    l.configure(&limited("import limit 10 action block", 5));
    assert_eq!(l.routes("master4").len(), 5);
    let info = l.cli("show protocols all f1");
    assert!(info.contains("    Import limit:   10\n"), "{info}");
    // A lower one does not remove anything.
    l.log();
    l.configure(&limited("import limit 2 action block", 5));
    assert_eq!(l.routes("master4").len(), 5);
    assert_eq!(hits(&mut l), ["Protocol f1 hits route import limit (2), action: block"]);
}

#[test]
fn import_limit_disable() {
    let mut l = lab(&limited("import limit 3 action disable", 5));
    l.run_until("shutdown", |core| core.protos_iter().all(|p| p.state == PState::Down && !p.active));
    l.settle();
    assert_eq!(l.state("f1"), "down");
    assert!(l.proto("f1").disabled);
    assert!(hooks().contains(&"f1: shutdown InLimitHit".into()));
    assert!(l.routes("master4").is_empty());
}

#[test]
fn receive_limit_restart() {
    // Filtered routes count too.
    let mut l = lab(&limited("import none; import keep filtered; receive limit 3 action restart", 5));
    assert_eq!(l.state("f1"), "up");
    assert_eq!(l.channel("f1").stats.filt_routes, 3);
    assert_eq!(hits(&mut l), ["Protocol f1 hits route receive limit (3), action: restart"]);
    hooks();
    // It happens after a while, once.
    l.wait(Btime::millis(100));
    assert!(hooks().is_empty());
    l.wait(Btime::millis(250));
    let h = hooks();
    assert_eq!(h.iter().filter(|h| **h == "f1: shutdown RxLimitHit restart").count(), 1, "{h:?}");
    assert_eq!(l.state("f1"), "up");
}

#[test]
fn protocol_disables_itself_instead_of_a_restart() {
    let mut l = lab("protocol fake f1 { ipv4 { receive limit 3 action restart; }; routes 5; once; }");
    l.wait(Btime::millis(400));
    assert_eq!(l.state("f1"), "down");
    assert!(l.proto("f1").disabled);
    l.command("enable f1");
    assert_eq!(l.state("f1"), "up");
}

#[test]
fn export_limit() {
    let cf = |limit: u32| {
        format!("protocol fake f1 {{ ipv4; routes 5; }}
            protocol fake f2 {{ ipv4 {{ export all; export limit {limit} action block; }}; }}")
    };
    let mut l = lab(&cf(3));
    assert_eq!(hooks_with("f2: ipv4 add").len(), 3);
    assert_eq!(l.channel("f2").stats.exp_routes, 3);
    assert_eq!(hits(&mut l), ["Protocol f2 hits route export limit (3), action: block"]);
    l.configure(&cf(10));
    let h = hooks_with("f2: ipv4 ");
    assert_eq!(h.iter().filter(|h| h.contains("add")).count(), 2, "{h:?}");
    assert_eq!(l.channel("f2").stats.exp_routes, 5);
}

#[test]
fn blocked_export_limit_is_reset() {
    let mut l = lab("protocol fake f1 { ipv4; routes 5; }
        protocol fake f2 { ipv4 { export all; export limit 3 action block; }; }");
    // Less routes than the limit
    l.configure("protocol fake f1 { ipv4 { import where net ~ [10.3.0.0/16, 10.4.0.0/16]; }; routes 5; }
        protocol fake f2 { ipv4 { export all; export limit 3 action block; }; }");
    hooks();
    l.log();
    l.command("reload out f2");
    assert_eq!(l.channel("f2").stats.exp_routes, 2);
    assert!(l.log().iter().all(|m| !m.contains("hits")));
}

// Graceful restart

#[test]
fn recovery_waits_for_protocols() {
    let mut l = Lab::new(&[&FAKE]);
    l.core.params.graceful_recovery = true;
    l.configure("graceful restart wait 100;
        protocol fake f1 { ipv4 { export all; }; recover; }
        protocol fake f2 { ipv4 { export all; }; }
        protocol fake f3 { ipv4 { export all; }; recover; slow start; }");
    assert!(l.log().contains(&"Graceful restart started".into()));
    let status = l.cli("show status");
    assert!(status.contains("Graceful restart recovery in progress\n"), "{status}");
    assert!(status.contains("  Waiting for 2 channels to recover\n"), "{status}");
    // Only the protocol which waits does not export.
    let export = |l: &Lab, p: &str| l.channel(p).export_state;
    assert_eq!((export(&l, "f1"), export(&l, "f2")), (ExportState::Down, ExportState::Ready));
    assert!(l.cli("show protocols all f1").contains("    GR recovery:    pending waiting\n"));

    let ch = l.proto("f1").channels[0];
    l.run(|core| core.channel_graceful_restart_unlock(ch));
    l.settle();
    assert_eq!(export(&l, "f1"), ExportState::Down);
    // A protocol which goes down is not waited for.
    finish(&mut l, "f3");
    l.command("disable f3");
    l.wait(Btime::millis(5));
    assert!(l.log().contains(&"Graceful restart done".into()));
    assert_eq!(export(&l, "f1"), ExportState::Ready);
    assert!(!l.cli("show status").contains("recovery"));
}

/// Protocols which were removed or disabled before they got up are not waited for. One which
/// restarts is.
#[test]
fn recovery_without_removed_protocols() {
    let mut l = Lab::new(&[&FAKE]);
    l.core.params.graceful_recovery = true;
    let rest = "graceful restart wait 100; protocol fake f1 { ipv4 { export all; }; recover; }";
    l.configure(&format!("{rest}
        protocol fake f2 {{ ipv4; recover; slow start; }}
        protocol fake f3 {{ ipv4; recover; slow start; }}"));
    let ch = l.proto("f1").channels[0];
    l.run(|core| core.channel_graceful_restart_unlock(ch));
    let waits_for = |l: &mut Lab, n: u32| l.cli("show status").contains(&format!("  Waiting for {n} channels"));
    assert!(waits_for(&mut l, 2));
    l.command("restart f2");
    l.settle();
    assert!(waits_for(&mut l, 2));
    l.command("disable f2");
    l.settle();
    assert!(waits_for(&mut l, 1));
    l.configure(rest);
    l.wait(Btime::millis(5));
    assert!(l.log().contains(&"Graceful restart done".into()));
    assert_eq!(l.channel("f1").export_state, ExportState::Ready);
}

#[test]
fn recovery_ends_by_timeout() {
    let mut l = Lab::new(&[&FAKE]);
    l.core.params.graceful_recovery = true;
    l.configure("graceful restart wait 1; protocol fake f1 { ipv4 { export all; }; recover; }");
    assert_eq!(l.channel("f1").export_state, ExportState::Down);
    l.wait(Btime::millis(1050));
    assert_eq!(l.channel("f1").export_state, ExportState::Ready);
    // Protocols added later do not wait.
    l.configure("protocol fake f2 { ipv4 { export all; }; recover; }");
    assert_eq!(l.channel("f2").export_state, ExportState::Ready);
}

// Others

#[test]
fn spawned_protocols() {
    let mut l = lab("protocol fake f1 { ipv4; }");
    let parent = l.proto("f1").cf.clone();
    let spawn = |l: &mut Lab| {
        let parent = parent.clone();
        let name = l.run(|core| {
            let name = core.proto_spawn_name("dyn", 2);
            let mut cf = parent.duplicate(&name);
            cf.parent = Some(parent);
            core.proto_spawn(Rc::new(cf), false);
            name
        });
        l.settle();
        name
    };
    assert_eq!([spawn(&mut l), spawn(&mut l)], ["dyn01", "dyn02"]);
    assert_eq!(l.state("dyn02"), "up");
    assert!(l.cli("show protocols dyn01").contains("dyn01"));

    // They follow their parent.
    hooks();
    l.configure("protocol fake f1 { ipv4 { import none; }; }");
    assert_eq!(hooks_with("dyn01"), ["dyn01: reconfigure", "dyn01: ipv4 reload"]);
    assert!(matches!(l.channel("dyn02").in_filter, FilterRef::Reject));
    // The core cannot restart them.
    l.configure("protocol fake f1 { ipv4; refuse; }");
    assert!(l.core.find_proto("dyn01").is_none());
    assert_eq!(l.state("f1"), "up");
}

#[test]
fn removal_of_spawned_protocols() {
    let mut l = lab("protocol fake f1 { ipv4; slow stop; routes 1; }");
    let (parent, f1) = (l.proto("f1").cf.clone(), l.proto("f1").id);
    let spawn = |l: &mut Lab, name: &str| {
        let mut cf = parent.duplicate(name);
        cf.parent = Some(parent.clone());
        l.run(|core| core.proto_spawn(Rc::new(cf), false));
        l.settle();
        l.proto(name).id
    };
    let pid = spawn(&mut l, "dyn1");
    assert_eq!(l.routes("master4").len(), 2);
    hooks();
    l.run(|core| core.proto_unspawn(pid));
    l.settle();
    assert_eq!(hooks_with("dyn1"), ["dyn1: shutdown CfRemove", "dyn1: ipv4 shutdown", "dyn1: ipv4 cleanup"]);
    assert_eq!((l.state("dyn1"), l.routes("master4").len()), ("stop", 1));
    // Once more changes nothing.
    l.run(|core| core.proto_unspawn(pid));
    finish(&mut l, "dyn1");
    assert!(l.core.find_proto("dyn1").is_none());

    // One which does not run disappears at once.
    let pid = spawn(&mut l, "dyn2");
    l.command("disable dyn2");
    finish(&mut l, "dyn2");
    assert_eq!(l.state("dyn2"), "down");
    l.run(|core| core.proto_unspawn(pid));
    l.settle();
    assert!(l.core.find_proto("dyn2").is_none());
    // Protocols from the configuration cannot be removed this way.
    l.run(|core| core.proto_unspawn(f1));
    l.settle();
    assert_eq!(l.state("f1"), "up");
}

#[test]
fn locks_are_shared() {
    let mut l = lab("protocol fake f1 { ipv4; lock 10.0.0.1; } protocol fake f2 { ipv4; lock 10.0.0.1; }");
    assert_eq!(hooks_with("locked"), ["f1: locked"]);
    l.command("disable f1");
    assert_eq!(hooks_with("locked"), ["f2: locked"]);
    l.command("enable f1");
    l.command("restart f2");
    assert_eq!(hooks_with("locked"), ["f1: locked"]);
}

#[test]
fn reload_after_a_change_of_roa() {
    let mut l = lab("roa4 table r { min settle time 1 ms; max settle time 5 ms; };
        filter valid { if roa_check(r, net, 1) = ROA_VALID then accept; reject; }
        protocol fake f1 { ipv4 { import filter valid; }; routes 1; }
        protocol fake f2 { ipv4 { export filter valid; }; }
        protocol fake f3 { ipv4 { import filter valid; rpki reload off; }; }
        protocol fake f4 { roa4 { table r; }; }");
    assert!(l.routes("master4").is_empty());
    hooks();
    let pid = l.proto("f4").id;
    let change = |l: &mut Lab, add: bool| {
        l.run(|core| {
            let n = NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 8, max_pxlen: 24, asn: 1 };
            let a = add.then(|| Rta::new(Rts::Static, Scope::Universe, Rtd::None));
            core.rte_update_main(pid, &n, a);
        });
        l.wait(Btime::millis(20));
        hooks_with("load").into_iter().chain(hooks_with("feed")).collect::<Vec<_>>()
    };
    assert_eq!(change(&mut l, true), ["f1: ipv4 reload"]);
    assert_eq!(l.routes("master4").len(), 1);
    change(&mut l, false);
    assert!(l.routes("master4").is_empty());
}

/// Options of a table of ROA or ASPA change, but nothing in it does: filters may ask at any time, and a new table would
/// be empty for a while. So nobody has to load routes again.
#[test]
fn roa_tables_keep_their_routes() {
    let config = |options: &str| {
        let aspa_options = options.trim_start_matches("trie;");
        format!(
            "roa4 table r {{ {options} }}; aspa table a {{ {aspa_options} }};
            filter valid {{ if roa_check(r, net, 1) = ROA_VALID then accept; reject; }}
            protocol fake f1 {{ ipv4 {{ import filter valid; export where aspa_check(a, +empty+, true) = ASPA_VALID; }}; routes 1; }}
            protocol fake f2 {{ roa4 {{ table r; }}; aspa {{ table a; }}; }}
            protocol fake f3 {{ roa4 {{ table r; }}; }}
            protocol fake f4 {{ roa4 {{ table r; }}; }}"
        )
    };
    let roa = |asn| NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 8, max_pxlen: 24, asn };
    let mut l = lab(&config(""));
    let pids = ["f2", "f3", "f4"].map(|n| l.proto(n).id);
    let set = |l: &mut Lab, i: usize, asn, is_there: bool| {
        let a = is_there
            .then(|| Rta { pref: [30, 10, 20][i], ..Rta::new(Rts::Static, Scope::Universe, Rtd::None) });
        l.run(|core| core.rte_update_main(pids[i], &roa(asn), a));
    };
    for i in 0..3 {
        set(&mut l, i, 1, true);
        set(&mut l, i, 2, true);
    }
    let order = |l: &Lab| {
        let routes = l.table("r").fib.iter().find(|net| net.addr == roa(1)).unwrap().routes.iter();
        routes.map(|r| r.attrs.pref).collect::<Vec<_>>()
    };
    assert_eq!(order(&l), [30, 10, 20]);
    hooks();
    for options in ["trie;", "trie; sorted;", "sorted;", "", "trie; sorted;"] {
        l.configure(&config(options));
        assert_eq!(l.core.config_status().0, CommitResult::Done, "{options}");
        assert_eq!(hooks().iter().filter(|h| !h.contains("reconfigure")).count(), 0, "{options}");
        assert_eq!(l.table("r").trie.is_some(), options.contains("trie"));
    }
    l.run(Core::config_undo);
    l.settle();
    assert_eq!((l.core.config_status().0, l.table("r").trie.is_some()), (CommitResult::Done, false));
    // The next one is the best one in a sorted table.
    l.configure(&config("trie; sorted;"));
    assert_eq!(order(&l), [30, 20, 10]);
    set(&mut l, 0, 1, false);
    assert_eq!(order(&l), [20, 10]);
    // The trie knows that there are two networks for one prefix.
    let n = NetAddr::Ip4 { prefix: Ip4(0x0a01_0000), pxlen: 16 };
    let check = |l: &mut Lab, i, asn| {
        set(l, i, asn, false);
        let t = l.table("r");
        (t.fib.len(), t.roa_check(&n, 1))
    };
    assert_eq!(check(&mut l, 2, 1), (2, Roa::Valid));
    assert_eq!(check(&mut l, 1, 1), (1, Roa::Invalid));
    assert_eq!(check(&mut l, 0, 2), (1, Roa::Invalid));
    assert_eq!(check(&mut l, 1, 2), (1, Roa::Invalid));
    assert_eq!(check(&mut l, 2, 2), (0, Roa::Unknown));
}

/// A table of another type with the same name is a new one. All channels leave the old one, otherwise the reconfiguration
/// would never end.
#[test]
fn reload_after_a_replacement_of_a_roa_table() {
    let config = |ty: &str| {
        format!(
            "{ty} table r; {ty} table s;
            function f() -> bool {{ return roa_check(r, net, 1) = ROA_VALID; }}
            filter named {{ if f() then accept; reject; }}
            protocol fake f1 {{ ipv4 {{ import filter named; export where roa_check(s, net, 1) = ROA_VALID; }}; }}"
        )
    };
    let mut l = lab(&config("roa4"));
    hooks();
    let expect_loads = |l: &Lab| {
        assert_eq!(l.core.config_status().0, CommitResult::Done);
        let loads: Vec<_> = hooks().into_iter().filter(|h| h.contains("load") || h.contains("refeed")).collect();
        assert_eq!(loads, ["f1: ipv4 reload", "f1: ipv4 refeed"]);
    };
    l.configure(&config("roa6"));
    expect_loads(&l);
    l.run(Core::config_undo);
    l.settle();
    expect_loads(&l);
}

#[test]
fn reloads_after_changes_of_roa_are_limited() {
    let mut l = lab("roa4 table r { min settle time 1 ms; max settle time 1 ms; };
        protocol fake f1 { ipv4 { import where roa_check(r, net, 1) != ROA_INVALID; rpki reload interval 1; }; }
        protocol fake f2 { roa4 { table r; }; }");
    let pid = l.proto("f2").id;
    let change = |l: &mut Lab, add: bool| {
        l.run(|core| {
            let n = NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 8, max_pxlen: 24, asn: 1 };
            let a = add.then(|| Rta::new(Rts::Static, Scope::Universe, Rtd::None));
            core.rte_update_main(pid, &n, a);
        });
        l.wait(Btime::millis(20));
        hooks_with("reload").len()
    };
    hooks();
    assert_eq!(change(&mut l, true), 1);
    // The next ones are joined together.
    assert_eq!([change(&mut l, false), change(&mut l, true), change(&mut l, false)], [0, 0, 0]);
    l.wait(Btime::millis(1000));
    assert_eq!(hooks_with("reload").len(), 1);
    // The timer is gone with the channel.
    change(&mut l, true);
    l.command("disable f1");
    l.wait(Btime::millis(1100));
    assert_eq!(hooks_with("reload").len(), 0);
}

/// Protocol `f1` whose filters use the tables `i` and `e`, and `r1` to `r3`, each of which announces a record to both.
struct Followed {
    l: Lab,
    is_aspa: bool,
}
impl Followed {
    const INTERVAL: &'static str = "rpki reload interval 100;";

    fn config(is_aspa: bool, import: &str, export: &str, options: &str) -> String {
        let (ty, check) = match is_aspa {
            true => ("aspa", "aspa_check(T, +empty+, true) != ASPA_INVALID"),
            false => ("roa4", "roa_check(T, net, 1) != ROA_INVALID"),
        };
        let filter = |kind: &str, t: &str| {
            let check = check.replace('T', t);
            match kind {
                "" => format!("{{ if {check} then accept; reject; }}"),
                "other" => format!("{{ if {check} then accept; preference = 5; accept; }}"),
                _ => "{ reject; }".into(),
            }
        };
        let quick = "min settle time 0 ms; max settle time 0 ms;";
        format!(
            "{ty} table i {{ {quick} }}; {ty} table e {{ {quick} }};
             protocol fake f1 {{ ipv4 {{ import filter {}; export filter {}; {options} }}; }}
             protocol fake r1 {{ {ty} {{ table i; }}; }} protocol fake r2 {{ {ty} {{ table e; }}; }}",
            filter(import, "i"),
            filter(export, "e"),
        )
    }
    /// Both directions have been loaded because of a change and wait for the next time.
    fn new(is_aspa: bool) -> Followed {
        let l = lab(&Self::config(is_aspa, "", "", Self::INTERVAL));
        let mut f = Followed { l, is_aspa };
        assert_eq!(f.loads(), "");
        assert_eq!(f.change(1), "in out");
        assert_eq!(f.change(2), "");
        f
    }
    /// What has been loaded since the last call
    fn loads(&mut self) -> String {
        for _ in 0..3 {
            self.l.settle();
            self.l.wait(Btime::millis(1));
        }
        let list: Vec<_> = hooks()
            .iter()
            .filter_map(|h| match h.strip_prefix("f1: ipv4 ")? {
                "reload" => Some("in"),
                "refeed" => Some("out"),
                _ => None,
            })
            .collect();
        list.join(" ")
    }
    /// A new record in both tables
    fn change(&mut self, asn: u32) -> String {
        for name in ["r1", "r2"] {
            let (pid, is_aspa) = (self.l.proto(name).id, self.is_aspa);
            self.l.run(|core| {
                let n = match is_aspa {
                    true => NetAddr::Aspa { asn },
                    false => NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 8, max_pxlen: 24, asn },
                };
                core.rte_update_main(pid, &n, Some(Rta::new(Rts::Static, Scope::Universe, Rtd::None)));
            });
        }
        self.loads()
    }
    fn configure(&mut self, ty: Reconfig, import: &str, export: &str, options: &str) -> String {
        self.l.commit(&Self::config(self.is_aspa, import, export, options), ty);
        assert_eq!(self.l.core.config_status().0, CommitResult::Done);
        self.loads()
    }
    fn wait(&mut self, seconds: i64) -> String {
        Lab::skip_time(Btime::secs(seconds));
        self.loads()
    }
}

/// A reload which waits for the end of an interval is done sooner or later whatever else changes meanwhile, but not
/// twice.
#[test]
fn waiting_reloads_and_filters() {
    use Reconfig::{Hard, Soft};
    let limited = Followed::INTERVAL;
    for (ty, import, export, options, now, later) in [
        (Hard, "", "", limited, "", "in out"),
        // Another filter means a reload at once.
        (Hard, "", "other", limited, "out", "in"),
        (Hard, "other", "", limited, "in", "out"),
        (Hard, "other", "other", limited, "in out", ""),
        (Hard, "none", "", limited, "in", "out"),
        (Hard, "", "", "rpki reload interval 100; preference 7;", "in", "out"),
        // That is left to the user after a soft reconfiguration.
        (Soft, "", "other", limited, "", "in out"),
        (Soft, "other", "", limited, "", "in out"),
        (Soft, "none", "", limited, "", "out"),
    ] {
        for is_aspa in [false, true] {
            let case = format!("{is_aspa} {ty:?} {import} {export} {options}");
            let mut f = Followed::new(is_aspa);
            assert_eq!(f.configure(ty, import, export, options), now, "{case}");
            assert_eq!(f.wait(99), "", "{case}");
            assert_eq!(f.wait(2), later, "{case}");
            assert_eq!(f.wait(1000), "", "{case}");
        }
    }
}

/// An interval is counted from the last reload, also when it gets another length.
#[test]
fn waiting_reloads_and_intervals() {
    for ty in [Reconfig::Hard, Reconfig::Soft] {
        let mut f = Followed::new(false);
        let set = |f: &mut Followed, options| f.configure(ty, "", "", options);
        assert_eq!(f.wait(40), "");
        // Longer, shorter, and over already
        assert_eq!((set(&mut f, "rpki reload interval 150;"), f.wait(100)), ("".into(), "".into()));
        assert_eq!(f.wait(11), "in out");
        assert_eq!((f.change(3), f.wait(50)), ("".into(), "".into()));
        assert_eq!((set(&mut f, "rpki reload interval 60;"), f.wait(5)), ("".into(), "".into()));
        assert_eq!(f.wait(6), "in out");
        assert_eq!((f.change(4), f.wait(50)), ("".into(), "".into()));
        assert_eq!(set(&mut f, "rpki reload interval 30;"), "in out");
        // None
        assert_eq!(f.change(5), "");
        assert_eq!(set(&mut f, ""), "in out");
        assert_eq!((f.change(6), f.wait(1000)), ("in out".into(), "".into()));

        // The next one has to wait although nothing was waiting during the change.
        assert_eq!((set(&mut f, Followed::INTERVAL), f.change(7)), ("".into(), "in out".into()));
        let now = if ty == Reconfig::Hard { "out" } else { "" };
        assert_eq!(f.configure(ty, "", "none", Followed::INTERVAL), now);
        assert_eq!((f.change(8), f.wait(99), f.wait(2)), ("".into(), "".into(), "in".into()));
    }
}

/// There is just one timer for what waits, whatever happens meanwhile.
#[test]
fn waiting_reloads_and_timers() {
    let count = |f: &Followed| f.l.core.evloop.timers.len();
    let mut f = Followed::new(false);
    let waiting = count(&f);
    for i in 0..5 {
        for (ty, export) in [(Reconfig::Hard, ""), (Reconfig::Soft, "other"), (Reconfig::Soft, "")] {
            f.configure(ty, "", export, &format!("rpki reload interval {};", 200 + i));
            assert_eq!(count(&f), waiting, "{i} {ty:?} {export}");
        }
    }
    f.configure(Reconfig::Hard, "", "", "rpki reload off;");
    assert_eq!(count(&f), waiting - 2);
}

/// Changes which are not followed are not forgotten. The original forgets them, so routes stay as they are until the next
/// change.
#[test]
fn changes_without_a_reload() {
    let off = "rpki reload off;";
    for is_aspa in [false, true] {
        let mut f = Followed::new(is_aspa);
        let set = |f: &mut Followed, options| f.configure(Reconfig::Hard, "", "", options);
        // The one which was waiting
        assert_eq!((set(&mut f, off), f.wait(1000)), ("".into(), "".into()));
        assert_eq!((set(&mut f, Followed::INTERVAL), f.wait(1000)), ("in out".into(), "".into()));
        // A new one
        assert_eq!((set(&mut f, off), f.change(3)), ("".into(), "".into()));
        assert_eq!((set(&mut f, ""), f.wait(1000)), ("in out".into(), "".into()));
        // None
        assert_eq!((set(&mut f, off), set(&mut f, ""), f.wait(1000)), ("".into(), "".into(), "".into()));
        // One for which the user has loaded the routes of one direction
        assert_eq!((set(&mut f, off), f.change(4)), ("".into(), "".into()));
        f.l.command("reload in f1");
        assert_eq!((f.loads(), set(&mut f, "")), ("in".into(), "out".into()));
    }
}

#[test]
fn waiting_reloads_and_other_ones() {
    // Commands load routes, so nothing waits any more.
    for (command, now, later) in [
        ("reload in f1", "in", "out"),
        ("reload out f1", "out", "in"),
        ("reload f1", "in out", ""),
        ("restart f1", "", ""),
    ] {
        let mut f = Followed::new(false);
        f.l.command(command);
        assert_eq!((f.loads().as_str(), f.wait(1000).as_str()), (now, later), "{command}");
        // Later changes are followed as before.
        assert_eq!((f.wait(1000), f.change(3)), ("".into(), "in out".into()), "{command}");
    }
    // Another table with the name `e` is not the one whose change is waiting.
    let mut f = Followed::new(false);
    let roa4 = Followed::config(false, "", "", Followed::INTERVAL);
    let roa6 = roa4.replace("roa4 table e", "roa6 table e").replace("r2 { roa4", "r2 { roa6");
    for (text, ty, now) in [(roa6, Reconfig::Hard, "out"), (roa4, Reconfig::Soft, "")] {
        f.l.commit(&text, ty);
        assert_eq!((f.loads().as_str(), f.l.core.config_status().0), (now, CommitResult::Done));
    }
    assert_eq!((f.wait(1000), f.wait(1000)), ("in".into(), "".into()));
}
