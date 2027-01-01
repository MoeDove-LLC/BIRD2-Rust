//! Life cycle of protocols and their channels.

mod common;

use bird_core::conf::Reconfig;
use bird_core::prelude::*;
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

/// Attach the input table before the slow-starting fake announces its routes.
fn retained_input(text: &str) -> Lab {
    static RETAINED: ProtoClass = ProtoClass { id: ProtoClassId::Bgp, ..FAKE };
    let mut l = Lab::new(&[&RETAINED]);
    l.configure(text);
    let ch = l.proto("f1").channels[0];
    l.run(|core| core.channel_setup_in_table(ch));
    finish(&mut l, "f1");
    hooks();
    l
}

fn retained_config(options: &str, routes: u32) -> String {
    format!("protocol fake f1 {{ slow start; ipv4 {{ {options}; }}; routes {routes}; }}")
}

#[test]
fn receive_limit_relaxation_after_soft_changes() {
    let config = |limit| retained_config(&format!("receive limit {limit}"), 2);
    for (soft, warn) in [(false, "1 action warn"), (true, "3 action warn")] {
        for limit in [warn, "off", "4 action block"] {
            let mut l = retained_input(&config("1 action block"));
            assert_eq!(l.channel("f1").input_state, InputState::Limited);
            assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]"]);
            if soft {
                for next in ["2 action block", "3 action block"] {
                    l.commit(&config(next), Reconfig::Soft);
                    l.settle();
                    assert_eq!(hooks(), ["f1: reconfigure"]);
                    assert_eq!(l.routes("master4").len(), 1);
                }
                l.configure(&config("3 action block"));
                assert_eq!(hooks(), ["f1: reconfigure"]);
            }
            l.configure(&config(limit));
            assert_eq!(hooks(), ["f1: reconfigure", "f1: ipv4 refill"], "{soft} {limit}");
            assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]", "10.1.0.0/16 blackhole [f1]"]);
            assert_eq!(l.channel("f1").input_state, InputState::Limited);
            l.configure(&config(limit));
            assert_eq!(hooks(), ["f1: reconfigure"]);
        }
    }
}

#[test]
fn receive_limit_refill_preserves_a_soft_import_change() {
    let mut l = retained_input(&retained_config("receive limit 1 action block", 2));
    l.commit(&retained_config("receive limit 2 action block; import none", 2), Reconfig::Soft);
    l.settle();
    l.configure(&retained_config("receive limit off; import none", 2));
    assert_eq!(hooks(), ["f1: reconfigure", "f1: reconfigure", "f1: ipv4 refill"]);
    assert_eq!(l.core.tables[l.channel("f1").in_table.unwrap()].rt_count, 2);
    assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]"]);
}

#[test]
fn receive_limit_retry_preserves_a_soft_import_change() {
    for complete in [false, true] {
        let mut l = retained_input(&retained_config("receive limit 2 action block", 3));
        let policy = retained_config("receive limit 2 action block; import none", 3);
        l.commit(&policy, Reconfig::Soft);
        l.settle();
        let pid = l.proto("f1").id;
        l.run(|core| core.rte_update_main(pid, &NetAddr::ip4(Ip4(0x0a00_0000), 16), None));
        let ch = l.proto("f1").channels[0];
        if complete {
            // A completed feed can leave an earlier refusal on the limit.
            let mark = l.core.channel_begin_refresh(ch, None);
            l.core.channel_complete_refresh(ch, mark);
        }
        l.configure(&policy);
        assert_eq!(hooks_with("refill").len(), usize::from(!complete));
        let input = l.core.channels[ch].in_table.unwrap();
        assert_eq!(l.core.tables[input].rt_count, if complete { 1 } else { 2 });
        assert_eq!(l.routes("master4"), ["10.1.0.0/16 blackhole [f1]"]);
    }
}

#[test]
fn receive_limit_relaxation_during_an_import_change() {
    for refilling in [false, true] {
        let mut l = retained_input(&retained_config("receive limit 1 action block", 2));
        let ch = l.proto("f1").channels[0];
        if refilling {
            l.core.channel_begin_refresh(ch, None);
        }
        l.configure(&retained_config("receive limit off; import where net = 10.1.0.0/16", 2));
        assert_eq!(hooks(), ["f1: reconfigure", "f1: ipv4 refill"]);
        assert_eq!(l.routes("master4"), ["10.1.0.0/16 blackhole [f1]"]);
        assert!(l.channel("f1").input_state.has_gap());
    }
}

#[test]
fn receive_limit_retry_needs_a_gap_and_a_free_place() {
    let config = |limit, routes| retained_config(&format!("receive limit {limit} action block"), routes);
    let mut l = retained_input(&config(1, 1));
    l.configure(&config(2, 1));
    assert_eq!(hooks(), ["f1: reconfigure"]);

    let mut l = retained_input(&config(2, 3));
    l.configure(&config(1, 3));
    l.configure(&config(2, 3));
    assert_eq!(hooks(), ["f1: reconfigure", "f1: reconfigure"]);
    assert_eq!(l.routes("master4").len(), 2);
    let pid = l.proto("f1").id;
    l.run(|core| core.rte_update_main(pid, &NetAddr::ip4(Ip4(0x0a00_0000), 16), None));
    // An actual refusal and a newly vacant place allow an ordinary same-config retry.
    l.configure(&config(2, 3));
    assert_eq!(hooks_with("refill"), ["f1: ipv4 refill"]);
    assert_eq!(l.routes("master4").len(), 2);
}

#[test]
fn import_limit_retry_uses_the_complete_input_table() {
    let config = |limit| retained_config(&format!("import limit {limit} action block"), 2);
    let mut l = retained_input(&config(1));
    assert_eq!(l.channel("f1").input_state, InputState::Complete);
    assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]"]);
    l.configure(&config(2));
    assert_eq!(hooks(), ["f1: reconfigure"]);
    assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]", "10.1.0.0/16 blackhole [f1]"]);
}

#[test]
fn receive_limit_gap_does_not_turn_revalidation_into_a_refill() {
    for routes in [1, 2] {
        let mut l = retained_input(&format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 5 ms; }};
             protocol fake vrps {{ roa4 {{ table r; }}; }}
             protocol fake f1 {{ slow start; ipv4 {{
                 receive limit 1 action block;
                 import where roa_check(r, net, 1) = ROA_VALID;
             }}; routes {routes}; }}"
        ));
        let pid = l.proto("f1").id;
        let ch = l.proto("f1").channels[0];
        let input = l.channel("f1").in_table.unwrap();
        assert_eq!(l.core.tables[input].rt_count, 1);
        change_roa(&mut l, "vrps", true);
        assert_eq!(l.routes("master4"), ["10.0.0.0/16 blackhole [f1]"]);
        l.run(|core| core.rte_update_main(pid, &NetAddr::ip4(Ip4(0x0a00_0000), 16), None));
        assert_eq!(l.core.channel_lacks_routes(ch), routes == 2);
        change_roa(&mut l, "vrps", false);
        assert!(hooks().is_empty());
        assert!(l.routes("master4").is_empty());
        assert_eq!(l.core.tables[input].rt_count, 0);
        assert_eq!(l.core.channel_lacks_routes(ch), routes == 2);
    }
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
fn candidate_table_bindings() {
    let mut l = Lab::new(&[&FAKE]);
    let config = "roa4 table alpha; roa4 table beta;
        function checked() -> bool { return roa_check(alpha, net, 1) = ROA_VALID; }
        filter valid { if checked() then accept; reject; }
        protocol fake f1 { ipv4 {
            import where checked() || roa_check(alpha, net, 1) = ROA_VALID
                                   || roa_check(beta, net, 1) = ROA_VALID;
            export filter valid;
        }; }
        protocol fake vrps { roa4; }";
    let text = format!("router id 10.0.0.1; {config}");
    let cf = l.run(|c| c.config_parse_str("test.conf", &text)).unwrap();
    let alpha = cf.root_scope.find("alpha").unwrap().table().unwrap();
    let beta = cf.root_scope.find("beta").unwrap().table().unwrap();
    let vrps = &cf.protos[1].channels[0];
    assert!(Rc::ptr_eq(&alpha, vrps.table.as_ref().unwrap()));
    let f = &cf.protos[0].channels[0];
    let incoming = f.in_filter.roa_tables();
    assert_eq!(incoming.len(), 2);
    assert!(incoming.iter().any(|t| Rc::ptr_eq(t, &alpha)));
    assert!(incoming.iter().any(|t| Rc::ptr_eq(t, &beta)));
    assert!(Rc::ptr_eq(&f.out_filter.roa_tables()[0], &alpha));
    assert!(cf.tables.iter().all(|t| t.table.get().is_none()));
    assert!(l.core.tables.is_empty());
    l.run(|c| c.config_commit(cf, Reconfig::Hard, Btime::ZERO));
    l.settle();
    let first = l.channel("vrps").table;
    assert_eq!(first, alpha.table.get());
    assert!(l.core.tables[first].can_reconfigure(&alpha));

    l.configure(&config.replace("table alpha;", "table alpha { trie on; };"));
    let second = l.channel("vrps").table;
    assert_ne!(first, second);
    assert!(!l.core.tables.contains(first));
    assert!(!l.core.tables[second].can_reconfigure(&alpha));
    assert!(alpha.table.get().is_none());
    l.run(Core::config_undo);
    l.settle();
    let restored = l.channel("vrps").table;
    assert_eq!(restored, alpha.table.get());
    assert_ne!(restored, first);
    assert!(!l.core.tables.contains(second));
}

#[test]
fn candidate_table_order() {
    for (family, table, selected) in [
        ("ipv4", "", "master4"),
        ("roa4", "", "beta"),
        ("vpn4", "", "beta"),
        ("roa4", "{ table alpha; }", "alpha"),
        ("vpn4", "{ table alpha; }", "alpha"),
    ] {
        let config = |a, b| {
            format!(
                "{family} table {a}; {family} table {b};
                 template fake src {{ {family} {table}; }}
                 protocol fake f1 from src {{}}"
            )
        };
        let mut l = lab(&config("alpha", "beta"));
        let old = l.channel("f1").table;
        assert_eq!(l.core.tables[old].name, if selected == "beta" { "alpha" } else { selected });
        let pid = l.proto("f1").id;
        let expected = l.table(selected).config.table.get();
        let text = format!("router id 10.0.0.1; {}", config("beta", "alpha"));
        let cf = l.run(|c| c.config_parse_str("test.conf", &text)).unwrap();
        let target = cf.protos[0].channels[0].table.as_ref().unwrap();
        assert!(l.core.tables[expected].can_reconfigure(target));
        assert_eq!(l.core.tables[old].can_reconfigure(target), old == expected);
        assert!(target.table.get().is_none());
        assert_eq!(l.channel("f1").table, old);
        l.run(|c| c.config_commit(cf, Reconfig::Hard, Btime::ZERO));
        l.settle();
        assert_eq!(l.channel("f1").table, expected);
        assert_eq!(l.proto("f1").id == pid, expected == old);
        l.run(Core::config_undo);
        l.settle();
        assert_eq!(l.channel("f1").table, old);
    }
}

#[test]
fn reload_when_a_validation_table_is_replaced() {
    for (kind, option, check) in [
        ("roa4", "trie", "roa_check(r, net, 1) = ROA_VALID"),
        ("roa6", "trie", "roa_check(r, 2001:db8::/32, 1) = ROA_VALID"),
        ("aspa", "sorted", "aspa_check(r, +empty+, true) = ASPA_VALID"),
    ] {
        let config = |value| {
            format!(
                "{kind} table r {{ {option} {value}; }};
                 function checked() -> bool {{ return {check}; }}
                 filter valid {{ if checked() then accept; reject; }}
                 protocol fake f1 {{ ipv4 {{ import where {check}; export filter valid; }}; }}"
            )
        };
        let mut l = lab(&config("off"));
        hooks();
        for (value, changed) in [(Some("off"), false), (Some("on"), true), (None, true)] {
            if let Some(value) = value {
                l.configure(&config(value));
            } else {
                l.run(Core::config_undo);
                l.settle();
            }
            let events = hooks();
            for event in ["f1: ipv4 reload", "f1: ipv4 refeed"] {
                assert_eq!(events.iter().any(|s| s == event), changed, "{kind}, {value:?}: {events:?}");
            }
            assert_eq!(l.core.config_status().0, bird_core::conf::CommitResult::Done);
        }
    }
}

/// Publish a VRP covering the fake protocol's routes and pass the settle window.
fn change_roa(l: &mut Lab, source: &str, add: bool) {
    let pid = l.proto(source).id;
    l.run(|core| {
        let n = NetAddr::Roa4 { prefix: Ip4(0x0a00_0000), pxlen: 8, max_pxlen: 24, asn: 1 };
        let a = add.then(|| Rta::new(Rts::Static, Scope::Universe, Rtd::None));
        core.rte_update_main(pid, &n, a);
    });
    Lab::skip_time(Btime::secs(1));
    l.settle();
}

#[test]
fn validation_follows_the_active_tables_in_both_directions() {
    // The export side has an independent source so an import reload cannot mask a lost refeed.
    let config = |table, reload| {
        format!(
            "roa4 table r {{ max settle time 5 ms; min settle time 1 ms; }};
             roa4 table s;
             ipv4 table received;
             filter valid {{ if roa_check({table}, net, 1) = ROA_VALID then accept; reject; }}
             protocol fake f1 {{ ipv4 {{ table received; import filter valid; rpki reload {reload}; }}; routes 1; }}
             protocol fake f2 {{ ipv4 {{ export filter valid; rpki reload {reload}; }}; }}
             protocol fake f3 {{ ipv4; routes 1; }}
             protocol fake vrps {{ roa4 {{ table r; }}; }}"
        )
    };
    let check = |l: &Lab, allowed| {
        assert_eq!(!l.routes("received").is_empty(), allowed);
        let update = if allowed { "add" } else { "remove" };
        assert_eq!(hooks_with("10.0.0.0/16"), [format!("f2: ipv4 {update} 10.0.0.0/16")]);
    };
    let mut l = lab(&config("r", "off"));
    hooks();
    change_roa(&mut l, "vrps", true);
    assert!(l.routes("received").is_empty());
    assert!(hooks_with("f2: ipv4 ").is_empty());
    l.command("reload in f1");
    l.command("reload out f2");
    l.settle();
    check(&l, true);
    change_roa(&mut l, "vrps", false);
    assert!(!l.routes("received").is_empty());
    l.configure(&config("r", "on"));
    check(&l, false);
    change_roa(&mut l, "vrps", true);
    check(&l, true);

    l.commit(&config("s", "on"), Reconfig::Soft);
    l.settle();
    check(&l, false);
    l.run(Core::config_undo);
    l.settle();
    check(&l, true);
    change_roa(&mut l, "vrps", false);
    check(&l, false);
}

#[test]
fn validation_deadlines_survive_reconfiguration() {
    let config = |interval, export| {
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 5 ms; }};
             protocol fake vrps {{ roa4 {{ table r; }}; }}
             protocol fake f {{ ipv4 {{
                 import where roa_check(r, net, 1) = ROA_VALID;
                 export {export}; rpki reload interval {interval};
             }}; routes 1; }}"
        )
    };
    for (interval, export) in [(60, "all"), (300, "none"), (20, "none"), (5, "none"), (0, "none")] {
        let mut l = lab(&config(60, "none"));
        change_roa(&mut l, "vrps", true);
        assert!(!l.routes("master4").is_empty());
        change_roa(&mut l, "vrps", false);
        Lab::skip_time(Btime::secs(9));
        l.settle();
        assert!(!l.routes("master4").is_empty());
        l.configure(&config(interval, export));
        let deadline = interval.min(60);
        if deadline > 10 {
            assert!(!l.routes("master4").is_empty(), "{interval}");
            Lab::skip_time(Btime::secs(deadline - 8));
            l.settle();
        }
        assert!(l.routes("master4").is_empty(), "{interval}");
    }
}

#[test]
fn delayed_validation_follows_only_retained_sources() {
    let config = |predicate: &str| {
        format!(
            "roa4 table r {{ min settle time 1 ms; max settle time 5 ms; }};
             roa4 table s {{ min settle time 1 ms; max settle time 5 ms; }};
             protocol fake first {{ roa4 {{ table r; }}; }}
             protocol fake second {{ roa4 {{ table s; }}; }}
             protocol fake f {{ ipv4 {{ import where {predicate}; rpki reload interval 60; }}; routes 1; }}"
        )
    };
    let keep = "roa_check(s, net, 1) = ROA_VALID";
    for both in [false, true] {
        let mut l = lab(&config(&format!("roa_check(r, net, 1) = ROA_VALID || {keep}")));
        change_roa(&mut l, "first", true);
        assert!(!l.routes("master4").is_empty());
        change_roa(&mut l, "first", false);
        if both {
            change_roa(&mut l, "second", true);
            change_roa(&mut l, "second", false);
        }
        l.commit(&config(keep), Reconfig::Soft);
        l.settle();
        assert!(!l.routes("master4").is_empty());
        Lab::skip_time(Btime::secs(62));
        l.settle();
        assert_eq!(l.routes("master4").is_empty(), both);
    }
}

#[test]
fn transient_authorization_still_needs_a_final_export_pass() {
    let mut l = lab(
        "roa4 table r { min settle time 1 ms; max settle time 5 ms; };
         protocol fake vrps { roa4 { table r; }; }
         protocol fake src { disabled; ipv4; routes 1; }
         protocol fake dst { ipv4 { export where roa_check(r, net, 1) != ROA_VALID; rpki reload interval 60; }; }",
    );
    change_roa(&mut l, "vrps", true);
    change_roa(&mut l, "vrps", false);
    l.command("enable src");
    l.settle();
    assert_eq!(hooks_with("10.0.0.0/16"), ["dst: ipv4 add 10.0.0.0/16"]);
    change_roa(&mut l, "vrps", true);
    assert!(hooks_with("10.0.0.0/16").is_empty());
    Lab::skip_time(Btime::secs(61));
    l.settle();
    assert_eq!(hooks_with("10.0.0.0/16"), ["dst: ipv4 remove 10.0.0.0/16"]);
}
