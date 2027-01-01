//! Exercise preflight and BGP reconfiguration on local core channels.
//! The stand-in never starts a session or binds a listener.

use super::*;
use bird_core::conf::{CommitResult, CommitResult::*, Reconfig, Reconfig::*};
use bird_core::log::Level;
use bird_testkit::Lab;

const TIMEOUT: Btime = Btime::secs(60);
const VALIDATE: &str = "import where roa_check(red, net, bgp_path.last) != ROA_INVALID;";

struct Local {
    model: BgpProto,
}

static LOCAL: ProtoClass = ProtoClass {
    init: |core, id, cf| {
        let model = BgpProto::new(core, id, cf);
        core.protos[id].wants = Wants::empty();
        Box::new(Local { model })
    },
    ..crate::BGP
};

impl Proto for Local {
    fn as_any(&self) -> &dyn std::any::Any {
        &self.model
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        &mut self.model
    }
    fn id(&self) -> ProtoId {
        self.model.id
    }

    fn start(&mut self, core: &mut Core) -> PState {
        self.model.local_id = core.proto_router_id(&self.model.cf);
        self.model.hostname = core.proto_hostname(&self.model.cf);
        for c in &self.model.channels {
            if c.conf.import_table {
                core.channel_setup_in_table(c.id);
                core.channels[c.id].reloadable = true;
            }
        }
        PState::Up
    }

    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        // An interface range could open a new listener during reconfiguration.
        assert!(self.model.conf.ipatt.is_none() && new.spec::<Rc<BgpConfig>>().ipatt.is_none());
        self.model.reconfigure(core, new)
    }
}

fn config(table: &str, policy: &str) -> String {
    format!(
        "ipv4 table work; ipv4 table spare; roa4 table red; roa4 table blue;
        protocol bgp ib {{
            local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002;
            ipv4 {{ table {table}; {policy} export none; }};
        }}"
    )
}

fn start(policy: &str) -> Lab {
    let mut lab = Lab::new(&[&LOCAL]);
    assert_eq!(lab.configure(&config("work", policy)), Done);
    assert_eq!(lab.channel("ib").input_state, InputState::Complete);
    lab
}

fn submit(lab: &mut Lab, text: &str, mode: Reconfig, timeout: Btime) -> CommitResult {
    lab.run(|core| {
        let text = format!("router id 10.0.0.1; {text}");
        let cf = core.config_parse_str("test.conf", &text).unwrap();
        core.config_commit(cf, mode, timeout)
    })
}

#[test]
fn timed_soft_keeps_the_previous_input_and_undo_on_rejection() {
    let mut lab = start(VALIDATE);
    let old = lab.core.config.clone().unwrap();
    assert_eq!(lab.configure(&config("work", VALIDATE)), Done);
    let active = lab.core.config.clone().unwrap();
    let input = lab.channel("ib").in_table;
    let id = lab.proto("ib").id;
    let count = lab.core.tables.iter().count();
    let plain = config("work", "import all;");
    for (text, reason) in [
        (config("spare", "import all;"), "restart without an import table"),
        (plain.replacen("table work;", "table work { trie on; };", 1), "restart without an import table"),
        (config("work", &format!("{VALIDATE} receive limit 1 action block;")), "receive limit"),
        (config("work", "import all; preference 120;"), "pre-policy attributes"),
        (plain.replace("local 192", "router id 10.0.0.2; local 192"), "restart without an import table"),
        (
            plain.replace("export none;", "export all; export limit 1 action restart;"),
            "restart without an import table",
        ),
    ] {
        assert_eq!(submit(&mut lab, &text, Soft, TIMEOUT), Rejected, "{text}");
        let errors = lab.log_level(Level::Err);
        assert!(
            errors.iter().any(|e| e.contains("ib.ipv4:")
                && e.contains(reason)
                && e.contains("use configure without soft")),
            "{errors:?}"
        );
        assert_eq!(lab.core.config_status(), (Done, None));
        assert_eq!(lab.core.config_generation(), 2);
        assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &active));
        assert_eq!(lab.proto("ib").id, id);
        assert_eq!(lab.channel("ib").in_table, input);
        assert_eq!(lab.core.tables.iter().count(), count);
    }
    assert_eq!(lab.run(Core::config_undo), Done);
    assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
}

#[test]
fn permitted_timed_changes_return_to_the_previous_policy() {
    for (mode, table, policy) in [
        (Soft, "spare", VALIDATE),
        (Soft, "work", "import all;"),
        (Soft, "work", "import all; import limit 1 action block;"),
        (Soft, "work", "import all; export limit 1 action restart;"),
        (Soft, "work", "import all; receive limit 1 action warn;"),
        (Soft, "spare", "import all; import table;"),
        (Hard, "spare", "import all;"),
    ] {
        let mut lab = start(VALIDATE);
        let old = lab.core.config.clone().unwrap();
        let input = lab.channel("ib").in_table;
        let result = submit(&mut lab, &config(table, policy), mode, TIMEOUT);
        assert!(matches!(result, Done | Progress), "{mode:?} {table} {policy}: {:?}", lab.log());
        lab.settle();
        if table == "work" {
            assert_eq!(lab.channel("ib").in_table, input);
        }
        lab.advance(TIMEOUT);
        assert_eq!(lab.core.config_status(), (Done, None));
        assert_eq!(lab.core.config_generation(), 3);
        assert!(Rc::ptr_eq(lab.core.config.as_ref().unwrap(), &old));
        assert_eq!(lab.channel("ib").input_state, InputState::Complete);
    }
}

#[test]
fn a_closed_export_filter_can_still_have_retained_exports() {
    let mut lab = start(VALIDATE);
    let ch = lab.proto("ib").channels[0];
    let limited = config("work", "import all; export limit 1 action restart;");
    lab.core.channels[ch].stats.exp_routes = 2;
    assert_eq!(submit(&mut lab, &limited, Soft, TIMEOUT), Rejected);
    lab.core.channels[ch].stats.exp_routes = 1;
    assert_eq!(submit(&mut lab, &limited, Soft, TIMEOUT), Done);
    assert_eq!(lab.run(Core::config_undo), Done);
}

#[test]
fn untimed_soft_makes_no_undo_promise() {
    let mut lab = start(VALIDATE);
    let moved = config("spare", "import all;");
    assert_eq!(submit(&mut lab, &moved, Soft, Btime::ZERO), Progress);
    lab.settle();
    assert!(lab.channel("ib").in_table.is_none());
    assert_eq!(lab.run(Core::config_undo), Rejected);
}

#[test]
fn actual_undo_checks_only_its_target() {
    let mut lab = start("import all; import table; receive limit 1 action block;");
    assert_eq!(submit(&mut lab, &config("work", VALIDATE), Soft, TIMEOUT), Done);
    // Returning to the limited policy would fail a second reverse check.
    assert_eq!(lab.run(Core::config_undo), Done);
    assert_eq!(lab.channel("ib").rx_limit.config.limit, 1);
}

#[test]
fn existing_validation_does_not_cover_an_added_source_during_a_gap() {
    let mut lab = start(VALIDATE);
    let id = lab.proto("ib").channels[0];
    let changed = config("work", &VALIDATE.replace("red", "blue"));
    for state in [InputState::Gap, InputState::Limited] {
        lab.core.channels[id].input_state = state;
        assert_eq!(submit(&mut lab, &changed, Soft, Btime::ZERO), Rejected);
        assert_eq!(submit(&mut lab, &config("work", VALIDATE), Soft, Btime::ZERO), Done);
        assert_eq!(submit(&mut lab, &config("work", VALIDATE), Soft, TIMEOUT), Done);
        assert_eq!(lab.run(Core::config_undo), Done);
        assert_eq!(lab.channel("ib").input_state, state);
        assert_eq!(submit(&mut lab, &config("work", "import all;"), Soft, TIMEOUT), Rejected);
    }
    lab.core.channels[id].input_state = InputState::Complete;
    assert_eq!(submit(&mut lab, &changed, Soft, Btime::ZERO), Done);
}

#[test]
fn a_refresh_keeps_a_known_gap_until_completion() {
    let mut lab = start(VALIDATE);
    let id = lab.proto("ib").channels[0];
    let changed = config("work", &VALIDATE.replace("red", "blue"));
    for state in [InputState::Gap, InputState::Limited] {
        let input = &mut lab.core.channels[id].input_state;
        *input = state;
        input.begin_refresh();
        input.begin_refresh();
        assert!(input.has_gap());
        assert!(!lab.core.channel_lacks_routes(id));
        assert_eq!(submit(&mut lab, &changed, Soft, Btime::ZERO), Rejected);
        let input = &mut lab.core.channels[id].input_state;
        input.finish_fill(false);
        assert!(input.has_gap());
        input.begin_refresh();
        *input = InputState::Limited;
        input.finish_fill(true);
        assert_eq!(*input, InputState::Limited);
        input.begin_refresh();
        input.finish_fill(true);
        assert_eq!(*input, InputState::Complete);
    }
    lab.core.channels[id].input_state.begin_refresh();
    assert_eq!(submit(&mut lab, &changed, Soft, Btime::ZERO), Done);
}

#[test]
fn manual_revalidation_still_needs_the_inherited_input() {
    let text = "ipv4 table work; ipv4 table spare; aspa table providers;
        function permitted() -> bool { return aspa_check(providers, bgp_path, true) = ASPA_VALID; }
        template bgp base {
            local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002;
            ipv4 { table work; import where permitted(); rpki reload off; export none; };
        }
        protocol bgp ib from base {}";
    let mut lab = Lab::new(&[&LOCAL]);
    assert_eq!(lab.configure(text), Done);
    assert!(lab.channel("ib").in_table.is_some());
    assert!(!lab.channel("ib").rpki_reload);
    let moved = config("spare", "import all;");
    assert_eq!(submit(&mut lab, &moved, Soft, TIMEOUT), Rejected);
    let auto = text.replace("rpki reload off;", "rpki reload interval 60;");
    let id = lab.proto("ib").channels[0];
    lab.core.channels[id].input_state = InputState::Gap;
    assert_eq!(submit(&mut lab, &auto, Soft, Btime::ZERO), Rejected);
    lab.core.channels[id].input_state = InputState::Complete;
    assert_eq!(submit(&mut lab, &auto, Soft, TIMEOUT), Done);
    assert_eq!(lab.run(Core::config_undo), Done);
}

#[test]
fn restart_of_a_sibling_channel_affects_the_whole_session() {
    let both = |v4: &str, v6: &str, reverse| {
        let a = format!("ipv4 {{ {v4} export none; }};");
        let b = format!("ipv6 {{ table {v6}; import all; export none; }};");
        let channels = if reverse { b + &a } else { a + &b };
        format!(
            "ipv6 table spare6; roa4 table red;
            protocol bgp ib {{
                local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002;
                {channels}
            }}"
        )
    };
    let mut lab = Lab::new(&[&LOCAL]);
    assert_eq!(lab.configure(&both(VALIDATE, "master6", false)), Done);
    for reverse in [false, true] {
        let moved = both("import all;", "spare6", reverse);
        assert_eq!(submit(&mut lab, &moved, Soft, TIMEOUT), Rejected);
    }
    let same = both("import all;", "master6", true);
    assert_eq!(submit(&mut lab, &same, Soft, TIMEOUT), Done);
    assert_eq!(lab.run(Core::config_undo), Done);

    // A changed preference needs a refresh even on the sibling without validation.
    // This instance cannot refresh, so the untimed change replaces it.
    let id = lab.proto("ib").id;
    let changed = same.replace("table master6;", "table master6; preference 120;");
    assert_eq!(submit(&mut lab, &changed, Soft, TIMEOUT), Rejected);
    assert_eq!(submit(&mut lab, &changed, Soft, Btime::ZERO), Progress);
    lab.settle();
    assert_ne!(lab.proto("ib").id, id);
}

#[test]
fn adding_a_channel_restarts_the_unicast_input() {
    let mut lab = start(VALIDATE);
    let text = config("work", "import all;").replace("protocol bgp ib {",
        "flow4 table rules; protocol bgp ib { flow4 { table rules; validate off; import none; export none; };");
    assert_eq!(submit(&mut lab, &text, Soft, TIMEOUT), Rejected);
}

#[test]
fn candidate_uses_cached_requirements_only() {
    let mut lab = start(VALIDATE);
    let id = lab.proto("ib").id;
    // Only the cached decision inputs. No connection, OPEN or socket.
    lab.core
        .with_proto::<BgpProto, _>(id, |p, _| {
            let c = &mut p.conns[Side::Out];
            c.state = ConnState::OpenConfirm;
            for caps in [&mut c.local_caps, &mut c.remote_caps] {
                caps.announced = true;
                caps.family_mut(Afi::IPV4).ready = true;
            }
        })
        .unwrap();
    let text = config("work", "import all;").replace("local 192", "require route refresh; local 192");
    assert_eq!(submit(&mut lab, &text, Soft, TIMEOUT), Rejected);
    lab.core
        .with_proto::<BgpProto, _>(id, |p, _| {
            p.conns[Side::Out].remote_caps.route_refresh = true;
        })
        .unwrap();
    assert_eq!(submit(&mut lab, &text, Soft, TIMEOUT), Done);
}

#[test]
fn only_clusters_of_this_reflector_change_the_input() {
    let internal = |policy| config("work", policy).replace("as 65002", "as 65001");
    let mut lab = Lab::new(&[&LOCAL]);
    assert_eq!(lab.configure(&internal(VALIDATE)), Done);
    let id = lab.proto("ib").id;
    lab.core.with_proto::<BgpProto, _>(id, |p, _| p.conn = Some(Side::Out)).unwrap();
    let candidate = format!(
        "{} protocol bgp sibling {{
        local 192.0.2.1 as 65001; neighbor 192.0.2.3 as 65001; rr client;
        ipv4 {{ import all; export none; }};
    }}",
        internal("import all;")
    );
    assert_eq!(submit(&mut lab, &candidate, Soft, TIMEOUT), Rejected);
    let other = candidate.replace("rr client;", "rr client; router id 10.0.0.2;");
    assert_eq!(submit(&mut lab, &other, Soft, TIMEOUT), Done);
}

#[test]
fn retiring_input_is_not_the_undo_target() {
    for (a, b, expected) in [(VALIDATE, "import all;", Queued), ("import all;", VALIDATE, Rejected)] {
        let mut lab = Lab::new(&[&LOCAL]);
        assert_eq!(lab.configure(&config("work", a)), Done);
        let id = lab.proto("ib").id;
        assert_eq!(submit(&mut lab, &config("spare", b), Hard, Btime::ZERO), Progress);
        assert!(lab.core.protos[id].reconfiguring);
        let c = config("work", "import all;");
        assert_eq!(submit(&mut lab, &c, Soft, TIMEOUT), expected);
        lab.settle();
        assert_eq!(lab.core.config_generation(), if expected == Queued { 3 } else { 2 });
    }
}

#[test]
fn published_class_supplies_the_check_while_the_old_class_stops() {
    struct Slow {
        id: ProtoId,
    }
    impl Proto for Slow {
        proto_common!();
        fn shutdown(&mut self, _: &mut Core) -> PState {
            PState::Stop
        }
    }
    static SLOW: ProtoClass = ProtoClass { init: |_, id, _| Box::new(Slow { id }), ..bird_testkit::DUMMY };
    let mut lab = Lab::new(&[&SLOW, &LOCAL]);
    assert_eq!(lab.configure("protocol dummy ib {}"), Done);
    let id = lab.proto("ib").id;
    assert_eq!(lab.configure(&config("work", VALIDATE)), Progress);
    assert_eq!(lab.core.protos[id].state, PState::Stop);
    assert_eq!(submit(&mut lab, &config("spare", "import all;"), Soft, TIMEOUT), Rejected);
    assert_eq!(submit(&mut lab, &config("work", "import all;"), Soft, TIMEOUT), Queued);
    lab.run(|core| core.proto_notify_state(id, PState::Down));
    lab.settle();
    assert_eq!(lab.core.config_generation(), 3);
    assert!(lab.channel("ib").in_table.is_some());
}

#[test]
fn queued_undo_rechecks_the_restored_validation_source() {
    let mut lab = Lab::new(&[&LOCAL]);
    let before = config("work", VALIDATE);
    assert_eq!(lab.configure(&format!("ipv4 table hold; {before}")), Done);
    let hold = lab.table("hold").config.table.get();
    lab.core.rt_lock_table(hold);
    let changed = config("work", &VALIDATE.replace("red", "blue"));
    assert_eq!(submit(&mut lab, &changed, Soft, TIMEOUT), Progress);
    lab.advance(TIMEOUT);
    assert_eq!(lab.core.config_status(), (Queued, None));
    let ch = lab.proto("ib").channels[0];
    lab.core.channels[ch].input_state = InputState::Limited;
    lab.core.rt_unlock_table(hold);
    lab.settle();
    assert_eq!(lab.core.config_generation(), 2);
    assert_eq!(lab.core.config_status(), (Rejected, None));
    lab.core.channels[ch].input_state = InputState::Complete;
    assert_eq!(lab.run(Core::config_undo), Done);
    assert_eq!(lab.core.config_generation(), 3);
}

#[test]
fn waiting_rechecks_both_directions_on_the_same_instance() {
    #[derive(Debug)]
    enum Event {
        Unchanged,
        Disable,
        LostInput,
        Restart,
        ReplaceInterface,
    }
    use Event::*;
    fn bound(table: &str, filter: &str) -> String {
        config(table, filter).replace("local 192", r#"vrf "blue"; interface "uplink"; local 192"#)
    }
    for (action, retain_input) in [
        (Unchanged, false),
        (Disable, false),
        (Disable, true),
        (LostInput, false),
        (Restart, false),
        (ReplaceInterface, false),
        (ReplaceInterface, true),
    ] {
        let mut lab = Lab::new(&[&LOCAL]);
        lab.iface("uplink", 7, &[]);
        let text = bound("work", VALIDATE);
        assert_eq!(lab.configure(&format!("ipv4 table hold; {text}")), Done);
        let hold = lab.table("hold").config.table.get();
        lab.core.rt_lock_table(hold);
        assert_eq!(lab.configure(&text), Progress);
        let id = lab.proto("ib").id;
        let mut policy = "import all; import limit 1 action warn;".to_string();
        if retain_input {
            policy.push_str(" import table;");
        }
        assert_eq!(submit(&mut lab, &bound("work", &policy), Soft, TIMEOUT), Queued);
        let queued = lab.core.config_queue_id().unwrap();
        // A rejected request must not replace the already accepted candidate.
        assert_eq!(submit(&mut lab, &bound("spare", "import all;"), Soft, TIMEOUT), Rejected);
        assert_eq!(lab.core.config_queue_id(), Some(queued));
        assert_eq!(lab.core.config_status(), (Queued, None));
        match action {
            Disable => {
                lab.command("disable ib");
            }
            LostInput => {
                let ch = lab.proto("ib").channels[0];
                lab.core.channels[ch].input_state = InputState::Limited;
            }
            Restart => lab.core.proto_schedule_down(id, true, DownCode::InLimitHit),
            ReplaceInterface => {
                lab.iface_delete("uplink");
                lab.iface("uplink", 7, &[]);
            }
            Unchanged => (),
        }
        assert_eq!(lab.proto("ib").id, id);
        lab.core.rt_unlock_table(hold);
        lab.settle();
        if retain_input || matches!(action, Unchanged) {
            assert_eq!(lab.core.config_generation(), 3);
            assert_eq!(lab.channel("ib").input_state, InputState::Complete);
            assert_eq!(lab.run(Core::config_confirm), Confirm);
        } else {
            assert_eq!(lab.core.config_generation(), 2, "{action:?}");
            assert_eq!(lab.core.config_status(), (Done, None));
            assert!(lab
                .log_level(Level::Err)
                .iter()
                .any(|e| e.contains("Cannot apply queued configuration")
                    && e.contains("validation input for undo")));
        }
    }
}
