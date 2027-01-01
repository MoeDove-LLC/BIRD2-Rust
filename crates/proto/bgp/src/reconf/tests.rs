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

fn configured(text: &str) -> Lab {
    let mut lab = Lab::new(&[&LOCAL]);
    assert_eq!(lab.configure(text), Done, "{text}");
    lab
}

fn start(policy: &str) -> Lab {
    let lab = configured(&config("work", policy));
    assert_eq!(lab.channel("ib").input_state, InputState::Complete);
    lab
}

fn received(p: &BgpProto, core: &mut Core, af: Afi, path: Option<u32>) -> Rte {
    let src = core.rt_get_source(p.id, RteSrc::bgp_source_key(af.afi(), af.safi(), path));
    let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Blackhole);
    p.record_input(&mut a.eattrs);
    Rte::new(core.rta_intern(a), &src)
}

#[test]
fn input_session_survives_publication_and_local_replay() {
    let text =
        config("work", "import table; import all;").replace("local 192", "local role provider; local 192");
    let mut lab = configured(&text);
    let pid = lab.proto("ib").id;
    let ch = lab.proto("ib").channels[0];
    let a = NetAddr::ip4(Ip4(0x0a000100), 24);
    let b = NetAddr::ip4(Ip4(0x0a000200), 24);
    let original = lab
        .core
        .with_proto::<BgpProto, _>(pid, |p, core| {
            p.conn = Some(Side::Out);
            p.conns[Side::Out].local_caps.role = Some(BgpRole::Provider as u8);
            p.stats.established_transitions = 1;
            p.publish_session(core, [].into());
            let first = received(p, core, Afi::IPV4, Some(0));
            let input = first.bgp_input().unwrap();
            assert_eq!((input.proto, input.session, input.remote_as), (pid, 1, 65002));
            assert_eq!(input.local_role, Some(BgpRole::Provider));
            assert!(!input.roles_negotiated && !input.is_interior);
            assert_eq!((input.afi, input.safi, input.path_id), (1, 1, Some(0)));
            assert!(first.attrs.eattrs.get_data(EA_BGP_INPUT).unwrap().ptr_eq(&p.input_peer));
            core.rte_update(ch, &a, Some(first.clone()), &first.src);
            core.rte_update(ch, &b, Some(first.clone()), &first.src);

            p.publish_session(core, [30].into());
            assert_eq!(&*SessionInfo::of(&first.src).unwrap().clusters, &[30]);
            let same = received(p, core, Afi::IPV4, Some(0));
            assert!(Rc::ptr_eq(&same.attrs, &first.attrs));
            assert_eq!(same.bgp_input(), Some(input));

            p.stats.established_transitions += 1;
            p.conns[Side::Out].remote_caps.role = Some(BgpRole::Customer as u8);
            p.publish_session(core, [].into());
            let second = received(p, core, Afi::IPV4, Some(0));
            assert!(Rc::ptr_eq(&first.src, &second.src));
            assert!(!Rc::ptr_eq(&first.attrs, &second.attrs));
            assert!(second.bgp_input().unwrap().roles_negotiated);
            core.rte_update(ch, &b, Some(second.clone()), &second.src);
            input
        })
        .unwrap();
    let count = lab.core.channels[ch].stats.imp_updates_received;
    lab.core.channel_schedule_reload(ch);
    lab.settle();
    assert_eq!(lab.core.channels[ch].stats.imp_updates_received, count + 2);
    let channel = &lab.core.channels[ch];
    for table in [channel.in_table.unwrap(), channel.table] {
        let net = |n| lab.core.tables[table].fib.find(n).unwrap().best().unwrap().bgp_input().unwrap();
        assert_eq!(net(&a), original);
        assert_eq!(net(&b).session, 2);
        assert!(net(&b).roles_negotiated);
    }
}

#[test]
fn input_family_path_and_local_role() {
    for (relation, role, interior) in [
        ("as 65002; rs client;", None, false),
        ("as 65002; local role rs_client;", Some(BgpRole::RsClient), false),
        ("as 65002; local role rs_server;", Some(BgpRole::RsServer), false),
        ("as 65002; local role customer;", Some(BgpRole::Customer), false),
        ("as 65002; local role peer;", Some(BgpRole::Peer), false),
        ("as 65001;", None, true),
        ("as 65002; confederation 65000; confederation member;", None, true),
    ] {
        let text = config("work", "import all;").replace("as 65002;", relation);
        let mut lab = configured(&text);
        let pid = lab.proto("ib").id;
        lab.core
            .with_proto::<BgpProto, _>(pid, |p, core| {
                p.stats.established_transitions = 1;
                p.publish_session(core, [].into());
                let plain = received(p, core, Afi::IPV4, None);
                assert_eq!(plain.bgp_input().unwrap().path_id, None);
                for (af, path) in [(Afi::IPV6, Some(0)), (Afi::IPV4_MC, Some(7))] {
                    let r = received(p, core, af, path);
                    assert!(Rc::ptr_eq(&plain.attrs, &r.attrs));
                    assert!(!Rc::ptr_eq(&plain.src, &r.src));
                    let input = r.bgp_input().unwrap();
                    assert_eq!((input.local_role, input.is_interior), (role, interior));
                    assert_eq!((input.afi, input.safi, input.path_id), (af.afi(), af.safi(), path));
                }
            })
            .unwrap();
    }
}

const OTHER: &str = "protocol bgp other from ib { local port 180; neighbor port 180; }";

#[test]
fn input_belongs_to_the_receiving_instance() {
    let first = config("work", "import all;");
    let mut lab = configured(&format!("{first} {OTHER}"));
    crate::tests::assert_distinct_ports(&lab, ["ib", "other"]);
    let mut route = |name| {
        let pid = lab.proto(name).id;
        lab.core
            .with_proto::<BgpProto, _>(pid, |p, core| {
                p.publish_session(core, [].into());
                assert!(received(p, core, Afi::IPV4, None).bgp_input().is_none());
                p.stats.established_transitions = 1;
                p.publish_session(core, [].into());
                received(p, core, Afi::IPV4, None)
            })
            .unwrap()
    };
    let a = route("ib");
    let b = route("other");
    assert_ne!(a.bgp_input().unwrap().proto, b.bgp_input().unwrap().proto);
    assert!(!Rc::ptr_eq(&a.attrs, &b.attrs));
    assert!(Rte::new(a.attrs, &b.src).bgp_input().is_none());
}

#[test]
fn input_sessions_of_one_reflection_client_share_the_aggregate_key() {
    use bird_proto_aggregator::AGGREGATOR;

    let mut lab = Lab::new(&[&LOCAL, &AGGREGATOR]);
    let mut text = config("work", "import all;").replace("as 65002;", "as 65001; rr client;");
    text.push_str(OTHER);
    text.push_str(
        "protocol aggregator summary {
           table work; peer table spare; export all;
           aggregate to 10.0.0.0/8; aggregate on net; merge by { accept; };
         }",
    );
    assert_eq!(lab.configure(&text), Done);
    crate::tests::assert_distinct_ports(&lab, ["ib", "other"]);
    let mut contribute = |name: &str, session, prefix| {
        let pid = lab.proto(name).id;
        let ch = lab.proto(name).channels[0];
        lab.core
            .with_proto::<BgpProto, _>(pid, |p, core| {
                p.remote_id = 7;
                p.stats.established_transitions = session;
                p.publish_session(core, [].into());
                let r = received(p, core, Afi::IPV4, None);
                core.rte_update(ch, &NetAddr::ip4(Ip4(prefix), 24), Some(r.clone()), &r.src);
            })
            .unwrap();
        lab.settle();
        let aggregate = lab.table("spare").fib.iter().next().unwrap().best().unwrap();
        assert!(aggregate.bgp_input().is_none());
        let attrs = &aggregate.attrs.eattrs;
        let speakers = attrs.get_data(EA_AGG_INPUTS).unwrap().clone();
        let reflection = attrs.find(EA_AGG_REFLECTION).map(|a| a.flags);
        (speakers, reflection)
    };
    let first = contribute("ib", 1, 0x0a000100);
    assert!(!first.0.is_empty());
    assert_eq!(first.1, Some(INPUT_RR_CLIENT));
    assert_eq!(contribute("ib", 2, 0x0a000200), first);

    // The same address and router ID on a different instance are ambiguous.
    let (both, reflection) = contribute("other", 1, 0x0a000300);
    assert!(!both.is_empty());
    assert_ne!(both, first.0);
    assert_eq!(reflection, None);
}

fn timed(lab: &mut Lab, text: &str, mode: Reconfig) -> CommitResult {
    lab.run(|core| {
        let text = format!("router id 10.0.0.1; {text}");
        let cf = core.config_parse_str("test.conf", &text).unwrap();
        core.config_commit(cf, mode, TIMEOUT)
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
        assert_eq!(timed(&mut lab, &text, Soft), Rejected, "{text}");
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
        let result = timed(&mut lab, &config(table, policy), mode);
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
    assert_eq!(timed(&mut lab, &limited, Soft), Rejected);
    lab.core.channels[ch].stats.exp_routes = 1;
    assert_eq!(timed(&mut lab, &limited, Soft), Done);
    assert_eq!(lab.run(Core::config_undo), Done);
}

#[test]
fn untimed_soft_makes_no_undo_promise() {
    let mut lab = start(VALIDATE);
    let moved = config("spare", "import all;");
    assert_eq!(lab.commit(&moved, Soft), Progress);
    lab.settle();
    assert!(lab.channel("ib").in_table.is_none());
    assert_eq!(lab.run(Core::config_undo), Rejected);
}

#[test]
fn actual_undo_checks_only_its_target() {
    let mut lab = start("import all; import table; receive limit 1 action block;");
    assert_eq!(timed(&mut lab, &config("work", VALIDATE), Soft), Done);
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
        assert_eq!(lab.commit(&changed, Soft), Rejected);
        assert_eq!(lab.commit(&config("work", VALIDATE), Soft), Done);
        assert_eq!(timed(&mut lab, &config("work", VALIDATE), Soft), Done);
        assert_eq!(lab.run(Core::config_undo), Done);
        assert_eq!(lab.channel("ib").input_state, state);
        assert_eq!(timed(&mut lab, &config("work", "import all;"), Soft), Rejected);
    }
    lab.core.channels[id].input_state = InputState::Complete;
    assert_eq!(lab.commit(&changed, Soft), Done);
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
        assert_eq!(lab.commit(&changed, Soft), Rejected);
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
    assert_eq!(lab.commit(&changed, Soft), Done);
}

fn aspa_policy(predicate: &str) -> String {
    format!(
        "aspa table auth;
         function allowed() -> bool {{ return {predicate}; }}
         protocol bgp ib {{
             local 192.0.2.1 as 65001; local role provider; neighbor 192.0.2.2 as 65002;
             ipv4 {{ import where allowed(); rpki reload interval 60; export none; }};
         }}"
    )
}

const QUERY: &str = "aspa_check_downstream(auth) = ASPA_VALID";
const SESSION: &str = "aspa_check_session(auth) = ASPA_VALID";

#[test]
fn soft_switch_to_session_validation_and_back_replays_saved_input() {
    use crate::attrs::{set_data, BA_AS_PATH};
    use bird_core::aspath::{prepend, AS_PATH_SEQUENCE};

    // With no attestations this path is Valid downstream, Unknown upstream.
    let mut lab = configured(&aspa_policy(QUERY));
    let pid = lab.proto("ib").id;
    let ch = lab.proto("ib").channels[0];
    let net = NetAddr::ip4(Ip4(0x0a000100), 24);
    lab.core
        .with_proto::<BgpProto, _>(pid, |p, core| {
            p.stats.established_transitions = 1;
            p.publish_session(core, [].into());
            let mut r = received(p, core, Afi::IPV4, None);
            let path = prepend(&prepend(&[], AS_PATH_SEQUENCE, 65003), AS_PATH_SEQUENCE, 65002);
            set_data(&mut r.attrs_mut().eattrs, BA_AS_PATH, 0, path);
            core.rte_update(ch, &net, Some(r.clone()), &r.src);
        })
        .unwrap();
    lab.settle();
    assert_eq!(lab.routes("master4").len(), 1);
    let input = lab.channel("ib").in_table;
    let session = aspa_policy(SESSION);
    assert_eq!(timed(&mut lab, &session, Soft), Done);
    lab.settle();
    assert!(lab.routes("master4").is_empty());
    assert!(lab.log_level(Level::Err).is_empty());
    assert_eq!(lab.run(Core::config_undo), Done);
    lab.settle();
    assert_eq!(lab.routes("master4").len(), 1);
    assert_eq!(lab.channel("ib").in_table, input);

    // The original decision survives a query edit and manual mode.
    // Restoring automatic session validation must recheck it.
    let changed = aspa_policy(&QUERY.replace("downstream", "upstream"));
    let manual = session.replace("rpki reload interval 60", "rpki reload off");
    for (policy, routes) in [(changed, 1), (manual, 1), (session, 0)] {
        assert_eq!(lab.commit(&policy, Soft), Done);
        lab.settle();
        assert_eq!(lab.routes("master4").len(), routes, "{policy}");
        assert!(lab.log_level(Level::Err).is_empty());
    }
}

#[test]
fn soft_session_dependency_checks_gaps_in_both_directions() {
    let query = aspa_policy(QUERY);
    let both = aspa_policy(&format!("{QUERY} && {SESSION}"));
    let mut lab = configured(&query);
    let ch = lab.proto("ib").channels[0];
    lab.core.channels[ch].input_state = InputState::Gap;
    assert_eq!(lab.commit(&both, Soft), Rejected);
    lab.core.channels[ch].input_state = InputState::Complete;
    assert_eq!(lab.commit(&both, Soft), Done);
    lab.core.channels[ch].input_state = InputState::Gap;
    assert_eq!(timed(&mut lab, &query, Soft), Rejected);
    assert_eq!(lab.commit(&query, Soft), Done);
    assert_eq!(lab.run(Core::config_undo), Rejected);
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
    let mut lab = configured(text);
    assert!(lab.channel("ib").in_table.is_some());
    assert!(!lab.channel("ib").rpki_reload);
    let moved = config("spare", "import all;");
    assert_eq!(timed(&mut lab, &moved, Soft), Rejected);
    let auto = text.replace("rpki reload off;", "rpki reload interval 60;");
    let id = lab.proto("ib").channels[0];
    lab.core.channels[id].input_state = InputState::Gap;
    assert_eq!(lab.commit(&auto, Soft), Rejected);
    lab.core.channels[id].input_state = InputState::Complete;
    assert_eq!(timed(&mut lab, &auto, Soft), Done);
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
    let mut lab = configured(&both(VALIDATE, "master6", false));
    for reverse in [false, true] {
        let moved = both("import all;", "spare6", reverse);
        assert_eq!(timed(&mut lab, &moved, Soft), Rejected);
    }
    let same = both("import all;", "master6", true);
    assert_eq!(timed(&mut lab, &same, Soft), Done);
    assert_eq!(lab.run(Core::config_undo), Done);

    // A changed preference needs a refresh even on the sibling without validation.
    // This instance cannot refresh, so the untimed change replaces it.
    let id = lab.proto("ib").id;
    let changed = same.replace("table master6;", "table master6; preference 120;");
    assert_eq!(timed(&mut lab, &changed, Soft), Rejected);
    assert_eq!(lab.commit(&changed, Soft), Progress);
    lab.settle();
    assert_ne!(lab.proto("ib").id, id);
}

#[test]
fn adding_a_channel_restarts_the_unicast_input() {
    let mut lab = start(VALIDATE);
    let text = config("work", "import all;").replace("protocol bgp ib {",
        "flow4 table rules; protocol bgp ib { flow4 { table rules; validate off; import none; export none; };");
    assert_eq!(timed(&mut lab, &text, Soft), Rejected);
}

fn with_auxiliary_channel(policy: &str, channel: &str) -> String {
    let protocol =
        config("work", policy).replace("protocol bgp ib {", &format!("protocol bgp ib {{ {channel}"));
    format!("mpls domain d; mpls domain e; mpls table aux1; mpls table aux2; {protocol}")
}

#[test]
fn timed_soft_checks_auxiliary_channels_before_dropping_validation() {
    let a = "mpls { table aux1; };";
    let b = "mpls { table aux2; };";
    let other_domain = "mpls { table aux1; domain e; };";
    for (before, next) in [("", a), (a, ""), (a, b), (a, other_domain)] {
        let mut lab = configured(&with_auxiliary_channel(VALIDATE, before));
        let input = lab.channel("ib").in_table.unwrap();
        let changed = with_auxiliary_channel("import all;", next);
        assert_eq!(timed(&mut lab, &changed, Soft), Rejected, "{before} -> {next}");
        assert!(lab.log_level(Level::Err).iter().any(|e| e.contains("restart without an import table")));
        assert_eq!(lab.core.config_generation(), 1);
        assert_eq!(lab.channel("ib").in_table, Some(input));

        let retained = with_auxiliary_channel("import all; import table;", next);
        assert_eq!(timed(&mut lab, &retained, Soft), Progress);
        lab.settle();
        assert!(lab.channel("ib").in_table.is_some());
    }

    let mut lab = configured(&with_auxiliary_channel(VALIDATE, a));
    for limit in ["", "export all; export limit 1 action restart;"] {
        let same_domain = format!("mpls {{ table aux1; domain d; {limit} }};");
        assert_eq!(timed(&mut lab, &with_auxiliary_channel("import all;", &same_domain), Soft), Done);
        assert_eq!(lab.run(Core::config_undo), Done);
    }

    // An untimed change can still replace the instance and lose the input needed for undo.
    assert_eq!(lab.commit(&with_auxiliary_channel("import all;", other_domain), Soft), Progress);
    lab.settle();
    assert!(lab.channel("ib").in_table.is_none());
    assert_eq!(lab.run(Core::config_undo), Rejected);
}

#[test]
fn timed_soft_checks_retained_auxiliary_routes() {
    for (limit, imported, filtered, reason) in [
        ("import limit 1 action restart;", 2, 0, DownCode::InLimitHit),
        ("receive limit 1 action disable;", 1, 1, DownCode::RxLimitHit),
    ] {
        let channel = |limit| format!("mpls {{ table aux1; import keep filtered; {limit} }};");
        let mut lab = configured(&with_auxiliary_channel(VALIDATE, &channel("")));
        let ch = lab.proto("ib").mpls_channel.unwrap();
        let changed = with_auxiliary_channel("import all;", &channel(limit));
        lab.core.channels[ch].stats.imp_routes = 1;
        assert_eq!(timed(&mut lab, &changed, Soft), Done);
        assert_eq!(lab.run(Core::config_undo), Done);

        lab.core.channels[ch].stats.imp_routes = imported;
        lab.core.channels[ch].stats.filt_routes = filtered;
        assert_eq!(timed(&mut lab, &changed, Soft), Rejected, "{limit}");
        assert_eq!(lab.commit(&changed, Soft), Done);
        assert_eq!(lab.proto("ib").down_code, reason);
    }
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
    assert_eq!(timed(&mut lab, &text, Soft), Rejected);
    lab.core
        .with_proto::<BgpProto, _>(id, |p, _| {
            p.conns[Side::Out].remote_caps.route_refresh = true;
        })
        .unwrap();
    assert_eq!(timed(&mut lab, &text, Soft), Done);
}

#[test]
fn reload_after_capability_fallback() {
    let mut lab = start(&format!("add paths; {VALIDATE}"));
    let id = lab.proto("ib").id;
    let plain = config("work", "add paths; import all;");
    let as4 = plain.replace("local 192", "require as4; local 192");
    let paths = plain.replace("add paths;", "add paths; require add paths;");
    let announces = |lab: &mut Lab| {
        lab.core.with_proto::<BgpProto, _>(id, |p, core| p.prepare_caps(core).announced).unwrap()
    };
    let set = |lab: &mut Lab, state| {
        lab.core
            .with_proto::<BgpProto, _>(id, |p, core| {
                p.conns[Side::In].state = state;
                p.no_caps_since = Some(core.now());
            })
            .unwrap();
    };

    // Restarting here would also lose the import table needed for undo.
    for state in [ConnState::OpenSent, ConnState::OpenConfirm, ConnState::Established] {
        set(&mut lab, state);
        for text in [&as4, &paths] {
            assert_eq!(timed(&mut lab, text, Soft), Rejected, "{state:?}");
            assert!(!announces(&mut lab));
        }
    }
    assert_eq!(timed(&mut lab, &plain, Soft), Done);
    assert!(!announces(&mut lab));
    assert_eq!(lab.run(Core::config_undo), Done);

    // Without a pending OPEN we can apply the requirement in place.
    set(&mut lab, ConnState::Connect);
    assert_eq!(lab.commit(&as4, Soft), Done);
    assert!(announces(&mut lab));
}

#[test]
fn only_clusters_of_this_reflector_change_the_input() {
    let internal = |policy| config("work", policy).replace("as 65002", "as 65001");
    let mut lab = configured(&internal(VALIDATE));
    let id = lab.proto("ib").id;
    lab.core.with_proto::<BgpProto, _>(id, |p, _| p.conn = Some(Side::Out)).unwrap();
    let candidate = format!(
        "{} protocol bgp sibling {{
        local 192.0.2.1 as 65001; neighbor 192.0.2.3 as 65001; rr client;
        ipv4 {{ import all; export none; }};
    }}",
        internal("import all;")
    );
    assert_eq!(timed(&mut lab, &candidate, Soft), Rejected);
    let other = candidate.replace("rr client;", "rr client; router id 10.0.0.2;");
    assert_eq!(timed(&mut lab, &other, Soft), Done);
}

#[test]
fn retiring_input_is_not_the_undo_target() {
    for (a, b, expected) in [(VALIDATE, "import all;", Queued), ("import all;", VALIDATE, Rejected)] {
        let mut lab = configured(&config("work", a));
        let id = lab.proto("ib").id;
        assert_eq!(lab.commit(&config("spare", b), Hard), Progress);
        assert!(lab.core.protos[id].reconfiguring);
        let c = config("work", "import all;");
        assert_eq!(timed(&mut lab, &c, Soft), expected);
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
    assert_eq!(timed(&mut lab, &config("spare", "import all;"), Soft), Rejected);
    assert_eq!(timed(&mut lab, &config("work", "import all;"), Soft), Queued);
    lab.run(|core| core.proto_notify_state(id, PState::Down));
    lab.settle();
    assert_eq!(lab.core.config_generation(), 3);
    assert!(lab.channel("ib").in_table.is_some());
}

#[test]
fn queued_undo_rechecks_the_restored_validation_source() {
    let before = config("work", VALIDATE);
    let mut lab = configured(&format!("ipv4 table hold; {before}"));
    let hold = lab.table("hold").config.table.get();
    lab.core.rt_lock_table(hold);
    let changed = config("work", &VALIDATE.replace("red", "blue"));
    assert_eq!(timed(&mut lab, &changed, Soft), Progress);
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
        assert_eq!(timed(&mut lab, &bound("work", &policy), Soft), Queued);
        let queued = lab.core.config_queue_id().unwrap();
        // A rejected request must not replace the already accepted candidate.
        assert_eq!(timed(&mut lab, &bound("spare", "import all;"), Soft), Rejected);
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

#[test]
fn timed_soft_preserves_validation_input_for_new_dynamic_neighbors() {
    let dynamic =
        |policy| config("work", policy).replace("neighbor 192.0.2.2", "neighbor range 192.0.2.0/24");
    let mut lab = Lab::new(&[&LOCAL]);
    assert_eq!(lab.configure(&dynamic(VALIDATE)), Done);

    let plain = dynamic("import all;");
    assert_eq!(timed(&mut lab, &plain, Soft), Rejected);
    assert!(lab.log_level(Level::Err).iter().any(|e| e.contains("dynamic neighbors")));

    let retained = dynamic("import all; import table;");
    assert_eq!(timed(&mut lab, &retained, Soft), Done);
    let parent = lab.proto("ib").cf.clone();
    let mut child = parent.duplicate("dyn1");
    child.parent = Some(parent);
    Rc::make_mut(child.spec_mut::<Rc<BgpConfig>>()).remote_ip = IpAddr::parse("192.0.2.2").unwrap();
    lab.run(|core| core.proto_spawn(Rc::new(child), false));
    lab.settle();
    let input = lab.channel("dyn1").in_table.unwrap();
    lab.advance(TIMEOUT);
    assert_eq!(lab.core.config_generation(), 3);
    assert_eq!(lab.channel("dyn1").in_table, Some(input));

    // Untimed soft can still rely on an existing child's retained input.
    assert_eq!(lab.commit(&plain, Soft), Done);
    assert_eq!(lab.run(Core::config_undo), Done);
}
