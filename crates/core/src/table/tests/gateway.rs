//! Ordinary unicast input on one in-memory channel.

use super::*;
use crate::attrs::{EaType, EA_BGP_INPUT, EA_BGP_MED as MED, EA_FLOW_ORIGINATOR};
use crate::channel::{InputState, Limit, LimitAction, LimitState};
use crate::cli::Cli;
use crate::filter::{AttrDef, Ty};
use crate::iface::{IfFlags, IfaUpdate, Iface, IfaceUpdate};
use crate::log::log_capture;

static BGP: ProtoClass = ProtoClass {
    id: ProtoClassId::Bgp,
    attrs: &[AttrDef::new("bgp_med", EaType::Int, Ty::Int, MED).flags(0x80)],
    ..DUMMY
};

fn setup(filter: &str, retained: bool) -> (World, TableId, ChannelId) {
    setup_with(&BGP, filter, retained)
}

fn setup_with(class: &'static ProtoClass, filter: &str, retained: bool) -> (World, TableId, ChannelId) {
    let mut w = World { core: Core::new(vec![class]) };
    w.core.evloop.now = Btime::secs(100);
    let t = w.ip4_table();
    let (p, _) = w.proto(class, "peer");
    let ch = add_channel(&mut w.core, p, t, RaMode::Undef);
    if !filter.is_empty() {
        set_filter(&mut w, ch, filter);
    }
    if retained {
        w.core.channel_setup_in_table(ch);
    }
    (w, t, ch)
}

fn set_filter(w: &mut World, ch: ChannelId, filter: &str) {
    let text = format!(
        r#"
        function forbidden() -> bool {{ return ifname = "bad"; }}
        filter check_exit {{ {filter} }}
        protocol dummy {{}}"#
    );
    let cfg = w.core.config_parse_str("gateway.conf", &text).unwrap();
    w.core.channels[ch].in_filter =
        FilterRef::Filter(cfg.root_scope.find("check_exit").unwrap().filter().unwrap());
}

fn primary(w: &mut World) -> Rc<Iface> {
    link(w, "good", 1, 24, true)
}

fn displace(w: &mut World) -> Rc<Iface> {
    link(w, "bad", 2, 28, true)
}

fn link(w: &mut World, name: &str, index: u32, len: u8, up: bool) -> Rc<Iface> {
    let mut flags = IfFlags::ADMIN_UP | IfFlags::MULTIACCESS;
    flags.set(IfFlags::LINK_UP, up);
    let i = w.core.if_update(IfaceUpdate {
        name: name.into(),
        index,
        flags,
        mtu: 1500,
        master_index: 0,
        lladdr: MacAddr::default(),
        attrs: None,
    });
    w.core.ifa_update(
        &i,
        IfaUpdate {
            prefix: NetAddr::from_ipa(gateway(0), len),
            ip: gateway(index),
            brd: gateway((1 << (32 - len)) - 1),
            opposite: IpAddr::NONE,
            scope: Scope::Universe,
            flags: IfFlags::empty(),
        },
    );
    w.core.if_end_partial_update(&i);
    i
}

fn source(w: &mut World, ch: ChannelId, path: Option<u32>) -> Rc<RteSrc> {
    w.src(ch, RteSrc::bgp_source_key(1, 1, path))
}

fn input(src: &Rc<RteSrc>, med: u32) -> Rte {
    let mut a = route(0, 7);
    a.source = Rts::Bgp;
    a.eattrs.set_int(EA_BGP_INPUT, 0, EaType::Int, 1);
    a.eattrs.set_int(MED, 0x80, EaType::Int, med);
    Rte::new(a, src)
}

fn third_party(w: &mut World, src: &Rc<RteSrc>) -> Rte {
    let mut r = input(src, 100);
    r.flags |= RteFlags::WATCHED;
    r.attrs_mut().nh[0].iface = Some(primary(w));
    r
}

fn backup(w: &mut World, t: TableId, n: &NetAddr) -> ChannelId {
    let ch = w.source(t, "spare");
    let mut attrs = route(0, 11);
    attrs.pref = 50;
    let src = w.src(ch, 1);
    w.core.rte_update(ch, n, Some(Rte::new(attrs, &src)), &src);
    ch
}

fn show(w: &World, ch: ChannelId) -> String {
    let cli = Cli::detached();
    w.core.channel_show_info(&cli, ch);
    cli.take_output()
}

fn refills(w: &World, ch: ChannelId) -> Vec<ChannelId> {
    let fake = w.core.proto_ref::<Fake>(w.core.channels[ch].proto).unwrap();
    std::mem::take(&mut fake.record.borrow_mut().refills)
}

#[test]
fn missing_gateway_requests_once_per_recovery_without_reopening_limits() {
    let (mut w, t, ch) = setup("gw = 192.0.2.18; accept;", false);
    let src = source(&mut w, ch, Some(0));
    for i in 1..=3 {
        w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
    }
    let c = &mut w.core.channels[ch];
    c.rx_limit.state = LimitState::Blocked;
    c.in_limit.state = LimitState::Blocked;
    let unrelated = displace(&mut w);
    w.run_table(t);
    assert!(refills(&w, ch).is_empty());
    let good = primary(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    w.core.if_delete(&good);
    assert!(!w.core.channel_take_refill(ch, (1, 1)));
    w.run_table(t);
    let good = primary(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    assert_eq!(w.core.channels[ch].rx_limit.state, LimitState::Blocked);
    assert_eq!(w.core.channels[ch].in_limit.state, LimitState::Blocked);
    assert!(!w.core.channel_take_refill(ch, (2, 1)));
    assert!(w.core.channel_take_refill(ch, (1, 1)));
    w.core.rte_update(ch, &net(1), None, &src);
    w.core.if_delete(&unrelated);
    w.run_table(t);
    assert!(refills(&w, ch).is_empty());
    assert!(show(&w, ch).contains("2 known missing"));
    w.core.if_delete(&good);
    w.run_table(t);
    primary(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    assert!(w.core.channel_take_refill(ch, (1, 1)));
}

#[test]
fn received_inputs_cancel_a_queued_interface_refill() {
    let (mut w, t, ch) = setup(r#"ifname = "good"; accept;"#, false);
    let src = source(&mut w, ch, None);
    for i in 1..=2 {
        w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
    }
    displace(&mut w);
    w.run_table(t);
    assert!(refills(&w, ch).is_empty());
    primary(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    w.core.rte_update_later(ch, net(1), Some(input(&src, 100)), src.clone());
    w.core.rte_update_later(ch, net(2), None, src);
    assert!(!w.core.channel_take_refill(ch, (1, 1)));
    assert!(!w.core.channel_has_input_gap(ch));
}

#[test]
fn complete_refresh_preserves_losses_of_new_and_repeated_paths() {
    let (mut w, _, ch) = setup("gw = 192.0.2.9; accept;", false);
    let src = source(&mut w, ch, None);
    for i in 1..=2 {
        w.core.rte_update_later(ch, net(i), Some(input(&src, 100)), src.clone());
    }
    let mark = w.core.channel_refresh_boundary(ch);
    let mark = w.core.channel_begin_refresh(ch, Some(mark));
    for i in 2..=3 {
        w.core.rte_update_later(ch, net(i), Some(input(&src, 100)), src.clone());
    }
    w.core.channel_complete_refresh(ch, mark);
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_none());
    for i in 2..=3 {
        assert!(w.core.gateway_gap(ch, &net(i), &src).is_some());
    }
    let mark = w.core.channel_begin_refresh(ch, None);
    w.core.channel_complete_refresh(ch, mark);
    assert!(!w.core.channel_has_input_gap(ch));
}

#[test]
fn receive_refusal_before_or_after_the_begin_marker_survives_the_end() {
    for before in [true, false] {
        let (mut w, _, ch) = setup("", true);
        let src = source(&mut w, ch, None);
        let refuse = |w: &mut World, i| {
            w.core.channels[ch].rx_limit = Limit { limit: 0, action: LimitAction::Block }.into();
            w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
            w.core.channels[ch].rx_limit = Default::default();
        };
        refuse(&mut w, 1);
        assert!(w.core.channel_take_refill(ch, (1, 1)));
        let request = w.core.channel_refresh_boundary(ch);
        if before {
            refuse(&mut w, 2);
        }
        let mark = w.core.channel_begin_refresh(ch, Some(request));
        if !before {
            assert_eq!(w.core.channels[ch].input_state, InputState::Refilling);
            refuse(&mut w, 2);
        }
        w.core.channel_complete_refresh(ch, mark);
        assert_eq!(w.core.channels[ch].input_state, InputState::Limited);
        let next = w.core.channel_begin_refresh(ch, None);
        assert_eq!(w.core.channels[ch].input_state, InputState::Refilling);
        w.core.channel_request_refill(ch);
        w.core.run_deferred();
        assert_eq!(refills(&w, ch), [ch]);
        w.core.channel_complete_refresh(ch, next);
        assert_eq!(w.core.channels[ch].input_state, InputState::Complete);
        assert!(!w.core.channel_take_refill(ch, (1, 1)));
    }
}

#[test]
fn receive_refill_rechecks_capacity_without_consuming_the_gap() {
    let (mut w, _, ch) = setup("", true);
    let src = source(&mut w, ch, None);
    w.core.channels[ch].rx_limit = Limit { limit: 1, action: LimitAction::Block }.into();
    w.core.rte_update(ch, &net(1), Some(input(&src, 100)), &src);
    w.core.rte_update(ch, &net(2), Some(input(&src, 100)), &src);
    w.core.channels[ch].rx_limit = Limit { limit: 2, action: LimitAction::Block }.into();
    w.core.channel_request_refill(ch);
    w.core.run_deferred();
    assert_eq!(refills(&w, ch), [ch]);
    w.core.rte_update_later(ch, net(3), Some(input(&src, 100)), src.clone());
    assert!(!w.core.channel_take_refill(ch, (1, 1)));
    w.core.rte_update(ch, &net(3), None, &src);
    assert!(w.core.rt_reload_channel(ch));
    w.core.run_deferred();
    assert!(refills(&w, ch).is_empty());
    assert_eq!(w.core.channels[ch].input_state, InputState::Limited);
}

#[test]
fn missing_assignment_covered_by_received_path_only() {
    for batch in [false, true] {
        let (mut w, t, ch) = setup("gw = 192.0.2.9; accept;", false);
        let a = source(&mut w, ch, None);
        let b = source(&mut w, ch, Some(0));
        let send = |w: &mut World, i, src: &Rc<RteSrc>, new| {
            if batch {
                w.core.rte_update_later(ch, net(i), new, src.clone());
            } else {
                w.core.rte_update(ch, &net(i), new, src);
            }
        };
        if batch {
            assert!(w.core.may_record(t));
        }
        let (_, log) = log_capture(|| {
            send(&mut w, 1, &a, Some(input(&a, 100)));
            send(&mut w, 1, &b, Some(input(&b, 100)));
            send(&mut w, 2, &b, Some(input(&b, 100)));
            w.core.rte_updates_done();
        });
        assert!(log.iter().any(|(_, line)| line.contains("gateway assignment failed")), "{log:?}");
        assert_eq!(w.core.tables[t].rt_count, 0);
        let text = show(&w, ch);
        assert!(text.contains("3 known missing") && text.contains("coverage unknown"), "{text}");
        assert!(text.contains("10.0.1.0/24 1/1 path none"), "{text}");

        primary(&mut w);
        w.run_table(t);
        assert_eq!(w.core.tables[t].rt_count, 0);
        assert!(show(&w, ch).contains("3 known missing"));
        send(&mut w, 1, &a, None);
        send(&mut w, 2, &b, Some(input(&b, 200)));
        w.core.rte_updates_done();
        let text = show(&w, ch);
        assert!(text.contains("1 known missing input,"), "{text}");
        assert!(text.contains("10.0.1.0/24 1/1 path 0"), "{text}");
        assert!(w.core.gateway_gap(ch, &net(1), &b).is_some());
        assert!(w.core.gateway_gap(ch, &net(1), &a).is_none());
        assert!(w.core.gateway_gap(ch, &net(2), &b).is_none());
        assert_eq!(w.core.tables[t].rt_count, 1);
        send(&mut w, 1, &b, Some(input(&b, 100)));
        w.core.rte_updates_done();
        assert!(!show(&w, ch).contains("Gateway policy"));
        assert_eq!(w.core.tables[t].rt_count, 2);
    }
}

#[test]
fn kept_gateway_failure_replays_intact_input_under_import_limit() {
    for policy in ["gw = 192.0.2.9; accept;", r#"ifname = "good"; accept;"#] {
        let (mut w, t, ch) = setup(policy, false);
        let c = &mut w.core.channels[ch];
        c.in_keep_filtered = true;
        c.in_limit = Limit { limit: 1, action: LimitAction::Block }.into();
        let src = source(&mut w, ch, Some(0));
        for i in 1..=2 {
            w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
        }
        assert_eq!(w.stats(ch).filt_routes, 2);
        assert!(!w.core.channel_has_input_gap(ch), "{}", show(&w, ch));
        primary(&mut w);
        w.run_table(t);
        assert!(refills(&w, ch).is_empty());
        assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_valid());
        assert!(w.core.channel_input(ch, &net(2), &src).unwrap().is_filtered());
        assert!(w.core.channels[ch].in_limit.has_refused);
        assert_eq!((w.stats(ch).imp_routes, w.stats(ch).filt_routes), (1, 1));
        assert!(!w.core.channel_has_input_gap(ch));
    }
}

#[test]
fn kept_gateway_failure_still_needs_rewritten_or_refused_input() {
    let policy = "if bgp_med = 100 then bgp_med = 12; gw = 192.0.2.9; accept;";
    let (mut w, t, ch) = setup(policy, false);
    let c = &mut w.core.channels[ch];
    c.in_keep_filtered = true;
    c.rx_limit = Limit { limit: 1, action: LimitAction::Block }.into();
    let src = source(&mut w, ch, None);
    for (i, med) in [(1, 100), (2, 200)] {
        w.core.rte_update_later(ch, net(i), Some(input(&src, med)), src.clone());
    }
    w.core.rte_updates_done();
    assert!(w.core.channels[ch].rx_limit.has_refused);
    assert!(w.core.channel_input(ch, &net(2), &src).is_none());
    primary(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    assert!(show(&w, ch).contains("2 known missing"));
    let kept = w.core.channel_input(ch, &net(1), &src).unwrap();
    assert!(kept.is_filtered());
    assert_eq!(kept.attrs.eattrs.get_int(MED, 0), 12);
    assert_eq!(w.stats(ch).imp_routes, 0);
}

#[test]
fn kept_gateway_failure_replays_unchanged_attributes_like_a_fresh_input() {
    let policy = "from = from; if from = 192.0.2.2 then from = 192.0.2.3; \
                  bgp_med = 100; gw = 192.0.2.9; accept;";
    let (mut w, t, ch) = setup(policy, false);
    w.core.channels[ch].in_keep_filtered = true;
    let src = source(&mut w, ch, None);
    let received = |med, from| {
        let mut r = input(&src, med);
        r.attrs_mut().from = gateway(from);
        r
    };
    for (i, med, from) in [(1, 100, 1), (2, 200, 1), (3, 100, 2)] {
        w.core.rte_update(ch, &net(i), Some(received(med, from)), &src);
        let kept = w.core.channel_input(ch, &net(i), &src).unwrap();
        assert_eq!(kept.attrs.eattrs.received_med(), Some(med));
        assert_eq!(w.core.gateway_gap(ch, &net(i), &src).is_some(), med != 100 || from == 2);
        let saved = kept.attrs.eattrs.find(EA_FLOW_ORIGINATOR).map(|a| a.val.ip());
        assert_eq!(saved, (from == 2).then_some(gateway(2)));
    }
    primary(&mut w);
    w.run_table(t);
    w.core.rte_update(ch, &net(4), Some(received(100, 1)), &src);
    let replayed = w.core.channel_input(ch, &net(1), &src).unwrap();
    let fresh = w.core.channel_input(ch, &net(4), &src).unwrap();
    assert!(replayed.is_valid());
    assert_eq!(replayed.flags, fresh.flags);
    assert_eq!(replayed.attrs, fresh.attrs);
    assert!(w.core.channel_input(ch, &net(2), &src).unwrap().is_filtered());
    assert!(w.core.channel_input(ch, &net(3), &src).unwrap().is_filtered());
}

#[test]
fn kept_gateway_failure_after_changing_only_the_watch_flag_needs_input() {
    let (mut w, t, ch) = setup(r#"gw = 192.0.2.7; ifname = "bad"; accept;"#, false);
    w.core.channels[ch].in_keep_filtered = true;
    let src = source(&mut w, ch, None);
    let mut original = input(&src, 100);
    original.attrs_mut().nh[0].iface = Some(primary(&mut w));
    let attrs = original.attrs.clone();
    w.core.rte_update(ch, &net(1), Some(original), &src);
    let kept = w.core.channel_input(ch, &net(1), &src).unwrap();
    assert_eq!(kept.attrs, attrs);
    assert_eq!(kept.flags, RteFlags::FILTERED | RteFlags::WATCHED);
    displace(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_some());
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_filtered());
}

#[test]
fn kept_gateway_failure_follows_the_last_input_in_a_batch() {
    let policy = "if preference = 100 then preference = 50; if preference = 200 then reject; \
                  gw = 192.0.2.9; accept;";
    let (mut w, t, ch) = setup(policy, false);
    w.core.channels[ch].in_keep_filtered = true;
    let src = source(&mut w, ch, None);
    // The first two replacements look identical in the table. Only
    // the last input of the first path survived policy unchanged.
    for (i, pref) in [(1, 100), (1, 50), (2, 50), (2, 100), (3, 50), (3, 200)] {
        let mut r = input(&src, 100);
        r.attrs_mut().pref = pref;
        w.core.rte_update_later(ch, net(i), Some(r), src.clone());
    }
    let gone = source(&mut w, ch, Some(0));
    let key = gone.private_id;
    let mut r = input(&gone, 100);
    r.attrs_mut().pref = 50;
    w.core.rte_update_later(ch, net(4), Some(r), gone.clone());
    w.core.rte_update_later(ch, net(4), None, gone);
    w.core.rte_updates_done();
    w.core.rt_prune_sources();
    assert!(w.core.rt_find_source(src.proto, key).is_none());
    primary(&mut w);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    assert!(show(&w, ch).contains("1 known missing input,"));
    assert!(w.core.gateway_gap(ch, &net(2), &src).is_some());
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_valid());
    for i in 2..=3 {
        assert!(w.core.channel_input(ch, &net(i), &src).unwrap().is_filtered());
    }
    assert!(w.core.tables[t].fib.find(&net(4)).is_none());
    assert_eq!(w.stats(ch).imp_updates_received, 8);
}

#[test]
fn kept_gateway_failure_releases_its_source_on_table_discard() {
    let (mut w, _, ch) = setup("gw = 192.0.2.9; accept;", false);
    w.core.channels[ch].in_keep_filtered = true;
    let src = source(&mut w, ch, Some(1));
    let (pid, key) = (src.proto, src.private_id);
    w.core.rte_update(ch, &net(1), Some(input(&src, 100)), &src);
    drop(src);
    assert!(w.core.channel_begin_in_table(ch));
    w.core.rt_prune_sources();
    assert!(w.core.rt_find_source(pid, key).is_none());
    assert_eq!(w.core.channels[ch].input_state, InputState::Gap);
}

#[test]
fn changed_exit_cannot_reuse_rewritten_med() {
    for retained in [false, true] {
        let policy = "gw = 192.0.2.9; if forbidden() && bgp_med = 100 then reject; bgp_med = 12; accept;";
        let (mut w, t, ch) = setup(policy, retained);
        let src = source(&mut w, ch, Some(7));
        let n = net(1);
        let spare = backup(&mut w, t, &n);
        let best = |w: &World| w.core.tables[t].fib.find(&n).unwrap().best().unwrap().sender(&w.core);
        primary(&mut w);
        w.core.rte_update(ch, &n, Some(input(&src, 100)), &src);
        w.run_table(t);
        assert_eq!(best(&w), ch);
        let old = w.core.channel_input(ch, &n, &src).unwrap();
        assert_eq!(old.attrs.eattrs.find(MED).unwrap().val.int(), 12);
        let bad = displace(&mut w);
        w.run_table(t);
        assert_eq!(best(&w), spare);
        assert_eq!(refills(&w, ch).len(), usize::from(!retained));
        assert_eq!(w.core.gateway_gap(ch, &n, &src).is_some(), !retained);
        if !retained {
            assert!(w.core.channel_input(ch, &n, &src).unwrap().is_unresolved());
            assert!(show(&w, ch).contains("interface changed"));
            let cli = Cli::detached();
            w.core.rt_show(
                &cli,
                crate::rtshow::RtShow { tables: vec![t], tables_set: true, ..Default::default() },
            );
            while w.core.cli_continue(&cli) {}
            let text = cli.take_output();
            assert!(text.contains("gateway policy needs the original input"), "{text}");
            w.core.if_delete(&bad);
            w.run_table(t);
            assert_eq!(best(&w), spare);
            displace(&mut w);
            w.run_table(t);
            w.core.rte_update(ch, &n, Some(input(&src, 100)), &src);
            assert!(w.core.gateway_gap(ch, &n, &src).is_none());
            assert_eq!(best(&w), spare);
        }
        w.core.rte_update(ch, &n, Some(input(&src, 200)), &src);
        assert_eq!(best(&w), ch);
        assert!(!w.core.channel_has_input_gap(ch));
    }
}

#[test]
fn direct_or_read_only_inputs_need_no_peer_update() {
    for (policy, allowed) in [
        ("", true),
        ("bgp_med = 12; accept;", true),
        ("gw = 192.0.2.9; accept;", true),
        ("if forbidden() then reject; accept;", false),
        ("if 2 = ifindex then reject; accept;", false),
        ("bgp_med = 100; if forbidden() then reject; accept;", false),
        ("if bgp_med != 100 then bgp_med = 12; if forbidden() then reject; accept;", false),
    ] {
        let (mut w, t, ch) = setup(policy, false);
        let src = source(&mut w, ch, None);
        let r = third_party(&mut w, &src);
        w.core.rte_update(ch, &net(1), Some(r), &src);
        let used = |w: &World| w.core.tables[t].fib.find(&net(1)).unwrap().best().is_some();
        assert!(used(&w), "{policy}");
        let bad = displace(&mut w);
        w.run_table(t);
        assert_eq!(used(&w), allowed, "{policy}");
        assert!(w.core.gateway_gap(ch, &net(1), &src).is_none());
        w.core.if_delete(&bad);
        w.run_table(t);
        assert!(used(&w), "{policy}");
        assert!(!w.core.channel_has_input_gap(ch));
    }
}

#[test]
fn blocked_path_still_requires_acceptance_after_policy_change() {
    let (mut w, t, ch) = setup("if forbidden() then reject; accept;", false);
    let src = source(&mut w, ch, None);
    let r = third_party(&mut w, &src);
    w.core.rte_update(ch, &net(1), Some(r), &src);
    displace(&mut w);
    w.run_table(t);
    let blocked = |w: &World| w.core.channel_input(ch, &net(1), &src).unwrap().is_unresolved();
    assert!(blocked(&w));
    w.core.channels[ch].in_filter = FilterRef::Reject;
    w.core.rt_schedule_nhu(t);
    w.run_table(t);
    assert!(blocked(&w));
    set_filter(&mut w, ch, "bgp_med = 12; reject;");
    w.core.rt_schedule_nhu(t);
    w.run_table(t);
    assert!(blocked(&w));
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_none());
    set_filter(&mut w, ch, "if bgp_med = 100 then accept; reject;");
    w.core.rt_schedule_nhu(t);
    w.run_table(t);
    assert!(!blocked(&w));
}

#[test]
fn first_rewrite_on_a_new_interface_uses_surviving_input_once() {
    let (mut w, t, ch) = setup("if forbidden() then preference = 10; accept;", false);
    let spare = backup(&mut w, t, &net(1));
    let src = source(&mut w, ch, None);
    let r = third_party(&mut w, &src);
    w.core.rte_update(ch, &net(1), Some(r), &src);
    let listener = w.listener(t, RaMode::Optimal);
    let best = |w: &World| w.core.tables[t].fib.find(&net(1)).unwrap().best().unwrap().sender(&w.core);
    assert_eq!(best(&w), ch);
    listener.log();
    let bad = displace(&mut w);
    w.run_table(t);
    let path = w.core.channel_input(ch, &net(1), &src).unwrap();
    assert!(path.is_valid());
    assert_eq!(best(&w), spare);
    assert_eq!(listener.log().len(), 1);
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_none());
    w.core.if_delete(&bad);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_unresolved());
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_some());
    assert!(listener.log().is_empty());
}

#[test]
fn rewrite_regroups_once_before_announcing_the_winner() {
    const KNOWN: u8 = 0x10;
    const TAG: u8 = 2;
    const SUPPRESSED: u8 = 1;
    thread_local! {
        static PASSES: Cell<u32> = const { Cell::new(0) };
    }
    // Emulate a selection hook with cached group membership on each route
    // and a fast path for next-hop changes on an already compared prefix.
    static GROUPED: ProtoClass = ProtoClass {
        rte: RteHooks {
            better: Some(|_, _, a, b| (a.pflags & SUPPRESSED) < (b.pflags & SUPPRESSED)),
            recalculate: Some(Recalculate::Groups(GroupSelection {
                is_needed: |routes, _, new| new.is_some() || routes[0].pflags & KNOWN == 0,
                select: |routes, new| {
                    let med = |r: &Rte| r.attrs.eattrs.get_int(MED, 0);
                    let best = routes.valid().map(med).min().unwrap();
                    if new.is_none() {
                        PASSES.with(|p| p.set(p.get() + 1));
                        assert_eq!(routes[0].pflags & Rte::NET_FLAGS, 0);
                    }
                    for r in routes.iter_mut() {
                        if med(r) == 200 {
                            assert_eq!(r.pflags, 0, "rewritten path retained its old group");
                        }
                        r.pflags = KNOWN | TAG | u8::from(med(r) > best);
                    }
                    true
                },
            })),
            ..RteHooks::EMPTY
        },
        ..BGP
    };
    let (mut w, t, ch) = setup_with(&GROUPED, "if forbidden() then bgp_med = 200; accept;", false);
    let n = net(1);
    let paths = [1, 2, 3].map(|id| source(&mut w, ch, Some(id)));
    for (src, gw, med) in [(&paths[0], 7, 100), (&paths[1], 7, 110), (&paths[2], 18, 150)] {
        let mut r = third_party(&mut w, src);
        r.attrs_mut().nh[0].gw = gateway(gw);
        r.attrs_mut().eattrs.set_int(MED, 0x80, EaType::Int, med);
        w.core.rte_update(ch, &n, Some(r), src);
    }
    let best = |w: &World| w.core.tables[t].fib.find(&n).unwrap().best().unwrap().src.clone();
    assert!(Rc::ptr_eq(&best(&w), &paths[0]));
    let listener = w.listener(t, RaMode::Optimal);
    listener.log();
    displace(&mut w);
    w.run_table(t);
    PASSES.with(|p| assert_eq!(p.get(), 1));
    assert!(Rc::ptr_eq(&best(&w), &paths[2]));
    assert_eq!(listener.log().len(), 1);
}

#[test]
fn new_exemption_releases_a_suppressed_path() {
    use crate::damping::DampingConfig;
    let (mut w, t, ch) = setup("if forbidden() then damping = false; accept;", false);
    let cf = DampingConfig { suppress: 900, ..Default::default() };
    w.core.damping_configure(ch, Some(&Rc::new(cf)));
    let src = source(&mut w, ch, None);
    let r = third_party(&mut w, &src);
    w.core.rte_update(ch, &net(1), Some(r.clone()), &src);
    w.core.rte_update(ch, &net(1), None, &src);
    w.core.rte_update(ch, &net(1), Some(r), &src);
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_damped());
    displace(&mut w);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_valid());
    assert_eq!(w.stats(ch).damp_routes, 0);
    assert_eq!(w.stats(ch).imp_routes, 1);
}

#[test]
fn policy_before_the_receive_limit_without_an_import_table() {
    for batch in [false, true] {
        let (mut w, t, ch) = setup("gw = 192.0.2.9; accept;", false);
        let src = source(&mut w, ch, None);
        for i in 1..=3 {
            w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
        }
        assert!(w.core.gateway_gap(ch, &net(2), &src).is_some());
        primary(&mut w);
        w.core.channels[ch].rx_limit = Limit { limit: 1, action: LimitAction::Block }.into();
        for i in 1..=3 {
            let r = Some(input(&src, 100));
            if batch {
                w.core.rte_update_later(ch, net(i), r, src.clone());
            } else {
                w.core.rte_update(ch, &net(i), r, &src);
            }
        }
        w.core.rte_updates_done();
        assert_eq!(w.core.tables[t].rt_count, 1);
        assert!(w.core.channels[ch].rx_limit.has_refused);
        assert!(!w.core.channel_has_input_gap(ch));
    }
}

#[test]
fn missing_input_is_separate_from_local_replay_and_incomplete_history() {
    let (mut w, t, ch) = setup("gw = 192.0.2.9; accept;", false);
    let src = source(&mut w, ch, Some(0));
    w.core.rte_update(ch, &net(1), Some(input(&src, 100)), &src);
    assert!(w.core.channel_begin_in_table(ch));
    assert_eq!(w.core.channels[ch].input_state, InputState::Gap);
    primary(&mut w);
    w.run_table(t);
    assert!(w.core.rt_reload_channel(ch));
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_some());
    w.core.channels[ch].rx_limit = Limit { limit: 0, action: LimitAction::Block }.into();
    w.core.rte_update(ch, &net(1), Some(input(&src, 100)), &src);
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_some());
    assert_eq!(w.core.channels[ch].input_state, InputState::Limited);
    w.core.rte_update(ch, &net(1), None, &src);
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_none());
    assert!(show(&w, ch).contains("coverage unknown"));
    assert_eq!(w.core.channels[ch].input_state, InputState::Limited);
}

#[test]
fn retained_assignment_replays_without_creating_a_gap() {
    let (mut w, t, ch) = setup("gw = 192.0.2.9; if forbidden() then reject; accept;", true);
    let src = source(&mut w, ch, None);
    w.core.rte_update(ch, &net(1), Some(input(&src, 100)), &src);
    assert_eq!(w.core.tables[t].rt_count, 0);
    assert_eq!(w.core.tables[w.core.channels[ch].in_table.unwrap()].rt_count, 1);
    assert!(!w.core.channel_has_input_gap(ch));
    primary(&mut w);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_valid());
    assert!(!w.core.channel_has_input_gap(ch));
}

#[test]
fn reclaimed_source_and_reopened_channel() {
    let (mut w, _, ch) = setup("gw = 192.0.2.9; accept;", false);
    let old = source(&mut w, ch, Some(0));
    let (p, key, slot) = (old.proto, old.private_id, old.global_id);
    w.core.rte_update(ch, &net(1), Some(input(&old, 100)), &old);
    let first = w.core.gateway_gap(ch, &net(1), &old).unwrap();
    let previous = w.core.channel_begin_refresh(ch, None);
    drop(old);
    w.core.rt_prune_sources();
    assert!(w.core.rt_find_source(p, key).is_none());
    let other = source(&mut w, ch, Some(4));
    assert_eq!(other.global_id, slot);
    w.core.rte_update(ch, &net(1), None, &other);
    assert!(show(&w, ch).contains("path 0"));

    w.core.protos[p].wants = Wants::empty();
    w.core.channel_init(ch);
    let new = source(&mut w, ch, Some(0));
    w.core.rte_update(ch, &net(1), None, &new);
    assert_eq!(w.core.gateway_gap(ch, &net(1), &new), Some(first));
    w.core.channel_open(ch);
    w.core.channel_complete_refresh(ch, previous);
    assert_eq!(w.core.gateway_gap(ch, &net(1), &new), Some(first));
    w.core.rte_update(ch, &net(1), None, &new);
    assert!(w.core.gateway_gap(ch, &net(1), &new).is_none());
    w.core.rte_update(ch, &net(1), Some(input(&new, 100)), &new);
    let latest = w.core.gateway_gap(ch, &net(1), &new).unwrap();
    assert!(latest.0 > first.0 && latest.1 > first.1);
}

#[test]
fn bounded_details_do_not_authorize_an_untracked_move() {
    use super::super::policy::MAX_GATEWAY_GAPS;
    fn overflow_id(text: &str) -> &str {
        let entry = text.lines().find(|line| line.contains("Last overflow:")).unwrap();
        entry.rsplit_once("gap ").unwrap().1
    }
    let count = MAX_GATEWAY_GAPS as u32;
    let stable = net(count + 1);
    let filter = format!(
        "if net = {stable} then gw = 192.0.2.18; else gw = 192.0.2.9; if forbidden() then reject; accept;"
    );
    let (mut w, t, ch) = setup(&filter, false);
    let src = source(&mut w, ch, None);
    log_capture(|| {
        for i in 0..count {
            w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
        }
    });
    w.core.rte_update(ch, &net(count + 2), Some(input(&src, 100)), &src);
    let mark = w.core.channel_begin_refresh(ch, None);
    let first = show(&w, ch);
    primary(&mut w);
    let n = net(count);
    w.core.rte_update(ch, &n, Some(input(&src, 100)), &src);
    w.core.rte_update(ch, &stable, Some(input(&src, 100)), &src);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &n, &src).unwrap().is_valid());
    let bad = displace(&mut w);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &n, &src).unwrap().is_unresolved());
    let text = show(&w, ch);
    assert!(text.contains(&format!("{count} known missing inputs")), "{text}");
    assert!(text.contains("unknown (path details limited)"), "{text}");
    assert_ne!(overflow_id(&first), overflow_id(&text));
    link(&mut w, "good", 1, 24, false);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &stable, &src).unwrap().is_unresolved());
    primary(&mut w);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &stable, &src).unwrap().is_valid());
    w.core.if_delete(&bad);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &n, &src).unwrap().is_unresolved());
    for i in 0..count {
        w.core.rte_update(ch, &net(i), None, &src);
    }
    w.core.rte_update(ch, &n, Some(input(&src, 100)), &src);
    assert!(w.core.channel_input(ch, &n, &src).unwrap().is_valid());
    let text = show(&w, ch);
    assert!(text.contains("0 known missing") && text.contains("path details limited"), "{text}");
    // The newer loss of n cannot be covered by the earlier refresh.
    w.core.channel_complete_refresh(ch, mark);
    assert!(show(&w, ch).contains("path details limited"));
    let mark = w.core.channel_begin_refresh(ch, None);
    w.core.channel_complete_refresh(ch, mark);
    assert!(!w.core.channel_has_input_gap(ch));
}

#[test]
fn fresh_input_after_renumbering_precedes_the_walk() {
    let (mut w, t, ch) = setup("gw = 192.0.2.9; if ifindex = 3 then reject; accept;", false);
    let src = source(&mut w, ch, None);
    let first = primary(&mut w);
    let announce = |w: &mut World, i| w.core.rte_update(ch, &net(i), Some(input(&src, 100)), &src);
    announce(&mut w, 1);
    announce(&mut w, 2);
    w.run_table(t);
    w.core.if_delete(&first);
    link(&mut w, "good", 2, 24, true);
    announce(&mut w, 1);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_valid());
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_none());
    assert!(w.core.channel_input(ch, &net(2), &src).unwrap().is_unresolved());
    assert!(w.core.gateway_gap(ch, &net(2), &src).is_some());
}

#[test]
fn index_change_while_link_is_down() {
    let (mut w, t, ch) = setup("gw = 192.0.2.9; if ifindex = 2 then reject; accept;", false);
    let src = source(&mut w, ch, None);
    let first = primary(&mut w);
    w.core.rte_update(ch, &net(1), Some(input(&src, 100)), &src);
    w.run_table(t);
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_valid());
    w.core.if_delete(&first);
    let next = link(&mut w, "good", 2, 24, false);
    assert!(Rc::ptr_eq(&first, &next));
    w.run_table(t);
    assert!(refills(&w, ch).is_empty());
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_unresolved());
    link(&mut w, "good", 2, 24, true);
    w.run_table(t);
    assert_eq!(refills(&w, ch), [ch]);
    assert!(w.core.channel_take_refill(ch, (1, 1)));
    assert!(w.core.channel_input(ch, &net(1), &src).unwrap().is_unresolved());
    assert!(w.core.gateway_gap(ch, &net(1), &src).is_some());
}

#[test]
fn read_only_policy_after_rewrite_needs_original_med() {
    let (mut w, t, ch) = setup("bgp_med = 12; accept;", false);
    let src = source(&mut w, ch, None);
    let r = third_party(&mut w, &src);
    assert!(w.core.may_record(t));
    for i in 1..=3 {
        w.core.rte_update_later(ch, net(i), Some(r.clone()), src.clone());
    }
    w.core.rte_updates_done();
    assert_eq!(w.core.tables[t].rt_count, 3);
    let old = w.core.channel_input(ch, &net(3), &src).unwrap();
    let id = old.id;
    let same = Rte { flags: RteFlags::WATCHED, ..Rte::new(old.attrs.clone(), &src) };
    // Change only the live filter as a soft reconfiguration does. The
    // second path is then confirmed unchanged and the third reuses its id.
    set_filter(&mut w, ch, "if forbidden() && bgp_med = 100 then reject; accept;");
    w.core.rte_update(ch, &net(2), Some(same.clone()), &src);
    assert_eq!(w.stats(ch).imp_updates_ignored, 1);
    w.core.rte_update(ch, &net(3), None, &src);
    w.core.rte_update(ch, &net(3), Some(same), &src);
    assert_eq!(w.core.channel_input(ch, &net(3), &src).unwrap().id, id);
    displace(&mut w);
    w.run_table(t);
    for i in 1..=3 {
        assert_eq!(w.core.channel_input(ch, &net(i), &src).unwrap().is_valid(), i != 1);
        assert_eq!(w.core.gateway_gap(ch, &net(i), &src).is_some(), i == 1);
    }
}

#[test]
fn interface_assignment_is_local_to_the_importing_family() {
    let (mut w, _, v4) = setup(r#"ifname = "absent"; accept;"#, false);
    let four = source(&mut w, v4, Some(0));
    let t6 = w.table("master6", NetType::Ip6, |_| {});
    let v6 = add_channel(&mut w.core, four.proto, t6, RaMode::Undef);
    w.core.channels[v6].in_filter = w.core.channels[v4].in_filter.clone();
    let six = w.src(v6, RteSrc::bgp_source_key(2, 1, Some(0)));
    let n6 = NetAddr::ip6(bird_lib::Ip6::parse("2001:db8::").unwrap(), 32);
    let mut r6 = input(&six, 100);
    r6.attrs_mut().nh[0].gw = bird_lib::Ip6::parse("2001:db8:1::9").unwrap().into();
    let policy = &w.core.channels[v6].in_filter;
    let _ = w.core.f_run(policy, &n6, &mut r6.clone(), true);
    assert!(!show(&w, v6).contains("Gateway policy"));
    w.core.rte_update(v6, &n6, Some(r6), &six);
    w.core.rte_update(v4, &net(1), Some(input(&four, 100)), &four);
    assert!(show(&w, v6).contains("2/1 path 0 (interface assignment failed"));
    w.core.rte_update(v6, &n6, None, &six);
    assert!(!show(&w, v6).contains("Gateway policy"));
    assert!(show(&w, v4).contains("1/1 path 0 (interface assignment failed"));
}
