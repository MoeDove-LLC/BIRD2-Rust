use super::*;
use crate::RADV;
use bird_core::conf::CommitResult;
use bird_testkit::Lab;

const CONFIG: &str = r#"
    neighbor table nt; neighbor table nt2;
    protocol radv r { neighbors { table nt; }; interface "test0" { router discovery; }; }
"#;

fn router() -> Lab {
    let mut lab = Lab::new(&[&RADV]);
    let iface = lab.iface("test0", 70, &["fe80::1/64"]);
    // Hold the lock so no instance can open a socket.
    lab.core.olock_acquire(Owner::Core, Radv::lock_spec(&iface), Rc::new(|_| {}));
    lab.configure(CONFIG);
    lab
}

fn radv(lab: &Lab) -> &Radv {
    lab.core.proto_ref(lab.proto("r").id).unwrap()
}

fn simulate_multicast_delay(lab: &mut Lab) -> TimerId {
    let pid = lab.proto("r").id;
    lab.core
        .with_proto(pid, |p: &mut Radv, core| {
            let i = &mut p.ifaces[p.iface_order[0]];
            // Make shutdown wait for the timer. Core rejects the invalid socket ID.
            i.sock = Some(SockId::NONE);
            i.last = Some(core.now());
            i.timer
        })
        .unwrap()
}

fn without_neighbors(config: &str) -> String {
    config.replace("neighbors { table nt; };", "").replace("router discovery;", "")
}

fn check_channels(lab: &Lab, table: Option<&str>) {
    let slot = lab.proto("r");
    let main = slot.main_channel.unwrap();
    assert!(slot.channels.contains(&main));
    assert_eq!(slot.channels.len(), 1 + usize::from(table.is_some()));
    assert_eq!(lab.core.channels[main].net_type, NetType::Ip6);
    assert!(!lab.core.channels[main].reloadable);
    let bound = radv(lab).neighbor_channel.map(|ch| {
        let c = &lab.core.channels[ch];
        assert!(slot.channels.contains(&ch));
        assert_eq!(c.proto, slot.id);
        assert!(c.reloadable);
        lab.core.tables[c.table].name.as_str()
    });
    assert_eq!(bound, table);
    for name in ["nt", "nt2"] {
        assert_eq!(lab.table(name).use_count, u32::from(table == Some(name)));
    }
}

#[test]
fn reconfigure_while_stopping_preserves_the_close_deadline() {
    let disabled = CONFIG.replace("protocol radv r {", "protocol radv r { disabled;");
    for (command, next, state, table) in [
        ("disable r", disabled.as_str(), "down", Some("nt")),
        ("disable r", &without_neighbors(&disabled), "down", None),
        ("restart r", CONFIG, "up", Some("nt")),
    ] {
        let mut lab = router();
        let timer = simulate_multicast_delay(&mut lab);
        let (old, neighbor) = (radv(&lab).id, radv(&lab).neighbor_channel.unwrap());
        lab.command(command);
        assert_eq!(lab.state("r"), "stop");
        let deadline = lab.core.timer_expires(timer);
        assert!(deadline > lab.core.now());
        assert_eq!(lab.configure(next), CommitResult::Progress);
        let p = radv(&lab);
        let i = &p.ifaces[p.iface_order[0]];
        assert!(i.closing);
        assert_eq!(i.lifetime(p.active), 0);
        assert_eq!(lab.core.timer_expires(timer), deadline);
        assert_eq!(p.neighbor_channel, Some(neighbor));
        assert_eq!(lab.core.channels[neighbor].state, ChState::Down);

        lab.advance(MIN_DELAY);
        assert_eq!(lab.state("r"), state);
        assert_eq!(lab.core.config_status().0, CommitResult::Done);
        assert!(!lab.core.protos.contains(old));
        assert!(!lab.core.channels.contains(neighbor));
        assert!(!lab.core.timer_active(timer));
        check_channels(&lab, table);
    }
}

#[test]
fn disabled_router_releases_and_reacquires_the_neighbor_table() {
    let mut lab = router();
    simulate_multicast_delay(&mut lab);
    let disabled = CONFIG.replace("protocol radv r {", "protocol radv r { disabled;");
    assert_eq!(lab.configure(&disabled), CommitResult::Progress);
    assert_eq!(lab.configure(&disabled), CommitResult::Queued);
    lab.advance(MIN_DELAY);
    assert_eq!(lab.core.config_status().0, CommitResult::Done);
    assert_eq!(lab.state("r"), "down");
    check_channels(&lab, Some("nt"));
    let old = radv(&lab).neighbor_channel.unwrap();
    lab.configure(&without_neighbors(&disabled));
    assert!(!lab.core.channels.contains(old));
    check_channels(&lab, None);
    lab.configure(&disabled);
    check_channels(&lab, Some("nt"));
    assert_eq!(lab.state("r"), "down");
}

#[test]
fn undo_of_interface_removal_while_up_restores_lifetime() {
    let mut lab = router();
    simulate_multicast_delay(&mut lab);
    let p = radv(&lab);
    let (pid, id) = (p.id, p.iface_order[0]);
    let lifetime = p.ifaces[id].lifetime(p.active);
    assert!(lifetime > 0);
    assert_eq!(lab.configure(&CONFIG.replace("test0", "other")), CommitResult::Done);
    assert!(radv(&lab).ifaces[id].closing);
    assert_eq!(lab.run(Core::config_undo), CommitResult::Done);
    let p = radv(&lab);
    assert_eq!(p.id, pid);
    assert_eq!(lab.state("r"), "up");
    assert_eq!(p.ifaces[id].lifetime(p.active), lifetime);
}

#[test]
fn neighbor_routes_follow_the_active_channel() {
    let mut lab = router();
    let learn = |lab: &mut Lab, lifetime| {
        let pid = radv(lab).id;
        lab.core
            .with_proto(pid, |p: &mut Radv, core| {
                p.receive_ra(core, p.iface_order[0], IpAddr::parse("fe80::2").unwrap(), lifetime);
            })
            .unwrap();
        lab.settle();
        assert_eq!(lab.table("master6").rt_count, 0);
    };
    let (old, timer) = (radv(&lab).id, radv(&lab).routers_timer);
    let neighbor = radv(&lab).neighbor_channel.unwrap();
    learn(&mut lab, 30);
    assert!(lab.core.timer_active(timer));
    let invalid = CONFIG.replace("neighbors { table nt; };", "");
    assert_eq!(lab.config_error(&invalid), "Router discovery requires neighbor channel");
    assert_eq!(lab.routes("nt"), ["fe80::2%70 [r]"]);
    lab.configure(&CONFIG.replace("table nt; };", "table nt; import none; };"));
    assert_eq!(lab.table("nt").rt_count, 0);
    assert_eq!(lab.configure(CONFIG), CommitResult::Done);
    assert_eq!(radv(&lab).id, old);
    assert_eq!(radv(&lab).neighbor_channel, Some(neighbor));
    assert_eq!(lab.table("nt").rt_count, 1);

    lab.configure(&CONFIG.replace("table nt; };", "table nt2; };"));
    assert!(!lab.core.protos.contains(old));
    assert!(!lab.core.channels.contains(neighbor));
    assert!(!lab.core.timer_active(timer));
    check_channels(&lab, Some("nt2"));
    learn(&mut lab, 60);
    lab.advance(Btime::secs(31));
    assert_eq!(lab.table("nt").rt_count, 0);
    assert_eq!(lab.table("nt2").rt_count, 1);
    lab.advance(Btime::secs(30));
    assert_eq!(lab.table("nt2").rt_count, 0);
    learn(&mut lab, 60);
    learn(&mut lab, 0);
    assert_eq!(lab.table("nt2").rt_count, 0);

    for (next, table) in [(without_neighbors(CONFIG), None), (CONFIG.into(), Some("nt"))] {
        let old = radv(&lab).id;
        lab.configure(&next);
        assert!(!lab.core.protos.contains(old));
        check_channels(&lab, table);
    }
}
