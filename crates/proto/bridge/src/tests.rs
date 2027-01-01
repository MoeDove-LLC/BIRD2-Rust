use super::*;
use bird_core::sys::netlink::bridge::{dump_fdb, Fdb};
use bird_core::sys::testns::cmd;
use bird_proto_kernel::DEVICE;
use bird_testkit::{Lab, DUMMY};

/// When entries which replace one another are refused, the first one stays.
#[test]
fn refused_requests() {
    let entry = |port| Entry { mac: MacAddr([2, 0, 0, 0, 0, 1]), vid: 0, port, generation: 1, tunnel: None };
    let refused_of = |answers: [bool; 3]| {
        let requests = Requests::default();
        let sent = [(entry(2), Some(entry(1))), (entry(3), Some(entry(2))), (entry(4), Some(entry(3)))];
        requests.sent.borrow_mut().extend(sent);
        answers.into_iter().for_each(|a| requests.answer(a));
        requests.refused.take().into_iter().map(|(e, old)| (e.port, old.unwrap().port)).collect::<Vec<_>>()
    };
    assert!(refused_of([true, true, true]).is_empty());
    assert_eq!(refused_of([false, true, true]), [(2, 1)]);
    assert_eq!(refused_of([true, false, false]), [(3, 2), (4, 2)]);
    assert_eq!(refused_of([false, false, false]), [(2, 1), (3, 1), (4, 1)]);
}

/// No Device protocol or sockets. The bridge stays down so the tests can
/// deliver a delayed request between changes of the simulated interfaces.
mod memory {
    use super::*;
    use bird_core::sys::netlink::bridge::{PortVlans, VlanInfo, VlanTunnel};

    fn lab() -> (Lab, ProtoId) {
        let mut lab = Lab::new(&[&BRIDGE]);
        lab.configure(
            r#"eth table et; protocol bridge b { bridge device "br0";
            vlan filtering; scan time 0 s; eth { table et; import all; }; }"#,
        );
        lab.iface_flags("br0", 1, IfFlags::empty(), &[]);
        lab.iface_flags("br1", 2, IfFlags::empty(), &[]);
        let id = lab.channel("b").proto;
        (lab, id)
    }

    fn port(core: &mut Core, name: &str, master: u32) -> Rc<Iface> {
        port_at(core, name, master, 11)
    }

    fn port_at(core: &mut Core, name: &str, master: u32, index: u32) -> Rc<Iface> {
        let i = core.if_update(IfaceUpdate {
            name: name.into(),
            index,
            flags: IfFlags::empty(),
            mtu: 1500,
            master_index: master,
            lladdr: MacAddr::default(),
            attrs: None,
        });
        core.if_end_partial_update(&i);
        i
    }

    fn mapping(master: u32, vni: u32) -> Vec<Event> {
        let port = PortVlans {
            ifindex: 11,
            master,
            vlans: vec![VlanInfo { vid: 10, flags: 0 }],
            tunnels: vec![VlanTunnel { vid: 10, vni, flags: 0 }],
        };
        vec![Event::Vlans { new: true, port }]
    }

    fn enable_scan_timer(b: &mut Bridge, core: &mut Core) -> TimerId {
        let timer = core.timer_new(Owner::Proto(b.id), Btime::ZERO, Btime::ZERO, Rc::new(|_| {}));
        b.timer = Some(timer);
        b.ready = true;
        timer
    }

    fn scan_with_mapping(b: &mut Bridge, core: &mut Core, fdb: Option<Fdb>, complete: bool, vni: u32) {
        b.scan_with_readers(
            core,
            |c, visit| {
                visit(c, None);
                if let Some(fdb) = fdb {
                    visit(c, Some(Event::Fdb { new: true, fdb }));
                }
                complete
            },
            |b, c| {
                b.learn_vlans(c, mapping(1, vni));
                true
            },
        );
    }

    fn entry(i: &Iface) -> Entry {
        Entry {
            mac: MacAddr([2, 0, 0, 0, 0, 1]),
            vid: 10,
            port: i.index.get(),
            generation: i.attachment_generation(),
            tunnel: None,
        }
    }

    #[test]
    fn open_retry_rechecks_the_device_and_preserves_the_earlier_deadline() {
        let (mut lab, id) = lab();
        // An ordinary interface makes the recheck stop before any socket is opened.
        lab.iface("br0", 1, &[]);
        let deadline = lab
            .core
            .with_proto::<Bridge, _>(id, |b, core| {
                b.failure = None;
                b.retry_open(core);
                core.timer_expires(b.timer.unwrap())
            })
            .unwrap();
        lab.advance(Btime::millis(500));
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                b.retry_open(core);
                assert_eq!(core.timer_expires(b.timer.unwrap()), deadline);
            })
            .unwrap();
        lab.advance(Btime::millis(600));
        let b = lab.core.proto_ref::<Bridge>(id).unwrap();
        assert!(b.failure.as_deref().is_some_and(|s| s.contains("not a bridge")));
        assert!(!lab.core.timer_active(b.timer.unwrap()));
    }

    #[test]
    fn asynchronous_failures_wake_a_zero_period_scan() {
        let (mut lab, id) = lab();
        let (timer, event) = lab
            .core
            .with_proto::<Bridge, _>(id, |b, core| {
                let i = port(core, "vx0", 1);
                b.start_scans(core);
                b.ready = true;
                b.learn_vlans(core, mapping(1, 1010));
                let (timer, event) = (b.timer.unwrap(), b.retry_event.unwrap());
                let (_, mut k) = b.kernel(core);
                k.mode = WriteMode::Snapshot;
                let mut e = entry(&i);
                for n in 1..=2 {
                    e.mac.0[5] = n;
                    assert!(k.send(FdbOp::Add, &e, None));
                }
                // With an empty KernelLink, the in-memory batch reports ENOTCONN.
                assert!(core.krt_flush());
                assert_eq!(b.requests.refused.borrow().len(), 2);
                assert!(core.event_active(event));
                assert!(!core.timer_active(timer));
                (timer, event)
            })
            .unwrap();
        lab.settle();
        assert!(lab.core.timer_active(timer));
        assert!(!lab.core.event_active(event));
        lab.advance(Btime::secs(2));
        let b = lab.core.proto_ref::<Bridge>(id).unwrap();
        assert!(b.requests.refused.borrow().is_empty());
        assert!(lab.core.timer_active(timer), "an incomplete retry must schedule the next one");
        lab.command("disable b");
        assert!(!lab.core.timer_active(timer) && !lab.core.event_active(event));
    }

    #[test]
    fn a_wrong_source_vni_blocks_both_halves_of_a_remote_entry() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let i = port(core, "vx0", 1);
                let request = VlanRequest::new(i.clone(), id, true, vec![(10, 1010)]);
                b.vlan_request(core, &request);
                b.learn_vlans(core, mapping(1, 1010));
                let e = entry(&i);
                let wrong = Tunnel { dst: IpAddr::parse("192.0.2.1"), src_vni: 2020, vni: 3030 };
                let master = Wanted { entry: e.clone(), needs_vlan: true };
                let tunnel = Wanted { entry: Entry { tunnel: Some(wrong), ..e.clone() }, needs_vlan: true };
                let (db, mut k) = b.kernel(core);
                k.mode = WriteMode::Snapshot;
                db.set_route(&mut k, e.mac, e.vid, Some(master), Some(tunnel));
                db.scan_begin();
                db.scan_end(&mut k);
                assert!(b.requests.sent.borrow().is_empty());
            })
            .unwrap();
    }

    #[test]
    fn a_failed_vlan_write_does_not_block_learning_on_other_ports() {
        let (mut lab, id) = lab();
        let vx = port(&mut lab.core, "vx0", 1);
        let other = port_at(&mut lab.core, "other", 1, 12);
        lab.core.proto_notify_state(id, PState::Up);
        lab.settle();
        let ch = lab.proto("b").channels[0];
        let pending = entry(&vx);
        let mut fdb = entry(&other).to_kernel();
        fdb.kind = FdbKind::Dynamic;
        fdb.mac.0[5] = 2;
        let net = NetAddr::Eth { mac: fdb.mac, vid: fdb.vid };
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                b.start_scans(core);
                b.ready = true;
                b.vlan_request(core, &VlanRequest::new(vx, id, true, vec![(10, 1010)]));
                b.withdrawals.insert(pending.clone(), Withdrawal::Deferred(10));
            })
            .unwrap();
        for (complete, present, expected) in [(true, true, true), (false, false, true), (true, false, false)]
        {
            lab.core
                .with_proto::<Bridge, _>(id, |b, core| {
                    let timer = b.timer.unwrap();
                    core.timer_stop(timer);
                    // The disconnected link refuses the change on vx0.
                    scan_with_mapping(b, core, present.then(|| fdb.clone()), complete, 2020);
                    assert!(core.timer_active(timer));
                    assert_eq!(b.withdrawals.get(&pending), Some(&Withdrawal::Deferred(10)));
                })
                .unwrap();
            lab.settle();
            assert_eq!(learned(&lab.core, id, ch, &net).is_some(), expected);
        }
    }

    #[test]
    fn only_the_failed_port_waits_for_its_first_usable_snapshot() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let vx = port(core, "vx0", 1);
                let blocked = entry(&vx);
                let mut other = entry(&port_at(core, "other", 1, 12));
                other.mac.0[5] = 2;
                let timer = enable_scan_timer(b, core);
                b.vlan_request(core, &VlanRequest::new(vx, id, true, vec![(10, 1010)]));
                let (db, mut k) = b.kernel(core);
                for e in [&blocked, &other] {
                    let w = Wanted { entry: e.clone(), needs_vlan: e == &blocked };
                    db.set_route(&mut k, e.mac, e.vid, Some(w), None);
                }
                for vni in [2020, 2020, 1010] {
                    core.timer_stop(timer);
                    scan_with_mapping(b, core, Some(blocked.to_kernel()), true, vni);
                    // The disconnected link rejects the independent add on every pass.
                    let sent = b.requests.sent.borrow();
                    assert_eq!(sent.len(), 1);
                    assert_eq!(sent[0].0, other);
                    assert!(b.withdrawals.is_empty());
                    assert_eq!(core.timer_active(timer), vni != 1010);
                }
                b.finish_requests(core);
                let (db, mut k) = b.kernel(core);
                k.mode = WriteMode::Snapshot;
                db.flush(&mut k);
                assert_eq!(k.withdrawals.get(&blocked), Some(&Withdrawal::Failed(10)));
            })
            .unwrap();
    }

    #[test]
    fn a_move_from_a_failed_port_waits_for_the_scan_backoff() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let vx = port(core, "vx0", 1);
                let old = entry(&vx);
                let new = entry(&port_at(core, "other", 1, 12));
                let wanted = |e: &Entry| Some(Wanted { entry: e.clone(), needs_vlan: false });
                let timer = enable_scan_timer(b, core);
                b.vlan_request(core, &VlanRequest::new(vx, id, true, vec![(10, 1010)]));
                let (db, mut k) = b.kernel(core);
                db.set_route(&mut k, old.mac, old.vid, wanted(&old), None);
                scan_with_mapping(b, core, Some(old.to_kernel()), true, 1010);
                scan_with_mapping(b, core, Some(old.to_kernel()), true, 2020);
                core.timer_stop(timer);
                let (db, mut k) = b.kernel(core);
                db.set_route(&mut k, new.mac, new.vid, wanted(&new), None);
                assert_eq!(core.timer_remains(timer), OVERRUN_DELAY);

                // The next dump still sees the old master. Charge a fixed scan cost.
                core.timer_stop(timer);
                b.learn_vlans(core, mapping(1, 2020));
                b.add_vlans(core, true);
                let (db, mut k) = b.kernel(core);
                k.mode = WriteMode::Snapshot;
                db.scan_begin();
                db.scan(&mut k, &old, true, false);
                db.scan_end(&mut k);
                assert!(k.requests.sent.borrow().is_empty());
                assert!(!b.remove_vlans(core));
                b.scan_cost = Btime::millis(200);
                b.rescan(core);
                assert_eq!(core.timer_remains(timer), Btime::secs(2));
                scan_with_mapping(b, core, Some(old.to_kernel()), true, 1010);
                assert_eq!(b.requests.sent.borrow().front(), Some(&(new, Some(old))));
            })
            .unwrap();
    }

    #[test]
    fn a_port_waiting_for_initial_sync_may_get_its_first_mac_later() {
        for replace in [true, false] {
            let (mut lab, id) = lab();
            lab.core
                .with_proto::<Bridge, _>(id, |b, core| {
                    let mut vx = port(core, "vx0", 1);
                    b.ready = true;
                    b.vlan_request(core, &VlanRequest::new(vx.clone(), id, true, vec![(10, 1010)]));
                    scan_with_mapping(b, core, None, true, 2020);
                    if replace {
                        core.if_delete(&vx);
                        vx = port(core, "vx0", 1);
                        b.vlan_request(core, &VlanRequest::new(vx.clone(), id, true, vec![(10, 1010)]));
                    }
                    let e = entry(&vx);
                    let (db, mut k) = b.kernel(core);
                    let master = Wanted { entry: e.clone(), needs_vlan: true };
                    db.set_route(&mut k, e.mac, e.vid, Some(master), None);
                    scan_with_mapping(b, core, Some(e.to_kernel()), true, 1010);
                    assert!(b.requests.sent.borrow().is_empty() && b.withdrawals.is_empty());
                    let (db, mut k) = b.kernel(core);
                    k.mode = WriteMode::Snapshot;
                    db.flush(&mut k);
                    assert_eq!(k.withdrawals.contains_key(&e), !replace);
                })
                .unwrap();
        }
    }

    #[test]
    fn after_a_refused_takeover_import_only_the_current_learning() {
        for current in [Some(11), Some(12), None] {
            let (mut lab, id) = lab();
            let i = port(&mut lab.core, "vx0", 1);
            port_at(&mut lab.core, "other", 1, 12);
            // Bring up just the in-memory channel and feed.
            lab.core.proto_notify_state(id, PState::Up);
            lab.settle();
            let e = entry(&i);
            let net = NetAddr::Eth { mac: e.mac, vid: e.vid };
            let ch = lab.proto("b").channels[0];
            let learned_port = |core: &Core| {
                let r = learned(core, id, ch, &net)?;
                Some(r.attrs.nh.first()?.iface.as_ref()?.index.get())
            };
            lab.core
                .with_proto::<Bridge, _>(id, |b, core| {
                    b.start_scans(core);
                    b.ready = true;
                    b.learn_vlans(core, mapping(1, 1010));
                    b.import(core, e.mac, e.vid, FdbKind::Dynamic, &i);
                    assert_eq!(learned_port(core), Some(11));
                    // The competing export has gone by the time the timer fires.
                    // A fresh complete read is the only source of the next import.
                    let mut fdb = e.to_kernel();
                    fdb.kind = FdbKind::Dynamic;
                    let hook = proto_hook(id, move |b: &mut Bridge, core| {
                        let fdb = current.map(|ifindex| Fdb { ifindex, ..fdb.clone() });
                        scan_with_mapping(b, core, fdb, true, 1010);
                    });
                    core.timer_free(b.timer.take().unwrap());
                    b.timer = Some(core.timer_new(Owner::Proto(id), Btime::ZERO, Btime::ZERO, hook));
                    let (_, mut k) = b.kernel(core);
                    k.mode = WriteMode::Snapshot;
                    assert!(k.send(FdbOp::Add, &e, None));
                    assert!(core.krt_flush());
                    assert_eq!(learned_port(core), None);
                })
                .unwrap();
            lab.settle();
            lab.advance(Btime::secs(2));
            assert_eq!(learned_port(&lab.core), current);
        }
    }

    #[test]
    fn withdrawal_never_restores_a_replacement_port() {
        for all in [true, false] {
            for name in ["vx0", "vx1"] {
                let (mut lab, id) = lab();
                lab.core
                    .with_proto::<Bridge, _>(id, |b, core| {
                        let old = port(core, "vx0", 1);
                        let update = VlanRequest::new(old.clone(), id, true, vec![(10, 1010)]);
                        let list = if all { vec![] } else { vec![(10, 1010)] };
                        let withdraw = VlanRequest::new(old.clone(), id, false, list);
                        b.vlan_request(core, &update);
                        b.learn_vlans(core, mapping(1, 2020));
                        for c in b.vlans.additions() {
                            b.vlans.done(&c, true);
                        }
                        b.vlan_request(core, &withdraw);
                        let restore = b.vlans.removals().pop().unwrap();
                        assert_eq!(restore.new.vni, Some(2020));
                        core.if_delete(&old);
                        let new = port(core, name, 1);
                        assert_ne!(restore.generation, new.attachment_generation());
                        b.vlan_request(core, &update);
                        b.learn_vlans(core, mapping(1, 9010));
                        assert!(b.vlans.additions().is_empty() && b.vlans.removals().is_empty());
                        let current = VlanRequest::new(new.clone(), id, true, vec![(10, 9010)]);
                        b.vlan_request(core, &current);
                        b.vlan_request(core, &withdraw);
                        b.vlans.done(&restore, true);
                        assert!(b.vlans.is_active(11, new.attachment_generation(), 10, Some(9010)));
                        assert!(!b.vlans.is_active(11, new.attachment_generation(), 10, Some(1010)));
                    })
                    .unwrap();
            }
        }
    }

    #[test]
    fn final_read_releases_only_same_generation_withdrawals() {
        for replace in [false, true] {
            let (mut lab, id) = lab();
            lab.core
                .with_proto::<Bridge, _>(id, |b, core| {
                    let i = port(core, "vx0", 1);
                    let e = entry(&i);
                    b.db.synced = true;
                    b.vlans.read_complete = false;
                    assert!(!b.kernel(core).1.send(FdbOp::Delete, &e, None));
                    let mut attempts = 0;
                    let mut sent = vec![];
                    b.finish_writes(
                        core,
                        |b, core| {
                            attempts += 1;
                            if attempts == 1 {
                                return false;
                            }
                            if replace {
                                core.if_delete(&i);
                                port(core, "vx0", 1);
                            }
                            b.learn_vlans(core, mapping(1, 1010));
                            true
                        },
                        |_, e| sent.push(e.clone()),
                    );
                    assert_eq!(attempts, 2);
                    assert_eq!(sent.contains(&e), !replace);
                    assert!(b.vlans.read_complete);
                })
                .unwrap();
        }
    }

    #[test]
    fn shutdown_issues_an_exact_unsent_flood_delete_before_releasing_vlans() {
        for (master, vni, issued, expected) in
            [(1, 1010, false, true), (1, 1010, true, false), (1, 9010, false, false), (2, 1010, false, false)]
        {
            let (mut lab, id) = lab();
            lab.core
                .with_proto::<Bridge, _>(id, |b, core| {
                    let i = port(core, "vx0", 1);
                    let request = VlanRequest::new(i.clone(), id, true, vec![(10, 1010)]);
                    b.vlan_request(core, &request);
                    b.learn_vlans(core, mapping(1, 1010));
                    b.ready = true;
                    let tunnel = Tunnel { dst: IpAddr::parse("192.0.2.1"), src_vni: 1010, vni: 5010 };
                    let e = Entry { mac: MacAddr::default(), tunnel: Some(tunnel), ..entry(&i) };
                    let (db, mut k) = b.kernel(core);
                    db.set_flood(&mut k, 10, 1, Some(Wanted { entry: e.clone(), needs_vlan: true }));
                    db.scan_begin();
                    db.scan(&mut k, &e, true, false);
                    db.scan_end(&mut k);
                    b.vlans.read_complete = issued;
                    let (db, mut k) = b.kernel(core);
                    // When issued, the disconnected link returns a failed receipt.
                    db.set_flood(&mut k, 10, 1, None);
                    let reason = if issued { Withdrawal::Failed(10) } else { Withdrawal::Deferred(10) };
                    assert_eq!(b.withdrawals.get(&e.withdrawal_key()), Some(&reason));
                    let mut attempts = 0;
                    let mut sent = vec![];
                    b.finish_writes(
                        core,
                        |b, c| {
                            attempts += 1;
                            if attempts == 1 {
                                return false;
                            }
                            b.learn_vlans(c, mapping(master, vni));
                            true
                        },
                        |k, e| {
                            assert!(k.has_vlan(e, Some(tunnel.src_vni)));
                            sent.push(e.clone());
                        },
                    );
                    assert_eq!(attempts, 2);
                    assert_eq!(sent, expected.then_some(e.clone()).into_iter().collect::<Vec<_>>());
                    assert!(!b.kernel(core).1.has_vlan(&e, Some(tunnel.src_vni)));
                })
                .unwrap();
        }
    }

    #[test]
    fn unfiltered_copy_cache_expires_with_the_port_attachment() {
        let mut lab = Lab::new(&[&BRIDGE]);
        lab.configure(
            r#"eth table et; protocol bridge b { bridge device "br0";
            scan time 0 s; eth { table et; }; }"#,
        );
        lab.iface_flags("br0", 1, IfFlags::empty(), &[]);
        let id = lab.channel("b").proto;
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let old = port(core, "vx0", 1);
                b.learn_vlans(core, mapping(1, 1010));
                b.membership_read = Some((core.if_generation(), true));
                assert!(b.kernel(core).1.members_known);
                core.if_delete(&old);
                let new = port(core, "vx0", 1);
                let e = Entry { vid: 0, ..entry(&new) };
                assert!(b.vlans.members(e.port, e.generation, BATCH_MAX).is_none());
                let (_, mut k) = b.kernel(core);
                assert!(!k.members_known);
                assert!(!k.may_write_copies(&e, None, &new));
            })
            .unwrap();
    }

    #[test]
    fn failed_vlan_change_waits_for_a_read_and_never_retries_on_a_replacement() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let i = port(core, "vx0", 1);
                let r = VlanRequest::new(i.clone(), id, true, vec![(10, 1010)]);
                b.vlan_request(core, &r);
                b.learn_vlans(core, mapping(1, 2020));
                let mut writes = 0;
                assert!(!b.apply_vlans(core, b.vlans.additions(), true, |_, _| {
                    writes += 1;
                    false
                }));
                assert_eq!(writes, 1);
                b.learn_vlans(core, mapping(1, 2020));
                assert!(b.apply_vlans(core, b.vlans.additions(), true, |_, _| true));
                b.vlans.withdraw_all();
                assert!(!b.apply_vlans(core, b.vlans.removals(), false, |_, _| false));
                b.learn_vlans(core, mapping(1, 1010));
                let pending = b.vlans.removals();
                assert_eq!(pending[0].new.vni, Some(2020));
                core.if_delete(&i);
                port(core, "vx0", 1);
                b.apply_vlans(core, pending, false, |_, _| panic!("stale write"));
                b.learn_vlans(core, mapping(1, 9010));
                assert!(b.vlans.removals().is_empty());
            })
            .unwrap();
    }

    #[test]
    fn each_incomplete_read_keeps_the_reload_and_arms_a_retry() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let i = port(core, "vx0", 1);
                let request = VlanRequest::new(i.clone(), id, true, vec![(10, 1010)]);
                b.vlan_request(core, &request);
                let timer = enable_scan_timer(b, core);
                b.reloading = true;
                let e = entry(&i);
                b.withdrawals.insert(e.clone(), Withdrawal::Failed(10));
                for (fdb, vlans) in [(false, true), (true, false), (false, false)] {
                    core.timer_stop(timer);
                    b.scan_with_readers(
                        core,
                        |_, _| fdb,
                        |b, core| {
                            if vlans {
                                b.learn_vlans(core, mapping(1, 1010));
                            } else {
                                b.vlans.read_complete = false;
                            }
                            vlans
                        },
                    );
                    assert_eq!(b.kernel(core).1.has_vlan(&e, None), vlans);
                    assert!(b.reloading && !b.db.synced && b.withdrawals.contains_key(&e));
                    assert!(core.timer_active(timer));
                    assert!(core.timer_remains(timer) >= OVERRUN_DELAY);
                }
            })
            .unwrap();
    }

    #[test]
    fn incomplete_vlan_read_defers_live_withdrawals() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let i = port(core, "vx0", 1);
                let request = VlanRequest::new(i.clone(), id, true, vec![(10, 1010)]);
                b.vlan_request(core, &request);
                b.learn_vlans(core, mapping(1, 1010));
                let e = entry(&i);
                assert!(b.kernel(core).1.has_vlan(&e, None));
                b.vlans.read_complete = false;
                let (_, mut k) = b.kernel(core);
                assert!(!k.has_vlan(&e, None));
                assert!(!k.send(FdbOp::Delete, &e, None));
                assert!(b.withdrawals.contains_key(&e));
                b.learn_vlans(core, mapping(1, 1010));
                assert!(b.kernel(core).1.has_vlan(&e, None));
            })
            .unwrap();
    }

    #[test]
    fn requests_and_writes_belong_to_one_attachment() {
        let (mut lab, id) = lab();
        lab.core
            .with_proto::<Bridge, _>(id, |b, core| {
                let old = port(core, "vx0", 1);
                let generation = old.generation();
                let request = VlanRequest::new(old.clone(), id, true, vec![(10, 1010)]);
                let e = Entry {
                    mac: MacAddr::default(),
                    vid: 10,
                    port: 11,
                    generation: old.attachment_generation(),
                    tunnel: None,
                };
                b.vlan_request(core, &request);
                port(core, "vx0", 2);
                assert!(request.port(core, 1).is_none());
                let other = VlanRequest::new(old.clone(), id, true, vec![(10, 1010)]);
                port(core, "vx0", 1);
                assert_eq!(old.generation(), generation);
                assert!(request.port(core, 1).is_none() && other.port(core, 1).is_none());
                b.learn_vlans(core, mapping(1, 9010));
                assert!(b.vlans.additions().is_empty());
                let (_, mut k) = b.kernel(core);
                k.mode = WriteMode::Snapshot;
                assert!(!k.send(FdbOp::Add, &e, None));
                assert!(k.send(FdbOp::Delete, &e, None));
                assert!(b.requests.sent.borrow().is_empty() && b.withdrawals.is_empty());
                let current = entry(&old);
                let request = VlanRequest::new(old, id, true, vec![(10, 1010)]);
                b.vlan_request(core, &request);
                b.learn_vlans(core, mapping(2, 9010));
                assert!(b.vlans.additions().is_empty() && b.vlans.removals().is_empty());
                assert!(b.find_port(core, 11).iface.is_none());
                let (_, mut k) = b.kernel(core);
                k.mode = WriteMode::Snapshot;
                assert!(!k.send(FdbOp::Add, &current, None));
                assert!(k.send(FdbOp::Delete, &current, None));
                assert!(b.requests.sent.borrow().is_empty() && b.withdrawals.is_empty());
            })
            .unwrap();
    }
}

fn setup_bridge() {
    cmd("ip link add br0 type bridge");
    for port in ["d0", "d1"] {
        cmd(&format!("ip link add {port} type dummy"));
        cmd(&format!("ip link set {port} master br0 up"));
    }
    cmd("ip link set br0 up");
    cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static");
}

/// Use the real FDB and protocol hooks. Only the order of delivery is controlled here.
fn local_bridge() -> Lab {
    static OBSERVER: ProtoClass = ProtoClass {
        init: |core, id, cf| {
            core.proto_add_channel(id, &cf.channels[0]);
            core.protos[id].wants = Wants::ROUTES;
            (DUMMY.init)(core, id, cf)
        },
        ..DUMMY
    };
    setup_bridge();
    let mut lab = Lab::new(&[&BRIDGE, &DEVICE, &OBSERVER]);
    lab.configure(
        r#"eth table et; protocol device {}
        protocol bridge b { bridge device "br0"; scan time 0 s;
            eth { table et; import where kbr_source = KBR_SRC_STATIC; };
        }
        protocol dummy observer { eth { table et; export all; }; }"#,
    );
    let ch = lab.proto("b").channels[0];
    lab.run_until("initial scan", |c| c.channels[ch].stats.imp_routes == 1);
    lab.settle();
    lab
}

fn static_entry(lab: &mut Lab, name: &str) -> Fdb {
    lab.run(|c| {
        let br = c.if_find_by_name("br0").unwrap().index.get();
        let port = c.if_find_by_name(name).unwrap().index.get();
        let (events, true) = c.krt_dump_all(&dump_fdb(br)).unwrap() else { panic!("incomplete dump") };
        let local = |e| {
            let Event::Fdb { fdb, .. } = e else { return None };
            (fdb.kind == FdbKind::Static && fdb.vid == 0 && fdb.ifindex == port).then_some(fdb)
        };
        events.into_iter().find_map(local).unwrap()
    })
}

bird_core::sys::netns_tests! {
    fn failed_vlan_copy_scan_is_retried() {
        setup_bridge();
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev d1 master extern_learn vlan 1");
        let mut lab = Lab::new(&[&BRIDGE, &DEVICE, &bird_proto_static::STATIC]);
        lab.configure(r#"eth table et; protocol device {}
            protocol static st { disabled; eth { table et; }; route eth 02:00:00:00:00:09 via "d0"; }
            protocol bridge b { bridge device "br0"; scan time 0 s;
                eth { table et; import where kbr_source = KBR_SRC_STATIC; export all; };
            }"#);
        lab.advance(Btime::secs(1));
        let id = lab.channel("b").proto;
        let entry = || cmd("/sbin/bridge fdb show").lines().filter(|l| l.starts_with("02:00:00:00:00:09 "))
            .map(|l| l.trim().to_string()).collect::<Vec<_>>();
        let foreign = entry();
        assert_eq!(foreign.len(), 1);
        lab.run(|c| c.krt_unwatch(id));
        let link = std::mem::take(&mut lab.core.krt);
        lab.command("enable st");
        lab.core.krt = link;
        assert_eq!(entry(), foreign);
        let before = lab.routes("et");
        assert_eq!(before.len(), 2);
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        lab.run(|c| c.with_proto::<Bridge, _>(id, |b, c| {
            // Only the VLAN read after a complete FDB dump fails.
            let (dump, true) = c.krt_dump_all(&dump_fdb(b.index())).unwrap() else { panic!("incomplete FDB") };
            let link = std::mem::take(&mut c.krt);
            b.scan_with(c, |c, handler| {
                handler(c, None);
                for e in dump { handler(c, Some(e)); }
                true
            });
            c.krt = link;
        }).unwrap());
        lab.settle();
        assert_eq!(lab.routes("et"), before);
        assert_eq!(entry(), foreign);
        lab.advance(Btime::secs(2));
        assert_eq!(lab.routes("et").len(), 1);
        assert_eq!(entry(), foreign);
        cmd("/sbin/bridge fdb del 02:00:00:00:00:09 dev d1 master vlan 1");
        lab.command("reload in b");
        lab.advance(Btime::secs(1));
        assert_eq!(entry().len(), 2);
        lab.command("disable st");
        assert!(entry().is_empty());
    }

    fn failed_withdrawal_after_learned_move() {
        setup_bridge();
        cmd("/sbin/bridge vlan add dev d0 vid 6");
        let mut lab = Lab::new(&[&BRIDGE, &DEVICE, &bird_proto_static::STATIC]);
        lab.configure(r#"eth table et; protocol device {}
            protocol static st { eth { table et; }; route eth 02:00:00:00:00:09 via "d0"; }
            protocol bridge b { bridge device "br0"; scan time 0 s; eth { table et; import none; export all; }; }"#);
        let advance = |lab: &mut Lab| lab.advance(Btime::secs(2));
        advance(&mut lab);
        let id = lab.channel("b").proto;
        let entries = || cmd("/sbin/bridge fdb show").lines().filter(|l| l.starts_with("02:00:00:00:00:09 "))
            .map(|l| l.trim().to_string()).collect::<std::collections::BTreeSet<_>>();
        let original = entries();
        assert!(original.iter().any(|l| l.contains("dev d0 vlan 6 ")));
        let missed = |lab: &mut Lab, kind: &str, known| {
            lab.command("disable st");
            cmd(&format!("/sbin/bridge fdb add 02:00:00:00:00:09 dev d1 master {kind}"));
            let moved = entries();
            // Recreate a copy left after a failed untagged withdrawal on d0.
            cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev d0 master extern_learn vlan 6");
            lab.run(|c| c.with_proto::<Bridge, _>(id, |b, c| {
                let i = c.if_find_by_name("d0").unwrap();
                let e = Entry { mac: MacAddr([2, 0, 0, 0, 0, 9]), port: i.index.get(), generation: i.attachment_generation(), vid: 0, tunnel: None };
                b.kernel(c).1.retry(Some((&e, Withdrawal::failed(&e, known))));
            }).unwrap());
            moved
        };
        // The retry first sees the learned move.
        let moved = missed(&mut lab, "dynamic", false);
        advance(&mut lab);
        assert_eq!(entries(), moved);
        let forget = || cmd("/sbin/bridge fdb del 02:00:00:00:00:09 dev d1 master");
        forget();
        lab.command("enable st");
        // A known move can age out before a return to the old port.
        missed(&mut lab, "dynamic", true);
        forget();
        lab.command("enable st");
        advance(&mut lab);
        assert_eq!(entries(), original);
        // A different external writer gives no evidence of a learned move.
        missed(&mut lab, "extern_learn", false);
        let other = entries();
        advance(&mut lab);
        lab.command("disable b");
        assert_eq!(entries(), other);
    }

    fn failed_copy_withdrawal_after_move() {
        setup_bridge();
        cmd("/sbin/bridge vlan add dev d0 vid 6");
        let mut lab = Lab::new(&[&BRIDGE, &DEVICE, &bird_proto_static::STATIC]);
        lab.configure(r#"eth table et; protocol device {}
            protocol static a { eth { table et; preference 150; }; route eth 02:00:00:00:00:09 via "d0"; }
            protocol static alt { disabled; eth { table et; preference 160; }; route eth 02:00:00:00:00:09 via "d1"; }
            protocol bridge b { bridge device "br0"; scan time 0 s; eth { table et; import none; export all; }; }"#);
        let advance = |lab: &mut Lab| lab.advance(Btime::secs(2));
        advance(&mut lab);
        let id = lab.channel("b").proto;
        let entries = || cmd("/sbin/bridge fdb show").lines().filter(|l| l.starts_with("02:00:00:00:00:09 "))
            .map(|l| l.trim().to_string()).collect::<std::collections::BTreeSet<_>>();
        let original = entries();
        assert_eq!(original.len(), 3);
        let missed = |lab: &mut Lab| {
            lab.command("enable alt");
            // Restore the copy and the pending withdrawal as after a failed DEL.
            cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev d0 master extern_learn vlan 6");
            lab.run(|c| c.with_proto::<Bridge, _>(id, |b, c| {
                let i = c.if_find_by_name("d0").unwrap();
                let e = Entry { mac: MacAddr([2, 0, 0, 0, 0, 9]), port: i.index.get(), generation: i.attachment_generation(), vid: 6, tunnel: None };
                b.kernel(c).1.retry(Some((&e, Withdrawal::Failed(e.vid))));
            }).unwrap());
        };
        missed(&mut lab);
        advance(&mut lab);
        assert_eq!(entries().len(), 2);
        lab.command("disable alt");
        assert_eq!(entries(), original);
        missed(&mut lab);
        lab.command("disable alt");
        advance(&mut lab);
        assert_eq!(entries(), original);
        // This time the old copy disappeared and was reinstalled before the retry.
        missed(&mut lab);
        cmd("/sbin/bridge fdb del 02:00:00:00:00:09 dev d0 master vlan 6");
        lab.command("disable alt");
        assert_eq!(entries(), original);
        advance(&mut lab);
        assert_eq!(entries(), original);
        missed(&mut lab);
        lab.command("disable a");
        lab.command("disable alt");
        advance(&mut lab);
        assert!(entries().is_empty());
        lab.command("enable a");
        missed(&mut lab);
        lab.command("disable b");
        assert!(entries().is_empty());
    }

    fn withdrawal_after_failed_lookup() {
        setup_bridge();
        let mut lab = Lab::new(&[&BRIDGE, &DEVICE, &bird_proto_static::STATIC]);
        lab.configure(r#"eth table et; protocol device {}
            protocol static st { eth { table et; }; route eth 02:00:00:00:00:09 via "d0"; }
            protocol bridge b { bridge device "br0"; scan time 0 s;
                eth { table et; import none; export all; };
            }"#);
        let entry = || {
            cmd("/sbin/bridge fdb show").lines()
                .find(|l| l.starts_with("02:00:00:00:00:09 ") && !l.contains(" vlan "))
                .map(|l| l.split_whitespace().nth(2).unwrap().to_string())
        };
        let retry = |lab: &mut Lab| lab.advance(Btime::secs(2));
        let withdraw = |lab: &mut Lab| {
            assert_eq!(entry().as_deref(), Some("d0"));
            let link = std::mem::take(&mut lab.core.krt);
            lab.command("disable st");
            lab.core.krt = link;
            assert!(lab.routes("et").is_empty());
            assert_eq!(entry().as_deref(), Some("d0"));
        };
        retry(&mut lab);
        withdraw(&mut lab);
        // A partial dump cannot confirm that the address has gone.
        let id = lab.channel("b").proto;
        lab.run(|c| c.with_proto::<Bridge, _>(id, |b, c| b.scan_with(c, |_, _| false)).unwrap());
        retry(&mut lab);
        assert_eq!(entry(), None);

        lab.command("enable st");
        withdraw(&mut lab);
        lab.command("disable b");
        assert_eq!(entry(), None);
        lab.command("enable b");
        retry(&mut lab);

        lab.command("enable st");
        withdraw(&mut lab);
        lab.command("enable st");
        retry(&mut lab);
        assert_eq!(entry().as_deref(), Some("d0"));
        withdraw(&mut lab);
        cmd("/sbin/bridge fdb replace 02:00:00:00:00:09 dev d1 master extern_learn");
        retry(&mut lab);
        lab.command("disable b");
        assert_eq!(entry().as_deref(), Some("d1"));

        // Before the final retry a new writer can also own a VLAN on the old port.
        cmd("/sbin/bridge fdb del 02:00:00:00:00:09 dev d1 master");
        lab.command("enable b");
        retry(&mut lab);
        lab.command("enable st");
        withdraw(&mut lab);
        cmd("/sbin/bridge fdb replace 02:00:00:00:00:09 dev d1 master extern_learn");
        cmd("/sbin/bridge vlan add dev d0 vid 6");
        cmd("/sbin/bridge fdb add 02:00:00:00:00:09 dev d0 master static vlan 6");
        lab.command("disable b");
        assert_eq!(entry().as_deref(), Some("d1"));
        assert!(cmd("/sbin/bridge fdb show").contains("02:00:00:00:00:09 dev d0 vlan 6 "));
    }

    fn limits_apply_to_the_new_fdb_policy() {
        setup_bridge();
        cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev d1 master static");
        let d0 = "02:00:00:00:00:01 unicast %d0 [b]";
        let d1 = "02:00:00:00:00:02 unicast %d1 [b]";
        for direction in ["receive", "import"] {
            let mut lab = Lab::new(&[&BRIDGE, &DEVICE]);
            let config = |limit, filter: &str| format!(r#"eth table et; protocol device {{}}
                protocol bridge b {{ bridge device "br0"; scan time 10 s;
                    eth {{ table et; {direction} limit {limit} action disable;
                        import where kbr_source = KBR_SRC_STATIC && {filter}; }};
                }}"#);
            lab.configure(&config(2, "true"));
            lab.advance(Btime::secs(1));
            assert_eq!(lab.routes("et"), [d0, d1]);
            let id = lab.channel("b").proto;
            lab.run(|c| c.krt_unwatch(id));
            let apply = |lab: &mut Lab, filter: &str| {
                lab.configure(&config(1, filter));
                lab.advance(Btime::secs(1));
                lab.routes("et")
            };
            assert_eq!(apply(&mut lab, "ifname = \"d0\""), [d0]);
            // A queued confirmation can precede the dump that releases d0.
            let notice = KernelNotice::Event(Event::Fdb { new: true, fdb: static_entry(&mut lab, "d1") });
            lab.commit(&config(1, "ifname = \"d1\""), bird_core::conf::Reconfig::Hard);
            lab.run(|c| c.with_proto::<Bridge, _>(id, |b, c| b.notice(c, &notice)).unwrap());
            lab.advance(Btime::secs(1));
            assert_eq!(lab.routes("et"), [d1]);
            assert_eq!(apply(&mut lab, "ifname = \"d0\""), [d0]);
            // The snapshot must also free a slot after a missed delete.
            cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
            assert_eq!(apply(&mut lab, "ifname = \"d1\""), [d1]);
            // Also miss both sides of a replacement between periodic dumps.
            cmd("/sbin/bridge fdb del 02:00:00:00:00:02 dev d1 master");
            cmd("/sbin/bridge fdb add 02:00:00:00:00:03 dev d1 master static");
            lab.advance(Btime::secs(11));
            assert_eq!(lab.routes("et"), ["02:00:00:00:00:03 unicast %d1 [b]"]);
            cmd("/sbin/bridge fdb del 02:00:00:00:00:03 dev d1 master");
            cmd("/sbin/bridge fdb add 02:00:00:00:00:02 dev d1 master static");
            cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static");
            assert!(apply(&mut lab, "true").is_empty());
            assert_eq!(lab.state("b"), "down");
        }
    }

    fn repeated_overrun_does_not_postpone_recovery() {
        let mut lab = local_bridge();
        let id = lab.channel("b").proto;
        lab.run(|c| c.krt_unwatch(id));
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        let lost = |c: &mut Core| c.with_proto::<Bridge, _>(id, |b, c| b.notice(c, &KernelNotice::Overrun)).unwrap();
        lab.run(lost);
        Lab::skip_time(Btime::millis(750));
        lab.settle();
        lab.run(lost);
        Lab::skip_time(Btime::millis(500));
        lab.settle();
        assert!(lab.routes("et").is_empty());
    }

    fn only_the_complete_fdb_attempt_is_published() {
        let mut lab = local_bridge();
        let id = lab.channel("b").proto;
        let port = lab.core.if_find_by_name("d0").unwrap().index.get();
        let mut scan = |attempts: &[&[u8]], complete| {
            lab.run(|core| core.with_proto::<Bridge, _>(id, |bridge, core| {
                bridge.scan_with(core, |core, event| {
                    for attempt in attempts {
                        event(core, None);
                        for &last in *attempt {
                            let mac = MacAddr([2, 0, 0, 0, 0, last]);
                            let mut fdb = Entry { mac, port, generation: 1, vid: 0, tunnel: None }.to_kernel();
                            fdb.kind = FdbKind::Static;
                            event(core, Some(Event::Fdb { new: true, fdb }));
                        }
                    }
                    complete
                });
            })).unwrap();
            lab.settle();
            // An eventual empty table alone would miss a transient announcement.
            let s = &lab.channel("observer").stats;
            (lab.routes("et"), s.exp_updates_accepted, s.exp_withdraws_accepted)
        };
        let known = vec!["02:00:00:00:00:01 unicast %d0 [b]".to_string()];
        assert_eq!(scan(&[&[1, 2], &[]], true), (vec![], 1, 1));
        assert_eq!(scan(&[&[], &[1]], true), (known.clone(), 2, 1));
        assert_eq!(scan(&[&[2]], false), (known, 2, 1));
        // A failed final attempt is retried even without a periodic timer.
        lab.run(|c| c.krt_unwatch(id));
        cmd("/sbin/bridge fdb del 02:00:00:00:00:01 dev d0 master");
        Lab::skip_time(Btime::secs(2));
        lab.settle();
        assert!(lab.routes("et").is_empty());
    }

    fn late_delete_after_mac_move() {
        let mut l = local_bridge();
        let id = l.channel("b").proto;
        // Save the entry before the move, as in a queued delete notification.
        let old = static_entry(&mut l, "d0");
        assert_eq!(l.routes("et"), ["02:00:00:00:00:01 unicast %d0 [b]"]);
        cmd("/sbin/bridge fdb replace 02:00:00:00:00:01 dev d1 master static");
        l.run(|c| c.with_proto::<Bridge, _>(id, |b, c| b.scan(c)).unwrap());
        let moved = ["02:00:00:00:00:01 unicast %d1 [b]"];
        assert_eq!(l.routes("et"), moved);
        let delete = KernelNotice::Event(Event::Fdb { new: false, fdb: old });
        l.run(|c| c.with_proto::<Bridge, _>(id, |b, c| b.notice(c, &delete)).unwrap());
        assert_eq!(l.routes("et"), moved);

        // Lose the following deletion. The ambiguous event must have requested
        // a fresh dump even with periodic scans disabled.
        l.run(|c| c.krt_unwatch(id));
        cmd("ip link set d1 nomaster");
        Lab::skip_time(Btime::secs(1));
        l.settle();
        assert!(l.routes("et").is_empty());
    }
}
