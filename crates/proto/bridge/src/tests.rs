use super::*;
use bird_core::sys::netlink::bridge::{dump_fdb, Fdb};
use bird_core::sys::testns::cmd;
use bird_proto_kernel::DEVICE;
use bird_testkit::{Lab, DUMMY};

/// When entries which replace one another are refused, the first one stays.
#[test]
fn refused_requests() {
    let entry = |port| Entry { mac: MacAddr([2, 0, 0, 0, 0, 1]), vid: 0, port, tunnel: None };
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
                let e = Entry { mac: MacAddr([2, 0, 0, 0, 0, 9]), port: i.index.get(), vid: 0, tunnel: None };
                b.kernel(c).1.retry(Some((&e, known)), &i);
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
                let e = Entry { mac: MacAddr([2, 0, 0, 0, 0, 9]), port: i.index.get(), vid: 6, tunnel: None };
                b.kernel(c).1.retry(Some((&e, false)), &i);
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
                            let mut fdb = Entry { mac, port, vid: 0, tunnel: None }.to_kernel();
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
