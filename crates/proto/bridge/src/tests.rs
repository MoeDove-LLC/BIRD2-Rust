use super::*;
use bird_core::sys::netlink::bridge::dump_fdb;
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
    cmd("ip link add br0 type bridge");
    for port in ["d0", "d1"] {
        cmd(&format!("ip link add {port} type dummy"));
        cmd(&format!("ip link set {port} master br0 up"));
    }
    cmd("ip link set br0 up");
    cmd("/sbin/bridge fdb add 02:00:00:00:00:01 dev d0 master static");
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

bird_core::sys::netns_tests! {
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
        let old = l.run(|c| {
            let index = c.if_find_by_name("br0").unwrap().index.get();
            let (events, true) = c.krt_dump_all(&dump_fdb(index)).unwrap() else { panic!("incomplete dump") };
            events.into_iter().find_map(|e| match e {
                Event::Fdb { fdb, .. } if fdb.kind == FdbKind::Static && fdb.vid == 0 => Some(fdb),
                _ => None,
            }).unwrap()
        });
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
