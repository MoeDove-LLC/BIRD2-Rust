//! Labels which protocols take directly, and the command which shows them.

use bird_core::mpls::{LabelTaken, MplsKernel, MplsNotice, RangeId, MPLS_MAX_LABEL};
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};
use std::cell::Cell;
use std::collections::HashMap;

/// Protocol with labels of its own, and with labelled routes when it has a channel `ipv4`.
static LESSEE: ProtoClass = ProtoClass {
    name: "Lessee",
    template: "lessee",
    id: ProtoClassId::Static,
    start_keywords: &["lessee"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(LesseeConfig::default());
        Ok(())
    },
    parse_item: |p, cf| {
        let c = cf.spec_mut::<LesseeConfig>();
        if p.eat_kw("routes")? {
            c.routes = p.expr()?;
        } else if p.eat_kw("recover")? {
            c.recover = true;
        } else {
            return Ok(false);
        }
        Ok(true)
    },
    postconfig: |_, cf| {
        cf.net_type = Some(NetType::Ip4);
        Ok(())
    },
    init: |core, id, cf| {
        cf.channels.iter().for_each(|c| {
            let ch = core.proto_add_channel(id, c);
            core.channels[ch].reloadable = true;
        });
        Box::new(Lessee { id, cf: cf.clone(), meanings: HashMap::new(), reloads: 0 })
    },
    ..DUMMY
};
#[derive(Clone, Default)]
struct LesseeConfig {
    /// Number of routes which get labels from a map of classes
    routes: u32,
    /// Let the recovery wait for this protocol.
    recover: bool,
}
struct Lessee {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    meanings: HashMap<u32, &'static str>,
    reloads: u32,
}
impl Lessee {
    fn announce(&self, core: &mut Core) {
        for i in 0..self.cf.spec::<LesseeConfig>().routes {
            let mut a = unicast(core, &[]);
            a.eattrs.set_int(EA_MPLS_POLICY, 0, EaType::Int, 2);
            core.rte_update_main(self.id, &NetAddr::ip4(Ip4::new(10, i as u8, 0, 0), 16), Some(a));
        }
    }
}
impl Proto for Lessee {
    proto_common!();
    fn start(&mut self, core: &mut Core) -> PState {
        if self.cf.main_channel().is_some() {
            core.proto_setup_mpls_map(self.id, Rts::Static);
        }
        if self.cf.spec::<LesseeConfig>().recover {
            for ch in core.protos[self.id].channels.clone() {
                core.channel_graceful_restart_lock(ch);
            }
        }
        core.proto_notify_state(self.id, PState::Up);
        self.announce(core);
        PState::Up
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        core.proto_shutdown_mpls_map(self.id);
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        self.cf = new.clone();
        core.proto_configure_channels(self, id, new)
    }
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        self.reloads += 1;
        self.announce(core);
    }
    fn label_describe(&self, _: &Core, label: u32) -> Option<String> {
        self.meanings.get(&label).map(|m| m.to_string())
    }
}
/// A kernel which accepts labels below a limit
fn below(limit: u32) -> MplsKernel {
    MplsKernel { present: true, limit, ..MplsKernel::default() }
}
fn unicast(core: &Core, labels: &[u32]) -> Rta {
    let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Unicast);
    let iface = core.if_find_by_name("eth0");
    a.nh.push(Nexthop {
        gw: Ip4::new(10, 9, 0, 2).into(),
        iface,
        labels: labels.into(),
        ..Nexthop::default()
    });
    a
}

/// What protocol `kernel` does after a restart. It has some routes left by the previous daemon
/// and refuses new ones.
static OLD_KERNEL: ProtoClass = ProtoClass {
    name: "Old kernel",
    template: "old",
    start_keywords: &["old"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(Vec::<u32>::new());
        Ok(())
    },
    parse_item: |p, cf| {
        let is_label = p.eat_kw("label")?;
        if is_label {
            cf.spec_mut::<Vec<u32>>().push(p.expr()?);
        }
        Ok(is_label)
    },
    postconfig: |_, cf| {
        for t in cf.channels.iter().filter_map(|c| c.table.as_ref()) {
            t.krt_attached.borrow_mut().push(cf.name.to_string());
        }
        Ok(())
    },
    init: |core, id, cf| {
        for c in &cf.channels {
            core.proto_add_channel(id, c);
        }
        let labels = cf.spec::<Vec<u32>>();
        labels.iter().for_each(|l| core.mpls_label_found(*l));
        // Routes are removed while nobody can get their labels.
        let hook = |core: &mut Core, n: &MplsNotice| {
            if matches!(n, MplsNotice::Range) {
                return;
            }
            assert!(matches!(n, MplsNotice::Relabelled) && !core.mpls_recovers());
            let text = core.cli_run("show mpls labels 1000");
            assert!(text.contains("in the kernel since before the restart"), "{text}");
            log_info!("Old routes are removed");
        };
        core.mpls_serve(id, below(MPLS_MAX_LABEL), Rc::new(hook));
        Box::new(OldKernel { id })
    },
    ..DUMMY
};
struct OldKernel {
    id: ProtoId,
}
impl Proto for OldKernel {
    proto_common!();
    fn sync_error(&self, _: &Core, _: &Rte) -> bool {
        true
    }
}

const START: &str = "mpls table labels; mpls domain d { label range small { start 500; length 3; }; };";
fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&LESSEE, &OLD_KERNEL]);
    l.iface("eth0", 1, &["10.9.0.1/24"]);
    l.configure(&format!("{START} {text}"));
    l
}
/// Protocol which takes labels from a map of classes
fn classes(name: &str, options: &str) -> String {
    format!("protocol lessee {name} {{ ipv4 {{ import all; }}; mpls; {options} }}")
}

fn channel(l: &Lab, proto: &str) -> ChannelId {
    l.proto(proto).mpls_channel.expect("no MPLS channel")
}
fn range(l: &mut Lab, proto: &str, name: Option<&str>) -> RangeId {
    let ch = channel(l, proto);
    l.run(|core| core.mpls_range(ch, name)).expect("no such range")
}
fn new_label(l: &mut Lab, proto: &str, range: RangeId) -> Option<u32> {
    let ch = channel(l, proto);
    l.run(|core| core.mpls_label_new(ch, range))
}
fn take(l: &mut Lab, proto: &str, range: RangeId, label: u32) -> Result<(), LabelTaken> {
    let ch = channel(l, proto);
    l.run(|core| core.mpls_label_take(ch, range, label))
}
fn free(l: &mut Lab, proto: &str, label: u32, rest: i64) {
    let ch = channel(l, proto);
    l.run(|core| core.mpls_label_free(ch, label, Btime::secs(rest)));
}
/// Announce or withdraw the route of a label.
fn route(l: &mut Lab, proto: &str, label: u32, to: Option<&[u32]>) {
    let (ch, src) = (channel(l, proto), l.proto(proto).main_source.clone().unwrap());
    l.run(|core| {
        let new = to.map(|labels| Rte::new(unicast(core, labels), &src));
        core.rte_update(ch, &NetAddr::Mpls { label }, new, &src);
    });
    l.settle();
}
/// Labels of routes in the table of IPv4
fn labels_of_routes(l: &Lab) -> Vec<u32> {
    let label = |r: &Rte| r.attrs.eattrs.get_int(EA_MPLS_LABEL, 0);
    let mut all: Vec<_> = l.table("master4").fib.iter().map(|n| label(&n.routes[0])).collect();
    all.sort_unstable();
    all
}
/// Used labels in the named range, as shown by `show mpls ranges`
fn used(l: &mut Lab, range: &str) -> String {
    let all = l.cli("show mpls ranges");
    let line = all.lines().find(|line| line.split_whitespace().next() == Some(range));
    line.unwrap_or_else(|| panic!("{all}")).split_whitespace().nth(4).unwrap().into()
}

#[test]
fn one_label_for_two_protocols() {
    let mut l = lab(&format!(
        "protocol lessee a {{ mpls; }} protocol lessee b {{ mpls; }} {}",
        classes("c", "routes 2;")
    ));
    let owner = |l: &Lab, name: &str| Err(LabelTaken { by: Some(l.proto(name).id) });
    let (a, b) = (range(&mut l, "a", Some("static")), range(&mut l, "b", Some("static")));
    assert_eq!(a, b);
    assert_eq!(take(&mut l, "a", a, 100), Ok(()));
    assert_eq!(take(&mut l, "b", b, 100), owner(&l, "a"));
    assert_eq!(take(&mut l, "a", a, 100), owner(&l, "a"));
    // Reserved, and out of the range
    for label in [3, 2000] {
        assert_eq!(take(&mut l, "b", b, label), Err(LabelTaken { by: None }));
    }
    let dynamic = range(&mut l, "b", None);
    assert_eq!(labels_of_routes(&l), [1000, 1001]);
    assert_eq!(take(&mut l, "b", dynamic, 1001), owner(&l, "c"));
    // New labels do not collide either.
    assert_eq!(new_label(&mut l, "b", dynamic), Some(1002));
    // Nobody else can return a label.
    free(&mut l, "b", 100, 0);
    assert_eq!(l.log().last().unwrap(), "b.mpls: Returned label 100 is not leased");
    free(&mut l, "a", 100, 30);
    assert_eq!(take(&mut l, "b", b, 100), Ok(()));
}

#[test]
fn rest_and_order() {
    let mut l = lab("protocol lessee a { mpls; }");
    let r = range(&mut l, "a", Some("small"));
    let get = |l: &mut Lab| new_label(l, "a", r);
    assert_eq!([get(&mut l), get(&mut l), get(&mut l), get(&mut l)], [Some(500), Some(501), Some(502), None]);
    free(&mut l, "a", 500, 30);
    free(&mut l, "a", 502, 0);
    assert_eq!([get(&mut l), get(&mut l)], [Some(502), None]);
    assert!(l.cli("show mpls labels 500").contains("---              returned, free in "));
    Lab::skip_time(Btime::secs(31));
    l.settle();
    assert!(l.cli("show mpls labels 500").contains("---              free\n"));
    free(&mut l, "a", 501, 0);
    assert_eq!([get(&mut l), get(&mut l)], [Some(500), Some(501)]);
}

/// Packets with labels which the kernel does not accept would be lost, so nobody gets these.
#[test]
fn limit_of_the_kernel() {
    let mut l = lab("protocol lessee a { mpls; } protocol lessee k { mpls; }");
    let (k, asked) = (l.proto("k").id, Rc::new(Cell::new(0)));
    let count = asked.clone();
    let hook = move |_: &mut Core, n: &MplsNotice| {
        assert!(matches!(n, MplsNotice::Range));
        count.set(count.get() + 1);
    };
    l.run(|core| core.mpls_serve(k, below(502), Rc::new(hook)));
    // Protocol `kernel` hears that labels are needed, once.
    let r = [(); 2].map(|()| range(&mut l, "a", Some("small")))[0];
    l.settle();
    assert_eq!(asked.get(), 1);
    let get = |l: &mut Lab| new_label(l, "a", r);
    assert_eq!([get(&mut l), get(&mut l), get(&mut l), get(&mut l)], [Some(500), Some(501), None, None]);
    // Lower ones are found behind those above the limit, but not before the end of their rest.
    free(&mut l, "a", 501, 30);
    assert_eq!(get(&mut l), None);
    Lab::skip_time(Btime::secs(31));
    l.settle();
    assert_eq!([get(&mut l), get(&mut l)], [Some(501), None]);
    assert_eq!(used(&mut l, "small"), "2");
    l.run(|core| core.mpls_kernel_changed(k, below(503)));
    assert_eq!([get(&mut l), get(&mut l)], [Some(502), None]);
}

/// Who takes a whole range uses its labels at once, so protocol `kernel` has raised the limit before, or cannot do it.
#[test]
fn limit_for_a_whole_range() {
    let mut l = lab("protocol lessee a { mpls; } protocol lessee k { mpls; }");
    let k = l.proto("k").id;
    for (raised, obstacle) in [(502, Some("Kernel accepts only labels below 502")), (503, None)] {
        let hook = move |core: &mut Core, _: &MplsNotice| core.mpls_kernel_changed(k, below(raised));
        let ch = channel(&l, "a");
        l.run(|core| {
            core.mpls_serve(k, below(1 << 20), Rc::new(hook));
            core.mpls_range_reserve(ch, "small").unwrap();
            assert_eq!(core.mpls_obstacle(503).as_deref(), obstacle);
        });
    }
}

/// Classes of routes get the lowest free label as in the original, unless somebody leases from
/// the same range. He would get a label which neighbors of the other protocol still use.
#[test]
fn classes_in_a_shared_range() {
    let mut l = lab(&format!("protocol lessee a {{ mpls; }} {}", classes("c", "routes 2;")));
    l.command("restart c");
    assert_eq!(labels_of_routes(&l), [1000, 1001]);
    let r = range(&mut l, "a", None);
    l.command("restart c");
    assert_eq!((labels_of_routes(&l), new_label(&mut l, "a", r)), (vec![1002, 1003], Some(1004)));
    l.command("disable a");
    l.command("restart c");
    assert_eq!(labels_of_routes(&l), [1002, 1003]);
}

/// A range defined by the user is often inside of `dynamic`, from which others take labels.
#[test]
fn a_range_inside_of_another() {
    let mut l = Lab::new(&[&LESSEE]);
    l.iface("eth0", 1, &["10.9.0.1/24"]);
    let text = |routes: u32| {
        format!(
            "mpls table labels;
            mpls domain d {{ label range outer {{ start 500; length 6; }}; label range vpn {{ start 502; length 2; }}; }};
            protocol lessee a {{ mpls {{ label range outer; }}; }}
            protocol lessee c {{ ipv4 {{ import all; }}; mpls {{ label range vpn; }}; routes {routes}; }}"
        )
    };
    l.configure(&text(0));
    let r = range(&mut l, "a", None);
    let all: Vec<_> = std::iter::from_fn(|| new_label(&mut l, "a", r)).collect();
    assert_eq!(all, (500..506).collect::<Vec<_>>());
    all.iter().for_each(|label| free(&mut l, "a", *label, 0));
    l.configure(&text(2));
    l.command("restart c");
    assert_eq!(labels_of_routes(&l), [502, 503]);
    // Nobody gets them from the other range at once.
    l.command("disable c");
    let next: Vec<_> = std::iter::from_fn(|| new_label(&mut l, "a", r)).collect();
    assert_eq!(next, [500, 501, 504, 505, 502, 503]);
}

/// Nothing but its time ends the rest of a label.
#[test]
fn rest_goes_on() {
    let with = |start: u32| {
        format!(
            "mpls table labels; mpls domain d {{ label range r {{ start {start}; length 3; }}; }};
            protocol lessee a {{ mpls {{ label range r; }}; }}"
        )
    };
    let mut l = Lab::new(&[&LESSEE]);
    l.configure(&with(500));
    let r = range(&mut l, "a", None);
    assert_eq!([new_label(&mut l, "a", r), new_label(&mut l, "a", r)], [Some(500), Some(501)]);
    free(&mut l, "a", 500, 30);
    // The cleanup of the channel returns the other one without a rest.
    l.command("restart a");
    // For a while, no range has the labels.
    l.configure(&with(600));
    l.configure(&with(500));
    let r = range(&mut l, "a", None);
    assert_eq!([(); 3].map(|_| new_label(&mut l, "a", r)), [Some(502), Some(501), None]);
    Lab::skip_time(Btime::secs(31));
    l.settle();
    assert_eq!(new_label(&mut l, "a", r), Some(500));
}

/// Labels are in use as long as routes of their channel may be in tables.
#[test]
fn leases_end_with_the_channel() {
    let mut l = lab("protocol lessee a { mpls; } protocol lessee b { mpls; }");
    let ch = channel(&l, "a");
    let small = range(&mut l, "a", Some("small"));
    assert_eq!(new_label(&mut l, "a", small), Some(500));
    route(&mut l, "a", 500, Some(&[77]));
    // The range stays although it is not in the configuration any more.
    l.configure("mpls table labels; mpls domain d; protocol lessee a { mpls; } protocol lessee b { mpls; }");
    assert_eq!(new_label(&mut l, "a", small), Some(501));
    assert_eq!(l.run(|core| core.mpls_range(ch, Some("small"))), None);
    assert_eq!(l.routes("labels"), ["500 unicast 10.9.0.2%eth0 mpls 77 [a]"]);
    let shared = range(&mut l, "b", Some("static"));
    let owner = l.proto("a").id;
    assert_eq!(take(&mut l, "b", shared, 500), Err(LabelTaken { by: Some(owner) }));
    l.command("disable a");
    assert!(l.routes("labels").is_empty());
    assert_eq!(take(&mut l, "b", shared, 500), Ok(()));
    assert_eq!(used(&mut l, "static"), "1");
    // A channel which is down has nothing.
    assert_eq!(l.run(|core| core.mpls_range(ch, None)), None);
    assert_eq!(l.run(|core| core.mpls_label_new(ch, small)), None);
    assert_eq!(l.run(|core| core.mpls_label_take(ch, shared, 600)), Err(LabelTaken { by: None }));
    // A removed domain goes with its last user.
    l.configure("mpls table labels; mpls domain e; protocol lessee b { mpls; }");
    assert_eq!(l.core.mpls_domains.iter().count(), 1);
}

#[test]
fn changes_of_ranges() {
    let cf = |start: u32, length: u32| {
        format!(
            "mpls table labels; mpls domain d {{ label range r {{ start {start}; length {length}; }}; }};
            protocol lessee a {{ mpls {{ label range r; }}; }}"
        )
    };
    let mut l = Lab::new(&[&LESSEE]);
    l.configure(&cf(100, 3));
    let (r, id) = (range(&mut l, "a", None), l.proto("a").id);
    let labels: Vec<_> = (0..4).map(|_| new_label(&mut l, "a", r)).collect();
    assert_eq!(labels, [Some(100), Some(101), Some(102), None]);
    // Labels in use fit. The protocol is told to ask again for what it did not get.
    let reloads = |l: &Lab| l.core.proto_ref::<Lessee>(id).unwrap().reloads;
    assert_eq!(reloads(&l), 0);
    l.configure(&cf(90, 13));
    assert_eq!(reloads(&l), 1);
    assert_eq!((range(&mut l, "a", None), new_label(&mut l, "a", r)), (r, Some(90)));
    // One does not. It stays with its owner until it is returned.
    l.configure(&cf(101, 10));
    let new = range(&mut l, "a", None);
    assert_ne!(new, r);
    assert_eq!((l.proto("a").id, used(&mut l, "r")), (id, "0".into()));
    assert_eq!(new_label(&mut l, "a", new), Some(103));
    assert_eq!(take(&mut l, "a", new, 101), Err(LabelTaken { by: Some(id) }));
    free(&mut l, "a", 101, 0);
    free(&mut l, "a", 100, 0);
    assert_eq!(take(&mut l, "a", new, 101), Ok(()));
    assert!(take(&mut l, "a", new, 100).is_err());
    assert_eq!(used(&mut l, "r"), "2");
}

/// RFC 3478 3.2, RFC 4781 5: labels of the previous daemon are not given to anybody while
/// neighbors may use them, wherever protocol `kernel` is in the configuration.
#[test]
fn labels_from_before_a_restart() {
    let text = format!(
        "{} protocol lessee sr {{ mpls; }}
        protocol old k {{ mpls; label 1000; label 1002; label 1003; label 500000; }}
        protocol lessee slow {{ mpls; recover; }}",
        classes("c", "routes 2;")
    );
    let cf = format!("graceful restart wait 100; {START} {text}");
    let restart = |old: bool| {
        let mut l = Lab::new(&[&LESSEE, &OLD_KERNEL]);
        l.iface("eth0", 1, &["10.9.0.1/24"]);
        l.core.params.graceful_recovery = old;
        l.configure(&cf);
        l
    };
    // Without `-R`, the old routes are just replaced.
    let l = restart(false);
    assert_eq!((labels_of_routes(&l), l.core.mpls_recovers()), (vec![1000, 1001], false));

    let mut l = restart(true);
    assert_eq!((labels_of_routes(&l), l.core.mpls_recovers()), (vec![1001, 1004], true));
    let r = range(&mut l, "sr", None);
    assert_eq!((take(&mut l, "sr", r, 1002), new_label(&mut l, "sr", r)), (Ok(()), Some(1005)));
    assert!(l
        .cli("show mpls labels 1000")
        .contains("---              in the kernel since before the restart\n"));
    assert_eq!(used(&mut l, "dynamic"), "4");
    // Neighbors get new labels only when the recovery is over.
    let slow = channel(&l, "slow");
    l.run(|core| core.channel_graceful_restart_unlock(slow));
    l.wait(Btime::millis(5));
    assert!(l.log().contains(&"Graceful restart done".into()));
    assert_eq!((l.core.mpls_recovers(), new_label(&mut l, "sr", r)), (true, Some(1006)));
    Lab::skip_time(Btime::secs(61));
    l.wait(Btime::millis(5));
    assert!(!l.core.mpls_recovers() && l.log().contains(&"Old routes are removed".into()));
    assert!(l.cli("show mpls labels 1000").contains("---              free\n"));
    assert_eq!([new_label(&mut l, "sr", r), new_label(&mut l, "sr", r)], [Some(1000), Some(1003)]);
    // It is too late now.
    l.run(|core| core.mpls_label_found(1010));
    assert_eq!([new_label(&mut l, "sr", r), new_label(&mut l, "sr", r)], [Some(1007), Some(1008)]);
}

/// Routes are not refused because of labels which nobody uses any more.
#[test]
fn restart_in_a_small_range() {
    let mut l = Lab::new(&[&LESSEE, &OLD_KERNEL]);
    l.iface("eth0", 1, &["10.9.0.1/24"]);
    l.core.params.graceful_recovery = true;
    l.configure(&format!(
        "graceful restart wait 100; {START}
        protocol old k {{ mpls; label 500; label 501; }}
        protocol lessee c {{ ipv4 {{ import all; }}; mpls {{ label range small; }}; routes 3; recover; }}"
    ));
    assert_eq!(labels_of_routes(&l), [500, 501, 502]);
    let warnings = l.log().iter().filter(|m| m.starts_with("MPLS range small is too small")).count();
    assert_eq!(warnings, 1);
}

#[test]
fn show_labels() {
    let mut l = lab(&format!("protocol lessee ldp1 {{ mpls; }} {}", classes("c", "routes 1;")));
    let r = range(&mut l, "ldp1", None);
    let pid = l.proto("ldp1").id;
    for (label, meaning) in [(1001, "192.0.2.9/32"), (1002, "192.0.2.10/32"), (1003, "")] {
        assert_eq!(new_label(&mut l, "ldp1", r), Some(label));
        if !meaning.is_empty() {
            l.run(|core| core.with_proto(pid, |p: &mut Lessee, _| p.meanings.insert(label, meaning)));
        }
    }
    route(&mut l, "ldp1", 1001, Some(&[300, 400]));
    assert_eq!(
        l.cli("show mpls labels"),
        "2030-Label   Protocol         Meaning\n\
         1030-1000    c                10.0.0.0/16\n \
         \tvia 10.9.0.2 on eth0\n \
         1001    ldp1             192.0.2.9/32\n \
         \tvia 10.9.0.2 on eth0 mpls 300/400\n \
         1002    ldp1             192.0.2.10/32\n \
         \tno route\n \
         1003    ldp1             \n \
         \tno route\n\
         0000 \n"
    );
    let state = |l: &mut Lab, label: u32| {
        let all = l.cli(&format!("show mpls labels {label}"));
        let line = all.lines().nth(1).unwrap().trim_start_matches("1030-");
        line.split_whitespace().skip(1).collect::<Vec<_>>().join(" ")
    };
    assert_eq!(state(&mut l, 1001), "ldp1 192.0.2.9/32");
    assert_eq!(
        [state(&mut l, 3), state(&mut l, 2000), state(&mut l, 99999)],
        ["--- reserved", "--- free", "--- in no range"]
    );
    assert!(l.cli("show mpls labels 1048576").contains("MPLS label must be less than 2^20"));

    // The route of a class is not in the kernel, and there are two domains.
    l.configure(&format!("{START} mpls domain e; protocol old k {{ mpls; }} {}", classes("c", "routes 1;")));
    assert_eq!(
        l.cli("show mpls labels 1000"),
        "2030-Label   Protocol         Meaning\n\
         1030-MPLS domain d:\n \
         1000    c                10.0.0.0/16\n \
         \tvia 10.9.0.2 on eth0\n \
         \tnot in the kernel\n \
         MPLS domain e:\n \
         1000    ---              free\n\
         0000 \n"
    );
    l.configure("protocol lessee x { ipv4; }");
    assert!(l.cli("show mpls labels").contains("No MPLS domain defined"));
}

/// The limit of the kernel becomes lower. A protocol returns its labels and takes others, each of which has to be found
/// without a look at all returned ones above the limit.
#[test]
fn many_labels_above_a_new_limit() {
    const COUNT: u32 = 32000;
    let mut l = Lab::new(&[&LESSEE]);
    l.iface("eth0", 1, &["10.9.0.1/24"]);
    let domain = "mpls domain d { label range dynamic { start 10000; length 900000; }; }; mpls table m;";
    let lessee = |name| format!("protocol lessee {name} {{ mpls {{ table m; }}; }}");
    l.configure(&format!("{domain} {} {}", lessee("a"), lessee("k")));
    let k = l.proto("k").id;
    l.run(|core| core.mpls_serve(k, below(MPLS_MAX_LABEL), Rc::new(|_, _| {})));
    let (ch, r) = (channel(&l, "a"), range(&mut l, "a", None));
    let time = l.run(|core| {
        let labels: Vec<_> = (0..2 * COUNT).map(|_| core.mpls_label_new(ch, r).unwrap()).collect();
        // The higher ones are free for a longer time.
        let (low, high) = labels.split_at(COUNT as usize);
        high.iter().for_each(|l| core.mpls_label_free(ch, *l, Btime::ZERO));
        low.iter().for_each(|l| core.mpls_label_free(ch, *l, Btime(1)));
        Lab::skip_time(Btime::secs(1));
        core.run_once(Btime::ZERO);
        core.mpls_kernel_changed(k, below(10000 + COUNT));
        let start = std::time::Instant::now();
        // There is none for the last quarter.
        let found = (0..COUNT + COUNT / 4).filter(|_| core.mpls_label_new(ch, r).is_some()).count();
        assert_eq!(found, COUNT as usize);
        start.elapsed()
    });
    // It takes some milliseconds. With a look at each of them, it was seconds.
    assert!(time.as_millis() < 1000, "{time:?}");
}
