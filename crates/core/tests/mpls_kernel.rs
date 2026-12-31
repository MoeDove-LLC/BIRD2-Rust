//! What a protocol `kernel` and protocols which use labels tell each other about the kernel.

use bird_core::mpls::{MplsKernel, MplsNotice};
use bird_core::prelude::*;
use bird_testkit::kernel::FORWARDER;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;

/// It hears about everything else until it is disabled.
static CLASS: ProtoClass = ProtoClass { init: |_, id, _| Box::new(Listener { id }), ..DUMMY };
struct Listener {
    id: ProtoId,
}
impl Proto for Listener {
    proto_common!();
    fn reconfigure(&mut self, _: &mut Core, _: &Rc<ProtoConfig>) -> bool {
        true
    }
}

/// Protocol `k`, which plays the kernel, and two which use labels, with messages of all hooks
struct Setup {
    l: Lab,
    log: Rc<RefCell<Vec<String>>>,
}

impl Setup {
    fn new() -> Setup {
        let mut l = Lab::new(&[&CLASS, &FORWARDER]);
        l.iface("eth0", 1, &["10.9.0.1/24"]);
        l.iface("eth1", 2, &["10.9.1.1/24"]);
        l.configure("protocol dummy k { } protocol dummy a { } protocol dummy b { }");
        Setup { l, log: Rc::default() }
    }
    fn serve(&mut self, limit: u32) {
        let (pid, log) = (self.l.proto("k").id, self.log.clone());
        let hook = move |core: &mut Core, n: &MplsNotice| {
            let text = match n {
                MplsNotice::Iface(i) => format!("{}: {}", i.name, users(core, i)),
                MplsNotice::Range => "range".into(),
                MplsNotice::Relabelled => "relabelled".into(),
            };
            log.borrow_mut().push(text);
        };
        self.l.run(|core| core.mpls_serve(pid, state(limit), Rc::new(hook)));
    }
    fn watch(&mut self, name: &'static str) {
        let (pid, log) = (self.l.proto(name).id, self.log.clone());
        let hook = move |core: &mut Core| {
            let limit = core.mpls_kernel().map(|k| k.limit);
            log.borrow_mut().push(format!("{name}: {limit:?}"));
        };
        self.l.run(|core| core.mpls_watch_kernel(pid, Rc::new(hook)));
    }
    fn use_iface(&mut self, name: &str, iface: &str, on: bool) {
        let pid = self.l.proto(name).id;
        self.l.run(|core| {
            let i = core.if_find_by_name(iface).unwrap();
            core.mpls_use_iface(pid, &i, on);
        });
    }
    #[track_caller]
    fn expect(&mut self, want: &[&str]) {
        self.l.settle();
        assert_eq!(self.log.take(), want);
    }
}
fn state(limit: u32) -> MplsKernel {
    MplsKernel { present: limit > 0, limit, ..MplsKernel::default() }
}
fn users(core: &Core, i: &Rc<Iface>) -> String {
    let users = core.mpls_used_ifaces().find(|(x, _)| Rc::ptr_eq(x, i)).map_or(&[][..], |(_, users)| users);
    users.iter().map(|p| &*core.protos[*p].name).collect()
}

/// Protocols which need labels hear about the kernel until they end.
#[test]
fn state_of_the_kernel() {
    let mut s = Setup::new();
    assert_eq!(s.l.core.mpls_kernel(), None);
    s.watch("a");
    s.watch("b");
    s.serve(0);
    s.expect(&["a: Some(0)", "b: Some(0)"]);
    // The same again is no change.
    s.serve(0);
    let (k, a) = (s.l.proto("k").id, s.l.proto("a").id);
    s.l.run(|core| core.mpls_kernel_changed(k, state(0)));
    s.expect(&[]);
    s.l.cli("disable b");
    s.l.run(|core| core.mpls_kernel_changed(k, state(1000)));
    s.expect(&["a: Some(1000)"]);
    // Somebody else has nothing to say.
    s.l.run(|core| {
        core.mpls_kernel_changed(a, state(5));
        core.mpls_serve_no_more(a);
    });
    s.expect(&[]);
    assert_eq!(s.l.core.mpls_kernel(), Some(state(1000)));
    s.l.run(|core| core.mpls_serve_no_more(k));
    s.expect(&["a: None"]);
}

/// While protocol `kernel` restarts, or another one takes its place, its last answer counts. Otherwise who waits would
/// begin for a moment. When nobody comes, all hear that, once.
#[test]
fn restarts_of_the_protocol() {
    let mut s = Setup::new();
    let text = |name: &str| {
        let kernel =
            format!("protocol forwarder {name} {{ mpls {{ table mtab; export all; }}; limit 1000; }}");
        format!("mpls domain d; mpls table mtab; protocol dummy a {{ }} {kernel}")
    };
    s.l.configure(&text("f"));
    s.watch("a");
    type End = fn(&mut Lab);
    let ends: [(&str, End); 4] = [
        ("disabled", |l| _ = l.cli("disable f")),
        ("restarts", |l| _ = l.cli("restart f")),
        ("disabled while it restarts", |l| _ = l.cli("restart f") + &l.cli("disable f")),
        ("removed while it restarts", |l| {
            l.cli("restart f");
            l.configure("protocol dummy a { }");
        }),
    ];
    for (what, end) in ends {
        s.l.configure(&text("f"));
        s.l.cli("enable f");
        s.l.settle();
        assert!(s.l.core.mpls_is_served(), "{what}");
        s.log.take();
        end(&mut s.l);
        let comes_back = what == "restarts";
        assert_eq!(
            s.l.core.mpls_obstacle(1001).is_some(),
            comes_back || s.l.core.mpls_kernel().is_some(),
            "{what}"
        );
        s.l.settle();
        assert_eq!(
            (s.l.core.mpls_is_served(), s.l.core.mpls_kernel().is_some()),
            (comes_back, comes_back),
            "{what}"
        );
        let heard = s.log.take();
        assert_eq!(heard, if comes_back { &[][..] } else { &["a: None"] }, "{what}");
    }
    // Another name
    s.l.configure(&text("f"));
    s.l.settle();
    s.log.take();
    for name in ["f2", "f"] {
        s.l.configure(&text(name));
        s.l.settle();
        assert_eq!((s.l.core.mpls_is_served(), s.log.take()), (true, vec![]), "{name}");
    }
}

/// A protocol which has ended by itself hears nothing more, also when something changes at the same time.
#[test]
fn end_of_a_watcher() {
    let mut s = Setup::new();
    s.serve(1000);
    s.watch("a");
    s.watch("b");
    // The second hook of a protocol replaces the first one.
    s.watch("b");
    let (k, b) = (s.l.proto("k").id, s.l.proto("b").id);
    s.l.run(|core| core.mpls_kernel_changed(k, state(2000)));
    s.expect(&["a: Some(2000)", "b: Some(2000)"]);
    s.l.run(|core| {
        core.proto_notify_state(b, PState::Down);
        core.mpls_serve_no_more(k);
    });
    s.expect(&["a: None"]);
}

/// Labels are accepted from an interface as long as some protocol wants it.
#[test]
fn used_interfaces() {
    let mut s = Setup::new();
    s.use_iface("a", "eth1", true);
    s.expect(&[]);
    s.serve(1000);
    s.use_iface("a", "eth0", true);
    s.use_iface("a", "eth0", true);
    s.expect(&["eth0: a"]);
    s.use_iface("b", "eth0", true);
    s.use_iface("b", "eth1", false);
    s.expect(&["eth0: ab"]);
    s.use_iface("a", "eth0", false);
    s.expect(&["eth0: b"]);
    // The end of a protocol ends its wishes.
    s.l.cli("disable b");
    s.expect(&["eth0: "]);
    s.l.cli("disable a");
    s.expect(&["eth1: "]);
    assert_eq!(s.l.core.mpls_used_ifaces().count(), 0);
}
