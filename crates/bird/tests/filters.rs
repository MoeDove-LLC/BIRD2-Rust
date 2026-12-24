//! Filters in a complete daemon: test configurations of the original
//! (`filter/test*.conf`), run as by its `filter/filter_test.c`, and access to
//! routes compared with the log of the original.

use bird_core::attrs::{ea_code, EaType};
use bird_core::conf::{Config, Reconfig, SymClass};
use bird_core::filter::{set_assert_hook, AttrDef, FilterResult, Ty};
use bird_core::log::log_capture;
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;
use std::path::PathBuf;

const BGP: ProtoClassId = ProtoClassId::Bgp;
/// Attributes of protocols which do not take part.
static ATTRS: ProtoClass = ProtoClass {
    attrs: &[
        AttrDef::new("bgp_community", EaType::IntSet, Ty::Clist, ea_code(BGP, 8)),
        AttrDef::new("bgp_ext_community", EaType::EcSet, Ty::Eclist, ea_code(BGP, 16)),
        AttrDef::new("bgp_large_community", EaType::LcSet, Ty::Lclist, ea_code(BGP, 32)),
        AttrDef::new("rip_metric", EaType::Int, Ty::Int, ea_code(ProtoClassId::Rip, 0)),
        AttrDef::new("ospf_tag", EaType::Int, Ty::Int, ea_code(ProtoClassId::Ospf, 2)),
    ],
    ..DUMMY
};
/// The real one would replace interfaces of the test by those of the system.
static DEVICE: ProtoClass =
    ProtoClass { id: ProtoClassId::Device, start_keywords: &["device"], keywords: &["device"], ..DUMMY };
static CLASSES: [&ProtoClass; 5] = [
    &DEVICE,
    &bird_proto_kernel::KERNEL,
    &bird_proto_direct::DIRECT,
    &bird_proto_static::STATIC,
    &ATTRS,
];

fn file(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/filters").join(name)
}

/// Daemon with a configuration from a file. As in the original environment,
/// there is an interface `dum0`.
fn lab(conf: &str) -> Lab {
    let mut lab = Lab::new(&CLASSES);
    lab.iface("dum0", 6, &["10.9.0.1/24", "2001:db8:9::1/64"]);
    reconfigure(&mut lab, conf);
    lab
}
fn reconfigure(lab: &mut Lab, conf: &str) {
    let cf = lab.run(|core| core.config_parse_file(&file(conf))).map_err(|e| e.to_string()).unwrap();
    lab.run(|core| core.config_commit(cf, Reconfig::Hard, Btime::ZERO));
    lab.settle();
}

/// Results of assertions evaluated while `f` runs: their number and failed ones.
fn assertions<R>(f: impl FnOnce() -> R) -> (R, usize, Vec<String>) {
    let results: Rc<RefCell<(usize, Vec<String>)>> = Rc::default();
    let sink = results.clone();
    set_assert_hook(Some(Box::new(move |ok, text, line| {
        let mut r = sink.borrow_mut();
        r.0 += 1;
        if !ok {
            r.1.push(format!("line {line}: {text}"));
        }
    })));
    let r = f();
    set_assert_hook(None);
    let (count, failed) = results.take();
    (r, count, failed)
}

/// All `bt_test_suite` of the original.
#[test]
fn original_suites() {
    let (lab, count, failed) = assertions(|| lab("test.conf"));
    assert_eq!((count, failed), (7, vec![]), "import filter vpn_filter");
    assert_eq!(lab.routes("v4").len(), 1);
    let cf = lab.core.config.clone().unwrap();
    assert_eq!(cf.tests.len(), 49);
    let mut wrong = Vec::new();
    let mut total = 0;
    let mut empty = Vec::new();
    for t in &cf.tests {
        let (res, count, failed) = assertions(|| log_capture(|| lab.core.f_eval(&t.body)));
        total += count;
        wrong.extend(failed.iter().map(|f| format!("{}: {f}", t.name)));
        if matches!(res.0, Err(FilterResult::Reject | FilterResult::Error)) {
            wrong.push(format!("{}: {res:?}", t.name));
        }
        if count == 0 {
            empty.push(&*t.name);
        }
    }
    assert_eq!(empty, ["t_nothing", "t_metanothing"]);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(total > 1000, "only {total} assertions");
}

/// Functions and filters which are not the same as in the previous configuration.
fn changed(cf: &Config) -> Vec<String> {
    let syms = cf.root_scope.order.borrow();
    let is_code = |s: &SymClass| matches!(s, SymClass::Function(_) | SymClass::Filter(_));
    syms.iter().filter(|s| is_code(&s.class.borrow()) && !s.same.get()).map(|s| s.name.to_string()).collect()
}

/// `t_reconfig` and all `bt_test_same` of the original.
#[test]
fn original_sameness() {
    set_assert_hook(Some(Box::new(|_, _, _| {})));
    let mut l = lab("test.conf");
    let cf = l.core.config.clone().unwrap();
    assert_eq!(cf.tests_same.len(), 3);
    for t in &cf.tests_same {
        let line = |s: &SymClass| match s {
            SymClass::Function(f) => f.body.get().unwrap().clone(),
            _ => panic!("{s:?}"),
        };
        let (a, b) = (line(&t.a.class.borrow()), line(&t.b.class.borrow()));
        assert_eq!(a.same(&b), t.result, "{} {}", t.a.name, t.b.name);
    }
    for conf in ["test.conf.overlay", "test.conf", "test.conf"] {
        reconfigure(&mut l, conf);
        assert_eq!(changed(l.core.config.as_ref().unwrap()), [""; 0], "{conf}");
    }
    let mut l = lab("test-reconf-begin.conf");
    assert_eq!(l.routes("master4"), ["10.0.0.0/24 unreachable [static1]"]);
    reconfigure(&mut l, "test-reconf-end.conf");
    let cf = l.core.config.clone().unwrap();
    assert_eq!(changed(&cf), ["a", "b", "c", "d"], "a change of a function affects its callers");
    assert_eq!(l.routes("master4"), [""; 0]);
}

/// Messages without those about the state of the daemon.
fn messages(lab: &mut Lab) -> Vec<String> {
    lab.log().into_iter().filter(|m| !m.starts_with("Chosen router ID")).collect()
}

#[test]
fn original_second_configuration() {
    let log = messages(&mut lab("test.conf2"));
    let expected = [
        "ahoj",
        "(enum 30)1",
        "It is from static",
        "::",
        "1.2.3.4",
        "(enum 32)4",
        "(enum 32)0",
        "15",
        "29",
        "1",
        "6",
        "hi",
        "hello",
        "community = (clist (1,2) (2,3) (4,5))",
        "community = (clist (1,2) (4,5))",
        "community = (clist )",
        "done",
    ];
    assert_eq!(log[..17], expected);
    assert_eq!(log.iter().filter(|m| **m == "done").count(), 2, "both routes without a next hop");
}

/// The configuration has more explanations; the log is from the original.
#[test]
fn access_to_routes() {
    let mut lab = lab("routes.conf");
    let log = messages(&mut lab);
    let original = std::fs::read_to_string(file("routes.log")).unwrap();
    let original: Vec<_> = original.lines().map(|l| l.split_once("> ").unwrap().1).collect();
    for (i, (ours, theirs)) in log.iter().zip(&original).enumerate() {
        assert_eq!(ours, theirs, "message {i} of {log:#?}");
    }
    assert_eq!(log.len(), original.len());
    assert_eq!(lab.routes("t5"), ["10.1.0.0/16 unicast %dum0 [setting]"]);
    for t in ["t7", "t8", "t9", "t11", "t12"] {
        assert_eq!(lab.routes(t), [""; 0], "{t}");
    }
    let left = ["10.1.0.0/16", "10.3.0.0/16", "10.5.0.0/16", "10.6.0.0/16"];
    assert_eq!(lab.routes("t13"), left.map(|n| format!("{n} unreachable [texts]")));
}
