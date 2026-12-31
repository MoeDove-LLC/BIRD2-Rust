//! Filters in a complete daemon: test configurations of the original
//! (`filter/test*.conf`), run as by its `filter/filter_test.c`, and access to
//! routes compared with the log of the original.

use bird_core::conf::{Config, Reconfig, SymClass};
use bird_core::filter::{set_assert_hook, FilterResult};
use bird_core::log::log_capture;
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;
use std::path::PathBuf;

/// The real one would replace interfaces of the test by those of the system.
static DEVICE: ProtoClass =
    ProtoClass { id: ProtoClassId::Device, start_keywords: &["device"], ..DUMMY };
static CLASSES: [&ProtoClass; 9] = [
    &DEVICE,
    &bird_proto_kernel::KERNEL,
    &bird_proto_direct::DIRECT,
    &bird_proto_static::STATIC,
    &bird_proto_pipe::PIPE,
    &bird_proto_babel::BABEL,
    &bird_proto_bgp::BGP,
    &bird_proto_rip::RIP,
    &bird_proto_ospf::OSPF,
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

/// Number of commands in the configuration of the original, which may get more.
fn written(command: &str) -> usize {
    include_str!("filters/test.conf").lines().filter(|l| l.starts_with(command)).count()
}

/// All `bt_test_suite` of the original.
#[test]
fn original_suites() {
    let (lab, count, failed) = assertions(|| lab("test.conf"));
    assert_eq!((count, failed), (7, vec![]), "import filter vpn_filter");
    assert_eq!(lab.routes("v4").len(), 1);
    let cf = lab.core.config.clone().unwrap();
    assert_eq!(cf.tests.len(), written("bt_test_suite("));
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
    assert_eq!(cf.tests_same.len(), written("bt_test_same("));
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

/// Messages without those about the state of the daemon, and without warnings about wrong
/// constants, which the original does not have (`config/rfc_core.txt`).
fn messages(lab: &mut Lab) -> Vec<String> {
    let is_other =
        |m: &String| m.starts_with("Chosen router ID") || m.ends_with(", so the filter ends with an error here");
    lab.log().into_iter().filter(|m| !is_other(m)).collect()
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

/// Run a configuration and compare the log with that of the original in a file.
fn compare_logs(name: &str) -> Lab {
    let mut lab = lab(&format!("{name}.conf"));
    let log = messages(&mut lab);
    let original = std::fs::read_to_string(file(&format!("{name}.log"))).unwrap();
    let original: Vec<_> = original.lines().map(|l| l.split_once("> ").unwrap().1).collect();
    for (i, (ours, theirs)) in log.iter().zip(&original).enumerate() {
        assert_eq!(ours, theirs, "message {i} of {log:#?}");
    }
    assert_eq!(log.len(), original.len());
    lab
}

#[test]
fn errors() {
    let lab = compare_logs("errors");
    for t in ["t1", "t2", "t3", "t4"] {
        assert_eq!(lab.routes(t), [""; 0], "{t}");
    }
}

#[test]
fn access_to_routes() {
    let lab = compare_logs("routes");
    assert_eq!(lab.routes("t5"), ["10.1.0.0/16 unicast %dum0 [setting]"]);
    for t in ["t7", "t8", "t9", "t11", "t12"] {
        assert_eq!(lab.routes(t), [""; 0], "{t}");
    }
    let left = ["10.1.0.0/16", "10.3.0.0/16", "10.5.0.0/16", "10.6.0.0/16"];
    assert_eq!(lab.routes("t13"), left.map(|n| format!("{n} unreachable [texts]")));
}

/// Behaviour different from the original, with routes.
#[test]
fn additions() {
    let conf = |filter: &str| {
        format!(
            "protocol device {{}} protocol static st {{ ipv4 {{ import filter {{ {filter} }}; }};
            route 10.1.0.0/16 via 10.9.0.2; }}"
        )
    };
    let run = |filter: &str| {
        let mut lab = Lab::new(&CLASSES);
        lab.iface("dum0", 6, &["10.9.0.1/24"]);
        lab.configure(&conf(filter));
        (messages(&mut lab), lab.routes("master4"))
    };
    let route = "10.1.0.0/16 unicast 10.9.0.2%dum0 [st]";

    // Unset of one flag cleared the others, too
    let flags = "krt_lock_mtu = true; krt_lock_window = true; unset(krt_lock_mtu);
        print krt_lock_mtu, krt_lock_window; unset(krt_lock_window); print defined(krt_lock_window); accept;";
    assert_eq!(run(flags), (vec!["FALSETRUE".to_string(), "FALSE".into()], vec![route.to_string()]));
    let damping = "print damping; damping = false; print damping; unset(damping); print damping; accept;";
    assert_eq!(run(damping).0, ["(void)", "FALSE", "(void)"]);
    let (log, routes) = run("preference = 65535; print preference; preference = 65536; accept;");
    assert_eq!(log, ["65535", "filters, line 1: Setting preference value out of bounds"]);
    assert_eq!(routes, [""; 0]);
    // The end of a filter logs what is left
    assert_eq!(run("printn \"kept\"; accept;").0, ["kept"]);

    let mut lab = Lab::new(&CLASSES);
    // These could abort the original
    for f in ["net.ip;", "bt_check_assign(net, 10.0.0.0/8);", "proto.append(\"x\");", "bt_check_assign(source, RTS_BGP);"] {
        assert_eq!(lab.config_error(&conf(f)), "This static attribute is read-only.", "{f}");
    }

    let nets = "protocol device {} mpls domain d; mpls table m; protocol static { mpls { table m; import filter {
        print net.label, \" \", net.type = NET_MPLS; accept; }; }; route mpls 77 unreachable; }";
    lab.configure(nets);
    assert_eq!(messages(&mut lab), ["77 TRUE"]);
    let neighbor = "print (neighbor 10.9.0.5%6).ifindex; print net.ifindex; accept;";
    assert_eq!(run(neighbor).0, ["6", "filters, line 1: Neighbor address expected"]);
}

/// `dump filter bytecode` shows also filters of exports, unlike the original.
#[test]
fn dump() {
    let mut lab = Lab::new(&CLASSES);
    lab.configure(
        "protocol device {} filter named { if net.len > 24 then reject; accept; }
        protocol static st { ipv4 { import filter named; export where source = RTS_STATIC; }; }",
    );
    let text = bird_core::dump::Dump::text(|out| lab.core.filters_dump_all(out));
    let lines: Vec<_> = text.lines().collect();
    let find = |t: &str| lines.iter().position(|l| *l == t).unwrap_or_else(|| panic!("no {t} in {text}"));
    let (named, import) = (find("Named filter named:"), find("Protocol st, channel ipv4, import: named"));
    let export = find("Protocol st, channel ipv4, export: (unnamed)");
    assert!(named < import && import + 1 == export && export + 1 < lines.len(), "{text}");
    assert!(lines[named + 1..import].iter().any(|l| l.contains("LT")), "{text}");
}
