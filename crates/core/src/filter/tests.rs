//! Tests of filters: the test configuration of the original (`filter/test.conf`,
//! run as by `filter/filter_test.c`) and behaviour not covered by it.

use super::*;
use crate::attrs::{ea_code, EaVal, Eattr, Nexthop, Rta};
use crate::conf::{CfResult, Parser, ProtoConfig, SymClass};
use crate::log::{log_capture, Level};
use crate::proto::{ProtoClass, ProtoClassId, ProtoId};
use std::cell::RefCell;

mod eval;

const BGP: ProtoClassId = ProtoClassId::Bgp;

/// Attributes of protocols which are not a part of the core.
const BGP_ATTRS: &[AttrDef] = &[
    AttrDef::new("bgp_origin", EaType::Int, Ty::EnumBgpOrigin, ea_code(BGP, 1)).flags(0x40),
    AttrDef::new("bgp_path", EaType::AsPath, Ty::Path, ea_code(BGP, 2)).flags(0x40),
    AttrDef::new("bgp_next_hop", EaType::IpAddress, Ty::Ip, ea_code(BGP, 3)).flags(0x40),
    AttrDef::new("bgp_med", EaType::Int, Ty::Int, ea_code(BGP, 4)).flags(0x80),
    AttrDef::new("bgp_local_pref", EaType::Int, Ty::Int, ea_code(BGP, 5)).flags(0x40),
    AttrDef::new("bgp_atomic_aggr", EaType::Opaque, Ty::EnumEmpty, ea_code(BGP, 6)).flags(0x40),
    AttrDef::new("bgp_community", EaType::IntSet, Ty::Clist, ea_code(BGP, 8)).flags(0xc0),
    AttrDef::new("bgp_originator_id", EaType::RouterId, Ty::Quad, ea_code(BGP, 9)).flags(0x80),
    AttrDef::new("bgp_ext_community", EaType::EcSet, Ty::Eclist, ea_code(BGP, 16)).flags(0xc0),
    AttrDef::new("bgp_large_community", EaType::LcSet, Ty::Lclist, ea_code(BGP, 32)).flags(0xc0),
];
const OTHER_ATTRS: &[AttrDef] = &[
    AttrDef::new("rip_metric", EaType::Int, Ty::Int, ea_code(ProtoClassId::Rip, 0)),
    AttrDef::new("ospf_tag", EaType::Int, Ty::Int, ea_code(ProtoClassId::Ospf, 2)),
    AttrDef::new("krt_lock_mtu", EaType::Bitfield, Ty::Bool, ea_code(ProtoClassId::Kernel, 0x20)).bit(2),
    AttrDef::new("krt_lock_window", EaType::Bitfield, Ty::Bool, ea_code(ProtoClassId::Kernel, 0x20)).bit(3),
];

/// Skip an item of a protocol, or a whole one in braces.
fn skip_item(p: &mut Parser<'_>, _: &mut ProtoConfig) -> CfResult<bool> {
    let mut depth = 0;
    while depth > 0 || !(p.at(";") || p.at("}")) {
        depth += p.at("{") as i32 - p.at("}") as i32;
        p.advance()?;
    }
    Ok(true)
}

/// Class of protocols which are parsed only.
const fn class(start: &'static [&'static str], id: ProtoClassId, attrs: &'static [AttrDef]) -> ProtoClass {
    ProtoClass { start_keywords: start, id, attrs, parse_item: skip_item, ..crate::testutil::DUMMY_CLASS }
}
static CLASSES: [ProtoClass; 6] = [
    class(&["device"], ProtoClassId::Device, &[]),
    class(&["static"], ProtoClassId::Static, &[]),
    class(&["direct"], ProtoClassId::Direct, &[]),
    class(&["kernel"], ProtoClassId::Kernel, &[]),
    class(&["bgp"], BGP, BGP_ATTRS),
    class(&["rip"], ProtoClassId::Rip, OTHER_ATTRS),
];

fn core() -> Core {
    Core::new(CLASSES.iter().collect())
}

/// Parse text with a protocol appended, as there must be one.
fn parse(core: &mut Core, text: &str) -> Result<Config, String> {
    core.config_parse_str("t.conf", &format!("{text}\nprotocol device {{}}")).map_err(|e| e.msg)
}

const ROA_SUITES: [&str; 3] = ["t_roa_check", "t_aspa_check", "t_aspa_check_official"];

/// Run a suite and return failed assertions.
fn run_suite(core: &Core, body: &Line) -> (usize, Vec<String>) {
    let results: Rc<RefCell<(usize, Vec<String>)>> = Rc::default();
    let sink = results.clone();
    set_assert_hook(Some(Box::new(move |ok, text, line| {
        let mut r = sink.borrow_mut();
        r.0 += 1;
        if !ok {
            r.1.push(format!("line {line}: {text}"));
        }
    })));
    let (res, log) = log_capture(|| core.f_eval(body));
    set_assert_hook(None);
    let mut r = results.take();
    if matches!(res, Err(e) if e >= FilterResult::Reject) {
        r.1.push(format!("failed with {res:?}: {log:?}"));
    }
    r
}

/// All suites of the original except of those which need routes in tables.
#[test]
fn original_suites() {
    let mut core = core();
    let (cf, _) = log_capture(|| core.config_parse_file(&data_file("test.conf")).map_err(|e| e.to_string()));
    let cf = cf.unwrap();
    assert_eq!((cf.tests.len(), cf.tests_same.len()), (49, 3));
    let mut failed = Vec::new();
    let mut count = 0;
    for t in cf.tests.iter().filter(|t| !ROA_SUITES.contains(&&*t.name)) {
        let (n, errors) = run_suite(&core, &t.body);
        count += n;
        failed.extend(errors.iter().map(|e| format!("{} ({}): {e}", t.name, t.desc)));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
    assert!(count > 900, "only {count} assertions");
}

fn data_file(name: &str) -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/filter/testdata").join(name)
}

/// Functions and filters which differ from those of the previous configuration.
fn changed(new: &Config, old: &Config) -> Vec<String> {
    filter_commit(new, Some(old));
    let syms = new.root_scope.order.borrow();
    let changed = syms.iter().filter(|s| {
        matches!(&*s.class.borrow(), SymClass::Function(_) | SymClass::Filter(_)) && !s.same.get()
    });
    changed.map(|s| s.name.to_string()).collect()
}

/// `t_reconfig` and tests `bt_test_same` of the original.
#[test]
fn original_sameness() {
    let mut core = core();
    let mut old: Option<Config> = None;
    for file in ["test.conf", "test.conf.overlay", "test.conf", "test.conf"] {
        let cf = core.config_parse_file(&data_file(file)).map_err(|e| e.to_string()).unwrap();
        if let Some(old) = &old {
            assert_eq!(changed(&cf, old), [""; 0], "{file}");
        }
        for t in &cf.tests_same {
            let (a, b) = (function_line(&t.a), function_line(&t.b));
            assert_eq!(a.same(&b), t.result, "{} {}", t.a.name, t.b.name);
        }
        old = Some(cf);
    }
    let begin = core.config_parse_file(&data_file("test-reconf-begin.conf")).unwrap();
    let end = core.config_parse_file(&data_file("test-reconf-end.conf")).unwrap();
    assert_eq!(changed(&end, &begin).len(), 4, "a change of a() affects its callers");
}

fn function_line(s: &SymRef) -> Line {
    match &*s.class.borrow() {
        SymClass::Function(f) => f.body.get().unwrap().clone(),
        c => panic!("{c:?}"),
    }
}
