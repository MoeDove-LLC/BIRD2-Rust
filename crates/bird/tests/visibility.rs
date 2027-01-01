//! An update runs its source command, import and synchronous propagation before
//! the next one may consult their result. A feed has no prescribed first prefix.

use bird_core::conf::Reconfig;
use bird_proto_aggregator::AGGREGATOR;
use bird_proto_pipe::PIPE;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

const ANCHOR: &str = "route 10.0.0.0/8 max 24 as 65001;";
const OTHER: &str = "route 10.0.0.0/24 max 24 as 65002;";
const A: &str = "10.0.0.0/8-24 AS65001 [s]";
const B: &str = "10.0.0.0/24-24 AS65002 [s]";

fn start(routes: &str, import: &str, consumers: &str) -> Lab {
    let mut lab = Lab::new(&[&STATIC, &PIPE, &AGGREGATOR]);
    lab.configure(&format!(
        "roa4 table roas; roa4 table mirror; {consumers}
         protocol static s {{ disabled; roa4 {{ table roas; rpki reload off; import {import}; }}; {routes} }}"
    ));
    lab.command("enable s");
    lab
}

#[test]
fn validation_during_import() {
    let routes = format!("{ANCHOR} {OTHER}");
    let valid = "where net.asn = 65001 || roa_check(roas, 10.0.0.0/8, 65001) = ROA_VALID";
    let unknown = "where roa_check(roas, 10.0.0.0/8, 65001) = ROA_UNKNOWN";
    // The first update changes the answer from Unknown to Valid.
    assert_eq!(start(&routes, valid, "").routes("roas"), [A, B]);

    // Recreate the table under the same name. Neither the old anchor nor a
    // second read of the empty table may affect the new imports.
    let mut l = start(ANCHOR, "all", "");
    assert_eq!(l.routes("roas"), [A]);
    l.configure("roa4 table mirror; protocol static empty { roa4 { table mirror; }; }");
    l.configure(&format!(
        "roa4 table roas;
         protocol static s {{ roa4 {{ table roas; rpki reload off; import {unknown}; }}; {routes} }}"
    ));
    assert_eq!(l.routes("roas"), [A]);
}

#[test]
fn static_commands_see_previous_writes() {
    let command = "route 10.0.0.0/24 max 24 as 65002 {
        if roa_check(roas, 10.0.0.0/8, 65001) != ROA_VALID then reject; };";
    assert_eq!(start(&format!("{ANCHOR} {command}"), "all", "").routes("roas"), [A, B]);
}

#[test]
fn export_does_not_see_later_imports() {
    let pipe = "protocol pipe p { table roas; peer table mirror; import none; rpki reload off;
        export where net.asn = 65001 || roa_check(roas, 10.0.0.0/8, 65001) = ROA_VALID; }";
    let l = start(&format!("{OTHER} {ANCHOR}"), "all", pipe);
    assert_eq!(l.routes("roas"), [A, B]);
    assert_eq!(l.routes("mirror"), [A]);
}

#[test]
fn import_sees_nested_pipe() {
    let pipes = "function authorized() { return roa_check(mirror, 10.0.0.0/8, 65001) = ROA_VALID; }
        roa4 table relay;
        protocol pipe p { table roas; peer table relay; import none; export all; }
        protocol pipe q { table relay; peer table mirror; import none; export all; }";
    let l = start(&format!("{ANCHOR} {OTHER}"), "where net.asn = 65001 || authorized()", pipes);
    assert_eq!(l.routes("mirror"), [A, B]);
}

/// Moving old occupants ahead of new candidates is safe only when doing
/// so cannot change what the next validation query sees.
#[test]
fn limited_revalidation_of_roas() {
    // A read of another, independent table must still allow a quota swap.
    let with_merge = |limit, filter: &str, merge: &str| {
        format!(
            "roa4 table roas; roa4 table mirror; roa4 table authority; roa4 table grouped;
             protocol pipe p {{ table roas; peer table mirror; import none; export all; }}
             protocol aggregator agg {{ table roas; peer table grouped; import all; export all;
                 aggregate on net; merge by {{ {merge} }}; }}
             protocol static s {{ roa4 {{ table roas; rpki reload off; import where {filter};
                 import limit {limit} action block; }};
                 route 10.0.0.0/24 max 24 as 65002 {{
                     if roa_check(authority, 10.0.0.0/8, 65001) != ROA_UNKNOWN then reject;
                 }};
                 {ANCHOR}
             }}"
        )
    };
    let config = |limit, filter: &str| with_merge(limit, filter, "accept;");
    let mut l = Lab::new(&[&STATIC, &PIPE, &AGGREGATOR]);
    l.configure(&config(1, "net.asn = 65001"));
    assert_eq!(l.routes("mirror"), [A]);
    l.configure(&config(1, "net.asn = 65002"));
    assert_eq!(l.routes("mirror"), [B]);
    l.configure(&config(1, "net.asn = 65001"));
    assert_eq!(l.routes("mirror"), [A]);
    // B is evaluated before A and must still see it in each derived table.
    for table in ["mirror", "grouped"] {
        let filter = format!("net.asn = 65002 && roa_check({table}, 10.0.0.0/8, 65001) = ROA_VALID");
        l.configure(&config(2, &filter));
        assert_eq!(l.routes("mirror"), [B], "{table}");
        l.configure(&config(1, "net.asn = 65001"));
        assert_eq!(l.routes("mirror"), [A]);
    }
    // The read can also be in the protocol between the two filters.
    let merge = "if net.asn = 65001 || roa_check(roas, 10.0.0.0/8, 65001) = ROA_VALID then accept; reject;";
    l.configure(&with_merge(2, "net.asn = 65001", merge));
    l.configure(&with_merge(2, "net.asn = 65002", merge));
    assert_eq!(l.routes("grouped"), ["10.0.0.0/24-24 AS65002 [agg]"]);
}

#[test]
fn converging_pipes_preserve_source_order() {
    let mut lab = Lab::new(&[&STATIC, &PIPE]);
    lab.configure(
        "ipv4 table relay; ipv4 table limited;
         protocol static s { disabled; ipv4;
             route 10.2.0.0/16 blackhole;
             route 10.3.0.0/16 unreachable;
         }
         protocol pipe second { table master4; peer table relay; import none; export where net = 10.3.0.0/16; }
         protocol pipe first { table master4; peer table relay; import none; export where net = 10.2.0.0/16; }
         protocol pipe sink { table relay; peer table limited; import none;
             export all; export limit 1 action block;
         }",
    );
    lab.command("enable s");
    assert_eq!(lab.routes("relay"), lab.routes("master4"));
    assert_eq!(lab.routes("limited"), ["10.2.0.0/16 blackhole [s]"]);
}

#[test]
fn merge_sees_previous_groups() {
    let merge = "protocol aggregator agg { table roas; peer table mirror; import all; export all;
        aggregate on net; merge by {
            if net.asn = 65001 || roa_check(mirror, 10.0.0.0/8, 65001) = ROA_VALID then accept;
            reject;
        }; }";
    let l = start(&format!("{ANCHOR} {OTHER}"), "all", merge);
    assert_eq!(l.routes("mirror"), ["10.0.0.0/8-24 AS65001 [agg]", "10.0.0.0/24-24 AS65002 [agg]"]);
}

#[test]
fn feed_admits_only_the_first_route() {
    let filter = "where roa_check(mirror, 10.0.0.0/8, 65001) = ROA_UNKNOWN
                      && roa_check(mirror, 10.0.0.0/24, 65002) = ROA_UNKNOWN";
    let config = |options: &str| {
        format!(
            "roa4 table roas; roa4 table mirror;
             protocol static s {{ roa4 {{ table roas; }}; {ANCHOR} {OTHER} }}
             protocol pipe p {{ table roas; peer table mirror; import none; rpki reload off; {options} }}"
        )
    };
    for refeed in [false, true] {
        let mut lab = Lab::new(&[&STATIC, &PIPE]);
        let disabled = format!("disabled; export {filter};");
        lab.configure(&config(if refeed { "export none;" } else { &disabled }));
        assert_eq!(lab.routes("roas"), [A, B]);
        assert!(lab.routes("mirror").is_empty());
        if refeed {
            lab.commit(&config(&format!("export {filter};")), Reconfig::Soft);
            lab.settle();
            lab.command("reload out p");
        } else {
            lab.command("enable p");
        }
        let got = lab.routes("mirror");
        assert!(got == [A] || got == [B], "refeed {refeed}: {got:?}");
    }
}
