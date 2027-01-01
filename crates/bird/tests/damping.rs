//! Route flap damping in a running daemon. A pipe damps routes of protocol
//! `static`, which flap by changes of its configuration.

use bird_core::prelude::*;
use bird_proto_pipe::PIPE;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

const SLOW: &str = "import damping { half life 1000; suppress 1500; max suppress time 4000; };";

/// Configuration with a damped route which is present or not.
fn config(damping: &str, route: &str) -> String {
    format!(
        "ipv4 table raw; attribute int tag;
        protocol static s {{ ipv4 {{ table raw; }}; route 10.2.0.0/16 blackhole; {route} }}
        protocol pipe p {{ table master4; peer table raw; import all; {damping} }}"
    )
}
const ROUTE: &str = "route 10.1.0.0/16 blackhole;";

fn lab(damping: &str) -> Lab {
    let mut l = Lab::new(&[&STATIC, &PIPE]);
    l.configure(&config(damping, ROUTE));
    l
}
fn flap(l: &mut Lab, damping: &str, times: u32) {
    for _ in 0..times {
        l.configure(&config(damping, ""));
        l.configure(&config(damping, ROUTE));
    }
}

const BOTH: [&str; 2] = ["10.1.0.0/16 blackhole [s]", "10.2.0.0/16 blackhole [s]"];
const DAMPED: [&str; 2] = ["10.1.0.0/16 blackhole [s] damped", "10.2.0.0/16 blackhole [s]"];

#[test]
fn suppression_and_release_by_time() {
    let damping = "import damping { half life 1; suppress 1500; max suppress time 2; };";
    let mut l = lab(damping);
    flap(&mut l, damping, 1);
    assert_eq!(l.routes("master4"), BOTH);
    flap(&mut l, damping, 1);
    assert_eq!(l.routes("master4"), DAMPED);
    // log2(2000 / 750) = 1.415 s
    l.wait(Btime::millis(1200));
    assert_eq!(l.routes("master4"), DAMPED);
    l.wait(Btime::millis(400));
    assert_eq!(l.routes("master4"), BOTH);
}

#[test]
fn commands() {
    let mut l = lab(SLOW);
    let heading = "2029-Network              Source     Protocol          Penalty  Flaps    Reuse  State\n";
    assert_eq!(l.cli("show damping"), format!("{heading}0000 \n"));
    flap(&mut l, SLOW, 2);

    let out = l.cli("show damping");
    let row: Vec<&str> = out.lines().nth(1).unwrap().split_whitespace().collect();
    assert_eq!((row[0], &row[1..3], row[4], row[6]), ("1029-10.1.0.0/16", &["0", "p.pri"][..], "2", "suppressed"));
    assert!((1990..=2000).contains(&row[3].parse::<u32>().unwrap()), "{out}");
    // 1000 s * log2(2000 / 750) = 1415 s
    assert!((1405..=1415).contains(&row[5].parse::<u32>().unwrap()), "{out}");
    assert_eq!(l.cli("show damping p 10.1.0.0/16").lines().count(), 3);
    assert_eq!(l.cli("show damping p 10.2.0.0/16"), format!("{heading}0000 \n"));
    assert_eq!(l.cli("show damping s"), "8003 No channels with damping match\n");

    let out = l.cli("show route damped all");
    assert!(out.contains("\tdamping: suppressed, penalty ") && out.contains(", 2 flaps, reuse in 14"), "{out}");
    assert!(!out.contains("10.2.0.0/16"), "{out}");
    assert!(!out.contains("] * ("), "a suppressed route is not the best one: {out}");
    assert_eq!(l.cli("show route 10.1.0.0/16 table master4"), "8001 Network not found\n");
    let out = l.cli("show protocols all p");
    assert!(out.contains("    Damping:        1 suppressed, 1 with history\n"), "{out}");
    assert!(out.contains("Thresholds:   suppress 1500, reuse 750, maximum 12000\n"), "{out}");

    assert_eq!(l.command("clear damping s"), "8003 No channels with damping match\n");
    assert_eq!(l.routes("master4"), DAMPED);
    assert_eq!(l.command("clear damping p"), "0030 1 histories cleared, 1 routes released\n");
    assert_eq!(l.routes("master4"), BOTH);
    assert_eq!(l.cli("show damping"), format!("{heading}0000 \n"));
}

#[test]
fn changes_of_attributes() {
    let mut l = lab(SLOW);
    let tagged = |tag: u32| config(SLOW, &format!("route 10.1.0.0/16 blackhole {{ tag = {tag}; }};"));
    // The first one adds the attribute; 4 * 500 is above 1500.
    for tag in 1..=3 {
        l.configure(&tagged(tag));
        assert_eq!(l.routes("master4"), BOTH);
    }
    l.configure(&tagged(4));
    assert_eq!(l.routes("master4"), DAMPED);
    assert!(l.cli("show route damped all").contains("\ttag: 4\n"));
}

#[test]
fn moving_a_policy_gateway_is_not_a_flap() {
    let mut l = Lab::new(&[&STATIC, &PIPE]);
    let damping = "import damping { change penalty 900; suppress 1500; };";
    let policy = "gw = 192.0.2.9; derived = ifindex;";
    let config = |tag| {
        format!(
            "ipv4 table raw; attribute int tag; attribute int derived;
            protocol static s {{
                ipv4 {{ {damping} import filter {{ if net = 10.2.0.0/16 then {{ {policy} }} accept; }}; }};
                route 10.1.0.0/16 blackhole {{ {policy} tag = {tag}; }};
                route 10.2.0.0/16 blackhole {{ tag = {tag}; }};
                route 10.4.0.0/16 blackhole {{ tag = {tag}; }};
            }}
            protocol static r {{ ipv4 {{ table raw; }}; route 10.3.0.0/16 blackhole {{ tag = {tag}; }}; }}
            protocol pipe p {{ table master4; peer table raw; {damping} import filter {{ {policy} accept; }}; export none; }}"
        )
    };
    let routes = |iface, state| {
        [
            format!("10.1.0.0/16 unicast 192.0.2.9%{iface} [s]{state}"),
            format!("10.2.0.0/16 unicast 192.0.2.9%{iface} [s]{state}"),
            format!("10.3.0.0/16 unicast 192.0.2.9%{iface} [r]{state}"),
            format!("10.4.0.0/16 blackhole [s]{state}"),
        ]
    };
    l.iface("wide", 1, &["192.0.2.1/24"]);
    l.configure(&config(1));
    // Two real changes suppress the path. The local change in between
    // must neither count as another flap nor erase the first penalty.
    l.configure(&config(2));
    assert_eq!(l.routes("master4"), routes("wide", ""));
    l.iface("narrow", 2, &["192.0.2.2/28"]);
    assert_eq!(l.routes("master4"), routes("narrow", ""));
    l.configure(&config(3));
    assert_eq!(l.routes("master4"), routes("narrow", " damped"));
    l.iface_delete("narrow");
    assert_eq!(l.routes("master4"), routes("wide", " damped"));
}

#[test]
fn resolving_a_missing_gateway_is_not_a_readvertisement() {
    let mut l = Lab::new(&[&STATIC]);
    let config = "protocol static s {
        ipv4 { import damping { readvertise penalty 1800; suppress 1500; }; };
        route 10.1.0.0/16 blackhole { gw = 192.0.2.9; };
    }";
    l.iface("first", 1, &["192.0.2.1/24"]);
    l.configure(config);
    assert_eq!(l.routes("master4"), ["10.1.0.0/16 unicast 192.0.2.9%first [s]"]);
    l.configure(&config.replace("192.0.2.9", "192.0.3.9"));
    assert!(l.routes("master4").is_empty());
    l.iface("second", 2, &["192.0.3.1/24"]);
    assert_eq!(l.routes("master4"), ["10.1.0.0/16 unicast 192.0.3.9%second [s]"]);
}

#[test]
fn what_is_not_a_flap() {
    let mut l = lab(SLOW);
    for i in 0..5 {
        l.command("reload in p");
        l.command("restart p");
        let filter = format!("import damping {{ half life 1000; suppress 1500; }}; import filter {{ tag = {i}; accept; }};");
        l.configure(&config(&filter, ROUTE));
        assert!(l.cli("show route 10.1.0.0/16 all").contains(&format!("\ttag: {i}\n")));
    }
    assert_eq!(l.cli("show damping").lines().count(), 2, "there are histories");
}

#[test]
fn reconfiguration() {
    let mut l = lab(SLOW);
    flap(&mut l, SLOW, 2);
    let since = l.proto("p").last_state_change;
    let mut change = |damping: &str| {
        l.configure(&config(damping, ROUTE));
        assert_eq!(l.proto("p").last_state_change, since, "restart by {damping}");
        (l.routes("master4"), l.cli("show damping").lines().count())
    };
    let (damped, both) = (DAMPED.map(String::from).to_vec(), BOTH.map(String::from).to_vec());
    // Suppressed routes wait for the reuse threshold even after the other is raised.
    assert_eq!(change("import damping;"), (damped, 3));
    assert_eq!(change("import damping { reuse 2500; };"), (both.clone(), 3));
    assert_eq!(change("import damping off;"), (both.clone(), 1));
    assert_eq!(change(SLOW), (both, 2));

    // Damping which has just begun does not know the route until it is announced,
    // so the first withdraw does not count.
    flap(&mut l, SLOW, 2);
    assert_eq!(l.routes("master4"), BOTH);
    flap(&mut l, SLOW, 1);
    assert_eq!(l.routes("master4"), DAMPED);
    l.configure(&config("", ROUTE));
    assert_eq!(l.routes("master4"), BOTH);
}

/// Unlike the command `restart`, another peer table makes a new protocol of it.
#[test]
fn restart_by_reconfiguration_forgets_history() {
    let mut l = lab(SLOW);
    flap(&mut l, SLOW, 2);
    l.command("restart p");
    assert_eq!(l.routes("master4"), DAMPED);
    l.configure(&config(SLOW, ROUTE).replace("raw", "other"));
    assert_eq!(l.routes("master4"), BOTH);
    assert_eq!(l.cli("show damping").lines().count(), 2, "there are histories");
}

#[test]
fn exemption_by_filter() {
    let exempt = format!("{SLOW} import filter {{ if net = 10.1.0.0/16 then damping = false; accept; }};");
    let mut l = lab(&exempt);
    flap(&mut l, &exempt, 5);
    assert_eq!(l.routes("master4"), BOTH);
    // Counting begins with the first announcement without the exemption.
    l.configure(&config(SLOW, ROUTE));
    flap(&mut l, SLOW, 2);
    assert_eq!(l.routes("master4"), DAMPED);
    // The attribute releases a route too.
    l.configure(&config(&exempt, ROUTE));
    assert_eq!(l.routes("master4"), BOTH);
    assert_eq!(l.cli("show damping").lines().count(), 2, "there are histories");
}

#[test]
fn errors_in_configuration() {
    let mut l = lab("");
    let mut error = |options: &str| l.config_error(&config(&format!("import damping {{ {options} }};"), ROUTE));
    assert_eq!(error("reuse 6000;"), "Damping reuse threshold must be lower than suppress threshold");
    assert!(error("suppress 20000;").starts_with("Damping suppress threshold 20000 is above maximum penalty 12000"));
    assert!(error("half life 0;").contains("half life"));
    assert!(error("half life 100000;").contains("half life"));
    assert!(error("max suppress time 0;").contains("max suppress time"));
    assert_eq!(error("withdraw penalty 0; change penalty 0;"), "Damping without any penalty");
    assert!(error("color 5;").starts_with("syntax error"));
    assert!(error("half 5;").starts_with("syntax error"));
}

/// Existing configurations may use the new words for symbols.
#[test]
fn new_words_are_not_reserved() {
    let mut l = Lab::new(&[&STATIC, &PIPE]);
    l.configure(
        "define damping = 5; define reuse = 6; define penalty = 7; define suppress = 8; define damped = 9;
        define half = 1; define life = 2;
        protocol static s { ipv4 { import where damping + reuse + penalty + suppress + damped + half + life = 38; };
            route 10.1.0.0/16 blackhole; }",
    );
    assert_eq!(l.routes("master4"), BOTH[..1]);
}
