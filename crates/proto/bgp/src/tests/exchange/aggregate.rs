//! UPDATEs made from merged routes.

use super::{attrs, merge, update, Wire, AGGREGATOR, FROM_3};

fn expect_summary(w: &mut Wire, peer: &str) {
    let messages = w.sent(peer);
    let [body] = messages.as_slice() else { panic!("expected one UPDATE for {peer}, got {messages:?}") };
    let (withdrawn, _, announced) = super::super::update_sections(body);
    assert!(withdrawn.is_empty());
    assert_eq!(announced, [8, 10]); // 10.0.0.0/8
}

#[test]
fn split_horizon_includes_every_contributor() {
    let config = "
        protocol aggregator {
          table master4; peer table master4; export all;
          aggregate to 10.0.0.0/8; aggregate on net; merge by { accept; };
        }
        protocol bgp a {
          local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
          ipv4 { import all; export where net = 10.0.0.0/8; };
        }
        protocol bgp b {
          local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
          ipv4 { import all; export where net = 10.0.0.0/8; };
        }";
    let mut w = Wire::new(&[&AGGREGATOR], config);
    w.receive("a", &update("", FROM_3, "180a0101")).unwrap();
    assert!(w.sent("a").is_empty());
    expect_summary(&mut w, "b");

    let from_2 = FROM_3.replace("fdeb", "fdea").replace("0a000003", "0a000002");
    w.receive("b", &update("", &from_2, "180a0102")).unwrap();
    assert!(w.sent("a").is_empty());
    assert_eq!(w.sent("b"), [update("080a", "", "")]);

    w.receive("a", &update("180a0101", "", "")).unwrap();
    expect_summary(&mut w, "a");
    assert!(w.sent("b").is_empty());
}

#[test]
fn reflection_during_restart() {
    let config = format!(
        "{} ipv4 table remote;
         protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65001; rr client;
           ipv4 {{ table t1; import all; export none; allow unresolved next hop; }}; }}
         protocol bgp tx {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
           ipv4 {{ table t2; import none; export filter {{ unset(bgp_origin); accept; }}; }}; }}
         protocol bgp rx {{ local 10.0.0.2 as 65001; neighbor 10.0.0.1 as 65001; router id 10.0.0.2;
           ipv4 {{ table remote; import all; export none; gateway recursive; igp table master4; }}; }}",
        merge("aggregate to 10.0.0.0/8; aggregate on net; merge by { accept; }")
    );
    let mut w = Wire::new(&[&AGGREGATOR], &config);
    let refresh = |w: &mut Wire, nlri| {
        let input = "40010102 400200 4003040a000003 40050400000064";
        w.receive("src", &update("", input, nlri)).unwrap();
        w.pass("tx", "rx");
        attrs(w, "remote")
    };
    let first = refresh(&mut w, "180a0101 180a0102");
    assert!(first.contains(&"origin: Incomplete".into()), "{first:?}");
    assert!(first.contains(&"originator_id: 10.0.0.3".into()));
    assert!(first.contains(&"cluster_list: 10.0.0.1".into()));

    // The next OPEN changes the speaker, but one retained route still
    // belongs to the previous one. The UPDATE attributes are identical.
    w.with("src", |p, core| {
        p.remote_id = 0x0a00_0004;
        p.publish_info(core);
    });
    assert!(refresh(&mut w, "180a0101").is_empty());
    let last = refresh(&mut w, "180a0102");
    assert!(last.contains(&"originator_id: 10.0.0.4".into()), "{last:?}");
}

fn grouped(keys: &str) -> Wire {
    let project = merge(&format!(
        "aggregate to length 8; aggregate on net{keys}; merge by {{ unset(bgp_community); accept; }}"
    ));
    let config = format!(
        "{project}
         protocol bgp src {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
           ipv4 {{ table t1; import filter {{ bgp_med = 42; accept; }}; export none; }}; }}
         protocol bgp dst {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
           ipv4 {{ table t2; import none; export all; }}; }}"
    );
    Wire::new(&[&AGGREGATOR], &config)
}

#[test]
fn agreement_before_grouping() {
    for key in ["", ", bgp_origin"] {
        let mut w = grouped(key);
        let first = "40010100 40020602010000fdeb 4003040a000003";
        w.receive("src", &update("", first, "180a0101 180b0101")).unwrap();
        assert_eq!(w.lab.routes("t2").len(), 2);
        let second = first.replacen("40010100", "40010101", 1);
        // Even when an import policy sets the same MED on every route.
        for (extra, inherited) in [("80040400000000", "med: 0"), ("c0230400000007", "otc: 7")] {
            let send = |w: &mut Wire, attrs: &str, net| {
                w.receive("src", &update("", &format!("{attrs} {extra}"), net)).unwrap();
            };
            // Neither missing MED vs zero nor missing OTC vs present agree.
            send(&mut w, &second, "180a0102");
            let survivors = w.lab.routes("t2");
            assert_eq!(survivors.len(), 1, "{key} {extra} {survivors:?}");
            assert!(survivors[0].starts_with("11.0.0.0/8 "));
            send(&mut w, first, "180a0101");
            let groups = if key.is_empty() { 1 } else { 2 };
            assert_eq!(w.lab.routes("t2").len(), groups + 1);
            let output = attrs(&mut w, "t2");
            assert_eq!(output.iter().filter(|a| *a == inherited).count(), groups, "{output:?}");
            w.receive("src", &update("180a0102", first, "180a0101")).unwrap();
            assert_eq!(w.lab.routes("t2").len(), 2);
        }
    }
}

#[test]
fn restrictions_cover_sibling_groups_until_last_withdrawal() {
    let mut w = grouped(", bgp_origin");
    w.receive("src", &update("", FROM_3, "180a0101")).unwrap();
    expect_summary(&mut w, "dst");
    let tagged = format!("{} c00804ffffff01", FROM_3.replace("40010100", "40010101"));
    w.receive("src", &update("", &tagged, "180a0102 180a0103")).unwrap();
    assert_eq!(w.sent("dst"), [update("080a", "", "")]);
    w.receive("src", &update("180a0102", "", "")).unwrap();
    assert!(w.sent("dst").is_empty());
    w.receive("src", &update("180a0103", "", "")).unwrap();
    expect_summary(&mut w, "dst");
}
