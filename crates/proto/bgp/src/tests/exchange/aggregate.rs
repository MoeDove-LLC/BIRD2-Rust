//! UPDATEs made from merged routes.

use super::{attrs, merge, update, Wire, AGGREGATOR, FROM_3};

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
    assert!(!w.sent("b").is_empty());

    let from_2 = FROM_3.replace("fdeb", "fdea").replace("0a000003", "0a000002");
    w.receive("b", &update("", &from_2, "180a0102")).unwrap();
    assert!(w.sent("a").is_empty());
    assert_eq!(w.sent("b"), [update("080a", "", "")]);

    w.receive("a", &update("180a0101", "", "")).unwrap();
    assert!(!w.sent("a").is_empty());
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
