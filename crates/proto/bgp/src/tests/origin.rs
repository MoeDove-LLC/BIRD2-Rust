//! Implicit route origin validation on ingress and on the wire.

use super::{update, Wire};
use bird_core::prelude::Btime;
use bird_proto_pipe::PIPE;
use bird_proto_static::STATIC;

const BASE: &str = "40010100 40020602010000fdea 4003040a000002";

/// RFC 6811 2, RFC 8481 4: our AS is the origin of routes whose path does not leave it.
#[test]
fn validation_of_own_routes() {
    let config = |session: &str, asn: u32| {
        format!(
            "ipv4 table master4; roa4 table r4;
             protocol static roas {{ roa4 {{ table r4; }}; route 10.1.0.0/16 max 24 as {asn}; }}
             protocol static own {{ ipv4 {{ export none; }}; route 10.1.9.0/24 blackhole; }}
             filter mark {{
                case roa_check(r4) {{ ROA_VALID: preference = 110; ROA_INVALID: preference = 120; }}
                accept;
             }}
             protocol bgp b1 {{ {session} allow as sets;
                ipv4 {{ import filter mark; export none; allow unresolved next hop; }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.3 as 65003;
                ipv4 {{ import none; export where source = RTS_STATIC && roa_check(r4) = ROA_VALID; }}; }}"
        )
    };
    let internal = "local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;";
    let external = "local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;";
    let member =
        "local 10.0.0.1 as 65011; neighbor 10.0.0.2 as 65012; confederation 65001; confederation member yes;";
    let same_member = member.replace("65012", "65011");
    // 65007, a set with it, and AS_CONFED_SEQUENCE with 65012
    let (empty, sequence, set) = ("400200", "40020602010000fdef", "40020c02010000000701010000fdef");
    let confed = "40020603010000fdf4";
    // The option `enforce first as` is off, so an external neighbor may send an empty path.
    for (session, path, asn, preference) in [
        (internal, empty, 65001, 110),
        (internal, empty, 65002, 120),
        (internal, sequence, 65007, 110),
        (internal, set, 65007, 120),
        (internal, set, 0, 120),
        (external, empty, 65001, 110),
        (external, empty, 65002, 120),
        (external, sequence, 65007, 110),
        (&same_member, empty, 65001, 110),
        (member, confed, 65001, 110),
        (member, confed, 65012, 120),
        (member, "40020c03010000fdf404010000fdef", 65001, 110),
    ] {
        let mut w = Wire::new(&[&STATIC], &config(session, asn));
        let local_pref = if session == external { "" } else { "40050400000064" };
        w.receive("b1", &update("", &format!("40010100 {path} 4003040a000002 {local_pref}"), "180a0102"))
            .unwrap();
        let text = w.show("10.1.2.0/24").join("\n");
        assert!(text.contains(&format!("({preference}")), "{session} {path} {asn}: {text} {:?}", w.lab.log());
        // Routes of other protocols, which have no path
        assert_eq!(w.sent("b2").len(), (asn == 65001) as usize, "{:?}", w.lab.log());
        let exported = w.show("export b2").len();
        assert_eq!(exported, (asn == 65001) as usize);
    }
}

/// Pipe retains the ingress origin. An external destination strips any
/// confederation and sends its own AS. Swap the only matching VRP.
#[test]
fn validation_across_sessions() {
    let empty = ("as 65001; neighbor 10.0.0.2 as 65002;", "400200", 0);
    let member = (
        "as 65011; neighbor 10.0.0.2 as 65012; confederation 65001; confederation member yes;",
        "40020603010000fdf4 40050400000064",
        65012,
    );
    for ((source, path, last), authorized) in
        [(empty, 65001), (empty, 65003), (member, 65001), (member, 65003)]
    {
        let forwarded = authorized == 65001;
        let announced = authorized == 65003;
        let config = format!(
            "ipv4 table copied; ipv4 table received; roa4 table r4;
             protocol static roas {{ roa4 {{ table r4; }}; route 10.1.0.0/16 max 24 as {authorized}; }}
             protocol bgp b1 {{ local 10.0.0.1 {source}
               ipv4 {{ import table on; export none;
                 import where bgp_path.last = {last}
                   && roa_check(r4, net, bgp_path.last) = ROA_INVALID; }}; }}
             protocol pipe mirror {{ table master4; peer table copied; import none;
               export where roa_check(r4) = ROA_VALID; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65003; neighbor 10.0.0.3 as 65004;
               ipv4 {{ import none; export where roa_check(r4) = ROA_VALID; }}; }}
             protocol bgp b3 {{ local 10.0.0.3 as 65004; neighbor 10.0.0.1 as 65003;
               multihop; router id 10.0.0.3;
               ipv4 {{ table received; import where bgp_path.last = 65003; export none; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC, &PIPE], &config);
        w.receive("b1", &update("", &format!("40010100 {path} 4003040a000002"), "180a0102")).unwrap();
        w.lab.settle();
        assert_eq!(w.lab.routes("master4").len(), 1);
        assert_eq!(w.pass("b2", "b3"), usize::from(announced), "AS{authorized}");
        assert_eq!(!w.lab.routes("received").is_empty(), announced);
        assert_eq!(!w.lab.routes("copied").is_empty(), forwarded, "AS{authorized}");
        w.lab.command("reload in b1");
        w.lab.command("reload out mirror");
        w.lab.command("reload out b2");
        w.lab.settle();
        assert_eq!(!w.lab.routes("copied").is_empty(), forwarded);
        assert_eq!(!w.show("export b2").is_empty(), announced);
        assert_eq!(w.pass("b2", "b3"), usize::from(announced));
    }
}

/// An empty path on iBGP becomes [65003] at the external peer. Reverse
/// the only authorization twice, allowing one reload after each swap.
#[test]
fn validation_tracks_vrp_changes() {
    let mut w = Wire::new(
        &[&STATIC],
        "ipv4 table received; roa4 table r4;
         protocol static original { roa4 { table r4; }; route 10.1.0.0/16 max 24 as 65001; }
         protocol static projected { disabled; roa4 { table r4; }; route 10.1.0.0/16 max 24 as 65003; }
         protocol bgp b1 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001;
             direct; ipv4 { import all; export none; }; }
         protocol bgp b2 { local 10.0.0.1 as 65003; neighbor 10.0.0.3 as 65004;
             ipv4 { import none; rpki reload interval 1; export where roa_check(r4) = ROA_VALID; }; }
         protocol bgp sink { local 10.0.0.3 as 65004; neighbor 10.0.0.1 as 65003;
             router id 10.0.0.3; multihop; ipv4 { table received; import all; export none; }; }",
    );
    w.receive("b1", &update("", "40010100 400200 4003040a000002 40050400000064", "180a0102")).unwrap();
    assert_eq!(w.lab.routes("master4").len(), 1);
    assert!(w.sent("b2").is_empty());
    for (enable, disable) in [("projected", "original"), ("original", "projected")] {
        w.lab.command(&format!("enable {enable}"));
        w.lab.command(&format!("disable {disable}"));
        w.lab.settle();
        w.lab.advance(Btime::secs(2));
        w.pass("b2", "sink");
        if enable == "projected" {
            assert!(w.show("table received all").join("\n").contains("as_path: 65003"), "{:?}", w.lab.log());
        } else {
            assert!(w.lab.routes("received").is_empty());
        }
    }
}

/// RFC 8893. The policy may change the origin before checking it. A later
/// prepend is harmless, but a change of the effective origin is not.
#[test]
fn validation_after_path_edits() {
    for (before, after, expected) in [
        ("", "bgp_path.prepend(65020);", true),
        ("", "bgp_path.empty;", false),
        ("bgp_path.empty;", "", false),
        ("bgp_path.empty; bgp_path.prepend(65002);", "", true),
    ] {
        let config = format!(
            "roa4 table r4;
             protocol static roas {{ roa4 {{ table r4; }}; route 10.1.0.0/16 max 24 as 65002; }}
             protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
               ipv4 {{ import all; export none; }}; }}
             protocol bgp b2 {{ local 10.0.0.1 as 65003; neighbor 10.0.0.3 as 65004;
               ipv4 {{ import none; export filter {{
                 {before} if roa_check(r4) != ROA_VALID then reject; {after} accept;
               }}; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC], &config);
        w.receive("b1", &update("", BASE, "180a0102")).unwrap();
        assert_eq!(!w.sent("b2").is_empty(), expected, "{before} / {after}");
        assert_eq!(!w.show("export b2").is_empty(), expected);
    }
}

/// A rejected primary must withdraw the old announcement or allow the
/// secondary to take over before the export is recorded.
#[test]
fn rejected_origin_reselects_or_withdraws() {
    for secondary in ["", "secondary;"] {
        let config = format!(
            "ipv4 table choices sorted; ipv4 table received; roa4 table r4;
             protocol static roas {{ roa4 {{ table r4; }}; route 10.1.0.0/16 max 24 as 65002; }}
             protocol bgp best {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002;
               ipv4 {{ table choices; import all; export none; preference 200; }}; }}
             protocol bgp spare {{ local 10.0.0.1 as 65001; neighbor 10.0.0.5 as 65005;
               ipv4 {{ table choices; import all; export none; }}; }}
             protocol bgp relay {{ local 10.0.0.1 as 65003; neighbor 10.0.0.3 as 65004;
               ipv4 {{ table choices; {secondary} import none; export filter {{
                 if roa_check(r4) != ROA_VALID then reject;
                 if defined(bgp_med) && bgp_med = 7 then bgp_path.empty;
                 accept;
               }}; }}; }}
             protocol bgp sink {{ local 10.0.0.3 as 65004; neighbor 10.0.0.1 as 65003;
               router id 10.0.0.3; multihop; ipv4 {{ table received; import all; export none; }}; }}"
        );
        let mut w = Wire::new(&[&STATIC], &config);
        let spare = "40010100 40020a02020000fded0000fdea 4003040a000005";
        w.receive("best", &update("", BASE, "180a0102")).unwrap();
        w.receive("spare", &update("", spare, "180a0102")).unwrap();
        assert_eq!(w.pass("relay", "sink"), 1);
        assert!(w.show("table received all").join("\n").contains("as_path: 65003 65002"));
        w.receive("best", &update("", &format!("{BASE} 80040400000007"), "180a0102")).unwrap();
        assert_eq!(w.pass("relay", "sink"), 1);
        if secondary.is_empty() {
            assert!(w.lab.routes("received").is_empty());
        } else {
            assert!(w.show("table received all").join("\n").contains("as_path: 65003 65005 65002"));
        }
    }
}

/// With no session or path origin, an implicit check must not make an
/// unverified route look like a known invalid or uncovered one.
#[test]
fn implicit_origin_requires_context() {
    let mut w = Wire::new(
        &[&STATIC, &PIPE],
        "ipv4 table copied; roa4 table r4;
         protocol static own { ipv4; route 10.1.2.0/24 blackhole { bgp_path.empty; }; }
         protocol pipe mirror { table master4; peer table copied; import none;
             export where roa_check(r4) != ROA_VALID; }",
    );
    assert_eq!(w.lab.routes("master4").len(), 1);
    assert!(w.lab.routes("copied").is_empty());
    assert!(w.lab.log().iter().any(|x| x.contains("Missing receiving BGP session")));
}
