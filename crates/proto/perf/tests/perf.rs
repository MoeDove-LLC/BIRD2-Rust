//! Protocol `perf` in a running daemon.

use bird_core::log::Level;
use bird_proto_perf::PERF;
use bird_proto_static::STATIC;
use bird_testkit::Lab;

fn lab(text: &str) -> Lab {
    let mut lab = Lab::new(&[&PERF, &STATIC]);
    lab.iface("lo", 1, &["127.0.0.1/8", "::1/128"]);
    lab.configure(text);
    lab
}
/// Log messages of the protocol `p` without the prefix.
fn messages(l: &mut Lab) -> Vec<String> {
    let prefix = format!("Perf {} p ", bird_core::VERSION);
    let log = l.log_level(Level::Info).into_iter();
    log.filter_map(|m| m.strip_prefix(&prefix).map(str::to_string)).collect()
}
fn received(l: &Lab) -> (u32, u32) {
    let s = &l.channel("p").stats;
    (s.imp_updates_received, s.imp_withdraws_received)
}

#[test]
fn import() {
    let mut l = lab(
        "protocol perf p { ipv4; exp from 3; exp to 4; repeat 2; threshold min 0 us; threshold max 100 s; }",
    );
    let log = messages(&mut l);
    assert_eq!(log.len(), 6, "{log:#?}");
    assert_eq!((&log[0][..], &log[5][..]), ("starting", "done with exp=4"));
    for (m, exp) in log[1..5].iter().zip([3, 3, 4, 4]) {
        let words: Vec<_> = m.split_whitespace().collect();
        assert_eq!(words[..2], [&format!("exp={exp}"), "times:"], "{m}");
        for (w, name) in words[2..].iter().zip(["gen=", "update=", "withdraw="]) {
            assert!(w.strip_prefix(name).is_some_and(|n| n.parse::<u64>().is_ok()), "{m}");
        }
    }
    assert_eq!(received(&l), (48, 48));
    assert!(l.routes("master4").is_empty());

    // Another address after the end does not start anything, unlike a restart.
    l.iface("eth0", 2, &["10.0.0.1/24"]);
    l.iface("lo", 1, &[]);
    assert!(messages(&mut l).is_empty());
    l.command("restart p");
    let log = messages(&mut l);
    assert_eq!((&log[0][..], log.len()), ("starting", 6));
}

#[test]
fn thresholds() {
    // Too fast to be logged, so there is no repetition.
    let mut l =
        lab("protocol perf p { ipv4; exp from 2; exp to 5; threshold min 100 s; threshold max 200 s; }");
    assert_eq!(messages(&mut l), ["starting", "done with exp=5"]);
    assert_eq!(received(&l).0, 4 + 8 + 16 + 32);
    // Too slow to continue
    let mut l = lab(
        "protocol perf p { ipv4; exp from 2; exp to 5; repeat 1; threshold min 0 us; threshold max 0 us; }",
    );
    assert_eq!(messages(&mut l).last().unwrap(), "done with exp=2");
}

/// Zero repetitions mean that the measurement never ends, as in the original.
#[test]
fn endless_measurement() {
    let mut l = Lab::new(&[&PERF]);
    l.iface("lo", 1, &["127.0.0.1/8"]);
    l.commit(
        "protocol perf p { ipv4; exp from 3; exp to 40; repeat 0; threshold min 0 us; }",
        bird_core::conf::Reconfig::Hard,
    );
    l.run_until("many measurements", |core| {
        core.protos_iter()
            .any(|p| p.main_channel.is_some_and(|ch| core.channels[ch].stats.imp_updates_received >= 8 * 100))
    });
    let log = messages(&mut l);
    assert!(log.len() >= 100 && log[1..].iter().all(|m| m.starts_with("exp=3 times:")), "{log:#?}");
    l.command("disable p");
    l.settle();
}

/// Large exponents are taken modulo 32, as by the original.
#[test]
fn large_exponents() {
    let mut l = lab("protocol perf p { ipv4; exp from 34; exp to 35; repeat 1; threshold min 0 us; keep; }");
    l.settle();
    let log = l.log();
    assert!(log.iter().any(|m| m.contains("exp=34 times")), "{log:?}");
    assert!(log.iter().any(|m| m.contains("done with exp=35")), "{log:?}");
    assert!((8..=12).contains(&l.routes("master4").len()));
}

#[test]
fn ipv6_and_kept_routes() {
    let mut l = lab("protocol perf p { ipv6; exp from 6; exp to 6; repeat 1; keep; attributes 5; }");
    assert_eq!(received(&l), (64, 0));
    let routes = l.routes("master6");
    assert!(routes.len() > 60 && routes.iter().all(|r| r.ends_with("::1%lo [p]")), "{routes:#?}");
    l.command("disable p");
    assert!(l.routes("master6").is_empty());
}

/// Exports to other protocols are a part of the measured time.
#[test]
fn large_import() {
    let mut l = lab(
        "ipv4 table t; protocol perf p { ipv4; exp from 13; exp to 13; repeat 1; threshold min 0 us; keep; }",
    );
    assert_eq!(received(&l), (8192, 0));
    assert!(l.routes("master4").len() > 8000);
    assert_eq!(messages(&mut l).len(), 3);
}

#[test]
fn export() {
    let mut l = lab("protocol static { ipv4; route 10.0.0.0/8 blackhole; route 11.0.0.0/8 blackhole; }
        protocol perf p { ipv4 { export all; }; mode export; repeat 3; }");
    let log = messages(&mut l);
    assert_eq!(log.len(), 4, "{log:#?}");
    assert!(log[..3].iter().all(|m| m.starts_with("feed n=")));
    assert!(log[1..3].iter().all(|m| m.starts_with("feed n=2 time=")));
    assert_eq!(log[3], "feed done");
}

#[test]
fn reconfiguration_restarts() {
    let text = "protocol perf p { ipv4; exp from 1; exp to 1; repeat 1; }";
    let mut l = lab(text);
    l.log();
    l.configure(&text.replace("exp to 1", "exp to 2"));
    assert_eq!(messages(&mut l), ["starting", "done with exp=2"]);
}
