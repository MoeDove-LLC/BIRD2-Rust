//! Protocol `rpki` with a cache server scripted by the tests.

mod common;

use bird_core::conf::Reconfig;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_proto_rpki::RPKI;
use bird_testkit::Lab;
use common::*;
use std::collections::BTreeSet;

fn conf(port: u16, options: &str) -> String {
    format!(
        "roa4 table r4; roa6 table r6; aspa table a;
         protocol rpki r {{ debug all; roa4 {{ table r4; }}; roa6 {{ table r6; }}; aspa {{ table a; }};
         remote 127.0.0.1 port {port}; {options} }}"
    )
}
fn lab(cache: &Cache, options: &str) -> Lab {
    let mut lab = Lab::new(&[&RPKI]);
    lab.configure(&conf(cache.port, options));
    lab
}
/// Router with data from the first synchronisation in the given version.
fn synchronized(cache: &Cache, options: &str, version: u8, roas: &[&str]) -> (Lab, Peer) {
    let mut lab = lab(cache, options);
    let mut peer = cache.accept(&mut lab);
    let query = peer.recv(&mut lab);
    assert_eq!(query, pdu(query[0], 2, 0, &[]));
    peer.send(&data(version, 1, roas));
    wait_status(&mut lab, "Established");
    lab.log();
    (lab, peer)
}

#[test]
fn full_and_incremental_update() {
    let cache = Cache::new();
    let mut l = lab(&cache, "");
    let mut p = cache.accept_query(&mut l, 2);
    assert_eq!(l.state("r"), "up");
    let mut data = response(2);
    for r in ["10.0.0.0/8-16 AS1", "10.0.0.0/8-24 AS1", "2001:db8::/32-48 AS2"] {
        data.extend(roa(2, r));
    }
    data.extend(aspa(true, 65000, &[1, 2]));
    // Boundaries of segments may be anywhere.
    for part in data.chunks(7) {
        p.send(part);
        l.wait(Btime::millis(1));
    }
    wait_status(&mut l, "Sync-Running");
    p.send(&end(2, 5));
    wait_status(&mut l, "Established");
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]", "10.0.0.0/8-24 AS1 [r]"]);
    assert_eq!(l.routes("r6"), ["2001:db8::/32-48 AS2 [r]"]);
    assert_eq!(l.routes("a"), ["65000 [r]"]);
    assert_eq!([info(&mut l, "Session ID"), info(&mut l, "Serial number")], ["7", "5"]);
    assert!(
        l.cli("show route table a all").contains("aspa_providers: 1 2"),
        "{}",
        l.cli("show route all table a")
    );

    p.send(&notify(2, 6));
    assert_eq!(p.recv(&mut l), serial_query(2, 5));
    p.send(&response(2));
    p.send(&roa(2, "-10.0.0.0/8-16 AS1"));
    p.send(&aspa(true, 65000, &[3]));
    p.send(&aspa(true, 65001, &[4]));
    p.send(&end(2, 6));
    wait_serial(&mut l, "6");
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-24 AS1 [r]"]);
    assert_eq!(l.routes("a"), ["65000 [r]", "65001 [r]"]);
    assert!(l.cli("show route table a all").contains("aspa_providers: 3"));
    // An old or repeated notification needs no answer.
    p.send(&notify(2, 6));
    p.send(&notify(2, 5));
    p.send(&notify(2, 7));
    assert_eq!(p.recv(&mut l), serial_query(2, 6));
    p.send(&response(2));
    p.send(&aspa(false, 65000, &[3]));
    assert_eq!(p.recv_error(&mut l).0, 0);
    p.expect_close(&mut l);
    assert!(l.routes("a").is_empty());
}
fn wait_serial(l: &mut Lab, serial: &str) {
    for _ in 0..5000 {
        if info(l, "Serial number") == serial && info(l, "Status") == "Established" {
            return;
        }
        l.wait(Btime::millis(1));
    }
    panic!("serial number {serial} not reached: {:#?}", l.log());
}

#[test]
fn notifications_during_negotiation() {
    for version in [1, 2] {
        let cache = Cache::new();
        let mut l = lab(&cache, "");
        let mut p = cache.accept_query(&mut l, 2);
        p.send(&pdu(3 - version, 0, SESSION + 1, &9u32.to_be_bytes()));
        p.send(&data(version, 1, &["10.0.0.0/8-16 AS1"]));
        wait_serial(&mut l, "1");
        p.send(&notify(version, 2));
        assert_eq!(p.recv(&mut l), serial_query(version, 1));
        p.send(&cache_reset(version));
        assert_eq!(p.recv(&mut l), pdu(version, 2, 0, &[]));
        // A Reset Query, unlike a Serial Query, can establish a new ID.
        let other = SESSION + 1;
        p.send(&pdu(version, 3, other, &[]));
        p.send(&pdu(version, 7, other, &end(version, 2)[8..]));
        wait_serial(&mut l, "2");
        assert_eq!(info(&mut l, "Session ID"), other.to_string());
    }
}

#[test]
fn version_lowered_by_header() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
    assert_eq!(info(&mut l, "Protocol version"), "1");
    // Notifications are the only PDU sent by a cache on its own.
    p.send(&notify(1, 2));
    assert_eq!(p.recv(&mut l), serial_query(1, 1));
    p.send(&response(0));
    let (code, text, wrong) = p.recv_error(&mut l);
    assert_eq!((code, &*text), (8, "PDU with unexpected Protocol version received"));
    assert_eq!(wrong, response(0));
    p.expect_close(&mut l);
    wait_status(&mut l, "Fatal-Protocol-Error");
    // Routes are kept, only their expiration is planned.
    assert_eq!(l.state("r"), "start");
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]"]);
    assert_eq!(
        info(&mut l, "Last error"),
        "Unexpected-Protocol-Version: PDU with unexpected Protocol version received"
    );
    assert!(info(&mut l, "Retry timer").ends_with("/600"));
    assert!(info(&mut l, "Expire timer").ends_with("/7200"));
}

#[test]
fn version_lowered_by_error() {
    let cache = Cache::new();
    let mut l = lab(&cache, "");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&error(1, 4, "too new"));
    p.expect_close(&mut l);
    let mut p = cache.accept_query(&mut l, 1);
    p.send(&error(0, 4, ""));
    let mut p = cache.accept_query(&mut l, 0);
    p.send(&data(0, 1, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    drop(p);
    // Another connection may be made to an upgraded cache.
    wait_status(&mut l, "Transport-Error");
    l.command("restart r");
    cache.accept_query(&mut l, 2);
}

/// StayRTR 0.6 closes the connection after a query of version 2, mostly before its Error
/// Report is sent.
#[test]
fn version_refused_without_an_answer() {
    let cache = Cache::new();
    let mut l = lab(&cache, "min version 1;");
    // The cache could have ended by chance, so the version is tried once more.
    drop(cache.accept_query(&mut l, 2));
    let p = cache.accept_query(&mut l, 2);
    drop(p);
    let mut p = cache.accept_query(&mut l, 1);
    p.send(&data(1, 1, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    // The cache was just busy at that time. It is asked for ASPA records later.
    l.configure(&conf(cache.port, "min version 1; refresh keep 1;"));
    p.expect_close(&mut l);
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&data(2, 2, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(p.recv(&mut l), serial_query(2, 2));
    l.configure(&conf(cache.port, "min version 1;"));
    // Everything begins again after a session.
    drop(p);
    wait_status(&mut l, "Transport-Error");
    l.command("restart r");
    drop(cache.accept_query(&mut l, 2));
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&data(2, 1, &[]));
    wait_status(&mut l, "Established");
    drop(p);
    // Without any answer, the next attempt waits for the retry interval.
    wait_status(&mut l, "Transport-Error");
    l.command("restart r");
    for version in [2, 2, 1] {
        drop(cache.accept_query(&mut l, version));
    }
    wait_status(&mut l, "Transport-Error");
    l.wait(Btime::millis(50));
    assert!(cache.try_accept().is_none());
    assert_eq!(info(&mut l, "Last error"), "Connection closed");
}

#[test]
fn version_under_the_minimum() {
    let cache = Cache::new();
    let mut l = lab(&cache, "min version 2; retry 1;");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&response(1));
    let (code, text, _) = p.recv_error(&mut l);
    assert_eq!((code, &*text), (4, "PDU with unsupported Protocol version received"));
    p.expect_close(&mut l);
    // Another attempt comes after the retry interval, not at once.
    l.wait(Btime::millis(300));
    assert!(cache.try_accept().is_none());
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&error(1, 4, ""));
    p.expect_close(&mut l);
    wait_status(&mut l, "Fatal-Protocol-Error");
    assert_eq!(info(&mut l, "Last error"), "Received Unsupported-Protocol-Version");
}

#[test]
fn cache_reset_asks_for_everything() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 2, &["10.0.0.0/8-16 AS1", "11.0.0.0/8-16 AS1"]);
    p.send(&notify(2, 2));
    assert_eq!(p.recv(&mut l), serial_query(2, 1));
    p.send(&cache_reset(2));
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
    p.send(&data(2, 2, &["11.0.0.0/8-16 AS1", "12.0.0.0/8-16 AS1"]));
    wait_serial(&mut l, "2");
    l.settle();
    assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]", "12.0.0.0/8-16 AS1 [r]"]);
}

#[test]
fn cache_reset_after_reset_query() {
    let cache = Cache::new();
    let mut l = lab(&cache, "retry 1;");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&cache_reset(2));
    wait_status(&mut l, "No-Increment-Update-Available");
    p.assert_silent(&mut l);
    // The query is repeated on the same connection.
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
    p.send(&error(2, 2, "still \u{1b}loading"));
    wait_status(&mut l, "Cache-Error-No-Data-Available");
    assert_eq!(info(&mut l, "Last error"), "Received No-Data-Available: 'still  loading'");
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
    p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(l.routes("r4").len(), 1);
    assert!(!l.cli("show protocols all r").contains("Last error"));
}

/// An interrupted transfer below the staging limit never replaces the last
/// complete snapshot. Use the peer's replies to delimit each transfer.
#[test]
fn interrupted_synchronisation() {
    let cache = Cache::new();
    let mut l = lab(&cache, "retry keep 60;");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&response(2));
    p.send(&roa(2, "10.0.0.0/8-16 AS1"));
    p.send(&roa(2, "2001:db8::/32-48 AS1"));
    p.send(&aspa(true, 65000, &[1]));
    let empty = |l: &Lab| ["r4", "r6", "a"].iter().all(|t| l.routes(t).is_empty());
    wait_status(&mut l, "Sync-Running");
    assert!(empty(&l));
    drop(p);
    wait_status(&mut l, "Transport-Error");
    assert!(empty(&l));
    assert_eq!(info(&mut l, "Expire timer"), "---");
    // These have nothing to do with the next ones.
    l.advance(Btime::secs(61));
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&data(2, 3, &["11.0.0.0/8-16 AS1", "12.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    let before = ["11.0.0.0/8-16 AS1 [r]", "12.0.0.0/8-16 AS1 [r]"];
    assert_eq!(l.routes("r4"), before);

    // The cache abandons first a delta, then the following Reset.
    p.send(&notify(2, 4));
    assert_eq!(p.recv(&mut l), serial_query(2, 3));
    p.send(&response(2));
    p.send(&roa(2, "-11.0.0.0/8-16 AS1"));
    p.send(&cache_reset(2));
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
    assert_eq!(l.routes("r4"), before);
    p.send(&response(2));
    p.send(&roa(2, "14.0.0.0/8-16 AS1"));
    p.send(&error(2, 2, "no data"));
    wait_status(&mut l, "Cache-Error-No-Data-Available");
    assert_eq!(l.routes("r4"), before);
    l.advance(Btime::secs(61));
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
    p.send(&data(2, 4, &["13.0.0.0/8-16 AS1"]));
    wait_serial(&mut l, "4");
    l.settle();
    assert_eq!(l.routes("r4"), ["13.0.0.0/8-16 AS1 [r]"]);
}

/// Records get to the table in parts, but those which decide about a route are together.
#[test]
fn use_of_many_records() {
    let cache = Cache::new();
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(cache.port, "").replace("debug all;", ""));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    // Every /16 with a longer prefix far from it in the data
    let nets =
        |len: u8| (0..15_000).map(move |i| format!("{}/{len}-{len} AS{len}", Ip4(0x0a00_0000 + (i << 16))));
    p.send(&response(1));
    send_part(&mut l, &mut p, nets(16).chain(nets(24)));
    p.stream(&mut l, &end(1, 1));
    let mut yielded = false;
    let start = std::time::Instant::now();
    while l.table("r4").rt_count < 30_000 {
        assert!(start.elapsed() < PATIENCE);
        l.run(|core| core.run_once(Btime::ZERO));
        let t = l.table("r4");
        let prefixes = |len| {
            t.fib.iter().filter(|n| n.addr.pxlen() == len).map(|n| n.addr.prefix()).collect::<BTreeSet<_>>()
        };
        assert_eq!(prefixes(16), prefixes(24));
        yielded |= (1..30_000).contains(&t.rt_count);
    }
    assert!(yielded, "one transfer blocked the event loop");
    wait_status(&mut l, "Established");
    assert_eq!(info(&mut l, "Serial number"), "1");
}

#[test]
fn notification_during_synchronisation() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &[]);
    p.send(&notify(1, 2));
    assert_eq!(p.recv(&mut l), serial_query(1, 1));
    p.send(&response(1));
    p.send(&notify(1, 3));
    p.assert_silent(&mut l);
    p.send(&end(1, 2));
    // The other query comes after the end and with the new number.
    assert_eq!(p.recv(&mut l), serial_query(1, 2));
    p.send(&response(1));
    p.send(&notify(1, 3));
    p.send(&end(1, 3));
    wait_serial(&mut l, "3");
    p.assert_silent(&mut l);
}

#[test]
fn notification_of_another_session() {
    for version in [0, 1, 2] {
        let cache = Cache::new();
        let (mut l, mut p) = synchronized(&cache, "", version, &["10.0.0.0/8-16 AS1"]);
        let notify = pdu(version, 0, SESSION + 1, &1u32.to_be_bytes());
        p.send(&notify);
        let (code, _, wrong) = p.recv_error(&mut l);
        assert_eq!((code, wrong), (0, notify));
        p.expect_close(&mut l);
        l.settle();
        assert!(l.routes("r4").is_empty());
        assert_eq!(info(&mut l, "Expire timer"), "---");
    }
}

#[test]
fn end_requires_an_open_response() {
    for query in [false, true] {
        let cache = Cache::new();
        let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
        if query {
            p.send(&notify(1, 2));
            assert_eq!(p.recv(&mut l), serial_query(1, 1));
        }
        p.send(&end(1, 2));
        let (code, _, wrong) = p.recv_error(&mut l);
        assert_eq!((code, wrong), (0, end(1, 2)));
        p.expect_close(&mut l);
        assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]"]);
    }
}

#[test]
fn ignored_maximum_length() {
    let cache = Cache::new();
    let roas = ["10.0.0.0/8-16 AS1", "10.0.0.0/8-24 AS1", "2001:db8::/32-48 AS2"];
    let (mut l, mut p) = synchronized(&cache, "ignore max length;", 1, &roas);
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-32 AS1 [r]"]);
    assert_eq!(l.routes("r6"), ["2001:db8::/32-128 AS2 [r]"]);
    let mut update = |l: &mut Lab, serial: u32, r: &str| {
        p.send(&notify(1, serial));
        assert_eq!(p.recv(l), serial_query(1, serial - 1));
        p.send(&data(1, serial, &[r]));
        wait_serial(l, &serial.to_string());
        l.routes("r4").len()
    };
    // The route stays until its last record is withdrawn.
    assert_eq!(update(&mut l, 2, "-10.0.0.0/8-16 AS1"), 1);
    assert_eq!(update(&mut l, 3, "10.0.0.0/8-20 AS1"), 1);
    assert_eq!(update(&mut l, 4, "-10.0.0.0/8-24 AS1"), 1);
    assert_eq!(update(&mut l, 5, "-10.0.0.0/8-20 AS1"), 0);
    // A change of the option needs all data again.
    l.commit(&conf(cache.port, ""), Reconfig::Hard);
    assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
    p.send(&data(1, 4, &roas));
    wait_serial(&mut l, "4");
    l.settle();
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]", "10.0.0.0/8-24 AS1 [r]"]);
    assert_eq!(l.routes("r6"), ["2001:db8::/32-48 AS2 [r]"]);
}

/// A synchronisation with these records
fn send_records(l: &mut Lab, p: &mut Peer, serial: u32, list: impl Iterator<Item = String>) {
    if serial > 1 {
        p.send(&notify(1, serial));
        assert_eq!(p.recv(l), serial_query(1, serial - 1));
    }
    p.send(&response(1));
    send_part(l, p, list);
    p.stream(l, &end(1, serial));
    wait_serial(l, &serial.to_string());
}
/// Stream records, leaving End of Data to the caller.
fn send_part(l: &mut Lab, p: &mut Peer, list: impl Iterator<Item = String>) {
    p.stream(l, &list.flat_map(|r| roa(1, &r)).collect::<Vec<_>>());
}

/// An import limit must not change raw key matching for accepted records.
#[test]
fn ignored_maximum_length_of_refused_records() {
    let cache = Cache::new();
    let mut l = Lab::new(&[&RPKI]);
    let refuses = conf(cache.port, "ignore max length;")
        .replace("{ table r4;", "{ table r4; import limit 100 action block;");
    l.configure(&refuses.replace("debug all;", ""));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    let roa = |i: u32, max: u8| format!("{}/24-{max} AS1", Ip4(0x0a00_0000 | i << 8));
    send_records(&mut l, &mut p, 1, (0..100).map(|i| roa(i, 25)));
    assert_eq!(l.routes("r4").len(), 100);
    send_records(&mut l, &mut p, 2, (0..20_000).map(|i| roa(i, 24)));
    assert_eq!(l.routes("r4").len(), 100);
    // One of two records remains.
    send_records(&mut l, &mut p, 3, (0..100).map(|i| format!("-{}", roa(i, 24))));
    assert_eq!(l.routes("r4").len(), 100);
    send_records(&mut l, &mut p, 4, (0..100).map(|i| format!("-{}", roa(i, 25))));
    assert_eq!(l.routes("r4").len(), 0);
}

/// A cache can cause a message by a few octets.
#[test]
fn warnings_about_wrong_packets_are_limited() {
    // Messages which may be logged at once are saved up since the start of the computer.
    Lab::skip_time(Btime::secs(1000));
    let cache = Cache::new();
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(cache.port, "").replace("debug all;", ""));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    p.send(&response(1));
    p.stream(&mut l, &pdu(1, 2, 0, &[]).repeat(3000));
    p.send(&roa(1, "10.0.0.0/8-8 AS1"));
    p.send(&end(1, 1));
    let start = std::time::Instant::now();
    while l.routes("r4").is_empty() {
        assert!(start.elapsed() < PATIENCE);
        l.wait(Btime::millis(1));
    }
    let count = l.log().iter().filter(|m| m.contains("destined for cache server")).count();
    assert!((1..3000).contains(&count), "{count} messages");
}

#[test]
fn malformed_messages() {
    for (message, code) in [
        (pdu(2, 4, 0, &[1; 4]), 0),
        (roa(2, "10.0.0.0/16-8 AS1"), 0),
        (roa(2, "10.0.0.0/16-33 AS1"), 0),
        (roa(2, "::/0-129 AS1"), 0),
        (roa(2, "10.0.0.1/16-24 AS1"), 0),
        (roa(2, "2001:db8::1/32-48 AS1"), 0),
        (roa(2, "-10.0.0.0/8-24 AS1"), 0),
        (aspa(false, 5, &[]), 0),
        (pdu(2, 11, 0x100, &[0; 7]), 0),
        (aspa(true, 5, &[]), 9),
        (aspa(true, 5, &[0, 7]), 9),
        (aspa(true, 5, &[7, 1]), 9),
        (aspa(true, 5, &[1, 5]), 9),
        (aspa(true, 5, &[7, 7]), 9),
        (pdu(2, 9, 0x100, &[0; 30]), 0),
        (pdu(2, 99, 0, &[]), 5),
        (vec![2, 4, 0, 0, 0, 0, 0, 7], 0),
        (vec![2, 4, 0, 0, 0, 1, 0, 0], 0),
        (end_with(2, 1, [600, 20, 600]), 0),
        (end_with(2, 1, [20, 601, 600]), 0),
    ] {
        let cache = Cache::new();
        let mut l = Lab::new(&[&RPKI]);
        let config = conf(cache.port, "refresh keep 5; retry keep 10; expire keep 800;")
            .replace("roa6 { table r6; }; aspa { table a; };", "");
        l.configure(&config);
        let mut p = cache.accept_query(&mut l, 2);
        p.send(&[response(2), message.clone(), end(2, 1), notify(2, 2)].concat());
        let (received, _, offending) = p.recv_error(&mut l);
        assert_eq!((received, offending), (code, message));
        p.expect_close(&mut l);
    }
}

#[test]
fn v2_errors_clear_only_fatal_data() {
    for (msg, keep) in [
        (error(2, 1, "internal error"), false),
        (error(2, 10, "transport"), true),
        (error(2, 12, "restarting"), true),
        (error(2, 13, "shutdown"), false),
        (pdu(2, 10, 2, &[1; 8]), false),
    ] {
        let cache = Cache::new();
        let (mut l, mut p) = synchronized(&cache, "", 2, &["10.0.0.0/8-16 AS1"]);
        p.send(&msg);
        p.expect_close(&mut l);
        l.settle();
        assert_eq!(l.routes("r4").is_empty(), !keep, "{msg:?}");
    }
}

/// Data of another session are of no use, so everything begins again (RFC 8210 5.1).
#[test]
fn wrong_session() {
    for v in [1, 2] {
        let sid = SESSION + 1;
        let wrong_end = [response(v), pdu(v, 7, sid, &end(v, 2)[8..])].concat();
        for answer in [pdu(v, 3, sid, &[]), wrong_end, error(v, 0, "wrong session")] {
            let cache = Cache::new();
            let (mut l, mut p) = synchronized(&cache, "", v, &["10.0.0.0/8-16 AS1"]);
            let fail = |l: &mut Lab, p: &mut Peer| {
                p.send(&notify(v, 2));
                assert_eq!(p.recv(l), serial_query(v, 1));
                p.send(&answer);
                if answer[1] != 10 {
                    let (code, _, wrong) = p.recv_error(l);
                    assert_eq!(code, 0);
                    assert!(answer.ends_with(&wrong));
                }
                p.expect_close(l);
                l.settle();
                assert!(l.routes("r4").is_empty());
                assert_eq!(info(l, "Expire timer"), "---");
            };
            fail(&mut l, &mut p);
            let mut p = cache.accept_query(&mut l, 2);
            p.send(&data(v, 1, &["10.0.0.0/8-16 AS1"]));
            wait_status(&mut l, "Established");
            assert_eq!(l.routes("r4").len(), 1);
            // Only one immediate retry. Next time wait for the negotiated interval.
            fail(&mut l, &mut p);
            wait_status(&mut l, "Fatal-Protocol-Error");
            Lab::skip_time(Btime::secs(590));
            l.wait(Btime::millis(1));
            assert!(cache.try_accept().is_none());
            Lab::skip_time(Btime::secs(11));
            cache.accept_query(&mut l, 2);
        }
    }
}

/// Data of another cache have nothing to do with a wrong session of this one.
#[test]
fn wrong_session_of_another_server() {
    let (main, backup) = (Cache::new(), Cache::new());
    let options = format!("backup remote 127.0.0.1 port {}; retry keep 1;", backup.port);
    let (mut l, p) = synchronized(&main, &options, 2, &["10.0.0.0/8-16 AS1"]);
    drop(p);
    // One of the first synchronisation, and of the second one, which replaced those of the main server
    for (has_data, count) in [(false, 1), (true, 0)] {
        let mut p = backup.accept_query(&mut l, 2);
        if has_data {
            p.send(&data(2, 1, &["11.0.0.0/8-16 AS1"]));
            wait_status(&mut l, "Established");
            assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
            p.send(&notify(2, 2));
            p.recv(&mut l);
        }
        p.send(&[response(2), pdu(2, 7, 9, &[0; 16])].concat());
        assert_eq!(p.recv_error(&mut l).0, 0);
        p.expect_close(&mut l);
        l.settle();
        assert_eq!(l.routes("r4").len(), count);
    }
}

/// A conflicting Notify also invalidates the active backup and retries that cache.
#[test]
fn end_of_the_session_of_a_backup_server() {
    let (main, backup) = (Cache::new(), Cache::new());
    let options = format!("backup remote 127.0.0.1 port {};", backup.port);
    let (mut l, p) = synchronized(&main, &options, 2, &["10.0.0.0/8-16 AS1"]);
    drop(p);
    let mut p = backup.accept_query(&mut l, 2);
    p.send(&data(2, 1, &["11.0.0.0/8-16 AS1"]));
    p.send(&notify(2, 2));
    assert_eq!(p.recv(&mut l), serial_query(2, 1));
    p.send(&pdu(2, 0, SESSION + 1, &1u32.to_be_bytes()));
    assert_eq!(p.recv_error(&mut l).0, 0);
    p.expect_close(&mut l);
    backup.accept_query(&mut l, 2);
    l.settle();
    assert_eq!(l.routes("r4"), Vec::<String>::new());
}

/// Changes which came with a configuration needing all data again are not compared by its rules.
#[test]
fn changes_during_reconfiguration() {
    for (old, new) in [("", "ignore max length;"), ("ignore max length;", "")] {
        let cache = Cache::new();
        let (mut l, mut p) = synchronized(&cache, old, 1, &["10.0.0.0/8-16 AS1", "11.0.0.0/8-16 AS1"]);
        p.send(&notify(1, 2));
        p.recv(&mut l);
        p.send(&response(1));
        wait_status(&mut l, "Sync-Running");
        l.configure(&conf(cache.port, new));
        p.send(&roa(1, "-10.0.0.0/8-16 AS1"));
        p.send(&roa(1, "12.0.0.0/8-16 AS1"));
        p.send(&end(1, 2));
        assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
        let lengths = |config: &str| if config.is_empty() { 16 } else { 32 };
        let expected = |config: &str| [11, 12].map(|i| format!("{i}.0.0.0/8-{} AS1 [r]", lengths(config)));
        l.settle();
        assert_eq!(l.routes("r4"), expected(old));
        assert!(info(&mut l, "Ignore max length").contains("pending"));
        p.send(&data(1, 2, &["11.0.0.0/8-16 AS1", "12.0.0.0/8-16 AS1"]));
        wait_serial(&mut l, "2");
        l.settle();
        assert_eq!(l.routes("r4"), expected(new));
    }
}

/// The use of a complete set of records does not end in the middle when the server is changed.
#[test]
fn reconfiguration_during_use() {
    use bird_core::table::Roa;
    let (cache, other) = (Cache::new(), Cache::new());
    let quiet = |port| conf(port, "").replace("debug all;", "");
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&quiet(cache.port));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    let prefix = |i: u32| Ip4(0x0a00_0000 + (i << 8));
    let nets = |first| (first..first + 15_000).map(move |i| format!("{}/24-24 AS1", prefix(i)));
    send_records(&mut l, &mut p, 1, nets(0));
    p.send(&cache_reset(1));
    p.recv(&mut l);
    p.send(&response(1));
    send_part(&mut l, &mut p, nets(10_000));
    p.stream(&mut l, &end_with(1, 2, [300, 60, 900]));
    let start = std::time::Instant::now();
    while l.table("r4").rt_count == 15_000 {
        assert!(start.elapsed() < PATIENCE);
        l.run(|core| core.run_once(Btime::ZERO));
    }
    assert!(l.table("r4").rt_count < 25_000);
    // Age the accepted EoD during publication. Neither completing the batch
    // nor reconnecting to the new server should extend its deadline.
    Lab::skip_time(Btime::secs(120));
    l.run(|core| core.run_once(Btime::ZERO));
    l.commit(&quiet(other.port), Reconfig::Hard);
    let _pending = other.accept_query(&mut l, 2);
    l.settle();
    // Old-only, shared, and last record of the replacement snapshot.
    let validity = |l: &Lab| {
        [0, 10_000, 24_999]
            .map(|i| l.table("r4").roa_check(&NetAddr::Ip4 { prefix: prefix(i), pxlen: 24 }, 1))
    };
    let replaced = [Roa::Unknown, Roa::Valid, Roa::Valid];
    assert_eq!(validity(&l), replaced);
    l.advance(Btime::secs(770));
    assert_eq!(validity(&l), replaced);
    l.advance(Btime::secs(20));
    assert_eq!(validity(&l), [Roa::Unknown; 3]);
}

/// Other errors do not take routes away (RFC 8210 6 and 10).
#[test]
fn errors_which_keep_routes() {
    let answers: [&[u8]; 6] = [
        &response(0),
        &pdu(1, 99, 0, &[]),
        &roa(1, "10.0.0.0/16-8 AS1"),
        &error(1, 1, "internal"),
        &error(1, 2, "no data"),
        &error(1, 3, "invalid request"),
    ];
    for answer in answers {
        let cache = Cache::new();
        let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
        p.send(&notify(1, 2));
        p.recv(&mut l);
        if answer[1] == 4 {
            p.send(&response(1));
        }
        p.send(answer);
        l.run_until("failure", |core| {
            let pid = core.find_proto("r").unwrap();
            let status = core.protos[pid].inst.as_ref().unwrap().get_status(core);
            ["Fatal-Protocol-Error", "Cache-Error-No-Data-Available"].contains(&&*status)
        });
        assert_eq!(l.routes("r4").len(), 1, "{answer:?}");
        assert!(info(&mut l, "Expire timer").ends_with("/7200"));
        // They are used until they expire, and not longer.
        Lab::skip_time(Btime::secs(7201));
        l.run_until("expiration", |core| core.tables.iter().all(|(_, t)| t.fib.is_empty()));
    }
}

/// Changes which do not fit to our data show that they are not those of the cache, so they are
/// requested again. In v2 these errors invalidate the entire cache.
#[test]
fn records_which_do_not_fit() {
    let old = ["10.0.0.0/8-16 AS1", "2001:db8::/32-48 AS2"];
    let roas = |list: &[&str]| list.iter().map(|r| roa(2, r)).collect::<Vec<_>>();
    // Changes, and the index of the wrong one with the code of the error
    let cases = [
        (roas(&["10.0.0.0/8-16 AS1"]), Some((0, 7))),
        (roas(&["2001:db8::/32-48 AS2"]), Some((0, 7))),
        (roas(&["11.0.0.0/8-16 AS1", "11.0.0.0/8-16 AS1"]), Some((0, 7))),
        (roas(&["-10.0.0.0/8-17 AS1"]), Some((0, 6))),
        (roas(&["11.0.0.0/8-16 AS1", "-10.0.0.0/8-16 AS1", "-10.0.0.0/8-16 AS1"]), Some((1, 6))),
        (vec![aspa(false, 65000, &[])], Some((0, 6))),
        (vec![aspa(true, 65000, &[1]), aspa(false, 65000, &[]), aspa(false, 65000, &[])], Some((2, 6))),
        // These are all right.
        (roas(&["-10.0.0.0/8-16 AS1", "10.0.0.0/8-16 AS1"]), None),
        (roas(&["11.0.0.0/8-16 AS1", "-11.0.0.0/8-16 AS1"]), None),
        (vec![aspa(true, 65000, &[1]), aspa(true, 65000, &[2]), aspa(false, 65000, &[])], None),
    ];
    for options in ["", "ignore max length;"] {
        for (changes, wrong) in &cases {
            let cache = Cache::new();
            let (mut l, mut p) = synchronized(&cache, options, 2, &old);
            let before = [l.routes("r4"), l.routes("r6"), l.routes("a")];
            p.send(&notify(2, 2));
            p.recv(&mut l);
            p.send(&[response(2), changes.concat(), end(2, 2)].concat());
            let mut serial = "2";
            if let Some((i, code)) = wrong {
                let (received, text, pdu) = p.recv_error(&mut l);
                assert_eq!((received, &pdu), (*code, &changes[*i]), "{text}");
                p.expect_close(&mut l);
                let name = ["Withdrawal-Of-Unknown-Record", "Duplicate-Announcement"][*code as usize - 6];
                assert!(info(&mut l, "Last error").starts_with(name));
                l.settle();
                assert!(["r4", "r6", "a"].into_iter().all(|t| l.routes(t).is_empty()));
                p = cache.accept_query(&mut l, 2);
                p.send(&data(2, 3, &old));
                serial = "3";
            }
            wait_serial(&mut l, serial);
            l.settle();
            assert_eq!([l.routes("r4"), l.routes("r6"), l.routes("a")], before);
            assert!(!l.cli("show protocols all r").contains("Wrong records"));
        }
    }
}

/// Replacing one provider list keeps the actual routing table small while
/// exercising a transfer larger than the 32 MiB staging limit.
fn large_batch(l: &mut Lab, p: &mut Peer) {
    let providers = aspa(true, 65000, &(1..=16_000).collect::<Vec<_>>());
    for _ in 0..530 {
        p.stream(l, &providers);
    }
    l.run_until("early ASPA publication", |core| {
        core.tables.iter().any(|(_, t)| t.name == "a" && t.rt_count > 0)
    });
    assert_eq!(l.routes("a"), ["65000 [r]"]);
}

#[test]
fn first_large_transfer_cannot_extend_its_own_lifetime() {
    // During a switchover the old snapshot and the provisional batch
    // each retain their original deadline. Neither may extend the other.
    for (previous, age) in [(None, 0), (Some(7200), 0), (Some(600), 200)] {
        let (main, backup) = (Cache::new(), Cache::new());
        let options = format!("retry 1200; expire 600; backup remote 127.0.0.1 port {};", backup.port);
        let mut l = Lab::new(&[&RPKI]);
        l.configure(&conf(main.port, &options).replace("debug all;", ""));
        let mut p = main.accept_query(&mut l, 2);
        if let Some(expire) = previous {
            p.send(&[response(2), roa(2, "10.0.0.0/8-16 AS1"), end_with(2, 1, [300, 6, expire])].concat());
            wait_serial(&mut l, "1");
            l.advance(Btime::secs(age));
            drop(p);
            p = backup.accept_query(&mut l, 2);
        }
        p.send(&response(2));
        wait_status(&mut l, "Sync-Running");
        l.advance(Btime::secs(300));
        large_batch(&mut l, &mut p);
        l.advance(Btime::secs(290 - age));
        assert_eq!(l.routes("a"), ["65000 [r]"]);
        l.advance(Btime::secs(20));
        assert!(l.routes("a").is_empty(), "previous EoD {previous:?}");
        p.expect_close(&mut l);
        main.accept_query(&mut l, 2);
    }
}

#[test]
fn interrupted_large_delta() {
    for duplicate in [false, true] {
        let cache = Cache::new();
        let mut l = Lab::new(&[&RPKI]);
        l.configure(&conf(cache.port, "").replace("debug all;", ""));
        let mut p = cache.accept_query(&mut l, 2);
        p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
        wait_serial(&mut l, "1");
        p.send(&notify(2, 2));
        assert_eq!(p.recv(&mut l), serial_query(2, 1));
        p.send(&response(2));
        let add = roa(2, "11.0.0.0/8-16 AS1");
        p.send(&add);
        large_batch(&mut l, &mut p);
        assert_eq!(l.routes("r4").len(), 2);
        if duplicate {
            p.stream(&mut l, &[add, end(2, 2)].concat());
            assert_eq!(p.recv_error(&mut l).0, 7);
            p.expect_close(&mut l);
        } else {
            drop(p);
            wait_status(&mut l, "Transport-Error");
        }
        l.settle();
        assert!(l.routes("r4").is_empty());
        assert!(l.routes("a").is_empty());
    }
}

/// A record refused by the channel is not in the table, so it is not unknown.
#[test]
fn withdrawal_of_a_refused_record() {
    let cache = Cache::new();
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(cache.port, "").replace("{ table r4; }", "{ table r4; import where net.asn = 1; }"));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    p.send(&data(1, 1, &["10.0.0.0/8-16 AS1", "11.0.0.0/8-16 AS2"]));
    wait_status(&mut l, "Established");
    p.send(&notify(1, 2));
    p.recv(&mut l);
    p.send(&data(1, 2, &["-11.0.0.0/8-16 AS2"]));
    wait_serial(&mut l, "2");
    assert_eq!(l.routes("r4").len(), 1);
    // But this one is known.
    p.send(&notify(1, 3));
    p.recv(&mut l);
    p.send(&data(1, 3, &["10.0.0.0/8-16 AS1"]));
    assert_eq!(p.recv_error(&mut l).0, 7);
}

/// All data are used even if the cache repeats something, as the router would have none otherwise.
#[test]
fn repeated_records_in_all_data() {
    let cache = Cache::new();
    let roas = ["10.0.0.0/8-16 AS1", "10.0.0.0/8-16 AS1", "-11.0.0.0/8-16 AS1", "12.0.0.0/8-16 AS1"];
    let (mut l, mut p) = synchronized(&cache, "", 1, &roas);
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]", "12.0.0.0/8-16 AS1 [r]"]);
    assert_eq!(info(&mut l, "Wrong records"), "2");
    l.command("reload in r");
    p.recv(&mut l);
    p.send(&data(1, 1, &roas));
    wait_status(&mut l, "Established");
    let text = "r: Received 2 repeated or withdrawn records in a reply to Reset Query";
    assert_eq!(l.log_level(Level::Warn), [text]);
    assert_eq!(info(&mut l, "Wrong records"), "4");
}

#[test]
fn harmless_messages() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &[]);
    p.send(&notify(1, 2));
    assert_eq!(p.recv(&mut l), serial_query(1, 1));
    p.send(&response(1));
    let key = [&[1; 24][..], &[0x30, 3, 1, 2, 3]].concat();
    p.send(&pdu(1, 9, 0x100, &key));
    p.send(&end(1, 2));
    wait_serial(&mut l, "2");
    // Errors in error reports are not answered.
    p.send(&pdu(1, 10, 0, &[1; 8]));
    p.expect_close(&mut l);
    wait_status(&mut l, "Fatal-Protocol-Error");
    assert_eq!(info(&mut l, "Last error"), "Received Corrupt-Data, malformed encapsulated PDU length");
}

#[test]
fn cache_which_does_not_read() {
    let cache = Cache::new();
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(cache.port, "retry keep 1;").replace("debug all;", ""));
    let mut p = cache.accept_query(&mut l, 2);
    // Every notification needs a query.
    let round = |i: u32| [data(2, 2 * i, &[]), notify(2, 2 * i + 1)].concat();
    p.flood(&mut l, &(0..1000).flat_map(round).collect::<Vec<_>>());
    assert_eq!(info(&mut l, "Last error"), "Cache server does not read queries");
    // Another connection is made after a while.
    cache.accept_query(&mut l, 2);
}

#[test]
fn intervals_from_the_cache() {
    let cache = Cache::new();
    let mut l = lab(&cache, "retry keep 300;");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&response(2));
    p.send(&end_with(2, 1, [100, 200, 599]));
    wait_status(&mut l, "Established");
    assert_eq!(
        l.log_level(Level::Warn),
        ["r: Minimum allowed expire interval is 600 seconds, received 599 seconds"]
    );
    assert!(info(&mut l, "Refresh timer").ends_with("/100"));
    assert!(info(&mut l, "Expire timer").ends_with("/599"));
    let out = l.cli("show protocols all r");
    assert!(out.contains("  Retry timer     : ---"), "{out}");
}

#[test]
fn expiry_after_removing_override() {
    use bird_core::table::Roa;
    let network = NetAddr::Ip4 { prefix: Ip4(0xc000_0200), pxlen: 24 };
    let keep = "expire keep 600;";
    for v in [1, 2] {
        for (setting, undo, expires) in
            [("", false, 900), (keep, false, 600), (keep, true, 900), ("expire keep 3600;", false, 900)]
        {
            let cache = Cache::new();
            let mut l = lab(&cache, "");
            let mut p = cache.accept_query(&mut l, 2);
            p.send(&[response(v), end_with(v, 1, [300, 60, 1800])].concat());
            wait_serial(&mut l, "1");
            if !setting.is_empty() {
                l.configure(&conf(cache.port, setting));
            }
            p.send(&notify(v, 2));
            assert_eq!(p.recv(&mut l), serial_query(v, 1));
            p.send(
                &[response(v), roa(v, "192.0.2.0/24-24 AS65001"), end_with(v, 2, [300, 60, 900])].concat(),
            );
            wait_serial(&mut l, "2");
            if undo {
                l.configure(&conf(cache.port, ""));
            }
            drop(p);
            wait_status(&mut l, "Transport-Error");
            l.advance(Btime::secs(expires - 10));
            assert_eq!(l.table("r4").roa_check(&network, 65001), Roa::Valid);
            l.advance(Btime::secs(20));
            assert_eq!(
                l.table("r4").roa_check(&network, 65001),
                Roa::Unknown,
                "version {v}, {setting}, undo {undo}"
            );
        }
    }
}

#[test]
fn a_backup_uses_its_own_retry_interval() {
    let (main, backup) = (Cache::new(), Cache::new());
    let options = format!("backup remote 127.0.0.1 port {};", backup.port);
    let mut l = lab(&main, &options);
    let mut p = main.accept_query(&mut l, 2);
    p.send(&[response(2), roa(2, "10.0.0.0/8-16 AS1"), end_with(2, 1, [300, 6, 900])].concat());
    wait_serial(&mut l, "1");
    drop(p);
    let mut b = backup.accept_query(&mut l, 2);
    // There is no successful query to the backup yet. The primary's
    // six-second timeout must not abort the backup's first Reset.
    l.advance(Btime::secs(12));
    assert_eq!(info(&mut l, "Status"), "Sync-Start");
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]"]);
    b.send(&data(2, 1, &["11.0.0.0/8-16 AS1"]));
    wait_serial(&mut l, "1");
    assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
}

#[test]
fn cache_restart_retry_survives_failover() {
    // A failed attempt at a backup must not change when the source is due
    // for another query (draft-ietf-sidrops-8210bis-32 sections 6 and 9.1).
    for (delay, retry) in [(None, 60), (Some(20), 60), (Some(20), 40), (Some(70), 60)] {
        let (main, backup) = (Cache::new(), Cache::new());
        let options =
            delay.map_or_else(String::new, |_| format!("backup remote 127.0.0.1 port {};", backup.port));
        let mut l = lab(&main, &options);
        let mut m = main.accept_query(&mut l, 2);
        let record = roa(2, "10.0.0.0/8-16 AS1");
        m.send(&[response(2), record, end_with(2, 1, [300, 60, 900])].concat());
        wait_status(&mut l, "Established");
        m.send(&error(2, 12, "restarting"));
        m.expect_close(&mut l);
        if let Some(seconds) = delay {
            let mut b = backup.accept_query(&mut l, 2);
            l.advance(Btime::secs(seconds));
            b.send(&error(2, 2, "no data"));
            b.expect_close(&mut l);
        }
        let elapsed = delay.unwrap_or(0);
        if retry != 60 {
            l.configure(&conf(main.port, &format!("{options} retry keep {retry};")));
        }
        if elapsed < retry {
            l.advance(Btime::secs(retry - elapsed - 5));
            assert!(main.try_accept().is_none());
            l.advance(Btime::secs(10));
        }
        l.settle();
        assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]"]);
        let mut m = main.try_accept().expect("primary retry due");
        assert_eq!(m.recv(&mut l), pdu(2, 2, 0, &[]));
        if delay != Some(20) || retry != 60 {
            continue;
        }
        // If the primary keeps failing, the backup is not due until
        // 600 seconds after its own failure. It can then retry first.
        m.send(&error(2, 2, "no data"));
        m.expect_close(&mut l);
        assert!(backup.try_accept().is_none());
        // t=65 now. The backup failed at t=20 and is due at t=620.
        l.advance(Btime::secs(550));
        let mut m = main.accept_query(&mut l, 2);
        m.send(&error(2, 2, "no data"));
        m.expect_close(&mut l);
        assert!(backup.try_accept().is_none());
        l.advance(Btime::secs(10));
        assert!(main.try_accept().is_none());
        // A successful replacement supplies its own retry interval.
        let mut b = backup.accept_query(&mut l, 2);
        b.send(&[response(2), end_with(2, 2, [300, 90, 900])].concat());
        wait_status(&mut l, "Established");
        b.send(&error(2, 12, "restarting"));
        b.expect_close(&mut l);
        l.advance(Btime::secs(80));
        assert!(main.try_accept().is_none());
        l.advance(Btime::secs(20));
        let mut m = main.try_accept().expect("retry due after backup restart");
        assert_eq!(m.recv(&mut l), pdu(2, 2, 0, &[]));
        m.send(&error(2, 2, "no data"));
        m.expect_close(&mut l);
        backup.accept_query(&mut l, 2);
    }
}

#[test]
fn retry_after_replacing_the_published_source() {
    for v in [1, 2] {
        for (synced, refresh) in [(false, 60), (true, 60), (true, 596), (true, 650)] {
            let (main, backup) = (Cache::new(), Cache::new());
            let options = format!("max version {v}; backup remote 127.0.0.1 port {};", backup.port);
            let mut l = lab(&main, &format!("{options} retry keep 30;"));
            let mut m = main.accept_query(&mut l, v);
            if synced {
                m.send(&[response(v), end_with(v, 1, [300, 6, 600])].concat());
                wait_status(&mut l, "Established");
            } else {
                m.send(&error(v, 2, "no data"));
                m.expect_close(&mut l);
            }
            drop(m);
            let mut b = backup.accept_query(&mut l, v);
            let roa = roa(v, "11.0.0.0/8-16 AS2");
            b.send(&[response(v), roa, end_with(v, 1, [refresh, 90, 900])].concat());
            wait_status(&mut l, "Established");
            l.configure(&conf(main.port, &options));

            // Refresh at the backup tries the primary first. Both queries fail.
            l.advance(Btime::secs(i64::from(refresh) + 1));
            for cache in [&main, &backup] {
                let mut peer = cache.accept_query(&mut l, v);
                peer.send(&error(v, 2, "no data"));
                peer.expect_close(&mut l);
            }
            l.advance(Btime::secs(4));
            assert!(main.try_accept().is_none() && backup.try_accept().is_none());
            // At 596 the old data have expired by now. The failed query's
            // countdown survives a change to another timer.
            l.configure(&conf(main.port, &format!("{options} refresh keep 100;")));
            l.advance(Btime::secs(4));
            let retry = main.try_accept().map(|mut peer| peer.recv(&mut l));
            // The primary had an unexpired EoD at the time of failure in two cases.
            assert_eq!(retry, (synced && refresh < 600).then(|| pdu(v, 2, 0, &[])));
            assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS2 [r]"]);
        }
    }
}

/// A conflicting Notify invalidates the routes. A retry started before
/// the old EoD expires still runs for this cache's negotiated interval.
#[test]
fn retry_after_invalidating_the_session() {
    for (v, use_backup, open) in [(1, false, false), (2, false, true), (2, true, false)] {
        let (main, backup) = (Cache::new(), Cache::new());
        let mut options = format!("max version {v};");
        if use_backup {
            options += &format!(" backup remote 127.0.0.1 port {};", backup.port);
        }
        let mut l = lab(&main, &options);
        let mut p = main.accept_query(&mut l, v);
        let cache = if use_backup {
            p.send(&[response(v), end_with(v, 1, [300, 6, 900])].concat());
            wait_status(&mut l, "Established");
            drop(p);
            p = backup.accept_query(&mut l, v);
            &backup
        } else {
            &main
        };
        p.send(&[response(v), roa(v, "10.0.0.0/8-16 AS1"), end_with(v, 1, [599, 90, 600])].concat());
        wait_status(&mut l, "Established");
        l.advance(Btime::secs(595));
        p.send(&pdu(v, 0, SESSION + 1, &2u32.to_be_bytes()));
        assert_eq!(p.recv_error(&mut l).0, 0);
        p.expect_close(&mut l);
        let mut p = cache.accept_query(&mut l, v);
        if open {
            p.send(&error(v, 2, "no data"));
            wait_status(&mut l, "Cache-Error-No-Data-Available");
        } else {
            p.send(&[response(v), pdu(v, 7, SESSION + 1, &end(v, 2)[8..])].concat());
            assert_eq!(p.recv_error(&mut l).0, 0);
            p.expect_close(&mut l);
        }
        assert!(l.routes("r4").is_empty());
        let decline = |l: &mut Lab| {
            if let Some(mut m) = main.try_accept() {
                assert_eq!(m.recv(l), pdu(v, 2, 0, &[]));
                m.send(&error(v, 2, "no data"));
                m.expect_close(l);
            }
        };
        l.advance(Btime::secs(10));
        if use_backup {
            decline(&mut l);
        }
        l.configure(&conf(main.port, &format!("{options} refresh keep 100;")));
        l.advance(Btime::secs(75));
        if open {
            p.assert_silent(&mut l);
        } else {
            assert!(cache.try_accept().is_none());
        }
        l.advance(Btime::secs(10));
        if use_backup {
            decline(&mut l);
        }
        if !open {
            p = cache.try_accept().expect("retry due");
        }
        assert_eq!(p.recv(&mut l), pdu(v, 2, 0, &[]));
    }
}

/// A failed query starts a Retry even if the last EoD expires first.
#[test]
fn expiry_during_retry() {
    use bird_core::table::Roa;
    let network = NetAddr::Ip4 { prefix: Ip4(0xc000_0200), pxlen: 24 };
    for (v, open, refresh, expire, change, retry) in [
        (1, false, 590, 600, "", 90),
        (2, true, 590, 600, "", 90),
        (1, true, 620, 900, "expire keep 600; retry keep 60;", 60),
        (2, false, 620, 900, "expire keep 600;", 90),
    ] {
        let (main, backup) = (Cache::new(), Cache::new());
        let mut options = format!("max version {v};");
        if !open {
            options += &format!(" backup remote 127.0.0.1 port {};", backup.port);
        }
        let mut l = lab(&main, &options);
        let mut p = main.accept_query(&mut l, v);
        let record = roa(v, "192.0.2.0/24-24 AS65001");
        p.send(&[response(v), record, end_with(v, 1, [refresh, 90, expire])].concat());
        wait_status(&mut l, "Established");
        l.advance(Btime::secs(i64::from(refresh) + 1));
        assert_eq!(p.recv(&mut l), serial_query(v, 1));
        let mut peer = if open {
            p.send(&error(v, 2, "no data"));
            wait_status(&mut l, "Cache-Error-No-Data-Available");
            Some(p)
        } else {
            drop(p);
            let mut b = backup.accept_query(&mut l, v);
            b.send(&error(v, 2, "no data"));
            b.expect_close(&mut l);
            None
        };
        l.advance(Btime::secs(4));
        assert_eq!(l.table("r4").roa_check(&network, 65001), Roa::Valid);
        l.advance(Btime::secs(10));
        if !change.is_empty() {
            l.configure(&conf(main.port, &format!("{options} {change}")));
        }
        assert_eq!(l.table("r4").roa_check(&network, 65001), Roa::Unknown);
        l.advance(Btime::secs(retry - 20));
        assert!(main.try_accept().is_none() && backup.try_accept().is_none());
        if let Some(p) = peer.as_mut() {
            p.assert_silent(&mut l);
        }
        l.advance(Btime::secs(10));
        let mut p = peer.unwrap_or_else(|| main.try_accept().expect("primary retry due"));
        assert_eq!(p.recv(&mut l), pdu(v, 2, 0, &[]));
        if !open {
            // Both caches now use the default interval. The backup failed first.
            p.send(&error(v, 2, "no data"));
            p.expect_close(&mut l);
            l.advance(Btime::secs(600 - retry));
            assert!(main.try_accept().is_none());
            p = backup.try_accept().expect("backup retry due");
            assert_eq!(p.recv(&mut l), pdu(v, 2, 0, &[]));
        }
        p.send(&data(v, 2, &["11.0.0.0/8-16 AS1"]));
        wait_serial(&mut l, "2");
        assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
    }
}

/// Closing a connection after No Data does not fail a second query.
#[test]
fn disconnect_after_no_data() {
    for (v, retry, delay) in [(1, 720, 30), (2, 90, 30), (2, 90, 10), (1, 720, 10)] {
        let cache = Cache::new();
        let mut l = lab(&cache, &format!("max version {v};"));
        let mut p = cache.accept_query(&mut l, v);
        let record = roa(v, "192.0.2.0/24-24 AS65001");
        p.send(&[response(v), record, end_with(v, 1, [880, retry, 900])].concat());
        wait_status(&mut l, "Established");
        l.advance(Btime::secs(881));
        assert_eq!(p.recv(&mut l), serial_query(v, 1));
        p.send(&error(v, 2, "no data"));
        wait_status(&mut l, "Cache-Error-No-Data-Available");
        l.advance(Btime::secs(delay));
        drop(p);
        wait_status(&mut l, "Transport-Error");
        l.advance(Btime::secs(i64::from(retry) - delay - 5));
        assert!(l.routes("r4").is_empty());
        assert!(cache.try_accept().is_none());
        l.advance(Btime::secs(10));
        let mut p = cache.try_accept().expect("retry due after No Data");
        assert_eq!(p.recv(&mut l), pdu(v, 2, 0, &[]));

        // New failures count from each reply, now with the local interval.
        for _ in 0..2 {
            p.send(&error(v, 2, "no data"));
            wait_status(&mut l, "Cache-Error-No-Data-Available");
            l.advance(Btime::secs(595));
            p.assert_silent(&mut l);
            l.advance(Btime::secs(10));
            assert_eq!(p.recv(&mut l), pdu(v, 2, 0, &[]));
        }
    }
}

#[test]
fn remove_backup_while_waiting_for_retry() {
    let (main, backup) = (Cache::new(), Cache::new());
    let mut l = lab(&main, &format!("backup remote 127.0.0.1 port {};", backup.port));
    let mut m = main.accept_query(&mut l, 2);
    m.send(&[response(2), end_with(2, 1, [300, 720, 900])].concat());
    wait_status(&mut l, "Established");
    m.send(&error(2, 12, "restarting"));
    m.expect_close(&mut l);
    let mut b = backup.accept_query(&mut l, 2);
    b.send(&error(2, 2, "no data"));
    b.expect_close(&mut l);

    // Removing the earlier deadline leaves the original primary timer.
    l.advance(Btime::secs(10));
    assert!(info(&mut l, "Retry timer").ends_with("/600"));
    l.configure(&conf(main.port, ""));
    let timer = info(&mut l, "Retry timer");
    let (left, interval) = timer.split_once('/').unwrap();
    assert_eq!(interval, "720");
    assert!(left.parse::<f64>().unwrap() > 700.0, "{timer}");
    // A local override still counts from the original failure.
    l.configure(&conf(main.port, "retry keep 40;"));
    l.advance(Btime::secs(25));
    assert!(main.try_accept().is_none());
    l.advance(Btime::secs(10));
    let mut m = main.accept_query(&mut l, 2);
    // Its next failure starts a fresh countdown, even without a backup.
    m.send(&error(2, 12, "restarting"));
    m.expect_close(&mut l);
    l.advance(Btime::secs(35));
    assert!(main.try_accept().is_none());
    l.advance(Btime::secs(10));
    main.accept_query(&mut l, 2);
    assert!(backup.try_accept().is_none());
}

#[test]
fn interval_changes_keep_their_own_deadlines() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "refresh keep 90; retry keep 120;", 2, &[]);
    l.advance(Btime::secs(70));
    l.configure(&conf(cache.port, "refresh keep 90; retry keep 120; expire keep 1000;"));
    l.advance(Btime::secs(25));
    assert_eq!(info(&mut l, "Status"), "Sync-Start");
    assert_eq!(p.recv(&mut l), serial_query(2, 1));
    p.send(&error(2, 2, ""));
    wait_status(&mut l, "Cache-Error-No-Data-Available");
    l.advance(Btime::secs(70));
    l.configure(&conf(cache.port, "refresh keep 70; retry keep 90; expire keep 1000;"));
    l.advance(Btime::secs(25));
    assert_eq!(info(&mut l, "Status"), "Sync-Start");
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
}

#[test]
fn expired_records_stay_expired_after_undo() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
    l.advance(Btime::secs(650));
    assert_eq!(l.routes("r4").len(), 1);
    l.configure(&conf(cache.port, "expire keep 600;"));
    l.configure(&conf(cache.port, ""));
    l.settle();
    assert!(l.routes("r4").is_empty());
    p.expect_close(&mut l);
    cache.accept_query(&mut l, 2);
}

#[test]
fn refresh_and_silent_cache() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "refresh keep 1; retry keep 1;", 1, &["10.0.0.0/8-16 AS1"]);
    assert_eq!(p.recv(&mut l), serial_query(1, 1));
    // The query stays without an answer.
    p.expect_close(&mut l);
    wait_status(&mut l, "Transport-Error");
    assert_eq!(info(&mut l, "Last error"), "Cache server does not respond");
    assert_eq!(l.routes("r4").len(), 1);
    cache.accept_query(&mut l, 2);
}

#[test]
fn retry_timer_runs_during_every_query() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &[]);
    p.send(&notify(1, 2));
    p.recv(&mut l);
    assert!(info(&mut l, "Retry timer").ends_with("/600"));
    p.send(&data(1, 2, &[]));
    wait_serial(&mut l, "2");
    assert!(l.cli("show protocols all r").contains("  Retry timer     : ---"));
}

#[test]
fn reload_and_changed_filter() {
    let cache = Cache::new();
    let roas = ["10.0.0.0/8-16 AS1", "11.0.0.0/8-16 AS2"];
    let (mut l, mut p) = synchronized(&cache, "", 1, &roas);
    l.command("reload in r");
    assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
    p.send(&data(1, 1, &roas));
    wait_serial(&mut l, "1");
    // All channels are reloaded at once by one query.
    p.assert_silent(&mut l);
    assert_eq!(l.routes("r4").len(), 2);

    let filter = "{ table r4; import where net.asn = 1; }";
    l.configure(&conf(cache.port, "").replace("{ table r4; }", filter));
    assert_eq!(l.state("r"), "up");
    assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
    p.send(&data(1, 1, &roas));
    wait_serial(&mut l, "1");
    l.settle();
    assert_eq!(l.routes("r4"), ["10.0.0.0/8-16 AS1 [r]"]);
}

#[test]
fn reload_during_synchronisation() {
    let cache = Cache::new();
    let mut l = lab(&cache, "");
    let mut p = cache.accept_query(&mut l, 2);
    // The answer has not begun, so it will be processed as wanted.
    l.command("reload in r");
    p.assert_silent(&mut l);
    p.send(&response(2));
    wait_status(&mut l, "Sync-Running");
    l.command("reload in r");
    p.assert_silent(&mut l);
    p.send(&end(2, 1));
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
}

#[test]
fn reconfiguration_keeps_routes() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 2, &["10.0.0.0/8-16 AS1"]);
    // Intervals are used at once by the same connection.
    l.configure(&conf(cache.port, "refresh keep 50; retry 60; expire 700;"));
    assert!(info(&mut l, "Refresh timer").ends_with("/50"));
    assert!(info(&mut l, "Expire timer").ends_with("/700"));
    p.assert_silent(&mut l);

    // Another connection is needed for these.
    for (options, version) in
        [("local address 127.0.0.1;", 2), ("local address 127.0.0.1; max version 1;", 1), ("", 2)]
    {
        l.configure(&conf(cache.port, options));
        p.expect_close(&mut l);
        p = cache.accept_query(&mut l, version);
        assert_eq!(l.routes("r4").len(), 1, "{options}");
        p.send(&data(version, 1, &["10.0.0.0/8-16 AS1"]));
        wait_status(&mut l, "Established");
    }
    // The same for another server.
    let other = Cache::new();
    l.configure(&conf(other.port, ""));
    p.expect_close(&mut l);
    let mut p = other.accept_query(&mut l, 2);
    assert_eq!(l.routes("r4").len(), 1);
    p.send(&data(2, 1, &["11.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
}

/// Every change of the transport means another connection, also when the option was
/// missing before.
#[test]
fn change_of_transport() {
    let md5 = |password| format!("transport tcp {{ authentication md5; password \"{password}\"; }};");
    #[cfg(feature = "ssh")]
    let ssh = "transport ssh { user \"a\"; bird private key \"/nonexistent\"; };";
    #[cfg(feature = "tls")]
    let tls = |ca| format!("transport tls {{ ca certificate \"/nonexistent/{ca}\"; }};");
    let cases = [
        ("transport tcp;".into(), "".into(), None),
        ("".into(), md5("a"), Some("Authentication type changed")),
        (md5("a"), md5("b"), Some("MD5 password changed")),
        (md5("a"), "".into(), Some("Authentication type changed")),
        #[cfg(feature = "ssh")]
        ("".into(), ssh.into(), Some("Transport type changed")),
        #[cfg(feature = "tls")]
        ("".into(), tls("a"), Some("Transport type changed")),
        #[cfg(feature = "tls")]
        (tls("a"), tls("b"), Some("Settings of TLS transport configuration changed")),
        #[cfg(all(feature = "tls", feature = "ssh"))]
        (tls("a"), ssh.into(), Some("Transport type changed")),
        #[cfg(feature = "tls")]
        (tls("a"), "transport tcp;".into(), Some("Transport type changed")),
    ];
    for (old, new, message) in cases {
        let cache = Cache::new();
        let mut l = lab(&cache, &old);
        l.settle();
        l.log();
        l.configure(&conf(cache.port, &new));
        let log = l.log();
        let is_logged = |m: &str| log.iter().any(|l| l == &format!("r: {m}"));
        assert_eq!(message.is_some(), is_logged("Opening a connection"), "{old} -> {new}: {log:#?}");
        assert!(message.is_none_or(is_logged), "{old} -> {new}: {log:#?}");
    }
}

#[test]
fn change_of_channels_restarts() {
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
    let cf = conf(cache.port, "").replace("aspa { table a; };", "");
    l.configure(&cf);
    p.expect_close(&mut l);
    assert_eq!(l.routes("r4").len(), 0);
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&response(2));
    p.send(&aspa(true, 65000, &[1]));
    p.send(&end(2, 1));
    wait_status(&mut l, "Established");
    assert!(l.cli("show protocols all r").contains("  No aspa channel"));
    assert!(l.log().contains(&"r: Skip AS65000, missing aspa channel".to_owned()));
    l.command("disable r");
    p.expect_close(&mut l);
    assert_eq!(l.state("r"), "down");
    l.configure(&conf(cache.port, ""));
}

#[test]
fn backup_servers() {
    let (main, backup) = (Cache::new(), Cache::new());
    let options = format!("backup remote 127.0.0.1 port {}; retry keep 60; refresh keep 120;", backup.port);
    let mut l = lab(&main, &options);
    let mut m = main.accept_query(&mut l, 2);
    m.send(&response(2));
    wait_status(&mut l, "Sync-Running");
    drop(m);
    let mut p = backup.accept_query(&mut l, 2);
    p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(info(&mut l, "Cache port"), backup.port.to_string());

    // The main server works again and is preferred.
    l.advance(Btime::secs(121));
    let mut m = main.accept_query(&mut l, 2);
    p.expect_close(&mut l);
    m.send(&data(2, 1, &["11.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
    // It has no data now, so the backup is asked without a delay.
    l.advance(Btime::secs(121));
    assert_eq!(m.recv(&mut l), serial_query(2, 1));
    m.send(&error(2, 2, ""));
    let mut p = backup.accept_query(&mut l, 2);
    assert_eq!(l.routes("r4").len(), 1);
    // When the last server fails, there is a break.
    p.send(&error(2, 1, ""));
    p.expect_close(&mut l);
    wait_status(&mut l, "Fatal-Protocol-Error");
    l.advance(Btime::secs(61));
    main.accept_query(&mut l, 2);
}

/// All data are requested from a better server when there is one (RFC 8210 8.3).
#[test]
fn cache_reset_by_a_backup_server() {
    let (main, backup) = (Cache::new(), Cache::new());
    let mut l = lab(&main, &format!("backup remote 127.0.0.1 port {};", backup.port));
    let mut m = main.accept_query(&mut l, 2);
    // Retry after the preferred server is unable to answer the first time.
    for _ in 0..2 {
        m.send(&error(2, 2, ""));
        m.expect_close(&mut l);
        let mut p = backup.accept_query(&mut l, 2);
        p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
        wait_status(&mut l, "Established");
        p.send(&notify(2, 2));
        assert_eq!(p.recv(&mut l), serial_query(2, 1));
        p.send(&cache_reset(2));
        p.expect_close(&mut l);
        m = main.accept_query(&mut l, 2);
        assert_eq!(l.routes("r4").len(), 1);
    }
}

/// When no server has data, the first one is asked again after the retry interval.
#[test]
fn no_server_has_data() {
    let (main, backup) = (Cache::new(), Cache::new());
    let mut l = lab(&main, &format!("backup remote 127.0.0.1 port {}; retry keep 120;", backup.port));
    for cache in [&main, &backup] {
        let mut p = cache.accept_query(&mut l, 2);
        p.send(&error(2, 2, ""));
        p.expect_close(&mut l);
    }
    l.advance(Btime::secs(90));
    assert!(main.try_accept().is_none() && backup.try_accept().is_none());
    l.advance(Btime::secs(60));
    main.accept_query(&mut l, 2);
}

#[test]
fn all_addresses_are_tried() {
    // The name has addresses of both families, nobody listens on one of them.
    let addrs = bird_sys::resolve::resolve_hostname("localhost", false).unwrap_or_default();
    if addrs.len() < 2 {
        eprintln!("skipped, localhost has one address only");
        return;
    }
    let cache = Cache::on(&addrs[1].to_string(), 0);
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(cache.port, "").replace("127.0.0.1", "\"localhost\""));
    cache.accept_query(&mut l, 2);
}

#[test]
fn failures_of_connecting() {
    let port = Cache::new().port;
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(port, "retry 1;"));
    wait_status(&mut l, "Transport-Error");
    assert_eq!(info(&mut l, "Last error"), "Connection refused");
    assert!(l.log().contains(&"r: Lost connection: Connection refused".to_owned()));
    l.log();
    // An address which this machine does not have.
    l.configure(&conf(port, "local address 192.0.2.1; retry 1;"));
    wait_status(&mut l, "Transport-Error");
    let errors = l.log_level(Level::Err);
    assert_eq!(errors.first().map(|e| &**e), Some("r: Socket error: bind: Cannot assign requested address"));
    l.configure(&conf(port, "retry 1;").replace("127.0.0.1", "\"no such host\""));
    wait_status(&mut l, "Transport-Error");
    let errors = l.log_level(Level::Err);
    let last = errors.last().unwrap();
    assert!(last.starts_with("r: Cannot resolve hostname 'no such host': "), "{last}");
}

/// TCP-AO depends on the kernel. Without it the reason has to be shown.
#[test]
fn authentication_option() {
    let cache = Cache::new();
    let keys = "keys { key { id 5; algorithm hmac sha256; secret \"abc\"; }; };";
    let mut l = lab(&cache, &format!("transport tcp {{ authentication ao; {keys} }};"));
    l.wait(Btime::millis(20));
    assert!(l.cli("show protocols all r").contains("  Transport:        TCP-AO\n"));
    let errors = l.log_level(Level::Err);
    match errors.first() {
        // The cache does not know the key.
        None => assert!(cache.try_accept().is_none()),
        Some(e) => {
            assert!(e.starts_with("r: Socket error: "), "{e}");
            wait_status(&mut l, "Transport-Error");
        }
    }
}

/// v1 retains the last complete answer on a rejected delta. The fresh
/// Reset must replace it, without any records from the failed response.
#[test]
fn rejected_delta_and_recovery() {
    for (bad, code) in [("11.0.0.0/8-16 AS1", 7), ("-11.0.0.0/8-24 AS1", 6)] {
        let cache = Cache::new();
        let (mut l, mut p) =
            synchronized(&cache, "ignore max length;", 1, &["10.0.0.0/8-16 AS1", "11.0.0.0/8-16 AS1"]);
        let before = l.routes("r4");
        p.send(&notify(1, 2));
        assert_eq!(p.recv(&mut l), serial_query(1, 1));
        p.send(&data(1, 2, &["-10.0.0.0/8-16 AS1", "12.0.0.0/8-16 AS1", bad]));
        let (received, _, record) = p.recv_error(&mut l);
        assert_eq!((received, record), (code, roa(1, bad)));
        p.expect_close(&mut l);
        let mut next = cache.accept_query(&mut l, 2);
        assert_eq!(l.routes("r4"), before);
        next.send(&data(1, 3, &["13.0.0.0/8-16 AS1"]));
        wait_serial(&mut l, "3");
        l.settle();
        assert_eq!(l.routes("r4"), ["13.0.0.0/8-32 AS1 [r]"]);
    }
}
