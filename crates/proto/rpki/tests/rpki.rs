//! Protocol `rpki` with a cache server scripted by the tests.

mod common;

use bird_core::conf::Reconfig;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_proto_rpki::{Rpki, RPKI};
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
    p.assert_silent(&mut l);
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
fn trace_messages() {
    let cache = Cache::new();
    let mut l = lab(&cache, "");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&notify(2, 9));
    p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    let log = l.log();
    let log: Vec<_> = log.iter().filter(|m| !m.contains("State changed") && !m.contains("r.")).collect();
    assert_eq!(
        log,
        [
            "r: Initializing",
            "r: Starting",
            "r: Changing from Down to Connecting state",
            "r: Opening a connection",
            "r: Connected",
            "r: Changing from Connecting to Sync-Start state",
            "r: Sending Reset Query packet ",
            "r: Received Serial Notify packet (session id: 7, serial number: 9)",
            "r: Ignore a Serial Notify packet during initial start-up period",
            "r: Received Cache Response packet (session id: 7)",
            "r: Changing from Sync-Start to Sync-Running state",
            "r: Received IPv4 Prefix packet (10.0.0.0/8-16 AS1)",
            "r: Received End of Data packet (session id: 7, serial number: 1, refresh: 3600s, retry: 600s, expire: 7200s)",
            "r: New interval values: refresh: 3600s, retry: 600s, expire: 7200s",
            "r: Changing from Sync-Running to Established state",
        ]
    );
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

/// Records are used when all of them are known, and a part of them never.
#[test]
fn interrupted_synchronisation() {
    let cache = Cache::new();
    let mut l = lab(&cache, "retry 1;");
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&response(2));
    p.send(&roa(2, "10.0.0.0/8-16 AS1"));
    p.send(&roa(2, "2001:db8::/32-48 AS1"));
    p.send(&aspa(true, 65000, &[1]));
    wait_for_reader(&mut l, &mut p);
    let count = |l: &mut Lab| ["r4", "r6", "a"].map(|t| l.routes(t).len());
    assert_eq!(count(&mut l), [0; 3]);
    drop(p);
    wait_status(&mut l, "Transport-Error");
    assert_eq!(count(&mut l), [0; 3]);
    assert_eq!(info(&mut l, "Expire timer"), "---");
    // These have nothing to do with the next ones.
    let mut p = cache.accept_query(&mut l, 2);
    p.send(&data(2, 3, &["11.0.0.0/8-16 AS1", "12.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    let before = ["11.0.0.0/8-16 AS1 [r]", "12.0.0.0/8-16 AS1 [r]"];
    assert_eq!(l.routes("r4"), before);

    // Neither changes nor a new version of all data
    p.send(&notify(2, 4));
    p.recv(&mut l);
    p.send(&response(2));
    p.send(&roa(2, "-11.0.0.0/8-16 AS1"));
    wait_for_reader(&mut l, &mut p);
    assert_eq!(l.routes("r4"), before);
    p.send(&cache_reset(2));
    assert_eq!(p.recv(&mut l), pdu(2, 2, 0, &[]));
    p.send(&response(2));
    p.send(&roa(2, "13.0.0.0/8-16 AS1"));
    wait_for_reader(&mut l, &mut p);
    assert_eq!(l.routes("r4"), before);
    p.send(&end(2, 4));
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
    assert_eq!(l.routes("r4").len(), 0);
    p.send(&end(1, 1));
    let mut sizes = vec![];
    let start = std::time::Instant::now();
    while sizes.last() != Some(&30_000) {
        assert!(start.elapsed() < PATIENCE);
        l.run(|core| core.run_once(Btime::ZERO));
        let (count, pairs) = l.run(|core| {
            let table = core.tables.iter().map(|x| x.1).find(|t| !t.fib.is_empty());
            let nets = || table.into_iter().flat_map(|t| t.fib.iter().map(|n| &n.addr));
            let of_length =
                |len| nets().filter(|n| n.pxlen() == len).map(|n| n.prefix()).collect::<BTreeSet<_>>();
            (nets().count(), of_length(16) == of_length(24))
        });
        assert!(pairs, "{count} records");
        if count > 0 && sizes.last() != Some(&count) {
            sizes.push(count);
        }
    }
    assert!((4..=8).contains(&sizes.len()), "{sizes:?}");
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
    let cache = Cache::new();
    let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
    let notify = pdu(1, 0, SESSION + 1, &1u32.to_be_bytes());
    p.send(&notify);
    assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
    // Old data are used until the new ones come.
    assert_eq!(l.routes("r4").len(), 1);
    p.send(&data(1, 1, &["11.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
    // A lost connection means nothing for them.
    drop(p);
    wait_status(&mut l, "Transport-Error");
    assert_eq!(l.routes("r4").len(), 1);

    // When the new data do not come, the old ones do not stay.
    for (answer, status) in [
        (None, "Transport-Error"),
        (Some(error(1, 2, "")), "Cache-Error-No-Data-Available"),
        (Some(cache_reset(1)), "No-Increment-Update-Available"),
    ] {
        let (mut l, mut p) = synchronized(&cache, "", 1, &["10.0.0.0/8-16 AS1"]);
        p.send(&notify);
        assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
        match answer {
            Some(a) => p.send(&a),
            None => drop(p),
        }
        wait_status(&mut l, status);
        assert_eq!(l.routes("r4"), Vec::<String>::new());
        let out = l.cli("show protocols all r");
        assert!(out.contains("  Expire timer    : ---") && out.contains("  Last update:      ---"), "{out}");
        assert_eq!(l.log_level(Level::Warn), [FLUSHED]);
    }
}
const FLUSHED: &str = "r: Records of the last session of the cache are removed";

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
fn send_records(l: &mut Lab, p: &mut Peer, list: impl Iterator<Item = String>) {
    p.send(&response(1));
    send_part(l, p, list);
    p.send(&end(1, 1));
    wait_status(l, "Established");
}
/// Send records and wait until all of them are read.
fn send_part(l: &mut Lab, p: &mut Peer, list: impl Iterator<Item = String>) {
    let list: Vec<String> = list.collect();
    for part in list.chunks(1000) {
        p.send(&part.iter().flat_map(|r| roa(1, r)).collect::<Vec<_>>());
        l.wait(Btime::millis(5));
    }
    wait_for_reader(l, p);
}
/// Wait until everything sent has been read.
fn wait_for_reader(l: &mut Lab, p: &mut Peer) {
    // A message for the other side is logged.
    let version = info(l, "Protocol version").parse().unwrap();
    p.send(&pdu(version, 2, 0, &[]));
    let start = std::time::Instant::now();
    while !l.log().iter().any(|m| m.contains("destined for cache server")) {
        assert!(start.elapsed() < PATIENCE);
        l.wait(Btime::millis(1));
    }
}

/// Records whose routes are refused do not fill the memory with their lengths, and those of
/// accepted ones are not forgotten.
#[test]
fn ignored_maximum_length_of_refused_records() {
    let cache = Cache::new();
    let mut l = Lab::new(&[&RPKI]);
    let refuses = conf(cache.port, "ignore max length;").replace("{ table r4;", "{ table r4; import limit 100 action block;");
    l.configure(&refuses.replace("debug all;", ""));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    let roa = |i: u32, max: u8| format!("{}/24-{max} AS1", Ip4(0x0a00_0000 | i << 8));
    let count = |l: &mut Lab| {
        let pid = l.proto("r").id;
        l.run(|core| core.proto_ref::<Rpki>(pid).map(Rpki::count_lengths)).unwrap()
    };
    send_records(&mut l, &mut p, (0..100).map(|i| roa(i, 25)));
    assert_eq!((count(&mut l), l.routes("r4").len()), (100, 100));
    send_records(&mut l, &mut p, (0..20_000).map(|i| roa(i, 24)));
    assert_eq!(l.routes("r4").len(), 100);
    assert!((100..=4096).contains(&count(&mut l)), "{} lengths", count(&mut l));
    // One of two records remains.
    send_records(&mut l, &mut p, (0..100).map(|i| format!("-{}", roa(i, 24))));
    assert_eq!(l.routes("r4").len(), 100);
    send_records(&mut l, &mut p, (0..100).map(|i| format!("-{}", roa(i, 25))));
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
    for _ in 0..3 {
        p.send(&pdu(1, 2, 0, &[]).repeat(1000));
        l.wait(Btime::millis(5));
    }
    p.send(&roa(1, "10.0.0.0/8-8 AS1"));
    p.send(&end(1, 1));
    let start = std::time::Instant::now();
    while l.routes("r4").is_empty() {
        assert!(start.elapsed() < PATIENCE);
        l.wait(Btime::millis(1));
    }
    let count = l.log().iter().filter(|m| m.contains("destined for cache server")).count();
    assert!((1000..1200).contains(&count), "{count} messages");
}

#[test]
fn malformed_messages() {
    let corrupt = |m: &str| (0, m.to_owned());
    let cases = [
        (
            pdu(2, 4, 0, &[1; 4]),
            corrupt("Received IPv4 Prefix packet with 12 bytes, but expected at least 20 bytes"),
        ),
        (roa(2, "10.0.0.0/16-8 AS1"), corrupt("Corrupted PDU: invalid pxlen or max_pxlen")),
        (roa(2, "10.0.0.0/16-33 AS1"), corrupt("Corrupted PDU: invalid pxlen or max_pxlen")),
        (roa(2, "::/0-129 AS1"), corrupt("Corrupted PDU: invalid pxlen or max_pxlen")),
        (pdu(2, 11, 0x100, &[0; 7]), corrupt("Received ASPA packet with invalid length 15")),
        (aspa(true, 5, &[]), (9, "Received ASPA packet without providers".into())),
        (aspa(true, 5, &[0, 7]), (9, "Received ASPA packet with AS 0 among providers".into())),
        (pdu(2, 9, 0x100, &[0; 30]), corrupt("Received Router Key packet with malformed key")),
        (pdu(2, 99, 0, &[]), (5, "Unsupported PDU type 99 received".into())),
        (vec![2, 4, 0, 0, 0, 0, 0, 7], corrupt("Received invalid packet length 7")),
        (vec![2, 4, 0, 0, 0, 1, 0, 1], corrupt("Received invalid packet length 65537")),
    ];
    for (message, (code, text)) in cases {
        let cache = Cache::new();
        let mut l = lab(&cache, "");
        let mut p = cache.accept_query(&mut l, 2);
        p.send(&response(2));
        p.send(&message);
        assert_eq!(p.recv_error(&mut l), (code, text.clone(), message));
        p.expect_close(&mut l);
        wait_status(&mut l, "Fatal-Protocol-Error");
        assert!(info(&mut l, "Last error").ends_with(&text));
    }
}

/// Data of another session are of no use, so everything begins again (RFC 8210 5.1).
#[test]
fn wrong_session() {
    let wrong_end = [response(1), pdu(1, 7, 9, &[0; 16])].concat();
    let cases = [
        (pdu(1, 3, 9, &[]), Some("Wrong session_id 9 in Cache Response PDU")),
        (wrong_end, Some("Received Session ID 9, but expected 7")),
        // The cache has found it.
        (error(1, 0, "wrong session"), None),
    ];
    for (answer, text) in cases {
        let cache = Cache::new();
        let (mut l, mut p) = synchronized(&cache, "retry 1;", 1, &["10.0.0.0/8-16 AS1"]);
        let fail = |l: &mut Lab, p: &mut Peer| {
            p.send(&notify(1, 2));
            assert_eq!(p.recv(l), serial_query(1, 1));
            p.send(&answer);
            if let Some(text) = text {
                let (code, received, _) = p.recv_error(l);
                assert_eq!((code, &*received), (0, text));
            }
            p.expect_close(l);
            l.settle();
            assert_eq!(l.routes("r4"), Vec::<String>::new());
            assert_eq!(l.log_level(Level::Warn), [FLUSHED]);
        };
        fail(&mut l, &mut p);
        // The next connection comes without a delay.
        let mut p = cache.accept_query(&mut l, 2);
        p.send(&data(1, 1, &["10.0.0.0/8-16 AS1"]));
        wait_status(&mut l, "Established");
        assert_eq!(l.routes("r4").len(), 1);
        // The same soon after that does not lead to connections without end.
        fail(&mut l, &mut p);
        wait_status(&mut l, "Fatal-Protocol-Error");
        l.wait(Btime::millis(100));
        assert!(cache.try_accept().is_none());
        assert!(info(&mut l, "Retry timer").ends_with("/600"));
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

/// The connection to a backup server ends after its session, and the main server is next.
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
    p.send(&cache_reset(2));
    main.accept_query(&mut l, 2);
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
        p.send(&end(1, 2));
        assert_eq!(p.recv(&mut l), pdu(1, 2, 0, &[]));
        p.send(&data(1, 2, &["11.0.0.0/8-16 AS1"]));
        wait_serial(&mut l, "2");
        l.settle();
        assert_eq!(l.routes("r4").len(), 1);
    }
}

/// The use of a complete set of records does not end in the middle when the server is changed.
#[test]
fn reconfiguration_during_use() {
    let (cache, other) = (Cache::new(), Cache::new());
    let port = other.port;
    drop(other);
    let quiet = |port| conf(port, "").replace("debug all;", "");
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&quiet(cache.port));
    let mut p = cache.accept(&mut l);
    p.recv(&mut l);
    let net = |i: u32| format!("{}/24-24 AS1", Ip4(0x0a00_0000 + (i << 8)));
    let nets = |first| (first..first + 15_000).map(net);
    send_records(&mut l, &mut p, nets(0));
    p.send(&cache_reset(1));
    p.recv(&mut l);
    p.send(&response(1));
    send_part(&mut l, &mut p, nets(10_000));
    p.send(&end(1, 2));
    let of_tables = |core: &mut Core| core.tables.iter().map(|(_, t)| t.fib.iter().count()).sum::<usize>();
    let count = |l: &mut Lab| l.run(of_tables);
    let start = std::time::Instant::now();
    while count(&mut l) == 15_000 {
        assert!(start.elapsed() < PATIENCE);
        l.run(|core| core.run_once(Btime::ZERO));
    }
    assert!(count(&mut l) < 25_000);
    l.commit(&quiet(port), Reconfig::Hard);
    wait_status(&mut l, "Transport-Error");
    assert_eq!(count(&mut l), 15_000);
    assert!(l.routes("r4").contains(&"10.97.167.0/24-24 AS1 [r]".to_owned()));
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
/// requested again (RFC 8210 5.1, 5.6 and 12). Nothing is lost meanwhile.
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
                assert_eq!([l.routes("r4"), l.routes("r6"), l.routes("a")], before);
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
    let key = [&[1; 24][..], &[0x30, 3, 1, 2, 3]].concat();
    p.send(&pdu(1, 9, 0x100, &key));
    p.send(&pdu(1, 2, 0, &[]));
    p.assert_silent(&mut l);
    assert_eq!(
        l.log_level(Level::Warn),
        ["r: Received a Reset Query packet that is destined for cache server"]
    );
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
    assert!(info(&mut l, "Expire timer").ends_with("/7200"));
    let out = l.cli("show protocols all r");
    assert!(out.contains("  Retry timer     : ---"), "{out}");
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
    let log = l.log();
    for m in [
        "r: Refresh interval changed to 50 seconds and keep it",
        "r: Retry interval changed to 60 seconds ",
        "r: Expire interval changed to 700 seconds ",
    ] {
        assert!(log.iter().any(|l| l == m), "{m} is not in {log:#?}");
    }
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
    let ssh = "transport ssh { user \"a\"; bird private key \"/nonexistent\"; };";
    let tls = |ca| format!("transport tls {{ ca certificate \"/nonexistent/{ca}\"; }};");
    let cases = [
        ("transport tcp;".into(), "".into(), None),
        ("".into(), md5("a"), Some("Authentication type changed")),
        (md5("a"), md5("b"), Some("MD5 password changed")),
        (md5("a"), "".into(), Some("Authentication type changed")),
        ("".into(), ssh.into(), Some("Transport type changed")),
        ("".into(), tls("a"), Some("Transport type changed")),
        (tls("a"), tls("b"), Some("Settings of TLS transport configuration changed")),
        (tls("a"), ssh.into(), Some("Transport type changed")),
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
    let options = format!("backup remote 127.0.0.1 port {}; retry keep 1; refresh keep 2;", backup.port);
    let port = main.port;
    drop(main);
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(port, &options));
    let mut p = backup.accept_query(&mut l, 2);
    p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(info(&mut l, "Cache port"), backup.port.to_string());

    // The main server works again and is preferred.
    let main = Cache::on("127.0.0.1", port);
    let mut m = main.accept_query(&mut l, 2);
    p.expect_close(&mut l);
    m.send(&data(2, 1, &["11.0.0.0/8-16 AS1"]));
    wait_status(&mut l, "Established");
    assert_eq!(l.routes("r4"), ["11.0.0.0/8-16 AS1 [r]"]);
    // It has no data now, so the backup is asked without a delay.
    assert_eq!(m.recv(&mut l), serial_query(2, 1));
    m.send(&error(2, 2, ""));
    let mut p = backup.accept_query(&mut l, 2);
    assert_eq!(l.routes("r4").len(), 1);
    // When the last server fails, there is a break.
    p.send(&error(2, 1, ""));
    p.expect_close(&mut l);
    wait_status(&mut l, "Fatal-Protocol-Error");
    main.accept_query(&mut l, 2);
}

/// All data are requested from a better server when there is one (RFC 8210 8.3).
#[test]
fn cache_reset_by_a_backup_server() {
    let (main, backup) = (Cache::new(), Cache::new());
    let port = main.port;
    drop(main);
    let mut l = Lab::new(&[&RPKI]);
    l.configure(&conf(port, &format!("backup remote 127.0.0.1 port {};", backup.port)));
    let mut p = backup.accept_query(&mut l, 2);
    for has_main in [false, true] {
        p.send(&data(2, 1, &["10.0.0.0/8-16 AS1"]));
        wait_status(&mut l, "Established");
        let main = has_main.then(|| Cache::on("127.0.0.1", port));
        p.send(&notify(2, 2));
        assert_eq!(p.recv(&mut l), serial_query(2, 1));
        p.send(&cache_reset(2));
        p.expect_close(&mut l);
        p = main.as_ref().unwrap_or(&backup).accept_query(&mut l, 2);
        assert_eq!(l.routes("r4").len(), 1);
    }
}

/// When no server has data, the first one is asked again after the retry interval.
#[test]
fn no_server_has_data() {
    let (main, backup) = (Cache::new(), Cache::new());
    let mut l = lab(&main, &format!("backup remote 127.0.0.1 port {}; retry keep 1;", backup.port));
    for _ in 0..2 {
        for (i, cache) in [&main, &backup].into_iter().enumerate() {
            let start = l.core.now();
            let mut p = cache.accept_query(&mut l, 2);
            let waited = l.core.now() - start;
            assert!(
                waited < Btime::millis(if i == 0 { 1500 } else { 500 }),
                "server {i} asked after {waited}"
            );
            p.send(&error(2, 2, ""));
            p.expect_close(&mut l);
        }
    }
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

/// Records in the table, when old ones are gone
fn records(l: &mut Lab) -> BTreeSet<String> {
    l.settle();
    l.routes("r4").iter().map(|r| r.trim_end_matches(" [r]").to_owned()).collect()
}

/// Whatever a cache does, the table has one of its complete versions, or nothing after the end of
/// its session.
#[test]
fn random_cache() {
    let pick = |n: u64| bird_core::sys::random::random_upto(n - 1);
    let any_set = || -> BTreeSet<String> {
        let net = |i| format!("10.{}.0.0/{}-24 AS{}", i % 3, 16 + i % 5, i % 2);
        (0..12).filter(|_| pick(2) == 0).map(net).collect()
    };
    let end = |session, serial: u32| {
        let numbers = [serial, 3600, 5, 7200];
        pdu(1, 7, session, &numbers.iter().flat_map(|i| i.to_be_bytes()).collect::<Vec<_>>())
    };
    for _ in 0..3 {
        let cache = Cache::new();
        let mut l = lab(&cache, "retry keep 5; max version 1;");
        let mut p = cache.accept(&mut l);
        let (mut session, mut serial, mut own) = (1, 1u32, BTreeSet::<String>::new());
        let mut is_over = false;
        let mut history = vec![];
        for _ in 0..50 {
            let query = p.recv(&mut l);
            let is_serial = query[1] == 1;
            let expected =
                if is_serial { pdu(1, 1, session, &serial.to_be_bytes()) } else { pdu(1, 2, 0, &[]) };
            assert_eq!(query, expected, "{history:#?}");
            let (new, kind) = (any_set(), pick(10));
            history.push(format!("serial query {is_serial}, answer {kind}, {own:?} -> {new:?}"));
            let mut answer = |session, list: Vec<String>, end: Vec<u8>| {
                let list: Vec<u8> = list.iter().flat_map(|r| roa(1, r)).collect();
                p.send(&[pdu(1, 3, session, &[]), list, end].concat());
            };
            let all = || new.iter().cloned().collect::<Vec<_>>();
            // Does the answer end the connection, and the use of old data?
            let (is_closed, is_flushed) = match (kind, is_serial) {
                (0, _) => {
                    answer(session, all(), vec![]);
                    wait_for_reader(&mut l, &mut p);
                    (true, is_over)
                }
                (1, _) => {
                    p.send(&error(1, 1, ""));
                    (true, is_over)
                }
                (2, _) => {
                    answer(session, all(), end(session + 1, 1));
                    (true, true)
                }
                (3, true) => {
                    answer(session + 1, vec![], vec![]);
                    (true, true)
                }
                (4, true) => {
                    p.send(&error(1, 0, ""));
                    (true, true)
                }
                (5, true) => {
                    p.send(&cache_reset(1));
                    continue;
                }
                (6, true) => {
                    let known = own.iter().next().filter(|_| pick(2) == 0).cloned();
                    let wrong = known.unwrap_or("-11.0.0.0/8-8 AS1".into());
                    let list = new.difference(&own).cloned().chain([wrong]).collect();
                    answer(session, list, end(session, serial + 1));
                    (true, is_over)
                }
                (_, true) => {
                    let gone = own.difference(&new).map(|r| format!("-{r}"));
                    let list = gone.chain(new.difference(&own).cloned()).collect();
                    serial += 1;
                    answer(session, list, end(session, serial));
                    (false, false)
                }
                (_, false) => {
                    (session, serial) = (1 + pick(1000) as u16, pick(1 << 20) as u32);
                    answer(session, all(), end(session, serial));
                    (false, false)
                }
            };
            if is_closed {
                if kind > 0 {
                    p.skip_greeting(&mut l);
                }
                drop(p);
                l.wait(Btime::millis(3));
                if is_flushed {
                    own.clear();
                }
                is_over = false;
                assert_eq!(records(&mut l), own, "{history:#?}");
                p = cache.try_accept().unwrap_or_else(|| {
                    Lab::skip_time(Btime::secs(5));
                    cache.accept(&mut l)
                });
                continue;
            }
            wait_serial(&mut l, &serial.to_string());
            (own, is_over) = (new, false);
            assert_eq!(records(&mut l), own, "{history:#?}");
            match pick(4) {
                0 => _ = l.command("reload in r"),
                1 => {
                    p.send(&pdu(1, 0, session + 1, &[0; 4]));
                    is_over = true;
                }
                _ => p.send(&pdu(1, 0, session, &(serial + 1).to_be_bytes())),
            }
        }
    }
}
