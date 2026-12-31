//! Sessions with a monitoring station.

mod common;

use bird_core::bgpwatch::{BgpDownReason, BgpEvent, BgpSession, TOPIC_BGP};
use bird_core::prelude::*;
use common::*;
use std::cell::RefCell;

const INIT: &str = "init 1=Not defined 2=Not defined";
const R1: &str = "route 10.1.0.0/16 blackhole;";
const R2: &str = "route 10.2.0.0/16 blackhole;";

/// Configuration in which `b` announces static routes to `a`.
fn standard(bmp_opts: &str, channel_a: &str, list: &str) -> String {
    pair("", channel_a, "", "") + &bmp(&format!("monitoring protocols \"a\"; {bmp_opts}")) + &routes(list)
}

/// The same with a way to next hops, so that routes are used.
fn resolved(bmp_opts: &str, channel_a: &str, list: &str) -> String {
    let igp = "ipv4 table ti; protocol static st { ipv4 { table ti; }; route 192.0.2.0/24 blackhole; }";
    format!("{igp} {}", standard(bmp_opts, &format!("igp table ti; {channel_a}"), list))
}

#[test]
fn received_routes() {
    let mut d = Daemon::new();
    let opts = "system name \"r1\"; system description \"test\"; monitoring rib in pre_policy; monitoring rib in post_policy;";
    let filter = "import table; import filter { if net = 10.2.0.0/16 then reject; bgp_med = 7; accept; };";
    let config = |list: &str| standard(opts, filter, list);
    // The station gets routes which are there already.
    d.configure(&config(&format!("{R1} {R2}")));
    d.lab.cli("disable m");
    d.lab.run_until("routes", |core| core.tables.iter().any(|(_, t)| t.name == "ta" && !t.fib.is_empty()));
    d.lab.cli("enable m");
    let mut c = d.accept();
    assert_eq!(c.next(&mut d.lab), "init 1=test 2=r1");
    assert_eq!(c.next(&mut d.lab), "up 127.0.0.2 2: 127.0.0.1 1 2");
    let mut list = [c.until(&mut d.lab, "eor"), c.until(&mut d.lab, "eor")].concat();
    list.sort();
    let path = "origin=0 path=2 nh=192.0.2.2 pref=100";
    let want = [
        format!("route 127.0.0.2 2 : +10.1.0.0/16 {path}"),
        format!("route 127.0.0.2 2 : +10.2.0.0/16 {path}"),
        "route 127.0.0.2 2 : eor 1/1".into(),
        format!("route 127.0.0.2 2 post: +10.1.0.0/16 {}", path.replace(" pref", " med=7 pref")),
        "route 127.0.0.2 2 post: eor 1/1".into(),
    ];
    assert_eq!(list, want);

    // Changes
    d.configure(&config(R2));
    let mut list = [c.next(&mut d.lab), c.next(&mut d.lab)];
    list.sort();
    assert_eq!(list, ["route 127.0.0.2 2 : -10.1.0.0/16", "route 127.0.0.2 2 post: -10.1.0.0/16"]);
    c.expect_silence(&mut d.lab);

    d.lab.cli("disable b");
    assert_eq!(c.next(&mut d.lab), "down 127.0.0.2 2: 3 6.2");
    // Its routes are gone with it.
    c.expect_silence(&mut d.lab);
    d.lab.cli("enable b");
    assert_eq!(c.next(&mut d.lab), "up 127.0.0.2 2: 127.0.0.1 1 2");
    let list = [c.next(&mut d.lab), c.next(&mut d.lab)];
    assert_eq!(list, ["route 127.0.0.2 2 : eor 1/1", "route 127.0.0.2 2 post: eor 1/1"]);
    assert_eq!(c.next(&mut d.lab), format!("route 127.0.0.2 2 : +10.2.0.0/16 {path}"));
    d.lab.cli("disable a");
    assert_eq!(c.next(&mut d.lab), "down 127.0.0.2 2: 1 6.2");
    d.lab.cli("disable m");
    assert_eq!(c.next(&mut d.lab), "term 1=0000");
    c.expect_end(&mut d.lab);
    assert_eq!(d.lab.state("m"), "down");
}

#[test]
fn exported_routes() {
    let mut d = Daemon::new();
    let filter = "export table; export filter { if net = 10.2.0.0/16 then reject; bgp_community.add((1,1)); accept; };";
    let opts = "monitoring protocols \"b\"; monitoring rib out pre_policy; monitoring rib out post_policy;";
    let config = |list: &str| pair("", "", "", filter) + &bmp(opts) + &routes(list);
    d.configure(&config(&format!("{R1} {R2}")));
    let mut c = d.accept();
    assert_eq!(c.next(&mut d.lab), INIT);
    assert_eq!(c.next(&mut d.lab), "up 127.0.0.1 1: 127.0.0.2 2 1");
    // The export table is filled after the first one, so its feed may be empty.
    let mut list = c.until(&mut d.lab, "out-post: +");
    while list.iter().filter(|m| m.contains("eor")).count() < 2 {
        list.push(c.next(&mut d.lab));
    }
    list.sort();
    // A change during the feed is reported twice.
    list.dedup();
    let want = [
        "route 127.0.0.1 1 out-: +10.1.0.0/16 origin=0 path= nh=0.0.0.0",
        "route 127.0.0.1 1 out-: +10.2.0.0/16 origin=0 path= nh=0.0.0.0",
        "route 127.0.0.1 1 out-: eor 1/1",
        "route 127.0.0.1 1 out-post: +10.1.0.0/16 origin=0 path=2 nh=192.0.2.2 8=00010001",
        "route 127.0.0.1 1 out-post: eor 1/1",
    ];
    assert_eq!(list, want);

    d.configure(&config(R2));
    let mut list = [c.next(&mut d.lab), c.next(&mut d.lab)];
    list.sort();
    assert_eq!(list, ["route 127.0.0.1 1 out-: -10.1.0.0/16", "route 127.0.0.1 1 out-post: -10.1.0.0/16"]);
    // Routes received from the neighbor are not for it.
    let text = "protocol static x { ipv4 { table ta; }; route 10.9.0.0/16 blackhole; }";
    d.configure(&(config(R2) + text));
    d.lab.run_until("route", |core| {
        core.tables.iter().any(|(_, t)| t.name == "tb" && t.fib.iter().count() == 2)
    });
    c.expect_silence(&mut d.lab);
}

/// The form sent to a neighbor which does not know AS numbers of 4 octets.
#[test]
fn short_as_numbers() {
    let mut d = Daemon::new();
    let opts = "monitoring protocols \"b\"; monitoring rib out post_policy;";
    let filter = "export table; export filter { bgp_path.prepend(70000); accept; };";
    d.configure(&(pair("enable as4 off;", "", "", filter) + &bmp(opts) + &routes(R1)));
    let mut c = d.accept();
    let want = "route 127.0.0.1 1 2out-post: +10.1.0.0/16 origin=0 path=2,23456 nh=192.0.2.2";
    let route = c.until(&mut d.lab, "+10.1").pop().unwrap();
    // AS4_PATH
    assert_eq!(route, format!("{want} 17=02020000000200011170"));
}

#[test]
fn best_routes() {
    let mut d = Daemon::new();
    let both = "ipv6 table other;
        protocol bgp x { local 127.0.0.1 port PORTA as 70000; neighbor 127.0.0.9 as 9; multihop; strict bind; passive;
            ipv4 { import all; export none; }; ipv6 { import all; export none; }; }
        protocol static s6 { ipv6; route 2001:db8::/32 blackhole; route 2001:db8:1::/48 blackhole; }";
    let opts = "monitoring rib local;";
    let statics = "protocol static s4 { ipv4; route 10.1.0.0/16 blackhole; }";
    d.configure(&(bmp(opts) + both + statics));
    let mut c = d.accept();
    assert_eq!(c.next(&mut d.lab), INIT);
    // Capabilities: IPv4, IPv6, AS number 70000
    let open = "04 5ba0 0000 01020304 14 0212 010400010001 010400020001 410400011170".replace(' ', "");
    assert_eq!(c.next(&mut d.lab), format!("up loc-rib 70000 1020304: {open} 3=global"));
    let mut list = c.until(&mut d.lab, "eor");
    list.extend(c.until(&mut d.lab, "eor"));
    list.sort();
    let want = [
        "+10.1.0.0/16 origin=0 path= nh=0.0.0.0",
        "+2001:db8:1::/48 nh=:: origin=0 path=",
        "+2001:db8::/32 nh=:: origin=0 path=",
        "eor 1/1",
        "eor 2/1",
    ];
    assert_eq!(list, want.map(|w| format!("route loc-rib 70000 1020304 : {w}")));

    // A better route is an update, not a new one.
    let better = "protocol static s5 { ipv4 { preference 300; import filter { bgp_med = 5; accept; }; }; route 10.1.0.0/16 blackhole; }";
    d.configure(&(bmp(opts) + both + statics + better));
    let head = "route loc-rib 70000 1020304 :";
    assert_eq!(c.next(&mut d.lab), format!("{head} +10.1.0.0/16 origin=0 path= nh=0.0.0.0 med=5"));
    c.expect_silence(&mut d.lab);

    // Another table is another instance.
    let other = both.replace("ipv6 { import all;", "ipv6 { table other; import all;");
    d.configure(&(bmp(opts) + &other + statics + better));
    assert_eq!(c.next(&mut d.lab), "down loc-rib 70000 1020304: 6 3=global");
    let list = c.until(&mut d.lab, "eor 2/1");
    let ups: Vec<_> = list.iter().filter(|m| m.starts_with("up")).collect();
    assert!(ups[0].ends_with("3=global") && ups[1].ends_with("3=other"), "{ups:?}");
    assert!(ups[1].starts_with("up loc-rib 70000 1020304 other:"), "{ups:?}");
    assert_eq!(ups.len(), 2);
}

#[test]
fn station_comes_and_goes() {
    let mut d = Daemon::new();
    d.configure(&standard("monitoring rib in post_policy; connect retry time 1;", "", R1));
    let mut c = d.accept();
    let list = c.until(&mut d.lab, "+10.1");
    assert_eq!(list[..2], [INIT, "up 127.0.0.2 2: 127.0.0.1 1 2"]);
    // Whatever it says, it does not matter.
    c.send(&[7; 10_000]);
    c.expect_silence(&mut d.lab);
    assert!(d.lab.cli("show protocols m").contains("Established"));
    let s = d.lab.cli("show protocols all m");
    for line in [
        "Station address:    127.0.0.1",
        "Pending TX:               0  B (limit 1024.0 MB)",
        "Monitored peers:    1",
    ] {
        assert!(s.contains(line), "{line} in {s}");
    }

    drop(c);
    d.lab.run_until("loss", |core| core.protos[core.find_proto("m").unwrap()].state == PState::Start);
    assert_eq!(d.lab.proto("m").channels.len(), 0);
    let mut c = d.accept();
    let list = c.until(&mut d.lab, "eor");
    let r1 = "route 127.0.0.2 2 post: +10.1.0.0/16 origin=0 path=2 nh=192.0.2.2 pref=100";
    assert_eq!(list[1..], ["up 127.0.0.2 2: 127.0.0.1 1 2", r1, "route 127.0.0.2 2 post: eor 1/1"]);
}

#[test]
fn unreachable_station() {
    let mut d = Daemon::new();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let config =
        format!("protocol bmp m {{ station address port {port} ip 127.0.0.1; connect retry time 1; }}");
    d.configure(&config);
    let refused = |core: &Core| {
        let inst = core.protos[core.find_proto("m").unwrap()].inst.as_ref();
        inst.is_some_and(|i| i.get_status(core) == "Idle          Error: Connection refused")
    };
    d.lab.run_until("error", refused);
    let s = d.lab.cli("show protocols all m");
    assert!(s.contains("Last error:         Connection refused") && !s.contains("Monitored"), "{s}");
    d.lab.cli("disable m");
    d.lab.settle();
    assert_eq!(d.lab.state("m"), "down");
}

/// The first session of a protocol, caught on the message bus.
fn catch_session(d: &mut Daemon, name: &str) -> Rc<BgpSession> {
    let found = Rc::new(RefCell::new(None));
    let (sink, name, pid) = (found.clone(), name.to_string(), d.lab.proto("s").id);
    d.lab.run(|core| {
        let hook = move |_: &mut Core, m: &dyn std::any::Any| {
            if let Some(BgpEvent::Up(s)) = m.downcast_ref() {
                if *s.name == *name {
                    *sink.borrow_mut() = Some(s.clone());
                }
            }
        };
        core.bus_subscribe(pid, TOPIC_BGP, Rc::new(hook));
    });
    d.lab.settle();
    let session = found.borrow_mut().take();
    session.expect("no session")
}

#[test]
fn routes_kept_by_graceful_restart() {
    let mut d = Daemon::new();
    let config = standard("monitoring rib in post_policy;", "", &format!("{R1} {R2}"));
    // Another peer with the same table, so that it stays monitored.
    let config = config.replace("protocols \"a\"", "protocols \"*\"").replace("{ table ta", "{ table tb");
    d.configure(&config);
    d.wait_up("a");
    let mut c = d.accept();
    let mut seen = vec![];
    while seen.iter().filter(|m: &&String| m.contains("eor")).count() < 2
        || seen.iter().filter(|m| m.contains("+10.")).count() < 2
    {
        seen.push(c.next(&mut d.lab));
    }
    let session = catch_session(&mut d, "a");
    // It returns before its routes were removed.
    let (lost, pid) = (BgpDownReason::Lost, session.proto);
    d.lab.run(|core| {
        core.bgp_session_down(pid, lost);
        core.bgp_session_up(BgpSession { is_new: true, ..(*session).clone() });
    });
    assert_eq!(c.until(&mut d.lab, "down").last().unwrap(), "down 127.0.0.2 2: 4");
    assert_eq!(c.next(&mut d.lab), "up 127.0.0.2 2: 127.0.0.1 1 2");
    let mut list = c.until(&mut d.lab, "eor");
    list.sort();
    assert_eq!(list.len(), 3, "{list:?}");
    assert!(list[0].contains("+10.1.0.0/16") && list[1].contains("+10.2.0.0/16"));
    c.expect_silence(&mut d.lab);
}

/// A session may be over before its beginning is told, for example when the neighbor sends
/// KEEPALIVE and NOTIFICATION together. Its import table does not exist any more then.
#[test]
fn event_of_an_ended_session() {
    let mut d = Daemon::new();
    let opts = "monitoring protocols \"a\"; monitoring rib in pre_policy;";
    d.configure(&(pair("", "import table;", "", "") + &bmp(opts) + &routes(R1)));
    d.wait_up("a");
    let mut c = d.accept();
    c.until(&mut d.lab, "eor");
    let session = catch_session(&mut d, "a");
    d.lab.cli("disable a");
    c.until(&mut d.lab, "down");
    d.lab.settle();
    d.lab.run(|core| {
        core.bgp_session_up((*session).clone());
        core.bgp_session_down(session.proto, BgpDownReason::Lost);
    });
    assert_eq!(c.next(&mut d.lab), "up 127.0.0.2 2: 127.0.0.1 1 2");
    assert_eq!(c.next(&mut d.lab), "down 127.0.0.2 2: 4");
    c.expect_silence(&mut d.lab);
}

#[test]
fn peers_in_vrf() {
    let mut d = Daemon::new();
    let opts = "monitoring rib in post_policy; route distinguisher 65000:7 vrf \"blue\";";
    d.configure(&standard(opts, "", ""));
    d.wait_up("a");
    let mut c = d.accept();
    c.until(&mut d.lab, "eor");
    let session = catch_session(&mut d, "a");
    let pid = session.proto;
    let mut again = |vrf: &str| {
        let vrf = Some(vrf.into());
        d.lab.run(|core| {
            core.bgp_session_down(pid, BgpDownReason::Closed(24));
            core.bgp_session_up(BgpSession { is_new: true, vrf, ..(*session).clone() });
        });
        let list = c.until(&mut d.lab, "eor");
        list[..2].to_vec()
    };
    assert_eq!(again("blue"), ["down 127.0.0.2 2: 2 24", "up type1 fde800000007 127.0.0.2 2: 127.0.0.1 1 2"]);
    let red = again("red");
    assert_eq!(red[0], "down type1 fde800000007 127.0.0.2 2: 2 24");
    let id = red[1].strip_prefix("up type2 ").unwrap().split_once(' ').unwrap().0;
    assert!(id.len() <= 12 && id != "0");
}

#[test]
fn selection_of_peers() {
    let mut d = Daemon::new();
    let config = |protocols: &str| {
        let opts = format!(
            "monitoring protocols \"{protocols}\"; monitoring rib in pre_policy; connect retry time 1;"
        );
        pair("", "import table;", "", "") + &bmp(&opts) + &routes(R1)
    };
    d.configure(&config("a"));
    d.wait_up("a");
    d.wait_up("b");
    let mut c = d.accept();
    let mut list = c.until(&mut d.lab, "eor");
    while !list.iter().any(|m| m.contains("+10.1")) {
        list.push(c.next(&mut d.lab));
    }
    assert!(list.iter().all(|m| !m.contains("127.0.0.1 1:")), "{list:?}");
    d.configure(&config("b"));
    assert_eq!(c.next(&mut d.lab), "down 127.0.0.2 2: 5");
    assert_eq!(c.next(&mut d.lab), "up 127.0.0.1 1: 127.0.0.2 2 1");
    c.expect_silence(&mut d.lab);
    // This one has no import table. It is reported once.
    let count = |d: &mut Daemon| d.lab.log().iter().filter(|m| m.contains("import table")).count();
    let log = d.lab.log();
    let want = "m: Routes of b.ipv4 cannot be monitored in pre_policy without the option import table";
    assert_eq!(log.iter().filter(|m| *m == want).count(), 1, "{log:#?}");
    drop(c);
    let mut c = d.accept();
    c.until(&mut d.lab, "up");
    d.lab.settle();
    assert_eq!(count(&mut d), 0);
}

#[test]
fn statistics() {
    let mut d = Daemon::new();
    let filter = "import keep filtered; import where net != 10.2.0.0/16; import damping;";
    let opts = "monitoring rib in post_policy; monitoring rib out pre_policy; monitoring rib local;";
    let list = format!("{R1} {R2}");
    let config = |interval: u32| resolved(&format!("{opts} statistics interval {interval};"), filter, &list);
    d.configure(&config(0));
    let mut c = d.accept();
    c.until(&mut d.lab, "route 127.0.0.2 2 post: +10.1");
    d.lab.run_until("best route", |core| {
        core.channels
            .iter()
            .any(|(_, c)| c.name == "ipv4" && c.stats.pref_routes == 1 && c.stats.filt_routes == 1)
    });
    d.configure(&config(1));
    let list = c.until(&mut d.lab, "stats 127");
    let stats =
        "0=1 1=0 2=0 7=2 18=2 8=1 9:1/1=2 19:1/1=2 10:1/1=1 14=0 16:1/1=0 15=0 20=1 17:1/1=0 21:1/1=1 22:1/1=1 26:1/1=0";
    assert_eq!(list.last().unwrap(), &format!("stats 127.0.0.2 2: {stats}"));
    let list = [c.next(&mut d.lab), c.next(&mut d.lab)];
    assert!(list.contains(&"stats loc-rib 1 1020304 other: 8=1 10:1/1=1".into()), "{list:?}");
    assert!(list.contains(&"stats loc-rib 2 1020304 other: 8=2 10:1/1=2".into()), "{list:?}");
    // They come repeatedly until the interval is changed.
    c.until(&mut d.lab, "stats 127");
    d.configure(&config(0));
    d.lab.settle();
    while c.stream.peek(&mut [0]).is_ok() {
        c.read();
    }
    d.lab.wait(Btime::millis(1200));
    assert!(c.stream.peek(&mut [0]).is_err(), "still reported");
}

/// Refused routes are counted when they are kept only in the import table.
#[test]
fn statistics_of_import_table() {
    let mut d = Daemon::new();
    let opts = "monitoring rib in pre_policy; statistics interval 1;";
    let filter = "import table; import where net != 10.2.0.0/16;";
    d.configure(&resolved(opts, filter, &format!("{R1} {R2}")));
    let mut c = d.accept();
    c.until(&mut d.lab, "route 127.0.0.2 2 : +10.2");
    let list = c.until(&mut d.lab, "stats 127");
    let stats = "0=1 1=0 2=0 7=2 18=2 8=1 9:1/1=2 19:1/1=2 10:1/1=1 15=0 20=1 17:1/1=0 21:1/1=1 22:1/1=1";
    assert_eq!(list.last().unwrap(), &format!("stats 127.0.0.2 2: {stats}"));
}

#[test]
fn mirroring() {
    let mut d = Daemon::new();
    d.configure(&standard("route mirroring; statistics interval 60;", "", R1));
    let mut c = d.accept();
    let list = c.until(&mut d.lab, "mirror 127.0.0.2 2: 2");
    assert_eq!(list[..2], [INIT, "up 127.0.0.2 2: 127.0.0.1 1 2"]);
    d.lab.cli("disable b");
    let list = c.until(&mut d.lab, "down");
    assert_eq!(list[list.len() - 2], "mirror 127.0.0.2 2: 3 21", "{list:?}");
}

#[test]
fn path_identifiers() {
    let mut d = Daemon::new();
    let add_path = "add paths;";
    let opts = "monitoring protocols \"*\"; monitoring rib in post_policy; monitoring rib out post_policy;";
    let second = "protocol static s2 { ipv4 { table tb; preference 50; }; route 10.1.0.0/16 blackhole; }";
    let text =
        pair("", add_path, "", &format!("{add_path} export table;")) + &bmp(opts) + &routes(R1) + second;
    d.configure(&text);
    let mut c = d.accept();
    c.add_path = true;
    let mut routes = vec![];
    let count = |routes: &Vec<String>, view: &str| routes.iter().filter(|m| m.contains(view)).count();
    while count(&routes, "2 post:") < 2 || count(&routes, "out-post:") < 2 {
        let m = c.next(&mut d.lab);
        if m.contains('+') && !routes.contains(&m) {
            routes.push(m);
        }
    }
    let ids = |view: &str| {
        let part = |m: &String| m.split_once('#').unwrap().1.split_once(' ').unwrap().0.to_string();
        let mut ids: Vec<_> = routes.iter().filter(|m| m.contains(view)).map(part).collect();
        ids.sort();
        ids
    };
    assert_eq!(ids("2 post:"), ids("out-post:"));
    assert_ne!(ids("2 post:")[0], ids("2 post:")[1]);
}

/// Many routes for a view which needs no session.
fn many_routes(count: u32, opts: &str) -> String {
    let list: String = (0..count)
        .map(|i| format!("route 10.{}.{}.{}/32 blackhole;\n", i >> 16, i >> 8 & 255, i & 255))
        .collect();
    let bgp = "protocol bgp x { local 127.0.0.1 port PORTA as 1; neighbor 127.0.0.9 as 9; multihop; strict bind; passive; ipv4 { import all; export none; }; }";
    format!("{} {bgp} protocol static s {{ ipv4; {list} }}", bmp(&format!("monitoring rib local; {opts}")))
}

#[test]
fn feed_waits_for_a_slow_station() {
    const COUNT: u32 = 100_000;
    let mut d = Daemon::new();
    d.configure(&many_routes(COUNT, "tx buffer limit 1;"));
    let mut c = d.accept();
    // Nothing is read until buffers are full.
    let pending = |core: &Core| {
        let ch = core.channels.iter().find(|(_, c)| c.name == "monitor").map(|(_, c)| c.stats.exp_routes);
        ch.unwrap_or(0)
    };
    d.lab.run_until("first routes", |core| pending(core) > 10_000);
    let mut last = 0;
    loop {
        d.lab.wait(Btime::millis(100));
        let n = pending(&d.lab.core);
        if n == last {
            break;
        }
        last = n;
    }
    assert!(last < COUNT, "the station should have been too slow");
    let list = c.until(&mut d.lab, "eor");
    assert_eq!(list.len() as u32, COUNT + 3);
    assert!(d.lab.log().iter().all(|m| !m.contains("stalled")));
}

#[test]
fn stalled_station() {
    const COUNT: u32 = 100_000;
    let mut d = Daemon::new();
    let opts = "tx buffer limit 1; connect retry time 1;";
    d.configure(&many_routes(0, opts));
    let mut c = d.accept();
    c.until(&mut d.lab, "eor");
    // Changes of the table cannot wait.
    d.configure(&many_routes(COUNT, opts));
    d.lab.run_until("end", |core| core.protos[core.find_proto("m").unwrap()].state == PState::Start);
    assert!(d.lab.log().contains(&"m: Connection stalled".into()));
    // Complete messages came, but for the last one, which was cut by the system.
    let mut count = 0;
    while c.read() {
        while let Some(end) = c.whole() {
            count += 1;
            c.skip(end);
        }
    }
    assert!(count > 100 && count < COUNT, "{count}");
    // The next attempt has a feed which waits.
    let mut c = d.accept();
    let list = c.until(&mut d.lab, "eor");
    assert_eq!(list.len() as u32, COUNT + 3);
}

#[test]
fn closing_of_a_blocked_session() {
    let mut d = Daemon::new();
    d.configure(&many_routes(100_000, ""));
    let c = d.accept();
    let sent =
        |core: &Core| core.channels.iter().any(|(_, c)| c.name == "monitor" && c.stats.exp_routes > 80_000);
    d.lab.run_until("routes", sent);
    d.lab.cli("disable m");
    assert_eq!(d.lab.state("m"), "stop");
    assert!(d.lab.cli("show protocols m").contains("Closing"));
    let start = std::time::Instant::now();
    d.lab.run_until("end", |core| core.protos[core.find_proto("m").unwrap()].state == PState::Down);
    assert!(start.elapsed().as_secs() < 6);
    drop(c);

    // The station resets the connection just before.
    d.lab.cli("enable m");
    let c = d.accept();
    d.lab.run_until("routes", sent);
    drop(c);
    d.lab.cli("disable m");
    d.lab.run_until("end", |core| core.protos[core.find_proto("m").unwrap()].state == PState::Down);
}

#[test]
fn reconfiguration() {
    let mut d = Daemon::new();
    let config = |opts: &str| standard(&format!("monitoring rib in post_policy; {opts}"), "", R1);
    d.configure(&config(""));
    let mut c = d.accept();
    c.until(&mut d.lab, "+10.1");
    d.configure(&config("tx buffer limit 5; connect retry time 3; statistics interval 100;"));
    c.expect_silence(&mut d.lab);
    assert!(d.lab.cli("show protocols all m").contains("(limit 5120.0 kB)"));
    // Anything else starts it again.
    d.configure(&config("system name \"other\";"));
    assert_eq!(c.next(&mut d.lab), "term 1=0000");
    c.expect_end(&mut d.lab);
    let mut c = d.accept();
    assert_eq!(c.next(&mut d.lab), "init 1=Not defined 2=other");
}

#[test]
fn station_by_name() {
    let mut d = Daemon::new();
    d.configure("protocol bmp m { station address \"localhost\" port STATION; local address 127.0.0.1; }");
    let mut c = d.accept();
    assert_eq!(c.next(&mut d.lab), INIT);
    d.configure("protocol bmp m { station address \"name.invalid\" port STATION; }");
    d.lab.run_until("error", |core| {
        let inst = core.protos[core.find_proto("m").unwrap()].inst.as_ref();
        inst.is_some_and(|i| i.get_status(core).starts_with("Idle          Error: Cannot resolve hostname"))
    });
}

#[test]
fn templates() {
    let mut d = Daemon::new();
    d.configure(
        "template bmp t { station address port STATION; system name \"x\"; monitoring rib in pre_policy; }
        protocol bmp m from t { station address ip 127.0.0.1; }",
    );
    let mut c = d.accept();
    assert_eq!(c.next(&mut d.lab), "init 1=Not defined 2=x");
}
