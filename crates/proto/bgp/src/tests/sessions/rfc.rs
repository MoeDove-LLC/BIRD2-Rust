use super::*;

/// Value of a capability in the body of OPEN. The code must not be found elsewhere before it.
fn capability(open: &[u8], code: u8) -> Option<Vec<u8>> {
    // Optional parameters, one with all capabilities
    let mut caps = open.get(12..)?;
    while let [c, len, rest @ ..] = caps {
        let (value, rest) = rest.split_at(*len as usize);
        if *c == code {
            return Some(value.to_vec());
        }
        caps = rest;
    }
    None
}
/// Flags of IPv4 in capabilities for the regular and the long-lived restart.
fn forwarding(open: &[u8]) -> (u8, u8) {
    (capability(open, 64).unwrap()[5], capability(open, 71).unwrap()[3])
}

/// Neither reconnecting to the same address nor replacing the protocol
/// is evidence that a family's entire forwarding state was preserved.
#[test]
fn forwarding_flag_after_a_session() {
    let opts = "graceful restart; long lived graceful restart;";
    let mut net = Net::passive(opts, "");
    let connect = |net: &mut Net| {
        let mut p = net.connect();
        let open = p.handshake(&mut net.lab, &open_with(GR));
        net.wait_state("up");
        assert_eq!(capability(&open, 64).unwrap()[0] & 0x80, 0);
        assert_eq!(forwarding(&open), (0, 0));
        p
    };
    drop(connect(&mut net));
    net.wait_state("start");
    let p = connect(&mut net);
    net.configure(&passive(&format!("{opts} hold time 100;"), ""));
    net.wait_state("start");
    net.lab.settle();
    drop(p);
    connect(&mut net);
}

/// Before the first connection the channel is still down, but it holds a
/// recovery lock. Restarting the same instance must preserve its participation.
#[test]
fn recovery_before_the_first_connection() {
    let down = "protocol bgp b2 {
        local as 65001; neighbor 192.0.2.2 as 65002;
        direct; passive; graceful restart; ipv4 { import all; export none; };
    }";
    let mut net = Net { lab: Lab::new(&[&BGP]), port: free_port(), listener: listen() };
    net.lab.core.params.graceful_recovery = true;
    let sibling = down.replace("b2", "b3").replace("192.0.2.2", "192.0.2.3");
    let config = format!(
        "graceful restart wait 100; {} {down} {sibling}",
        passive("graceful restart; long lived graceful restart;", "")
    );
    net.configure(&config);
    let waits = |net: &mut Net, n| net.lab.cli("show status").contains(&format!("Waiting for {n} channels"));
    assert!(waits(&mut net, 3));
    net.lab.cli("restart b3");
    net.lab.command("disable b3");
    assert!(waits(&mut net, 2));
    net.lab.command("restart b1");
    assert!(waits(&mut net, 2));
    net.configure(&config.replace("direct;", "disabled; direct;"));
    assert!(waits(&mut net, 1));
    let mut peer = net.connect();
    let open = peer.handshake(&mut net.lab, &open_with(GR));
    assert_ne!(capability(&open, 64).unwrap()[0] & 0x80, 0);
    assert_eq!(forwarding(&open), (0, 0));
    net.wait_state("up");
    assert!(waits(&mut net, 1));
    // Even a channel that has received routes still owes its End-of-RIB.
    peer.announce();
    net.wait_route(true);
    net.lab.command("restart b1");
    drop(peer);
    net.wait_state("start");
    net.lab.settle();
    assert!(waits(&mut net, 1));
    let mut peer = net.establish(&open_with(GR));
    peer.end_of_rib();
    assert_eq!(peer.expect(&mut net.lab, UPDATE), [0; 4]);
    assert!(!net.lab.cli("show status").contains("recovery in progress"));
}

/// A family not negotiated before a disable can participate after enable.
#[test]
fn recovery_after_a_change_of_families() {
    let mut net = Net { lab: Lab::new(&[&BGP]), port: free_port(), listener: listen() };
    net.lab.core.params.graceful_recovery = true;
    let config =
        passive("graceful restart;", "").replace("ipv4 {", "ipv6 { import all; export none; }; ipv4 {");
    net.configure(&config);
    let peer = net.establish(&open_with(GR));
    assert!(net.lab.cli("show status").contains("Waiting for 1 channels"));
    net.lab.command("disable b1");
    drop(peer);
    net.wait_state("down");
    net.lab.settle();
    assert!(!net.lab.cli("show status").contains("recovery in progress"));
    net.lab.command("enable b1");
    let mut peer = net.establish(&open_with("0104 0002 0001 400a 0078 0001 01 80 0002 01 80"));
    let mut marks = [peer.expect(&mut net.lab, UPDATE), peer.expect(&mut net.lab, UPDATE)];
    marks.sort();
    assert_eq!(marks, [vec![0; 4], hex("0000 0006 800f03 0002 01")]);
}

/// RFC 4724 4.1: after a restart, routes are announced when those of all neighbors are known,
/// followed by End-of-RIB.
#[test]
fn spawned_instances_wait_for_the_recovery() {
    let mut net = Net { lab: Lab::new(&[&BGP]), port: free_port(), listener: listen() };
    net.lab.core.params.graceful_recovery = true;
    let opts = "graceful restart; graceful restart time 40; debug { events };";
    net.configure(&format!("graceful restart wait 200; {}", RANGE.replace("OPTS", opts)));
    let status = |net: &mut Net| net.lab.cli("show status").contains("recovery in progress");
    let mut p = net.connect();
    let open = p.handshake(&mut net.lab, &open_with(GR));
    assert_eq!(capability(&open, 64).unwrap(), [0x80, 40, 0, 1, 1, 0]);
    net.wait_state("up");
    p.announce();
    net.wait_route(true);
    net.lab.wait(Btime::millis(100));
    assert!(status(&mut net) && net.show().contains("GR recovery:    pending waiting"), "{}", net.show());
    // Nobody else can expect that we have his routes after the restart time, but this one is
    // still sending its own.
    Lab::skip_time(Btime::secs(41));
    net.wait_log("Not waiting for other neighbors after the restart");
    net.lab.wait(Btime::millis(100));
    assert!(status(&mut net));
    p.end_of_rib();
    assert_eq!(p.expect(&mut net.lab, UPDATE), [0; 4]);
    net.wait_log("Graceful restart done");
    assert!(!status(&mut net));
    // Later ones do not wait, and we do not say that we have just restarted.
    drop(p);
    net.wait_state("start");
    let mut p = net.connect();
    let open = p.handshake(&mut net.lab, &open_with(GR));
    assert_eq!(capability(&open, 64).unwrap(), [0, 40, 0, 1, 1, 0]);
    assert_eq!(p.expect(&mut net.lab, UPDATE), [0; 4]);
}

/// The neighbor comes back and its session ends once more before it has announced its route
/// again. Is the route kept?
fn survives_two_restarts(opts: &str, caps: &str) -> bool {
    let (mut net, p) = restartable(opts, caps);
    drop(p);
    net.wait_state("start");
    let p = net.establish(&open_with(caps));
    assert!(is_stale(&net));
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    let is_kept = is_stale(&net);
    let mut p = net.establish(&open_with(caps));
    net.lab.settle();
    assert_eq!(is_stale(&net), is_kept);
    p.end_of_rib();
    net.wait_route(false);
    is_kept
}

#[test]
fn stale_routes_after_another_restart() {
    let n_flag = "4006 4078 0001 01 80";
    // RFC 4724 4.2: they must be deleted
    assert!(!survives_two_restarts("", GR));
    assert!(!survives_two_restarts("", n_flag));
    // RFC 8538 4.1: unless both have announced support of notifications
    assert!(survives_two_restarts("graceful restart notification;", n_flag));
    // RFC 9494 4.2: or the neighbor wants to have them kept for a longer time
    let aware = "long lived graceful restart aware;";
    let both = "4006 0078 0001 01 80 4707 0001 01 80 000100";
    assert!(survives_two_restarts(aware, both));
    // The time may be zero, by the neighbor or here.
    assert!(!survives_two_restarts(aware, "4006 0078 0001 01 80 4707 0001 01 80 000000"));
    assert!(!survives_two_restarts(&format!("{aware} max long lived stale time 0;"), both));
}

/// RFC 9494 4.2: the restart time is zero for families which are not in the capability for the
/// regular restart.
#[test]
fn only_long_lived_restart_is_announced() {
    let opts = "long lived graceful restart aware; min graceful restart time 100;";
    let caps = "4002 0078 4707 0001 01 80 000100";
    let (mut net, p) = restartable(opts, caps);
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    let s = net.show();
    assert!(s.contains("Neighbor GR:    Long-lived") && s.contains("LL stale timer:"), "{s}");
    assert!(!s.contains("Restart timer:"), "{s}");
    assert!(net.lab.cli("show route all").contains("BGP.community: (65535,6)"));
    // It is a session as others are, and the time is the one from the first restart.
    Lab::skip_time(Btime::secs(200));
    let p = net.establish(&open_with(caps));
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    net.wait_route(true);
    Lab::skip_time(Btime::secs(57));
    net.wait_log("Long-lived stale timeout");
    net.wait_route(false);
    assert_eq!(net.lab.state("b1"), "start");
    let mut p = net.establish(&open_with(caps));
    p.announce();
    net.wait_route(true);
}

/// RFC 9494 4.2: when the time ends before the neighbor has announced everything again, and
/// the session ends too, nothing is kept.
#[test]
fn long_lived_time_ends_during_the_transfer() {
    let opts = "long lived graceful restart aware;";
    let caps = llgr("80");
    let long = open_msg(65002, 1000, [2, 2, 2, 2], &format!("{CAPS} {caps}"));
    for is_complete in [false, true] {
        let (mut net, p) = restartable(&format!("{opts} hold time 1000; debug all;"), &caps);
        drop(p);
        net.wait_state("start");
        Lab::skip_time(Btime::secs(2));
        net.wait_log("Neighbor graceful restart timeout");
        let mut p = net.establish(&long);
        p.send(UPDATE, &update("", ATTRS, "10 0a03"));
        net.lab.run_until("another route", |core| {
            core.tables.iter().find(|(_, t)| t.name == "master4").unwrap().1.fib.iter().count() == 2
        });
        Lab::skip_time(Btime::secs(256));
        net.wait_log("Long-lived stale timeout");
        net.lab.settle();
        assert_eq!(net.lab.routes("master4").len(), 1);
        if is_complete {
            p.end_of_rib();
            net.wait_log("Got END-OF-RIB");
        }
        drop(p);
        net.wait_state("start");
        net.lab.settle();
        assert_eq!(net.lab.routes("master4").len(), usize::from(is_complete), "{:#?}", net.lab.log());
    }
}

/// RFC 9494 5: long-lived restarts are used only when that is configured, for all address
/// families of the session or for some of them.
#[test]
fn long_lived_restart_is_configured() {
    let announced = |opts: &str, channel: &str| {
        let mut net = Net::passive(opts, channel);
        let open = net.connect().handshake(&mut net.lab, &standard_open());
        capability(&open, 71)
    };
    let family = vec![0, 1, 1, 0, 0, 0x0e, 0x10];
    let (on, aware, off) = (
        "long lived graceful restart;",
        "long lived graceful restart aware;",
        "long lived graceful restart off;",
    );
    assert_eq!(announced("", ""), None);
    assert_eq!(announced("graceful restart;", ""), None);
    assert_eq!(announced(aware, ""), Some(vec![]));
    assert_eq!(announced(on, ""), Some(family.clone()));
    assert_eq!(announced("", aware), Some(vec![]));
    assert_eq!(announced("", on), Some(family.clone()));
    assert_eq!(announced(aware, on), Some(family));
    assert_eq!(announced(on, off), Some(vec![]));
    assert_eq!(announced(on, aware), Some(vec![]));
    // The session decides, and it needs the regular one.
    assert_eq!(announced(off, on), None);
    assert_eq!(announced("graceful restart off;", on), None);
}

#[test]
fn long_lived_restart_of_one_family() {
    let aware = "long lived graceful restart aware;";
    let off = "long lived graceful restart off;";
    let caps = "0104 0002 0001 400a 0001 0001 01 80 0002 01 80 470e 0001 01 80 000100 0002 01 80 000100";
    for (session, ipv6) in [("", ""), (aware, off)] {
        let two = passive("disabled;", aware)
            .replace("ipv4 {", &format!("ipv6 {{ import all; export none; {ipv6} }}; ipv4 {{"))
            .replace("b1", "b0");
        let mut net = Net::new(&format!("{two} protocol bgp b1 from b0 {{ disabled off; {session} }}"));
        let p = net.establish(&open_with(caps));
        drop(p);
        net.wait_state("start");
        Lab::skip_time(Btime::secs(2));
        net.wait_log("Neighbor graceful restart timeout");
        let s = net.show();
        let channels: Vec<_> = s.lines().filter(|l| l.contains("Neighbor GR:")).map(str::trim).collect();
        assert_eq!(channels, ["Neighbor GR:    None", "Neighbor GR:    Long-lived"], "{s}");
    }
}

fn wait_stale(net: &mut Net, expected: bool) {
    let start = Instant::now();
    while is_stale(net) != expected {
        net.lab.wait(Btime::millis(1));
        assert!(start.elapsed() < PATIENCE, "{:#?}", net.lab.log());
    }
}
/// Changes of the option need a new session, but only when they matter.
#[test]
fn changes_of_long_lived_restart() {
    let (on, aware) = ("long lived graceful restart;", "long lived graceful restart aware;");
    let off = "long lived graceful restart off;";
    for (old, new, is_restart) in [
        (("", ""), (aware, ""), true),
        ((aware, ""), ("", ""), true),
        (("", ""), ("", aware), true),
        (("", aware), ("", ""), true),
        (("", ""), (off, ""), false),
        (("", ""), ("", off), false),
        (("", aware), (aware, aware), false),
        ((aware, ""), (aware, aware), false),
        ((aware, ""), (aware, off), true),
        ((aware, off), (aware, ""), true),
        ((on, ""), (on, on), false),
        ((on, ""), (on, off), true),
    ] {
        let mut net = Net::passive(old.0, old.1);
        let _p = net.establish(&open_with(GR));
        net.lab.log();
        net.configure(&passive(new.0, new.1));
        let log = net.lab.log().join("\n");
        assert_eq!(log.contains("Restarting protocol b1"), is_restart, "{old:?} {new:?} {log}");
    }
    // One family becomes different from the others.
    let two =
        |opts: &str| passive(opts, aware).replace("ipv4 {", "ipv6 { import all; export none; }; ipv4 {");
    let mut net = Net::new(&two(""));
    let _p = net.establish(&open_with(GR));
    net.configure(&two(aware));
    net.wait_log("Restarting protocol b1");
}

/// Session with a restarted neighbor which has not announced its route again.
fn without_end_of_rib(opts: &str, caps: &str) -> (Net, Peer, Vec<u8>) {
    let open = open_msg(65002, 1000, [2, 2, 2, 2], &format!("{CAPS} {caps}"));
    let (mut net, p) = restartable(&format!("hold time 1000; {opts}"), caps);
    drop(p);
    net.wait_state("start");
    let p = net.establish(&open);
    assert!(is_stale(&net));
    (net, p, open)
}
const NO_END: &str = "b1.ipv4: No END-OF-RIB received in time, removing stale routes";

/// RFC 8538 4.1: there has to be a limit, and 180 seconds are suggested.
#[test]
fn stale_routes_have_a_limit_by_default() {
    let (mut net, _p, _) = without_end_of_rib("", GR);
    assert!(net.show().contains("    Stale timer:    1"), "{}", net.show());
    Lab::skip_time(Btime::secs(175));
    net.lab.settle();
    assert!(is_stale(&net));
    Lab::skip_time(Btime::secs(6));
    net.wait_log(NO_END);
    net.wait_route(false);
    assert_eq!(net.lab.state("b1"), "up");

    // A neighbor which has restarted itself has to wait for others first.
    let (mut net, _p, _) = without_end_of_rib("", "4006 8078 0001 01 80");
    Lab::skip_time(Btime::secs(350));
    net.lab.settle();
    assert!(is_stale(&net));
    Lab::skip_time(Btime::secs(11));
    net.wait_log(NO_END);

    // It can be turned off.
    let (mut net, _p, _) = without_end_of_rib("graceful restart stale time 0;", GR);
    assert!(!net.show().contains("Stale timer:"));
    Lab::skip_time(Btime::secs(500));
    net.lab.settle();
    assert!(is_stale(&net));

    // There is none for a refresh: a whole table may come slowly.
    let mut net = Net::passive("hold time 1000;", "");
    let mut p = net.establish(&open_msg(65002, 1000, [2, 2, 2, 2], &format!("{CAPS} 4600")));
    p.announce();
    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
    wait_stale(&mut net, true);
    Lab::skip_time(Btime::secs(500));
    net.lab.settle();
    assert!(is_stale(&net));
}

/// The default includes time already spent waiting for Established.
/// An explicitly configured limit measures the subsequent synchronization.
#[test]
fn restart_budget_includes_disconnection() {
    for (option, flags, delay, retained) in [
        ("", "00", 90, false),
        ("", "80", 90, true),
        ("", "80", 270, false),
        ("graceful restart stale time 180;", "00", 90, true),
        ("graceful restart stale time 0;", "00", 270, true),
    ] {
        let opts = format!("hold time 1000; {option}");
        let (mut net, p) = restartable(&opts, GR);
        drop(p);
        net.wait_state("start");
        Lab::skip_time(Btime::secs(100));
        net.lab.settle();
        let caps = format!("{CAPS} 4006 {flags}78 0001 01 80");
        let _p = net.establish(&open_msg(65002, 1000, [2; 4], &caps));
        assert!(is_stale(&net));
        Lab::skip_time(Btime::secs(delay));
        net.lab.settle();
        assert_eq!(is_stale(&net), retained, "{option} {flags} {delay}");
        assert_eq!(net.lab.state("b1"), "up");
    }
}

/// A connection and OPEN alone are not recovery. A new OPEN cannot give the
/// old session a longer restart time, nor can a local minimum.
#[test]
fn open_confirm_does_not_extend_restart() {
    let (mut net, p) = restartable("min graceful restart time 60;", "4006 000a 0001 01 80");
    drop(p);
    net.wait_state("start");
    let mut p = net.connect();
    p.expect(&mut net.lab, OPEN);
    p.send(OPEN, &open_with(GR));
    p.expect(&mut net.lab, KEEPALIVE);
    assert!(is_stale(&net));
    Lab::skip_time(Btime::secs(15));
    net.lab.settle();
    assert_eq!(net.lab.table("master4").rt_count, 0);
}

#[test]
fn no_long_lived_recovery_after_zero_time_or_lost_forwarding() {
    let opts = "long lived graceful restart aware; min long lived stale time 100;";
    let zero = llgr("80").replace("000100", "000000");
    let (mut net, p) = restartable(opts, &zero);
    drop(p);
    net.wait_state("start");
    Lab::skip_time(Btime::secs(2));
    net.lab.settle();
    assert_eq!(net.lab.table("master4").rt_count, 0);

    let (mut net, _p, _) = without_end_of_rib(opts, &llgr("00"));
    Lab::skip_time(Btime::secs(181));
    net.lab.settle();
    assert_eq!(net.lab.table("master4").rt_count, 0);
}

/// RFC 8538 9: who restarts again and again must not keep old routes alive.
#[test]
fn repeated_restarts_do_not_extend_the_limit() {
    let (opts, caps) = ("graceful restart notification;", "4006 4078 0001 01 80");
    let (mut net, p, open) = without_end_of_rib(opts, caps);
    Lab::skip_time(Btime::secs(100));
    drop(p);
    net.wait_state("start");
    let p = net.establish(&open);
    assert!(is_stale(&net));
    Lab::skip_time(Btime::secs(81));
    net.wait_log(NO_END);
    net.wait_route(false);
    drop(p);

    // The time ends when there is no session. Later ones are as usual.
    let (mut net, p, open) = without_end_of_rib(opts, caps);
    Lab::skip_time(Btime::secs(100));
    drop(p);
    net.wait_state("start");
    Lab::skip_time(Btime::secs(81));
    net.wait_log(NO_END);
    net.wait_route(false);
    // The restart is over, so the end of its time does not matter.
    Lab::skip_time(Btime::secs(50));
    net.lab.settle();
    assert_eq!(net.lab.log().iter().find(|l| l.contains("restart timeout")), None);
    assert_eq!(net.lab.state("b1"), "start");
    let mut p = net.establish(&open);
    p.announce();
    net.wait_route(true);

    // By RFC 4724, old routes are gone with the second restart, so those from between have
    // the whole time.
    let (mut net, mut p, open) = without_end_of_rib("", GR);
    p.announce();
    wait_stale(&mut net, false);
    Lab::skip_time(Btime::secs(100));
    drop(p);
    net.wait_state("start");
    let _p = net.establish(&open);
    Lab::skip_time(Btime::secs(170));
    net.lab.settle();
    assert!(is_stale(&net));
}

/// Reconfiguring the stale limit cannot turn an existing expiry into
/// promotion to LLGR, or make an existing LLGR transition discard the path.
#[test]
fn changing_stale_time_during_recovery() {
    let caps = "4006 0078 0001 01 80 4707 0001 01 80 000100";
    let opts = "long lived graceful restart aware;";
    let explicit = "graceful restart stale time 2;";
    for (initial, next, reconnect, retained) in [
        (explicit, "", false, false),
        ("", explicit, false, true),
        // Another restart may shorten the limit, but cannot reinterpret it.
        (explicit, "", true, false),
        ("", explicit, true, false),
    ] {
        let (mut net, p, open) = without_end_of_rib(&format!("{opts} {initial}"), caps);
        net.configure(&passive(&format!("hold time 1000; {opts} {next}"), ""));
        let _peer = if reconnect {
            drop(p);
            net.wait_state("start");
            net.establish(&open)
        } else {
            p
        };
        Lab::skip_time(Btime::secs(3));
        net.lab.settle();
        assert_eq!(net.lab.state("b1"), "up");
        assert_eq!(net.lab.table("master4").rt_count, u32::from(retained), "{initial} {reconnect}");
        if retained {
            assert!(!net.lab.cli("show route all").contains("(65535,6)"));
            Lab::skip_time(Btime::secs(178));
            net.lab.settle();
            assert!(net.lab.cli("show route all").contains("(65535,6)"));
        }
    }
}

/// With the long-lived restart, its time is the limit (RFC 9494 4.2).
#[test]
fn slow_neighbor_with_long_lived_restart() {
    let caps = "4006 0078 0001 01 80 4707 0001 01 80 000100";
    let (mut net, p, open) = without_end_of_rib("long lived graceful restart aware;", caps);
    Lab::skip_time(Btime::secs(181));
    net.wait_log("b1.ipv4: No END-OF-RIB received in time, stale routes are long-lived now");
    net.lab.settle();
    assert!(net.lab.cli("show route all").contains("BGP.community: (65535,6)"));
    assert!(net.show().contains("Neighbor GR:    Long-lived"));
    // No other limit is added.
    drop(p);
    net.wait_state("start");
    let _p = net.establish(&open);
    assert!(!net.show().contains("    Stale timer:"));
    Lab::skip_time(Btime::secs(200));
    net.lab.settle();
    assert!(is_stale(&net));
    Lab::skip_time(Btime::secs(57));
    net.wait_log("Long-lived stale timeout");
    net.wait_route(false);
}

/// RFC 9687 6: twice the hold time, but at least 8 minutes.
#[test]
fn default_send_hold_time() {
    let time = |opts: &str| {
        let mut net = Net::passive(opts, "");
        let _p = net.establish(&standard_open());
        let s = net.show();
        let line = s.lines().find(|l| l.contains("Send hold timer:")).unwrap();
        line.split('/').nth(1).unwrap().parse::<u32>().unwrap()
    };
    assert_eq!(time(""), 480);
    assert_eq!(time("send hold time double;"), 180);
    // It is scaled with the hold time.
    assert_eq!(time("hold time 180; send hold time 400;"), 200);
}

/// RFC 5492 5: the notification has a list of what is missing, each capability as in OPEN.
#[test]
fn list_of_missing_capabilities() {
    let missing = |opts: &str, channel: &str, caps: &str| {
        let mut net = Net::passive(opts, channel);
        let mut p = net.connect();
        p.expect(&mut net.lab, OPEN);
        p.send(OPEN, &open_msg(65002, 90, [2, 2, 2, 2], caps));
        let data = p.expect_error(&mut net.lab, 2, 7);
        (data, net.lab.log().join("\n"))
    };
    let (data, log) = missing("require as4; require route refresh;", "", "0104 0001 0001");
    assert_eq!(data, hex("0200 4104 0000fde9"));
    assert!(log.contains("b1: Error: Required capability missing: route refresh, as4"), "{log}");
    let all = "require enhanced route refresh; require extended messages; enable extended messages;
        require graceful restart; graceful restart; require hostname; advertise hostname; hostname \"r\";";
    assert_eq!(missing(all, "", CAPS).0, hex("0600 4006 0078 0001 01 00 4600 4903 01 72 00"));
    assert_eq!(missing("require long lived graceful restart;", "", CAPS).0, hex("4700"));
    let (data, log) =
        missing("", "require add paths; add paths rx; extended next hop; require extended next hop;", CAPS);
    assert_eq!(data, hex("0506 0001 0001 0002 4504 0001 01 01"));
    assert!(log.contains("Required capability missing: extended next hop, add paths"), "{log}");
    // One family has to be there, or all of them are of use.
    let both = "}; ipv6 { import all; export none;";
    let (data, log) = missing("", &format!("{both} mandatory;"), CAPS);
    assert_eq!(data, hex("0104 0002 0001"));
    assert!(log.contains("Required capability missing: multiprotocol ipv6"), "{log}");
    assert_eq!(missing("", both, "0104 0001 0002").0, hex("0104 0001 0001 0104 0002 0001"));
}

/// A daemon which connects at once
fn connecting(opts: &str) -> Net {
    let net = Net::new(&active(opts));
    Lab::skip_time(Btime::secs(1));
    net
}
/// The last number in the line "Connect delay: 3.123/5"
fn connect_delay(net: &mut Net) -> u32 {
    net.lab.run_until("a delay", |core| {
        let id = core.find_proto("b1").unwrap();
        let p = core.proto_ref::<crate::proto::BgpProto>(id).unwrap();
        core.protos[id].state_name() == "start" && core.timer_active(p.conns.out.timers.connect)
    });
    let s = net.show();
    let line = s.lines().find(|l| l.contains("Connect delay:")).unwrap_or_else(|| panic!("{s}"));
    line.split('/').nth(1).unwrap().parse().unwrap()
}

/// RFC 4486 4: the neighbor does not want a session, so it is asked at growing intervals.
#[test]
fn attempts_after_cease_become_rare() {
    // Administrative shutdown, also in a Hard Reset; peer deconfigured; out of resources
    for (cease, is_refusal) in [
        ("0602", true),
        ("0609 0602", true),
        ("0603", true),
        ("0608", true),
        ("0604", false),
        ("0606", false),
        ("0609 0604", false),
    ] {
        let mut net = connecting("error wait time 1, 10;");
        let mut p = net.accept();
        p.handshake(&mut net.lab, &standard_open());
        net.wait_state("up");
        p.expect(&mut net.lab, UPDATE);
        p.send(NOTIFICATION, &hex(cease));
        p.expect_close(&mut net.lab);
        // The neighbor may just restart.
        assert_eq!(connect_delay(&mut net), 1, "{cease}");
        Lab::skip_time(Btime::secs(1));
        net.accept().expect(&mut net.lab, OPEN);
        assert_eq!(connect_delay(&mut net), if is_refusal { 2 } else { 1 }, "{cease}");
    }

    let mut net = connecting("error wait time 1, 10;");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, &[6, 5]);
    p.expect_close(&mut net.lab);
    for delay in [1, 2, 4, 8, 10, 10] {
        assert_eq!(connect_delay(&mut net), delay);
        Lab::skip_time(Btime::secs(delay.into()));
        // It does not matter how the next ones fail.
        let mut p = net.accept();
        p.expect(&mut net.lab, OPEN);
    }
    // The neighbor may come back at any time, and then everything is as usual.
    let p = net.establish(&standard_open());
    drop(p);
    assert_eq!(connect_delay(&mut net), 1);

    // A command helps too.
    let mut net = connecting("error wait time 1, 10;");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, &[6, 5]);
    p.expect_close(&mut net.lab);
    drop(net.accept());
    assert_eq!(connect_delay(&mut net), 2);
    net.lab.command("restart b1");
    assert_eq!(connect_delay(&mut net), 1);

    let mut net = connecting("error wait time 1, 10; refusal damping off;");
    for _ in 0..3 {
        let mut p = net.accept();
        p.expect(&mut net.lab, OPEN);
        p.send(NOTIFICATION, &[6, 5]);
        p.expect_close(&mut net.lab);
        assert_eq!(connect_delay(&mut net), 1);
        Lab::skip_time(Btime::secs(1));
    }
}

/// RFC 4486 4: the number of attempts has a limit.
#[test]
fn attempts_after_cease_end() {
    let mut net = connecting("");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, &[6, 5]);
    p.expect_close(&mut net.lab);
    assert_eq!(connect_delay(&mut net), 1);
    let pid = net.lab.proto("b1").id;
    let last = crate::proto::Refusal::MAX_ATTEMPTS - 1;
    net.lab.run(|core| core.with_proto(pid, |p: &mut crate::proto::BgpProto, _| p.refusal.attempts = last));
    // One was planned already.
    for _ in 0..2 {
        let mut p = net.accept();
        p.expect(&mut net.lab, OPEN);
    }
    net.wait_log("b1: Not connecting any more, waiting for the neighbor");
    net.lab.run_until("the end", |core| core.is_idle());
    assert!(net.show().contains("BGP state:          Passive"), "{}", net.show());
    Lab::skip_time(Btime::secs(10_000));
    net.lab.wait(Btime::millis(50));
    assert_eq!(net.listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
    let _p = net.establish(&standard_open());
}

/// RFC 5492 3: when a capability is missing on one side, the session should not be started again
/// automatically. We do not try it without any capabilities either.
#[test]
fn missing_capabilities_end_attempts() {
    let is_passive = |net: &mut Net| {
        net.lab.settle();
        Lab::skip_time(Btime::secs(1000));
        net.lab.wait(Btime::millis(50));
        assert_eq!(net.listener.accept().unwrap_err().kind(), ErrorKind::WouldBlock);
        assert!(net.show().contains("BGP state:          Passive"), "{}", net.show());
    };
    // Our notification
    let mut net = connecting("require hostname;");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(OPEN, &standard_open());
    p.expect_error(&mut net.lab, 2, 7);
    is_passive(&mut net);
    // A change of the configuration which needs no restart is a reason to try it again.
    net.configure(&active(""));
    let mut p = net.accept();
    p.handshake(&mut net.lab, &standard_open());
    net.wait_state("up");

    // Notification from the neighbor
    let mut net = connecting("");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, &hex("0207 0104 0002 0001"));
    p.expect_close(&mut net.lab);
    net.wait_log("b1: Received: Required capability missing: multiprotocol ipv6");
    is_passive(&mut net);
    // It has changed its mind. There are still capabilities in our message.
    let mut p = net.connect();
    assert!(p.handshake(&mut net.lab, &standard_open()).len() > 10);
    net.wait_state("up");
    drop(p);
    net.wait_state("start");
    drop(net.accept());

    // Only the delay of errors
    let mut net = connecting("refusal damping off;");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(NOTIFICATION, &[2, 7]);
    p.expect_close(&mut net.lab);
    let mut p = net.accept();
    assert!(p.expect(&mut net.lab, OPEN).len() > 10);
}

/// RFC 4486 4: who is not wanted is told so.
#[test]
fn unwanted_connections_are_rejected() {
    let rejected = |net: &mut Net| {
        let mut p = net.connect();
        assert_eq!(p.expect_error(&mut net.lab, 6, 5), []);
    };
    let mut net = Net::new(&passive("", "").replace("neighbor 127.0.0.1", "neighbor 127.0.0.9"));
    rejected(&mut net);
    net.wait_log("BGP: Unexpected connect from unknown address 127.0.0.1");
    // Another one keeps the socket open.
    let other = passive("", "").replace("b1", "b2").replace("neighbor 127.0.0.1", "neighbor 127.0.0.9");
    let mut net = Net::new(&format!("{} {other}", passive("disabled;", "")));
    rejected(&mut net);
    // No place for another neighbor
    let mut net = Net::new(&RANGE.replace("OPTS", "dynamic limit 1;"));
    net.lab.iface("lo", 1, &["127.0.0.1/8"]);
    let dynamic = net.lab.proto("dyn").id;
    let first = NetAddr::Neighbor { addr: IpAddr::parse("127.0.0.9").unwrap(), ifindex: 1 };
    let appear = |p: &mut crate::proto::BgpProto, core: &mut Core| p.neighbor_changed(core, &first, true);
    net.lab.run(|core| core.with_proto(dynamic, appear));
    net.lab.settle();
    rejected(&mut net);
    net.wait_log("dyn: Limit of dynamic protocols reached, ignoring neighbor 127.0.0.1");
    // After an error we are not ready. That is no reason for the neighbor to give up.
    let mut net = Net::passive("error wait time 50, 50;", "");
    let mut p = net.connect();
    p.expect(&mut net.lab, OPEN);
    p.send(9, &[]);
    p.expect_error(&mut net.lab, 1, 3);
    net.lab.settle();
    net.connect().expect_close(&mut net.lab);
}

/// RFC 8654 4: who has announced the capability has to accept long messages, also from a neighbor
/// which has not. OPEN and KEEPALIVE must not be longer than before.
#[test]
fn long_messages_from_a_neighbor_without_the_capability() {
    // 2000 networks with the mask /24 take 8000 octets.
    let nets: Vec<String> = (0..2000).map(|i| format!("18 0a{:02x}{:02x}", i / 250, i % 250)).collect();
    let long = update("", ATTRS, &nets.concat());
    let mut net = Net::passive("enable extended messages;", "");
    let mut p = net.establish(&standard_open());
    p.expect(&mut net.lab, UPDATE);
    p.send(UPDATE, &long);
    net.lab.run_until("all routes", |core| {
        core.tables.iter().any(|(_, t)| t.name == "master4" && t.fib.iter().count() == 2000)
    });
    // Ours have to be short.
    let pid = net.lab.proto("b1").id;
    net.lab.run(|core| {
        core.with_proto(pid, |p: &mut crate::proto::BgpProto, core| {
            let e = crate::error::BgpError::with(3, 5, &[0; 9000]);
            p.error(core, p.conn.unwrap(), e)
        })
    });
    assert_eq!(p.expect_error(&mut net.lab, 3, 5).len(), 4096 - 21);

    let too_long = |opts: &str, m: Vec<u8>| {
        assert_eq!(error_of(opts, &m), (1, 2, m[16..18].to_vec()));
    };
    too_long("", message(UPDATE, &long));
    let on = "enable extended messages;";
    too_long(on, message(OPEN, &[4; 5000]));
    too_long(on, message(KEEPALIVE, &[0; 5000]));
    // Not expected in this state, but not too long
    assert_eq!(error_of(on, &message(UPDATE, &long)), (5, 1, vec![UPDATE]));
}

/// The neighbor does not send anything. RFC 4271 6.5 wants a notification. After one, RFC 4724 4
/// does not allow to keep routes, unless both sides support RFC 8538 (4).
#[test]
fn hold_timer_and_long_lived_restart() {
    let expired = |opts: &str, flags: &str| {
        let caps = format!("4006 {flags}78 0001 01 80 4707 0001 01 80 000100");
        let (net, p) = restartable(&format!("long lived graceful restart aware; {opts}"), &caps);
        Lab::skip_time(Btime::secs(91));
        (net, p)
    };
    let (mut net, mut p) = expired("", "00");
    p.expect_error(&mut net.lab, 4, 0);
    net.wait_route(false);
    let (mut net, mut p) = expired("graceful restart notification;", "40");
    p.expect_error(&mut net.lab, 4, 0);
    net.wait_state("start");
    assert!(is_stale(&net));
    // The way back
    let (mut net, mut p) = expired("hold timer graceful;", "00");
    p.expect_close(&mut net.lab);
    net.wait_state("start");
    assert!(is_stale(&net));
    let (mut net, mut p) = expired("hold timer graceful; graceful restart notification;", "40");
    p.expect_error(&mut net.lab, 4, 0);
    net.wait_state("start");
    assert!(is_stale(&net));
}

/// Delays of attempts go on growing when the neighbor accepts sessions and ends them soon.
#[test]
fn attempts_after_short_sessions() {
    let mut net = connecting("error wait time 1, 10; error forget time 100;");
    for (delay, length) in [(1, 0), (2, 0), (4, 0), (8, 0), (10, 0), (1, 101), (2, 0)] {
        let mut p = net.accept();
        p.handshake(&mut net.lab, &open_msg(65002, 1000, [2, 2, 2, 2], CAPS));
        net.wait_state("up");
        p.expect(&mut net.lab, UPDATE);
        // One which has lasted for a while is a reason to forget them.
        Lab::skip_time(Btime::secs(length));
        p.send(NOTIFICATION, &[6, 8]);
        p.expect_close(&mut net.lab);
        assert_eq!(connect_delay(&mut net), delay);
        Lab::skip_time(Btime::secs(delay.into()));
    }
    // It was lost, not refused.
    let p = net.accept();
    net.lab.settle();
    drop(p);
    let p = net.establish(&standard_open());
    drop(p);
    assert_eq!(connect_delay(&mut net), 1);
}

/// Who enables a protocol which was disabled by the refusal wants to connect.
#[test]
fn attempts_after_the_protocol_was_disabled() {
    let mut net = connecting("require hostname; disable after error;");
    let mut p = net.accept();
    p.expect(&mut net.lab, OPEN);
    p.send(OPEN, &standard_open());
    p.expect_error(&mut net.lab, 2, 7);
    net.wait_state("down");
    net.lab.settle();
    net.lab.command("enable b1");
    assert_eq!(connect_delay(&mut net), 1);
}

/// The long-lived restart of a family is over when its session is: the neighbor has said that
/// its routes should not be kept any more. A later restart has its own time.
#[test]
fn long_lived_time_of_a_flushed_family() {
    let open = |ipv4: &str| {
        let caps = format!("{CAPS} 0104 0002 0001 {ipv4}");
        open_msg(65002, 1000, [2, 2, 2, 2], &caps)
    };
    let kept = open("400a 0078 0001 01 80 0002 01 80 4707 0001 01 80 000200");
    let config = passive("long lived graceful restart aware; hold time 1000;", "")
        .replace("ipv4 {", "ipv6 { import all; export none; }; ipv4 {");
    let mut net = Net::new(&config);
    let mut p = net.establish(&kept);
    p.announce();
    p.end_of_rib();
    net.wait_route(true);
    drop(p);
    net.wait_state("start");
    Lab::skip_time(Btime::secs(121));
    net.wait_log("Neighbor graceful restart timeout");
    // Only IPv6 is still listed for GR. Losing the IPv4 tuple
    // invalidates its retained routes at Established, before the next loss.
    let p = net.establish(&open("4006 0078 0002 01 80 4707 0001 01 80 000000"));
    assert_eq!(net.lab.table("master4").rt_count, 0);
    drop(p);
    net.wait_state("start");
    net.wait_route(false);
    assert!(!net.show().contains("LL stale timer:"), "{}", net.show());
    let mut p = net.establish(&kept);
    p.announce();
    p.end_of_rib();
    net.wait_route(true);
    Lab::skip_time(Btime::secs(520));
    net.lab.settle();
    drop(p);
    net.wait_state("start");
    net.lab.settle();
    assert!(is_stale(&net));
}

/// Routes which wait for the neighbor are found in the import table, too, and paths are
/// distinguished.
#[test]
fn stale_routes_with_an_import_table() {
    for channel in ["", "import table;", "add paths rx;", "import table; add paths rx;"] {
        let caps = "4006 0078 0001 01 80 4707 0001 01 80 000100 4504 0001 01 03";
        let mut net = Net::passive("long lived graceful restart aware; debug all;", channel);
        let has_paths = channel.contains("add paths");
        // One network with two paths, or two networks
        let route = |i: u32| match has_paths {
            true => update("", ATTRS, &format!("0000000{i} {NET}")),
            false => update("", ATTRS, &format!("10 0a0{i}")),
        };
        let count =
            |net: &Net| net.lab.table("master4").fib.iter().map(|n| n.routes.iter().count()).sum::<usize>();
        let mut p = net.establish(&open_with(caps));
        p.send(UPDATE, &route(1));
        p.send(UPDATE, &route(2));
        p.end_of_rib();
        net.wait_log("Got END-OF-RIB");
        for _ in 0..3 {
            drop(p);
            net.wait_state("start");
            net.lab.settle();
            assert_eq!(count(&net), 2, "{channel}");
            p = net.establish(&open_with(caps));
            assert_eq!(count(&net), 2, "{channel}");
        }
        p.send(UPDATE, &route(1));
        net.lab.command("reload in b1");
        net.lab.settle();
        assert_eq!(count(&net), 2, "{channel}");
        p.end_of_rib();
        net.wait_log("Neighbor graceful restart done");
        net.lab.settle();
        assert_eq!(count(&net), 1, "{channel}");
        net.lab.command("reload in b1");
        net.lab.settle();
        assert_eq!(count(&net), 1, "{channel}");
    }
}

/// Nothing is left to be kept, as the long-lived time has ended during the transfer. The
/// protocol starts again as after any other end of a session.
#[test]
fn restart_without_routes() {
    let opts = "long lived graceful restart aware; graceful restart notification; hold time 1000;";
    let caps = "4006 4078 0001 01 80 4707 0001 01 80 000100";
    for end in ["lost", "notification", "error", "another connection"] {
        let (mut net, mut p, open) = without_end_of_rib(opts, caps);
        Lab::skip_time(Btime::secs(181));
        net.wait_log("stale routes are long-lived now");
        Lab::skip_time(Btime::secs(257));
        net.wait_log("Long-lived stale timeout");
        p.announce();
        net.wait_route(true);
        match end {
            "notification" => p.send(NOTIFICATION, &[4, 0]),
            "error" => p.send(9, &[]),
            // It cannot be used while the protocol stops.
            "another connection" => net.connect().expect_close(&mut net.lab),
            _ => drop(p),
        }
        net.wait_log("b1: Down");
        net.wait_route(false);
        net.wait_state("start");
        net.lab.settle();
        assert!(!net.show().contains("Neighbor graceful restart active"), "{end}: {}", net.show());
        let mut p = net.establish(&open);
        p.announce();
        net.wait_route(true);
    }
}

/// Any sequence of events of restarts: timers run only when they are needed, routes of the
/// present session are never removed, and nothing stale is left at the end.
#[test]
fn random_restarts() {
    use crate::af::Afi;
    use crate::proto::{BgpProto, FeedState, GrActive};
    const CAPS_OF_RESTARTS: &[&str] = &[
        "",
        "4002 0078",
        GR,
        "4006 0078 0001 01 00",
        "4006 8078 0001 01 80",
        "400a 0078 0001 01 80 0002 01 80",
        "4006 4078 0001 01 80",
        "4006 4078 0002 01 80",
        "4002 0078 4707 0001 01 80 000200",
        "4002 4000 4707 0002 01 80 000200",
        "4006 0078 0001 01 80 4707 0001 01 80 000200",
        "4006 0078 0001 01 80 4707 0001 01 00 000200",
        "4006 0078 0002 01 80 4707 0001 01 80 000000",
        "400a 4078 0001 01 80 0002 01 80 470e 0001 01 80 000200 0002 01 80 000100",
    ];
    const OPTS: &[&str] = &[
        "",
        "long lived graceful restart aware;",
        "graceful restart notification; long lived graceful restart; graceful restart;",
        "graceful restart notification; graceful restart stale time 100;",
        "long lived graceful restart aware; graceful restart stale time 0; hold timer graceful;",
    ];
    let count = |net: &Net| net.lab.table("master4").fib.iter().filter(|n| !n.routes.is_empty()).count();
    let seeds: u64 = std::env::var("BGP_SEEDS").ok().and_then(|s| s.parse().ok()).unwrap_or(24);
    for seed in 12..12 + seeds {
        let mut state = 0x9e37_79b9_7f4a_7c15_u64.wrapping_mul(seed);
        let mut random = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 16) as usize % n
        };
        let opts = format!("{} hold time 1000; error wait time 1, 1; debug all;", OPTS[random(OPTS.len())]);
        let channel = ["", "import table;"][random(2)];
        let config = passive(&opts, channel).replace("ipv4 {", "ipv6 { import all; export none; }; ipv4 {");
        let mut net = Net::new(&config);
        let mut peer: Option<Peer> = None;
        let mut caps = CAPS_OF_RESTARTS[random(CAPS_OF_RESTARTS.len())];
        let mut has_notification = false;
        // Networks announced in the present session or refresh
        let mut fresh = std::collections::BTreeSet::new();
        let mut steps = vec![opts.clone() + channel];
        for step in 0..60 {
            let what = random(12);
            let mut before = None;
            match (what, &mut peer) {
                (0..=3, None) => {
                    // The neighbor is the same one in most cases.
                    if random(4) == 0 {
                        caps = CAPS_OF_RESTARTS[random(CAPS_OF_RESTARTS.len())];
                    }
                    steps.push(format!("open {caps}"));
                    has_notification = opts.contains("notification") && caps.get(5..6) == Some("4");
                    let caps = format!("{CAPS} 0104 0002 0001 4600 {caps}");
                    Lab::skip_time(Btime::secs(2));
                    net.lab.wait(Btime::millis(2));
                    peer = Some(net.establish(&open_msg(65002, 1000, [2, 2, 2, 2], &caps)));
                    fresh.clear();
                }
                (4..=6, Some(p)) => {
                    let i = random(4);
                    steps.push(format!("route {i}"));
                    fresh.insert(i);
                    p.send(UPDATE, &update("", ATTRS, &format!("10 0a0{i}")));
                }
                (7, Some(p)) => {
                    steps.push("end of rib".into());
                    p.end_of_rib();
                }
                (8, Some(p)) => {
                    steps.push("refresh".into());
                    p.send(ROUTE_REFRESH, &[0, 1, 1, 1]);
                    let i = random(4);
                    p.send(UPDATE, &update("", ATTRS, &format!("10 0a0{i}")));
                    if random(2) == 0 {
                        p.send(ROUTE_REFRESH, &[0, 1, 2, 1]);
                    }
                    // It is ignored before End-of-RIB.
                    fresh = [i].into();
                }
                (9, Some(p)) => {
                    let e = [&[4, 0][..], &[6, 4], &[6, 9, 6, 4], &[3, 1]][random(4)];
                    steps.push(format!("notification {e:?}"));
                    p.send(NOTIFICATION, e);
                    peer = None;
                }
                (0 | 10, Some(_)) => {
                    steps.push("lost".into());
                    net.lab.wait(Btime::millis(2));
                    let id = net.lab.proto("b1").id;
                    let p = net.lab.core.proto_ref::<BgpProto>(id).unwrap();
                    let c = &p.channels[p.channel_index(Afi::IPV4).unwrap()];
                    // Nothing is removed with these ones.
                    before = (has_notification || c.llgr_time > 0).then_some(count(&net));
                    peer = None;
                }
                (11 | 1, _) => {
                    let t = [1, 90, 130, 200, 300][random(5)];
                    steps.push(format!("time {t}"));
                    if let Some(p) = &mut peer {
                        p.send(KEEPALIVE, &[]);
                        net.lab.wait(Btime::millis(2));
                    }
                    Lab::skip_time(Btime::secs(t));
                }
                _ => continue,
            }
            net.lab.wait(Btime::millis(3));
            net.lab.settle();
            let text = || format!("seed {seed} step {step}: {steps:#?}");
            let core = &net.lab.core;
            let slot = net.lab.proto("b1");
            let p = core.proto_ref::<BgpProto>(slot.id).unwrap();
            assert_eq!(p.conn.is_some(), peer.is_some(), "{}", text());
            let is_regular = p.channels.iter().any(|c| c.gr_active == GrActive::Regular);
            assert!(!core.timer_active(p.gr_timer) || is_regular && p.conn.is_none(), "{}", text());
            for c in &p.channels {
                let is_long = c.gr_active == GrActive::LongLived;
                assert_eq!(core.timer_active(c.stale_timer), is_long, "{}", text());
                let is_refresh = c.load_state == FeedState::Refreshing;
                let is_limited = is_regular || is_long || is_refresh;
                assert!(!core.timer_active(c.refresh_timer) || is_limited, "{}", text());
            }
            let c4 = &p.channels[p.channel_index(Afi::IPV4).unwrap()];
            let is_kept = c4.gr_active != GrActive::None;
            assert!(is_kept || p.conn.is_some() || count(&net) == 0, "routes are left: {}", text());
            if let Some(before) = before.filter(|_| is_kept) {
                assert_eq!(count(&net), before, "{}", text());
            }
            if p.conn.is_some() {
                let has = |i: &usize| {
                    let n = format!("10.{i}.0.0/16");
                    net.lab.routes("master4").iter().any(|r| r.starts_with(&n))
                };
                assert!(fresh.iter().all(has), "a route is missing: {fresh:?} {}", text());
            }
        }
        drop(peer);
        net.lab.wait(Btime::millis(5));
        Lab::skip_time(Btime::secs(5));
        net.lab.wait(Btime::millis(5));
        let mut p = net.establish(&open_msg(65002, 1000, [2, 2, 2, 2], &format!("{CAPS} {GR}")));
        p.send(UPDATE, &update("", ATTRS, "10 0a09"));
        p.end_of_rib();
        net.lab.wait(Btime::millis(5));
        net.lab.settle();
        assert_eq!(count(&net), 1, "seed {seed}: {steps:#?}");
        assert!(!is_stale(&net), "seed {seed}: {steps:#?}");
    }
}
