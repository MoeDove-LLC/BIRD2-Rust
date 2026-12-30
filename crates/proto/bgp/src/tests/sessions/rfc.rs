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

/// RFC 8538 4, RFC 4724 4.2: routes are still used for forwarding when only the session has
/// ended, so the neighbor does not have to remove them.
#[test]
fn forwarding_flag_after_a_session() {
    let opts = "graceful restart; long lived graceful restart;";
    let mut net = Net::passive(opts, "");
    let connect = |net: &mut Net| {
        let mut p = net.connect();
        let open = p.handshake(&mut net.lab, &open_with(GR));
        net.wait_state("up");
        (p, forwarding(&open))
    };
    // Nobody knows what was before the start of the daemon.
    let (p, flags) = connect(&mut net);
    assert_eq!(flags, (0, 0));
    drop(p);
    net.wait_state("start");
    let (p, flags) = connect(&mut net);
    assert_eq!(flags, (0x80, 0x80));
    // A new instance after a change of options
    net.configure(&passive(&format!("{opts} hold time 100;"), ""));
    net.wait_state("start");
    net.lab.settle();
    drop(p);
    let (_p, flags) = connect(&mut net);
    assert_eq!(flags, (0x80, 0x80));
    // We have not restarted.
    let open = net.lab.core.proto_ref::<crate::proto::BgpProto>(net.lab.proto("b1").id).unwrap();
    assert_eq!(open.established().unwrap().local_caps.gr_flags, 0);

    // Another neighbor is not concerned.
    net.listener = TcpListener::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).unwrap();
    net.listener.set_nonblocking(true).unwrap();
    net.configure(&active(opts).replace("neighbor 127.0.0.1", "neighbor 127.0.0.2"));
    let mut p = net.accept();
    assert_eq!(forwarding(&p.handshake(&mut net.lab, &open_with(GR))), (0, 0));
}

/// RFC 4724 4.1: after a restart, routes are announced when those of all neighbors are known,
/// and the end of them after that. Until then, neighbors keep what they have.
#[test]
fn spawned_instances_wait_for_the_recovery() {
    let mut net = Net { lab: Lab::new(&[&BGP]), port: free_port(), listener: listen() };
    net.lab.core.params.graceful_recovery = true;
    let opts = "graceful restart; graceful restart time 40; debug { events };";
    net.configure(&format!("graceful restart wait 200; {}", RANGE.replace("OPTS", opts)));
    let status = |net: &mut Net| net.lab.cli("show status").contains("recovery in progress");
    let mut p = net.connect();
    let open = p.handshake(&mut net.lab, &open_with(GR));
    assert_eq!(capability(&open, 64).unwrap(), [0x80, 40, 0, 1, 1, 0x80]);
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
    assert_eq!(capability(&open, 64).unwrap(), [0, 40, 0, 1, 1, 0x80]);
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
    let two = passive("disabled;", aware)
        .replace("ipv4 {", "ipv6 { import all; export none; }; ipv4 {")
        .replace("b1", "b0")
        .replace("PORT", "1");
    // A copy of a protocol gets nothing more than the original has.
    let mut net = Net::new(&format!("{two} protocol bgp b1 from b0 {{ disabled off; local port PORT; }}"));
    let caps = "0104 0002 0001 400a 0001 0001 01 80 0002 01 80 470e 0001 01 80 000100 0002 01 80 000100";
    let p = net.establish(&open_with(caps));
    drop(p);
    net.wait_state("start");
    Lab::skip_time(Btime::secs(2));
    net.wait_log("Neighbor graceful restart timeout");
    let s = net.show();
    let channels: Vec<_> = s.lines().filter(|l| l.contains("Neighbor GR:")).map(str::trim).collect();
    assert_eq!(channels, ["Neighbor GR:    None", "Neighbor GR:    Long-lived"], "{s}");
}

fn wait_stale(net: &mut Net, expected: bool) {
    let start = Instant::now();
    while is_stale(net) != expected {
        net.lab.wait(Btime::millis(1));
        assert!(start.elapsed() < PATIENCE, "{:#?}", net.lab.log());
    }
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
    Lab::skip_time(Btime::secs(50));
    net.lab.settle();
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
