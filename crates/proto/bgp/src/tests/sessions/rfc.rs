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
