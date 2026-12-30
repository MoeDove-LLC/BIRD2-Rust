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
