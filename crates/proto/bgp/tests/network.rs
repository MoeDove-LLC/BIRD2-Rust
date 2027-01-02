//! Daemons with BGP in one process, connected by a simulated network.
//!
//! `SEED` and `COUNT` are for longer runs.

use bird_core::prelude::*;
use bird_testkit::net::{Net, NodeId, Quality};

fn secs(n: i64) -> Btime {
    Btime::secs(n)
}
fn number(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}
fn has_route(net: &Net, at: NodeId, of: NodeId) -> bool {
    let to = NetAddr::host(IpAddr::from_ip4(Ip4::new(198, 51, 100, of as u8)));
    net.lab(at).table("master4").find_valid(&to).is_some()
}

/// Neighbors are upgraded in turn, again and again. Both of them connect to the other one after about the same time, so connections often
/// cross, and packets of one overtake those of the other. Each router may think that another connection is the right one. Nevertheless the
/// neighbor keeps the routes, and the recovery does not end before they are there.
#[test]
fn connections_cross_after_a_restart() {
    let count = number("COUNT", 60);
    let mut net = Net::new(number("SEED", 1));
    let nodes = [0, 1].map(|_| net.node(&[&bird_proto_bgp::BGP, &bird_proto_static::STATIC]));
    let link = net.link(&nodes);
    net.set_quality(link, Quality { loss: 0, delay: 10..40 });
    for n in nodes {
        let (us, other) = (net.addr_on(n, link), net.addr_on(1 - n, link));
        net.configure(
            n,
            &format!(
                "debug protocols {{ states, events }}; protocol static {{ ipv4; route 198.51.100.{n}/32 blackhole; }}
                 protocol bgp b {{ local {us} as 65000; neighbor {other} as 65000; direct; graceful restart;
                     connect delay time 1; connect retry time 2; error wait time 1, 2;
                     ipv4 {{ import all; export all; next hop self; }}; }}"
            ),
        );
    }
    net.run_until("routes", secs(20), |net| has_route(net, 0, 1) && has_route(net, 1, 0));
    let mut crossing = 0;
    for k in 0.. {
        // Timers of BGP are random, so some runs need more restarts until enough connections have crossed.
        if k >= count && crossing * 10 > count {
            break;
        }
        assert!(k < count + 500, "{crossing} of {k} restarts had two connections");
        let restarted = (k % 2) as NodeId;
        let other = 1 - restarted;
        net.restart_gracefully(restarted);
        for _ in 0..800 {
            net.run(Btime::millis(10));
            let is_right = has_route(&net, other, restarted)
                && (has_route(&net, restarted, other) || net.lab(restarted).proto("b").gr_recovery);
            if !is_right {
                let logs = nodes.map(|n| net.lab_mut(n).log().join("\n"));
                panic!("restart {k} at {}, router {restarted}:\n{}\n\n{}", net.now(), logs[0], logs[1]);
            }
        }
        assert!(has_route(&net, restarted, other), "restart {k} of router {restarted} at {}", net.now());
        crossing += u64::from(nodes.map(|n| net.lab_mut(n).log().join("\n")).concat().contains("collision"));
    }
}
