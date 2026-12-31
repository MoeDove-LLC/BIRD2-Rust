//! Tests of the whole protocol on an interface without a socket: packets of
//! neighbors are passed to it directly and its queue is read instead of sending.
//! Router::start_iface forces an interface up and postpones periodic messages
//! so that tests can examine triggered updates in isolation. Periodic tests
//! explicitly enable those messages. Mesh uses simulated links with 40 ms
//! Hellos and 200 ms Updates.
//! Only real daemons and peers exercise socket setup and delivery delays.

use crate::iface::IfaceId;
use crate::packet::{split_packet, Message, Parser, Seqno, Update, Writer, INFINITY};
use crate::table::{EntrySet, Tables, Validity};
use crate::{Babel, BABEL};
use bird_core::prelude::*;
use bird_testkit::Lab;

const LOCAL: &str = "fe80::1";
/// Neighbors.
const N2: &str = "fe80::2";
const N3: &str = "fe80::3";
/// Router ID of the lab.
const OWN_ID: u64 = 0x0a00_0001;
const CHANNELS: &str = "ipv4 { export all; }; ipv6 { export all; };";

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn net(s: &str) -> NetAddr {
    let (a, len) = s.split_once('/').unwrap();
    NetAddr::from_ipa(ip(a), len.parse().unwrap())
}
fn hello(seqno: u16) -> Message {
    Message::Hello { is_unicast: false, seqno: Seqno(seqno), interval: Btime::secs(4), timestamp: None }
}
fn ihu(rxcost: u16) -> Message {
    Message::Ihu { to: Some(ip(LOCAL)), rxcost, interval: Btime::secs(12), timestamps: None }
}
fn update(n: &str, router_id: u64, seqno: u16, metric: u16) -> Message {
    Message::Update(Update {
        net: Some(net(n)),
        interval: Btime::secs(16),
        seqno: Seqno(seqno),
        metric,
        router_id,
        next_hop: ip(if n.contains(':') { N2 } else { "10.0.0.2" }),
    })
}
fn retraction(net: Option<&str>) -> Message {
    let Message::Update(u) = update(net.unwrap_or("0.0.0.0/0"), 0, 0, INFINITY) else { unreachable!() };
    Message::Update(Update { net: net.and(u.net), ..u })
}

struct Router {
    lab: Lab,
    iface: IfaceId,
    addr: &'static str,
}

impl Router {
    /// Router with one interface, which was just started.
    fn new(iface_options: &str, config: &str) -> Router {
        Router::with_address(LOCAL, iface_options, config)
    }
    /// Neighbors on one interface get their own routes back, unless options say something else.
    fn with_address(addr: &'static str, iface_options: &str, config: &str) -> Router {
        let mut lab = Lab::new(&[&BABEL, &bird_testkit::DUMMY]);
        lab.iface("eth0", 1, &["10.0.0.1/24", &format!("{addr}/64")]);
        lab.configure(&format!(
            "ipv6 sadr table s6; protocol babel b {{ {config}
               interface \"eth*\" {{ split horizon no; {iface_options} }}; }}"
        ));
        let mut r = Router { lab, iface: IfaceId::NONE, addr };
        r.start_iface();
        r.lab.log();
        r
    }
    /// Work with the last interface.
    fn start_iface(&mut self) {
        self.iface = self.with(|p, core| {
            let id = p.iface_order[p.iface_order.len() - 1];
            p.force_iface(core, id);
            // Nothing is sent without a reason.
            let i = &mut p.ifaces[id];
            i.next_regular = core.now() + Btime::secs(1000);
            i.next_hello = i.next_regular;
            id
        });
    }
    fn with<R>(&mut self, f: impl FnOnce(&mut Babel, &mut Core) -> R) -> R {
        let pid = self.lab.core.find_proto("b").unwrap();
        let r = self.lab.run(|core| core.with_proto::<Babel, _>(pid, f)).unwrap();
        self.lab.settle();
        r
    }
    fn receive_packet(&mut self, from: &str, to: &str, pkt: &[u8]) {
        let id = self.iface;
        self.with(|p, core| {
            let lifindex = p.ifaces[id].iface.index.get();
            let info =
                RxInfo { faddr: ip(from), fport: 6696, laddr: ip(to), lifindex, ttl: 1, truncated: false };
            p.receive(core, id, pkt, &info);
        });
    }
    fn receive(&mut self, from: &str, messages: &[Message]) {
        let mut w = Writer::new(vec![], 1400, ip(from));
        messages.iter().for_each(|m| assert!(w.push(m)));
        self.receive_packet(from, "ff02::1:6", &w.finish());
    }
    /// A usable neighbor with some routes.
    fn neighbor(&mut self, addr: &str, routes: &[Message]) {
        self.receive(addr, &[hello(1), ihu(96)]);
        self.receive(addr, routes);
    }

    /// Messages waiting for transmission and their destinations.
    fn sent(&mut self) -> Vec<(Option<IpAddr>, Message)> {
        let id = self.iface;
        let packets = self.with(|p, core| p.take_packets(core, id));
        let mut messages = vec![];
        for (to, pkt) in packets {
            let Ok(b) = split_packet(&pkt) else { panic!("invalid packet") };
            let list = Parser::new(ip(LOCAL), false).parse(b.body, |f| panic!("{f:?}"));
            messages.extend(list.into_iter().map(|m| (to, m)));
        }
        messages
    }
    /// Updates of the queue as `network metric`, and other messages.
    fn sent_updates(&mut self) -> (Vec<String>, Vec<(Option<IpAddr>, Message)>) {
        let (mut updates, mut others) = (vec![], vec![]);
        for (to, m) in self.sent() {
            match m {
                Message::Update(Update { net: Some(n), metric, .. }) => updates.push(format!("{n} {metric}")),
                Message::Hello { .. } | Message::Ihu { .. } => {}
                m => others.push((to, m)),
            }
        }
        // Urgent ones may be repeated.
        updates.sort();
        updates.dedup();
        (updates, others)
    }
    /// Wait for sending of triggered updates.
    fn triggered_updates(&mut self) -> (Vec<String>, Vec<(Option<IpAddr>, Message)>) {
        self.lab.advance(Btime::millis(1200));
        self.sent_updates()
    }
    fn routes(&self, table: &str) -> Vec<String> {
        self.lab.routes(table)
    }
}

#[test]
fn start_and_shutdown() {
    let mut r = Router::new("", CHANNELS);
    let messages: Vec<_> = r.sent().into_iter().map(|(_, m)| m).collect();
    assert!(matches!(
        &messages[..],
        [
            Message::Hello { interval: Btime(4_000_000), timestamp: Some(_), .. },
            Message::Update(Update { net: None, metric: INFINITY, .. }),
            Message::RouteRequest(None),
        ]
    ));
    // Both sides of a new link know each other at once.
    r.receive(N2, &[hello(1)]);
    assert!(matches!(
        &r.sent()[..],
        [(None, Message::Hello { .. }), (None, Message::Ihu { rxcost: 96, .. })]
    ));
    r.with(|p, core| p.say_goodbye(core, p.iface_order[0]));
    let messages = r.sent();
    assert!(matches!(&messages[0].1, Message::Hello { interval: Btime(10_000), .. }));
    assert!(matches!(&messages[1].1, Message::Update(Update { net: None, .. })));
}

#[test]
fn routes_of_neighbors() {
    let mut r = Router::new("", CHANNELS);
    // It is not used before the link is known to work in both directions.
    r.receive(N2, &[hello(1)]);
    r.receive(N2, &[update("10.1.0.0/16", 5, 1, 10)]);
    assert_eq!(r.routes("master4"), [""; 0]);
    r.receive(N2, &[ihu(100)]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [b]"]);
    r.receive(N2, &[update("2001:db8::/32", 5, 1, 0)]);
    assert_eq!(r.routes("master6"), ["2001:db8::/32 unicast fe80::2%eth0 [b]"]);
    // A better one of another neighbor, which is retracted later.
    r.neighbor(N3, &[update("10.1.0.0/16", 5, 1, 5)]);
    let table = r.lab.cli("show babel routes");
    assert!(table.contains("101 *"), "{table}");
    r.receive(N3, &[retraction(Some("10.1.0.0/16"))]);
    let table = r.lab.cli("show babel routes");
    assert!(table.contains("110 *"), "{table}");
    // Our own route from a neighbor is not used.
    r.receive(N2, &[update("10.2.0.0/16", OWN_ID, 1, 10)]);
    assert_eq!(r.routes("master4").len(), 1);
}

/// Attributes made for a route are used for the next one only when it differs in nothing
/// but the network.
#[test]
fn attributes_of_consecutive_routes() {
    let mut r = Router::new("", CHANNELS);
    let to = |m: Message, hop: &str| {
        let Message::Update(u) = m else { unreachable!() };
        Message::Update(Update { next_hop: ip(hop), ..u })
    };
    let routes = [
        update("10.1.0.0/16", 5, 1, 10),
        update("10.2.0.0/16", 5, 1, 10),
        update("10.3.0.0/16", 6, 1, 10),
        update("10.4.0.0/16", 6, 2, 10),
        update("10.5.0.0/16", 6, 2, 11),
        to(update("10.6.0.0/16", 6, 2, 11), "10.0.0.3"),
        update("2001:db8::/32", 6, 2, 11),
    ];
    r.neighbor(N2, &routes);
    r.with(|p, core| {
        assert!(p.last_update.is_none());
        let mut all: Vec<_> = (core.tables.iter())
            .flat_map(|(_, t)| t.fib.iter())
            .map(|n| {
                let a = &n.routes[0].attrs;
                let id = crate::router_id(&a.eattrs).unwrap();
                let number = |code| a.eattrs.get_int(code, 0);
                let (seqno, metric) = (number(crate::EA_SEQNO), number(crate::EA_METRIC));
                format!("{} id {id} seqno {seqno} metric {metric} via {}", n.addr, a.nh[0].gw)
            })
            .collect();
        all.sort();
        assert_eq!(
            all,
            [
                "10.1.0.0/16 id 5 seqno 1 metric 106 via 10.0.0.2",
                "10.2.0.0/16 id 5 seqno 1 metric 106 via 10.0.0.2",
                "10.3.0.0/16 id 6 seqno 1 metric 106 via 10.0.0.2",
                "10.4.0.0/16 id 6 seqno 2 metric 106 via 10.0.0.2",
                "10.5.0.0/16 id 6 seqno 2 metric 107 via 10.0.0.2",
                "10.6.0.0/16 id 6 seqno 2 metric 107 via 10.0.0.3",
                "2001:db8::/32 id 6 seqno 2 metric 107 via fe80::2",
            ]
        );
    });
}

/// Each route expires at its own time, although others have to be looked at sooner.
#[test]
fn routes_with_different_intervals() {
    let mut r = Router::new("", "ipv4 { export all; };");
    let forever = Btime::secs(600);
    r.receive(
        N2,
        &[
            Message::Hello { is_unicast: false, seqno: Seqno(1), interval: forever, timestamp: None },
            Message::Ihu { to: Some(ip(LOCAL)), rxcost: 96, interval: forever, timestamps: None },
        ],
    );
    let every = |n, seconds| {
        let Message::Update(u) = update(n, 5, 1, 10) else { unreachable!() };
        Message::Update(Update { interval: Btime::secs(seconds), ..u })
    };
    r.receive(N2, &[every("10.1.0.0/16", 4), every("10.2.0.0/16", 100), every("10.3.0.0/16", 20)]);
    let mut lost_after = |seconds| {
        // The timer has to run at each planned time. The neighbor hears about the routes, but it does not
        // acknowledge anything.
        for _ in 0..seconds {
            r.sent();
            r.lab.advance(Btime::secs(1));
        }
        r.routes("master4").iter().filter(|r| !r.contains("unicast")).count()
    };
    assert_eq!([lost_after(13), lost_after(3)], [0, 1]);
    assert_eq!([lost_after(50), lost_after(6)], [1, 2]);
    // The first ones are forgotten meanwhile.
    assert_eq!([lost_after(270), lost_after(10)], [0, 1]);
}

/// An unreachable route is not needed when the network is our own.
#[test]
fn unreachable_route_to_own_network() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.receive(N2, &[retraction(Some("10.1.0.0/16"))]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
    r.with(|p, core| {
        // As after an export of a route from another protocol
        let id = p.tables.find(&net("10.1.0.0/16")).unwrap();
        let own = p.router_id;
        let en = p.tables.get_mut(id).unwrap();
        (en.valid, en.router_id) = (Validity::Valid, own);
        // Its expiration would have the same effect, just later.
        en.requests.clear();
        p.check_at(core, core.now());
    });
    r.lab.advance(Btime::secs(1));
    assert!(r.routes("master4").is_empty());
}

/// The router ID of a packet does not matter for retractions, nor do channels.
#[test]
fn retractions() {
    let mut r = Router::new("", "ipv4 { export all; };");
    let nets = ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"];
    r.neighbor(N2, &nets.map(|n| update(n, 5, 1, 10)));
    assert_eq!(r.routes("master4").len(), 3);
    r.receive(N2, &[update("10.9.0.0/16", OWN_ID, 1, 10), retraction(Some(nets[0]))]);
    let unreachable = |r: &Router| r.routes("master4").iter().filter(|r| r.contains("unreachable")).count();
    assert_eq!(unreachable(&r), 1);
    // Another neighbor retracts only its own routes.
    r.neighbor(N3, &[]);
    r.receive(N3, &[retraction(None)]);
    assert_eq!(unreachable(&r), 1);
    r.receive(N2, &[retraction(None)]);
    assert_eq!(unreachable(&r), 3);
}

#[test]
fn answers_to_route_requests() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 1, 10), update("10.2.0.0/16", 5, 1, INFINITY - 10)]);
    r.triggered_updates();
    let request = |n: &str| Message::RouteRequest(Some(net(n)));
    // Known, received but not usable, and unknown.
    r.receive(N3, &[request("10.1.0.0/16"), request("10.2.0.0/16"), request("10.3.0.0/16")]);
    let (at_once, _) = r.sent_updates();
    assert_eq!(at_once, ["10.2.0.0/16 65535", "10.3.0.0/16 65535"]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
    r.receive(N3, &[Message::RouteRequest(None)]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
}

#[test]
fn feasibility_and_seqno_requests() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.neighbor(N3, &[]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
    // The advertised distance is 106, so 106 of a neighbor may lead through us.
    r.receive(N3, &[update("10.1.0.0/16", 5, 7, 106)]);
    r.receive(N2, &[retraction(Some("10.1.0.0/16"))]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
    // Everybody is asked for a newer route.
    let wanted =
        Message::SeqnoRequest { net: net("10.1.0.0/16"), router_id: 5, seqno: Seqno(8), hop_count: 255 };
    let (updates, others) = r.triggered_updates();
    assert_eq!(updates, ["10.1.0.0/16 65535"]);
    assert!(others.contains(&(None, wanted.clone())), "{others:?}");
    // The answer is advertised to those who may have asked for it.
    r.receive(N3, &[update("10.1.0.0/16", 5, 8, 300)]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [b]"]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 396"]);

    // A neighbor with a good but unfeasible route is asked directly.
    r.receive(N2, &[update("10.1.0.0/16", 5, 7, 20)]);
    let direct =
        Message::SeqnoRequest { net: net("10.1.0.0/16"), router_id: 5, seqno: Seqno(9), hop_count: 255 };
    assert_eq!(r.sent_updates().1, [(Some(ip(N2)), direct)]);
}

#[test]
fn received_seqno_requests() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.neighbor(N3, &[update("10.1.0.0/16", 5, 7, 20)]);
    r.triggered_updates();
    let request = |seqno, hop_count| Message::SeqnoRequest {
        net: net("10.1.0.0/16"),
        router_id: 5,
        seqno: Seqno(seqno),
        hop_count,
    };
    // The route is new enough, or it is to be asked for.
    r.receive(N3, &[request(7, 9)]);
    assert_eq!(r.triggered_updates(), (vec!["10.1.0.0/16 106".into()], vec![]));
    r.receive(N3, &[request(8, 9)]);
    assert_eq!(r.sent_updates(), (vec![], vec![(Some(ip(N2)), request(8, 8))]));
    // Not again soon, not with no hop left, and not back to the asking neighbor.
    r.receive(N3, &[request(8, 9)]);
    r.receive(N3, &[request(9, 1)]);
    assert_eq!(r.sent_updates(), (vec![], vec![]));
    r.receive(N2, &[request(9, 9)]);
    assert_eq!(r.sent_updates(), (vec![], vec![(Some(ip(N3)), request(9, 8))]));

    // Another route with the same metric comes from another router, which cannot give a new number.
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N3, &[update("10.1.0.0/16", 6, 7, 20)]);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.receive(N3, &[update("10.1.0.0/16", 6, 7, 10)]);
    r.triggered_updates();
    r.receive("fe80::4", &[hello(1), request(8, 9)]);
    assert!(r.sent_updates().1.contains(&(Some(ip(N2)), request(8, 8))));
}

/// Changes which neighbors have to know are repeated until they confirm them.
#[test]
fn urgent_updates_are_acknowledged() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.neighbor(N3, &[]);
    let (updates, others) = r.triggered_updates();
    assert_eq!(updates, ["10.1.0.0/16 106"]);
    let is_request = |m: &(Option<IpAddr>, Message)| matches!(m.1, Message::AckRequest { .. });
    assert!(!others.iter().any(is_request), "a new route is not urgent");
    r.receive(N2, &[retraction(Some("10.1.0.0/16"))]);
    let (updates, others) = r.triggered_updates();
    assert_eq!(updates, ["10.1.0.0/16 65535"]);
    let ack = others.iter().find_map(|m| match m {
        (None, Message::AckRequest { nonce, .. }) => Some(*nonce),
        _ => None,
    });
    let nonce = ack.expect("no request for an acknowledgment");
    r.receive(N2, &[Message::Ack { nonce: nonce.wrapping_add(1) }]);
    r.receive(N2, &[Message::Ack { nonce }]);

    // The other one has not received it.
    r.lab.advance(Btime::millis(500));
    let repeated: Vec<_> = r.sent();
    assert!(repeated.iter().filter(|m| m.0.is_some()).all(|m| m.0 == Some(ip(N3))), "{repeated:?}");
    let is_retraction =
        |m: &Message| matches!(m, Message::Update(u) if u.metric == INFINITY && u.net.is_some());
    assert!(repeated.iter().any(|m| is_retraction(&m.1)), "{repeated:?}");
    let nonce = repeated.iter().find_map(|m| match m.1 {
        Message::AckRequest { nonce, .. } => Some(nonce),
        _ => None,
    });
    r.receive(N3, &[Message::Ack { nonce: nonce.unwrap() }]);
    r.lab.advance(Btime::millis(900));
    assert_eq!(r.sent_updates().0, [""; 0]);
    // Requests of neighbors are answered.
    r.receive(N3, &[Message::AckRequest { nonce: 77, interval: Btime::millis(20) }]);
    assert_eq!(r.sent_updates().1, [(Some(ip(N3)), Message::Ack { nonce: 77 })]);
}

/// Without an acknowledgment, updates are not repeated forever.
#[test]
fn repetitions_are_limited() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    r.receive(N2, &[retraction(Some("10.1.0.0/16"))]);
    let mut requests = 0;
    for _ in 0..42 {
        r.lab.advance(Btime::millis(100));
        requests += r.sent().iter().filter(|m| matches!(m.1, Message::AckRequest { .. })).count();
    }
    assert_eq!(requests, 3);
    r.lab.advance(Btime::secs(5));
    assert!(!r.sent().iter().any(|m| matches!(m.1, Message::AckRequest { .. })));
}

#[test]
fn worse_metric_is_sent_soon() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    r.receive(N2, &[update("10.1.0.0/16", 5, 8, 50)]);
    assert_eq!(r.triggered_updates().0, [""; 0]);
    r.receive(N2, &[update("10.1.0.0/16", 5, 9, 200)]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 296"]);
}

#[test]
fn lost_routes_disappear() {
    let mut r = Router::new("update interval 200 ms;", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.receive(N2, &[retraction(Some("10.1.0.0/16"))]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
    let entries = r.lab.cli("show babel entries");
    assert!(entries.contains("10.1.0.0/16") && entries.contains("65535"), "{entries}");
    // The hold time for such short update intervals is one second.
    r.lab.advance(Btime::millis(500));
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
    r.lab.advance(Btime::secs(1));
    assert!(r.routes("master4").is_empty());
}

#[test]
fn ip4_routes_without_ip4_addresses() {
    let mut r = Router::new("next hop prefer ipv6;", CHANNELS);
    let via6 = |metric| {
        let Message::Update(u) = update("10.1.0.0/16", 5, 7, metric) else { unreachable!() };
        Message::Update(Update { next_hop: ip(N2), ..u })
    };
    r.neighbor(N2, &[via6(1)]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast fe80::2%eth0 [b]"]);
    r.lab.advance(Btime::millis(1200));
    let is_via6 = |m: &Message| matches!(m, Message::Update(u) if u.next_hop == ip(LOCAL));
    let sent = r.sent();
    assert!(sent.iter().any(|m| is_via6(&m.1)), "{sent:?}");

    let mut r = Router::new("extended next hop no;", CHANNELS);
    r.neighbor(N2, &[via6(1)]);
    assert_eq!(r.routes("master4"), [""; 0]);
}

#[test]
fn source_specific_routes() {
    let mut r = Router::new("", "ipv6 sadr { table s6; export all; };");
    let route = |src_len| {
        let mut n = NetAddr::sadr(ip("2001:db8::").to_ip6(), 32, ip("2001:db8:9::").to_ip6(), src_len);
        n.normalize();
        n
    };
    let with_net = |net, metric| {
        let Message::Update(u) = update("::/0", 5, 7, metric) else { unreachable!() };
        Message::Update(Update { net: Some(net), ..u })
    };
    r.neighbor(N2, &[with_net(route(48), 5), with_net(route(0), 6)]);
    assert_eq!(r.routes("s6").len(), 2);
    r.receive(N2, &[with_net(route(48), INFINITY)]);
    let routes = r.routes("s6");
    assert_eq!(routes.iter().filter(|r| r.contains("unreachable")).count(), 1, "{routes:?}");
    // The answer for an unknown network has the whole prefix.
    r.sent_updates();
    r.receive(N2, &[Message::RouteRequest(Some(route(40)))]);
    let id = r.iface;
    let (_, pkt) = r.with(|p, core| p.take_packets(core, id)).pop().unwrap();
    let Ok(b) = split_packet(&pkt) else { panic!() };
    let answer = Parser::new(ip(LOCAL), true).parse(b.body, |f| panic!("{f:?}"));
    assert!(matches!(&answer[..], [Message::Update(u)] if u.net == Some(route(40))), "{answer:?}");
}

#[test]
fn reconfiguration() {
    let config = |options: &str, iface: &str| {
        format!("protocol babel b {{ {options} {CHANNELS} interface \"eth0\" {{ {iface} }}; }}")
    };
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    let is_up = |core: &Core| core.find_proto("b").is_some_and(|p| core.protos[p].state == PState::Up);
    let is_same = |r: &Router| {
        let p = r.lab.core.proto_ref::<Babel>(r.lab.core.find_proto("b").unwrap());
        p.is_some_and(|p| p.update_seqno == Seqno(1000))
    };
    r.with(|p, _| p.update_seqno = Seqno(1000));
    r.lab.configure(&config("", "rxcost 200; limit 1;"));
    assert!(is_same(&r));
    assert!(r.lab.cli("show babel interfaces").contains(" 200 "));
    // A change of filters does not need a restart.
    r.lab.configure(&config("", "").replace("ipv4 {", "ipv4 { import none;"));
    assert!(is_same(&r));
    // A new identity does.
    r.lab.configure(&config("router id 9.9.9.9;", ""));
    r.lab.run_until("restart", is_up);
    assert!(!is_same(&r));
    r.lab.configure(&config("router id 9.9.9.9; randomize router id;", ""));
    r.lab.run_until("restart", is_up);
    let id = r.with(|p, _| p.router_id);
    assert_eq!(id as u32, 0x0909_0909);
}

#[test]
fn reload_of_routes() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10), update("10.2.0.0/16", 5, 7, 10)]);
    r.neighbor(N2, &[update("2001:db8::/32", 5, 7, 10), retraction(Some("10.2.0.0/16"))]);
    let updates = |r: &Router| r.lab.channel("b").stats.imp_updates_received;
    let before = updates(&r);
    assert!(r.lab.command("reload in b").contains("b: reloading"));
    // The unreachable route is there too.
    assert_eq!(updates(&r), before + 2);
    assert_eq!(r.routes("master4").len(), 2);
}

#[test]
fn limited_route_reload() {
    let channel =
        |limit, filter: &str| format!("ipv4 {{ import limit {limit} action disable; import {filter}; }};");
    let mut r = Router::new("", &channel(2, "all"));
    let (a, b) = ("10.1.0.0/16", "10.2.0.0/16");
    r.neighbor(N2, &[update(a, 5, 7, 10), update(b, 5, 7, 10)]);
    let reload = |r: &mut Router, limit, filter: &str| {
        let ch = channel(limit, filter);
        r.lab.configure(&format!("protocol babel b {{ {ch} interface \"eth*\" {{ split horizon no; }}; }}"));
        r.lab.advance(Btime::secs(1));
    };
    assert_eq!(r.routes("master4").len(), 2);
    for n in [a, b, a] {
        reload(&mut r, 1, &format!("where net = {n}"));
        assert_eq!(r.routes("master4"), [format!("{n} unicast 10.0.0.2%eth0 [b]")]);
    }
    reload(&mut r, 2, "all");
    assert_eq!(r.routes("master4").len(), 2);
    reload(&mut r, 1, "where net ~ 10.0.0.0/8");
    assert_eq!(r.lab.state("b"), "down");
}

/// Two routers on one link.
struct Pair(Router, Router);

impl Pair {
    fn new(options1: &str, options2: &str) -> Pair {
        let first = Router::with_address(LOCAL, options1, CHANNELS);
        Pair(first, Router::with_address(N2, options2, &format!("router id 2.2.2.2; {CHANNELS}")))
    }
    /// Pass packets in both directions until there are none. Returns those sent by
    /// the second router and their destinations.
    fn exchange(&mut self) -> Vec<(&'static str, Vec<u8>)> {
        let mut captured = vec![];
        loop {
            let (first, second) =
                (Pair::transfer(&mut self.0, &mut self.1), Pair::transfer(&mut self.1, &mut self.0));
            if first.is_empty() && second.is_empty() {
                return captured;
            }
            captured.extend(second);
        }
    }
    fn transfer(from: &mut Router, to: &mut Router) -> Vec<(&'static str, Vec<u8>)> {
        let id = from.iface;
        let packets = from.with(|p, core| p.take_packets(core, id));
        let addressed =
            packets.into_iter().map(|(a, pkt)| (if a.is_some() { to.addr } else { "ff02::1:6" }, pkt));
        let packets: Vec<_> = addressed.collect();
        packets.iter().for_each(|(a, pkt)| to.receive_packet(from.addr, a, pkt));
        packets
    }
}

#[test]
fn authentication() {
    let options = "authentication mac; password \"abc\";";
    let mut p = Pair::new(options, options);
    let captured = p.exchange();
    let is_authentic = |r: &mut Router, other| {
        let s = r.lab.cli("show babel neighbors");
        s.lines().any(|l| l.contains(other) && l.contains(" Yes "))
    };
    assert!(is_authentic(&mut p.0, N2) && is_authentic(&mut p.1, LOCAL));
    p.0.lab.log();

    // Recorded packets are not accepted again, not even the answer to a challenge.
    for (to, pkt) in &captured {
        p.0.receive_packet(N2, to, pkt);
        assert!(!is_authentic(&mut p.0, N2));
    }
    let log = p.0.lab.log().join("\n");
    assert!(log.contains("lower unicast packet counter (rcv "), "{log}");
    let id = p.1.iface;
    p.1.with(|p, core| p.send_hello(core, id, None));
    p.exchange();
    assert!(is_authentic(&mut p.0, N2));

    // Another key.
    let mut p = Pair::new(options, "authentication mac; password \"abd\";");
    p.exchange();
    let log = p.0.lab.log();
    assert!(log[0].ends_with("Authentication failed for fe80::2 on eth0 - no matching key"), "{log:?}");
    assert!(!p.0.lab.cli("show babel neighbors").contains(N2));
}

#[test]
fn packets_without_signatures() {
    let mut r = Router::new("authentication mac; password \"abc\";", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    assert!(!r.lab.cli("show babel neighbors").contains(N2));
    let log = r.lab.log();
    assert!(log[0].ends_with("Authentication failed for fe80::2 on eth0 - no MAC signature"), "{log:?}");

    let mut r = Router::new("authentication mac permissive; password \"abc\";", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    assert_eq!(r.routes("master4").len(), 1);
    let neighbors = r.lab.cli("show babel neighbors");
    assert!(neighbors.contains(" No "), "{neighbors}");
}

#[test]
fn bad_packets_are_reported() {
    let mut r = Router::new("", CHANNELS);
    let mut log = |from: &str, pkt: &[u8]| {
        r.receive_packet(from, "ff02::1:6", pkt);
        r.lab.log().pop().unwrap_or_default().replace("b: ", "")
    };
    assert_eq!(
        log("2001:db8::1", &[42, 2, 0, 0]),
        "Bad packet from 2001:db8::1 via eth0 - wrong src address (0)"
    );
    assert_eq!(log(N2, &[42, 2, 0]), "Bad packet from fe80::2 via eth0 - too short (3)");
    assert_eq!(log(N2, &[42, 2, 0, 1]), "Bad packet from fe80::2 via eth0 - length mismatch (5)");
    assert_eq!(log(N2, &[42, 2, 0, 2, 3, 1]), "Bad TLV from fe80::2 via eth0 type 3 pos 4 - framing error");
    assert_eq!(log(N2, &[42, 2, 0, 3, 3, 1, 0]), "Bad TLV from fe80::2 via eth0 type 3 pos 4 - parse error");
    assert_eq!(log(LOCAL, &[1]), "", "own packets are ignored");
}

/// Anything received leaves the protocol working.
#[test]
fn mutated_packets() {
    let mut r = Router::new("", CHANNELS);
    let messages = [
        hello(1),
        ihu(96),
        update("10.1.0.0/16", 5, 7, 10),
        update("2001:db8::/32", 6, 7, 10),
        retraction(Some("10.1.0.0/16")),
        Message::RouteRequest(Some(net("10.1.0.0/16"))),
        Message::SeqnoRequest { net: net("10.1.0.0/16"), router_id: 5, seqno: Seqno(9), hop_count: 5 },
        Message::Ack { nonce: 1 },
        Message::AckRequest { nonce: 1, interval: Btime::secs(1) },
    ];
    let mut w = Writer::new(vec![], 1400, ip(N2));
    messages.iter().for_each(|m| assert!(w.push(m)));
    let valid = w.finish();
    let mut seed = 7u64;
    let mut random = move |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n
    };
    for k in 0..5000 {
        let mut pkt = valid.clone();
        for _ in 0..1 + random(3) {
            let i = random(pkt.len());
            pkt[i] = random(256) as u8;
        }
        r.receive_packet([N2, N3][k % 2], "ff02::1:6", &pkt);
        if k % 100 == 0 {
            r.sent();
        }
    }
    r.receive(N3, &[retraction(None), hello(100), ihu(96), update("10.77.0.0/16", 5, 7, 10)]);
    assert!(r.routes("master4").contains(&"10.77.0.0/16 unicast 10.0.0.2%eth0 [b]".to_string()));
    r.lab.cli("show babel routes");
    let pid = r.lab.core.find_proto("b").unwrap();
    let dump = Dump::text(|out| r.lab.core.proto_ref::<Babel>(pid).unwrap().dump_all(&r.lab.core, out));
    assert!(dump.contains("Babel: Entry 10.77.0.0/16:"));
}

/// Routers connected by links which are cut at random. Every router except the
/// first one learns its network.
struct Mesh {
    routers: Vec<Lab>,
    /// Pairs of routers. The interface on both ends has the number of the link.
    links: Vec<(usize, usize)>,
    is_cut: Vec<bool>,
}

const MESH_NET: &str = "10.0.0.0/8";

impl Mesh {
    fn new(count: usize, links: &[(usize, usize)]) -> Mesh {
        let routers = (0..count).map(|r| Mesh::router(r, links)).collect();
        Mesh { routers, links: links.to_vec(), is_cut: vec![false; links.len()] }
    }
    fn router(r: usize, links: &[(usize, usize)]) -> Lab {
        let mut lab = Lab::new(&[&BABEL, &bird_proto_static::STATIC]);
        let own = links.iter().enumerate().filter(|(_, l)| l.0 == r || l.1 == r);
        for (k, _) in own {
            lab.iface(&format!("l{k}"), k as u32 + 1, &[&format!("{}/64", Mesh::addr(r))]);
        }
        let origin = if r == 0 { "protocol static { ipv4; route 10.0.0.0/8 blackhole; }" } else { "" };
        lab.configure(&format!(
            "{origin} protocol babel b {{ router id 0.0.0.{}; ipv4 {{ export all; }};
               interface \"l*\" {{ hello interval 40 ms; update interval 200 ms; }}; }}",
            r + 1
        ));
        Mesh::with(&mut lab, |p, core| {
            for id in p.iface_order.clone() {
                p.force_iface(core, id);
            }
        });
        lab.log();
        lab
    }
    fn addr(r: usize) -> String {
        format!("fe80::{}", r + 1)
    }
    fn with<R>(lab: &mut Lab, f: impl FnOnce(&mut Babel, &mut Core) -> R) -> R {
        let pid = lab.core.find_proto("b").unwrap();
        let r = lab.run(|core| core.with_proto::<Babel, _>(pid, f)).unwrap();
        lab.settle();
        r
    }

    /// Run timers of one router and deliver its packets.
    fn step(&mut self, r: usize) {
        self.routers[r].advance(Btime::micros(300));
        for (k, &(a, b)) in self.links.iter().enumerate().filter(|(_, l)| l.0 == r || l.1 == r) {
            let index = k as u32 + 1;
            let find = |p: &Babel| p.ifaces.iter().find(|(_, i)| i.iface.index.get() == index).unwrap().0;
            let packets = Mesh::with(&mut self.routers[r], |p, core| p.take_packets(core, find(p)));
            if self.is_cut[k] {
                continue;
            }
            let other = &mut self.routers[if a == r { b } else { a }];
            let info = RxInfo {
                faddr: ip(&Mesh::addr(r)),
                fport: 6696,
                laddr: ip("ff02::1:6"),
                lifindex: index,
                ttl: 1,
                truncated: false,
            };
            for (_, pkt) in packets {
                Mesh::with(other, |p, core| p.receive(core, find(p), &pkt, &info));
            }
        }
    }
    /// Next router on the way to the network, and the metric.
    fn next(&self, r: usize) -> Option<(usize, u16)> {
        let core = &self.routers[r].core;
        let p = core.proto_ref::<Babel>(core.find_proto("b")?)?;
        let route = p.tables.get(p.tables.find(&net(MESH_NET))?)?.selected_route()?;
        let addr = p.neighbors.get(route.from)?.addr;
        Some(((0..self.routers.len()).find(|r| ip(&Mesh::addr(*r)) == addr)?, route.metric))
    }
    fn ways(&self) -> Vec<Option<(usize, u16)>> {
        (1..self.routers.len()).map(|r| self.next(r)).collect()
    }
    /// Every used way has to end by the origin or by a router without a route.
    fn check_loops(&self) {
        for start in 1..self.routers.len() {
            let mut way = vec![start];
            while let Some((next, _)) = self.next(way[way.len() - 1]).filter(|(next, _)| *next != 0) {
                assert!(!way.contains(&next), "loop: {way:?} {next}");
                way.push(next);
            }
        }
    }
    /// Metrics when all links work.
    fn metrics(&self) -> Vec<u16> {
        self.ways().into_iter().map(|w| w.map_or(INFINITY, |(_, metric)| metric)).collect()
    }
}

/// There is never a loop, and the best ways are found when links are stable.
#[test]
fn mesh_without_loops() {
    let links = [(0, 1), (1, 2), (2, 3), (3, 0), (1, 3), (2, 4), (3, 4)];
    let mut m = Mesh::new(5, &links);
    let mut seed = 5u64;
    let mut random = move |n: usize| {
        seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (seed >> 33) as usize % n
    };
    let expected = [96, 192, 96, 192];
    let converge = |m: &mut Mesh| {
        for _ in 0..20_000 {
            (0..5).for_each(|r| m.step(r));
            m.check_loops();
            if m.metrics() == expected {
                return;
            }
        }
        panic!("no convergence: {:?}", m.metrics());
    };
    converge(&mut m);
    let mut changes = 0;
    for _ in 0..8 {
        let cut = [random(links.len()), random(links.len())];
        cut.iter().for_each(|k| m.is_cut[*k] = true);
        for _ in 0..200 + random(500) {
            // In a random order, so packets are late.
            let r = random(5);
            let before = m.ways();
            m.step(r);
            m.check_loops();
            changes += u32::from(m.ways() != before);
        }
        cut.iter().for_each(|k| m.is_cut[*k] = false);
    }
    assert!(changes > 5, "just {changes} changes");
    converge(&mut m);
}

/// Updates wait in the queue as references to entries, so they tell the state at the
/// time of sending. An entry without a route is left out.
#[test]
fn queued_updates_have_the_present_state() {
    let mut r = Router::new("", CHANNELS);
    let nets = ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"];
    r.neighbor(N2, &nets.map(|n| update(n, 5, 7, 10)));
    r.triggered_updates();
    r.with(|p, core| p.send_update(core, p.iface_order[0], Btime::ZERO, None));
    r.with(|p, _| {
        let id = p.tables.find(&net(nets[0])).unwrap();
        p.tables.get_mut(id).unwrap().metric = 500;
        let id = p.tables.find(&net(nets[1])).unwrap();
        p.tables.get_mut(id).unwrap().valid = Validity::Dummy;
        let id = p.tables.find(&net(nets[2])).unwrap();
        p.tables.remove(id);
    });
    assert_eq!(r.sent_updates().0, ["10.1.0.0/16 500"]);
    r.with(|p, _| {
        // The source has the distance which was really sent.
        let id = p.tables.find(&net(nets[0])).unwrap();
        let en = p.tables.get(id).unwrap();
        assert_eq!((en.sent_metric, en.source(5).map(|s| s.metric)), (500, Some(106)));
    });
}

#[test]
fn sets_of_entries() {
    let mut tables = Tables::default();
    let mut id = |n: &str| tables.get_or_insert(&net(n), Btime::ZERO);
    let ids = [id("10.1.0.0/16"), id("10.2.0.0/16"), id("2001:db8::/32")];
    let mut s = EntrySet::default();
    ids.iter().rev().chain(&ids).for_each(|id| s.insert(*id));
    assert_eq!((s.len(), s.to_vec()), (3, ids.to_vec()));
    s.remove(ids[1]);
    s.remove(ids[1]);
    assert_eq!((s.len(), s.to_vec()), (2, vec![ids[0], ids[2]]));
}

/// Requests wait in the queue as references, too. They are not lost with updates which are
/// replaced by a complete one, and those which were answered are not sent.
#[test]
fn queued_requests() {
    let mut r = Router::new("", CHANNELS);
    let nets = ["10.1.0.0/16", "10.2.0.0/16"];
    r.neighbor(N2, &nets.map(|n| update(n, 5, 7, 10)));
    r.triggered_updates();
    r.with(|p, core| {
        for n in nets {
            let id = p.tables.find(&net(n)).unwrap();
            p.add_request(core, id, (5, Seqno(8)), None);
            p.add_request(core, id, (5, Seqno(9)), None);
        }
        let id = p.tables.find(&net(nets[1])).unwrap();
        p.add_request(core, id, (6, Seqno(3)), None);
        p.send_update(core, p.iface_order[0], Btime::ZERO, None);
    });
    // The answer comes before the packet is sent.
    r.receive(N2, &[update(nets[0], 5, 9, 10)]);
    let (updates, others) = r.sent_updates();
    assert_eq!(updates, ["10.1.0.0/16 106", "10.2.0.0/16 106"]);
    let wanted = [(5, 9), (6, 3)].map(|(router_id, seqno)| {
        (None, Message::SeqnoRequest { net: net(nets[1]), router_id, seqno: Seqno(seqno), hop_count: 255 })
    });
    assert!(wanted.iter().all(|m| others.contains(m)) && others.iter().all(|m| wanted.contains(m)), "{others:?}");
}

const N4: &str = "fe80::4";

/// An update which cannot be used replaces the previous route of the neighbor nevertheless.
/// If the neighbor uses our own route now, the previous one would lead back to us.
#[test]
fn unusable_updates_replace_routes() {
    let mut r = Router::new("extended next hop no;", CHANNELS);
    let nets = ["10.1.0.0/16", "10.2.0.0/16"];
    r.neighbor(N2, &nets.map(|n| update(n, 5, 1, 10)));
    assert_eq!(r.routes("master4").len(), 2);
    r.receive(N2, &[update(nets[0], OWN_ID, 1, 96)]);
    assert_eq!(r.routes("master4")[0], "10.1.0.0/16 unreachable [b]");
    let Message::Update(u) = update(nets[1], 5, 1, 10) else { unreachable!() };
    r.receive(N2, &[Message::Update(Update { next_hop: ip(N2), ..u })]);
    assert_eq!(r.routes("master4")[1], "10.2.0.0/16 unreachable [b]");
    // Routes of other neighbors do not change.
    r.neighbor(N3, &[update(nets[0], 5, 2, 10)]);
    r.receive(N2, &[update(nets[0], OWN_ID, 1, 96)]);
    assert_eq!(r.routes("master4")[0], "10.1.0.0/16 unicast 10.0.0.2%eth0 [b]");
}

/// The core knows about changes of routes after the whole packet, but a lost route is asked
/// for according to its last source. Nothing was advertised for that one, so its present number is
/// enough.
#[test]
fn lost_route_with_a_new_source() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    r.receive(N2, &[update("10.1.0.0/16", 6, 3, 10), retraction(Some("10.1.0.0/16"))]);
    let wanted =
        Message::SeqnoRequest { net: net("10.1.0.0/16"), router_id: 6, seqno: Seqno(3), hop_count: 255 };
    let (_, others) = r.sent_updates();
    assert!(others.contains(&(None, wanted)), "{others:?}");
}

/// Requests are not sent to neighbors which have lost the route.
#[test]
fn requests_for_neighbors_with_routes() {
    let mut r = Router::new("", CHANNELS);
    let route = |metric| update("10.1.0.0/16", 5, 7, metric);
    r.neighbor(N2, &[route(10)]);
    r.neighbor(N3, &[route(10)]);
    r.triggered_updates();
    r.receive(N3, &[retraction(Some("10.1.0.0/16"))]);
    // It is not feasible.
    r.neighbor(N4, &[route(150)]);
    r.triggered_updates();
    let request = |hop_count| Message::SeqnoRequest {
        net: net("10.1.0.0/16"),
        router_id: 5,
        seqno: Seqno(8),
        hop_count,
    };
    r.receive(N2, &[request(9)]);
    assert_eq!(r.sent_updates().1, [(Some(ip(N4)), request(8))]);
}

/// A neighbor which was started again learns at once that it is heard. Its old routes may
/// lead through us now, and it could not retract them if its first packet was lost.
#[test]
fn restarted_neighbors() {
    let ihu_to = |r: &mut Router| {
        let sent = r.sent();
        let is_heard = sent.iter().any(|m| matches!(m.1, Message::Ihu { rxcost: 96, .. }));
        (is_heard, sent.contains(&(Some(ip(N2)), Message::RouteRequest(None))))
    };
    for options in ["", "send timestamps no;"] {
        let mut r = Router::new(options, CHANNELS);
        r.receive(N2, &[hello(1000), ihu(96), update("10.1.0.0/16", 5, 7, 10)]);
        assert_eq!(ihu_to(&mut r), (true, false));
        r.receive(N2, &[hello(1001)]);
        assert_eq!(ihu_to(&mut r), (false, false));
        r.receive(N2, &[hello(2), update("10.2.0.0/16", 5, 7, 10)]);
        assert_eq!(ihu_to(&mut r), (true, true));
        assert_eq!(
            r.routes("master4"),
            ["10.1.0.0/16 unreachable [b]", "10.2.0.0/16 unicast 10.0.0.2%eth0 [b]"]
        );
        // It is recognized also by a request when the numbers are similar.
        r.lab.advance(Btime::secs(1));
        r.receive(N2, &[hello(1), Message::RouteRequest(None)]);
        assert_eq!(ihu_to(&mut r), (true, false));
    }
}

/// Answers to a flood of packets do not fill the memory while the kernel takes no packets.
#[test]
fn flood_of_requests() {
    for options in ["", "send timestamps no;"] {
        let mut r = Router::new(options, CHANNELS);
        r.receive(N2, &[hello(1), ihu(96)]);
        r.sent();
        // One neighbor is not greeted again and again.
        (0..100).for_each(|_| r.receive(N2, &[Message::RouteRequest(None)]));
        assert!(!r.sent().iter().any(|m| matches!(m.1, Message::Ihu { .. })));
        let id = r.iface;
        r.with(|p, _| p.ifaces[id].queue.block());
        for i in 0..3000_u16 {
            let requests = [
                hello(i.wrapping_mul(100)),
                Message::AckRequest { nonce: i, interval: Btime::secs(1) },
                Message::RouteRequest(Some(net(&format!("10.{}.{}.0/24", i >> 8, i & 255)))),
                Message::RouteRequest(None),
            ];
            r.receive(&format!("fe80::1:{i:x}"), &requests);
            r.receive(N2, &requests);
        }
        // Hellos wait longer than any answer.
        (0..50).for_each(|_| r.with(|p, core| p.send_hello(core, id, None)));
        let waiting = r.with(|p, _| p.ifaces[id].queue.len());
        // An IHU for each of 3000 neighbors may be there twice, with hellos.
        assert!((1000..2500 + 2 * 3000).contains(&waiting), "{waiting}");
    }
}

/// Somebody with many addresses who does not acknowledge lost routes does not get them for each
/// address.
#[test]
fn many_neighbors_without_acknowledgments() {
    let mut r = Router::new("", CHANNELS);
    let nets: Vec<_> = (0..100).map(|i| update(&format!("10.1.{i}.0/24"), 5, 7, 10)).collect();
    r.neighbor(N2, &nets[..50]);
    r.neighbor(N2, &nets[50..]);
    (0..500).for_each(|i| r.neighbor(&format!("fe80::1:{i:x}"), &[]));
    r.triggered_updates();
    r.receive(N2, &[retraction(None)]);
    let mut count = 0;
    for _ in 0..42 {
        r.lab.advance(Btime::millis(100));
        count += r.sent().iter().filter(|m| matches!(m.1, Message::Update(_))).count();
    }
    // It is sent four times to everybody, and there may be a regular one.
    assert!((400..=500).contains(&count), "{count}");
}

/// Hellos, which keep neighbors, are not stopped by a flood of requests.
#[test]
fn hellos_during_a_flood() {
    let mut r = Router::new("", CHANNELS);
    r.receive(N2, &[hello(1), ihu(96)]);
    r.sent();
    for i in 0..100 {
        r.receive(&format!("fe80::1:{i:x}"), &[Message::AckRequest { nonce: 1, interval: Btime::secs(1) }]);
    }
    let id = r.iface;
    r.with(|p, core| p.send_hello(core, id, None));
    let sent = r.sent();
    assert_eq!(sent.iter().filter(|m| matches!(m.1, Message::Ack { .. })).count(), 100);
    let first = sent.iter().position(|m| matches!(m.1, Message::Hello { .. })).unwrap();
    assert!(first < 10, "{first}");
}

/// One hello greets all new neighbors when it has to be sent to everybody.
#[test]
fn greeting_of_many_neighbors() {
    let mut r = Router::new("type tunnel;", CHANNELS);
    r.receive(N2, &[hello(1), ihu(96)]);
    r.sent();
    (0..500).for_each(|i| r.receive(&format!("fe80::1:{i:x}"), &[hello(1)]));
    r.lab.advance(Btime::millis(250));
    let sent = r.sent();
    let count = |f: fn(&Message) -> bool| sent.iter().filter(|m| f(&m.1)).count();
    let hellos = count(|m| matches!(m, Message::Hello { .. }));
    // Two of them would be in one packet, as nothing was sent meanwhile.
    assert!((1..=2).contains(&hellos), "{hellos}");
    let ihus = count(|m| matches!(m, Message::Ihu { .. }));
    assert!((500..=510).contains(&ihus), "{ihus}");
}

/// A neighbor which asks others for newer and newer routes through us cannot fill the memory.
#[test]
fn flood_of_seqno_requests() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 1, 10)]);
    r.neighbor(N3, &[]);
    r.triggered_updates();
    let id = r.iface;
    r.with(|p, _| p.ifaces[id].queue.block());
    for i in 0..20_000 {
        let (net, seqno) = (net("10.1.0.0/16"), Seqno(2 + i));
        r.receive(N3, &[Message::SeqnoRequest { net, router_id: 5, seqno, hop_count: 9 }]);
    }
    let waiting = r.with(|p, _| p.ifaces[id].queue.len());
    assert!((1000..1100).contains(&waiting), "{waiting}");
    // Lost routes make us ask everybody for newer ones.
    for i in 0..5_000 {
        r.receive(N2, &[update("10.1.0.0/16", 5, 2 + i, 10), retraction(Some("10.1.0.0/16"))]);
    }
    let waiting = r.with(|p, _| p.ifaces[id].queue.len());
    assert!((2000..2200).contains(&waiting), "{waiting}");
}

/// The whole table is sent for the first requests at once, but not for each of others. Changes do
/// not wait for it.
#[test]
fn requests_for_the_whole_table() {
    let mut r = Router::new("hello interval 4 s; update interval 100 s;", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.neighbor(N3, &[]);
    r.triggered_updates();
    let mut sent = vec![];
    for i in 0..200 {
        r.receive(N2, &[hello(2 + i), ihu(96)]);
        r.receive(N3, &[Message::RouteRequest(None)]);
        if i == 50 {
            r.receive(N2, &[update("10.2.0.0/16", 5, 7, 10)]);
        }
        r.lab.advance(Btime::millis(100));
        sent.extend(r.sent_updates().0.into_iter().map(|u| (i, u)));
    }
    let times = |net| sent.iter().filter(|(_, u)| u.starts_with(net)).map(|u| u.0).collect::<Vec<_>>();
    let (tables, changes) = (times("10.1."), times("10.2."));
    // Three at once, and then one for each hello interval.
    assert!(tables[2] < 32 && (6..=8).contains(&tables.len()), "{tables:?}");
    assert!(changes[0] < 62, "{changes:?}");
}

/// Every message of a neighbor with many routes may change metrics of all of them. That is not
/// done for each one in a flood, but the last cost is right.
#[test]
fn flood_of_changed_costs() {
    let mut r = Router::new("", &format!("debug {{ events }}; {CHANNELS}"));
    let nets: Vec<_> = (0..100).map(|i| update(&format!("10.1.{i}.0/24"), 5, 7, 10)).collect();
    r.neighbor(N2, &nets[..50]);
    r.neighbor(N2, &nets[50..99]);
    let changes = |r: &mut Router| r.lab.log().iter().filter(|l| l.contains("Cost of nbr")).count();
    changes(&mut r);
    // All changes are used at once when there are not many routes.
    (0..100).for_each(|i| r.receive(N2, &[ihu(100 + i)]));
    assert_eq!(changes(&mut r), 100);
    r.receive(N2, &nets[99..]);
    r.receive(N2, &[ihu(100)]);
    assert_eq!(changes(&mut r), 1);
    for i in 0..1000 {
        r.receive(N2, &[ihu(200 + i), ihu(96), ihu(300 + i)]);
    }
    assert!((10..40).contains(&changes(&mut r)));
    Lab::skip_time(Btime::secs(1));
    r.receive(N2, &[hello(2)]);
    r.lab.advance(Btime::millis(2));
    let id = r.iface;
    r.with(|p, _| assert_eq!(p.neighbors[p.find_neighbor(id, ip(N2)).unwrap()].cost, 1299));

    // Retracted routes do not matter any more.
    let live = |r: &mut Router| {
        r.with(|p, _| {
            let n = &p.neighbors[p.find_neighbor(id, ip(N2)).unwrap()];
            (n.routes.len(), n.live.len())
        })
    };
    assert_eq!(live(&mut r), (100, 100));
    r.receive(N2, &[retraction(None)]);
    assert_eq!(live(&mut r), (100, 0));
    r.receive(N2, &[update("10.1.0.0/24", 5, 8, 10)]);
    assert_eq!(live(&mut r), (100, 1));
}

/// Packets from many addresses do not fill the memory, and old neighbors stay.
#[test]
fn limit_of_neighbors() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    (0..5000).for_each(|i| r.receive(&format!("fe80::1:{i:x}"), &[hello(1)]));
    let id = r.iface;
    assert_eq!(r.with(|p, _| p.ifaces[id].neighbors.len()), 4096);
    assert!(r.lab.log().iter().any(|l| l.contains("Too many neighbors on eth0, fe80::1:")));
    assert_eq!(r.routes("master4").len(), 1);
}

/// Answers for unknown networks are not replaced by the whole table.
#[test]
fn retractions_before_the_whole_table() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    r.with(|p, core| {
        let id = p.iface_order[0];
        p.send_retraction(core, id, &net("10.9.0.0/16"));
        p.send_update(core, id, Btime::ZERO, None);
        p.send_update(core, id, Btime::ZERO, None);
    });
    assert_eq!(r.sent_updates().0, ["10.1.0.0/16 106", "10.9.0.0/16 65535"]);
}

/// Distances are not forgotten as long as neighbors may use our routes.
#[test]
fn distances_with_long_intervals() {
    for (options, seconds) in [("", 300), ("update interval 600 s;", 2400)] {
        let mut r = Router::new(options, CHANNELS);
        r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
        r.triggered_updates();
        r.with(|p, core| {
            let en = p.tables.get(p.tables.find(&net("10.1.0.0/16")).unwrap()).unwrap();
            let rest = en.source(5).unwrap().expires - core.now();
            assert!((Btime::secs(seconds - 5)..=Btime::secs(seconds)).contains(&rest), "{rest}");
        });
    }
}

/// Neighbor which was not usable because of a distance is used when the distance is
/// forgotten, although its updates do not change.
#[test]
fn expired_distances() {
    let mut r = Router::new("", CHANNELS);
    let with_interval = |m: Message| {
        let Message::Update(u) = m else { unreachable!() };
        Message::Update(Update { interval: Btime::secs(600), ..u })
    };
    let lasting = |from: &str, r: &mut Router, routes: &[Message]| {
        let hello = Message::Hello {
            is_unicast: false,
            seqno: Seqno(1),
            interval: Btime::secs(600),
            timestamp: None,
        };
        let Message::Ihu { to, rxcost, .. } = ihu(96) else { unreachable!() };
        r.receive(from, &[hello, Message::Ihu { to, rxcost, interval: Btime::secs(600), timestamps: None }]);
        r.receive(from, routes);
    };
    lasting(N3, &mut r, &[with_interval(update("10.1.0.0/16", 5, 7, 150))]);
    lasting(N2, &mut r, &[with_interval(update("10.1.0.0/16", 5, 7, 10))]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
    r.receive(N2, &[retraction(Some("10.1.0.0/16"))]);
    r.triggered_updates();
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
    r.lab.advance(Btime::secs(310));
    r.receive(N3, &[with_interval(update("10.1.0.0/16", 5, 7, 150))]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [b]"]);
}

/// A neighbor with hellos out of schedule is forgotten too when regular ones stop.
#[test]
fn neighbors_with_unscheduled_hellos() {
    let mut r = Router::new("", CHANNELS);
    let unscheduled =
        Message::Hello { is_unicast: true, seqno: Seqno(1), interval: Btime::ZERO, timestamp: None };
    r.neighbor(N2, &[unscheduled]);
    for _ in 0..20 {
        r.lab.advance(Btime::secs(10));
    }
    let neighbors = r.with(|p, _| p.neighbors.iter().count());
    assert_eq!(neighbors, 0);
}

/// Routers with authentication know each other without waiting for regular hellos, also after
/// a new start of one of them.
#[test]
fn restart_with_authentication() {
    let options = "authentication mac; password \"abc\";";
    let mut p = Pair::new(options, options);
    let costs = |p: &mut Pair| {
        p.exchange();
        [&mut p.0, &mut p.1]
            .map(|r| r.with(|p, _| p.neighbors.iter().map(|(_, n)| n.cost).collect::<Vec<_>>()))
    };
    assert_eq!(costs(&mut p), [[96], [96]]);
    p.0.lab.advance(Btime::millis(310));
    p.1 = Pair::new(options, options).1;
    p.0.with(|p, _| p.neighbors.iter_mut().for_each(|(_, n)| n.cost = 1));
    assert_eq!(costs(&mut p), [[96], [96]]);
}

/// Neighbors learn a new cost and new next hops soon, not by the next regular messages.
#[test]
fn reconfiguration_is_announced() {
    let config = |iface: &str| {
        format!("protocol babel b {{ {CHANNELS} interface \"eth0\" {{ split horizon no; {iface} }}; }}")
    };
    let mut r = Router::new("", CHANNELS);
    r.lab.configure(&config(""));
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    r.lab.configure(&config("rxcost 300; next hop ipv4 10.0.0.9;"));
    r.lab.advance(Btime::millis(1200));
    let sent = r.sent();
    assert!(sent.iter().any(|m| matches!(m.1, Message::Ihu { rxcost: 300, .. })), "{sent:?}");
    let has_next_hop = |m: &Message| matches!(m, Message::Update(u) if u.next_hop == ip("10.0.0.9"));
    assert!(sent.iter().any(|m| has_next_hop(&m.1)), "{sent:?}");
}

/// An IHU reports the link cost, an Update the distance beyond the link.
#[test]
fn zero_ihu_withdraws_even_a_direct_route() {
    for (options, restored) in
        [("type wired;", 96), ("type wireless;", 96), ("type tunnel; rtt cost 50;", 146)]
    {
        let mut r = Router::new(options, CHANNELS);
        let other = Message::Ihu { to: Some(ip(N3)), rxcost: 0, interval: Btime::secs(12), timestamps: None };
        r.receive(N2, &[hello(1), ihu(1), other]);
        r.receive(N2, &[update("10.1.0.0/16", 5, 7, 0), update("10.2.0.0/16", 5, 7, INFINITY - 1)]);
        assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 1"]);

        // The RTT sample exceeds the tunnel's configured threshold. Its
        // penalty must not turn a failed link back into a usable link.
        let sent = crate::neighbor::clock(r.lab.core.now() - Btime::secs(1));
        let stamped = Message::Hello {
            is_unicast: false,
            seqno: Seqno(2),
            interval: Btime::secs(4),
            timestamp: Some(10),
        };
        let zero =
            Message::Ihu { to: None, rxcost: 0, interval: Btime::secs(12), timestamps: Some((sent, 10)) };
        r.receive(N2, &[stamped, zero]);
        assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
        assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 65535"]);

        r.receive(N2, &[ihu(96)]);
        assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [b]"]);
        assert_eq!(r.triggered_updates().0, [format!("10.1.0.0/16 {restored}")]);
        r.receive(N2, &[ihu(INFINITY)]);
        assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 65535"]);
    }
}

/// The number in a request for a lost route follows from the advertised one, which is in the table of
/// sources (RFC 8966, section 3.8.2.1).
#[test]
fn number_in_requests() {
    let requests = |r: &mut Router| {
        let wanted = |m: &Message| match m {
            Message::SeqnoRequest { router_id, seqno, .. } => Some((*router_id, seqno.0)),
            _ => None,
        };
        r.sent().iter().filter_map(|(to, m)| wanted(m).filter(|_| to.is_none())).collect::<Vec<_>>()
    };
    let net4 = "10.1.0.0/16";
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update(net4, 5, 7, 10)]);
    r.neighbor(N3, &[]);
    r.triggered_updates();
    r.receive(N3, &[update(net4, 5, 7, 106)]);
    // A newer one was not advertised yet, so 8 is enough.
    r.receive(N2, &[update(net4, 5, 9, 10), retraction(Some(net4))]);
    assert_eq!(requests(&mut r), [(5, 8)]);
    // It is repeated until there is any route.
    r.lab.advance(Btime::millis(2100));
    assert_eq!(requests(&mut r), [(5, 8)]);
    r.receive(N3, &[hello(2), update(net4, 6, 1, 300)]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [b]"]);
    r.lab.advance(Btime::secs(5));
    assert_eq!(requests(&mut r), []);

    // Neighbors with routes which are not feasible are asked also when nothing is advertised
    // now, but not when the network is our own.
    let lost = |valid, router_id| {
        let mut r = Router::new("", CHANNELS);
        r.neighbor(N2, &[update(net4, 5, 7, 10)]);
        r.triggered_updates();
        r.neighbor(N3, &[update(net4, 5, 7, 106)]);
        r.with(|p, _| {
            let id = p.tables.find(&net(net4)).unwrap();
            let en = p.tables.get_mut(id).unwrap();
            (en.valid, en.router_id) = (valid, router_id);
        });
        r.receive(N2, &[retraction(Some(net4))]);
        requests(&mut r)
    };
    assert_eq!(lost(Validity::Dummy, 0), [(5, 8)]);
    assert_eq!(lost(Validity::Stale, OWN_ID), [(5, 8)]);
    assert_eq!(lost(Validity::Valid, OWN_ID), []);
}

/// A route which was worse a moment ago is not used until it is better for some time, but a new route
/// is used at once, and a lost or much worse one is left at once (RFC 8966, sections 3.6 and A.3).
#[test]
fn hysteresis() {
    let net4 = "10.1.0.0/16";
    // Metrics which are advertised by the second neighbor, and how long the last one waits.
    let wait = |options: &str| {
        let mut r = Router::new("hello interval 400 ms;", &format!("{options} {CHANNELS}"));
        r.neighbor(N2, &[update(net4, 5, 1, 200)]);
        r.neighbor(N3, &[update(net4, 6, 1, 100)]);
        let metric = |r: &mut Router| {
            r.with(|p, _| {
                let en = p.tables.get(p.tables.find(&net(net4)).unwrap()).unwrap();
                en.selected_route().unwrap().metric
            })
        };
        let new = metric(&mut r);
        r.receive(N3, &[update(net4, 6, 1, 1000)]);
        assert_eq!(metric(&mut r), 296);
        r.receive(N3, &[retraction(Some(net4))]);
        r.lab.advance(Btime::secs(1));
        r.receive(N3, &[update(net4, 6, 1, 100)]);
        let mut steps = 0;
        while metric(&mut r) != 196 {
            r.lab.advance(Btime::millis(100));
            steps += 1;
            assert!(steps < 60);
        }
        (new, steps)
    };
    let (new, steps) = wait("");
    assert_eq!(new, 196);
    // After 2.1 seconds, and it is checked once a second.
    assert!((20..=35).contains(&steps), "{steps}");
    assert_eq!(wait("metric smoothing 0;"), (196, 0));
    // The same with a configured time, which is valid also for new routes.
    let (new, steps) = wait("metric smoothing 200 ms;");
    assert_eq!(new, 296);
    assert!((10..45).contains(&steps), "{steps}");
}

/// A retraction does not change what is feasible (RFC 8966, section 3.7.3).
#[test]
fn retractions_do_not_change_distances() {
    let net4 = "10.1.0.0/16";
    let source = |r: &mut Router| {
        r.with(|p, _| {
            let en = p.tables.get(p.tables.find(&net(net4)).unwrap()).unwrap();
            en.source(5).map(|s| (s.seqno.0, s.metric, s.expires))
        })
    };
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update(net4, 5, 7, 10)]);
    r.triggered_updates();
    let before = source(&mut r);
    assert!(before.is_some_and(|(seqno, metric, _)| (seqno, metric) == (7, 106)));
    // A newer number which was never advertised with a metric.
    r.receive(N2, &[update(net4, 5, 9, 10), retraction(Some(net4))]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 65535"]);
    assert_eq!(source(&mut r), before);
    r.neighbor(N3, &[update(net4, 5, 8, 500)]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unicast 10.0.0.2%eth0 [b]"]);
    // Nothing is remembered about a route which was never advertised.
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update(net4, 5, 7, 10), retraction(Some(net4))]);
    r.triggered_updates();
    assert_eq!(source(&mut r), None);
}

/// Router with two links, and the last neighbor on the second one. Returns its interfaces.
fn router_with_two_links(options: &str) -> (Router, [IfaceId; 2]) {
    let mut r = Router::new(options, CHANNELS);
    let first = r.iface;
    r.lab.iface("eth1", 2, &["10.0.1.1/24", "fe80::1/64"]);
    r.start_iface();
    let second = r.iface;
    r.neighbor(N3, &[]);
    r.iface = first;
    r.neighbor(N2, &[]);
    (r, [first, second])
}
const SPLIT: &str = "split horizon yes;";

/// Tells whether there was something to be acknowledged.
fn acknowledge(r: &mut Router, from: &str, messages: &[(Option<IpAddr>, Message)]) -> bool {
    let nonces = messages.iter().filter_map(|(_, m)| match m {
        Message::AckRequest { nonce, .. } => Some(Message::Ack { nonce: *nonce }),
        _ => None,
    });
    let answers: Vec<_> = nonces.collect();
    r.receive(from, &answers);
    !answers.is_empty()
}
/// Updates sent soon to both links, and whether they have to be acknowledged.
fn updates_of_links(r: &mut Router, links: [IfaceId; 2]) -> [(Vec<String>, bool); 2] {
    r.lab.advance(Btime::millis(1200));
    [(links[0], N2), (links[1], N3)].map(|(link, neighbor)| {
        r.iface = link;
        let (updates, others) = r.sent_updates();
        (updates, acknowledge(r, neighbor, &others))
    })
}

/// A route is not advertised to the link from which it has come (RFC 8966, section 3.7.4).
#[test]
fn split_horizon() {
    let net4 = "10.1.0.0/16";
    let known = |texts: &[&str], is_urgent| {
        (texts.iter().map(|t| format!("{net4} {t}")).collect::<Vec<_>>(), is_urgent)
    };
    let nothing = || known(&[], false);
    let (mut r, links) = router_with_two_links(SPLIT);
    updates_of_links(&mut r, links);
    r.iface = links[0];
    r.receive(N2, &[update(net4, 5, 7, 10)]);
    assert_eq!(updates_of_links(&mut r, links), [nothing(), known(&["106"], false)]);
    // The whole table does not have it either.
    r.with(|p, core| links.map(|id| p.send_update(core, id, Btime::ZERO, None)));
    assert_eq!(updates_of_links(&mut r, links), [nothing(), known(&["106"], false)]);

    // Another link is better, so the route is hidden there now. Neighbors do not keep the old one,
    // and those on the first link can use it.
    r.iface = links[1];
    r.receive(N3, &[update(net4, 5, 8, 9)]);
    let [first, second] = updates_of_links(&mut r, links);
    assert_eq!((first.0, second), (known(&["105"], true).0, known(&["65535"], true)));
    // A regular update has nothing for them.
    r.with(|p, core| p.send_update(core, links[1], Btime::ZERO, None));
    assert!(updates_of_links(&mut r, links)[1].0.is_empty());

    // The first link is used again when the second route is lost, and at last there is none.
    r.iface = links[1];
    r.receive(N3, &[hello(2), retraction(Some(net4))]);
    r.iface = links[0];
    r.receive(N2, &[hello(2), update(net4, 5, 9, 10)]);
    let [first, second] = updates_of_links(&mut r, links);
    assert_eq!((first, second.0), (known(&["65535"], true), known(&["106"], true).0));
    r.iface = links[0];
    r.receive(N2, &[retraction(Some(net4))]);
    assert_eq!(updates_of_links(&mut r, links)[1], known(&["65535"], true));
}

/// Links look for changes together, but none of them misses anything.
#[test]
fn changes_for_several_links() {
    let (mut r, links) = router_with_two_links("");
    let nets = ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16"];
    let announce = |r: &mut Router, k: usize| {
        r.lab.advance(Btime::millis(1));
        let now = r.with(|_, core| core.now());
        r.iface = links[0];
        r.receive(N2, &[update(nets[k], 5, 7, 10)]);
        now
    };
    let updates = |r: &mut Router, link: usize, since| {
        r.with(|p, core| p.send_update(core, links[link], since, None));
        r.iface = links[link];
        r.sent_updates().0
    };
    let known = |k: usize| format!("{} 106", nets[k]);
    let (first, second) = (announce(&mut r, 0), announce(&mut r, 1));
    assert!(updates(&mut r, 0, second).contains(&known(1)));
    // This one was not told for a longer time.
    assert_eq!(updates(&mut r, 1, first), [known(0), known(1)]);
    announce(&mut r, 2);
    assert_eq!(updates(&mut r, 0, first), [known(0), known(1), known(2)]);
}

/// Which links have the split horizon without the option.
#[test]
fn split_horizon_by_type() {
    let is_used = |options: &str, flags: IfFlags| {
        let mut r = Router::new("", CHANNELS);
        r.lab.iface_flags("l0", 7, flags, &["10.0.7.1/24", "fe80::1/64"]);
        r.lab.configure(&format!("protocol babel b {{ {CHANNELS} interface \"l0\" {{ {options} }}; }}"));
        r.with(|p, _| p.ifaces[p.iface_order[0]].has_split_horizon())
    };
    let ptp = IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST;
    let lan = ptp | IfFlags::MULTIACCESS;
    assert!(is_used("", lan) && is_used("type wired;", lan) && is_used("type tunnel;", ptp));
    assert!(!is_used("type tunnel;", lan) && !is_used("type wireless;", lan));
    assert!(!is_used("type wireless;", ptp));
    assert!(!is_used("split horizon no;", lan) && is_used("type wireless; split horizon;", lan));
}

/// Requests are answered also when the split horizon hides the route (RFC 8966, section 3.8.1), but just
/// to the neighbor which has asked.
#[test]
fn split_horizon_and_requests() {
    let net4 = "10.1.0.0/16";
    let answers = |r: &mut Router| {
        r.lab.advance(Btime::millis(1200));
        let sent = r.sent().into_iter().filter_map(|(to, m)| match m {
            Message::Update(u) => Some((to, u.seqno.0, u.metric, u.interval)),
            _ => None,
        });
        sent.collect::<Vec<_>>()
    };
    let seqno_request =
        |seqno| Message::SeqnoRequest { net: net(net4), router_id: 5, seqno: Seqno(seqno), hop_count: 9 };
    let mut r = Router::new(SPLIT, CHANNELS);
    r.neighbor(N2, &[update(net4, 5, 7, 10)]);
    r.neighbor(N3, &[]);
    assert_eq!(answers(&mut r).len(), 1, "just the retraction of everything");
    let forever = Btime::millis(655_350);
    for request in [Message::RouteRequest(Some(net(net4))), seqno_request(7)] {
        r.receive(N3, &[request]);
        assert_eq!(answers(&mut r), [(Some(ip(N3)), 7, 106, forever)]);
    }
    // It is told when the route is lost.
    r.with(|p, core| p.send_update(core, p.iface_order[0], Btime::ZERO, None));
    assert_eq!(answers(&mut r), []);
    r.receive(N2, &[retraction(Some(net4))]);
    let lost = answers(&mut r);
    assert!(!lost.is_empty() && lost.iter().all(|(_, _, metric, _)| *metric == INFINITY), "{lost:?}");
    r.receive(N3, &[Message::RouteRequest(Some(net(net4)))]);
    assert!(answers(&mut r).iter().any(|(_, _, metric, _)| *metric == INFINITY));

    // The answer to a request which was passed on may have come only to us.
    r.receive(N3, &[hello(2)]);
    r.receive(N2, &[hello(2), update(net4, 5, 8, 10)]);
    answers(&mut r);
    r.receive(N3, &[seqno_request(9)]);
    let is_forwarded = |(to, m): &(Option<IpAddr>, Message)| {
        *to == Some(ip(N2)) && matches!(m, Message::SeqnoRequest { seqno: Seqno(9), hop_count: 8, .. })
    };
    let (_, sent) = r.sent_updates();
    assert!(sent.iter().any(is_forwarded), "{sent:?}");
    r.receive(N2, &[update(net4, 5, 9, 10)]);
    assert_eq!(answers(&mut r), [(Some(ip(N3)), 9, 106, forever)]);

    // Neither is there an address for the next hop, so the answer is a retraction.
    let mut r = Router::new("extended next hop no;", CHANNELS);
    r.neighbor(N2, &[update(net4, 5, 7, 10)]);
    r.with(|p, _| p.ifaces[p.iface_order[0]].next_hop4 = IpAddr::NONE);
    answers(&mut r);
    r.receive(N3, &[Message::RouteRequest(Some(net(net4)))]);
    assert_eq!(answers(&mut r).iter().map(|a| (a.0, a.2)).collect::<Vec<_>>(), [(Some(ip(N3)), INFINITY)]);
}

/// A route which some routers on the link cannot use, as its next hop is of the other family, is
/// advertised there with our address.
#[test]
fn split_horizon_and_families() {
    let to = |m: Message, hop| {
        let Message::Update(u) = m else { unreachable!() };
        Message::Update(Update { next_hop: ip(hop), ..u })
    };
    let routes = [
        to(update("10.1.0.0/16", 5, 7, 10), N2),
        update("10.2.0.0/16", 5, 7, 10),
        update("2001:db8::/32", 5, 7, 10),
    ];
    for (options, updates) in [("", &["10.1.0.0/16 106"][..]), ("next hop prefer ipv6;", &[])] {
        let mut r = Router::new(&format!("{SPLIT} {options}"), CHANNELS);
        r.neighbor(N2, &routes);
        assert_eq!(r.triggered_updates().0, updates);
    }
}

/// A lost route is not unreachable any more when all neighbors know that they cannot use us (RFC 8966,
/// section 3.5.4).
#[test]
fn acknowledged_retractions() {
    let net4 = "10.1.0.0/16";
    let lose = |r: &mut Router| {
        r.receive(N2, &[retraction(Some(net4))]);
        r.lab.advance(Btime::millis(120));
        let sent = r.sent().into_iter().filter_map(|(_, m)| match m {
            Message::AckRequest { nonce, .. } => Some(Message::Ack { nonce }),
            _ => None,
        });
        sent.collect::<Vec<_>>()
    };
    // Give the daemon a chance to remove a route no neighbor can use.
    let check = |r: &mut Router, retained| {
        r.lab.advance(Btime::secs(1));
        let expected = if retained { vec!["10.1.0.0/16 unreachable [b]"] } else { vec![] };
        assert_eq!(r.routes("master4"), expected);
    };
    let start = |hears_us, fresh: bool| {
        let mut r = Router::new("", CHANNELS);
        if !fresh {
            // Outlive routes from before the link came up (four 16 s updates).
            r.lab.advance(Btime::secs(65));
        }
        r.receive(N3, &[hello(1), ihu(if hears_us { 96 } else { INFINITY })]);
        r.neighbor(N2, &[update(net4, 5, 7, 10)]);
        assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
        r
    };

    // Only a complete set of acknowledgments lets us forget the route.
    // Reply to each request before it expires and a retry gets a new nonce.
    for neighbors in [&[][..], &[N2], &[N2, N3]] {
        let mut r = start(true, false);
        let acks = lose(&mut r);
        assert_eq!(acks.len(), 1);
        for n in neighbors {
            r.receive(n, &acks);
        }
        check(&mut r, neighbors.len() < 2);
    }

    // Somebody may use us without telling that it hears us.
    let mut r = start(false, false);
    let acks = lose(&mut r);
    r.receive(N2, &acks);
    check(&mut r, true);

    // Acknowledgments of an older retraction do not count.
    let mut r = start(true, false);
    let old = lose(&mut r);
    r.receive(N2, &[update(net4, 5, 8, 10)]);
    r.lab.advance(Btime::millis(120));
    assert_eq!(r.sent_updates().0, ["10.1.0.0/16 106"]);
    let new = lose(&mut r);
    assert_ne!(old, new);
    [N2, N3].iter().for_each(|n| r.receive(n, &old));
    check(&mut r, true);

    // After a start of the link, neighbors may have older routes.
    let mut r = start(true, true);
    let acks = lose(&mut r);
    [N2, N3].iter().for_each(|n| r.receive(n, &acks));
    check(&mut r, true);

    // Nobody has ever heard about it.
    let mut r = Router::new(SPLIT, CHANNELS);
    r.lab.advance(Btime::secs(65));
    r.neighbor(N2, &[update(net4, 5, 7, 10)]);
    assert_eq!(lose(&mut r), []);
    check(&mut r, false);
}

/// Neighbors learn about a changed split horizon at once.
#[test]
fn reconfigured_split_horizon() {
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
    let mut configure = |options: &str| {
        r.lab.configure(&format!("protocol babel b {{ {CHANNELS} interface \"eth0\" {{ {options} }}; }}"));
        let (updates, others) = r.triggered_updates();
        acknowledge(&mut r, N2, &others);
        updates
    };
    assert_eq!(configure(""), ["10.1.0.0/16 65535"]);
    assert_eq!(configure("rxcost 100;"), [""; 0]);
    assert_eq!(configure("split horizon off;"), ["10.1.0.0/16 106"]);
}

/// A change of the source and a loss are sent in 200 ms, also just after another update. Other changes wait
/// for a second (RFC 8966, sections 3.1 and 3.7.2).
#[test]
fn urgent_changes() {
    let mut r = Router::new("", CHANNELS);
    let nets = ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16"];
    let soon = |r: &mut Router, m: Message| {
        r.receive(N2, &[m]);
        r.lab.advance(Btime::millis(190));
        r.sent_updates().0
    };
    r.neighbor(N2, &[update(nets[0], 5, 1, 10)]);
    r.triggered_updates();
    r.triggered_updates();
    assert_eq!(soon(&mut r, update(nets[1], 5, 1, 10)), ["10.2.0.0/16 106"]);
    assert_eq!(soon(&mut r, update(nets[2], 5, 1, 10)), [""; 0]);
    assert_eq!(soon(&mut r, update(nets[1], 6, 1, 10)), ["10.2.0.0/16 106", "10.3.0.0/16 106"]);
    assert_eq!(soon(&mut r, retraction(Some(nets[1]))), ["10.2.0.0/16 65535"]);
    // It comes back from another router.
    assert_eq!(soon(&mut r, update(nets[1], 7, 1, 10)), ["10.2.0.0/16 106"]);
    // An answer is passed on, although it is only a new number.
    let request = Message::SeqnoRequest { net: net(nets[0]), router_id: 5, seqno: Seqno(2), hop_count: 9 };
    r.receive(N3, &[hello(1), request]);
    r.sent();
    assert!(soon(&mut r, update(nets[0], 5, 2, 10)).contains(&"10.1.0.0/16 106".into()));

    // Changes all the time are not urgent.
    let mut count = 0;
    for i in 0..100 {
        r.receive(N2, &[hello(2 + i / 4), ihu(96), update(nets[3], 10 + u64::from(i), 1, 10)]);
        r.lab.advance(Btime::millis(200));
        // Others are repetitions.
        let is_for_all =
            |(to, m): &(Option<IpAddr>, Message)| to.is_none() && matches!(m, Message::Update(_));
        count += usize::from(r.sent().iter().any(is_for_all));
    }
    assert!((30..80).contains(&count), "{count}");
}

/// Observe jitter on the queued packets. Each interval includes the
/// scheduling margin for the send queue and up to 10% random delay.
#[test]
fn times_of_regular_messages() {
    let mut r = Router::new("hello interval 400 ms; update interval 1 s;", CHANNELS);
    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    let id = r.iface;
    r.with(|p, core| {
        let i = &mut p.ifaces[id];
        (i.next_hello, i.next_regular) = (core.now(), core.now());
        p.trigger_iface(core, id, false);
    });

    let mut last = [None, None];
    let mut repeated = [false; 2];
    for _ in 0..160 {
        let before = r.lab.core.now();
        r.lab.advance(Btime::millis(20));
        let now = r.lab.core.now();
        for (_, msg) in r.sent() {
            let (index, period) = match msg {
                Message::Hello { .. } => (0, Btime::millis(400)),
                Message::Update(u) if u.net.is_some() => (1, Btime::secs(1)),
                _ => continue,
            };
            if let Some(prev) = last[index].replace(now) {
                // The queue is sampled after each clock step. The deadline
                // must fall after the previous sample, even on a busy host.
                assert!(now - prev >= period * 8 / 10 && before - prev <= period);
                repeated[index] = true;
            }
        }
    }
    assert_eq!(repeated, [true; 2]);
}

/// There is one hello in a packet, and an IHU goes with each of them when some were lost or when the
/// interval gets longer (RFC 8966, sections 3.4.2, 4.6.5 and appendix B).
#[test]
fn hellos_and_their_answers() {
    let count = |r: &mut Router| {
        let sent = r.sent();
        let hellos: Vec<_> = sent.iter().filter(|m| matches!(m.1, Message::Hello { .. })).collect();
        (hellos.len(), sent.iter().filter(|m| matches!(m.1, Message::Ihu { .. })).count())
    };
    let send = |r: &mut Router| {
        let id = r.iface;
        r.with(|p, core| p.send_hello(core, id, None));
    };
    // The cost does not depend on lost hellos, as its change would cause an IHU, too.
    let mut r = Router::new("limit 1;", CHANNELS);
    let first =
        r.sent().iter().find_map(|m| if let Message::Hello { seqno, .. } = m.1 { Some(seqno) } else { None });
    (0..3).for_each(|_| send(&mut r));
    assert_eq!(count(&mut r), (1, 0));
    // No number was left out.
    let id = r.iface;
    assert_eq!(Some(r.with(|p, _| p.ifaces[id].hello_seqno)), first.map(|s| s.next().next()));

    r.receive(N2, &[hello(1), ihu(96)]);
    r.sent();
    // An IHU goes to the packet with the hello, not behind a long queue.
    r.with(|p, core| {
        p.send_hello(core, id, None);
        (0..200).for_each(|i| p.send_retraction(core, id, &net(&format!("10.1.{i}.0/24"))));
        p.neighbors.iter_mut().for_each(|(_, n)| n.ihu_countdown = 0);
        p.send_hello(core, id, None);
    });
    let sent = r.sent();
    assert!(matches!([&sent[0].1, &sent[1].1], [Message::Hello { .. }, Message::Ihu { .. }]), "{sent:?}");
    r.with(|p, _| p.neighbors.iter_mut().for_each(|(_, n)| n.ihu_countdown = 3));
    let next = |r: &mut Router| {
        send(r);
        count(r).1
    };
    assert_eq!([next(&mut r), next(&mut r), next(&mut r), next(&mut r)], [0, 0, 1, 0]);
    r.receive(N2, &[hello(3)]);
    assert_eq!([next(&mut r), next(&mut r)], [1, 1]);
    r.receive(N2, &(4..20).map(hello).collect::<Vec<_>>());
    assert_eq!([next(&mut r), next(&mut r), next(&mut r)], [0, 0, 1]);
    let options = "limit 1; hello interval 20 s;";
    r.lab.configure(&format!("protocol babel b {{ {CHANNELS} interface \"eth0\" {{ {options} }}; }}"));
    r.lab.advance(Btime::millis(120));
    assert_eq!(count(&mut r), (1, 1));
}

/// Draining a long queue must not lose updates, and adding a whole
/// table must not demote the urgent updates already in the queue.
#[test]
fn queued_updates() {
    let mut r = Router::new("", CHANNELS);
    r.sent();
    let mut nets: std::collections::BTreeSet<_> =
        (0..12800).map(|i| net(&format!("10.{}.{}.0/24", i >> 8, i & 255))).collect();
    let id = r.iface;
    r.with(|p, core| nets.iter().for_each(|n| p.send_retraction(core, id, n)));
    for (_, msg) in r.sent() {
        if let Message::Update(Update { net: Some(n), metric, .. }) = msg {
            assert_eq!(metric, INFINITY);
            assert!(nets.remove(&n), "unexpected retraction of {n}");
        }
    }
    assert_eq!(nets.len(), 0);

    r.neighbor(N2, &[update("10.1.0.0/16", 5, 7, 10)]);
    r.triggered_updates();
    r.receive(N2, &[retraction(None)]);
    r.with(|p, core| {
        p.send_update(core, id, Btime::ZERO, Some(Btime::ZERO));
        p.send_update(core, id, Btime::ZERO, None);
    });
    assert!(r.sent().iter().any(|m| matches!(m.1, Message::AckRequest { .. })));
}

/// Packets are not longer than the MTU, and all packets of that length can be received, whatever
/// is configured (RFC 8966, section 4). The highest interval of updates has another meaning.
#[test]
fn limits_of_options() {
    let id_of = |r: &mut Router, options: &str| {
        r.lab.configure(&format!("protocol babel b {{ {CHANNELS} interface \"eth0\" {{ {options} }}; }}"));
        r.with(|p, _| {
            let i = &p.ifaces[p.iface_order[0]];
            (i.body_limit, i.cf.update_interval)
        })
    };
    let mut r = Router::new("", CHANNELS);
    assert_eq!(id_of(&mut r, "tx length 9000;").0, 1500 - 48);
    assert_eq!(id_of(&mut r, "tx length 1000;").0, 1000 - 48);
    assert_eq!(id_of(&mut r, "update interval 655350 ms;").1, Btime::millis(655_340));
}

/// A request for a new number of ours is answered by one update, and others get the number when they are
/// sent for another reason (RFC 8966, section 3.7.2).
#[test]
fn new_number_of_own_networks() {
    let mut r = Router::new("", CHANNELS);
    let nets = ["10.1.0.0/16", "10.2.0.0/16"];
    r.neighbor(N2, &nets.map(|n| update(n, 5, 1, 10)));
    // As if they were from another protocol
    r.with(|p, _| {
        let own = p.router_id;
        p.tables.iter_mut().for_each(|(_, en)| (en.router_id, en.seqno, en.metric) = (own, Seqno(1), 0));
    });
    r.triggered_updates();
    let request =
        Message::SeqnoRequest { net: net(nets[0]), router_id: OWN_ID, seqno: Seqno(9), hop_count: 1 };
    r.receive(N3, &[hello(1), request]);
    r.lab.advance(Btime::millis(1200));
    let numbers = |r: &mut Router| {
        let sent = r.sent().into_iter().filter_map(|(_, m)| match m {
            Message::Update(Update { net: Some(n), seqno, .. }) => Some((n.to_string(), seqno.0)),
            _ => None,
        });
        sent.collect::<Vec<_>>()
    };
    assert_eq!(numbers(&mut r), [(nets[0].to_string(), 2)]);
    r.with(|p, core| p.send_update(core, p.iface_order[0], Btime::ZERO, None));
    let mut all = numbers(&mut r);
    all.sort();
    assert_eq!(all, nets.map(|n| (n.to_string(), 2)));
}

/// A neighbor which has asked for a route hidden by the split horizon may use it for a long time,
/// as nobody repeats the answer. Its distance has to be known for that time, otherwise we could use the
/// neighbor when our route is lost.
#[test]
fn distances_of_answers() {
    let net4 = "10.1.0.0/16";
    let forever = |m: Message| match m {
        Message::Update(u) => Message::Update(Update { interval: Btime::secs(600), ..u }),
        Message::Hello { seqno, .. } => {
            Message::Hello { is_unicast: false, seqno, interval: Btime::secs(600), timestamp: None }
        }
        Message::Ihu { to, rxcost, .. } => {
            Message::Ihu { to, rxcost, interval: Btime::secs(600), timestamps: None }
        }
        m => m,
    };
    let mut r = Router::new(SPLIT, CHANNELS);
    r.receive(N2, &[hello(1), ihu(96), update(net4, 5, 7, 10)].map(forever));
    r.receive(N3, &[hello(1), ihu(96), Message::RouteRequest(Some(net(net4)))].map(forever));
    assert_eq!(r.triggered_updates().0, ["10.1.0.0/16 106"]);
    for _ in 0..70 {
        r.lab.advance(Btime::secs(10));
    }
    // Without the split horizon, the neighbor sends the route back.
    r.receive(N3, &[update(net4, 5, 7, 202)].map(forever));
    r.receive(N2, &[retraction(Some(net4))]);
    assert_eq!(r.routes("master4"), ["10.1.0.0/16 unreachable [b]"]);
}

/// Routes which wait are used when metrics are not smoothed any more.
#[test]
fn smoothing_is_switched_off() {
    let net4 = "10.1.0.0/16";
    let mut r = Router::new("", CHANNELS);
    r.neighbor(N2, &[update(net4, 5, 1, 200)]);
    r.neighbor(N3, &[update(net4, 6, 1, 100)]);
    r.receive(N3, &[retraction(Some(net4))]);
    r.lab.advance(Btime::secs(3));
    r.receive(N3, &[update(net4, 6, 1, 100)]);
    let metric =
        |r: &mut Router| r.with(|p, _| p.tables.iter().next().unwrap().selected_route().map(|r| r.metric));
    assert_eq!(metric(&mut r), Some(296));
    let options = "interface \"eth0\" { split horizon no; };";
    r.lab.configure(&format!("protocol babel b {{ {CHANNELS} metric smoothing 0; {options} }}"));
    r.lab.advance(Btime::millis(1200));
    assert_eq!(metric(&mut r), Some(196));
}
