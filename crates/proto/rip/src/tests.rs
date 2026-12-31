//! Tests of the whole protocol. Interfaces have no sockets, so packets of
//! neighbors are passed to it directly.

use crate::changes::{Position, TableWalk, Walk};
use crate::iface::IfaceId;
use crate::neighbor::MAX_NEIGHBORS;
use crate::packet::{cmd, Block, Header, UpdateHeader};
use crate::receive::REORDERING_TIME;
use crate::send::{Changed, Destination, MAX_LOST_ASKED};
use crate::table::Validity;
use crate::{Rip, EA_METRIC, EA_TAG, RIP};
use bird_core::prelude::*;
use bird_testkit::Lab;

fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
fn net(s: &str) -> NetAddr {
    let (a, len) = s.split_once('/').unwrap();
    NetAddr::from_ipa(ip(a), len.parse().unwrap())
}

/// Router with interfaces `eth1` and `eth2`, whose networks are 10.0.1.0/24 and
/// 10.0.2.0/24.
struct Router {
    lab: Lab,
    ng: bool,
    version: u8,
}

impl Router {
    fn new(options: &str, iface: &str) -> Router {
        Router::with_config(&format!(
            "protocol rip r {{ {options} ipv4 {{ export all; }}; interface \"eth*\" {{ {iface} }}; }}"
        ))
    }
    fn with_config(config: &str) -> Router {
        let mut lab = Lab::new(&[&RIP]);
        for i in 1..=2 {
            let (a4, a6) = (format!("10.0.{i}.1/24"), format!("fe80::{i}:1/64"));
            lab.iface(&format!("eth{i}"), i, &[&a4, &a6]);
        }
        lab.configure(config);
        lab.log();
        Router {
            lab,
            ng: config.contains("rip ng"),
            version: if config.contains("version 1") { 1 } else { 2 },
        }
    }
    fn with<R>(&mut self, f: impl FnOnce(&mut Rip, &mut Core) -> R) -> R {
        let pid = self.lab.core.find_proto("r").unwrap();
        let r = self.lab.run(|core| core.with_proto::<Rip, _>(pid, f)).unwrap();
        self.lab.settle();
        r
    }
    fn iface(&mut self, index: u32) -> IfaceId {
        self.with(|p, _| p.ifaces.iter().find(|(_, i)| i.iface.index.get() == index).unwrap().0)
    }
    fn receive_packet(&mut self, index: u32, from: &str, pkt: &[u8]) {
        let id = self.iface(index);
        let port = if self.ng { 521 } else { 520 };
        let info = RxInfo {
            faddr: ip(from),
            fport: port,
            laddr: IpAddr::NONE,
            lifindex: index,
            ttl: 255,
            truncated: false,
        };
        self.with(|p, core| p.receive(core, id, pkt, &info));
    }
    /// Response with routes and their metrics.
    fn response(&mut self, index: u32, from: &str, update: Option<UpdateHeader>, routes: &[(&str, u32)]) {
        let command = if update.is_some() { cmd::UPDATE_RESPONSE } else { cmd::RESPONSE };
        let mut pkt = vec![];
        Header { command, version: if self.ng { 1 } else { self.version }, update }.write(&mut pkt);
        for (n, metric) in routes {
            Block::route(&net(n), 0, IpAddr::NONE, *metric).write(&mut pkt);
        }
        self.receive_packet(index, from, &pkt);
    }
    /// A neighbor acknowledges the last update.
    fn acknowledge(&mut self, index: u32, from: &str) {
        let id = self.iface(index);
        self.with(|p, core| {
            let (n, seq) = (p.find_neighbor(id, ip(from)).unwrap(), p.ifaces[id].seq);
            p.receive_ack(core, id, n, seq);
        });
    }
    fn pass(&mut self, seconds: usize) {
        for _ in 0..seconds {
            Lab::skip_time(Btime::secs(1));
            self.lab.wait(Btime::millis(1));
        }
    }
    fn routes(&self) -> Vec<String> {
        self.lab.routes(if self.ng { "master6" } else { "master4" })
    }
    /// Advertised metric and interfaces where it is poisoned.
    fn advert(&mut self, n: &str) -> Option<(u32, Vec<String>)> {
        self.with(|p, _| {
            let en = p.table.slot(p.table.find_slot(&net(n))?)?;
            let out = en.out.as_ref()?;
            let from = out.from.iter().map(|i| p.ifaces[*i].iface.name.to_string()).collect();
            (en.valid != Validity::Dummy).then_some((out.metric, from))
        })
    }
}

const N: &str = "10.7.0.0/16";

/// Revalidate both learned prefixes without a second response from the neighbor.
#[test]
fn reloading_a_limited_channel() {
    let config = |limit, filter: &str| {
        format!(
            r#"protocol rip r {{ ipv4 {{ import limit {limit} action disable; import {filter}; }};
                interface "eth*"; }}"#
        )
    };
    let other = "10.8.0.0/16";
    let mut r = Router::with_config(&config(2, "all"));
    r.response(1, "10.0.1.2", None, &[(N, 3), (other, 3)]);
    assert_eq!(r.routes().len(), 2);
    for n in [N, other, N] {
        r.lab.configure(&config(1, &format!("where net = {n}")));
        r.lab.advance(Btime::secs(1));
        assert_eq!(r.routes(), [format!("{n} unicast 10.0.1.2%eth1 [r]")]);
    }
    // A tighter limit must still disable RIP if both routes remain eligible.
    r.lab.configure(&config(2, "all"));
    r.lab.advance(Btime::secs(1));
    assert_eq!(r.routes().len(), 2);
    r.lab.configure(&config(1, "where net ~ 10.0.0.0/8"));
    r.lab.advance(Btime::secs(1));
    assert_eq!(r.lab.state("r"), "down");
}

#[test]
fn best_routes_are_used() {
    let mut r = Router::new("", "");
    r.response(1, "10.0.1.2", None, &[(N, 3), ("10.8.0.0/16", 15), ("10.9.0.0/16", 16)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.2%eth1 [r]"]);
    assert_eq!(r.advert(N), Some((4, vec!["eth1".into()])));
    // More of them are used at once if they are equal, and each one is hidden
    // where it comes from.
    r.response(2, "10.0.2.2", None, &[(N, 3)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.2%eth1 10.0.2.2%eth2 [r]"]);
    let from = r.advert(N).unwrap().1;
    assert_eq!((from.len(), from.contains(&"eth2".into())), (2, true));
    r.response(2, "10.0.2.3", None, &[(N, 2)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.2.3%eth2 [r]"]);
    // Worse ones are forgotten, as they come with every update.
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    r.response(2, "10.0.2.3", None, &[(N, 16)]);
    assert_eq!(r.routes(), [""; 0]);
    assert_eq!(r.advert(N), Some((16, vec![])));
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    assert_eq!(r.routes().len(), 1);
}

/// Attributes made for equal routes to one network are used for the next one if its routes
/// are the same.
#[test]
fn equal_routes_to_several_networks() {
    let mut r = Router::new("", "");
    let nets = ["10.1.0.0/16", "10.2.0.0/16", "10.3.0.0/16", "10.4.0.0/16", "10.5.0.0/16"];
    r.response(1, "10.0.1.2", None, &[(nets[0], 3), (nets[1], 3), (nets[3], 3)]);
    r.response(1, "10.0.1.3", None, &[(nets[2], 3), (nets[3], 3)]);
    let mut pkt = vec![];
    Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut pkt);
    for (n, tag) in nets.iter().zip([0, 0, 0, 0, 7]) {
        Block::route(&net(n), tag, IpAddr::NONE, 3).write(&mut pkt);
    }
    r.receive_packet(2, "10.0.2.2", &pkt);
    assert_eq!(
        r.routes(),
        [
            "10.1.0.0/16 unicast 10.0.1.2%eth1 10.0.2.2%eth2 [r]",
            "10.2.0.0/16 unicast 10.0.1.2%eth1 10.0.2.2%eth2 [r]",
            "10.3.0.0/16 unicast 10.0.1.3%eth1 10.0.2.2%eth2 [r]",
            "10.4.0.0/16 unicast 10.0.1.2%eth1 10.0.1.3%eth1 10.0.2.2%eth2 [r]",
            "10.5.0.0/16 unicast 10.0.2.2%eth2 [r]",
        ]
    );
    // The tag is the one of the first route, whatever others have.
    pkt.clear();
    Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut pkt);
    Block::route(&net(nets[4]), 7, IpAddr::NONE, 3).write(&mut pkt);
    Block::route(&net(nets[2]), 7, IpAddr::NONE, 3).write(&mut pkt);
    r.receive_packet(1, "10.0.1.3", &pkt);
    r.with(|p, core| {
        let tag = |core: &Core, n: &str| {
            let (_, t) = core.tables.iter().next().unwrap();
            t.fib.find(&net(n)).unwrap().routes[0].attrs.eattrs.get_int(EA_TAG, 99)
        };
        assert_eq!((tag(core, nets[4]), tag(core, nets[2])), (7, 7));
        // Attributes are not kept after the hook.
        assert!(p.last_update.is_none());
    });
    // Routes which differ just by the tag
    pkt.clear();
    Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut pkt);
    for (n, tag) in nets.iter().zip([4, 4, 5, 0, 6]) {
        Block::route(&net(n), tag, IpAddr::NONE, 1).write(&mut pkt);
    }
    r.receive_packet(1, "10.0.1.2", &pkt);
    let (_, table) = r.lab.core.tables.iter().next().unwrap();
    let tag = |n: &str| table.fib.find(&net(n)).unwrap().routes[0].attrs.eattrs.get_int(EA_TAG, 99);
    assert_eq!(nets.map(tag), [4, 4, 5, 0, 6]);
}

/// The tag has to be preserved and advertised with a route (RFC 2453 4.2), also when there is
/// another route with the same metric but with another tag.
#[test]
fn tags_of_multipath_routes() {
    let mut r = Router::new("", "");
    let response = |r: &mut Router, index, from, tag, metric| {
        let mut pkt = vec![];
        Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut pkt);
        Block::route(&net(N), tag, IpAddr::NONE, metric).write(&mut pkt);
        r.receive_packet(index, from, &pkt);
    };
    let sent = |r: &mut Router| {
        r.with(|p, _| p.table.iter().next().unwrap().out.as_ref().map(|a| (a.metric, a.tag)))
    };
    response(&mut r, 1, "10.0.1.2", 5, 3);
    response(&mut r, 2, "10.0.2.2", 7, 3);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.2%eth1 10.0.2.2%eth2 [r]"]);
    assert_eq!(sent(&mut r), Some((4, 5)));
    response(&mut r, 1, "10.0.1.2", 6, 3);
    assert_eq!(sent(&mut r), Some((4, 6)));
    // The other one is the first now.
    response(&mut r, 1, "10.0.1.2", 6, 16);
    assert_eq!(sent(&mut r), Some((4, 7)));
}

/// A route of a neighbor which is not there any more does not compete with a worse one,
/// although the main timer has not removed it yet.
#[test]
fn route_of_a_lost_neighbor() {
    let mut r = Router::new("", "");
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    r.with(|p, core| {
        let lost = p.neighbors.iter().next().unwrap().0;
        p.remove_neighbor(core, lost);
    });
    r.response(2, "10.0.2.2", None, &[(N, 5)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.2.2%eth2 [r]"]);
}

#[test]
fn single_route_without_ecmp() {
    let mut r = Router::new("ecmp off;", "");
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    r.response(2, "10.0.2.2", None, &[(N, 3)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.2%eth1 [r]"]);
    // The other one replaces it at once.
    r.response(1, "10.0.1.2", None, &[(N, 16)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.2.2%eth2 [r]"]);
}

#[test]
fn routes_expire() {
    let mut r = Router::new("", "update time 1; timeout time 1;");
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    assert_eq!(r.routes().len(), 1);
    r.lab.run_until("expiration", |core| core.tables.iter().all(|(_, t)| t.fib.iter().next().is_none()));
    assert_eq!(r.advert(N), Some((16, vec![])));
}

/// A shorter timeout can remove a neighbor before its routes expire.
/// Only the surviving neighbor's routes count towards the new limit.
#[test]
fn routes_of_an_expired_neighbor() {
    let mut r = Router::new("", "timeout time 180;");
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    r.lab.advance(Btime::secs(50));
    r.response(2, "10.0.2.2", None, &[("10.8.0.0/16", 3)]);
    assert_eq!(r.routes().len(), 2);
    let shorter = r#"protocol rip r { ipv4 { export all; import limit 1 action disable; };
        interface "eth*" { timeout time 40; }; }"#;
    r.lab.configure(shorter);
    r.lab.advance(Btime::secs(2));
    assert_eq!(r.lab.state("r"), "up");
    assert_eq!(r.routes(), ["10.8.0.0/16 unicast 10.0.2.2%eth2 [r]"]);
}

/// Neighbors on demand circuits do not repeat routes, so none is forgotten.
#[test]
fn alternatives_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit; timeout time 1;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    r.response(1, "10.0.1.2", update(true, 1), &[(N, 3)]);
    r.response(2, "10.0.2.2", update(true, 1), &[(N, 5)]);
    r.response(1, "10.0.1.3", update(true, 1), &[(N, 4)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.2%eth1 [r]"]);
    r.lab.wait(Btime::millis(1100));
    r.response(1, "10.0.1.2", update(false, 2), &[(N, 16)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.3%eth1 [r]"]);
    // A new table without the route: the old one expires.
    r.response(1, "10.0.1.3", update(true, 2), &[]);
    r.lab.run_until("expiration", |core| {
        core.tables
            .iter()
            .any(|(_, t)| t.fib.iter().any(|n| n.routes.iter().any(|r| r.attrs.from == ip("10.0.2.2"))))
    });
}

#[test]
fn lost_interface() {
    let mut r = Router::new("", "");
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    r.response(2, "10.0.2.2", None, &[(N, 3), ("10.8.0.0/16", 1)]);
    r.lab.iface_delete("eth2");
    r.lab.run_until("removal of the route", |core| {
        core.tables.iter().all(|(_, t)| t.fib.iter().filter(|n| !n.routes.is_empty()).count() <= 1)
    });
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.2%eth1 [r]"]);
}

#[test]
fn missing_masks_use_the_senders_subnet() {
    let mut r = Router::new("", "");
    // Two local addresses match the sender. The more specific one is /24.
    r.lab.iface("eth1", 1, &["10.0.0.1/16", "10.0.1.1/24"]);
    r.response(1, "10.0.1.2", None, &[("0.0.0.0/0", 3), ("172.17.1.0/32", 3)]);
    r.response(
        1,
        "10.0.1.2",
        None,
        &[
            ("10.0.3.0/0", 2),
            ("10.0.3.7/0", 2),
            ("172.16.0.0/0", 2),
            // An ambiguous withdrawal must affect neither the host nor the default.
            ("172.17.1.0/0", 16),
            ("192.0.2.0/25", 1),
        ],
    );
    assert_eq!(
        r.routes(),
        [
            "0.0.0.0/0 unicast 10.0.1.2%eth1 [r]",
            "10.0.3.0/24 unicast 10.0.1.2%eth1 [r]",
            "10.0.3.7/32 unicast 10.0.1.2%eth1 [r]",
            "172.16.0.0/16 unicast 10.0.1.2%eth1 [r]",
            "172.17.1.0/32 unicast 10.0.1.2%eth1 [r]",
            "192.0.2.0/25 unicast 10.0.1.2%eth1 [r]",
        ]
    );
}

#[test]
fn a_peer_address_is_not_a_subnet_mask() {
    for addr in ["10.0.1.1 peer 10.0.1.2/32", "10.0.1.1/0"] {
        let mut r = Router::new("", "");
        r.lab.iface("eth3", 3, &[addr]);
        r.response(3, "10.0.1.2", None, &[("10.0.3.0/32", 3)]);
        r.response(3, "10.0.1.2", None, &[("10.0.3.0/0", 16), ("172.16.0.0/0", 1)]);
        assert_eq!(r.routes(), ["10.0.3.0/32 unicast 10.0.1.2%eth3 [r]"], "{addr}");
    }

    let mut r = Router::new("", "");
    r.lab.iface("eth3", 3, &["10.0.1.1/31"]);
    r.response(3, "10.0.1.0", None, &[("10.0.3.0/0", 2)]);
    assert_eq!(r.routes(), ["10.0.3.0/31 unicast 10.0.1.0%eth3 [r]"]);
}

#[test]
fn first_version() {
    let mut r = Router::new("", "version 1;");
    // The default check of fields which have to be zero accepts normal packets.
    r.response(1, "10.0.1.2", None, &[]);
    let pkt = [&[2, 1, 0, 0, 0, 2, 0, 0, 10, 0, 0, 0][..], &[0; 8], &[0, 0, 0, 1]].concat();
    r.receive_packet(1, "10.0.1.2", &pkt);
    assert_eq!(r.routes(), ["10.0.0.0/8 unicast 10.0.1.2%eth1 [r]"]);
}

#[test]
fn next_generation() {
    let mut r = Router::with_config("protocol rip ng r { ipv6 { export all; }; interface \"eth*\"; }");
    r.response(1, "fe80::1:2", None, &[("2001:db8::/32", 3)]);
    assert_eq!(r.routes(), ["2001:db8::/32 unicast fe80::1:2%eth1 [r]"]);
    r.response(1, "2001:db8::1", None, &[("2001:db8:1::/48", 3)]);
    assert_eq!(r.routes().len(), 1);
    assert!(r.lab.log()[0].ends_with("Bad packet from 2001:db8::1 via eth1 - wrong src address (0)"));
}

/// Protocols of both versions with the same port do not wait for each other.
#[test]
fn locks_of_versions() {
    let mut lab = Lab::new(&[&RIP]);
    lab.iface("eth1", 1, &["10.0.1.1/24", "fe80::1/64"]);
    let rip = |ng: &str, name: &str, channel: &str| {
        format!("protocol rip {ng} {name} {{ {channel}; interface \"eth1\" {{ port 1520; }}; }}")
    };
    lab.configure(&[rip("", "a", "ipv4"), rip("ng", "b", "ipv6"), rip("", "c", "ipv4")].concat());
    // A socket cannot be opened on a simulated interface, which everybody tries who
    // has got a lock.
    let log = lab.log().join("\n");
    let has_tried = |name: &str| log.contains(&format!("{name}: Cannot open socket for eth1"));
    assert!(has_tried("a") && has_tried("b") && !has_tried("c"), "{log}");
}

#[test]
fn templates() {
    let r = Router::with_config(
        "template rip t { infinity 100; ipv4; interface \"eth1\" { metric 5; }; }
         protocol rip r from t { interface \"eth2\"; }",
    );
    let p = r.lab.core.proto_ref::<Rip>(r.lab.core.find_proto("r").unwrap()).unwrap();
    assert_eq!(p.conf().infinity, 100);
    let ifaces: Vec<_> = p.ifaces.iter().map(|(_, i)| i.iface.name.to_string()).collect();
    assert_eq!(ifaces, ["eth2"]);
}

/// Anything received leaves the protocol working.
#[test]
fn mutated_packets() {
    let mut r = Router::new("", "version only no;");
    let mut valid = vec![];
    Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut valid);
    for (n, metric) in [(N, 1), ("10.8.0.0/16", 16), ("0.0.0.0/0", 2), ("10.9.9.9/32", 7)] {
        Block::route(&net(n), 5, ip("10.0.1.9"), metric).write(&mut valid);
    }
    let mut seed = 11u64;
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
        if random(10) == 0 {
            pkt.truncate(random(pkt.len()));
        }
        r.receive_packet(1, ["10.0.1.2", "10.0.1.3"][k % 2], &pkt);
    }
    r.response(1, "10.0.1.4", None, &[("192.168.77.0/24", 1)]);
    assert!(r.routes().contains(&"192.168.77.0/24 unicast 10.0.1.4%eth1 [r]".to_string()));
}

impl Router {
    /// Networks which a triggered update of an interface would contain, sorted.
    fn triggered(&mut self, index: u32) -> Vec<String> {
        let id = self.iface(index);
        self.with(|p, _| {
            let Some(since) = p.ifaces[id].want_triggered else { return vec![] };
            let mut list: Vec<_> = p.changes.since(&p.table, since).map(|en| en.addr.to_string()).collect();
            list.sort();
            list
        })
    }
    /// The interface has sent its triggered update.
    fn forget_triggered(&mut self, index: u32) {
        let id = self.iface(index);
        self.with(|p, _| {
            p.ifaces[id].want_triggered = None;
            p.is_triggered = false;
        });
    }
    fn set_active(&mut self, index: u32, is_active: bool) {
        let id = self.iface(index);
        self.with(|p, core| {
            if is_active {
                p.start_iface(core, id)
            } else {
                p.stop_iface(core, id)
            }
            // Nothing is sent by itself.
            p.ifaces[id].next_triggered = Btime::INFINITY;
        });
    }
}

/// Every interface has its own part of changes.
#[test]
fn triggered_updates() {
    let mut r = Router::new("", "");
    [1, 2].iter().for_each(|i| r.set_active(*i, true));
    [1, 2].iter().for_each(|i| r.forget_triggered(*i));
    let change = |r: &mut Router, n: &str, metric| r.response(1, "10.0.1.2", None, &[(n, metric)]);
    change(&mut r, "10.1.0.0/16", 1);
    change(&mut r, "10.2.0.0/16", 1);
    assert_eq!((r.triggered(1), r.triggered(2).len()), (vec!["10.1.0.0/16".into(), "10.2.0.0/16".into()], 2));
    r.forget_triggered(1);
    change(&mut r, "10.3.0.0/16", 1);
    change(&mut r, "10.1.0.0/16", 16);
    assert_eq!((r.triggered(1), r.triggered(2).len()), (vec!["10.1.0.0/16".into(), "10.3.0.0/16".into()], 3));

    // An interface which starts now has to hear about everything what follows.
    r.set_active(2, false);
    change(&mut r, "10.4.0.0/16", 1);
    assert_eq!((r.triggered(1).len(), r.triggered(2).len()), (3, 0));
    r.set_active(2, true);
    change(&mut r, "10.5.0.0/16", 1);
    assert_eq!((r.triggered(1).len(), r.triggered(2)), (4, vec!["10.5.0.0/16".into()]));
    // Nobody needs old changes.
    [1, 2].iter().for_each(|i| r.forget_triggered(*i));
    change(&mut r, "10.6.0.0/16", 1);
    assert_eq!(r.triggered(1), ["10.6.0.0/16"]);
    assert_eq!(r.with(|p, _| p.changes.len()), 1);

    // A regular update contains them all, and later ones are triggered again.
    let id = r.iface(1);
    r.with(|p, core| {
        p.ifaces[id].next_regular = core.now();
        p.schedule_update(core, id);
    });
    r.lab.run_until("a regular update", |core| {
        core.proto_ref::<Rip>(core.find_proto("r").unwrap()).is_some_and(|p| p.ifaces[id].want_triggered.is_none())
    });
    change(&mut r, "10.7.0.0/16", 1);
    assert_eq!((r.triggered(1), r.triggered(2).len()), (vec!["10.7.0.0/16".into()], 2));
}

/// There is a random time from 1 to 5 s between triggered updates (RFC 2453 3.10.1, RFC 2080
/// 2.5.1), and none when a regular one is due.
#[test]
fn intervals_of_triggered_updates() {
    // The other limit is for quick updates.
    for (update_time, limits) in [(100, 1.0..=5.0), (4, 1.0..=2.0), (1, 0.5..=0.5)] {
        let mut r = Router::new("", &format!("update time {update_time};"));
        r.set_active(1, true);
        let id = r.iface(1);
        let mut delays = vec![];
        for round in 0..30 {
            r.with(|p, core| {
                p.ifaces[id].next_triggered = core.now();
                p.ifaces[id].next_regular = core.now() + Btime::secs(50);
            });
            r.response(2, "10.0.2.2", None, &[(N, 1 + round % 2)]);
            assert_eq!(r.triggered(1).len(), 1);
            let before = r.with(|_, core| core.now());
            Lab::skip_time(Btime::millis(100));
            r.lab.run_until("a triggered update", |core| {
                core.proto_ref::<Rip>(core.find_proto("r").unwrap()).unwrap().ifaces[id]
                    .want_triggered
                    .is_none()
            });
            // It was sent between these times.
            let (next, now) = r.with(|p, core| (p.ifaces[id].next_triggered, core.now()));
            delays.push([before, now].map(|t| (next - t).to_us() as f64 / 1e6));
        }
        let is_right = |[from, to]: &[f64; 2]| from >= limits.start() && to <= limits.end();
        assert!(delays.iter().all(is_right), "{update_time}: {delays:?}");
        assert!(update_time < 100 || delays.iter().any(|d| d[0] < 4.0), "{delays:?}");
    }
}

/// One interface cannot send anything, while routes are changing all the time.
#[test]
fn many_changes() {
    let mut r = Router::new("", "");
    [1, 2].iter().for_each(|i| r.set_active(*i, true));
    [1, 2].iter().for_each(|i| r.forget_triggered(*i));
    let name = |i: u32| format!("10.{}.{}.0/24", 100 + i / 256, i % 256);
    let change = |r: &mut Router, range: std::ops::Range<u32>, metric| {
        for i in range {
            r.response(1, "10.0.1.2", None, &[(&name(i), metric)]);
        }
    };
    let sorted = |ranges: [std::ops::Range<u32>; 2]| {
        let mut list: Vec<_> = ranges.into_iter().flatten().map(name).collect();
        list.sort();
        list
    };
    change(&mut r, 0..200, 1);
    for metric in 1..40 {
        r.forget_triggered(2);
        change(&mut r, 100..150, 2 + metric % 5);
        change(&mut r, 300..320, 2 + metric % 5);
        assert_eq!(r.triggered(1), sorted([0..200, 300..320]), "{metric}");
        assert_eq!(r.triggered(2), sorted([100..150, 300..320]), "{metric}");
    }
    assert!(r.with(|p, _| p.changes.len()) < 2000);
}

/// A walk continues from the last entry returned by the previous one.
#[test]
fn parts_of_the_table() {
    let mut r = Router::new("", "");
    let names: Vec<_> = (0..100).map(|i| format!("10.{i}.0.0/16")).collect();
    let routes: Vec<_> = names.iter().map(|n| (&n[..], 1)).collect();
    routes.chunks(20).for_each(|part| r.response(1, "10.0.1.2", None, part));
    r.with(|p, _| {
        // In the order of memory, with some free places
        (3..100).step_by(7).for_each(|i| _ = p.table.remove_slot(i));
        let all: Vec<_> = p.table.slots().filter_map(|i| Some(p.table.slot(i)?.addr.to_string())).collect();
        assert_eq!(all.len(), 86);
        for size in [1, 2, 15, 16, 17, 40, 101] {
            let (mut pos, mut seen) = (0, vec![]);
            loop {
                let mut walk = TableWalk::new(&p.table, pos);
                seen.extend(walk.by_ref().take(size).map(|en| en.addr.to_string()));
                if walk.next().is_none() {
                    break;
                }
                let Position::Table(c) = walk.last_position() else { panic!("position of another walk") };
                pos = c;
            }
            assert_eq!(seen, all, "{size}");
        }
    });
}

/// Everybody gets the table soon, but it is not sent for each of many requests.
#[test]
fn flood_of_requests() {
    let mut r = Router::new("debug { packets, events };", "");
    r.set_active(1, true);
    let nets: Vec<_> = (0..100).map(|i| format!("10.7.{i}.0/24")).collect();
    let routes: Vec<_> = nets.iter().map(|n| (&n[..], 3)).collect();
    routes.chunks(25).for_each(|part| r.response(2, "10.0.2.2", None, part));
    let mut pkt = vec![];
    Header { command: cmd::REQUEST, version: 2, update: None }.write(&mut pkt);
    Block::whole_table(false, 16).write(&mut pkt);
    let sent = |r: &mut Router, text| r.lab.log().iter().filter(|l| l.contains(text)).count();
    // Many neighbors have started just now.
    for i in 2..22 {
        r.receive_packet(1, &format!("10.0.1.{i}"), &pkt);
    }
    assert_eq!(sent(&mut r, "Sending response via eth1"), 20);
    for i in 0..1000 {
        r.receive_packet(1, &format!("10.0.1.{}", 2 + i % 200), &pkt);
    }
    // The computer may be slow.
    assert!(sent(&mut r, "Sending response via eth1") < 10);
    Lab::skip_time(Btime::millis(1100));
    r.lab.wait(Btime::millis(1));
    assert_eq!(sent(&mut r, "Sending regular updates for eth1"), 1);
}

/// Nothing is repeated on demand circuits, so a neighbor whose request came during another
/// transmission has to get the table after that.
#[test]
fn request_during_transmission() {
    let mut r = Router::new("", "demand circuit;");
    let id = r.iface(1);
    r.with(|p, core| p.start_iface(core, id));
    let update = Some(UpdateHeader { flush: true, seq: 1 });
    r.response(1, "10.0.1.2", update, &[(N, 3)]);
    r.response(1, "10.0.1.3", update, &[]);
    let asking = r.with(|p, _| {
        *p.ifaces[id].neighbors.iter().find(|n| p.neighbors[**n].addr == ip("10.0.1.3")).unwrap()
    });
    let is_answered = |p: &Rip| p.ifaces[id].session.as_ref().is_some_and(|s| s.is_whole_for(Some(asking)));

    // Just one of them has acknowledged the first update.
    r.with(|p, core| {
        let (other, seq) = (p.ifaces[id].neighbors[0], p.ifaces[id].seq);
        p.receive_ack(core, id, other, seq);
        assert!(p.ifaces[id].session.is_some() && !is_answered(p));
    });
    let mut pkt = vec![];
    Header { command: cmd::UPDATE_REQUEST, version: 2, update: Some(UpdateHeader::default()) }
        .write(&mut pkt);
    Block::whole_table(false, 16).write(&mut pkt);
    r.receive_packet(1, "10.0.1.3", &pkt);
    let mut acknowledge = || {
        r.with(|p, core| {
            let seq = p.ifaces[id].seq;
            p.ifaces[id].neighbors.clone().iter().for_each(|n| p.receive_ack(core, id, *n, seq));
            is_answered(p)
        })
    };
    assert!((0..5).any(|_| acknowledge()), "the request was forgotten");

    // Repeated while the answer is being sent, it is not a reason to send it twice.
    r.receive_packet(1, "10.0.1.3", &pkt);
    r.with(|p, _| assert!(!p.neighbors[asking].needs_table));
}

/// Routes with the same attributes share what is advertised, unless they were learned
/// elsewhere. Every wrong value is reported.
#[test]
fn shared_adverts() {
    let mut r = Router::new("", "");
    let nets = [N, "10.8.0.0/16", "10.9.0.0/16"];
    r.response(1, "10.0.1.2", None, &nets.map(|n| (n, 3)));
    let shared = |r: &mut Router, n: &str| {
        r.with(|p, _| p.table.slot(p.table.find_slot(&net(n)).unwrap()).unwrap().out.clone().unwrap())
    };
    let first = shared(&mut r, N);
    assert!(nets.iter().all(|n| Rc::ptr_eq(&shared(&mut r, n), &first)));

    r.with(|p, core| {
        let route =
            |core: &Core| core.tables.iter().find_map(|(_, t)| t.fib.find(&net(N))?.routes.first().cloned());
        let route = route(core).unwrap();
        // The next one has not come from any neighbor of this protocol.
        for n in [N, "10.99.0.0/16", N] {
            p.route_notify(core, &net(n), Some(&route));
        }
        let mut a = (*route.attrs).clone();
        a.eattrs.set_int(EA_METRIC, 0, EaType::Int, 17);
        let wrong = Rte { attrs: core.rta_intern(a), ..route };
        for n in nets {
            p.route_notify(core, &net(n), Some(&wrong));
        }
    });
    assert_eq!(r.advert("10.99.0.0/16"), Some((4, vec![])));
    assert_eq!(r.advert(N), Some((16, vec!["eth1".into()])));
    let log = r.lab.log();
    assert_eq!(log.iter().filter(|l| l.contains("Invalid rip_metric value 17")).count(), 3, "{log:?}");
}

/// A packet has a metric from 1 to the infinity, whatever filters do.
#[test]
fn zero_metric_is_not_sent() {
    let mut r = Router::new("", "");
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    r.with(|p, core| {
        let route =
            core.tables.iter().find_map(|(_, t)| t.fib.find(&net(N))?.routes.first().cloned()).unwrap();
        let mut a = (*route.attrs).clone();
        a.eattrs.set_int(EA_METRIC, 0, EaType::Int, 0);
        let route = Rte { attrs: core.rta_intern(a), ..route };
        p.route_notify(core, &net(N), Some(&route));
    });
    assert_eq!(r.advert(N), Some((1, vec!["eth1".into()])));
}

/// Usually, there is one route in an entry. A better one replaces it without a longer list,
/// which would stay there.
#[test]
fn lists_of_routes_stay_short() {
    let mut r = Router::new("", "");
    let mut check = |index, from, metric, count| {
        r.response(index, from, None, &[(N, metric)]);
        r.with(|p, _| {
            let en = p.table.slot(p.table.find_slot(&net(N)).unwrap()).unwrap();
            assert_eq!((en.routes.len(), en.routes.capacity()), (count, count), "{from} {metric}");
            let known: u32 = p.neighbors.iter().map(|(_, n)| n.routes).sum();
            assert_eq!(known as usize, count);
        });
    };
    check(1, "10.0.1.2", 5, 1);
    check(1, "10.0.1.3", 4, 1);
    check(2, "10.0.2.2", 3, 1);
    // A worse one is not needed, an equal one is.
    check(1, "10.0.1.2", 6, 1);
    check(1, "10.0.1.2", 3, 2);
    check(2, "10.0.2.2", 2, 1);
    // There is no list after the end of the route.
    check(1, "10.0.1.2", 16, 1);
    check(2, "10.0.2.2", 16, 0);
}

/// Old packets of a neighbor which is not heard any more are refused.
#[test]
fn replay_after_a_loss_of_the_neighbor() {
    let auth = "update time 1; timeout time 1; authentication cryptographic; password \"abc\" { id 7; };";
    let mut r = Router::new("", auth);
    let id = r.iface(1);
    let cf = r.with(|p, _| p.ifaces[id].cf.clone());
    let packet = |seq| {
        let mut pkt = vec![];
        Header { command: cmd::RESPONSE, version: 2, update: None }.write(&mut pkt);
        let pos = pkt.len();
        pkt.resize(pos + crate::packet::BLOCK_LENGTH, 0);
        Block::route(&net(N), 0, IpAddr::NONE, 1).write(&mut pkt);
        assert!(crate::auth::seal(&cf, &mut pkt, pos, seq, Btime::secs(1000)));
        pkt
    };
    r.receive_packet(1, "10.0.1.2", &packet(100));
    assert_eq!(r.routes().len(), 1);
    let pid = r.lab.core.find_proto("r").unwrap();
    r.lab.run_until("expiration of the neighbor", |core| {
        core.proto_ref::<Rip>(pid).is_some_and(|p| p.neighbors.iter().next().is_none())
    });
    r.receive_packet(1, "10.0.1.2", &packet(99));
    assert_eq!(r.routes(), [""; 0]);
    let text = "Authentication failed for 10.0.1.2 on eth1 - lower sequence number (rcv 99, old 100)";
    assert!(r.lab.log().iter().any(|l| l.ends_with(text)));
    // It may have been restarted, and then it starts from zero.
    r.receive_packet(1, "10.0.1.2", &packet(0));
    assert_eq!(r.routes().len(), 1);
}

/// Somebody has to know when a key expires, above all when it is the last one (RFC 4822 5.1).
#[test]
fn messages_about_expired_keys() {
    let auth = "authentication cryptographic; password \"abc\" { id 7; };";
    for (option, end) in [
        ("", "the expired key 7 is used until there is another one"),
        ("authentication fail secure;", "the expired key 7 is not used"),
    ] {
        let mut r = Router::new("", &format!("{auth} {option}"));
        r.set_active(1, true);
        let id = r.iface(1);
        let mut set_keys = |keys: &[(u32, i64)]| {
            r.with(|p, core| {
                let mut cf = (*p.ifaces[id].cf).clone();
                let first = cf.passwords[0].clone();
                let key = |(id, ms): &(u32, i64)| {
                    let to = core.now_real() + Btime::millis(*ms);
                    bird_core::password::Password { id: *id, generate_to: to, accept_to: to, ..first.clone() }
                };
                cf.passwords = keys.iter().map(key).collect();
                p.ifaces[id].cf = Rc::new(cf);
                p.main_timer(core);
            });
            r.lab.wait(Btime::millis(600));
            r.lab.log().into_iter().filter(|l| l.contains(" key")).collect::<Vec<_>>()
        };
        // Old keys are not worth a message, only that there is no valid one.
        let missing = format!("r: No valid key for authentication on eth1, {end}");
        assert_eq!(
            set_keys(&[(3, -10_000), (7, 300), (8, 100_000)]),
            ["r: Authentication key 7 on eth1 has expired"]
        );
        assert_eq!(
            set_keys(&[(3, -10_000), (7, 300)]),
            ["r: Authentication key 7 on eth1 has expired", &missing]
        );
        assert_eq!(set_keys(&[(3, -10_000), (7, -5_000)]), [""; 0]);
        assert_eq!(set_keys(&[(8, 100_000)]), [""; 0]);
        assert_eq!(set_keys(&[(3, -10_000), (7, -5_000)]), [missing]);
    }
}

/// Datagrams may come repeatedly and in another order.
#[test]
fn delayed_updates_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit; timeout time 1;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    let other = "10.8.0.0/16";
    r.response(1, "10.0.1.2", update(true, 0xffff), &[(N, 1)]);
    r.response(1, "10.0.1.2", update(false, 1), &[(other, 1)]);
    // The first one was repeated in the meantime. It must not say that the other route
    // does not exist.
    r.response(1, "10.0.1.2", update(true, 0), &[(N, 3)]);
    assert_eq!(r.advert(N).unwrap().0, 2);
    r.lab.wait(Btime::millis(1500));
    r.with(|p, core| p.main_timer(core));
    assert_eq!(r.routes().len(), 2);
    // Neither does an old request make the old update a new one.
    let mut request = vec![];
    Header { command: cmd::UPDATE_REQUEST, version: 2, update: update(false, 0) }.write(&mut request);
    Block::whole_table(false, 16).write(&mut request);
    r.receive_packet(1, "10.0.1.2", &request);
    // The answer has two packets.
    (0..2).for_each(|_| r.acknowledge(1, "10.0.1.2"));
    r.response(1, "10.0.1.2", update(true, 0), &[(N, 3)]);
    assert_eq!(r.advert(N).unwrap().0, 2);
    // A neighbor which was restarted has another number, but the last packets from the time
    // before may still come.
    r.response(1, "10.0.1.2", update(true, 7000), &[(N, 3)]);
    assert_eq!(r.advert(N).unwrap().0, 4);
    r.response(1, "10.0.1.2", update(false, 1), &[(N, 1)]);
    assert_eq!(r.advert(N).unwrap().0, 4);
    r.response(1, "10.0.1.2", update(true, 2), &[]);
    r.lab.wait(Btime::millis(1500));
    r.with(|p, core| p.main_timer(core));
    assert_eq!(r.advert(N).unwrap().0, 4);
    // The original counts from zero, which may be close to the last number for a while.
    r.response(1, "10.0.1.2", update(true, 1000), &[(N, 3)]);
    r.response(1, "10.0.1.2", update(true, 990), &[(N, 5)]);
    assert_eq!(r.advert(N).unwrap().0, 4);
    Lab::skip_time(REORDERING_TIME);
    r.lab.settle();
    r.response(1, "10.0.1.2", update(true, 990), &[(N, 5)]);
    assert_eq!(r.advert(N).unwrap().0, 6);
    // Repeated with the same number, as RFC 2091 says, it is acknowledged again.
    let from = r.iface(1);
    let is_old = r.with(|p, core| {
        let n = p.find_neighbor(from, ip("10.0.1.2")).unwrap();
        p.is_old_update(core, n, 990)
    });
    assert!(!is_old);
}

/// Numbers of authentication on a demand circuit follow the clock, also in repeated packets.
#[test]
fn authentication_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit; authentication cryptographic; password \"secret\";");
    r.set_active(1, true);
    let id = r.iface(1);
    let number = |r: &mut Router| r.with(|p, core| (p.ifaces[id].auth_seq, core.now_real().to_s() as u32));
    for _ in 0..50 {
        r.with(|p, core| p.send_table(core, id, p.ifaces[id].everybody(), None));
    }
    let (sent, now) = number(&mut r);
    assert!((now - 1..=now).contains(&sent), "{sent} at {now}");
    // The packet was sent some time ago and it is repeated now.
    r.with(|p, _| p.ifaces[id].auth_seq = now - 100);
    Lab::skip_time(Btime::secs(10));
    r.lab.settle();
    r.with(|p, core| p.retry_timer(core, id));
    let (sent, now) = number(&mut r);
    assert!((now - 1..=now).contains(&sent), "{sent} at {now}");
}

/// Tables of all known neighbors on a demand circuit are requested until they come.
#[test]
fn requests_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    r.set_active(1, true);
    let id = r.iface(1);
    let missing = |r: &mut Router| r.with(|p, _| (p.ifaces[id].request.is_some(), p.unheard_neighbors(id)));
    assert_eq!(missing(&mut r), (true, vec![]));
    let ack = |r: &mut Router, from| {
        let mut pkt = vec![];
        Header { command: cmd::UPDATE_ACK, version: 2, update: update(false, 0) }.write(&mut pkt);
        r.receive_packet(1, from, &pkt);
    };
    ack(&mut r, "10.0.1.2");
    ack(&mut r, "10.0.1.3");
    r.response(1, "10.0.1.2", update(true, 0), &[]);
    assert_eq!(missing(&mut r), (true, vec![ip("10.0.1.3")]));
    r.response(1, "10.0.1.3", update(true, 0), &[]);
    assert_eq!(missing(&mut r), (false, vec![]));
    // Its first sign of life may come later.
    ack(&mut r, "10.0.1.4");
    assert_eq!(missing(&mut r), (true, vec![ip("10.0.1.4")]));
    r.response(1, "10.0.1.4", update(true, 0), &[]);

    // One which was lost has to be asked although there are others.
    let down = bird_core::bfd::BfdStatus { down: true, ..Default::default() };
    r.with(|p, core| {
        let lost = p.find_neighbor(id, ip("10.0.1.3")).unwrap();
        p.bfd_notify(core, lost, down);
    });
    assert_eq!(missing(&mut r), (true, vec![ip("10.0.1.3")]));
    r.response(1, "10.0.1.3", update(true, 1), &[]);
    assert_eq!(missing(&mut r), (false, vec![]));
}

#[test]
fn many_lost_neighbors() {
    let mut r = Router::with_config(
        "protocol rip ng r { debug { packets }; ipv6 { export all; }; interface \"eth*\" { demand circuit; bfd; }; }",
    );
    r.set_active(1, true);
    let id = r.iface(1);
    let down = bird_core::bfd::BfdStatus { down: true, ..Default::default() };
    let addr = |i: usize| format!("fe80::5:{i:x}");
    let lose = |r: &mut Router, numbers: std::ops::Range<usize>| {
        for i in numbers {
            r.response(1, &addr(i), Some(UpdateHeader { flush: true, seq: 1 }), &[]);
            r.with(|p, core| {
                let n = p.find_neighbor(id, ip(&addr(i))).unwrap();
                p.bfd_notify(core, n, down);
            });
        }
    };
    let ask = |r: &mut Router| r.with(|p, _| p.neighbors_to_ask(id));
    let is_lost = |r: &mut Router, i| r.with(|p, _| p.ifaces[id].lost.contains(&ip(&addr(i))));
    // With no neighbor left, a single packet would ask everybody.
    r.response(1, "fe80::2", Some(UpdateHeader { flush: true, seq: 1 }), &[]);
    lose(&mut r, 0..MAX_LOST_ASKED);
    for _ in 0..2 {
        assert_eq!(ask(&mut r).len(), MAX_LOST_ASKED);
    }
    lose(&mut r, MAX_LOST_ASKED..3 * MAX_LOST_ASKED);
    let mut asked = vec![];
    for _ in 0..3 {
        let list = ask(&mut r);
        assert_eq!(list.len(), MAX_LOST_ASKED);
        asked.extend(list);
    }
    asked.sort();
    asked.dedup();
    assert_eq!(asked.len(), 3 * MAX_LOST_ASKED);

    r.response(1, "fe80::3", Some(UpdateHeader { flush: false, seq: 1 }), &[]);
    for _ in 0..2 {
        r.with(|p, _| p.ifaces[id].request.as_mut().unwrap().at = Btime::ZERO);
        r.lab.log();
        r.with(|p, core| p.retry_timer(core, id));
        let sent = r.lab.log().iter().filter(|l| l.contains("Sending request via eth1")).count();
        assert_eq!(sent, 1 + MAX_LOST_ASKED);
    }
    r.response(1, "fe80::3", Some(UpdateHeader { flush: true, seq: 2 }), &[]);

    lose(&mut r, 3 * MAX_LOST_ASKED..MAX_NEIGHBORS);
    let last = ask(&mut r).pop().unwrap();
    lose(&mut r, MAX_NEIGHBORS..MAX_NEIGHBORS + 1);
    r.with(|p, _| assert_eq!((p.ifaces[id].lost.len(), p.ifaces[id].lost.contains(&last)), (MAX_NEIGHBORS, false)));
    assert_eq!(ask(&mut r)[0], ip(&addr(MAX_NEIGHBORS)));
    r.response(1, &addr(MAX_NEIGHBORS), Some(UpdateHeader { flush: true, seq: 2 }), &[]);
    assert!(!is_lost(&mut r, MAX_NEIGHBORS));
    lose(&mut r, MAX_NEIGHBORS + 1..MAX_NEIGHBORS + 2);
    assert!(is_lost(&mut r, MAX_NEIGHBORS + 1));
    r.with(|p, _| assert_eq!(p.ifaces[id].lost.len(), MAX_NEIGHBORS));
}

/// Somebody may have been here before this router was restarted. It has old routes, and all of
/// new ones when they were not just being offered to everybody.
#[test]
fn unknown_neighbors_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    r.set_active(1, true);
    let id = r.iface(1);
    let send = |r: &mut Router, from, command, header| {
        let mut pkt = vec![];
        Header { command, version: 2, update: header }.write(&mut pkt);
        if command == cmd::UPDATE_REQUEST {
            Block::whole_table(false, 16).write(&mut pkt);
        }
        r.receive_packet(1, from, &pkt);
    };
    let served = |r: &mut Router| {
        r.with(|p, _| {
            let session = p.ifaces[id].session.as_ref()?;
            let asking = p.ifaces[id].neighbors.iter().find(|n| session.is_whole_for(Some(**n)))?;
            Some(p.neighbors[*asking].addr)
        })
    };
    // The table is repeated at once when somebody asks for it.
    let seq = |r: &mut Router| r.with(|p, _| p.ifaces[id].seq);
    r.with(|p, _| (p.ifaces[id].seq, p.ifaces[id].first_seq) = (0, 0));
    send(&mut r, "10.0.1.2", cmd::UPDATE_REQUEST, update(false, 0));
    assert_eq!((seq(&mut r), served(&mut r)), (1, None));
    send(&mut r, "10.0.1.2", cmd::UPDATE_ACK, update(true, 1));
    r.with(|p, _| assert!(p.ifaces[id].session.is_none()));
    // Another one has got the same packet.
    send(&mut r, "10.0.1.3", cmd::UPDATE_ACK, update(true, 1));
    r.with(|p, _| assert!(p.ifaces[id].session.is_none()));
    // Requests do not cause a packet each.
    r.with(|p, core| {
        let everybody = p.ifaces[id].everybody();
        p.send_table(core, id, everybody, None);
    });
    let first = seq(&mut r);
    (0..100).for_each(|_| send(&mut r, "10.0.1.3", cmd::UPDATE_REQUEST, update(false, 0)));
    let last = seq(&mut r);
    assert!((1..5).contains(&(last - first)), "{first} {last}");
    for from in ["10.0.1.2", "10.0.1.3"] {
        send(&mut r, from, cmd::UPDATE_ACK, update(true, last));
    }
    r.with(|p, _| assert!(p.ifaces[id].session.is_none()));
    // These have not.
    for (from, command) in [("10.0.1.4", cmd::UPDATE_RESPONSE), ("10.0.1.5", cmd::UPDATE_ACK)] {
        send(&mut r, from, command, update(false, 7));
        assert_eq!(served(&mut r), Some(ip(from)));
        let last = seq(&mut r);
        send(&mut r, from, cmd::UPDATE_ACK, update(true, last));
        r.with(|p, _| assert!(p.ifaces[id].session.is_none()));
    }
    // Acknowledgments of old updates come late, but an update which was not sent since the
    // start may have replaced all routes of the neighbor.
    let last = seq(&mut r);
    (0..last).for_each(|old| send(&mut r, "10.0.1.4", cmd::UPDATE_ACK, update(true, old)));
    r.with(|p, _| assert!(p.ifaces[id].session.is_none()));
    send(&mut r, "10.0.1.4", cmd::UPDATE_ACK, update(true, last + 100));
    assert_eq!(served(&mut r), Some(ip("10.0.1.4")));
}

/// Another next hop or source of a route is a reason for a triggered update just on interfaces
/// where the route looks different.
#[test]
fn changes_visible_somewhere() {
    let mut r = Router::new("", "");
    [1, 2].iter().for_each(|i| r.set_active(*i, true));
    r.response(1, "10.0.1.2", None, &[(N, 3)]);
    [1, 2].iter().for_each(|i| r.forget_triggered(*i));
    // One more next hop on the first interface, where the route is hidden already.
    r.response(1, "10.0.1.3", None, &[(N, 3)]);
    assert_eq!((r.triggered(1).len(), r.triggered(2).len()), (0, 0));
    r.response(2, "10.0.2.2", None, &[(N, 3)]);
    assert_eq!((r.triggered(1).len(), r.triggered(2)), (0, vec![N.into()]));
    [1, 2].iter().for_each(|i| r.forget_triggered(*i));
    r.response(1, "10.0.1.2", None, &[(N, 16)]);
    r.response(1, "10.0.1.3", None, &[(N, 16)]);
    assert_eq!((r.triggered(1), r.triggered(2).len()), (vec![N.into()], 0));
    r.response(2, "10.0.2.2", None, &[(N, 16)]);
    assert_eq!((r.triggered(1).len(), r.triggered(2).len()), (1, 1));
}

/// Other routers of a WAN may not reach each other, so there are no foreign next hops on a demand
/// circuit (RFC 2091 5.3), and their changes do not matter there. The same is true for gateways which
/// get labels from us.
#[test]
fn foreign_next_hops() {
    const OTHER: &str = "10.8.0.0/16";
    for (is_demand, labels) in [(false, &[][..]), (true, &[]), (false, &[100])] {
        let is_used = !is_demand && labels.is_empty();
        let mut r = Router::new("", if is_demand { "demand circuit;" } else { "" });
        r.set_active(1, true);
        let id = r.iface(1);
        r.response(2, "10.0.2.2", is_demand.then(UpdateHeader::default), &[(N, 3)]);
        let table = r.lab.table("master4");
        let route = table.fib.find(&net(N)).unwrap().routes[0].clone();
        // As a static route: nobody has sent it to this protocol.
        let mut announce = |gw: &str| {
            r.forget_triggered(1);
            r.with(|p, core| {
                let mut a = (*route.attrs).clone();
                let iface = Some(p.ifaces[id].iface.clone());
                a.nh = nexthops_of([Nexthop { gw: ip(gw), iface, labels: labels.into(), ..Nexthop::default() }]);
                let route = Rte { attrs: core.rta_intern(a), ..route.clone() };
                p.route_notify(core, &net(OTHER), Some(&route));
            });
            r.triggered(1)
        };
        announce("10.0.1.8");
        assert_eq!(announce("10.0.1.9").is_empty(), !is_used);
        let sent = r.with(|p, core| {
            let (mut pkt, slot) = (vec![], p.table.find_slot(&net(OTHER)).unwrap());
            p.put_routes(core, id, &mut pkt, TableWalk::new(&p.table, slot));
            pkt
        });
        let routes: Vec<_> = Block::parse_all(&sent, false).collect();
        let next_hop = ip(if is_used { "10.0.1.9" } else { "0.0.0.0" });
        assert_eq!(routes, [Block::route(&net(OTHER), 0, next_hop, 4)]);
    }
}

/// Routes which are not used because of the limit do not cause announcements, but they
/// replace others at once.
#[test]
fn limit_of_next_hops() {
    let mut r = Router::new("ecmp on limit 2;", "");
    let text = |hosts: [u32; 2]| {
        format!("10.7.0.0/16 unicast 10.0.1.{}%eth1 10.0.1.{}%eth1 [r]", hosts[0], hosts[1])
    };
    for host in 2..6 {
        r.response(1, &format!("10.0.1.{host}"), None, &[(N, 3)]);
    }
    assert_eq!(r.routes(), [text([2, 3])]);
    r.response(1, "10.0.1.5", None, &[(N, 16)]);
    assert_eq!(r.routes(), [text([2, 3])]);
    r.response(1, "10.0.1.2", None, &[(N, 16)]);
    assert_eq!(r.routes(), [text([3, 4])]);
    r.response(1, "10.0.1.3", None, &[(N, 9)]);
    assert_eq!(r.routes(), ["10.7.0.0/16 unicast 10.0.1.4%eth1 [r]"]);
}

/// A withdrawal is forgotten after some time. When neighbors do not know about it until then,
/// they need the whole table.
#[test]
fn late_withdrawal_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit; garbage time 1;");
    r.set_active(1, true);
    let id = r.iface(1);
    for is_late in [false, true] {
        let positions = r.with(|p, core| {
            let to = p.ifaces[id].everybody();
            let at = core.now() - if is_late { Btime::secs(2) } else { Btime::ZERO };
            p.send_table(core, id, to, Some(Changed { number: 1, at }));
            p.ifaces[id].session.as_mut().map(|s| s.positions().map(|x| *x).collect::<Vec<_>>())
        });
        // Nothing is acknowledged yet. There are no changes, so just the table is sent.
        assert_eq!(positions, is_late.then(|| vec![Position::End, Position::Table(0)]));
    }
}

/// Somebody who sends packets from many addresses on a demand circuit and does not acknowledge
/// anything must not delay changes for others.
#[test]
fn silent_neighbors_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    [1, 2].iter().for_each(|i| r.set_active(*i, true));
    let id = r.iface(1);
    r.with(|p, _| p.ifaces[id].next_triggered = Btime::ZERO);
    r.response(1, "10.0.1.2", update(true, 1), &[]);
    // It gets everything what is sent to all.
    let acknowledge = |r: &mut Router| {
        r.with(|p, core| {
            let n = p.find_neighbor(id, ip("10.0.1.2")).unwrap();
            let is_for_all = p.ifaces[id].session.as_ref().is_some_and(|s| s.is_for_all() || s.is_whole_for(Some(n)));
            if is_for_all {
                let seq = p.ifaces[id].seq;
                p.receive_ack(core, id, n, seq);
            }
            is_for_all
        })
    };
    (0..3).for_each(|_| _ = acknowledge(&mut r));
    let mut slowest = 0;
    for round in 0..10 {
        r.response(2, "10.0.2.2", update(false, round), &[(N, 1 + u32::from(round) % 3)]);
        let steps = (0..400).take_while(|i| {
            // New ones come all the time, and old ones say something.
            if i % 5 == 0 {
                r.response(1, &format!("10.0.1.{}", 3 + round), update(false, *i), &[]);
                r.response(1, &format!("10.0.1.{}", 20 + i % 200), update(false, *i), &[]);
            }
            Lab::skip_time(Btime::millis(100));
            r.lab.wait(Btime::millis(1));
            !acknowledge(&mut r)
        });
        slowest = slowest.max(steps.count());
    }
    assert!(slowest < 100, "{slowest} * 0.1 s");
}

/// A neighbor which has acknowledged something gets the table later, although it is not heard.
#[test]
fn silent_neighbor_gets_the_table_later() {
    let mut r = Router::new("", "demand circuit; retransmit time 1 s;");
    r.set_active(1, true);
    let id = r.iface(1);
    r.response(1, "10.0.1.2", Some(UpdateHeader { flush: true, seq: 1 }), &[]);
    let state = |r: &mut Router| {
        r.with(|p, _| {
            let n = p.find_neighbor(id, ip("10.0.1.2")).unwrap();
            let is_served = p.ifaces[id].session.as_ref().is_some_and(|s| s.is_for_all() || s.is_whole_for(Some(n)));
            (is_served, p.neighbors[n].failures)
        })
    };
    let acknowledge = |r: &mut Router| {
        r.with(|p, core| {
            let n = p.find_neighbor(id, ip("10.0.1.2")).unwrap();
            let seq = p.ifaces[id].seq;
            p.receive_ack(core, id, n, seq);
        })
    };
    let pass = |r: &mut Router, seconds: usize, is_done: &dyn Fn((bool, u32)) -> bool| {
        let step = |_: &usize| {
            Lab::skip_time(Btime::secs(1));
            r.lab.wait(Btime::millis(1));
            !is_done(state(r))
        };
        (0..seconds).take_while(step).count()
    };
    acknowledge(&mut r);
    assert!(!state(&mut r).0);
    // It needs the table and does not acknowledge it.
    r.with(|p, core| {
        let n = p.find_neighbor(id, ip("10.0.1.2")).unwrap();
        p.neighbors[n].needs_table = true;
        let seq = p.ifaces[id].seq;
        p.receive_ack(core, id, n, seq);
    });
    for failures in 1..4 {
        assert!(state(&mut r).0);
        assert!(pass(&mut r, 100, &|(_, n)| n == failures) < 100);
        let delay = pass(&mut r, 200, &|(is_served, _)| is_served);
        assert!((9 << (failures - 1)..=10 << (failures - 1)).contains(&delay), "{delay} s after {failures}");
    }
    acknowledge(&mut r);
    assert_eq!((state(&mut r), pass(&mut r, 1000, &|(is_served, _)| is_served)), ((false, 0), 1000));
}

/// A neighbor which was given up is served again after its first acknowledgement.
#[test]
fn late_acknowledgement() {
    let mut r = Router::new("", "demand circuit;");
    r.set_active(1, true);
    let id = r.iface(1);
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    r.response(1, "10.0.1.2", update(true, 1), &[]);
    let ack = |r: &mut Router, from| {
        let seq = r.with(|p, _| p.ifaces[id].seq);
        let mut pkt = vec![];
        Header { command: cmd::UPDATE_ACK, version: 2, update: update(true, seq) }.write(&mut pkt);
        r.receive_packet(1, from, &pkt);
    };
    ack(&mut r, "10.0.1.2");
    let is_served = |r: &mut Router| {
        r.with(|p, _| {
            let n = p.find_neighbor(id, ip("10.0.1.3"));
            p.ifaces[id].session.as_ref().is_some_and(|s| s.is_whole_for(n))
        })
    };
    r.response(1, "10.0.1.3", update(true, 1), &[]);
    assert!(is_served(&mut r));
    let wait = |r: &mut Router, ms| {
        for _ in 0..ms / 100 {
            Lab::skip_time(Btime::millis(100));
            r.lab.wait(Btime::millis(1));
        }
    };
    wait(&mut r, 5000);
    assert!(!is_served(&mut r));
    // Heard too soon, and after a while.
    r.response(1, "10.0.1.3", update(true, 1), &[]);
    assert!(!is_served(&mut r));
    wait(&mut r, 10_000);
    r.response(1, "10.0.1.3", update(true, 1), &[]);
    assert!(is_served(&mut r));
    wait(&mut r, 5000);
    assert!(!is_served(&mut r));
    ack(&mut r, "10.0.1.3");
    assert!(is_served(&mut r));
    ack(&mut r, "10.0.1.3");
    assert!(!is_served(&mut r));
}

/// Routes on a demand circuit stay while a neighbor is silent because nothing has changed. When
/// it does not answer for the timeout, they are lost and it is asked again (RFC 2091 6.3).
#[test]
fn dead_neighbor_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit; timeout time 100; garbage time 50;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    [1, 2].iter().for_each(|i| r.set_active(*i, true));
    let id = r.iface(1);
    let addr = ip("10.0.1.2");
    let ack = |r: &mut Router| r.acknowledge(1, "10.0.1.2");
    // Something is sent to the neighbor.
    let change = |r: &mut Router| {
        r.with(|p, core| {
            let to = p.ifaces[id].everybody();
            p.send_table(core, id, to, None);
        })
    };
    let missing = |r: &mut Router| r.with(|p, _| p.unheard_neighbors(id));
    r.response(1, "10.0.1.2", update(true, 1), &[(N, 3)]);
    ack(&mut r);
    r.pass(1000);
    assert_eq!(r.routes().len(), 1);
    // Late acknowledgments are good enough.
    change(&mut r);
    r.pass(90);
    ack(&mut r);
    r.pass(90);
    change(&mut r);
    r.pass(95);
    assert_eq!((r.routes().len(), missing(&mut r)), (1, vec![]));
    // It gets no more time when it is still heard but does not hear us.
    r.response(1, "10.0.1.2", update(false, 2), &[("10.8.0.0/16", 3)]);
    r.pass(10);
    assert_eq!((r.routes(), missing(&mut r)), (vec![], vec![addr]));
    assert_eq!(r.advert(N), Some((16, vec![])));
    r.pass(60);
    assert_eq!(r.advert(N), None);
    // Both sides exchange everything when it returns.
    r.response(1, "10.0.1.2", update(true, 7), &[(N, 4)]);
    assert_eq!((r.routes().len(), missing(&mut r)), (1, vec![]));
    r.with(|p, _| assert!(p.ifaces[id].session.as_ref().is_some_and(|s| s.is_unheard())));
    ack(&mut r);
    r.pass(1000);
    assert_eq!(r.routes().len(), 1);
}

/// A neighbor which returns gets the whole table at once. It does not wait until an update from the
/// time when it was lost is repeated, as delays between repetitions are long then.
#[test]
fn returning_neighbor_gets_the_table_at_once() {
    let whole = Block::whole_table(false, 16);
    for (command, flush, body) in [
        (cmd::UPDATE_REQUEST, false, Some(whole)),
        (cmd::UPDATE_RESPONSE, true, None),
        (cmd::UPDATE_ACK, false, None),
    ] {
        // The update which is lost has a change for all, or the table for this neighbor.
        for is_whole in [false, true] {
            let mut r = Router::new("", "demand circuit; timeout time 100;");
            let update = |flush, seq| Some(UpdateHeader { flush, seq });
            r.set_active(1, true);
            let id = r.iface(1);
            r.response(1, "10.0.1.2", update(true, 1), &[(N, 3)]);
            r.acknowledge(1, "10.0.1.2");
            r.with(|p, core| {
                let i = &p.ifaces[id];
                assert!(i.session.is_none());
                let mut to = i.everybody();
                to.only = i.neighbors.first().copied().filter(|_| is_whole);
                let since = (!is_whole).then(|| Changed { number: 1, at: core.now() });
                p.send_table(core, id, to, since);
            });
            r.pass(101);
            assert_eq!(r.with(|p, _| p.ifaces[id].neighbors.len()), 0);
            let mut pkt = vec![];
            Header { command, version: 2, update: update(flush, 7) }.write(&mut pkt);
            body.into_iter().for_each(|b| b.write(&mut pkt));
            r.receive_packet(1, "10.0.1.2", &pkt);
            let is_served = r.with(|p, _| {
                let n = p.find_neighbor(id, ip("10.0.1.2"));
                p.ifaces[id].session.as_ref().is_some_and(|s| s.is_whole_for(n))
            });
            assert!(is_served, "command {command}, whole table {is_whole}");
        }
    }
}

/// The same when something has changed meanwhile. That is sent first.
#[test]
fn returning_neighbor_gets_changes_and_the_table() {
    let mut r = Router::new("", "demand circuit; timeout time 100;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    r.set_active(1, true);
    let id = r.iface(1);
    r.response(1, "10.0.1.2", update(true, 1), &[(N, 3)]);
    r.acknowledge(1, "10.0.1.2");
    r.with(|p, core| {
        let to = p.ifaces[id].everybody();
        p.send_table(core, id, to, Some(Changed { number: 1, at: core.now() }));
        p.ifaces[id].next_triggered = Btime::ZERO;
        p.ifaces[id].want_triggered = Some(1);
    });
    r.pass(101);
    assert_eq!(r.with(|p, _| p.ifaces[id].neighbors.len()), 0);
    let mut request = vec![];
    Header { command: cmd::UPDATE_REQUEST, version: 2, update: update(false, 0) }.write(&mut request);
    Block::whole_table(false, 16).write(&mut request);
    r.receive_packet(1, "10.0.1.2", &request);
    for _ in 0..3 {
        r.pass(1);
        let is_whole = r.with(|p, _| {
            let n = p.find_neighbor(id, ip("10.0.1.2"));
            p.ifaces[id].session.as_ref().map(|s| s.is_whole_for(n))
        });
        match is_whole {
            Some(true) => return,
            Some(false) => r.acknowledge(1, "10.0.1.2"),
            None => {}
        }
    }
    panic!("the table was not sent");
}

/// The first sign of life of a returning neighbor may be a late acknowledgement. The rest of the table
/// or changes sent after it, for which nobody waited any more, are not forgotten.
#[test]
fn late_acknowledgement_of_a_returning_neighbor() {
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    let down = bird_core::bfd::BfdStatus { down: true, ..Default::default() };
    // Packets have one route each here. The table has more of them, or just one.
    for (count, has_more) in [(1, false), (3, true)] {
        let mut r = Router::new("", "demand circuit;");
        r.set_active(1, true);
        let id = r.iface(1);
        r.response(1, "10.0.1.2", update(true, 1), &[]);
        r.acknowledge(1, "10.0.1.2");
        let routes: Vec<_> = (0..count).map(|i| format!("10.7.{i}.0/24")).collect();
        let routes: Vec<_> = routes.iter().map(|n| (n.as_str(), 3)).collect();
        r.response(2, "10.0.2.2", update(true, 1), &routes);
        let first = r.with(|p, core| {
            p.ifaces[id].want_triggered = None;
            let n = p.find_neighbor(id, ip("10.0.1.2")).unwrap();
            let to = Destination { addr: ip("10.0.1.2"), port: 520, only: Some(n) };
            p.send_table(core, id, to, None);
            let first = p.ifaces[id].seq;
            if !has_more {
                p.receive_ack(core, id, n, first);
                assert!(p.ifaces[id].session.is_none());
                let everybody = p.ifaces[id].everybody();
                p.send_table(core, id, everybody, Some(Changed { number: 1, at: core.now() }));
            }
            assert!(p.ifaces[id].session.is_some());
            p.bfd_notify(core, n, down);
            first
        });
        let mut pkt = vec![];
        Header { command: cmd::UPDATE_ACK, version: 2, update: update(true, first) }.write(&mut pkt);
        r.receive_packet(1, "10.0.1.2", &pkt);
        r.with(|p, _| assert!(p.ifaces[id].session.is_some(), "{count} routes"));
    }
}

/// What a neighbor did not acknowledge before it was restarted does not matter.
#[test]
fn restarted_neighbor_is_not_dead() {
    let mut r = Router::new("", "demand circuit; timeout time 100;");
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    r.set_active(1, true);
    let id = r.iface(1);
    r.response(1, "10.0.1.2", update(true, 1), &[(N, 3)]);
    r.acknowledge(1, "10.0.1.2");
    r.with(|p, core| {
        let to = p.ifaces[id].everybody();
        p.send_table(core, id, to, None);
    });
    r.pass(95);
    r.response(1, "10.0.1.2", update(true, 5000), &[(N, 3)]);
    r.pass(90);
    assert_eq!(r.routes().len(), 1);
    // It has the same time as before.
    r.response(1, "10.0.1.2", update(true, 5001), &[(N, 3)]);
    r.pass(15);
    assert_eq!(r.routes().len(), 0);
}

/// Routes of a neighbor which never sends the table we ask for are lost too.
#[test]
fn unanswered_requests_on_demand_circuits() {
    let mut r = Router::new("", "demand circuit; timeout time 100;");
    r.set_active(1, true);
    let update = |flush, seq| Some(UpdateHeader { flush, seq });
    // The beginning was missed.
    r.response(1, "10.0.1.2", update(false, 5), &[(N, 3)]);
    r.acknowledge(1, "10.0.1.2");
    r.pass(95);
    assert_eq!(r.routes().len(), 1);
    r.pass(15);
    assert_eq!(r.routes().len(), 0);
}

/// Packets from many addresses do not fill the memory, and routes of old neighbors stay.
#[test]
fn limit_of_neighbors() {
    for (options, version) in [("", None), ("demand circuit;", Some(UpdateHeader { flush: true, seq: 1 }))] {
        let mut r = Router::with_config(&format!(
            "protocol rip ng r {{ ipv6 {{ export all; }}; interface \"eth*\" {{ timeout time 3; {options} }}; }}"
        ));
        let id = r.iface(1);
        let count = |r: &mut Router| r.with(|p, _| (p.ifaces[id].neighbors.len(), p.neighbors.iter().count()));
        r.response(1, "fe80::2", version, &[("2001:db8::/48", 3)]);
        (0..5000).for_each(|i| r.response(1, &format!("fe80::1:{i:x}"), version, &[]));
        assert_eq!(count(&mut r), (4096, 4096));
        assert!(r.lab.log().iter().any(|l| l.contains("Too many neighbors on eth1, fe80::1:")));
        Lab::skip_time(Btime::secs(2));
        r.response(1, "fe80::2", version, &[("2001:db8::/48", 3)]);
        Lab::skip_time(Btime::secs(2));
        r.with(|p, core| p.main_timer(core));
        assert_eq!(count(&mut r), (1, 1));
        // The core does not remember them either.
        assert_eq!(r.lab.core.neighbors.iter().filter(|n| n.addr.is_ip6()).count(), 1);
        assert_eq!(r.routes().len(), 1);
    }
}
