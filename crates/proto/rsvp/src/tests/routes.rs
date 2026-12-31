//! Explicit routes: every case of RFC 3209 4.3.4.1, at the ingress and at routers on the way.
//!
//! ```text
//!   ingress --- 10.0.9.0/30 --- we --- 10.0.1.0/30 --- a --- 10.0.3.0/30 --- c
//!                                 \--- 10.0.2.0/30 --- b --- 10.0.4.0/30 ---/
//! ```
//!
//! The first address of a link belongs to the router on the left side.

use super::ip4;
use crate::follow::{Ask, BadRoute, Decision, Next, NextHop, Position};
use crate::packet::{Error, Prefix, Step};

const OURS: [&str; 4] = ["10.0.1.1", "10.0.2.1", "10.0.9.2", "192.0.2.1"];
const A: [&str; 3] = ["10.0.1.2", "10.0.3.1", "192.0.2.2"];
const B: [&str; 3] = ["10.0.2.2", "10.0.4.1", "192.0.2.3"];
const C: [&str; 3] = ["10.0.3.2", "10.0.4.2", "192.0.2.4"];

fn to_a() -> NextHop {
    NextHop { iface: 1, address: ip4("10.0.1.2") }
}
fn to_b() -> NextHop {
    NextHop { iface: 2, address: ip4("10.0.2.2") }
}
/// What the IGP knows: c is as near through both, so the choice is a.
fn way(to: Prefix, ask: Ask) -> Option<NextHop> {
    let has = |all: &[&str]| all.iter().any(|a| to.contains(ip4(a)));
    match (has(&A), has(&B), has(&C)) {
        (true, ..) => Some(to_a()),
        (_, true, _) => Some(to_b()),
        (_, _, true) if ask == Ask::Way => Some(to_a()),
        _ => None,
    }
}

/// Steps as `10.0.1.2`, `10.0.0.0/8` or `loose 10.0.1.2`; `ip6` and `new` are other types of steps.
fn route(steps: &str) -> Vec<u8> {
    let mut out = vec![];
    for s in steps.split(", ").filter(|s| !s.is_empty()) {
        let (loose, node) = s.strip_prefix("loose ").map_or((false, s), |s| (true, s));
        let flag = if loose { 0x80 } else { 0 };
        match node {
            "ip6" => out.extend([&[2 | flag, 20], &[0; 18][..]].concat()),
            "as" => out.extend([32 | flag, 4, 0xfd, 0xe8]),
            "new" => out.extend([77 | flag, 4, 1, 2]),
            _ => {
                let (a, len) = node.split_once('/').unwrap_or((node, "32"));
                Step::Node { to: Prefix::new(ip4(a), len.parse().unwrap()), loose }.push(&mut out);
            }
        }
    }
    out
}

fn follow(
    endpoint: &str,
    steps: Option<&str>,
    is_ingress: bool,
) -> Result<Decision, (Error, Option<Vec<u8>>)> {
    let is_ours = |p: &Prefix| OURS.iter().any(|a| p.contains(ip4(a)));
    let mut way = way;
    let mut here = Position { endpoint: ip4(endpoint), is_ingress, is_ours: &is_ours, way: &mut way };
    let route = steps.map(route);
    here.follow(route.as_deref()).map_err(|BadRoute { error, rest }| (error, rest.map(Into::into)))
}
fn go(hop: NextHop, rest: &str) -> Decision {
    let asked = None;
    Decision { next: Next::Hop(hop), route: (!rest.is_empty()).then(|| route(rest)), asked }
}
#[track_caller]
fn check(endpoint: &str, steps: Option<&str>, is_ingress: bool, expected: Result<Decision, Error>) {
    let result = follow(endpoint, steps, is_ingress);
    let result = result.map(|d| Decision { asked: None, ..d }).map_err(|(e, _)| e);
    assert_eq!(result, expected, "{steps:?} to {endpoint}");
}

#[test]
fn without_a_route() {
    let c = "192.0.2.4";
    for is_ingress in [false, true] {
        check(c, None, is_ingress, Ok(go(to_a(), "")));
        check("198.51.100.1", None, is_ingress, Err(Error::NO_ROUTE));
    }
    // Any address of ours can be the end.
    for a in OURS {
        check(a, None, false, Ok(Decision::EGRESS));
        check(a, Some(a), false, Ok(Decision::EGRESS));
    }
    assert_eq!(follow(c, None, false).unwrap().asked, Some(Prefix::host(ip4(c))));
}

#[test]
fn at_a_router_on_the_way() {
    use Error as E;
    let c = "192.0.2.4";
    for (steps, expected) in [
        // 1: we have to be in the first step, by any address.
        ("", Err(E::BAD_ROUTE)),
        ("10.0.1.2", Err(E::BAD_FIRST_NODE)),
        ("loose 10.0.1.2", Err(E::BAD_FIRST_NODE)),
        ("ip6, 10.0.9.2", Err(E::BAD_FIRST_NODE)),
        ("as", Err(E::BAD_FIRST_NODE)),
        ("new, 10.0.9.2", Err(E::BAD_ROUTE)),
        // 2: the last step. The IGP goes on.
        ("10.0.9.2", Ok(go(to_a(), ""))),
        ("192.0.2.1", Ok(go(to_a(), ""))),
        ("0.0.0.0/0", Ok(go(to_a(), ""))),
        // 3: both ends of a link and our loopback are the same abstract node.
        ("10.0.9.2, 192.0.2.1, 10.0.1.1", Ok(go(to_a(), ""))),
        ("10.0.9.2, 10.0.1.1, 10.0.1.2", Ok(go(to_a(), "10.0.1.2"))),
        ("10.0.9.2, loose 192.0.2.1, 10.0.2.2", Ok(go(to_b(), "10.0.2.2"))),
        // 4: the next step begins at a neighbor: by its address on the link, its loopback, or another one.
        ("10.0.9.2, 10.0.1.2, 10.0.3.2", Ok(go(to_a(), "10.0.1.2, 10.0.3.2"))),
        ("10.0.9.2, 192.0.2.3, 10.0.4.2", Ok(go(to_b(), "192.0.2.3, 10.0.4.2"))),
        ("10.0.9.2, 10.0.4.1", Ok(go(to_b(), "10.0.4.1"))),
        ("10.0.9.2, loose 10.0.2.2", Ok(go(to_b(), "loose 10.0.2.2"))),
        // The network of a link is a node of two routers, and we are one of them.
        ("10.0.9.2, 10.0.1.0/30, 10.0.1.2", Ok(go(to_a(), "10.0.1.2"))),
        // 5: the way leads through the present node.
        ("10.0.0.0/8, 192.0.2.4", Ok(go(to_a(), "10.0.0.0/8, 192.0.2.4"))),
        ("10.0.0.0/8, loose 192.0.2.4", Ok(go(to_a(), "10.0.0.0/8, loose 192.0.2.4"))),
        // 5a: nobody may stand between.
        ("10.0.9.2, 192.0.2.4", Err(E::BAD_STRICT_NODE)),
        ("10.0.9.2, 10.0.3.2", Err(E::BAD_STRICT_NODE)),
        ("10.0.9.2, 198.51.100.1", Err(E::BAD_STRICT_NODE)),
        ("10.0.9.2, ip6", Err(E::BAD_STRICT_NODE)),
        ("10.0.9.2, as", Err(E::BAD_STRICT_NODE)),
        // 5b and 6: others may. The next router has to find itself.
        ("10.0.9.2, loose 192.0.2.4", Ok(go(to_a(), "10.0.1.2, loose 192.0.2.4"))),
        ("10.0.9.2, loose 192.0.2.2, 10.0.3.2", Ok(go(to_a(), "10.0.1.2, loose 192.0.2.2, 10.0.3.2"))),
        ("10.0.9.2, loose 10.0.4.0/30", Ok(go(to_b(), "10.0.2.2, loose 10.0.4.0/30"))),
        ("10.0.9.2, loose 198.51.100.1", Err(E::BAD_LOOSE_NODE)),
        ("10.0.9.2, loose ip6", Err(E::BAD_LOOSE_NODE)),
        ("10.0.9.2, loose as", Err(E::BAD_LOOSE_NODE)),
        // Unknown steps matter when we come to them (4.3.6).
        ("10.0.9.2, new", Err(E::BAD_ROUTE)),
        ("10.0.9.2, 10.0.1.2, new", Ok(go(to_a(), "10.0.1.2, new"))),
        ("10.0.9.2, loose 192.0.2.4, new", Ok(go(to_a(), "10.0.1.2, loose 192.0.2.4, new"))),
    ] {
        check(c, Some(steps), false, expected);
    }
}

/// The route is not a reason to forward a Path which has arrived, but its steps come before the endpoint.
#[test]
fn at_the_egress() {
    let end = "192.0.2.1";
    check(end, Some("10.0.9.2"), false, Ok(Decision::EGRESS));
    check(end, Some("10.0.9.2, loose 192.0.2.1"), false, Ok(Decision::EGRESS));
    check(end, Some("10.0.9.2, 198.51.100.1"), false, Err(Error::BAD_STRICT_NODE));
    check(end, Some("10.0.9.2, 10.0.1.2"), false, Ok(go(to_a(), "10.0.1.2")));
}

/// We are not in the route which was configured, but may be.
#[test]
fn at_the_ingress() {
    use Error as E;
    for (steps, expected) in [
        ("10.0.1.2, 10.0.3.2", Ok(go(to_a(), "10.0.1.2, 10.0.3.2"))),
        ("192.0.2.3, 192.0.2.4", Ok(go(to_b(), "192.0.2.3, 192.0.2.4"))),
        ("10.0.2.1, 10.0.2.2", Ok(go(to_b(), "10.0.2.2"))),
        ("loose 192.0.2.4", Ok(go(to_a(), "10.0.1.2, loose 192.0.2.4"))),
        ("192.0.2.4", Err(E::BAD_STRICT_NODE)),
        ("loose 198.51.100.1", Err(E::BAD_LOOSE_NODE)),
    ] {
        check("192.0.2.4", Some(steps), true, expected);
    }
}

/// What PathErr returns, and on what a decision depends
#[test]
fn details() {
    let error = |steps| follow("192.0.2.4", Some(steps), false).unwrap_err();
    assert_eq!(error("10.0.9.2, new, 10.0.1.2"), (Error::BAD_ROUTE, Some(route("new, 10.0.1.2"))));
    assert_eq!(error("10.0.9.2, 192.0.2.4"), (Error::BAD_STRICT_NODE, None));
    let asked = |steps| follow("192.0.2.4", Some(steps), false).unwrap().asked;
    assert_eq!(asked("10.0.9.2, 10.0.1.2, 10.0.3.2"), Some(Prefix::host(ip4("10.0.1.2"))));
    assert_eq!(asked("10.0.9.2, loose 10.0.4.0/30"), Some(Prefix::new(ip4("10.0.4.0"), 30)));
    assert_eq!(asked("10.0.9.2"), Some(Prefix::host(ip4("192.0.2.4"))));
}

/// When nobody knows whether the next router on the way is the one of a strict step, it has to look itself. One in the
/// same abstract node goes first.
#[test]
fn unknown_neighbors() {
    let is_ours = |p: &Prefix| OURS.iter().any(|a| p.contains(ip4(a)));
    let mut way = |to: Prefix, ask: Ask| way(to, if ask == Ask::Perhaps { Ask::Way } else { ask });
    let mut follow = |steps: &str| {
        let endpoint = ip4("192.0.2.4");
        let mut here = Position { endpoint, is_ingress: true, is_ours: &is_ours, way: &mut way };
        here.follow(Some(&route(steps))).map(|d| Decision { asked: None, ..d }).map_err(|e| e.error)
    };
    assert_eq!(follow("192.0.2.4, 198.51.100.1"), Ok(go(to_a(), "192.0.2.4, 198.51.100.1")));
    assert_eq!(follow("10.0.1.0/30, 192.0.2.4"), Ok(go(to_a(), "10.0.1.0/30, 192.0.2.4")));
    assert_eq!(follow("198.51.100.1"), Err(Error::BAD_STRICT_NODE));
}
