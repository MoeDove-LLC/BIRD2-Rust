//! Comparison with the neighbor for RSVP in tests/interop, which was written by somebody else from the
//! same RFCs. `neighbor.txt` has messages which it sends, right and wrong ones, and what it would answer
//! in our place. See `neighbor.py`. Every difference between its answers and ours is in [`DIFFERENCES`]
//! with the reason.

use super::*;

const DATA: &str = include_str!("neighbor.txt");

/// Cases where the answers differ, and why ours is right.
const DIFFERENCES: &[(&str, &str)] = &[
    (
        "Path with an unknown step at the beginning",
        "The rest of the route is before the descriptor of the sender, and there behind it. RFC 3209 4.3.6 has \
         no place for it in PathErr, and RFC 2205 3.1.7 allows any order.",
    ),
    (
        "ResvTear",
        "An LSP of ours which has lost its reservation ends, and another one is tried. The neighbor waits for \
         the next Resv. That is a matter of the ingress (RFC 2205 3.1.6).",
    ),
];

/// What is read from a line: the case, the message, and the answers.
fn cases() -> impl Iterator<Item = (&'static str, Vec<u8>, Vec<Vec<u8>>)> {
    let hex = |s: &str| bird_lib::bytes::parse_hex(s).unwrap();
    DATA.lines().filter(|l| !l.starts_with('#')).map(move |l| {
        let mut parts = l.split(" | ");
        (parts.next().unwrap(), hex(parts.next().unwrap()), parts.map(hex).collect())
    })
}

/// A router with one link, whose other end has the other address. It is the egress 192.0.2.9 or the ingress
/// 192.0.2.1 of the LSP.
struct Router {
    speaker: Speaker,
    world: World,
    other: NextHop,
    address: Ip4,
}
impl Router {
    fn new(id: &str, address: &str, other: &str) -> Router {
        let options = crate::Options { egress_label: EgressLabel::Own, ..crate::Options::new(ip4(id)) };
        let other = NextHop { iface: 1, address: ip4(other) };
        let mut r = Router {
            speaker: Speaker::new(options, 1),
            world: World::new(100..110),
            other,
            address: ip4(address),
        };
        for a in [id, address] {
            r.speaker.set_address(secs(1), ip4(a), true);
        }
        r.speaker.set_interface(secs(1), &mut r.world, 1, Some(InterfaceOptions::new(ip4(address))));
        r.world.ways.insert(Prefix::host(other.address), (other, true));
        r
    }
    fn egress() -> Router {
        Router::new("192.0.2.9", "10.0.1.2", "10.0.1.1")
    }
    fn ingress(change: impl Fn(&mut TunnelOptions)) -> (Router, Vec<u8>) {
        let mut r = Router::new("192.0.2.1", "10.0.1.1", "10.0.1.2");
        r.world.ways.insert(host("192.0.2.9"), (r.other, true));
        let mut o = TunnelOptions::new("one", ip4("192.0.2.9"));
        o.paths = vec![vec![Step::strict(r.other.address), Step::loose(ip4("192.0.2.9"))]];
        (o.bandwidth, o.record_labels) = (1000.0, true);
        change(&mut o);
        r.speaker.set_tunnel(secs(1), &mut r.world, 1, Some(o));
        r.speaker.timeout(secs(1), &mut r.world);
        let path = r.sent().remove(0);
        (r, path)
    }
    fn sent(&mut self) -> Vec<Vec<u8>> {
        self.world.settle(secs(1), &mut self.speaker).iter().map(octets_of).collect()
    }
    fn hear(&mut self, ttl: u8, data: &[u8]) -> Vec<Vec<u8>> {
        let at = Arrival { iface: 1, from: self.other.address, to: self.address, ttl };
        self.speaker.receive(secs(1), &mut self.world, &at, data);
        self.sent()
    }
}

fn text(messages: &[Vec<u8>]) -> String {
    messages.iter().map(|m| format!("{:?}\n", decode(m))).collect()
}

/// Everything which it sends means the same for us.
#[test]
fn octets() {
    for (name, message, answers) in cases() {
        let is_whole = ["Path", "Path without a route", "Path without records", "Resv", "ResvTear", "Hello"];
        // An unknown style which comes back in ResvErr stays unknown.
        let is_odd = name == "Resv with an unknown style" || DIFFERENCES.iter().any(|(n, _)| *n == name);
        let messages = answers.iter().filter(|_| !is_odd);
        for m in messages.chain(is_whole.contains(&name).then_some(&message)) {
            assert_eq!(decode(m).unwrap().encode(), *m, "{name}");
        }
    }
}

/// We send the same Path as the ingress, with an advertisement, which the neighbor does not have.
#[test]
fn as_the_ingress() {
    type Change = fn(&mut TunnelOptions);
    let changes: [(&str, Change); 3] = [
        ("Path", |_| {}),
        ("Path without a route", |o| o.paths = vec![vec![]]),
        ("Path without records", |o| o.record = false),
    ];
    for (name, change) in changes {
        let (_, path) = Router::ingress(change);
        let ours = get!(Path, &path);
        assert!(ours.adspec.is_some(), "{name}");
        let path = Path { adspec: None, ..ours }.encode();
        let (_, expected, _) = cases().find(|(n, ..)| *n == name).unwrap();
        let lsp = get!(Path, &path).sender.lsp;
        assert_eq!(get!(Path, &expected).sender.lsp, lsp, "make neighbor.txt with the argument {lsp}");
        assert_eq!(path, expected, "{name}\n{}", text(&[path.clone(), expected.clone()]));
    }
}

/// Our answers have the same octets.
#[test]
fn answers() {
    let mut different = vec![];
    for (name, message, expected) in cases() {
        let ttl = message[4];
        let answers = if name.starts_with("Resv") {
            let (mut r, _) = Router::ingress(|_| {});
            if name == "ResvTear" {
                let (_, resv, _) = cases().find(|(n, ..)| *n == "Resv").unwrap();
                r.hear(255, &resv);
            }
            r.hear(ttl, &message)
        } else {
            Router::egress().hear(ttl, &message)
        };
        if name == "Hello" {
            // Everybody has another number.
            let h = get!(Hello, &answers[0]);
            let e = get!(Hello, &expected[0]);
            assert_eq!((h.ttl, h.is_request, h.destination), (e.ttl, e.is_request, e.destination));
        } else if answers != expected {
            different.push(name);
            assert!(
                DIFFERENCES.iter().any(|(n, _)| *n == name),
                "{name}\nwe:\n{}\nneighbor:\n{}",
                text(&answers),
                text(&expected)
            );
        }
    }
    assert_eq!(different, DIFFERENCES.iter().map(|(n, _)| *n).collect::<Vec<_>>());
}
