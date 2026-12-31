//! Tests of the speaker without sockets and tables. Here is what stands for them: [`Outside`] takes
//! the actions and checks that they fit together, and [`Lab`] is one speaker whose neighbors are
//! played by the test, message by message.

mod labels;
mod random;
mod restart;
mod sessions;
mod simulation;

use crate::packet::*;
use crate::*;
use bird_lib::{Btime, Ip4, IpAddr, NetAddr};
use std::collections::{BTreeMap, VecDeque};

pub fn ip(s: &str) -> IpAddr {
    IpAddr::parse(s).unwrap()
}
pub fn net(s: &str) -> NetAddr {
    let (a, len) = s.split_once('/').unwrap();
    NetAddr::from_ipa(ip(a), len.parse().unwrap())
}
pub fn secs(n: i64) -> Btime {
    Btime::secs(n)
}

/// Labels, both tables and the log of a router.
pub struct Outside {
    /// Free labels, the one which was free for the longest time first, and when it may be used.
    free: VecDeque<(u32, Btime)>,
    used: Vec<u32>,
    pub entries: BTreeMap<u32, (NetAddr, Entry)>,
    pub paths: BTreeMap<NetAddr, Path>,
    pub reports: Vec<Report>,
    /// Transport addresses of neighbors, and where their Hellos come from.
    pub neighbors: BTreeMap<u32, IpAddr>,
    pub adjacencies: BTreeMap<(Place, u32), IpAddr>,
    /// Number of changes of entries and paths.
    pub changes: usize,
}
#[derive(Clone, PartialEq, Debug)]
pub struct Path {
    pub metric: u32,
    pub label: Option<u32>,
    pub hops: Vec<Hop>,
}

impl Outside {
    pub fn new(labels: std::ops::Range<u32>) -> Outside {
        Outside {
            free: labels.map(|l| (l, Btime::ZERO)).collect(),
            used: vec![],
            entries: BTreeMap::new(),
            paths: BTreeMap::new(),
            reports: vec![],
            neighbors: BTreeMap::new(),
            adjacencies: BTreeMap::new(),
            changes: 0,
        }
    }
    /// The next action which concerns the network. Others are done here.
    pub fn next_action(&mut self, speaker: &mut Speaker, now: Btime) -> Option<Action> {
        loop {
            let Outside { free, used, .. } = self;
            let mut new_label = || {
                let i = free.iter().position(|(_, from)| *from <= now)?;
                let (label, _) = free.remove(i)?;
                used.push(label);
                Some(label)
            };
            let Some(action) = speaker.next_action(now, &mut new_label) else {
                self.compare(speaker);
                return None;
            };
            match action {
                Action::Path { net, metric, label, hops } => {
                    self.changes += 1;
                    assert_eq!(net.pxlen(), 32, "a path to a network which is not a host");
                    if hops.is_empty() {
                        assert!(self.paths.remove(&net).is_some(), "no path to {net}");
                    } else {
                        self.paths.insert(net, Path { metric, label, hops });
                    }
                }
                Action::Entry { label, net, entry } => {
                    self.changes += 1;
                    assert!(self.used.contains(&label), "label {label} is not ours");
                    match entry {
                        Some(e) => {
                            let old = self.entries.insert(label, (net.clone(), e));
                            assert!(old.is_none_or(|(old, _)| old == net), "label {label} has two meanings");
                        }
                        None => assert!(self.entries.remove(&label).is_some(), "no entry {label}"),
                    }
                }
                Action::FreeLabel { label, rest } => {
                    assert!(!self.entries.contains_key(&label), "label {label} is still installed");
                    let i = self.used.iter().position(|l| *l == label).expect("a label of ours");
                    self.used.swap_remove(i);
                    self.free.push_back((label, now + rest));
                }
                Action::Neighbor { router, transport } => {
                    match transport {
                        Some(a) => drop(self.neighbors.insert(router, a)),
                        None => assert!(self.neighbors.remove(&router).is_some()),
                    };
                }
                Action::Adjacency { place, router, from } => match from {
                    Some(a) => drop(self.adjacencies.insert((place, router), a)),
                    None => assert!(self.adjacencies.remove(&(place, router)).is_some()),
                },
                Action::Report(r) => self.reports.push(r),
                other => return Some(other),
            }
        }
    }
    /// Actions have told the same as the speaker says now.
    fn compare(&self, speaker: &Speaker) {
        assert_eq!(self.neighbors, speaker.neighbors().map(|n| (n.router, n.transport)).collect());
        assert_eq!(self.adjacencies, speaker.adjacencies().map(|(p, r, a)| ((p, r), a.from)).collect());
        for (label, (net, _)) in &self.entries {
            assert_eq!(speaker.labelled_net(*label), Some(net), "label {label}");
        }
    }
    pub fn labels_in_use(&self) -> usize {
        self.used.len()
    }
}

/// Neighbor number k has the router ID and transport address 192.0.2.k. It is on interface k with
/// the address 10.0.k.2, where ours is 10.0.k.1. Our router ID is 192.0.2.5.
const OURS: u32 = 5;
fn id(k: u32) -> u32 {
    0xc000_0200 + k
}
fn transport(k: u32) -> IpAddr {
    Ip4(id(k)).into()
}
fn gateway(k: u32) -> IpAddr {
    Ip4(0x0a00_0002 + (k << 8)).into()
}
fn hop(k: u32) -> RouteHop {
    RouteHop { gateway: gateway(k), iface: k, weight: 0, onlink: false }
}
fn via(all: &[u32]) -> Route {
    Route::Via { hops: all.iter().map(|k| hop(*k)).collect(), metric: 10 }
}
/// What packets get on the way to neighbors: `None` is a removed label.
fn hops(all: &[(u32, Option<u32>)]) -> Vec<Hop> {
    all.iter().map(|(k, label)| Hop { to: hop(*k), label: *label }).collect()
}

struct Lab {
    speaker: Speaker,
    now: Btime,
    outside: Outside,
    /// Messages of the speaker by the connection.
    sent: Vec<(ConnId, Message)>,
    hellos: Vec<(Place, Hello)>,
    connects: Vec<(ConnId, IpAddr)>,
    closed: Vec<ConnId>,
    protected: Vec<ConnId>,
    reading: Vec<(ConnId, bool)>,
    /// Neighbors whose sockets take nothing.
    blocked: Vec<ConnId>,
    next_id: u32,
}

impl Lab {
    fn with(options: Options) -> Lab {
        let mut lab = Lab {
            speaker: Speaker::new(secs(1000), options),
            now: secs(1000),
            outside: Outside::new(100..200),
            sent: vec![],
            hellos: vec![],
            connects: vec![],
            closed: vec![],
            protected: vec![],
            reading: vec![],
            blocked: vec![],
            next_id: 1000,
        };
        lab.settle();
        lab
    }
    fn options() -> Options {
        Options::new(id(OURS), transport(OURS))
    }
    fn new() -> Lab {
        Lab::with(Lab::options())
    }

    fn settle(&mut self) {
        while let Some(a) = self.outside.next_action(&mut self.speaker, self.now) {
            match a {
                Action::SendHello { to, data } => {
                    let (sender, all) = decode(&data);
                    assert_eq!(sender, LdpId::platform(id(OURS)));
                    match all.into_iter().next().map(|m| m.body) {
                        Some(Body::Hello(h)) => self.hellos.push((to, h)),
                        other => panic!("not a Hello: {other:?}"),
                    }
                }
                Action::Connect { conn, to, by_ttl, .. } => {
                    self.connects.push((conn, to));
                    if by_ttl {
                        self.protected.push(conn);
                    }
                }
                Action::ProtectByTtl { conn } => self.protected.push(conn),
                Action::Write { conn } => self.write(conn),
                Action::Read { conn, on } => self.reading.push((conn, on)),
                Action::Close { conn, last } => {
                    self.note(conn, &last);
                    self.closed.push(conn);
                    self.connects.retain(|(c, _)| *c != conn);
                }
                other => panic!("{other:?}"),
            }
        }
    }
    /// Let the speaker write as much as it wants.
    fn write(&mut self, conn: ConnId) {
        while !self.blocked.contains(&conn) {
            let data = self.speaker.transmit(self.now, conn);
            if data.is_empty() {
                return;
            }
            self.note(conn, &data);
        }
    }
    fn unblock(&mut self, conn: ConnId) {
        self.blocked.clear();
        self.write(conn);
        self.settle();
    }
    fn note(&mut self, conn: ConnId, data: &[u8]) {
        let mut rest = data;
        while !rest.is_empty() {
            let (pdu, len) = first_pdu(rest, MAX_PDU.into()).unwrap().expect("a whole PDU");
            assert_eq!(pdu.sender, LdpId::platform(id(OURS)));
            self.sent.extend(pdu.map(|m| (conn, m.unwrap())));
            rest = &rest[len..];
        }
    }
    /// Let time pass and do everything at its time.
    fn pass(&mut self, time: Btime) {
        let end = self.now + time;
        loop {
            let next = self.speaker.next_time();
            if next > end {
                break;
            }
            self.now = self.now.max(next);
            self.speaker.timeout(self.now);
            self.settle();
        }
        self.now = end;
    }
    /// The same, while Hellos come from neighbors.
    fn pass_with_hellos(&mut self, seconds: i64, from: &[u32]) {
        for i in 0..seconds {
            if i % 5 == 0 {
                from.iter().for_each(|k| self.hello(*k));
            }
            self.pass(secs(1));
        }
    }

    fn hello_with(&mut self, k: u32, change: impl FnOnce(&mut Hello)) -> Result<(), &'static str> {
        let mut h = hello(k);
        change(&mut h);
        let arrival = match h.targeted {
            true => Arrival { iface: 1, from: transport(k), is_multicast: false },
            false => Arrival { iface: k, from: gateway(k), is_multicast: true },
        };
        self.hear(k, h, arrival)
    }
    fn hear(&mut self, k: u32, h: Hello, arrival: Arrival) -> Result<(), &'static str> {
        let data = datagram(LdpId::platform(id(k)), &Body::Hello(h));
        let result = self.speaker.receive_hello(self.now, &arrival, &data);
        self.settle();
        result
    }
    fn hello(&mut self, k: u32) {
        self.speaker.set_interface_if_missing(self.now, k);
        self.hello_with(k, |_| {}).unwrap();
    }

    /// Messages of neighbor k. Returns the identifier of the last one.
    fn send_all(&mut self, conn: ConnId, k: u32, all: &[Body]) -> u32 {
        for body in all {
            let mut data = datagram(LdpId::platform(id(k)), body);
            self.next_id += 1;
            data[14..18].copy_from_slice(&self.next_id.to_be_bytes());
            assert_eq!(self.speaker.receive(self.now, conn, &data), data.len());
            self.settle();
        }
        self.next_id
    }
    fn send(&mut self, conn: ConnId, k: u32, body: Body) -> u32 {
        self.send_all(conn, k, &[body])
    }
    fn send_label(&mut self, conn: ConnId, k: u32, m: LabelMessage) -> u32 {
        self.send(conn, k, Body::Label(m))
    }
    fn init(&self) -> Init {
        Init {
            keepalive: 180,
            on_demand: false,
            loop_detection: false,
            path_limit: 0,
            max_pdu: 4096,
            receiver: LdpId::platform(id(OURS)),
            restart: None,
            capabilities: vec![Capability::UnknownNotification],
        }
    }
    /// A session with neighbor k, which has announced its address.
    fn up_with(&mut self, k: u32, init: Init) -> ConnId {
        self.hello(k);
        let conn = if k < OURS {
            let (conn, to) = self.connects.pop().expect("a connection");
            assert_eq!(to, transport(k));
            self.speaker.connected(self.now, conn);
            self.settle();
            conn
        } else {
            self.speaker.accept(self.now, transport(k)).unwrap()
        };
        self.send_all(conn, k, &[Body::Init(init), Body::KeepAlive, addresses(false, &[gateway(k)])]);
        assert_eq!(self.state(k), Some(State::Operational));
        conn
    }
    fn up(&mut self, k: u32) -> ConnId {
        let conn = self.up_with(k, self.init());
        self.sent.clear();
        conn
    }
    fn state(&self, k: u32) -> Option<State> {
        self.speaker.neighbors().find(|n| n.router == id(k))?.state
    }
    fn route(&mut self, n: &str, route: Option<Route>) {
        self.speaker.set_route(&net(n), route.as_ref());
        self.settle();
    }

    fn take(&mut self) -> Vec<Body> {
        std::mem::take(&mut self.sent).into_iter().map(|(_, m)| m.body).collect()
    }
    /// What was sent about labels, in short form.
    fn take_labels(&mut self) -> Vec<String> {
        self.take().iter().filter_map(short).collect()
    }
    /// The connection was closed with this status.
    fn last_status(&self) -> Option<Status> {
        match &self.sent.last()?.1.body {
            Body::Notification(n) => Some(n.event.status),
            _ => None,
        }
    }
    fn entry(&self, n: &str) -> Option<&Entry> {
        self.outside.entries.values().find(|(other, _)| *other == net(n)).map(|(_, e)| e)
    }
    fn path(&self, n: &str) -> Option<&[Hop]> {
        self.outside.paths.get(&net(n)).map(|p| &p.hops[..])
    }
}

impl Speaker {
    fn set_interface_if_missing(&mut self, now: Btime, iface: u32) {
        if self.neighbors().all(|n| n.router != id(iface)) {
            self.set_interface(now, iface, Some(HelloTimes::LINK));
        }
    }
}

/// A link Hello of neighbor k.
fn hello(k: u32) -> Hello {
    Hello {
        hold: 15,
        targeted: false,
        request: false,
        ttl_security: false,
        transport: Some(transport(k).to_ip4()),
        transport6: None,
        sequence: Some(1),
    }
}
fn decode(data: &[u8]) -> (LdpId, Vec<Message>) {
    let (pdu, len) = first_pdu(data, MAX_PDU.into()).unwrap().unwrap();
    assert_eq!(len, data.len());
    (pdu.sender, pdu.map(|m| m.unwrap()).collect())
}
fn addresses(withdraw: bool, all: &[IpAddr]) -> Body {
    Body::Address(AddressMessage { withdraw, family: Family::Ip4, addresses: all.to_vec() })
}
fn message(kind: LabelKind, n: &str, label: Option<u32>) -> LabelMessage {
    LabelMessage::new(kind, net(n).into(), label)
}
fn mapping(n: &str, label: u32) -> LabelMessage {
    message(LabelKind::Mapping, n, Some(label))
}
fn notification(status: Status) -> Body {
    Body::Notification(Event::from(status).into())
}

/// Text of a message about labels, for comparison.
fn short(body: &Body) -> Option<String> {
    let class = |fec: &Fec| match fec {
        Fec::All => "all".to_string(),
        Fec::Family(f) => format!("{f:?}"),
        Fec::Nets(nets) => nets.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(" "),
    };
    match body {
        Body::Label(m) => {
            let mut s = format!("{:?} {}", m.kind, class(&m.fec));
            if let Some(l) = m.label {
                s += &format!(" {l}");
            }
            if let Some(id) = m.request {
                s += &format!(" for {id}");
            }
            if let Some(h) = m.hops {
                s += &format!(" hops {h}");
            }
            if let Some(p) = &m.path {
                s += &format!(" path {:?}", p.iter().map(|r| r & 0xff).collect::<Vec<_>>());
            }
            if let Some(e) = &m.event {
                s += &format!(" ({})", e.status);
            }
            if !m.unknown.is_empty() {
                s += &format!(" unknown {}", bird_lib::bytes::Hex(&m.unknown));
            }
            Some(s)
        }
        Body::Notification(n) => {
            let mut s = n.event.status.to_string();
            if n.event.message != 0 {
                s += &format!(" about {}", n.event.message);
            }
            if let Some(id) = n.request {
                s += &format!(" for {id}");
            }
            if let Some(fec) = &n.fec {
                s += &format!(" {}", class(fec));
            }
            Some(s)
        }
        _ => None,
    }
}
