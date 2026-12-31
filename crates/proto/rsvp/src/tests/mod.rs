//! Tests of the speaker without sockets and tables. Here is what stands for them: [`World`] answers the
//! questions of a speaker, takes its actions and checks that they fit together, and [`Lab`] is one
//! speaker whose neighbors are played by the test, message by message.

mod changes;
mod lsps;
mod neighbor;
mod random;
mod routes;
mod simulation;
mod tunnels;

use crate::packet::*;
use crate::*;
use bird_lib::{Btime, Ip4};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub fn ip4(s: &str) -> Ip4 {
    Ip4::parse(s).unwrap()
}
pub fn host(s: &str) -> Prefix {
    Prefix::host(ip4(s))
}
pub fn secs(n: i64) -> Btime {
    Btime::secs(n)
}

/// Labels, routes, bandwidth, both tables and the log of a router.
pub struct World {
    /// More ways which are as good as the usual one, whatever the destination is.
    pub equal: Vec<NextHop>,
    /// Free labels, the one which was free for the longest time first, and when it may be used.
    free: VecDeque<(u32, Btime)>,
    pub used: BTreeSet<u32>,
    now: Btime,
    /// Ways to networks, and whether the router there has such an address. The longest prefix counts.
    pub ways: BTreeMap<Prefix, (NextHop, bool)>,
    /// Octets per second of interfaces, without a limit when they are not here.
    pub capacity: BTreeMap<u32, f32>,
    /// Reservations, each with its style.
    pub reserved: BTreeMap<(u32, Session, Sender), (Style, f32)>,
    pub entries: BTreeMap<u32, (Session, Sender, Entry)>,
    pub paths: BTreeMap<Ip4, Vec<TunnelHop>>,
    pub neighbors: BTreeSet<NextHop>,
    pub reports: Vec<Report>,
    /// Number of changes of entries and paths.
    pub changes: usize,
    /// So many packets fit into the socket now.
    pub space: usize,
    /// Interfaces whose sockets have no space.
    pub full: Vec<u32>,
    /// Interfaces with messages
    writing: VecDeque<u32>,
}

impl World {
    pub fn new(labels: std::ops::Range<u32>) -> World {
        World {
            equal: vec![],
            free: labels.map(|l| (l, Btime::ZERO)).collect(),
            used: BTreeSet::new(),
            now: Btime::ZERO,
            ways: BTreeMap::new(),
            capacity: BTreeMap::new(),
            reserved: BTreeMap::new(),
            entries: BTreeMap::new(),
            paths: BTreeMap::new(),
            neighbors: BTreeSet::new(),
            reports: vec![],
            changes: 0,
            space: usize::MAX,
            full: vec![],
            writing: VecDeque::new(),
        }
    }
    fn find_way(&self, to: Prefix) -> Option<(NextHop, bool)> {
        let wider = self.ways.iter().filter(|(p, _)| p.len <= to.len && p.contains(to.address));
        let longest = wider.max_by_key(|(p, _)| p.len);
        longest.or_else(|| self.ways.iter().find(|(p, _)| to.contains(p.address))).map(|(_, w)| *w)
    }
    /// What is reserved on an interface: each LSP of style FF, and the largest one of each session of
    /// style SE.
    fn load(&self, iface: u32, without: Option<(&Session, &Sender)>) -> f32 {
        let mut shared: BTreeMap<Session, f32> = BTreeMap::new();
        let mut sum = 0.0;
        for ((_, session, _), (style, bandwidth)) in
            self.reserved.iter().filter(|((i, s, f), _)| *i == iface && Some((s, f)) != without)
        {
            match style {
                Style::Fixed => sum += bandwidth,
                Style::Shared => {
                    let max = shared.entry(*session).or_default();
                    *max = max.max(*bandwidth);
                }
            }
        }
        sum + shared.values().sum::<f32>()
    }
    /// Do all actions and return the packets which are sent.
    pub fn settle(&mut self, now: Btime, speaker: &mut Speaker) -> Vec<Datagram> {
        self.now = now;
        let mut sent = vec![];
        self.do_actions(speaker);
        let next = |w: &World| w.writing.iter().find(|i| w.space > 0 && !w.full.contains(i)).copied();
        while let Some(iface) = next(self) {
            match speaker.transmit(now, iface) {
                Some(d) => {
                    self.space -= 1;
                    self.check_labels(&d);
                    sent.push(d);
                }
                None => self.writing.retain(|i| *i != iface),
            }
            self.do_actions(speaker);
        }
        assert!(speaker.next_time() > Btime::ZERO);
        sent
    }
    fn do_actions(&mut self, speaker: &mut Speaker) {
        let now = self.now;
        while let Some(action) = speaker.next_action() {
            match action {
                Action::Write { iface } => {
                    assert!(!self.writing.contains(&iface), "we are writing");
                    self.writing.push_back(iface);
                }
                Action::Neighbor { address, is_present } => {
                    let is_new = match is_present {
                        true => self.neighbors.insert(address),
                        false => self.neighbors.remove(&address),
                    };
                    assert!(is_new, "{address:?} {is_present}");
                }
                Action::Path { to, hops } => {
                    self.changes += 1;
                    match hops.is_empty() {
                        true => assert!(self.paths.remove(&to).is_some(), "no path to {to}"),
                        false => drop(self.paths.insert(to, hops)),
                    }
                }
                Action::Entry { label, session, sender, entry } => {
                    self.changes += 1;
                    assert!(self.used.contains(&label), "label {label} is not ours");
                    match entry {
                        Some(e) => {
                            let new = (session, sender, e);
                            assert_ne!(
                                self.entries.insert(label, new),
                                Some(new),
                                "an entry without a change"
                            );
                        }
                        None => assert!(self.entries.remove(&label).is_some(), "no entry for {label}"),
                    }
                }
                Action::FreeLabel { label, rest } => {
                    assert!(!self.entries.contains_key(&label), "{label} is still in use");
                    assert!(self.used.remove(&label), "label {label} is free already");
                    self.free.push_back((label, now + rest));
                }
                Action::Report(r) => self.reports.push(r),
            }
        }
    }
    /// A neighbor may use a label as soon as it knows it.
    fn check_labels(&self, d: &Datagram) {
        let octets = octets_of(d);
        let Ok(Message::Resv(r)) = decode(&octets) else { return };
        for label in r.filters.iter().filter_map(|f| f.label).filter(|l| *l >= FIRST_LABEL) {
            assert!(self.entries.contains_key(&label), "label {label} is not in the table yet");
        }
    }
}
impl Outside for World {
    fn new_label(&mut self) -> Option<u32> {
        let i = self.free.iter().position(|(_, from)| *from <= self.now)?;
        let (label, _) = self.free.remove(i)?;
        self.used.insert(label);
        Some(label)
    }
    fn ways(&mut self, to: Prefix) -> NextHops {
        self.find_way(to).into_iter().map(|(hop, _)| hop).chain(self.equal.iter().copied()).collect()
    }
    fn neighbors(&mut self, to: Prefix) -> NextHops {
        self.find_way(to).into_iter().filter(|(_, is_member)| *is_member).map(|(hop, _)| hop).collect()
    }
    fn admit(&mut self, d: &Demand) -> Result<(), Error> {
        let limit = self.capacity.get(&d.iface).copied().unwrap_or(f32::INFINITY);
        let Stage::Reserve(style) = d.stage else {
            // Others of the session may share, so only what is impossible in any case is refused.
            return if d.bandwidth <= limit { Ok(()) } else { Err(Error::NO_BANDWIDTH) };
        };
        let key = (d.iface, d.session, d.sender);
        let old = self.reserved.insert(key, (style, d.bandwidth));
        if self.load(d.iface, None) <= limit {
            return Ok(());
        }
        match old {
            Some(old) => self.reserved.insert(key, old),
            None => self.reserved.remove(&key),
        };
        Err(Error::NO_BANDWIDTH)
    }
    fn release(&mut self, iface: u32, session: &Session, sender: &Sender) {
        assert!(self.reserved.remove(&(iface, *session, *sender)).is_some(), "nothing was reserved");
    }
}

/// A router and its neighbors, which are played by the test:
///
/// ```text
///     x --- 9: 10.0.9.0/30 --- we --- 1: 10.0.1.0/30 --- a
///                              \------ 2: 10.0.2.0/30 --- b
/// ```
///
/// The numbers are those of our interfaces. We have the second address on that to x, the first one on others.
pub struct Lab {
    pub speaker: Speaker,
    pub world: World,
    pub now: Btime,
    pub sent: Vec<Datagram>,
}
pub const WE: &str = "192.0.2.1";
/// The way there has an interface without RSVP.
pub const NOWHERE: Ip4 = Ip4::new(198, 51, 100, 77);
pub const X: NextHop = NextHop { iface: 9, address: Ip4::new(10, 0, 9, 1) };
pub const A: NextHop = NextHop { iface: 1, address: Ip4::new(10, 0, 1, 2) };
pub const B: NextHop = NextHop { iface: 2, address: Ip4::new(10, 0, 2, 2) };

pub fn our_address(iface: u32) -> Ip4 {
    ip4(["10.0.1.1", "10.0.2.1", "10.0.9.2"][(iface as usize - 1).min(2)])
}

impl Lab {
    pub fn new() -> Lab {
        Lab::with(Lab::options(), |_| {})
    }
    pub fn options() -> crate::Options {
        crate::Options::new(ip4(WE))
    }
    pub fn iface(iface: u32) -> InterfaceOptions {
        InterfaceOptions::new(our_address(iface))
    }
    /// With other options, and changes of those of interfaces.
    pub fn with(options: crate::Options, change: impl Fn(&mut InterfaceOptions)) -> Lab {
        let mut lab = Lab {
            speaker: Speaker::new(options, 7),
            world: World::new(100..200),
            now: secs(1000),
            sent: vec![],
        };
        lab.speaker.set_address(lab.now, ip4(WE), true);
        for i in [1, 2, 9] {
            lab.speaker.set_address(lab.now, our_address(i), true);
            let mut options = Lab::iface(i);
            change(&mut options);
            lab.speaker.set_interface(lab.now, &mut lab.world, i, Some(options));
        }
        // Everything is behind a, but b is there.
        lab.world.ways.insert(Prefix::new(Ip4::NONE, 0), (A, false));
        for hop in [X, A, B] {
            lab.world.ways.insert(Prefix::host(hop.address), (hop, true));
        }
        let without_rsvp = NextHop { iface: 8, address: Ip4::new(10, 0, 8, 2) };
        lab.world.ways.insert(Prefix::host(NOWHERE), (without_rsvp, false));
        lab.settle();
        lab
    }
    pub fn settle(&mut self) {
        let sent = self.world.settle(self.now, &mut self.speaker);
        self.sent.extend(sent);
        self.check();
    }
    /// The outside knows what the speaker knows.
    fn check(&self) {
        self.speaker.check();
        let lsps = self.speaker.lsps();
        let labels = lsps.iter().flat_map(|l| l.from.iter().filter_map(|(_, label)| *label));
        let own: BTreeSet<u32> = labels.filter(|l| *l >= FIRST_LABEL).collect();
        assert_eq!(own, self.world.entries.keys().copied().collect());
        assert_eq!(own, self.world.used);
        let present: BTreeSet<NextHop> = self
            .speaker
            .neighbors()
            .iter()
            .filter(|n| n.states > 0 || n.is_down)
            .map(|n| n.address)
            .collect();
        assert_eq!(present, self.world.neighbors);
    }
    /// A neighbor sends a message.
    pub fn receive(&mut self, from: NextHop, data: &[u8]) {
        self.receive_with_ttl(from, 255, data);
    }
    pub fn receive_with_ttl(&mut self, from: NextHop, ttl: u8, data: &[u8]) {
        let at = Arrival { iface: from.iface, from: from.address, to: our_address(from.iface), ttl };
        self.world.now = self.now;
        self.speaker.receive(self.now, &mut self.world, &at, data);
        self.settle();
    }
    /// Let time pass and do what is due.
    pub fn pass(&mut self, time: Btime) {
        let end = self.now + time;
        while self.speaker.next_time() <= end {
            self.now = self.now.max(self.speaker.next_time());
            self.world.now = self.now;
            self.speaker.timeout(self.now, &mut self.world);
            self.settle();
        }
        self.now = end;
    }
    /// The octets of all messages since the last call, with the neighbors which get them. Headers are
    /// checked.
    pub fn sent(&mut self) -> Vec<(NextHop, Vec<u8>)> {
        std::mem::take(&mut self.sent).into_iter().map(|d| (d.to, message_of(&d))).collect()
    }
    /// The same as short texts.
    pub fn log(&mut self) -> Vec<String> {
        self.sent().iter().map(|(to, m)| format!("{}: {}", name(*to), short(&decode(m).unwrap()))).collect()
    }
    /// The only message which was sent.
    pub fn one(&mut self) -> (NextHop, Vec<u8>) {
        let mut sent = self.sent();
        assert_eq!(
            sent.len(),
            1,
            "{:?}",
            sent.iter().map(|(_, m)| short(&decode(m).unwrap())).collect::<Vec<_>>()
        );
        sent.remove(0)
    }
    pub fn no_lsps(&self) {
        assert_eq!(self.speaker.lsps(), []);
        assert!(self.world.entries.is_empty() && self.world.used.is_empty());
        assert!(self.world.reserved.is_empty() && self.world.paths.is_empty());
        self.speaker.check_ifaces();
    }
}

/// What the IP header of the first packet says
pub struct Header {
    pub source: Ip4,
    pub destination: Ip4,
    pub ttl: u8,
    pub has_alert: bool,
}
pub fn header_of(d: &Datagram) -> Header {
    let p = &d.packets[0];
    let address = |at: usize| Ip4::from_bytes(p[at..at + 4].try_into().unwrap());
    assert_eq!(p[9], IP_PROTOCOL);
    let has_alert = p[0] == 0x46 && p[20..24] == [0x94, 4, 0, 0];
    assert!(has_alert || p[0] == 0x45);
    Header { source: address(12), destination: address(16), ttl: p[8], has_alert }
}
/// The octets of a message, which may have several packets.
pub fn octets_of(d: &Datagram) -> Vec<u8> {
    d.packets.iter().flat_map(|p| p[usize::from(p[0] & 15) * 4..].iter().copied()).collect()
}
/// The same, when the headers fit to it.
pub fn message_of(d: &Datagram) -> Vec<u8> {
    let message = octets_of(d);
    let Header { source, destination, ttl, has_alert } = header_of(d);
    assert_eq!(message[4], ttl, "Send_TTL");
    // Routers look at a message for somebody else because of the option only.
    assert!(has_alert || destination == d.to.address);
    let destination = Some(destination).filter(|_| has_alert);
    let m = decode(&message).unwrap();
    // RFC 2205 3.1.3 to 3.1.9: who gets the packet, and whose address it has
    match &m {
        Message::Path(p) => {
            assert_eq!((destination, source), (Some(p.session.endpoint), p.sender.address));
        }
        Message::PathTear(p) => {
            assert_eq!((destination, source), (Some(p.session.endpoint), p.sender.address));
        }
        Message::ResvConf(c) => assert_eq!(destination, Some(c.confirm)),
        Message::Resv(r) => assert_eq!((destination, source), (None, r.hop.address)),
        Message::ResvTear(r) => assert_eq!((destination, source), (None, r.hop.address)),
        Message::ResvErr(r) => assert_eq!((destination, source), (None, r.hop.address)),
        Message::PathErr(_) | Message::Hello(_) => assert_eq!(destination, None),
    }
    message
}

pub fn name(n: NextHop) -> String {
    let known = [(X, "x"), (A, "a"), (B, "b")];
    known.iter().find(|(a, _)| *a == n).map_or(format!("{}%{}", n.address, n.iface), |(_, n)| n.to_string())
}
/// A message in few words: the LSP ID or IDs with their labels, and errors.
pub fn short(m: &Message<'_>) -> String {
    let filters = |f: &[Filter<'_>]| {
        let one = |f: &Filter<'_>| match f.label {
            Some(l) => format!("{}={l}", f.sender.lsp),
            None => f.sender.lsp.to_string(),
        };
        f.iter().map(one).collect::<Vec<_>>().join(" ")
    };
    match m {
        Message::Path(p) => format!("Path {}", p.sender.lsp),
        Message::PathTear(p) => format!("PathTear {}", p.sender.lsp),
        Message::PathErr(p) => {
            format!("PathErr {} {}/{}", p.sender.lsp, p.error.error.code, p.error.error.value)
        }
        Message::Resv(r) => format!("Resv {}", filters(&r.filters)),
        Message::ResvTear(r) => format!("ResvTear {}", filters(&r.filters)),
        Message::ResvErr(r) => {
            format!("ResvErr {} {}/{}", filters(&r.filters), r.error.error.code, r.error.error.value)
        }
        Message::ResvConf(r) => format!("ResvConf {}", filters(&r.filters)),
        Message::Hello(h) => format!("Hello {}", if h.is_request { "request" } else { "answer" }),
    }
}

// Messages of neighbors

pub fn traffic(rate: f32) -> Vec<u8> {
    Bucket { rate, burst: rate, peak: f32::INFINITY, min_packet: 20, max_packet: 1500 }.encode()
}
pub fn flow(rate: f32) -> Vec<u8> {
    Flow::answer(&traffic(rate), None).unwrap().encode()
}
pub fn route(steps: &[Step]) -> Vec<u8> {
    let mut out = vec![];
    steps.iter().for_each(|s| s.push(&mut out));
    out
}
pub fn record(addresses: &[&str]) -> Vec<u8> {
    let mut out = vec![];
    addresses.iter().for_each(|a| Record::Address { address: ip4(a), flags: 0 }.push(&mut out));
    out
}
/// LSPs of one tunnel to a router behind a.
pub fn session() -> Session {
    Session { endpoint: ip4("192.0.2.9"), tunnel: 1, extended: 7 }
}
pub fn sender(lsp: u16) -> Sender {
    Sender { address: ip4("192.0.2.100"), lsp }
}
/// A message which owns its octets, to be changed by tests.
#[derive(Clone)]
pub struct TestPath {
    pub ttl: u8,
    pub session: Session,
    pub lsp: u16,
    pub refresh: u32,
    pub route: Option<Vec<u8>>,
    pub l3pid: u16,
    pub flags: Option<u8>,
    pub passed: Vec<u8>,
    pub rate: f32,
    pub adspec: Option<Vec<u8>>,
    pub record: Option<Vec<u8>>,
    pub handle: u32,
}
impl TestPath {
    pub fn new(lsp: u16) -> TestPath {
        TestPath {
            ttl: 255,
            session: session(),
            lsp,
            refresh: 30_000,
            route: None,
            l3pid: L3_IP4,
            flags: Some(Attribute::SHARED),
            passed: vec![],
            rate: 1000.0,
            adspec: None,
            record: None,
            handle: 77,
        }
    }
    pub fn from(&self, hop: NextHop) -> Vec<u8> {
        let attribute =
            self.flags.map(|flags| Attribute { flags, name: b"test", ..Attribute::NONE }.encode());
        Path {
            ttl: self.ttl,
            session: self.session,
            hop: RsvpHop { address: hop.address, handle: self.handle },
            refresh: self.refresh,
            route: self.route.as_deref(),
            l3pid: self.l3pid,
            attribute: attribute.as_deref(),
            passed: Objects::new(&self.passed),
            sender: sender(self.lsp),
            traffic: &traffic(self.rate),
            adspec: self.adspec.as_deref(),
            record: self.record.as_deref(),
        }
        .encode()
    }
    pub fn tear(&self, hop: NextHop) -> Vec<u8> {
        let hop = RsvpHop { address: hop.address, handle: self.handle };
        let passed = Objects::new(&self.passed);
        PathTear { ttl: 255, session: self.session, hop, passed, sender: sender(self.lsp) }.encode()
    }
}
/// Resv of a next router for some LSPs with their labels.
#[derive(Clone)]
pub struct TestResv {
    pub session: Session,
    pub lsps: Vec<(u16, u32)>,
    pub refresh: u32,
    pub style: Style,
    pub rate: f32,
    pub record: Option<Vec<u8>>,
    pub common: Vec<u8>,
    pub passed: Vec<u8>,
    pub confirm: Option<Ip4>,
    /// That of our Path. Without it, the address says who it is.
    pub handle: Option<u32>,
}
impl TestResv {
    pub fn new(lsps: &[(u16, u32)]) -> TestResv {
        TestResv {
            session: session(),
            lsps: lsps.into(),
            refresh: 30_000,
            style: Style::Shared,
            rate: 1000.0,
            record: None,
            common: vec![],
            passed: vec![],
            confirm: None,
            handle: None,
        }
    }
    pub fn from(&self, hop: NextHop) -> Vec<u8> {
        let flow = flow(self.rate);
        let filter = |(lsp, label): &(u16, u32)| Filter {
            flow: &flow,
            sender: sender(*lsp),
            label: Some(*label),
            record: self.record.as_deref(),
            passed: Objects::new(&self.passed),
        };
        Resv {
            ttl: 255,
            session: self.session,
            hop: RsvpHop { address: hop.address, handle: self.handle.unwrap_or(0) },
            refresh: self.refresh,
            confirm: self.confirm,
            passed: Objects::new(&self.common),
            style: self.style,
            filters: self.lsps.iter().map(filter).collect(),
        }
        .encode()
    }
    pub fn tear(&self, hop: NextHop) -> Vec<u8> {
        let filter = |(lsp, _): &(u16, u32)| Filter {
            flow: &[],
            sender: sender(*lsp),
            label: None,
            record: None,
            passed: Objects::default(),
        };
        ResvTear {
            ttl: 255,
            session: self.session,
            hop: RsvpHop { address: hop.address, handle: self.handle.unwrap_or(0) },
            passed: Objects::new(&self.common),
            style: self.style,
            filters: self.lsps.iter().map(filter).collect(),
        }
        .encode()
    }
}
/// Contents of a decoded message of one kind.
macro_rules! get {
    ($kind:ident, $data:expr) => {
        match decode($data).unwrap() {
            Message::$kind(m) => m,
            other => panic!("{other:?}"),
        }
    };
}
pub(crate) use get;
