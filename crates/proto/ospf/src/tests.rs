//! Tests of whole instances: routers in one daemon with real tables, timers and
//! commands. Packets are not sent to a network, but passed between instances, so
//! that they can be examined, repeated and damaged.

use crate::body::ExtLsa;
use crate::hello::HelloKind;
use crate::iface::{IfaceState, OspfIface, ToAll};
use crate::lsa::{LsaHeader, LsaType, LSA_INITSEQNO, LSA_MAXAGE};
use crate::lsdb::{LsaId, LsaKey, LsaMode};
use crate::neighbor::{NeighEvent, NeighState, OspfNeighbor};
use crate::proto::OspfProto;
use crate::topology::NewLsa;
use crate::*;
use crate::packet::push_u32;
use bird_core::iface::IfaceUpdate;
use bird_core::lib::checksum::ipsum;
use bird_core::sock::{SkError, SkResult, SkType, SockParams};
use bird_testkit::Lab;
use std::cell::{Cell, RefCell};

struct Sent {
    sk: SockId,
    data: Vec<u8>,
    dst: IpAddr,
}
thread_local! {
    static SENT: RefCell<Vec<Sent>> = const { RefCell::new(vec![]) };
    /// Number of attempts to open a socket which fail.
    static FAILURES: Cell<u32> = const { Cell::new(0) };
}

/// Socket which is never used, but it has the right source address.
pub fn open_socket(core: &mut Core, owner: Owner, par: SockParams, _to_all: ToAll) -> SkResult<SockId> {
    if FAILURES.get() > 0 {
        FAILURES.set(FAILURES.get() - 1);
        return Err(SkError { what: "socket", errno: 105 });
    }
    let mut udp = SockParams::new(SkType::Udp);
    udp.saddr = Ip4(0x7f00_0001).into();
    let sk = core.sk_open(owner, udp)?;
    core.socks[sk].par.saddr = par.saddr;
    Ok(sk)
}
pub fn transmit(_core: &mut Core, sk: SockId, pkt: &[u8], dst: IpAddr) -> SkSend {
    SENT.with_borrow_mut(|list| list.push(Sent { sk, data: pkt.to_vec(), dst }));
    SkSend::Done
}

/// Pseudorandom numbers, the same in each run (xorshift).
struct Random(u32);
impl Random {
    fn next(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 17;
        self.0 ^= self.0 << 5;
        self.0 as usize % limit.max(1)
    }
}

/// Routers `r1`, `r2`... connected by one network.
struct Net {
    lab: Lab,
    count: usize,
}

const V2: &str = "v2";
const V3: &str = "v3";

fn config(version: &str, count: usize, opts: &str, iface: &str) -> String {
    let af = if version == V2 { "ipv4" } else { "ipv6" };
    let mut s = String::new();
    for i in 1..=count {
        let net = if version == V2 { format!("10.{i}.0.0/16") } else { format!("2001:db8:{i}::/48") };
        s += &format!(
            "{af} table t{i}; protocol ospf {version} r{i} {{ debug all; router id {i}.{i}.{i}.{i};
             {af} {{ table t{i}; import all; }}; {opts}
             area 0 {{ stubnet {net}; interface \"e{i}\" {{ hello 1; dead 60; {iface} }}; }}; }}\n"
        );
    }
    s
}

impl Net {
    fn new(version: &str, count: usize, opts: &str, iface: &str) -> Net {
        SENT.take();
        let mut net = Net { lab: Lab::new(&[&OSPF]), count };
        for i in 1..=count {
            net.lab.iface(&format!("e{i}"), i as u32, &[&format!("192.0.2.{i}/24"), &format!("fe80::{i}/64")]);
        }
        net.configure(version, opts, iface);
        net
    }
    fn configure(&mut self, version: &str, opts: &str, iface: &str) {
        let text = config(version, self.count, opts, iface);
        self.lab.configure(&text);
    }
    fn proto(&self, i: usize) -> &OspfProto {
        let id = self.lab.core.find_proto(&format!("r{i}")).unwrap();
        self.lab.core.proto_ref::<OspfProto>(id).unwrap()
    }
    fn with<R>(&mut self, i: usize, f: impl FnOnce(&mut OspfProto, &mut Core) -> R) -> R {
        let id = self.lab.core.find_proto(&format!("r{i}")).unwrap();
        self.lab.run(|core| core.with_proto(id, f)).unwrap()
    }
    fn iface(&self, i: usize) -> &OspfIface {
        let p = self.proto(i);
        &p.ifaces[p.iface_list[0]]
    }
    fn neighbor(&self, i: usize, rid: u32) -> Option<&OspfNeighbor> {
        self.proto(i).neighbors.iter().map(|(_, n)| n).find(|n| n.rid == rid * 0x0101_0101)
    }
    fn state(&self, i: usize, rid: u32) -> NeighState {
        self.neighbor(i, rid).map_or(NeighState::Down, |n| n.state)
    }

    fn receive(&mut self, i: usize, src: IpAddr, dst: IpAddr, data: &[u8]) {
        let info = RxInfo { faddr: src, fport: 0, laddr: dst, lifindex: i as u32, ttl: 1, truncated: false };
        self.with(i, |p, core| {
            // Sockets are closed right after the end of a protocol
            let Some(ifa) = p.iface_list.first().copied() else { return };
            if !matches!(core.protos[p.id].state, PState::Up | PState::Stop) {
                return;
            }
            if let Some(sk) = p.ifaces[ifa].sk {
                p.rx(core, ifa, sk, data, &info);
            }
        });
    }
    /// Deliver packets, after the function has replaced each of them.
    fn deliver(&mut self, change: &mut dyn FnMut(Vec<u8>) -> Vec<Vec<u8>>) {
        for s in SENT.take() {
            let Some(src) = self.lab.core.socks.get(s.sk).map(|sk| sk.par.saddr) else { continue };
            let is_target = |i: &usize| {
                let me = self.proto(*i).ifaces.iter().next().map(|(_, x)| (x.ip(), x.sk_dr, x.all_routers));
                me.is_some_and(|(ip, is_dr, all)| ip != src && (s.dst == ip || s.dst == all || !is_unicast(s.dst) && is_dr))
            };
            let targets: Vec<_> = (1..=self.count).filter(is_target).collect();
            for data in change(s.data) {
                for i in &targets {
                    self.receive(*i, src, s.dst, &data);
                }
            }
        }
    }
    /// Make instances do immediately what they do each second.
    fn tick(&mut self) {
        for i in 1..=self.count {
            self.with(i, |p, core| {
                if core.protos[p.id].state != PState::Up {
                    return;
                }
                for ifa in p.iface_list.clone() {
                    p.send_hello(core, ifa, HelloKind::Hello, None);
                }
                core.timer_start(p.disp_timer, Btime::ZERO);
            });
        }
    }
    /// Run instances until a condition is met.
    fn until_with(
        &mut self,
        what: &str,
        change: &mut dyn FnMut(Vec<u8>) -> Vec<Vec<u8>>,
        mut cond: impl FnMut(&Net) -> bool,
    ) {
        for round in 0..10_000 {
            if cond(self) {
                return;
            }
            if round % 30 == 0 {
                self.tick();
            }
            self.lab.wait(Btime::millis(1));
            self.deliver(change);
        }
        let mut log = self.lab.log();
        log.retain(|m| !m.contains("HELLO"));
        panic!("waiting for {what}: {:#?}", &log[log.len().saturating_sub(100)..]);
    }
    fn until(&mut self, what: &str, cond: impl FnMut(&Net) -> bool) {
        self.until_with(what, &mut |p| vec![p], cond);
    }
    /// All routers know prefixes of all others.
    fn is_converged(&self) -> bool {
        let is_known = |i: usize, o: usize| {
            let routes = self.lab.routes(&format!("t{i}"));
            i == o || routes.iter().any(|r| r.starts_with(&format!("10.{o}.0.0/16 ")) || r.starts_with(&format!("2001:db8:{o}::/48 ")))
        };
        (1..=self.count).all(|i| (1..=self.count).all(|o| is_known(i, o)))
    }
    fn converge(&mut self) {
        self.until("routes", Net::is_converged);
    }
}

fn is_unicast(ip: IpAddr) -> bool {
    !matches!(ip.host_scope(), None | Some(Scope::Link)) || ip.is_link_local()
}

#[test]
fn adjacencies_with_authentication() {
    let hmac = "authentication cryptographic; password \"key\" { algorithm hmac sha256; };";
    let cases = [
        (V2, ""),
        (V2, "authentication simple; password \"key\";"),
        (V2, "authentication cryptographic; password \"key\";"),
        (V2, hmac),
        (V3, ""),
        (V3, hmac),
    ];
    for (version, auth) in cases {
        let mut net = Net::new(version, 2, "", &format!("type ptp; {auth}"));
        net.converge();
        assert_eq!((net.state(1, 2), net.state(2, 1)), (NeighState::Full, NeighState::Full));
        let log = net.lab.log();
        let is_problem = |m: &&String| m.contains("Bad") || m.contains("failed");
        assert_eq!(log.iter().find(is_problem), None, "{version} {auth}");
    }
}

/// Everything on a point-to-point link is sent to AllSPFRouters, as the neighbor may have
/// an address from any network. Other networks get unicast packets in exchanges.
#[test]
fn destinations_of_packets() {
    for version in [V2, V3] {
        for (ty, is_ptp) in [("ptp", true), ("broadcast", false)] {
            let mut net = Net::new(version, 2, "", &format!("type {ty}; wait 2;"));
            let mut unicast = vec![];
            net.until("routes", |net| {
                SENT.with_borrow(|list| unicast.extend(list.iter().map(|s| s.dst).filter(|dst| is_unicast(*dst))));
                net.is_converged()
            });
            assert_eq!(unicast.is_empty(), is_ptp, "{version} {ty}: {unicast:?}");
        }
    }
}

#[test]
fn network_with_designated_router() {
    for version in [V2, V3] {
        let mut net = Net::new(version, 4, "", "type broadcast; wait 2; retransmit 2;");
        net.converge();
        let is_role = |i, s| move |net: &Net| net.iface(i).state == s;
        // All of them are equal, so the highest router ID wins, unless some was sooner
        let dr = (1..=4).filter(|i| is_role(*i, IfaceState::Dr)(&net)).count();
        let bdr = (1..=4).filter(|i| is_role(*i, IfaceState::Backup)(&net)).count();
        assert_eq!((dr, bdr), (1, 1));
        let others: Vec<_> = (1..=4).filter(|i| is_role(*i, IfaceState::DrOther)(&net)).collect();
        let [x, y] = others[..] else { panic!("{others:?}") };
        assert_eq!(net.state(x, y as u32), NeighState::TwoWay);
    }
}

/// Fill in checksums of a damaged packet, so that more of it is processed.
fn repair(ospf2: bool, src: IpAddr, dst: IpAddr, pkt: &mut [u8]) {
    let hdrlen = if ospf2 { 24 } else { 16 };
    if pkt.len() < hdrlen + 4 {
        return;
    }
    if pkt[1] == 4 {
        let mut at = hdrlen + 4;
        while let Some(h) = pkt.get(at..).and_then(LsaHeader::decode) {
            let len = (h.length as usize).max(LsaHeader::LEN);
            let Some(lsa) = pkt.get_mut(at..at + len) else { break };
            let (head, body) = lsa.split_at_mut(LsaHeader::LEN);
            let mut h = h;
            h.generate_checksum(body);
            head.copy_from_slice(&h.to_bytes());
            at += len;
        }
    }
    pkt[12..14].fill(0);
    let sum = if ospf2 {
        ipsum(&[&pkt[..16], &pkt[24..]])
    } else {
        let mut pseudo = [0; 8];
        bytes::put_u32(&mut pseudo, pkt.len() as u32);
        pseudo[7] = OSPF_PROTO as u8;
        ipsum(&[&src.to_ip6().octets(), &dst.to_ip6().octets(), &pseudo, pkt])
    };
    bytes::put_u16(&mut pkt[12..], sum);
}

/// TLV of any type which is used by some opaque LSA, with others inside.
fn strange_tlv(r: &mut Random, b: &mut Vec<u8>, depth: usize) {
    let mut value = vec![];
    let head = [0, 4, 8, 12][r.next(4)];
    value.extend((0..head).map(|_| [0, 0, 1, 2, 24, 32, 0x60, 0xff][r.next(8)]));
    if depth > 0 {
        (0..r.next(4)).for_each(|_| strange_tlv(r, &mut value, depth - 1));
    }
    // Most lengths are those of whole words.
    value.resize(value.len() + [0, 0, 0, 4, 32, 1, 2, 3][r.next(8)], 0xff);
    push_u32(b, (1 + r.next(16) as u32) << 16 | value.len() as u32);
    b.extend(&value);
    b.resize(b.len().next_multiple_of(4), 0);
}

/// Body for an LSA of the given type, mostly a valid one with extreme values.
fn strange_body(r: &mut Random, ty: u16, ospf2: bool) -> Vec<u8> {
    const NUMBERS: [u32; 12] =
        [0, 1, 2, 0xff_ffff, 0xffff_ffff, 0xffff_ff00, 0xff00_00ff, 0x0202_0202, 0x0101_0101, 0xc000_0201, 0xc000_0202, 0x0a02_0000];
    let mut b = vec![];
    fn number(r: &mut Random) -> u32 {
        NUMBERS[r.next(NUMBERS.len())]
    }
    let prefix = |r: &mut Random, b: &mut Vec<u8>, rest: u16| {
        let pxlen = [0, 1, 32, 33, 48, 64, 127, 128, 129][r.next(9)];
        b.extend([pxlen, [0, 1, 2, 8, 0xff][r.next(5)]]);
        b.extend(rest.to_be_bytes());
        let len = (pxlen as usize).div_ceil(32) * 4;
        b.extend([0x20, 0x01, 0x0d, 0xb8, 0, 2].iter().chain(&[0xff; 14]).take(len));
    };
    let count = r.next(4);
    match (ty & 0x1fff, ospf2) {
        (1, true) => {
            push_u32(&mut b, (r.next(256) as u32) << 24 | count as u32);
            for _ in 0..count {
                [number(r), number(r)].into_iter().for_each(|n| push_u32(&mut b, n));
                let tos = [0, 0, 0, 1][r.next(4)];
                b.extend([1 + r.next(4) as u8, tos, 0, r.next(3) as u8]);
                (0..tos).for_each(|_| push_u32(&mut b, 0xffff_ffff));
            }
        }
        (1, false) => {
            push_u32(&mut b, (r.next(256) as u32) << 24 | number(r) & 0xff_ffff);
            for _ in 0..count {
                b.extend([1 + r.next(4) as u8, 0, 0, r.next(3) as u8]);
                (0..3).for_each(|_| push_u32(&mut b, number(r)));
            }
        }
        (2, _) => (0..=count).for_each(|_| push_u32(&mut b, number(r))),
        (3 | 4 | 5 | 7, true) => {
            push_u32(&mut b, number(r));
            push_u32(&mut b, (r.next(2) as u32) << 31 | number(r) & 0xff_ffff);
            (0..2).for_each(|_| push_u32(&mut b, number(r)));
        }
        (3, false) => {
            push_u32(&mut b, number(r) & 0xff_ffff);
            prefix(r, &mut b, 0);
        }
        (4, false) => (0..3).for_each(|_| push_u32(&mut b, number(r))),
        (5 | 7, false) => {
            let flags = r.next(8) as u32;
            push_u32(&mut b, flags << 24 | number(r) & 0xff_ffff);
            prefix(r, &mut b, 0);
            let more = (flags & 2 != 0) as usize * 4 + (flags & 1) as usize;
            (0..more).for_each(|_| push_u32(&mut b, number(r)));
        }
        (8, false) => {
            (0..5).for_each(|_| push_u32(&mut b, number(r)));
            push_u32(&mut b, count as u32);
            (0..count).for_each(|_| prefix(r, &mut b, 0));
        }
        (9, false) => {
            push_u32(&mut b, (count as u32) << 16 | [0x2001, 0x2002, 0, 0xffff][r.next(4)]);
            (0..2).for_each(|_| push_u32(&mut b, number(r)));
            for _ in 0..count {
                let metric = r.next(65536) as u16;
                prefix(r, &mut b, metric);
            }
        }
        _ => (0..count).for_each(|_| strange_tlv(r, &mut b, 2)),
    }
    if r.next(10) == 0 {
        b.resize(r.next(b.len() + 8), 0xff);
    }
    b
}

/// Any LSAs which a neighbor may send, in all kinds of areas.
#[test]
fn strange_lsas() {
    send_strange_lsas(0x7654_3210, 150);
}
#[test]
#[ignore = "takes minutes"]
fn many_strange_lsas() {
    for seed in 1..=20 {
        send_strange_lsas(seed * 0x0135_7913, 5000);
    }
}
fn send_strange_lsas(seed: u32, rounds: usize) {
    let mut random = Random(seed);
    for version in [V2, V3] {
        let ospf2 = version == V2;
        for area in ["", "stub; summary;", "nssa; summary; default nssa; translator;"] {
            let mut net = Net::new(version, 2, "", "type ptp;");
            // An area must have the same type at both ends. Others make border routers.
            let id = if area.is_empty() { "0" } else { "1" };
            let more = "area 5 { stubnet 10.55.0.0/16; }; area 6 { nssa; stubnet 10.66.0.0/16; };";
            let more = if ospf2 { more.to_owned() } else { more.replace("10.55.0.0/16", "2001:db8:55::/48").replace("10.66.0.0/16", "2001:db8:66::/48") };
            let backbone = if area.is_empty() { "" } else { "area 0 { };" };
            let te = if ospf2 { "traffic engineering; router information;" } else { "" };
            let text = config(version, 2, &format!("rfc1583compat; {te} {backbone} {more}"), "type ptp;")
                .replace("area 0 { stubnet", &format!("area {id} {{ {area} stubnet"));
            net.lab.configure(&text);
            net.converge();
            // The records are made of whatever comes.
            let reader = net.proto(2).id;
            net.lab.run(|core| core.ls_subscribe(reader, &"r1".into(), Rc::new(|_, _| {})));
            let (src, to) = (net.iface(2).ip(), net.iface(1).all_routers);
            let own_area = net.proto(1).areas[net.iface(1).oa].id;
            for round in 0..rounds {
                let mut lsas = vec![];
                let count = 1 + random.next(4) as u32;
                for _ in 0..count {
                    let v2 = [1, 2, 3, 4, 5, 7, 9, 10, 11];
                    let v3 = [0x2001, 0x2002, 0x2003, 0x2004, 0x4005, 0x2007, 8, 0x2009, 0xb, 0x800c, 0xa00c, 0xc00c, 0x6001, 0x1234];
                    let ty: u16 = if ospf2 { v2[random.next(v2.len())] } else { v3[random.next(v3.len())] };
                    let ids = [0, 1, 0x0202_0202, 0x0101_0101, 0x0a02_0000, 0xc000_0201, 0x0300_0000, 0xffff_ffff];
                    let opaque = [0x0100_0001, 0x0400_0000, 0x0700_0001, 0x0800_0001];
                    let body = strange_body(&mut random, ty, ospf2);
                    let mut h = LsaHeader {
                        age: [0, 1, 3599, 3600, 3601, 0xffff][random.next(6)],
                        type_raw: ty | if ospf2 { (random.next(256) as u16) << 8 } else { 0 },
                        id: match ty {
                            9..=11 if ospf2 && random.next(4) > 0 => opaque[random.next(4)],
                            _ => ids[random.next(ids.len())],
                        },
                        rt: [0x0202_0202, 0x0202_0202, 0x0101_0101, 0x0303_0303, 0][random.next(5)],
                        sn: [i32::MIN, i32::MIN + 1, i32::MIN + 2 + round as i32, -1, i32::MAX - 1, i32::MAX][random.next(6)],
                        checksum: 0,
                        length: (LsaHeader::LEN + body.len()) as u16,
                    };
                    h.generate_checksum(&body);
                    lsas.extend(h.to_bytes());
                    lsas.extend(body);
                }
                let mut p = vec![if ospf2 { 2 } else { 3 }, 4, 0, 0];
                push_u32(&mut p, 0x0202_0202);
                push_u32(&mut p, own_area);
                p.resize(if ospf2 { 24 } else { 16 }, 0);
                push_u32(&mut p, count);
                p.extend(lsas);
                let len = p.len() as u16;
                bytes::put_u16(&mut p[2..], len);
                let sum = if ospf2 {
                    ipsum(&[&p[..16], &p[24..]])
                } else {
                    let mut pseudo = [0; 8];
                    bytes::put_u32(&mut pseudo, p.len() as u32);
                    pseudo[7] = OSPF_PROTO as u8;
                    ipsum(&[&src.to_ip6().octets(), &to.to_ip6().octets(), &pseudo, &p])
                };
                bytes::put_u16(&mut p[12..], sum);
                net.receive(1, src, to, &p);
                if round % 10 == 0 {
                    net.tick();
                    net.lab.wait(Btime::millis(1));
                    net.deliver(&mut |p| vec![p]);
                }
            }
            for cmd in ["", " interface", " neighbors", " topology all", " state all", " lsadb"] {
                net.lab.cli(&format!("show ospf{cmd} r1"));
            }
            net.lab.cli("show route all");
            // LSAs with wrong contents are replaced by their owners.
            net.lab.cli("restart \"r*\"");
            net.until("restart", |net| (1..=2).all(|i| net.lab.state(&format!("r{i}")) == "up"));
            SENT.take();
            net.converge();
        }
    }
}

/// Damage a packet: change bytes behind the header, its length or type.
fn damage(r: &mut Random, pkt: &[u8]) -> Vec<u8> {
    let mut p = pkt.to_vec();
    match r.next(8) {
        0 => p.truncate(r.next(pkt.len() + 1)),
        1 => p.extend((0..r.next(80)).map(|_| 0xff)),
        2 if p.len() > 1 => p[1] = 1 + r.next(5) as u8,
        _ => {}
    }
    for _ in 0..r.next(5) {
        let at = r.next(p.len());
        if let Some(b) = p.get_mut(at).filter(|_| at >= 14) {
            *b = [0, 0xff, 1, 0x80, *b ^ (1 << r.next(8)), r.next(256) as u8][r.next(6)];
        }
    }
    let len = p.len() as u16;
    if p.len() >= 4 && r.next(10) > 0 {
        bytes::put_u16(&mut p[2..], len);
    }
    p
}

#[test]
fn damaged_packets() {
    damage_packets(0x1234_5678, 3000);
}
/// The same for a long time with other packets each time.
#[test]
#[ignore = "takes minutes"]
fn many_damaged_packets() {
    for seed in 1..=20 {
        damage_packets(seed * 0x0123_4567, 50_000);
    }
}
fn damage_packets(seed: u32, limit: usize) {
    for (version, iface) in [(V2, "type ptp;"), (V3, "type ptp;"), (V2, "type broadcast; wait 2; retransmit 2;"), (V3, "type broadcast; wait 2; retransmit 2;")] {
        let mut net = Net::new(version, 2, "", iface);
        let mut random = Random(seed);
        let mut count = 0;
        let ospf2 = version == V2;
        net.converge();
        let first = net.iface(1).ip();
        while count < limit {
            net.tick();
            net.lab.wait(Btime::millis(1));
            for s in SENT.take() {
                let Some(src) = net.lab.core.socks.get(s.sk).map(|sk| sk.par.saddr) else { continue };
                let to = if src == first { 2 } else { 1 };
                for _ in 0..4 {
                    let mut p = damage(&mut random, &s.data);
                    repair(ospf2, src, s.dst, &mut p);
                    net.receive(to, src, s.dst, &p);
                    count += 1;
                }
                net.receive(to, src, s.dst, &s.data);
            }
            // There is less to damage in the state Full
            if random.next(20) == 0 {
                net.lab.cli("restart r1");
            }
        }
        for cmd in ["", " interface", " neighbors", " topology all", " state all", " lsadb"] {
            for i in 1..=2 {
                net.lab.cli(&format!("show ospf{cmd} r{i}"));
            }
        }
        // They still work
        net.lab.cli("restart \"r*\"");
        net.until("restart", |net| (1..=2).all(|i| net.lab.state(&format!("r{i}")) == "up"));
        SENT.take();
        net.converge();
    }
}

#[test]
fn no_packets_without_password() {
    for version in [V2, V3] {
        let auth = "authentication cryptographic; password \"key\" { algorithm hmac sha256; generate to \"2001-01-01 00:00:00\"; };";
        let mut net = Net::new(version, 2, "", &format!("type ptp; {auth}"));
        net.tick();
        net.lab.wait(Btime::millis(5));
        assert!(SENT.take().is_empty());
        let log = net.lab.log();
        let what = "r1: No suitable password found for authentication";
        assert!(log.iter().any(|m| m == what), "{log:#?}");
    }
}

#[test]
fn replayed_hello() {
    let auth = "type ptp; authentication cryptographic; password \"key\" { algorithm hmac sha256; };";
    let mut net = Net::new(V3, 2, "", auth);
    net.lab.wait(Btime::millis(5));
    net.tick();
    let list = SENT.take();
    let src = net.iface(2).ip();
    let hello = list.iter().find(|s| net.lab.core.socks[s.sk].par.saddr == src).unwrap();
    // The number is known even though the neighbor did not exist
    net.receive(1, src, hello.dst, &hello.data);
    assert_eq!(net.state(1, 2), NeighState::Init);
    net.lab.log();
    net.receive(1, src, hello.dst, &hello.data);
    let log = net.lab.log();
    assert!(log.iter().any(|m| m.contains("lower sequence number")), "{log:#?}");
}

#[test]
fn authentication_changed_during_exchange() {
    let hmac = "type ptp; retransmit 2; authentication cryptographic; password \"key\" { algorithm hmac sha512; };";
    for version in [V2, V3] {
        let mut net = Net::new(version, 2, "", "type ptp; retransmit 2;");
        // Packets of the type Database Description are lost
        net.until_with(
            "beginning of the exchange",
            &mut |p| if p[1] == 2 { vec![] } else { vec![p] },
            |net| (1..=2).all(|i| net.proto(i).neighbors.iter().any(|(_, n)| n.last_dbdes.is_some())),
        );
        net.configure(version, "", hmac);
        net.lab.log();
        net.converge();
        let log = net.lab.log();
        assert!(!log.iter().any(|m| m.contains("Authentication failed")), "{log:#?}");
    }
}

/// Somebody reads link states of the first or second router, and wants to know who its neighbor is.
fn read_neighbors(net: &mut Net, i: usize) -> impl Fn(&Net, &str) -> Option<u32> {
    let (reader, igp) = (net.proto(3 - i).id, format!("r{i}"));
    net.lab.run(|core| core.ls_subscribe(reader, &igp.as_str().into(), Rc::new(|_, _| {})));
    net.lab.settle();
    let dev = net.iface(i).iface.clone().unwrap();
    move |net, addr| net.lab.core.ls_neighbor(&igp, &dev, IpAddr::parse(addr).unwrap())
}

/// The last packet of the exchange is repeated with the present MTU. The neighbor refuses it with
/// the old one, and would wait for another one for ever.
#[test]
fn mtu_changed_during_exchange() {
    for version in [V2, V3] {
        let mut net = Net::new(version, 2, "", "type ptp; retransmit 2;");
        // Answers to the first packet of the master are lost.
        let flags = if version == V2 { 24 + 3 } else { 16 + 7 };
        let is_answer = |p: &[u8]| p[1] == 2 && p[flags] & crate::dbdes::I == 0;
        let is_exchanging =
            |net: &Net| [(1, 2), (2, 1)].iter().any(|(i, n)| net.state(*i, *n) == NeighState::Exchange);
        net.until_with("answer", &mut |p| if is_answer(&p) { vec![] } else { vec![p] }, is_exchanging);
        for i in [1, 2] {
            net.lab.run(|core| {
                let old = core.if_find_by_index(i).expect("the interface exists");
                core.if_update(IfaceUpdate {
                    name: old.name.to_string(),
                    index: i,
                    flags: old.flags.get(),
                    mtu: 1300,
                    master_index: 0,
                    lladdr: old.lladdr.get(),
                    attrs: None,
                });
                core.if_end_partial_update(&old);
            });
        }
        net.converge();
    }
}

#[test]
fn neighbor_with_another_address() {
    for version in [V2, V3] {
        let mut net = Net::new(version, 2, "", "type ptp;");
        net.converge();
        let who_is = read_neighbors(&mut net, 1);
        assert_eq!(who_is(&net, "192.0.2.2"), (version == V2).then_some(0x0202_0202));
        let new = if version == V2 { "192.0.2.77/24" } else { "fe80::77/64" };
        net.lab.iface("e2", 2, &[new]);
        net.until("new neighbor", |net| net.state(1, 2) == NeighState::Full && net.state(2, 1) == NeighState::Full);
        let ip = net.neighbor(1, 2).unwrap().ip;
        assert_eq!(format!("{ip}"), new.split('/').next().unwrap());
        let gw = format!("{ip}%e1");
        net.until("new gateway", |net| net.lab.routes("t1").iter().any(|r| r.contains(&gw)));
        assert_eq!(who_is(&net, "192.0.2.77"), (version == V2).then_some(0x0202_0202));
        assert_eq!(who_is(&net, "192.0.2.2"), None);
    }
}

#[test]
fn retransmit_interval_of_neighbors() {
    let mut net = Net::new(V2, 2, "", "type ptp; retransmit 100;");
    net.converge();
    net.configure(V2, "", "type ptp; retransmit 2;");
    let ackd = net.neighbor(1, 2).unwrap().ackd_timer;
    assert!(net.lab.core.timer_remains(ackd) <= Btime::secs(1));
}

/// Data behind a packet, such as an LLS block (RFC 5613), are not covered by its length and
/// checksum.
#[test]
fn data_behind_packets() {
    for version in [V2, V3] {
        let mut net = Net::new(version, 2, "", "type ptp;");
        net.lab.wait(Btime::millis(5));
        net.tick();
        let src = net.iface(2).ip();
        let is_hello = |s: &&Sent| net.lab.core.socks[s.sk].par.saddr == src;
        let (dst, mut data) = SENT.take().iter().find(is_hello).map(|s| (s.dst, s.data.clone())).unwrap();
        data.extend([0xff; 8]);
        net.receive(1, src, dst, &data);
        assert!(net.neighbor(1, 2).is_some(), "{version}");
    }
}

/// The instance is restarted while a neighbor is loading its database. When the number of
/// such neighbors stayed, flushed LSAs would never be removed again.
#[test]
fn restart_during_exchange() {
    let mut net = Net::new(V2, 2, "", "type ptp; retransmit 2;");
    let without_updates = &mut |p: Vec<u8>| if p[1] == 4 { vec![] } else { vec![p] };
    net.until_with("loading", without_updates, |net| net.state(1, 2) == NeighState::Loading);
    assert_eq!(net.proto(1).padj, 1);
    net.lab.command("restart r1");
    net.until("adjacency", |net| net.state(1, 2) == NeighState::Full && net.state(2, 1) == NeighState::Full);
    assert_eq!(net.proto(1).padj, 0);

    let id = net.with(1, |p, core| p.originate_lsa(core, external_lsa(true, 1))).unwrap();
    net.until("acknowledgement", |net| net.neighbor(1, 2).unwrap().unacked == 0);
    net.with(1, |p, core| p.flush_lsa(core, id));
    let is_there = |net: &Net| net.proto(1).lsdb.get(id).is_some_and(|e| e.has_body());
    assert!(is_there(&net));
    net.until("removal", |net| !is_there(net));
}

/// Numbers which are kept along with lists have to agree with them.
fn check_counts(p: &OspfProto, core: &Core) {
    let count = |f: &dyn Fn(&OspfNeighbor) -> bool| p.neighbors.iter().filter(|(_, n)| f(n)).count();
    let is_partial = |n: &OspfNeighbor| matches!(n.state, NeighState::Exchange | NeighState::Loading);
    assert_eq!((p.padj as usize, p.gr_count as usize), (count(&is_partial), count(&|n| n.gr_active)));
    assert_eq!(p.neighbors.iter().count(), p.ifaces.iter().map(|(_, i)| i.neighbors.len()).sum::<usize>());
    for (ifa, i) in p.ifaces.iter() {
        assert_eq!(i.fadj as usize, p.neighbors_of(ifa).filter(|n| n.is_adjacent()).count(), "{}", i.name);
    }
    for (id, n) in p.neighbors.iter() {
        let waiting = p.lsdb.iter().filter(|(_, e)| e.waiting.contains(id.index())).count();
        let mut cursor = n.unacked_span.cursor();
        let in_span = std::iter::from_fn(|| p.lsdb.next_in(n.unacked_span, &mut cursor));
        assert_eq!(in_span.filter(|en| p.lsdb[*en].waiting.contains(id.index())).count(), waiting);
        assert!(waiting > 0 || n.unacked_span == crate::lsdb::LsdbSpan::default());
        let timers = [n.lsrt_timer, n.lsrq_timer].map(|t| core.timer_active(t));
        assert_eq!((n.unacked, timers), (waiting, [waiting > 0, !n.requests.is_empty()]), "{:?}", n.state);
        assert!(n.state >= NeighState::Exchange || waiting == 0 && n.requests.is_empty() && n.delayed_acks.is_empty());
        assert_eq!(n.gr_active, n.gr_timer.is_some_and(|t| core.timer_active(t)));
    }
    let queues = || p.ifaces.iter().flat_map(|(_, i)| i.flood_queue.iter());
    for (id, e) in p.lsdb.iter() {
        let waiting = (0..200).filter(|n| e.waiting.contains(*n)).count();
        assert_eq!(e.ret_count as usize, waiting + queues().filter(|x| **x == id).count(), "{:?}", e.key());
        assert!(e.has_body() || e.ret_count == 0, "{:?}", e.key());
    }
}

/// Neighbors disappear, restart gracefully and lose packets, while the configuration and the
/// database change.
fn random_events(version: &str, seed: u32, steps: usize) {
    const COUNT: usize = 3;
    let mut r = Random(seed);
    let opts = "graceful restart yes; graceful restart time 100;";
    let mut net = Net::new(version, COUNT, opts, "type broadcast; wait 2; retransmit 2;");
    net.converge();
    for _ in 0..steps {
        let i = 1 + r.next(COUNT);
        match r.next(24) {
            0 => {
                let event = [NeighEvent::InactivityTimer, NeighEvent::KillNbr, NeighEvent::BadLsReq][r.next(3)];
                let at = r.next(COUNT);
                net.with(i, |p, core| {
                    if let Some(n) = p.neighbors.ids().get(at).copied() {
                        p.neigh_sm(core, n, event);
                    }
                });
            }
            1 => drop(net.lab.cli(&format!("restart r{i}"))),
            2..=4 => {
                let metric = 1 + r.next(3) as u8;
                let ids = r.next(300) as u32;
                net.with(i, |p, core| {
                    for id in 0..ids {
                        let mut lsa = external_lsa(p.ospf2, id);
                        let mut body = lsa.body.to_vec();
                        body[if p.ospf2 { 7 } else { 3 }] = metric;
                        lsa.body = &body;
                        p.originate_lsa(core, lsa);
                    }
                });
            }
            5 => net.with(i, |p, core| {
                let is_own = |e: &crate::lsdb::LsaEntry| e.ty == LsaType::EXT && e.lsa.rt == p.router_id;
                let list: Vec<_> = p.lsdb.iter().filter(|(_, e)| is_own(e)).map(|(en, _)| en).collect();
                list.into_iter().for_each(|en| p.flush_lsa(core, en));
            }),
            6 | 7 => {
                let period = r.next(3) as u32 * 50;
                net.with(i, |p, core| {
                    p.gr_time = period;
                    p.iface_list.first().copied().and_then(|ifa| p.originate_gr_lsa(core, ifa))
                });
            }
            8 => {
                let ty = ["broadcast", "broadcast", "broadcast; cost 7", "ptp"][r.next(4)];
                let help = ["", "graceful restart no;"][r.next(2)];
                net.configure(version, &format!("{opts} {help}"), &format!("type {ty}; wait 2; retransmit 2;"));
                net.until("election", |net| {
                    let is_elected = |i: usize| net.proto(i).ifaces.iter().all(|(_, x)| x.state > IfaceState::Waiting);
                    (1..=COUNT).all(is_elected)
                });
            }
            _ => {}
        }
        net.tick();
        net.lab.wait(Btime::millis(1));
        for _ in 0..r.next(6) {
            let loss = r.next(3) * 15;
            net.deliver(&mut |p| if r.next(100) < loss { vec![] } else { vec![p] });
            net.lab.settle();
            (1..=COUNT).for_each(|i| check_counts(net.proto(i), &net.lab.core));
        }
        net.lab.log();
    }
    // Everything is repaired
    net.configure(version, opts, "type broadcast; wait 2; retransmit 2;");
    net.until("adjacencies", |net| {
        (1..=COUNT).all(|i| (1..=COUNT).all(|o| i == o || net.state(i, o as u32) >= NeighState::TwoWay))
    });
    let database = |i: usize, net: &Net| {
        let is_flooded = |e: &&crate::lsdb::LsaEntry| e.has_body() && e.ty != LsaType::LINK && e.ty != LsaType::GR;
        let entries = net.proto(i).lsdb.iter().map(|(_, e)| e).filter(is_flooded);
        let mut list: Vec<_> = entries.map(|e| (e.key(), e.lsa.sn, e.lsa.checksum, e.is_max_age())).collect();
        list.sort();
        list
    };
    net.until("equal databases", |net| (2..=COUNT).all(|i| database(1, net) == database(i, net)));
    net.converge();
    (1..=COUNT).for_each(|i| check_counts(net.proto(i), &net.lab.core));
}

#[test]
fn counts_after_random_events() {
    for version in [V2, V3] {
        random_events(version, 0x2345_6789, 150);
    }
}
#[test]
#[ignore = "takes minutes"]
fn counts_after_many_random_events() {
    for seed in 1..=30 {
        random_events(if seed % 2 == 0 { V2 } else { V3 }, seed * 0x0123_4567, 1000);
    }
}

/// More neighbors than most routers have, which do not fit into the first part of
/// `NeighborSet`.
#[test]
fn many_neighbors() {
    const COUNT: usize = 67;
    let mut net = Net::new(V2, COUNT, "debug off;", "type broadcast; wait 2; retransmit 2;");
    let has_all = |net: &Net, ty: LsaType, count: usize| {
        (1..=COUNT).all(|i| {
            let p = net.proto(i);
            let is_settled = |n: &OspfNeighbor| n.unacked == 0 && matches!(n.state, NeighState::Full | NeighState::TwoWay);
            let lsas = p.lsdb.iter().filter(|(_, e)| e.ty == ty && e.has_body()).count();
            (lsas, p.neighbors.iter().count()) == (count, COUNT - 1) && p.neighbors.iter().all(|(_, n)| is_settled(n))
        })
    };
    net.until("router-LSAs", |net| has_all(net, LsaType::RT, COUNT));
    let dr = (1..=COUNT).find(|i| net.iface(*i).state == IfaceState::Dr).unwrap();
    assert_eq!(net.iface(dr).fadj as usize, COUNT - 1);
    for i in [dr, 1, COUNT / 2] {
        net.with(i, |p, core| p.originate_lsa(core, external_lsa(true, i as u32)));
    }
    net.until("external LSAs", |net| has_all(net, LsaType::EXT, 3));
    (1..=COUNT).for_each(|i| check_counts(net.proto(i), &net.lab.core));
}

/// Hello packets with many router IDs do not fill the memory, and old neighbors stay.
#[test]
fn limit_of_neighbors() {
    let mut net = Net::new(V3, 2, "debug off;", "type ptp;");
    net.until("adjacency", |net| net.state(1, 2) == NeighState::Full);
    let (src, dst) = (net.iface(2).ip(), IpAddr::parse("ff02::5").unwrap());
    let id = net.proto(2).iface_list[0];
    net.with(2, |p, core| p.send_hello(core, id, HelloKind::Hello, None));
    let list = SENT.take();
    let hello = list.iter().rev().find(|s| s.data[1] == 1).unwrap();
    for i in 0..5000_u32 {
        let mut data = hello.data.clone();
        bytes::put_u32(&mut data[4..], 0x6300_0000 + i);
        bytes::put_u16(&mut data[packet::CHECKSUM..], 0);
        let sum = packet::checksum3(src, dst, &data);
        bytes::put_u16(&mut data[packet::CHECKSUM..], sum);
        net.receive(1, src, dst, &data);
    }
    assert_eq!(net.proto(1).neighbors.iter().count(), 4096);
    assert_eq!(net.state(1, 2), NeighState::Full);
    assert!(net.lab.log().iter().any(|l| l.contains("too many neighbors (4096)")));
}

/// Two instances want the same lock, the one which waits has a different length of
/// packets.
#[test]
fn reconfigured_while_waiting() {
    let text = |len| {
        let proto = |name, len| {
            format!("protocol ospf v2 {name} {{ area 0 {{ interface \"e1\" {{ type ptp; tx length {len}; }}; }}; }}")
        };
        format!("{}{}", proto("r1", 1000), proto("r2", len))
    };
    let mut net = Net { lab: Lab::new(&[&OSPF]), count: 1 };
    net.lab.iface("e1", 1, &["192.0.2.1/24"]);
    net.lab.configure(&text(1200));
    assert_eq!((net.iface(1).state, net.iface(2).state), (IfaceState::Ptp, IfaceState::Down));
    net.lab.configure(&text(1400));
    net.lab.command("disable r1");
    assert_eq!((net.iface(2).state, net.iface(2).tx_length), (IfaceState::Ptp, 1400));
}

#[test]
fn large_mtu() {
    let mut net = Net::new(V2, 2, "", "type ptp;");
    for i in 1..=2 {
        net.lab.run(|core| {
            let mut new = IfaceUpdate {
                name: format!("e{i}"),
                index: i,
                flags: IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST,
                mtu: 65536,
                master_index: 0,
                lladdr: MacAddr::default(),
                attrs: None,
            };
            new.mtu += i - 1;
            let dev = core.if_update(new);
            core.if_end_partial_update(&dev);
        });
    }
    net.converge();
    assert!(net.iface(1).tx_length <= 65535 && net.iface(1).tx_length > 60000);
}

#[test]
fn garbled_netmask() {
    let mut net = Net::new(V2, 2, "", "type ptp;");
    net.lab.wait(Btime::millis(5));
    net.tick();
    let list = SENT.take();
    let src = net.iface(2).ip();
    let hello = list.iter().find(|s| net.lab.core.socks[s.sk].par.saddr == src).unwrap();
    let mut data = hello.data.clone();
    data[24..28].copy_from_slice(&[255, 0, 255, 0]);
    repair(true, src, hello.dst, &mut data);
    net.receive(1, src, hello.dst, &data);
    let log = net.lab.log();
    assert!(log.iter().any(|m| m.contains("prefix garbled (4278255360)")), "{log:#?}");
    assert!(net.neighbor(1, 2).is_none());
}

#[test]
fn virtual_links_with_instances() {
    let text = |ids: &[u8]| {
        let link = |id: &u8| format!("virtual link 9.9.9.9 instance {id} {{ }}; ");
        let links: String = ids.iter().map(link).collect();
        format!("protocol ospf v2 r1 {{ area 0 {{ }}; area 1 {{ {links} }}; }}")
    };
    let mut net = Net { lab: Lab::new(&[&OSPF]), count: 1 };
    let ids = |net: &Net| net.proto(1).ifaces.iter().map(|(_, i)| i.instance_id).collect::<Vec<_>>();
    net.lab.configure(&text(&[0, 5]));
    assert_eq!(ids(&net), [0, 5]);
    let names = net.lab.cli("show ospf interface r1");
    net.lab.configure(&text(&[0, 5]));
    assert_eq!(net.lab.cli("show ospf interface r1"), names);
    net.lab.configure(&text(&[7, 5]));
    let mut new = ids(&net);
    new.sort();
    assert_eq!(new, [5, 7]);
}

/// The default instance ID given explicitly is no change.
#[test]
fn explicit_instance() {
    let text = |id| format!("protocol ospf v3 r1 {{ {id} area 0 {{ interface \"e1\"; }}; }}");
    let mut net = Net { lab: Lab::new(&[&OSPF]), count: 1 };
    net.lab.iface("e1", 1, &["fe80::1/64"]);
    net.lab.configure(&text(""));
    for (id, restart) in [("instance id 0;", false), ("", false), ("instance id 1;", true)] {
        net.lab.log();
        net.lab.configure(&text(id));
        let log = net.lab.log();
        assert_eq!(log.iter().any(|m| m.starts_with("Restarting")), restart, "{id} {log:?}");
    }
}

#[test]
fn area_replaced() {
    let text = |id| format!("protocol ospf v2 r1 {{ area {id} {{ interface \"e1\" {{ type ptp; }}; }}; }}");
    let mut net = Net { lab: Lab::new(&[&OSPF]), count: 1 };
    net.lab.iface("e1", 1, &["192.0.2.1/24"]);
    net.lab.configure(&text(0));
    net.lab.configure(&text(3));
    let p = net.proto(1);
    assert!(p.backbone().is_none() && p.area_list.len() == 1 && p.main_area().is_some());
    net.tick();
    net.lab.wait(Btime::millis(5));
    assert_eq!(net.iface(1).state, IfaceState::Ptp);
}

/// Interfaces for secondary addresses exist only when there is not a better address
/// of the same network.
#[test]
fn secondary_addresses() {
    let add = |net: &mut Net, ip: u32, is_secondary: bool| {
        net.lab.run(|core| {
            let dev = core.if_find_by_name("e1").unwrap();
            let flags = if is_secondary { IfFlags::IA_SECONDARY } else { IfFlags::empty() };
            let ip = Ip4(0xc000_0200 + ip).into();
            let mut prefix = NetAddr::from_ipa(ip, 24);
            prefix.normalize();
            let new = IfaUpdate { prefix, ip, brd: IpAddr::NONE, opposite: IpAddr::NONE, scope: Scope::Universe, flags };
            core.ifa_update(&dev, new);
            core.if_end_partial_update(&dev);
        });
        net.lab.settle();
    };
    let delete = |net: &mut Net, ip: u32| {
        net.lab.run(|core| {
            let dev = core.if_find_by_name("e1").unwrap();
            let mut prefix = NetAddr::from_ipa(Ip4(0xc000_0200).into(), 24);
            prefix.normalize();
            core.ifa_delete(&dev, &prefix, Ip4(0xc000_0200 + ip).into());
            core.if_end_partial_update(&dev);
        });
        net.lab.settle();
    };
    let used = |net: &Net| net.proto(1).ifaces.iter().map(|(_, i)| i.ip().to_ip4().0 & 0xff).collect::<Vec<_>>();
    let text = |opts: &str| format!("protocol ospf v2 r1 {{ area 0 {{ interface \"e1\" {{ type ptp; {opts} }}; }}; }}");

    let mut net = Net { lab: Lab::new(&[&OSPF]), count: 1 };
    net.lab.iface("e1", 1, &[]);
    add(&mut net, 5, true);
    add(&mut net, 6, true);
    net.lab.configure(&text(""));
    assert_eq!(used(&net), []);
    net.lab.configure(&text("secondary;"));
    assert_eq!(used(&net), [5]);
    add(&mut net, 1, false);
    assert_eq!(used(&net), [1]);
    assert_eq!(net.iface(1).state, IfaceState::Ptp);
    delete(&mut net, 6);
    delete(&mut net, 1);
    assert_eq!(used(&net), [5]);
    add(&mut net, 7, true);
    delete(&mut net, 5);
    assert_eq!(used(&net), [7]);
    assert_eq!(net.iface(1).state, IfaceState::Ptp);
    net.lab.configure(&text("secondary no;"));
    assert_eq!(used(&net), []);
}

/// Two adjacent routers which are able to restart gracefully. Each has an address
/// of the link and helps for at most 100 seconds.
fn restarting_net(version: &str) -> (Net, usize) {
    let opts = "graceful restart yes; graceful restart time 500; graceful restart max time 100;";
    let mut net = Net::new(version, 2, opts, "type ptp; retransmit 2;");
    net.converge();
    net.until("acknowledgements", |net| (1..=2).all(|i| net.neighbor(i, 3 - i as u32).unwrap().unacked == 0));
    let count = net.lab.routes("t2").len();
    (net, count)
}
fn announce_restart(net: &mut Net) -> LsaId {
    net.with(1, |p, core| p.originate_gr_lsa(core, p.iface_list[0])).unwrap()
}
fn helps(net: &Net) -> bool {
    net.neighbor(2, 1).is_some_and(|n| n.gr_active)
}
/// Neither Hello packets nor updates of the database by the first router.
fn silence(p: Vec<u8>) -> Vec<Vec<u8>> {
    if p[1] == 1 { vec![] } else { vec![p] }
}

#[test]
fn help_during_restart() {
    for version in [V2, V3] {
        let (mut net, count) = restarting_net(version);
        let who_is = read_neighbors(&mut net, 2);
        let expected = (version == V2).then_some(0x0101_0101);
        assert_eq!(who_is(&net, "192.0.2.1"), expected);
        announce_restart(&mut net);
        net.until("help", helps);
        let timer = net.neighbor(2, 1).unwrap().gr_timer.unwrap();
        assert!(net.lab.core.timer_remains(timer) <= Btime::secs(100));

        // The neighbor does not respond and our LSAs are updated
        net.with(2, |p, core| {
            let n = p.neighbors.ids()[0];
            p.neigh_sm(core, n, NeighEvent::InactivityTimer);
            p.area_list.clone().into_iter().for_each(|oa| p.notify_rt_lsa(oa));
            p.schedule_rtcalc(core);
        });
        assert_eq!((net.state(2, 1), helps(&net)), (NeighState::Down, true));
        assert_eq!(who_is(&net, "192.0.2.1"), expected, "packets can still be sent to it");
        for _ in 0..100 {
            net.with(2, |p, core| core.timer_start(p.disp_timer, Btime::ZERO));
            net.lab.wait(Btime::millis(1));
        }
        assert_eq!(net.lab.routes("t2").len(), count);
        let log = net.lab.log();
        assert!(!log.iter().any(|m| m.contains("Graceful restart canceled")), "{log:#?}");
        SENT.take();

        // The end of the restart, which would come through another router, removes the
        // neighbor, as it is not adjacent
        net.with(2, |p, core| {
            let is_grace = |en: &LsaId| p.lsdb[*en].ty == LsaType::GR;
            let en = p.lsdb.iter().map(|x| x.0).find(is_grace).unwrap();
            p.lsdb[en].lsa.age = LSA_MAXAGE;
            p.neigh_notify_grace_lsa(core, p.neighbors.ids()[0], en);
        });
        assert!(net.neighbor(2, 1).is_none());
        assert_eq!(who_is(&net, "192.0.2.1"), None);
    }
}

#[test]
fn help_is_limited() {
    let (mut net, _) = restarting_net(V2);
    announce_restart(&mut net);
    net.until("help", helps);
    // The time from the beginning counts, not from the last request
    net.with(2, |p, core| {
        let n = p.neighbors.ids()[0];
        p.neighbors[n].gr_since = core.now() - Btime::secs(90);
    });
    net.lab.wait(Btime::millis(60));
    net.with(1, |p, core| {
        p.gr_time += 1;
        p.originate_gr_lsa(core, p.iface_list[0]);
    });
    net.until("another request", |net| {
        let timer = net.neighbor(2, 1).unwrap().gr_timer.unwrap();
        net.lab.core.timer_remains(timer) <= Btime::secs(10)
    });
}

/// Unacknowledged LSAs are a reason not to help only when they have changed.
#[test]
fn help_with_pending_lsas() {
    for is_changed in [false, true] {
        let (mut net, _) = restarting_net(V2);
        net.lab.wait(Btime::millis(60));
        net.with(2, |p, core| {
            let en = p.areas[p.area_list[0]].rt_lsa.unwrap();
            let e = &p.lsdb[en];
            let mut body = e.body().to_vec();
            if is_changed {
                // Metric of the last link
                let last = body.len() - 1;
                body[last] += 1;
            }
            let mut lsa = e.lsa;
            lsa.sn += 1;
            lsa.generate_checksum(&body);
            p.install_lsa(core, en, &lsa, body.into());
            p.flood_lsa(core, en, None);
        });
        net.lab.wait(Btime::millis(2));
        SENT.take();
        assert!(net.neighbor(2, 1).unwrap().unacked > 0);
        let grace = announce_restart(&mut net);
        net.until_with("answer", &mut silence, |net| net.proto(1).lsdb[grace].ret_count == 0);
        assert_eq!(helps(&net), !is_changed);
    }
}

/// LSAs which are neither about topology nor routes are no reason not to help, as in C. Among them are
/// Grace-LSAs of another neighbor which restarts at the same time.
#[test]
fn help_with_pending_router_information() {
    for version in [V2, V3] {
        let (mut net, _) = restarting_net(version);
        net.with(2, |p, core| {
            let (ty, mode) = (LsaType::RI_AREA, LsaMode::Basic);
            p.originate_lsa(core, NewLsa { ty, mode, domain: 0, id: 0, opts: 0, body: &[0; 4] });
        });
        net.lab.wait(Btime::millis(2));
        SENT.take();
        assert!(net.neighbor(2, 1).unwrap().unacked > 0);
        let grace = announce_restart(&mut net);
        net.until_with("answer", &mut silence, |net| net.proto(1).lsdb[grace].ret_count == 0);
        assert!(helps(&net), "{version}");
    }
}

/// The clock of a neighbor may go back during its restart, and its sequence numbers with it. They
/// are refused for the dead interval as usual, but not for the whole grace period.
#[test]
fn help_with_lower_sequence_numbers() {
    for version in [V2, V3] {
        let auth = "authentication cryptographic; password \"key\" { algorithm hmac sha256; };";
        let opts = "graceful restart yes; graceful restart time 500;";
        let mut net = Net::new(version, 2, opts, &format!("type ptp; retransmit 2; {auth}"));
        net.converge();
        net.until("acknowledgements", |net| (1..=2).all(|i| net.neighbor(i, 3 - i as u32).unwrap().unacked == 0));
        announce_restart(&mut net);
        net.until("help", helps);
        let highest = if version == V2 { u32::MAX as u64 } else { u64::MAX };
        net.with(2, |p, core| {
            let n = p.neighbors.ids()[0];
            p.neighbors[n].csn = [Some(highest); 5];
            p.neigh_sm(core, n, NeighEvent::InactivityTimer);
        });
        assert_eq!((net.state(2, 1), helps(&net)), (NeighState::Down, true));
        net.until("adjacency", |net| net.state(2, 1) == NeighState::Full);
    }
}

/// When nobody has our router-LSA from the time before the restart, there is nothing to wait for.
#[test]
fn restart_without_help() {
    for version in [V2, V3] {
        let (mut net, _) = restarting_net(version);
        for has_it in [true, false] {
            let is_over = net.with(1, |p, core| {
                let (n, oa) = (p.neighbors.ids()[0], p.area_list[0]);
                p.neighbors[n].got_my_rt_lsa = has_it;
                p.areas[oa].rt_lsa = None;
                (p.gr_recovery, p.gr_timeout) = (true, core.now() + Btime::secs(100));
                p.update_gr_recovery(core);
                p.gr_cleanup = false;
                !p.gr_recovery
            });
            assert_eq!(is_over, !has_it, "{version}");
        }
    }
}

/// Grace-LSAs are repeated until they are acknowledged, and then we stop at once.
#[test]
fn announcement_is_repeated() {
    let (mut net, _) = restarting_net(V2);
    let state = net.with(1, |p, core| p.gr_shutdown(core));
    assert_eq!(state, PState::Stop);
    let updates = |list: Vec<Sent>| list.iter().filter(|s| s.data[1] == 4).count();
    net.lab.wait(Btime::millis(2));
    assert_eq!(updates(SENT.take()), 1);
    // Interfaces disappear when the whole daemon ends
    net.lab.iface_delete("e1");
    net.lab.wait(Btime::millis(550));
    let again = SENT.take();
    assert_eq!(net.lab.state("r1"), "up");
    let s = again.into_iter().find(|s| s.data[1] == 4).expect("another attempt");
    let src = net.iface(1).ip();
    net.receive(2, src, s.dst, &s.data);
    assert!(helps(&net));
    // The core starts it again, because nobody has wanted its end
    net.until_with("end of the protocol", &mut silence, |net| net.proto(1).goodbye.is_none());
}

/// Opaque LSAs come from a neighbor to which we help during its restart, and change. This is not a
/// change of the topology.
#[test]
fn help_with_many_opaque_lsas() {
    const COUNT: u32 = 1000;
    let (mut net, _) = restarting_net(V2);
    announce_restart(&mut net);
    net.until("help", helps);
    net.lab.log();
    for body in [[1; 40], [2; 40]] {
        net.with(1, |p, core| {
            // The limit of their frequency
            p.lsdb.let_time_pass(Btime::secs(10));
            for id in 0..COUNT {
                let (ty, mode) = (LsaType::OPAQUE_AREA, LsaMode::Basic);
                p.originate_lsa(core, NewLsa { ty, mode, domain: 0, id, opts: 0, body: &body });
            }
        });
        net.until("opaque LSAs", |net| {
            let is_it = |e: &lsdb::LsaEntry| e.ty == LsaType::OPAQUE_AREA && *e.body() == body;
            net.proto(2).lsdb.iter().filter(|(_, e)| is_it(e)).count() == COUNT as usize
        });
        for i in [1, 2] {
            net.with(i, |p, core| core.timer_start(p.disp_timer, Btime::ZERO));
        }
        net.lab.wait(Btime::millis(20));
    }
    assert!(helps(&net));
    let mut log = net.lab.log();
    log.retain(|l| l.contains("routing table calculation") || l.contains("Graceful restart"));
    assert_eq!(log, [""; 0]);

    // Another change ends the help and is used.
    net.with(1, |p, core| p.originate_lsa(core, external_lsa(true, 1)));
    net.until("the end of help", |net| !helps(net));
    net.with(2, |p, core| core.timer_start(p.disp_timer, Btime::ZERO));
    net.lab.wait(Btime::millis(20));
    assert!(net.lab.log().iter().any(|l| l.starts_with("r2: Starting routing table calculation")));
}

/// Own LSA of the tested router with an external route.
fn external_lsa(ospf2: bool, i: u32) -> NewLsa<'static> {
    let (addr, pxlen, id): (IpAddr, _, _) = if ospf2 {
        (Ip4(0x1400_0000 + (i << 8)).into(), 24, 0x1400_0000 + (i << 8))
    } else {
        (Ip6::from_u128((0x2001_0db8_0009 << 80) + ((i as u128) << 64)).into(), 64, i + 1)
    };
    let route = ExtLsa {
        net: NetAddr::from_ipa(addr, pxlen),
        fwaddr: IpAddr::NONE,
        metric: 10,
        ebit: true,
        tag: 0,
        propagate: false,
        downwards: false,
        pxopts: 0,
    };
    let (ty, mode, body) = (LsaType::EXT, LsaMode::Basic, route.body(ospf2).to_vec().leak());
    NewLsa { ty, mode, domain: 0, id, opts: 0, body }
}

/// Many updates are lost, for example because of a full buffer of the neighbor. They
/// are sent again in parts, but without waiting for the timer before each of them.
#[test]
fn many_lost_updates() {
    const COUNT: u32 = 3000;
    for version in [V2, V3] {
        let (mut net, _) = restarting_net(version);
        net.with(1, |p, core| {
            for i in 0..COUNT {
                p.originate_lsa(core, external_lsa(p.ospf2, i));
            }
        });
        net.lab.wait(Btime::millis(5));
        SENT.take();
        let mut largest = 0;
        let mut size = 0;
        net.until_with(
            "all LSAs",
            &mut |p| {
                size = if p[1] == 4 { size + bytes::get_u32(&p[if p[0] == 2 { 24 } else { 16 }..]) } else { 0 };
                largest = largest.max(size);
                vec![p]
            },
            |net| net.neighbor(1, 2).unwrap().unacked == 0,
        );
        let received = net.proto(2).lsdb.iter().filter(|(_, e)| e.ty == LsaType::EXT && e.has_body()).count();
        assert_eq!(received, COUNT as usize);
        assert!(largest > 200 && largest <= 2100, "{largest} LSAs without an answer");
    }
}

/// Acknowledgements are sent soon when there are many of them, but in full packets. The last
/// ones wait for the timer.
#[test]
fn full_packets_of_acknowledgements() {
    const COUNT: usize = 2000;
    for version in [V2, V3] {
        let (mut net, _) = restarting_net(version);
        net.with(1, |p, core| {
            for i in 0..COUNT as u32 {
                p.originate_lsa(core, external_lsa(p.ospf2, i));
            }
        });
        let mut sizes = vec![];
        net.until_with(
            "acknowledgements",
            &mut |p| {
                if p[1] == crate::packet::PacketType::Lsack as u8 {
                    sizes.push((p.len() - if p[0] == 2 { 24 } else { 16 }) / LsaHeader::LEN);
                }
                vec![p]
            },
            |net| net.neighbor(1, 2).unwrap().unacked == 0,
        );
        assert_eq!(sizes.iter().sum::<usize>(), COUNT);
        let full = *sizes.iter().max().unwrap();
        let others = sizes.iter().filter(|n| **n < full).count();
        assert!(full > 60 && others <= 1, "{sizes:?}");
    }
}

#[test]
fn socket_is_tried_again() {
    FAILURES.set(3);
    let mut net = Net::new(V2, 2, "", "type ptp;");
    let shown = net.lab.cli("show ospf interface r1");
    assert!(shown.contains("State: PtP (stub, cannot open socket)"), "{shown}");
    net.converge();
    let shown = net.lab.cli("show ospf interface r1");
    assert!(shown.contains("State: PtP\n"), "{shown}");
    let log = net.lab.log();
    assert!(log.iter().any(|m| m == "r1: Cannot open socket for e1, declaring as stub"));
    assert!(log.iter().any(|m| m == "r1: Socket for e1 opened, not a stub any more"));
}

/// Numbers continue after a restart, so neighbors do not refuse packets.
#[test]
fn sequence_numbers_after_restart() {
    for version in [V2, V3] {
        let auth = "type ptp; retransmit 2; authentication cryptographic; password \"key\" { algorithm hmac sha256; };";
        let mut net = Net::new(version, 2, "", auth);
        net.converge();
        net.lab.cli("restart r1");
        net.until("end of the adjacency", |net| net.state(2, 1) != NeighState::Full);
        net.until("restart", |net| net.state(1, 2) == NeighState::Full && net.state(2, 1) == NeighState::Full);
        let log = net.lab.log();
        assert!(!log.iter().any(|m| m.contains("sequence number")), "{log:#?}");
    }
}

/// A neighbor which repeats an old LSA gets just one answer in some time.
#[test]
fn answers_to_old_lsas() {
    let mut net = Net::new(V2, 2, "", "type ptp;");
    net.converge();
    let src = net.iface(1).ip();
    // Two instances of an LSA with different metrics, both of them are received
    let update = |net: &mut Net, metric: u8| {
        SENT.take();
        net.with(1, |p, core| {
            let mut lsa = external_lsa(true, 1);
            let mut body = lsa.body.to_vec();
            body[7] = metric;
            lsa.body = &body;
            p.originate_lsa(core, lsa)
        });
        net.lab.wait(Btime::millis(2));
        let is_update = |s: &Sent| s.data[1] == 4 && net.lab.core.socks[s.sk].par.saddr == src;
        let s = SENT.take().into_iter().find(is_update).unwrap();
        net.lab.wait(Btime::millis(60));
        net.receive(2, src, s.dst, &s.data);
        s
    };
    let old = update(&mut net, 10);
    update(&mut net, 20);
    SENT.take();
    let start = Btime::now_mono();
    for _ in 0..200 {
        net.receive(2, src, old.dst, &old.data);
    }
    let time = Btime::now_mono() - start;
    let answers = SENT.take().iter().filter(|s| s.data[1] == 4).count() as i64;
    assert!(answers >= 1 && answers <= 1 + time.to_ms() / 10, "{answers} answers in {time} s");
}

/// An LSA which cannot be sent is reported and does not stay in the list.
#[test]
fn too_large_lsa() {
    let mut net = Net::new(V2, 2, "", "type ptp; rx buffer 2000;");
    net.converge();
    net.with(1, |p, core| {
        let mut lsa = external_lsa(true, 1);
        let mut body = lsa.body.to_vec();
        body.resize(5000, 0);
        lsa.body = &body;
        p.originate_lsa(core, lsa);
    });
    net.lab.wait(Btime::millis(5));
    let log = net.lab.log();
    let what = "r1: LSA too large to send on e1 (Type: 4005, Id: 20.0.1.0, Rt: 1.1.1.1)";
    assert!(log.iter().any(|m| m == what), "{log:#?}");
    let lsas = &mut net.proto(1).lsdb.iter();
    assert!(lsas.any(|(_, e)| e.lsa.length > 5000 && e.ret_count == 0));
}

/// RFC 2328 5: LSAs of the old router ID are flushed before a restart with another one, also when
/// neighbors do not receive that at once.
#[test]
fn flush_with_a_new_router_id() {
    for (version, ty) in [(V2, "ptp"), (V3, "ptp"), (V2, "broadcast; wait 2"), (V3, "broadcast; wait 2")] {
        let count = if ty == "ptp" { 2 } else { 4 };
        let iface = format!("type {ty}; retransmit 2;");
        let mut net = Net::new(version, count, "", &iface);
        net.converge();
        net.with(1, |p, core| (0..300).for_each(|i| _ = p.originate_lsa(core, external_lsa(p.ospf2, i))));
        let lsas_of = |net: &Net, i: usize, rid: u32| {
            let is_theirs = |e: &lsdb::LsaEntry| e.lsa.rt == rid && e.has_body() && !e.is_max_age();
            net.proto(i).lsdb.iter().filter(|(_, e)| is_theirs(e)).count()
        };
        net.until("external LSAs", |net| (2..=count).all(|i| lsas_of(net, i, 0x0101_0101) > 300));
        let text = config(version, count, "", &iface).replace("router id 1.1.1.1", "router id 9.9.9.9");
        net.lab.configure(&text);
        // Every update is lost for the first time.
        let mut seen = std::collections::HashSet::new();
        let mut lose = |p: Vec<u8>| if p[1] == 4 && seen.insert(p.clone()) { vec![] } else { vec![p] };
        let is_restarted = |net: &Net| net.proto(1).router_id == 0x0909_0909;
        net.until_with("the restart", &mut lose, is_restarted);
        net.until("flushed LSAs", |net| (2..=count).all(|i| lsas_of(net, i, 0x0101_0101) == 0));
        net.converge();
        assert!((2..=count).all(|i| lsas_of(&net, i, 0x0909_0909) > 0));
        let log = net.lab.log();
        assert!(!log.iter().any(|m| m.contains("Received unexpected self-originated LSA")), "{version} {ty}");
    }
}

/// A restart does not wait for neighbors which do not answer, and other restarts for nobody.
#[test]
fn restart_without_answers() {
    for (rid, longest) in [("9.9.9.9", 6000), ("1.1.1.1", 50)] {
        let mut net = Net::new(V2, 2, "", "type ptp; retransmit 2;");
        net.converge();
        let text = config(V2, 2, if rid == "1.1.1.1" { "vpn pe;" } else { "" }, "type ptp; retransmit 2;");
        net.lab.configure(&text.replace("router id 1.1.1.1", &format!("router id {rid}")));
        let mut waited = 0;
        while net.lab.proto("r1").reconfiguring {
            assert!(waited <= longest, "{rid}");
            net.lab.wait(Btime::millis(10));
            waited += 10;
        }
        assert!(rid == "1.1.1.1" || waited > 1000, "{waited}");
        assert_eq!(net.proto(1).router_id, IpAddr::parse(rid).unwrap().to_ip4().0);
    }
}

/// The router ID is changed back while old LSAs are being flushed, and everything lost meanwhile.
#[test]
fn router_id_changed_twice() {
    for version in [V2, V3] {
        let iface = "type ptp; retransmit 2;";
        let mut net = Net::new(version, 2, "", iface);
        net.converge();
        let text = config(version, 2, "", iface);
        let with_id = |id: &str| text.replace("router id 1.1.1.1", &format!("router id {id}"));
        net.lab.configure(&with_id("9.9.9.9"));
        for _ in 0..20 {
            net.lab.wait(Btime::millis(10));
            net.deliver(&mut |_| vec![]);
        }
        assert_eq!(net.lab.core.protos[net.proto(1).id].state, PState::Stop);
        net.lab.configure(&with_id("1.1.1.1"));
        net.until("the restart", |net| !net.lab.proto("r1").reconfiguring);
        assert_eq!(net.proto(1).router_id, 0x0101_0101);
        net.converge();
        net.until("adjacencies", |net| [net.state(2, 1), net.state(1, 2)] == [NeighState::Full; 2]);
    }
}

/// RFC 5250 3.1: only the O-bit in database descriptions tells whether a neighbor takes opaque LSAs. It
/// is neither sent nor believed in other packets. LSAs of a link stay there, and those of the whole
/// network do not go to stub areas.
#[test]
fn neighbor_without_opaque_lsas() {
    let [hello, dbdes] = [1, 2];
    for (is_able, in_hello) in [(true, false), (false, true), (false, false)] {
        let mut net = Net::new(V2, 2, "router information;", "type ptp; retransmit 2;");
        // The options of the second router, as the first one sees them
        let mut change = |mut p: Vec<u8>| {
            let is_first = p[4..8] == [1; 4];
            let at = match p[1] {
                t if t == hello => 24 + 6,
                t if t == dbdes => 24 + 2,
                _ => return vec![p],
            };
            assert_eq!(p[at] & OPT_O as u8 != 0, p[1] == dbdes);
            if !is_first {
                p[at] &= !OPT_O as u8;
                if if p[1] == hello { in_hello } else { is_able } {
                    p[at] |= OPT_O as u8;
                }
                let src = Ip4::new(192, 0, 2, 2).into();
                repair(true, src, src, &mut p);
            }
            vec![p]
        };
        net.until_with("routes", &mut change, Net::is_converged);
        net.until_with("acknowledgements", &mut change, |net| net.neighbor(1, 2).unwrap().unacked == 0);
        // A changed one, flushed at last
        for value in [1, 2, 0] {
            net.with(1, |p, core| {
                p.lsdb.let_time_pass(Btime::secs(10));
                let (ty, mode) = (LsaType::EXT_LINK_AREA, LsaMode::Basic);
                let body = &[0, 9, 0, 4, 0, 0, 0, value];
                let new = NewLsa { ty, mode, domain: 0, id: 7, opts: 0, body };
                let id = p.originate_lsa(core, new).unwrap();
                if value == 0 {
                    p.flush_lsa(core, id);
                }
                let n = p.neighbors.ids()[0];
                assert_eq!(p.neighbors[n].unacked, is_able as usize);
            });
            net.until_with("acknowledgements", &mut change, |net| net.neighbor(1, 2).unwrap().unacked == 0);
        }
        let of_first = |p: &OspfProto| {
            let is_it = |e: &lsdb::LsaEntry| e.ty.is_opaque() && e.lsa.rt == 0x0101_0101;
            p.lsdb.iter().filter(|(_, e)| is_it(e)).count()
        };
        assert!(of_first(net.proto(1)) > 0);
        assert_eq!(of_first(net.proto(2)) > 0, is_able, "O-bit in Hello: {in_hello}");
        assert_eq!(net.state(1, 2), NeighState::Full);
    }
    let net = Net::new(V2, 1, "", "type ptp;");
    let (p, i) = (net.proto(1), net.iface(1));
    for (ty, domain, is_allowed) in [
        (LsaType::TE_LINK, i.iface_id, true),
        (LsaType::TE_LINK, i.iface_id + 1, false),
        (LsaType::EXT_PREFIX_AREA, 0, true),
        (LsaType::EXT_LINK_AREA, 1, false),
        (LsaType::EXT_PREFIX_AS, 0, true),
    ] {
        assert_eq!(p.flooding_allowed(ty, domain, i), is_allowed, "{ty:?}");
        assert_eq!((p.lsa_is_acceptable(ty, OPT_O), p.lsa_is_acceptable(ty, !OPT_O)), (true, false));
    }
}

/// RFC 7684 5: an LSA whose TLVs do not fit is neither stored nor acknowledged. Whoever has it in his
/// database becomes a neighbor nevertheless, otherwise one such LSA would separate us from the whole area.
#[test]
fn neighbor_with_broken_opaque_lsa() {
    let mut net = Net::new(V2, 2, "", "type ptp; retransmit 2;");
    let key = LsaKey { domain: 0, ty: LsaType::EXT_PREFIX_AREA, id: 7 << 24 | 1, rt: 0x0303_0303 };
    net.with(2, |p, core| {
        let body = [0, 1, 0, 16, 1, 32, 0, 0, 192, 0, 2, 1, 0, 2, 0, 80, 0, 0, 0, 0];
        let mut h = LsaHeader {
            type_raw: key.ty.to_v2() as u16,
            id: key.id,
            rt: key.rt,
            sn: LSA_INITSEQNO,
            length: (LsaHeader::LEN + body.len()) as u16,
            ..LsaHeader::default()
        };
        h.generate_checksum(&body);
        let id = p.lsdb.get_or_insert(key);
        p.install_lsa(core, id, &h, body[..].into());
    });
    net.converge();
    net.until("the adjacency", |net| net.state(1, 2) == NeighState::Full);
    let find = |net: &Net, i| net.proto(i).lsdb.find_any(key).is_some();
    assert_eq!((find(&net, 1), find(&net, 2)), (false, true));
    let refused = "Bad LSA (Type: bff7, Id: 7.0.0.1, Rt: 3.3.3.3)";
    assert!(net.lab.log().iter().any(|l| l.contains(refused)), "{:?}", net.lab.log());
}

/// Contents of router information LSAs are not checked, as in C. If such an LSA was refused, routers behind
/// us would never get it.
#[test]
fn neighbor_with_broken_router_information() {
    for version in [V2, V3] {
        let mut net = Net::new(version, 2, "", "type ptp; retransmit 2;");
        let key = LsaKey { domain: 0, ty: LsaType::RI_AREA, id: 4 << 24, rt: 0x0303_0303 };
        // The TLV is longer than the LSA.
        let body = [0, 1, 0, 80, 0, 0, 0, 0];
        net.with(2, |p, core| {
            let mut h = LsaHeader {
                type_raw: if p.ospf2 { key.ty.to_v2() as u16 } else { key.ty.0 },
                id: key.id,
                rt: key.rt,
                sn: LSA_INITSEQNO,
                length: (LsaHeader::LEN + body.len()) as u16,
                ..LsaHeader::default()
            };
            h.generate_checksum(&body);
            let id = p.lsdb.insert(key);
            p.install_lsa(core, id, &h, body[..].into());
        });
        net.until("the adjacency", |net| net.state(1, 2) == NeighState::Full);
        net.converge();
        let known = net.proto(1).lsdb.find(key).map(|en| net.proto(1).lsdb[en].body().to_vec());
        assert_eq!(known.as_deref(), Some(&body[..]), "{version}");
    }
}
