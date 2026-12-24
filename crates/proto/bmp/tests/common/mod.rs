//! A monitoring station played by the test, which describes messages as text, and
//! a daemon with BGP sessions between its own instances.
#![allow(dead_code)]

use bird_core::prelude::*;
use bird_proto_bgp::BGP;
use bird_proto_bmp::BMP;
use bird_proto_static::STATIC;
use bird_testkit::Lab;
use std::collections::BTreeMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub const PATIENCE: Duration = Duration::from_secs(30);

pub struct Reader<'a>(pub &'a [u8]);
impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        assert!(n <= self.0.len(), "{n} octets expected instead of {:02x?}", self.0);
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        a
    }
    pub fn num(&mut self, n: usize) -> u64 {
        self.take(n).iter().fold(0, |v, b| v << 8 | u64::from(*b))
    }
    /// Address of 16 octets.
    pub fn addr(&mut self) -> String {
        let a: [u8; 16] = self.take(16).try_into().unwrap();
        if a[..12] == [0; 12] && a[12..] != [0; 4] {
            format!("{}.{}.{}.{}", a[12], a[13], a[14], a[15])
        } else {
            std::net::Ipv6Addr::from(a).to_string()
        }
    }
    fn net(&mut self, is_ip4: bool) -> String {
        let len = self.num(1) as usize;
        let mut a = [0; 16];
        let octets = self.take(len.div_ceil(8));
        a[..octets.len()].copy_from_slice(octets);
        if is_ip4 {
            format!("{}.{}.{}.{}/{len}", a[0], a[1], a[2], a[3])
        } else {
            format!("{}/{len}", std::net::Ipv6Addr::from(a))
        }
    }
}
pub fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

/// `+` and `-` before announced and withdrawn networks, attributes by names.
pub fn update_text(b: &[u8], as4: bool, add_path: bool) -> String {
    let mut r = Reader(b);
    let list = |r: &mut Reader, sign: char, is_ip4: bool| {
        let mut out = String::new();
        while !r.0.is_empty() {
            let id = if add_path { format!("#{} ", r.num(4)) } else { String::new() };
            out += &format!(" {sign}{id}{}", r.net(is_ip4));
        }
        out
    };
    let len = r.num(2) as usize;
    let mut out = list(&mut Reader(r.take(len)), '-', true);
    let len = r.num(2) as usize;
    let mut attrs = Reader(r.take(len));
    let mut text = String::new();
    while !attrs.0.is_empty() {
        let (flags, code) = (attrs.num(1), attrs.num(1));
        let len = attrs.num(if flags & 0x10 != 0 { 2 } else { 1 }) as usize;
        let mut v = Reader(attrs.take(len));
        match code {
            1 => text += &format!(" origin={}", v.num(1)),
            2 => {
                text += " path=";
                while !v.0.is_empty() {
                    assert_eq!(v.num(1), 2);
                    let list: Vec<_> =
                        (0..v.num(1)).map(|_| v.num(if as4 { 4 } else { 2 }).to_string()).collect();
                    text += &list.join(",");
                }
            }
            3 => {
                text += &format!(" nh={}", v.take(4).iter().map(u8::to_string).collect::<Vec<_>>().join("."))
            }
            4 => text += &format!(" med={}", v.num(4)),
            5 => text += &format!(" pref={}", v.num(4)),
            14 => {
                let (afi, safi, len) = (v.num(2), v.num(1), v.num(1) as usize);
                assert_eq!((afi, safi), (2, 1));
                text += &format!(
                    " nh={}",
                    v.take(len.min(16)).chunks(16).map(|a| Reader(a).addr()).collect::<String>()
                );
                v.take(len.saturating_sub(16) + 1);
                out += &list(&mut v, '+', false);
            }
            15 => {
                let (afi, safi) = (v.num(2), v.num(1));
                if v.0.is_empty() {
                    return format!("eor {afi}/{safi}");
                }
                out += &list(&mut v, '-', false);
            }
            _ => text += &format!(" {code}={}", hex(v.0)),
        }
    }
    out += &list(&mut r, '+', true);
    if out.is_empty() && text.is_empty() {
        return "eor 1/1".into();
    }
    format!("{}{text}", out.trim_start())
}

/// Bodies of BGP messages of the given type with checked headers.
fn bgp<'a>(r: &mut Reader<'a>, ty: u64) -> &'a [u8] {
    assert_eq!(r.take(16), [0xff; 16]);
    let len = r.num(2) as usize;
    assert_eq!(r.num(1), ty);
    r.take(len - 19)
}

/// Text of one message.
pub fn text(ty: u8, body: &[u8], add_path: bool) -> String {
    let mut r = Reader(body);
    let info = |r: &mut Reader| {
        let mut out = String::new();
        while !r.0.is_empty() {
            let (ty, len) = (r.num(2), r.num(2) as usize);
            let v = r.take(len);
            let v =
                String::from_utf8(v.to_vec()).ok().filter(|v| v.chars().all(|c| c >= ' ')).unwrap_or(hex(v));
            out += &format!(" {ty}={v}");
        }
        out
    };
    match ty {
        4 => return format!("init{}", info(&mut r)),
        5 => return format!("term{}", info(&mut r)),
        _ => {}
    }
    let (kind, flags, rd) = (r.num(1), r.num(1), r.num(8));
    let (addr, asn, id) = (r.addr(), r.num(4), r.num(4));
    let (sec, usec) = (r.num(4), r.num(4));
    assert!(usec < 1_000_000);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    if matches!(ty, 0 | 1 | 6) {
        assert!(now.abs_diff(sec) < 100, "wrong time {sec}");
    } else {
        assert_eq!((sec, usec), (0, 0));
    }
    assert_eq!(flags & 0x80 != 0, addr.contains(':') && kind != 3, "flag V");
    let view: String = [(0x20, "2"), (0x10, "out-"), (0x40, "post")]
        .iter()
        .filter(|(f, _)| flags & f != 0)
        .map(|(_, t)| *t)
        .collect();
    let mut peer = format!("{addr} {asn}");
    if kind == 3 {
        peer = format!("loc-rib {asn} {id:x}");
    }
    if kind != 0 && kind != 3 {
        peer = format!("type{kind} {rd:x} {peer}");
    } else if kind == 3 && rd != 0 {
        peer += " other";
    } else {
        assert_eq!(rd, 0);
    }
    let out = match ty {
        0 => format!("route {peer} {view}: {}", update_text(bgp(&mut r, 2), flags & 0x20 == 0, add_path)),
        1 => {
            let count = r.num(4);
            let list: Vec<_> = (0..count)
                .map(|_| {
                    let (ty, len) = (r.num(2), r.num(2) as usize);
                    let mut v = Reader(r.take(len));
                    if len == 11 {
                        format!("{ty}:{}/{}={}", v.num(2), v.num(1), v.num(8))
                    } else {
                        format!("{ty}={}", v.num(len))
                    }
                })
                .collect();
            format!("stats {peer}: {}", list.join(" "))
        }
        2 => match r.num(1) {
            code @ (1 | 3) => {
                let n = bgp(&mut r, 3);
                format!("down {peer}: {code} {}.{}", n[0], n[1])
            }
            2 => format!("down {peer}: 2 {}", r.num(2)),
            code => format!("down {peer}: {code}{}", info(&mut r)),
        },
        3 => {
            let (local, lport, rport) = (r.addr(), r.num(2), r.num(2));
            let (sent, received) = (bgp(&mut r, 1), bgp(&mut r, 1));
            let asn = |o: &[u8]| Reader(&o[1..3]).num(2);
            if kind == 3 {
                assert_eq!((&*local, lport, rport, sent), ("::", 0, 0, received));
                format!("up {peer}: {}{}", hex(sent), info(&mut r))
            } else {
                assert!(lport != 0 && rport != 0);
                format!("up {peer}: {local} {} {}{}", asn(sent), asn(received), info(&mut r))
            }
        }
        6 => {
            assert_eq!(r.num(2), 0);
            let len = r.num(2) as usize;
            let m = r.take(len);
            assert_eq!(m[..16], [0xff; 16]);
            format!("mirror {peer}: {} {}", m[18], m.len())
        }
        _ => panic!("unknown message {ty}"),
    };
    assert!(r.0.is_empty(), "rest of {out}: {}", hex(r.0));
    out
}

pub struct Station {
    listener: TcpListener,
    pub port: u16,
}
impl Station {
    pub fn new() -> Station {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        Station { listener, port }
    }
    pub fn accept(&self, lab: &mut Lab) -> Conn {
        let start = Instant::now();
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true).unwrap();
                    return Conn { stream, data: vec![], add_path: false };
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => lab.wait(Btime::millis(1)),
                Err(e) => panic!("{e}"),
            }
            assert!(start.elapsed() < PATIENCE, "no connection; log: {:#?}", lab.log());
        }
    }
}

pub struct Conn {
    pub stream: TcpStream,
    data: Vec<u8>,
    /// Networks have path identifiers.
    pub add_path: bool,
}
impl Conn {
    /// Read what is available, `false` at the end.
    pub fn read(&mut self) -> bool {
        let mut buf = vec![0; 65536];
        match self.stream.read(&mut buf) {
            Ok(0) => false,
            Ok(n) => {
                self.data.extend_from_slice(&buf[..n]);
                true
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => true,
            Err(_) => false,
        }
    }
    pub fn send(&mut self, data: &[u8]) {
        self.stream.write_all(data).unwrap();
    }
    /// Length of a complete message at the beginning.
    pub fn whole(&self) -> Option<usize> {
        let len = u32::from_be_bytes(self.data.get(1..5)?.try_into().unwrap()) as usize;
        assert_eq!(self.data[0], 3, "wrong version, the stream is broken");
        (self.data.len() >= len).then_some(len)
    }
    pub fn skip(&mut self, len: usize) {
        self.data.drain(..len);
    }
    fn parse(&mut self) -> Option<String> {
        let len = u32::from_be_bytes(self.data.get(1..5)?.try_into().unwrap()) as usize;
        if self.data.len() < len {
            return None;
        }
        let m: Vec<u8> = self.data.drain(..len).collect();
        assert_eq!(m[0], 3, "wrong version, the stream is broken");
        Some(text(m[5], &m[6..], self.add_path))
    }
    /// Next message, `None` at the end. An incomplete message at the end is an error.
    pub fn try_next(&mut self, lab: &mut Lab) -> Option<String> {
        let start = Instant::now();
        loop {
            if let Some(m) = self.parse() {
                return Some(m);
            }
            if !self.read() {
                assert!(self.parse().is_none() && self.data.is_empty(), "incomplete message at the end");
                return None;
            }
            assert!(start.elapsed() < PATIENCE, "no message; log: {:#?}", lab.log());
            lab.wait(Btime::millis(1));
        }
    }
    pub fn next(&mut self, lab: &mut Lab) -> String {
        self.try_next(lab).unwrap_or_else(|| panic!("connection closed; log: {:#?}", lab.log()))
    }
    /// Messages up to the first one containing the given text.
    pub fn until(&mut self, lab: &mut Lab, end: &str) -> Vec<String> {
        let mut list = vec![];
        loop {
            let Some(m) = self.try_next(lab) else { panic!("connection closed after {list:#?}") };
            let is_end = m.contains(end);
            list.push(m);
            if is_end {
                return list;
            }
        }
    }
    /// Nothing else is coming.
    pub fn expect_silence(&mut self, lab: &mut Lab) {
        lab.wait(Btime::millis(50));
        assert!(self.read(), "connection closed");
        assert_eq!(self.parse(), None);
    }
    pub fn expect_end(&mut self, lab: &mut Lab) {
        if let Some(m) = self.try_next(lab) {
            panic!("unexpected {m}");
        }
    }
}

/// Port for a listening socket of the daemon. The system does not use these for
/// connections, so nobody else takes it before it is opened.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    loop {
        let n = std::process::id().wrapping_mul(97) + NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 20_000 + (n % 12_000) as u16;
        if TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return port;
        }
    }
}

pub struct Daemon {
    pub lab: Lab,
    pub station: Station,
    ports: BTreeMap<&'static str, u16>,
}
impl Daemon {
    pub fn new() -> Daemon {
        let ports = ["PORTA", "PORTB"].into_iter().map(|p| (p, free_port())).collect();
        Daemon { lab: Lab::new(&[&BMP, &BGP, &STATIC]), station: Station::new(), ports }
    }
    /// `STATION`, `PORTA` and `PORTB` are replaced by ports.
    pub fn configure(&mut self, config: &str) {
        let mut config = config.replace("STATION", &self.station.port.to_string());
        for (name, port) in &self.ports {
            config = config.replace(name, &port.to_string());
        }
        self.lab.configure(&format!("router id 1.2.3.4; {config}"));
    }
    pub fn accept(&mut self) -> Conn {
        self.station.accept(&mut self.lab)
    }
    pub fn wait_up(&mut self, name: &'static str) {
        self.lab.run_until(name, |core| {
            core.find_proto(name).is_some_and(|p| core.protos[p].state == PState::Up)
        });
    }
    pub fn status(&mut self) -> String {
        let s = self.lab.cli("show protocols m");
        s.lines().last().unwrap_or("").split_once("1970").map_or(s.clone(), |(_, s)| s.into())
    }
}

/// Two instances of BGP connected with each other: `a` with the table `ta` (AS 1,
/// 127.0.0.1) and `b` with `tb` (AS 2, 127.0.0.2).
pub fn pair(opts_a: &str, channel_a: &str, opts_b: &str, channel_b: &str) -> String {
    format!(
        "ipv4 table ta; ipv4 table tb;
        protocol bgp a {{ router id 0.0.0.1; local 127.0.0.1 port PORTA as 1; neighbor 127.0.0.2 port PORTB as 2;
            multihop; strict bind; {opts_a}
            ipv4 {{ table ta; next hop address 192.0.2.1; import all; export all; {channel_a} }}; }}
        protocol bgp b {{ router id 0.0.0.2; local 127.0.0.2 port PORTB as 2; neighbor 127.0.0.1 port PORTA as 1;
            multihop; strict bind; connect delay time 1; {opts_b}
            ipv4 {{ table tb; next hop address 192.0.2.2; import all; export all; {channel_b} }}; }}
        "
    )
}
/// Instance of BMP with the given options.
pub fn bmp(opts: &str) -> String {
    format!("protocol bmp m {{ station address ip 127.0.0.1 port STATION; {opts} }}\n")
}
pub fn routes(list: &str) -> String {
    format!("protocol static s {{ ipv4 {{ table tb; }}; {list} }}\n")
}
