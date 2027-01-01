//! A cache server controlled by the test step by step.
#![allow(dead_code)]

use bird_core::prelude::*;
use bird_testkit::Lab;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

pub const PATIENCE: Duration = Duration::from_secs(20);
/// Session identifier of the cache.
pub const SESSION: u16 = 7;

pub struct Cache {
    listener: TcpListener,
    pub port: u16,
}
impl Cache {
    pub fn new() -> Cache {
        Cache::on("127.0.0.1", 0)
    }
    pub fn on(addr: &str, port: u16) -> Cache {
        let listener = TcpListener::bind((addr, port)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        Cache { listener, port }
    }
    /// Wait for a connection.
    pub fn accept(&self, lab: &mut Lab) -> Peer {
        let start = Instant::now();
        loop {
            if let Some(p) = self.try_accept() {
                return p;
            }
            assert!(start.elapsed() < PATIENCE, "no connection; log: {:#?}", lab.log());
            lab.wait(Btime::millis(1));
        }
    }
    pub fn try_accept(&self) -> Option<Peer> {
        match self.listener.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(true).unwrap();
                Some(Peer { stream: s, data: vec![] })
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => None,
            Err(e) => panic!("{e}"),
        }
    }
    /// Accept a connection which sends Reset Query of the given version.
    pub fn accept_query(&self, lab: &mut Lab, version: u8) -> Peer {
        let mut p = self.accept(lab);
        assert_eq!(p.recv(lab), pdu(version, 2, 0, &[]));
        p
    }
}

/// Connection of a router.
pub struct Peer {
    stream: TcpStream,
    data: Vec<u8>,
}
impl Peer {
    /// Read what is available, `false` at the end.
    fn read(&mut self) -> bool {
        let mut buf = [0; 4096];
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
    /// Read until the end whatever comes.
    pub fn skip_greeting(&mut self, lab: &mut Lab) {
        let start = Instant::now();
        while self.read() {
            assert!(start.elapsed() < PATIENCE, "still open; log: {:#?}", lab.log());
            lab.wait(Btime::millis(1));
        }
    }
    /// Wait for one PDU.
    pub fn recv(&mut self, lab: &mut Lab) -> Vec<u8> {
        let start = Instant::now();
        loop {
            if let Some(len) = self.data.get(4..8) {
                let len = u32::from_be_bytes(len.try_into().unwrap()) as usize;
                if self.data.len() >= len {
                    return self.data.drain(..len).collect();
                }
            }
            let is_open = self.read();
            assert!(is_open || self.data.len() >= 8, "connection closed; log: {:#?}", lab.log());
            assert!(start.elapsed() < PATIENCE, "nothing received; log: {:#?}", lab.log());
            lab.wait(Btime::millis(1));
        }
    }
    pub fn send(&mut self, data: &[u8]) {
        // Never more than what fits to buffers of the system.
        self.stream.write_all(data).unwrap();
    }
    /// Stream a transfer larger than both socket buffers, allowing back pressure.
    pub fn stream(&mut self, lab: &mut Lab, mut data: &[u8]) {
        let start = Instant::now();
        while !data.is_empty() {
            match self.stream.write(data) {
                Ok(0) => panic!("closed"),
                Ok(n) => data = &data[n..],
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    assert!(start.elapsed() < PATIENCE, "cache blocked");
                    lab.run(|core| core.run_once(Btime::ZERO));
                }
                Err(e) => panic!("{e}"),
            }
        }
    }
    /// Send the same data again and again, without reading anything, until the router closes
    /// the connection.
    pub fn flood(&mut self, lab: &mut Lab, data: &[u8]) {
        let (start, mut pos) = (Instant::now(), 0);
        loop {
            match self.stream.write(&data[pos..]) {
                Ok(n) => pos = (pos + n) % data.len(),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
            assert!(start.elapsed() < PATIENCE, "still open");
            lab.wait(Btime::millis(1));
        }
    }
    /// Wait for the end of the connection. Nothing may come before it.
    pub fn expect_close(&mut self, lab: &mut Lab) {
        let start = Instant::now();
        while self.read() {
            assert_eq!(self.data, []);
            assert!(start.elapsed() < PATIENCE, "not closed; log: {:#?}", lab.log());
            lab.wait(Btime::millis(1));
        }
    }
    /// Error Report: its code, text and the erroneous PDU.
    pub fn recv_error(&mut self, lab: &mut Lab) -> (u16, String, Vec<u8>) {
        let e = self.recv(lab);
        assert_eq!(e[1], 10, "not an error: {e:?}");
        let len = u32::from_be_bytes(e[8..12].try_into().unwrap()) as usize;
        let (wrong, text) = e[12..].split_at(len);
        (u16::from_be_bytes([e[2], e[3]]), String::from_utf8(text[4..].to_vec()).unwrap(), wrong.to_vec())
    }
    pub fn assert_silent(&mut self, lab: &mut Lab) {
        lab.wait(Btime::millis(30));
        assert!(self.read(), "connection closed");
        assert_eq!(self.data, []);
    }
}

pub fn pdu(version: u8, ty: u8, field: u16, body: &[u8]) -> Vec<u8> {
    let mut b = vec![version, ty];
    b.extend(field.to_be_bytes());
    b.extend((8 + body.len() as u32).to_be_bytes());
    b.extend(body);
    b
}
pub fn notify(version: u8, serial: u32) -> Vec<u8> {
    pdu(version, 0, SESSION, &serial.to_be_bytes())
}
pub fn serial_query(version: u8, serial: u32) -> Vec<u8> {
    pdu(version, 1, SESSION, &serial.to_be_bytes())
}
pub fn response(version: u8) -> Vec<u8> {
    pdu(version, 3, SESSION, &[])
}
pub fn cache_reset(version: u8) -> Vec<u8> {
    pdu(version, 8, 0, &[])
}
pub fn end(version: u8, serial: u32) -> Vec<u8> {
    end_with(version, serial, [3600, 600, 7200])
}
pub fn end_with(version: u8, serial: u32, intervals: [u32; 3]) -> Vec<u8> {
    let mut b = serial.to_be_bytes().to_vec();
    if version > 0 {
        b.extend(intervals.iter().flat_map(|i| i.to_be_bytes()));
    }
    pdu(version, 7, SESSION, &b)
}
/// ROA such as `10.0.0.0/8-16 AS1`, `-` before it stands for a withdrawal.
pub fn roa(version: u8, text: &str) -> Vec<u8> {
    let (announce, text) = text.strip_prefix('-').map_or((1, text), |t| (0, t));
    let (net, asn) = text.split_once(" AS").unwrap();
    let (prefix, lengths) = net.split_once('/').unwrap();
    let (pxlen, max_pxlen) = lengths.split_once('-').unwrap();
    let mut b = vec![announce, pxlen.parse().unwrap(), max_pxlen.parse().unwrap(), 0];
    let ty = if prefix.contains(':') {
        b.extend(prefix.parse::<Ipv6Addr>().unwrap().octets());
        6
    } else {
        b.extend(prefix.parse::<Ipv4Addr>().unwrap().octets());
        4
    };
    b.extend(asn.parse::<u32>().unwrap().to_be_bytes());
    pdu(version, ty, 0, &b)
}
pub fn aspa(announce: bool, customer: u32, providers: &[u32]) -> Vec<u8> {
    let b: Vec<u8> = [&[customer], providers].concat().iter().flat_map(|a| a.to_be_bytes()).collect();
    pdu(2, 11, u16::from(announce) << 8, &b)
}
pub fn error(version: u8, code: u16, text: &str) -> Vec<u8> {
    let b = [&0u32.to_be_bytes(), &(text.len() as u32).to_be_bytes()[..], text.as_bytes()].concat();
    pdu(version, 10, code, &b)
}
/// All data in one answer to Reset Query.
pub fn data(version: u8, serial: u32, roas: &[&str]) -> Vec<u8> {
    let mut b = response(version);
    roas.iter().for_each(|r| b.extend(roa(version, r)));
    b.extend(end(version, serial));
    b
}

/// Wait until the protocol `r` has the given status.
pub fn wait_status(lab: &mut Lab, status: &str) {
    lab.run_until(status, |core| {
        let pid = core.find_proto("r").unwrap();
        core.protos[pid].inst.as_ref().is_some_and(|p| p.get_status(core) == status)
    });
    lab.settle();
}
/// Value of a line of `show protocols all`.
pub fn info(lab: &mut Lab, name: &str) -> String {
    let out = lab.cli("show protocols all r");
    let mut lines = out.lines().filter_map(|l| l.trim_start_matches("1006-").split_once(':'));
    let line = lines.find(|(n, _)| n.trim() == name);
    line.unwrap_or_else(|| panic!("no {name} in {out}")).1.trim().to_owned()
}
