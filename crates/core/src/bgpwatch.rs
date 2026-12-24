//! What BGP tells about its sessions to BMP, MRT and the option `mrtdump`.
//!
//! BGP depends on none of them. It calls the functions of [`Core`] below, which
//! write the file of the global option `mrtdump` at once and pass everything
//! else through the message bus:
//!
//! - topic [`TOPIC_BGP`]: [`BgpEvent`], begin and end of sessions,
//! - topic [`TOPIC_BGP_MESSAGES`]: [`BgpMessage`] and [`BgpStateChange`].
//!
//! # Obligations of BGP
//!
//! - [`Core::bgp_session_up`] is called right after the protocol was reported as
//!   `Up`, before any route of the session is imported, and
//!   [`Core::bgp_session_down`] as soon as the session leaves the state
//!   `Established`, before routes are flushed or marked as stale. The queue then
//!   keeps the order of these events and of changes of tables.
//! - An instance attaches itself to [`TOPIC_BGP`] by [`Core::bus_attach`] when it
//!   starts. The hook announces an existing session once more, with
//!   `is_new` unset.
//! - [`Core::bgp_message`] is called for every received message before it is
//!   parsed and for every sent one, [`Core::bgp_state_change`] before the state
//!   of a connection changes. [`Core::bgp_watches_messages`] and
//!   [`Core::bgp_watches_states`] tell whether it is worth preparing the data.
//!
//! # Encoders
//!
//! BMP and MRT are crates which depend on the BGP crate, as they need its
//! encoders. These have to work for any route with BGP attributes and without a
//! BGP instance:
//!
//! - an UPDATE message with one announced or withdrawn route in the form given by
//!   a [`BgpSessionChannel`] (`bgp_bmp_encode_rte`), always with AS numbers of 4
//!   octets,
//! - an End-of-RIB message for an address family,
//! - path attributes of a route for MRT with AS numbers of 4 octets, next hops
//!   which do not fit to `NEXT_HOP` in the abbreviated `MP_REACH_NLRI`
//!   (RFC 6396, 4.3.4),
//! - an NLRI of any type for `RIB_GENERIC`.

pub use crate::bus::{TOPIC_BGP, TOPIC_BGP_MESSAGES};
use crate::channel::ChannelId;
use crate::log_err;
use crate::proto::{ProtoId, MD_MESSAGES, MD_STATES};
use crate::table::TableId;
use crate::Core;
use bird_lib::bytes::PutBytes;
use bird_lib::{Btime, IpAddr, NetType};
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::rc::Rc;

/// Ends of a connection as known at the time of an event.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BgpPeer {
    /// Addresses of the socket, `NONE` without one.
    pub remote_ip: IpAddr,
    pub local_ip: IpAddr,
    pub remote_port: u16,
    pub local_port: u16,
    pub remote_as: u32,
    pub local_as: u32,
    /// BGP identifier, zero when not known yet.
    pub remote_id: u32,
    /// The neighbor has an IPv6 address. Decides the format when there is no
    /// socket.
    pub is_ip6: bool,
    /// Index of the interface of the neighbor, zero when there is none.
    pub ifindex: u32,
    /// Both sides use AS numbers of 4 octets in messages.
    pub as4: bool,
}

/// An established session.
#[derive(Clone, Debug)]
pub struct BgpSession {
    pub proto: ProtoId,
    pub name: Rc<str>,
    pub peer: BgpPeer,
    /// Name of the VRF interface.
    pub vrf: Option<Rc<str>>,
    /// Whole OPEN messages, including the header.
    pub sent_open: Rc<[u8]>,
    pub received_open: Rc<[u8]>,
    /// Channels with an address family negotiated for this session.
    pub channels: Vec<BgpSessionChannel>,
    /// The session has just begun. Otherwise it is announced again for a new
    /// subscriber and tables contain its routes already.
    pub is_new: bool,
}

/// Channel of an established session with properties needed to encode its routes.
#[derive(Clone, Debug)]
pub struct BgpSessionChannel {
    pub channel: ChannelId,
    pub name: Rc<str>,
    /// AFI in the upper 16 bits, SAFI in the lower ones.
    pub afi: u32,
    pub net_type: NetType,
    pub table: TableId,
    pub in_table: Option<TableId>,
    pub out_table: Option<TableId>,
    /// ADD-PATH is used for received and for sent routes.
    pub add_path_rx: bool,
    pub add_path_tx: bool,
    /// The peer may use IPv6 next hops for IPv4 routes.
    pub ext_next_hop: bool,
}

/// A NOTIFICATION message.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BgpNotification {
    pub code: u8,
    pub subcode: u8,
    pub data: Rc<[u8]>,
}

/// Why a session has ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BgpDownReason {
    /// This side sent a NOTIFICATION.
    Sent(BgpNotification),
    /// This side closed the session without one, because of the given event of
    /// the state machine (RFC 4271, section 8.1).
    Closed(u16),
    /// The peer sent a NOTIFICATION.
    Received(BgpNotification),
    /// The connection was lost or closed by the peer.
    Lost,
}

/// Messages of [`TOPIC_BGP`].
#[derive(Clone, Debug)]
pub enum BgpEvent {
    Up(Rc<BgpSession>),
    Down(ProtoId, BgpDownReason),
}

/// States of a connection with numbers used by MRT.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u16)]
pub enum BgpState {
    Idle = 1,
    Connect = 2,
    Active = 3,
    OpenSent = 4,
    OpenConfirm = 5,
    Established = 6,
}

/// One message on [`TOPIC_BGP_MESSAGES`].
#[derive(Clone, Debug)]
pub struct BgpMessage {
    pub proto: ProtoId,
    pub name: Rc<str>,
    pub peer: BgpPeer,
    /// Sent by this side.
    pub is_sent: bool,
    /// Paths have identifiers. It makes sense for UPDATE only.
    pub add_path: bool,
    /// Whole message including the header.
    pub data: Rc<[u8]>,
    pub time: Btime,
}

/// Change of the state of a connection on [`TOPIC_BGP_MESSAGES`].
#[derive(Clone, Debug)]
pub struct BgpStateChange {
    pub proto: ProtoId,
    pub name: Rc<str>,
    pub peer: BgpPeer,
    pub old: BgpState,
    pub new: BgpState,
    pub time: Btime,
}

impl Core {
    /// Is a message of the session interesting for anybody?
    pub fn bgp_watches_messages(&self, pid: ProtoId, is_sent: bool) -> bool {
        (!is_sent && self.is_mrtdump(pid, MD_MESSAGES)) || self.bus_has_subscribers(TOPIC_BGP_MESSAGES)
    }
    pub fn bgp_watches_states(&self, pid: ProtoId) -> bool {
        self.is_mrtdump(pid, MD_STATES) || self.bus_has_subscribers(TOPIC_BGP_MESSAGES)
    }
    fn is_mrtdump(&self, pid: ProtoId, flag: u32) -> bool {
        self.protos.get(pid).is_some_and(|p| p.mrtdump & flag != 0)
            && self.config.as_ref().is_some_and(|c| c.mrtdump_file.is_some())
    }

    /// Report a whole message with its header (`bgp_dump_message`).
    pub fn bgp_message(&mut self, pid: ProtoId, peer: &BgpPeer, is_sent: bool, add_path: bool, data: &[u8]) {
        let time = self.now_real();
        if !is_sent && self.is_mrtdump(pid, MD_MESSAGES) {
            let record = mrt_message(peer, is_sent, add_path, data, time, false);
            self.mrtdump_write(&record);
        }
        if self.bus_has_subscribers(TOPIC_BGP_MESSAGES) {
            let (peer, name) = (peer.clone(), self.protos[pid].name.clone());
            let m = BgpMessage { proto: pid, name, peer, is_sent, add_path, data: data.into(), time };
            self.bus_publish(TOPIC_BGP_MESSAGES, Rc::new(m));
        }
    }
    /// Report a change of the state of a connection (`bgp_dump_state_change`).
    pub fn bgp_state_change(&mut self, pid: ProtoId, peer: &BgpPeer, old: BgpState, new: BgpState) {
        if old == new {
            return;
        }
        let time = self.now_real();
        if self.is_mrtdump(pid, MD_STATES) {
            self.mrtdump_write(&mrt_state_change(peer, old, new, time, false));
        }
        if self.bus_has_subscribers(TOPIC_BGP_MESSAGES) {
            let (peer, name) = (peer.clone(), self.protos[pid].name.clone());
            let m = BgpStateChange { proto: pid, name, peer, old, new, time };
            self.bus_publish(TOPIC_BGP_MESSAGES, Rc::new(m));
        }
    }
    /// Report an established session (`bmp_peer_up`).
    pub fn bgp_session_up(&mut self, session: BgpSession) {
        self.bus_publish(TOPIC_BGP, Rc::new(BgpEvent::Up(Rc::new(session))));
    }
    /// Report the end of an established session (`bmp_peer_down`).
    pub fn bgp_session_down(&mut self, pid: ProtoId, reason: BgpDownReason) {
        if self.bus_has_subscribers(TOPIC_BGP) {
            self.bus_publish(TOPIC_BGP, Rc::new(BgpEvent::Down(pid, reason)));
        }
    }

    fn mrtdump_write(&mut self, record: &[u8]) {
        let Some(name) = self.config.as_ref().and_then(|c| c.mrtdump_file.clone()) else { return };
        let now = self.now();
        if self.mrtdump.as_ref().is_none_or(|f| *f.name != *name) {
            self.mrtdump = Some(MrtLog::new(&name));
        }
        if let Some(f) = &mut self.mrtdump {
            f.write(record, now);
        }
    }
}

pub const MRT_BGP4MP: u16 = 16;
/// `BGP4MP` with a time in microseconds.
pub const MRT_BGP4MP_ET: u16 = 17;
const MRT_BGP4MP_STATE_CHANGE_AS4: u16 = 5;
const AS_TRANS: u16 = 23456;

/// A complete MRT record. The body is written by the function to a buffer which
/// contains the header already.
pub fn mrt_record(ty: u16, subtype: u16, time: Btime, body: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = Vec::with_capacity(256);
    b.p32((time.0 / 1_000_000) as u32);
    b.p16(ty);
    b.p16(subtype);
    b.p32(0);
    body(&mut b);
    mrt_finish(&mut b);
    b
}
/// Set the length in the header of a record to that of the buffer.
pub fn mrt_finish(b: &mut [u8]) {
    let len = b.len() - MRT_HEADER;
    bird_lib::bytes::put_u32(&mut b[8..], len as u32);
}
/// Length of the header of an MRT record.
pub const MRT_HEADER: usize = 12;

fn mrt_bgp4mp(
    peer: &BgpPeer,
    as4: bool,
    subtype: u16,
    time: Btime,
    et: bool,
    body: impl FnOnce(&mut Vec<u8>),
) -> Vec<u8> {
    mrt_record(if et { MRT_BGP4MP_ET } else { MRT_BGP4MP }, subtype, time, |b| {
        if et {
            b.p32((time.0 % 1_000_000) as u32);
        }
        for asn in [peer.remote_as, peer.local_as] {
            if as4 {
                b.p32(asn);
            } else {
                b.p16(asn.try_into().unwrap_or(AS_TRANS));
            }
        }
        b.p16(peer.ifindex.try_into().unwrap_or(0));
        b.p16(if peer.is_ip6 { 2 } else { 1 });
        for a in [peer.remote_ip, peer.local_ip] {
            if peer.is_ip6 {
                b.p_ip6(a.to_ip6());
            } else {
                b.p_ip4(a.to_ip4());
            }
        }
        body(b);
    })
}
/// Record with a BGP message (`mrt_dump_bgp_message`). `et` asks for a time in
/// microseconds.
pub fn mrt_message(
    peer: &BgpPeer,
    is_sent: bool,
    add_path: bool,
    data: &[u8],
    time: Btime,
    et: bool,
) -> Vec<u8> {
    let subtype = match (is_sent, peer.as4) {
        (false, false) => 1,
        (false, true) => 4,
        (true, false) => 6,
        (true, true) => 7,
    } + match (add_path, is_sent, peer.as4) {
        (false, ..) => 0,
        (true, false, false) => 7,
        (true, false, true) => 5,
        (true, true, _) => 4,
    };
    mrt_bgp4mp(peer, peer.as4, subtype, time, et, |b| b.put(data))
}
/// Record with a change of a state (`mrt_dump_bgp_state_change`).
pub fn mrt_state_change(peer: &BgpPeer, old: BgpState, new: BgpState, time: Btime, et: bool) -> Vec<u8> {
    mrt_bgp4mp(peer, true, MRT_BGP4MP_STATE_CHANGE_AS4, time, et, |b| {
        b.p16(old as u16);
        b.p16(new as u16);
    })
}

/// File to which records are appended for a long time. It is opened again when
/// somebody has renamed or removed it, as programs rotating logs do.
pub struct MrtLog {
    name: Box<str>,
    file: Option<File>,
    checked: Btime,
    /// The last attempt has failed, which was reported.
    failed: bool,
}

impl MrtLog {
    pub fn new(name: &str) -> MrtLog {
        MrtLog { name: name.into(), file: None, checked: Btime::ZERO, failed: false }
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Is the open file still the one with its name?
    fn is_current(&self, file: &File) -> bool {
        let id = |m: std::fs::Metadata| (m.dev(), m.ino());
        match (file.metadata(), std::fs::metadata(bird_lib::text::path(&self.name))) {
            (Ok(a), Ok(b)) => id(a) == id(b),
            _ => false,
        }
    }
    fn open(&mut self, now: Btime) -> std::io::Result<&mut File> {
        const CHECK_PERIOD: Btime = Btime::secs(1);
        let mut file = self.file.take();
        if now - self.checked >= CHECK_PERIOD {
            self.checked = now;
            file = file.filter(|f| self.is_current(f));
        }
        let file = match file {
            Some(f) => f,
            None => File::options().append(true).create(true).open(bird_lib::text::path(&self.name))?,
        };
        Ok(self.file.insert(file))
    }
    /// Append a record. A repeated failure is logged once.
    pub fn write(&mut self, record: &[u8], now: Btime) {
        let r = self
            .open(now)
            .map_err(|e| ("open", e))
            .and_then(|f| append(f, record).map_err(|e| ("write", e)));
        match r {
            Ok(()) => self.failed = false,
            Err((what, e)) if !self.failed => {
                self.failed = true;
                let (name, e) = (&self.name, bird_sys::strerror(bird_sys::errno_of(&e)));
                if what == "open" {
                    log_err!("Unable to open MRTDump file '{name}': {e}");
                } else {
                    log_err!("Write to MRT file '{name}' failed: {e}");
                }
            }
            Err(_) => {}
        }
    }
}

/// Write the whole record or nothing: a part of it, from a full disk, would make all later
/// records unreadable.
fn append(file: &mut File, record: &[u8]) -> std::io::Result<()> {
    let mut done = 0;
    while done < record.len() {
        match file.write(&record[done..]) {
            Ok(n) if n > 0 => done += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            r => {
                if let (true, Ok(m)) = (done > 0, file.metadata()) {
                    // Not possible for a pipe.
                    let _ = file.set_len(m.len().saturating_sub(done as u64));
                }
                return r.and(Err(std::io::ErrorKind::WriteZero.into()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::log_capture;

    fn peer() -> BgpPeer {
        BgpPeer {
            remote_ip: IpAddr::parse("10.0.0.2").unwrap(),
            local_ip: IpAddr::parse("10.0.0.1").unwrap(),
            remote_as: 65002,
            local_as: 4_200_000_000,
            ifindex: 70000,
            as4: true,
            ..BgpPeer::default()
        }
    }

    #[test]
    fn records_of_messages() {
        let time = Btime(1_700_000_000_123_456);
        let r = mrt_message(&peer(), false, false, b"message", time, false);
        let expected = [
            &b"\x65\x53\xf1\x00\x00\x10\x00\x04\x00\x00\x00\x1b"[..],
            b"\0\0\xfd\xea\xfa\x56\xea\0\0\0\0\x01\x0a\0\0\x02\x0a\0\0\x01message",
        ];
        assert_eq!(r, expected.concat());
        // Old form of AS numbers.
        let old = BgpPeer { as4: false, ..peer() };
        let r = mrt_message(&old, false, false, b"", time, false);
        assert_eq!(r[6..16], *b"\0\x01\0\0\0\x10\xfd\xea\x5b\xa0");
        // Microseconds are a part of the body.
        let r = mrt_message(&peer(), true, true, b"x", time, true);
        assert_eq!(r[4..16], *b"\0\x11\0\x0b\0\0\0\x19\0\x01\xe2\x40");
        let subtypes = |peer: &BgpPeer| {
            let r = |sent, add_path| mrt_message(peer, sent, add_path, b"", time, false)[7];
            [r(false, false), r(true, false), r(false, true), r(true, true)]
        };
        assert_eq!([subtypes(&old), subtypes(&peer())], [[1, 6, 8, 10], [4, 7, 9, 11]]);
    }

    #[test]
    fn records_of_states() {
        // Four octets for AS numbers are used always.
        let p = BgpPeer { as4: false, is_ip6: true, remote_ip: IpAddr::NONE, ..peer() };
        let r = mrt_state_change(&p, BgpState::OpenConfirm, BgpState::Established, Btime::secs(1), false);
        assert_eq!(r.len(), MRT_HEADER + 12 + 32 + 4);
        assert_eq!(r[..12], *b"\0\0\0\x01\0\x10\0\x05\0\0\0\x30");
        assert_eq!(r[MRT_HEADER + 12 + 32..], *b"\0\x05\0\x06");
    }

    #[test]
    fn rotated_and_broken_files() {
        let dir = std::env::temp_dir().join(format!("bird-mrtlog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (path, moved) = (dir.join("log"), dir.join("log.1"));
        let mut log = MrtLog::new(path.to_str().unwrap());
        log.write(b"a", Btime::secs(10));
        log.write(b"b", Btime::secs(20));
        std::fs::rename(&path, &moved).unwrap();
        log.write(b"c", Btime::secs(30));
        assert_eq!(
            (std::fs::read(&moved).unwrap(), std::fs::read(&path).unwrap()),
            (b"ab".into(), b"c".into())
        );
        std::fs::remove_dir_all(&dir).unwrap();
        let ((), msgs) = log_capture(|| (40..45).for_each(|t| log.write(b"d", Btime::secs(t))));
        assert_eq!(msgs.len(), 1, "{msgs:?}");
        assert!(msgs[0].1.ends_with("No such file or directory"), "{msgs:?}");
    }
}
