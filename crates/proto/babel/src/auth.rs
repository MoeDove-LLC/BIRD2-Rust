//! Authentication by message authentication codes (RFC 8967).
//!
//! A code for every key is behind the body of a packet. The body contains a
//! packet counter, which protects against replays, and an index, which is chosen
//! again when the counter is lost. A neighbor with an unknown index is asked to
//! repeat a random number in an authenticated packet.

use crate::config::IfaceConfig;
use crate::neighbor::Contact;
use crate::packet::{put_tlv, tlv, Fault, Tlv, Tlvs, HEADER_LENGTH};
use bird_core::lib::bytes::{put_u16, PutBytes};
use bird_core::lib::mac::{mac_compute, secret_eq, MacAlg};
use bird_core::password::Password;
use bird_core::prelude::*;
use bird_core::sys::random::random_bytes;

/// Length of our index, the longest one allowed.
const INDEX_LENGTH: usize = 32;
/// Length of our nonces and the longest accepted one.
const NONCE_LENGTH: usize = 10;
const MAX_NONCE_LENGTH: usize = 192;

const TLV_HEADER_LENGTH: usize = 2;

const CHALLENGE_TIMEOUT: Btime = Btime::secs(30);
/// The shortest interval between challenges, and between replies.
const CHALLENGE_INTERVAL: Btime = Btime::millis(300);

/// Space needed in every packet (`babel_auth_set_tx_overhead`).
pub fn overhead(cf: &IfaceConfig) -> usize {
    if !cf.has_auth() {
        return 0;
    }
    let macs = cf.passwords.iter().map(|p| TLV_HEADER_LENGTH + algorithm(p).length());
    TLV_HEADER_LENGTH + 4 + INDEX_LENGTH + macs.sum::<usize>()
}

fn algorithm(p: &Password) -> MacAlg {
    p.alg.unwrap_or(MacAlg::HmacSha256)
}

/// Addresses and ports are authenticated too.
pub struct PseudoHeader([u8; 36]);

impl PseudoHeader {
    pub fn new(src: IpAddr, sport: u16, dst: IpAddr, dport: u16) -> PseudoHeader {
        let mut b = [0; 36];
        b[..16].copy_from_slice(&src.octets());
        put_u16(&mut b[16..], sport);
        b[18..34].copy_from_slice(&dst.octets());
        put_u16(&mut b[34..], dport);
        PseudoHeader(b)
    }
}

/// Counter of packets sent by an interface.
pub struct PacketCounter {
    index: [u8; INDEX_LENGTH],
    pc: u32,
}

impl PacketCounter {
    /// `babel_auth_reset_index`
    pub fn new() -> PacketCounter {
        let mut index = [0; INDEX_LENGTH];
        random_bytes(&mut index);
        PacketCounter { index, pc: 1 }
    }
    /// Put the counter behind the body (`babel_auth_add_tlvs`).
    pub fn add_to(&mut self, body: &mut Vec<u8>) {
        put_tlv(body, tlv::PC, |b| {
            b.p32(self.pc);
            b.put(&self.index);
        });
        self.pc = self.pc.wrapping_add(1);
        if self.pc == 0 {
            *self = PacketCounter::new();
        }
    }
}

/// Append codes of all keys which are valid now, `false` when there is none
/// (`babel_auth_sign`).
pub fn sign(cf: &IfaceConfig, pkt: &mut Vec<u8>, header: &PseudoHeader, now_real: Btime) -> bool {
    let length = pkt.len();
    for key in cf.passwords.iter().filter(|p| p.can_generate(now_real)) {
        let mac = mac_compute(algorithm(key), &key.key, &[&header.0, &pkt[..length]]);
        put_tlv(pkt, tlv::MAC, |b| b.put(&mac));
    }
    pkt.len() > length
}

#[derive(PartialEq, Eq, Debug)]
pub enum MacError {
    NoSignature,
    Damaged(Fault),
    NoMatch,
}

/// Look for a code in the trailer made by any valid key
/// (`babel_auth_check_mac`). `pkt` is without the trailer.
pub fn check_mac(
    cf: &IfaceConfig,
    pkt: &[u8],
    trailer: &[u8],
    header: &PseudoHeader,
    now_real: Btime,
) -> Result<(), MacError> {
    if trailer.len() < TLV_HEADER_LENGTH {
        return Err(MacError::NoSignature);
    }
    for key in cf.passwords.iter().filter(|p| p.can_accept(now_real)) {
        let expected = mac_compute(algorithm(key), &key.key, &[&header.0, pkt]);
        for t in Tlvs::new(trailer, pkt.len()) {
            let t = t.map_err(MacError::Damaged)?;
            if t.ty == tlv::MAC && secret_eq(t.value, &expected) {
                return Ok(());
            }
        }
    }
    Err(MacError::NoMatch)
}

/// Contents of an authenticated packet important for authentication.
#[derive(Default, Debug)]
pub struct AuthInfo<'a> {
    /// Packet counter and index.
    pub counter: Option<(u32, &'a [u8])>,
    pub challenge: Option<&'a [u8]>,
    pub reply: Option<&'a [u8]>,
}

impl<'a> AuthInfo<'a> {
    /// Read a body. Damaged TLVs are reported to `log`; without a result, the
    /// packet cannot be used.
    pub fn parse(body: &'a [u8], is_unicast: bool, mut log: impl FnMut(Fault)) -> Option<AuthInfo<'a>> {
        let mut info = AuthInfo::default();
        for t in Tlvs::new(body, HEADER_LENGTH) {
            match t {
                Ok(t) => {
                    if info.read(&t, is_unicast).is_none() {
                        log(Fault::Parse(t.ty, t.pos));
                        return None;
                    }
                }
                Err(f) => log(f),
            }
        }
        Some(info)
    }
    /// `None` for a damaged TLV.
    fn read(&mut self, t: &Tlv<'a>, is_unicast: bool) -> Option<()> {
        match t.ty {
            // Only the first one is used.
            tlv::PC => {
                let (pc, index) = t.value.split_first_chunk()?;
                if self.counter.is_none() && index.len() <= INDEX_LENGTH {
                    self.counter = Some((u32::from_be_bytes(*pc), index));
                }
            }
            tlv::CHALLENGE_REQUEST if is_unicast && t.value.len() <= MAX_NONCE_LENGTH => {
                self.challenge = Some(t.value);
            }
            tlv::CHALLENGE_REPLY if self.reply.is_none() && t.value.len() == NONCE_LENGTH => {
                self.reply = Some(t.value);
            }
            _ => {}
        }
        Some(())
    }
}

/// Our question to a neighbor.
struct Challenge {
    nonce: [u8; NONCE_LENGTH],
    expires: Btime,
}

/// Authentication state of a neighbor.
#[derive(Default)]
pub struct PeerAuth {
    /// The last packet was authentic.
    pub has_passed: bool,
    /// `None` until it answers a challenge.
    index: Option<Vec<u8>>,
    // A multicast packet may be received long after unicast ones sent later. An
    // attacker cannot change the destination.
    unicast_pc: u32,
    multicast_pc: u32,
    challenge: Option<Challenge>,
    next_challenge: Btime,
    next_reply: Btime,
}

#[derive(PartialEq, Eq, Debug)]
pub enum CounterError {
    Missing,
    WrongIndex,
    /// Number of the packet and the last accepted one.
    Low(u32, u32),
}

impl PeerAuth {
    /// Shall a challenge be answered now?
    pub fn allows_reply(&mut self, now: Btime) -> bool {
        let is_allowed = self.next_reply <= now;
        if is_allowed {
            self.next_reply = now + CHALLENGE_INTERVAL;
        }
        is_allowed
    }
    /// New random number for a challenge, unless there was one just now.
    pub fn new_challenge(&mut self, now: Btime) -> Option<Vec<u8>> {
        if self.next_challenge > now {
            return None;
        }
        let mut nonce = [0; NONCE_LENGTH];
        random_bytes(&mut nonce);
        self.challenge = Some(Challenge { nonce, expires: now + CHALLENGE_TIMEOUT });
        self.next_challenge = now + CHALLENGE_INTERVAL;
        Some(nonce.to_vec())
    }

    /// Protection against replays (`babel_auth_check_pc`; RFC 8967, section 4.3). An answer
    /// to a challenge comes from a neighbor which is new or was started again.
    pub fn check_counter(
        &mut self,
        info: &AuthInfo<'_>,
        is_unicast: bool,
        now: Btime,
    ) -> Result<Contact, CounterError> {
        self.has_passed = false;
        let (pc, index) = info.counter.ok_or(CounterError::Missing)?;
        let is_answer = |c: &Challenge| c.expires > now && info.reply.is_some_and(|r| secret_eq(r, &c.nonce));
        let mut contact = Contact::Known;
        if self.challenge.as_ref().is_some_and(is_answer) {
            // An answer is valid once, otherwise its replay would reset counters.
            self.challenge = None;
            contact = match self.index.replace(index.to_vec()) {
                None => Contact::New,
                Some(old) if old != index => Contact::Restarted,
                Some(_) => Contact::Known,
            };
            (self.unicast_pc, self.multicast_pc) = (pc, pc);
        } else if self.index.as_deref() != Some(index) {
            return Err(CounterError::WrongIndex);
        } else {
            let last = if is_unicast { &mut self.unicast_pc } else { &mut self.multicast_pc };
            if *last >= pc {
                return Err(CounterError::Low(pc, *last));
            }
            *last = pc;
        }
        self.has_passed = true;
        Ok(contact)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AuthType, IfaceType};
    use crate::packet::split_packet;

    const NOW: Btime = Btime::secs(100);
    const ALGORITHMS: [MacAlg; 9] = [
        MacAlg::HmacSha1,
        MacAlg::HmacSha224,
        MacAlg::HmacSha256,
        MacAlg::HmacSha384,
        MacAlg::HmacSha512,
        MacAlg::Blake2s128,
        MacAlg::Blake2s256,
        MacAlg::Blake2b256,
        MacAlg::Blake2b512,
    ];

    fn password(key: &str, alg: Option<MacAlg>) -> Password {
        Password {
            key: key.as_bytes().into(),
            id: 1,
            alg,
            accept_from: Btime::ZERO,
            accept_to: Btime::ZERO,
            generate_from: Btime::ZERO,
            generate_to: Btime::ZERO,
        }
    }
    fn config(passwords: Vec<Password>) -> IfaceConfig {
        IfaceConfig { auth_type: AuthType::Mac, passwords, ..IfaceConfig::for_tests(IfaceType::Wired) }
    }
    fn header() -> PseudoHeader {
        PseudoHeader::new(IpAddr::parse("fe80::1").unwrap(), 1, IpAddr::parse("ff02::1:6").unwrap(), 2)
    }
    fn check(cf: &IfaceConfig, pkt: &[u8], header: &PseudoHeader) -> Result<(), MacError> {
        let Ok(b) = split_packet(pkt) else { panic!("invalid header") };
        check_mac(cf, &pkt[..HEADER_LENGTH + b.body.len()], b.trailer, header, NOW)
    }

    #[test]
    fn signatures() {
        let body = [42, 2, 0, 4, 3, 2, 0, 1];
        for alg in ALGORITHMS {
            let cf = config(vec![password("0123456789abcdef", Some(alg))]);
            let mut pkt = body.to_vec();
            assert!(sign(&cf, &mut pkt, &header(), NOW));
            assert_eq!(pkt.len(), body.len() + 2 + alg.length());
            assert_eq!(check(&cf, &pkt, &header()), Ok(()));
            // Everything is protected.
            for i in 4..pkt.len() {
                let mut other = pkt.clone();
                other[i] ^= 1;
                assert!(check(&cf, &other, &header()).is_err(), "octet {i}");
            }
            let other = PseudoHeader::new(IpAddr::parse("fe80::2").unwrap(), 1, IpAddr::NONE, 2);
            assert_eq!(check(&cf, &pkt, &other), Err(MacError::NoMatch));
            assert_eq!(
                check(&config(vec![password("x", Some(alg))]), &pkt, &header()),
                Err(MacError::NoMatch)
            );
        }
        let cf = config(vec![password("a", None)]);
        assert_eq!(check(&cf, &body, &header()), Err(MacError::NoSignature));
        let damaged = [&body[..], &[16, 40, 1]].concat();
        assert_eq!(check(&cf, &damaged, &header()), Err(MacError::Damaged(Fault::Framing(16, 8))));
    }

    #[test]
    fn change_of_keys() {
        let (old, new) = (password("old", None), password("new", None));
        let both = config(vec![old.clone(), new.clone()]);
        let mut pkt = vec![42, 2, 0, 0];
        assert!(sign(&both, &mut pkt, &header(), NOW));
        assert_eq!(check(&config(vec![new.clone()]), &pkt, &header()), Ok(()));
        assert_eq!(check(&config(vec![old.clone()]), &pkt, &header()), Ok(()));
        // An expired key is not used in either direction.
        let old = Password { accept_to: NOW, generate_to: NOW, ..old };
        let cf = config(vec![old]);
        assert_eq!(check(&cf, &pkt, &header()), Err(MacError::NoMatch));
        let mut pkt = vec![42, 2, 0, 0];
        assert!(!sign(&cf, &mut pkt, &header(), NOW));
        assert_eq!(pkt.len(), 4);
    }

    #[test]
    fn packet_counters() {
        let mut p = PeerAuth::default();
        let info = |pc, index| AuthInfo { counter: Some((pc, index)), ..AuthInfo::default() };
        assert_eq!(p.check_counter(&AuthInfo::default(), false, NOW), Err(CounterError::Missing));
        // Unknown neighbors have to answer, even with an empty index.
        assert_eq!(p.check_counter(&info(5, b""), false, NOW), Err(CounterError::WrongIndex));
        let nonce = p.new_challenge(NOW).unwrap();
        assert!(p.new_challenge(NOW + CHALLENGE_INTERVAL - Btime::micros(1)).is_none());
        let reply = |pc| AuthInfo { reply: Some(&nonce), ..info(pc, b"a") };
        assert!(p.check_counter(&reply(5), true, NOW + CHALLENGE_TIMEOUT).is_err());
        assert!(!p.has_passed);
        assert_eq!(p.check_counter(&reply(5), true, NOW), Ok(Contact::New));
        assert!(p.has_passed);

        // The counter has to grow, for each kind of packets alone.
        assert_eq!(p.check_counter(&info(5, b"a"), true, NOW), Err(CounterError::Low(5, 5)));
        assert!(!p.has_passed);
        assert_eq!(p.check_counter(&info(9, b"a"), true, NOW), Ok(Contact::Known));
        assert_eq!(p.check_counter(&info(6, b"a"), false, NOW), Ok(Contact::Known));
        assert_eq!(p.check_counter(&info(6, b"a"), false, NOW), Err(CounterError::Low(6, 6)));
        // The answer is not valid again.
        assert_eq!(p.check_counter(&reply(5), true, NOW), Err(CounterError::Low(5, 9)));
        assert_eq!(p.check_counter(&info(10, b"b"), true, NOW), Err(CounterError::WrongIndex));
        // It was started again.
        let nonce = p.new_challenge(NOW + CHALLENGE_INTERVAL).unwrap();
        let reply = AuthInfo { reply: Some(&nonce), ..info(1, b"b") };
        assert_eq!(p.check_counter(&reply, true, NOW), Ok(Contact::Restarted));
    }

    #[test]
    fn counter_overflow_changes_index() {
        let mut c = PacketCounter { index: [7; INDEX_LENGTH], pc: u32::MAX };
        let mut body = vec![];
        c.add_to(&mut body);
        assert_eq!(body[..7], [17, 36, 255, 255, 255, 255, 7]);
        assert_eq!(c.pc, 1);
        assert_ne!(c.index, [7; INDEX_LENGTH]);
    }

    #[test]
    fn contents() {
        let parse = |body: &[u8], is_unicast| {
            let mut faults = vec![];
            let info = AuthInfo::parse(body, is_unicast, |f| faults.push(f));
            (info.map(|i| (i.counter.map(|c| c.0), i.challenge.is_some(), i.reply.is_some())), faults)
        };
        let body = [&[17, 5, 0, 0, 0, 9, 1, 17, 4, 0, 0, 0, 1, 18, 1, 5, 19, 10][..], &[0; 10]].concat();
        assert_eq!(parse(&body, true), (Some((Some(9), true, true)), vec![]));
        // A challenge for everybody is not answered.
        assert_eq!(parse(&body, false), (Some((Some(9), false, true)), vec![]));
        assert_eq!(parse(&[17, 3, 0, 0, 0], true), (None, vec![Fault::Parse(17, 4)]));
        assert_eq!(
            parse(&[17, 4, 0, 0, 0, 1, 19, 9], true),
            (Some((Some(1), false, false)), vec![Fault::Framing(19, 10)])
        );
        let long = [&[17, 37][..], &[0; 37], &[18, 193], &[0; 193]].concat();
        assert_eq!(parse(&long, true).0, Some((None, false, false)));
    }
}
