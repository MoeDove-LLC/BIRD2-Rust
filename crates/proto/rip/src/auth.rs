//! Authentication of packets (RFC 2453 and RFC 4822).
//!
//! The first block after headers contains a password, or parameters of a hash
//! which covers the packet and is in a trailer behind it.

use crate::config::{AuthLength, AuthType, IfaceConfig, PASSWD_LENGTH};
use crate::packet::BLOCK_LENGTH;
use bird_core::lib::bytes::{get_u16, get_u32, put_u16, put_u32};
use bird_core::lib::mac::{hashed_key, mac_compute, mac_verify, MacAlg, HMAC_MAGIC};
use bird_core::password::{
    max_mac_length, password_find, password_find_by_id, password_find_by_value, Password,
};
use bird_core::prelude::*;

const MARK: u16 = 0xffff;
const TRAILER_MARK: [u8; TRAILER_HEADER_LENGTH] = [0xff, 0xff, 0x00, 0x01];
const TRAILER_HEADER_LENGTH: usize = 4;

/// Space which has to be left behind a packet.
pub fn trailer_length(cf: &IfaceConfig) -> usize {
    match cf.auth_type {
        AuthType::Cryptographic => TRAILER_HEADER_LENGTH + max_mac_length(&cf.passwords),
        _ => 0,
    }
}

fn algorithm(p: &Password) -> MacAlg {
    p.alg.unwrap_or(MacAlg::Md5)
}

/// What is hashed at the place of the hash: the key for keyed hashes, a constant
/// for others (RFC 4822, section 2.5).
fn filler(p: &Password) -> Vec<u8> {
    let alg = algorithm(p);
    if is_keyed_hash(alg) {
        let mut f = p.key.to_vec();
        f.resize(alg.length(), 0);
        f
    } else {
        HMAC_MAGIC.to_be_bytes().repeat(alg.length() / 4)
    }
}
fn is_keyed_hash(alg: MacAlg) -> bool {
    !alg.is_hmac()
}

/// Is it after the end of the validity of a key? Zero means that there is no end.
fn is_over(end: Btime, now_real: Btime) -> bool {
    !end.is_zero() && end <= now_real
}
/// The key which was valid as the last one, when there is none for sent messages now.
fn last_to_send(list: &[Password], now_real: Btime) -> Option<&Password> {
    // Neighbors have the same keys, so prefer the one which they accept for the longest time.
    let ends = |p: &&Password| (p.accept_to.is_zero(), p.accept_to, p.generate_to);
    let is_missing = !list.iter().any(|p| p.can_generate(now_real));
    list.iter().filter(|p| is_missing && is_over(p.generate_to, now_real)).max_by_key(ends)
}
/// Keys which were valid as the last ones, when there is none for received messages now.
fn last_to_accept(list: &[Password], now_real: Btime) -> impl Iterator<Item = &Password> {
    let is_missing = !list.iter().any(|p| p.can_accept(now_real));
    let is_old = move |p: &&Password| is_missing && is_over(p.accept_to, now_real);
    let end = list.iter().filter(is_old).map(|p| p.accept_to).max();
    list.iter().filter(move |p| Some(p.accept_to) == end)
}
/// An expired key while there is no valid one for one of the directions.
pub fn expired_key(cf: &IfaceConfig, now_real: Btime) -> Option<&Password> {
    last_to_send(&cf.passwords, now_real).or_else(|| last_to_accept(&cf.passwords, now_real).next())
}
/// Stop of routing is not advisable when the last key expires, so it is used until there is
/// another one (RFC 4822, section 5.1).
fn keeps_last_key(cf: &IfaceConfig) -> bool {
    cf.auth_type == AuthType::Cryptographic && !cf.fail_secure
}

/// Fill in the authentication block, which is at `pos`, and append the trailer.
/// `false` when there is no key which can be used now.
pub fn seal(cf: &IfaceConfig, pkt: &mut Vec<u8>, pos: usize, seq: u32, now_real: Btime) -> bool {
    if cf.auth_type == AuthType::None {
        return true;
    }
    let last = || last_to_send(&cf.passwords, now_real).filter(|_| keeps_last_key(cf));
    let Some(key) = password_find(&cf.passwords, false, now_real).or_else(last) else { return false };
    let len = pkt.len();
    let Some(block) = pkt.get_mut(pos..pos + BLOCK_LENGTH) else { return false };
    block.fill(0);
    put_u16(block, MARK);
    put_u16(&mut block[2..], cf.auth_type as u16);
    if cf.auth_type == AuthType::Plaintext {
        let n = key.key.len().min(PASSWD_LENGTH);
        block[4..4 + n].copy_from_slice(&key.key[..n]);
        return true;
    }
    let alg = algorithm(key);
    let is_whole = match cf.auth_length {
        AuthLength::Auto => is_keyed_hash(alg),
        AuthLength::Rfc => false,
        AuthLength::Trailer => true,
    };
    put_u16(&mut block[4..], len as u16);
    block[6] = key.id as u8;
    block[7] = (alg.length() + if is_whole { TRAILER_HEADER_LENGTH } else { 0 }) as u8;
    put_u32(&mut block[8..], seq);
    pkt.extend_from_slice(&TRAILER_MARK);
    let hashed = hashed_key(alg, &key.key).filter(|_| cf.hash_long_keys);
    let mac = mac_compute(alg, hashed.as_deref().unwrap_or(&key.key), &[pkt, &filler(key)]);
    pkt.extend_from_slice(&mac);
    true
}

/// Last sequence numbers of a neighbor.
pub struct Sequence<'a> {
    /// For a key.
    pub last: &'a dyn Fn(u8) -> u32,
    /// The neighbor lost connectivity, so it may start again from zero.
    pub may_restart: bool,
}

#[derive(PartialEq, Eq, Debug)]
pub enum AuthError {
    Refused(&'static str, u32),
    LowSequence { received: u32, last: u32 },
}

#[derive(PartialEq, Eq, Debug)]
pub struct Verified {
    /// Length of the packet without the trailer.
    pub length: usize,
    /// Key and sequence number to be remembered.
    pub sequence: Option<(u8, u32)>,
    /// The sender uses a long key in the other way than we do.
    pub has_other_form: bool,
}

/// Check a packet whose headers have the length `pos`.
pub fn check(
    cf: &IfaceConfig,
    pkt: &[u8],
    pos: usize,
    seq: &Sequence<'_>,
    now_real: Btime,
) -> Result<Verified, AuthError> {
    let refuse = |why, value| Err(AuthError::Refused(why, value));
    let block = pkt.get(pos..pos + BLOCK_LENGTH).filter(|b| get_u16(b) == MARK);
    let ty = block.map_or(0, |b| get_u16(&b[2..]));
    if ty != cf.auth_type as u16 {
        return refuse("authentication method mismatch", ty.into());
    }
    let verified = |length, sequence| Ok(Verified { length, sequence, has_other_form: false });
    let (AuthType::Plaintext | AuthType::Cryptographic, Some(b)) = (cf.auth_type, block) else {
        return verified(pkt.len(), None);
    };
    if cf.auth_type == AuthType::Plaintext {
        return match password_find_by_value(&cf.passwords, &b[4..], now_real) {
            Some(_) => verified(pkt.len(), None),
            None => refuse("wrong password", 0),
        };
    }

    let (length, id, mac_len, received) = (get_u16(&b[4..]) as usize, b[6], b[7] as usize, get_u32(&b[8..]));
    // Neighbors have the same keys, so they may still send with the last one when there is already
    // another one for received messages only.
    let last = || {
        let mut old = last_to_accept(&cf.passwords, now_real).chain(last_to_send(&cf.passwords, now_real));
        old.find(|p| keeps_last_key(cf) && p.id == id.into())
    };
    let Some(key) = password_find_by_id(&cf.passwords, id.into(), now_real).or_else(last) else {
        return refuse("no suitable password found", id.into());
    };
    if length < pos + BLOCK_LENGTH {
        return refuse("too short", length as u32);
    }
    if !(length - pos).is_multiple_of(BLOCK_LENGTH) {
        return refuse("invalid length", length as u32);
    }
    let expected = algorithm(key).length();
    if length + TRAILER_HEADER_LENGTH + expected != pkt.len() {
        return refuse("packet length mismatch", pkt.len() as u32);
    }
    // There are two interpretations of the field.
    if mac_len != expected && mac_len != expected + TRAILER_HEADER_LENGTH {
        return refuse("wrong authentication length", mac_len as u32);
    }
    let (data, mac) = pkt.split_at(length + TRAILER_HEADER_LENGTH);
    if !data.ends_with(&TRAILER_MARK) {
        return refuse("authentication trailer is missing", 0);
    }
    let last = (seq.last)(id);
    if received < last && !(received == 0 && seq.may_restart) {
        return Err(AuthError::LowSequence { received, last });
    }
    // Both ways to use a long key prove that the sender knows it. Routers can thus be changed one
    // after another.
    let is_right = |k: &[u8]| mac_verify(algorithm(key), k, &[data, &filler(key)], mac);
    let hashed = hashed_key(algorithm(key), &key.key);
    let (ours, other) = match &hashed {
        Some(k) if cf.hash_long_keys => (&k[..], Some(&key.key[..])),
        k => (&key.key[..], k.as_deref()),
    };
    let has_other_form = !is_right(ours);
    if has_other_form && !other.is_some_and(is_right) {
        return refuse("wrong authentication code", id.into());
    }
    Ok(Verified { length, sequence: Some((id, received)), has_other_form })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Btime = Btime::secs(1000);
    const POS: usize = 4;
    const ALGORITHMS: [MacAlg; 14] = [
        MacAlg::Md5,
        MacAlg::Sha1,
        MacAlg::Sha256,
        MacAlg::Sha384,
        MacAlg::Sha512,
        MacAlg::HmacMd5,
        MacAlg::HmacSha1,
        MacAlg::HmacSha256,
        MacAlg::HmacSha384,
        MacAlg::HmacSha512,
        MacAlg::Blake2s128,
        MacAlg::Blake2s256,
        MacAlg::Blake2b256,
        MacAlg::Blake2b512,
    ];

    fn password(id: u32, key: &str, alg: Option<MacAlg>) -> Password {
        Password {
            key: key.as_bytes().into(),
            id,
            alg,
            accept_from: Btime::ZERO,
            accept_to: Btime::ZERO,
            generate_from: Btime::ZERO,
            generate_to: Btime::ZERO,
        }
    }
    fn config(auth_type: AuthType, passwords: Vec<Password>) -> IfaceConfig {
        IfaceConfig { auth_type, passwords, ..IfaceConfig::for_tests() }
    }
    /// Packet with one route.
    fn packet(cf: &IfaceConfig, seq: u32) -> Vec<u8> {
        let mut pkt = vec![2, 2, 0, 0];
        pkt.resize(POS + BLOCK_LENGTH, 0xee);
        pkt.extend_from_slice(&[7; BLOCK_LENGTH]);
        assert!(seal(cf, &mut pkt, POS, seq, NOW));
        pkt
    }
    fn check_after(
        cf: &IfaceConfig,
        pkt: &[u8],
        last: u32,
        may_restart: bool,
    ) -> Result<Verified, AuthError> {
        check(cf, pkt, POS, &Sequence { last: &|_| last, may_restart }, NOW)
    }

    #[test]
    fn cryptographic() {
        for alg in ALGORITHMS {
            for key in ["0123456789abcdef", "0123456789abcdef0123456789abcdef"] {
                let mut cf = config(AuthType::Cryptographic, vec![password(5, key, Some(alg))]);
                for kind in [AuthLength::Auto, AuthLength::Rfc, AuthLength::Trailer] {
                    (cf.auth_length, cf.hash_long_keys) = (kind, kind == AuthLength::Rfc);
                    let pkt = packet(&cf, 77);
                    assert_eq!(pkt.len(), 44 + trailer_length(&cf));
                    let good = Verified { length: 44, sequence: Some((5, 77)), has_other_form: false };
                    assert_eq!(check_after(&cf, &pkt, 0, false), Ok(good));
                    for i in 0..pkt.len() {
                        let mut other = pkt.clone();
                        other[i] ^= 0x10;
                        assert!(check_after(&cf, &other, 0, false).is_err(), "{alg:?}, octet {i}");
                    }
                }
            }
        }
    }

    /// The length is the one of the code (RFC 2082 and RFC 4822) unless something else is wanted.
    /// Keys longer than the code are hashed for HMAC, or used as the original does.
    #[test]
    fn rfc_4822() {
        let mut cf = config(AuthType::Cryptographic, vec![password(5, "abc", None)]);
        assert_eq!(packet(&cf, 1)[POS + 7], 16);
        cf.auth_length = AuthLength::Auto;
        assert_eq!(packet(&cf, 1)[POS + 7], 20);

        let hashes = [
            (MacAlg::HmacMd5, MacAlg::Md5),
            (MacAlg::HmacSha1, MacAlg::Sha1),
            (MacAlg::HmacSha256, MacAlg::Sha256),
            (MacAlg::HmacSha384, MacAlg::Sha384),
            (MacAlg::HmacSha512, MacAlg::Sha512),
        ];
        for (alg, hash) in hashes {
            for len in [alg.length() - 1, alg.length(), alg.length() + 1, 200] {
                let key = "k".repeat(len);
                let mut cf = config(AuthType::Cryptographic, vec![password(5, &key, Some(alg))]);
                let hashed = packet(&cf, 1);
                let (data, mac) = hashed.split_at(hashed.len() - alg.length());
                let ko =
                    if len > alg.length() { mac_compute(hash, b"", &[key.as_bytes()]) } else { key.into() };
                let pad = HMAC_MAGIC.to_be_bytes().repeat(alg.length() / 4);
                assert_eq!(mac_compute(alg, &ko, &[data, &pad]), mac, "{alg:?} {len}");

                let whole = {
                    cf.hash_long_keys = false;
                    packet(&cf, 1)
                };
                // The original hashes keys longer than a block of the hash function.
                assert_eq!(whole != hashed, len == alg.length() + 1, "{alg:?} {len}");
                for hash_long_keys in [false, true] {
                    cf.hash_long_keys = hash_long_keys;
                    let is_other = |pkt: &Vec<u8>| check_after(&cf, pkt, 0, false).unwrap().has_other_form;
                    assert_eq!(is_other(&whole), whole != hashed && hash_long_keys);
                    assert_eq!(is_other(&hashed), whole != hashed && !hash_long_keys);
                }
            }
        }
    }

    /// Example made by the original: keyed MD5 with the key `abc`.
    #[test]
    fn keyed_md5_is_compatible() {
        let mut cf = config(AuthType::Cryptographic, vec![password(7, "abc", None)]);
        cf.auth_length = AuthLength::Auto;
        let pkt = packet(&cf, 5);
        assert_eq!(
            pkt[POS..POS + BLOCK_LENGTH],
            [0xff, 0xff, 0, 3, 0, 44, 7, 20, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        let mut hashed = pkt[..48].to_vec();
        hashed.extend_from_slice(b"abc\0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(pkt[48..], mac_compute(MacAlg::Md5, b"", &[&hashed])[..]);
    }

    #[test]
    fn sequence_numbers() {
        let cf = config(AuthType::Cryptographic, vec![password(5, "abc", None)]);
        let pkt = packet(&cf, 77);
        assert!(check_after(&cf, &pkt, 77, false).is_ok());
        assert_eq!(check_after(&cf, &pkt, 78, true), Err(AuthError::LowSequence { received: 77, last: 78 }));
        // Zero is accepted after a loss of the neighbor.
        let pkt = packet(&cf, 0);
        assert!(check_after(&cf, &pkt, 78, true).is_ok());
        assert!(check_after(&cf, &pkt, 78, false).is_err());
    }

    #[test]
    fn plaintext() {
        let cf = config(AuthType::Plaintext, vec![password(1, "first", None), password(2, "second", None)]);
        let pkt = packet(&cf, 0);
        assert_eq!(pkt[POS..POS + 10], *b"\xff\xff\0\x02first\0");
        let good = Verified { length: 44, sequence: None, has_other_form: false };
        assert_eq!(check_after(&cf, &pkt, 0, false), Ok(good));
        let other = config(AuthType::Plaintext, vec![password(1, "other", None)]);
        assert_eq!(check_after(&other, &pkt, 0, false), Err(AuthError::Refused("wrong password", 0)));
        let none = config(AuthType::None, vec![]);
        assert_eq!(
            check_after(&none, &pkt, 0, false),
            Err(AuthError::Refused("authentication method mismatch", 2))
        );
        assert_eq!(
            check_after(&cf, &[2, 2, 0, 0], 0, false),
            Err(AuthError::Refused("authentication method mismatch", 0))
        );
    }

    #[test]
    fn no_valid_key() {
        let mut later = password(1, "abc", None);
        (later.generate_from, later.accept_from) = (NOW + Btime::secs(1), NOW + Btime::secs(1));
        let cf = config(AuthType::Cryptographic, vec![later]);
        assert!(!seal(&cf, &mut vec![0; 44], POS, 1, NOW));
        assert_eq!(expired_key(&cf, NOW), None);
    }

    /// The last key is used after its end, unless it is not wanted (RFC 4822 5.1).
    #[test]
    fn expired_keys() {
        let to = |id, generate_to, accept_to| {
            let (generate_to, accept_to) = (Btime::secs(generate_to), Btime::secs(accept_to));
            Password { generate_to, accept_to, ..password(id, "abc", None) }
        };
        let later =
            Password { generate_from: Btime::secs(2000), accept_from: Btime::secs(2000), ..to(9, 0, 0) };
        let soon = Password { accept_from: Btime::secs(900), ..later.clone() };
        // Keys, the one which is used for sending, those which are accepted, and is it an old one?
        let cases = [
            (vec![to(1, 0, 0), to(2, 500, 500)], 1, vec![1], false),
            // Neighbors know the same keys, so they accept the one which ends as the last.
            (vec![to(1, 500, 600), to(2, 600, 700)], 2, vec![2], true),
            (vec![to(1, 600, 0), to(2, 700, 800)], 1, vec![1], true),
            (vec![to(1, 600, 600), later.clone()], 1, vec![1], true),
            // The other one is accepted sooner than it is used.
            (vec![to(1, 600, 600), soon.clone()], 1, vec![1, 9], true),
            (vec![to(1, 1000, 1000), to(2, 1000, 1000)], 2, vec![1, 2], true),
            (vec![to(1, 1000, 1001)], 1, vec![1], true),
        ];
        for (keys, sent, accepted, is_old) in cases {
            let mut cf = config(AuthType::Cryptographic, keys.clone());
            assert_eq!(packet(&cf, 5)[POS + 6], sent, "{keys:?}");
            assert_eq!(expired_key(&cf, NOW).map(|p| p.id), is_old.then_some(sent.into()));
            let check_all = |cf: &IfaceConfig| {
                let other = |p: &Password| Password {
                    generate_to: Btime::ZERO,
                    generate_from: Btime::ZERO,
                    ..p.clone()
                };
                let accepts = |p: &&Password| {
                    let sender = config(AuthType::Cryptographic, vec![other(p)]);
                    check_after(cf, &packet(&sender, 5), 0, false).is_ok()
                };
                keys.iter().filter(accepts).map(|p| p.id).collect::<Vec<_>>()
            };
            assert_eq!(check_all(&cf), accepted, "{keys:?}");
            cf.fail_secure = true;
            assert_eq!(seal(&cf, &mut vec![0; 44], POS, 1, NOW), !is_old, "{keys:?}");
            let can_accept: Vec<_> = keys.iter().filter(|p| p.can_accept(NOW)).map(|p| p.id).collect();
            assert_eq!(check_all(&cf), can_accept, "{keys:?}");
        }
    }

    /// The check of a damaged packet ends by an error.
    #[test]
    fn mutated_packets() {
        let cf = config(AuthType::Cryptographic, vec![password(5, "abc", Some(MacAlg::HmacSha256))]);
        let valid = packet(&cf, 77);
        let mut seed = 3u64;
        let mut random = move |n: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        for _ in 0..20_000 {
            let mut pkt = valid.clone();
            pkt.truncate(POS + random(valid.len()));
            for _ in 0..random(4) {
                let i = random(pkt.len());
                pkt[i] = random(256) as u8;
            }
            if pkt != valid {
                assert!(check_after(&cf, &pkt, 0, false).is_err(), "{pkt:?}");
            }
        }
    }
}
