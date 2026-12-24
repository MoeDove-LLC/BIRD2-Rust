//! Authentication of packets (RFC 2453 and RFC 4822).
//!
//! The first block after headers contains a password, or parameters of a hash
//! which covers the packet and is in a trailer behind it.

use crate::config::{AuthLength, AuthType, IfaceConfig, PASSWD_LENGTH};
use crate::packet::BLOCK_LENGTH;
use bird_core::lib::bytes::{get_u16, get_u32, put_u16, put_u32};
use bird_core::lib::mac::{mac_compute, mac_verify, MacAlg, HMAC_MAGIC};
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

/// Fill in the authentication block, which is at `pos`, and append the trailer.
/// `false` when there is no key valid now.
pub fn seal(cf: &IfaceConfig, pkt: &mut Vec<u8>, pos: usize, seq: u32, now_real: Btime) -> bool {
    if cf.auth_type == AuthType::None {
        return true;
    }
    let Some(key) = password_find(&cf.passwords, false, now_real) else { return false };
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
    let mac = mac_compute(alg, &key.key, &[pkt, &filler(key)]);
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
    let verified = |length, sequence| Ok(Verified { length, sequence });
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
    let Some(key) = password_find_by_id(&cf.passwords, id.into(), now_real) else {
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
    if !mac_verify(algorithm(key), &key.key, &[data, &filler(key)], mac) {
        return refuse("wrong authentication code", id.into());
    }
    verified(length, Some((id, received)))
}
