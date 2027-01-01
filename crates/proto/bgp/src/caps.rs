//! Capabilities announced in OPEN messages, RFC 5492.

use crate::af::{Afi, AFI_IPV6};
use crate::config::AddPath;
use crate::show::family_name;
use bird_core::lib::text::encode;
use bird_core::prelude::*;

/// Codes of capabilities.
mod code {
    pub const MULTIPROTOCOL: u8 = 1;
    pub const ROUTE_REFRESH: u8 = 2;
    pub const EXT_NEXT_HOP: u8 = 5;
    pub const EXT_MESSAGES: u8 = 6;
    pub const MULTIPLE_LABELS: u8 = 8;
    pub const ROLE: u8 = 9;
    pub const GRACEFUL_RESTART: u8 = 64;
    pub const AS4: u8 = 65;
    pub const ADD_PATH: u8 = 69;
    pub const ENHANCED_REFRESH: u8 = 70;
    pub const LLGR: u8 = 71;
    pub const HOSTNAME: u8 = 73;
}

/// Flag of the graceful restart capability: the router has restarted.
pub const GRF_RESTART: u8 = 0x80;
/// The router keeps sessions restarted by a notification, RFC 8538.
pub const GRF_NOTIFICATION: u8 = 0x40;
/// Flag of an address family, both in GR and LLGR: forwarding state was kept.
pub const GRF_FORWARDING: u8 = 0x80;
/// Reserved value of the role, used here for an unknown one in messages.
pub const ROLE_UNDEFINED: u8 = 255;
/// Hostname and domain have one octet for their length, as has the whole
/// capability with both of them.
const MAX_NAME: usize = 253;

/// Capabilities bound to an address family (`struct bgp_af_caps`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AfCaps {
    pub afi: Afi,
    /// Multiprotocol capability, RFC 4760.
    pub ready: bool,
    /// Graceful restart, RFC 4724.
    pub gr_able: bool,
    pub gr_flags: u8,
    /// Long-lived graceful restart, RFC 9494.
    pub llgr_able: bool,
    pub llgr_flags: u8,
    pub llgr_time: u32,
    /// IPv6 next hops of IPv4 routes, RFC 8950.
    pub ext_next_hop: bool,
    pub add_path: AddPath,
    /// How many labels of a network can be received, RFC 8277 2.1. Zero without the capability.
    pub labels: u8,
}
impl AfCaps {
    pub(crate) fn ext_next_hop_with(&self, peer: &Self) -> bool {
        self.afi == peer.afi && self.afi.supports_ext_next_hop() && self.ext_next_hop && peer.ext_next_hop
    }

    /// Nothing is supported.
    pub const fn new(afi: Afi) -> AfCaps {
        AfCaps {
            afi,
            ready: false,
            gr_able: false,
            gr_flags: 0,
            llgr_able: false,
            llgr_flags: 0,
            llgr_time: 0,
            ext_next_hop: false,
            add_path: AddPath::NONE,
            labels: 0,
        }
    }
}

/// All capabilities of one side (`struct bgp_caps`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caps {
    /// Capabilities are used. Without them, there is just IPv4 unicast.
    pub announced: bool,
    /// AS number when 4-octet ones are supported, RFC 6793.
    pub as4: Option<u32>,
    /// RFC 8654
    pub ext_messages: bool,
    /// RFC 8277
    pub multiple_labels: bool,
    /// RFC 2918
    pub route_refresh: bool,
    /// RFC 7313
    pub enhanced_refresh: bool,
    /// RFC 9234
    pub role: Option<u8>,
    pub gr_aware: bool,
    pub gr_flags: u8,
    /// In seconds.
    pub gr_time: u16,
    pub llgr_aware: bool,
    pub hostname: Option<String>,
    pub domain: Option<String>,
    pub families: Vec<AfCaps>,
}

/// Subcode of the error for an invalid capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapError {
    Malformed,
    Role,
}

impl Caps {
    /// Capabilities of an address family; all are off when it is unknown.
    pub fn family(&self, afi: Afi) -> AfCaps {
        let found = self.families.iter().find(|f| f.afi == afi);
        found.copied().unwrap_or(AfCaps { ready: !self.announced && afi == Afi::IPV4, ..AfCaps::new(afi) })
    }
    pub fn family_mut(&mut self, afi: Afi) -> &mut AfCaps {
        let i = self.families.iter().position(|f| f.afi == afi).unwrap_or_else(|| {
            self.families.push(AfCaps::new(afi));
            self.families.len() - 1
        });
        &mut self.families[i]
    }

    /// Append all capabilities to a buffer (`bgp_write_capabilities`).
    pub fn encode(&self, buf: &mut Vec<u8>) {
        for f in self.families.iter().filter(|f| f.ready) {
            put(buf, code::MULTIPROTOCOL, |b| b.extend(f.afi.to_bytes4(0)));
        }
        if self.route_refresh {
            put(buf, code::ROUTE_REFRESH, |_| ());
        }
        let mut extended =
            self.families.iter().filter(|f| f.ext_next_hop && f.afi.supports_ext_next_hop()).peekable();
        if extended.peek().is_some() {
            put(buf, code::EXT_NEXT_HOP, |b| {
                for f in extended {
                    b.extend(f.afi.to_bytes4(0));
                    b.extend(AFI_IPV6.to_be_bytes());
                }
            });
        }
        if self.ext_messages {
            put(buf, code::EXT_MESSAGES, |_| ());
        }
        if self.multiple_labels {
            put(buf, code::MULTIPLE_LABELS, |b| {
                for f in self.families.iter().filter(|f| f.labels > 0) {
                    b.extend(f.afi.to_bytes3());
                    b.push(f.labels);
                }
            });
        }
        if let Some(role) = self.role {
            put(buf, code::ROLE, |b| b.push(role));
        }
        if self.gr_aware {
            put(buf, code::GRACEFUL_RESTART, |b| {
                b.extend((self.gr_time | (self.gr_flags as u16) << 8).to_be_bytes());
                for f in self.families.iter().filter(|f| f.gr_able) {
                    b.extend(f.afi.to_bytes3());
                    b.push(f.gr_flags);
                }
            });
        }
        if let Some(asn) = self.as4 {
            put(buf, code::AS4, |b| b.extend(asn.to_be_bytes()));
        }
        if self.families.iter().any(|f| f.add_path.is_some()) {
            put(buf, code::ADD_PATH, |b| {
                for f in self.families.iter().filter(|f| f.add_path.is_some()) {
                    b.extend(f.afi.to_bytes3());
                    b.push(f.add_path.code());
                }
            });
        }
        if self.enhanced_refresh {
            put(buf, code::ENHANCED_REFRESH, |_| ());
        }
        if self.llgr_aware {
            put(buf, code::LLGR, |b| {
                for f in self.families.iter().filter(|f| f.llgr_able) {
                    b.extend(f.afi.to_bytes3());
                    b.push(f.llgr_flags);
                    b.extend(&f.llgr_time.to_be_bytes()[1..]);
                }
            });
        }
        if let Some(name) = &self.hostname {
            let host = cut_text(name, MAX_NAME);
            let domain = cut_text(self.domain.as_deref().unwrap_or(""), MAX_NAME - host.len());
            put(buf, code::HOSTNAME, |b| {
                for s in [host, domain] {
                    let s = encode(s);
                    b.push(s.len() as u8);
                    b.extend_from_slice(&s);
                }
            });
        }
    }

    /// Add capabilities from one optional parameter of OPEN
    /// (`bgp_read_capabilities`). Calls `warn` with other problems.
    pub fn decode(&mut self, mut data: &[u8], warn: &mut dyn FnMut(String)) -> Result<(), CapError> {
        self.announced |= !data.is_empty();
        while !data.is_empty() {
            let (&[code, len], rest) = data.split_first_chunk().ok_or(CapError::Malformed)?;
            let (body, rest) = rest.split_at_checked(len as usize).ok_or(CapError::Malformed)?;
            self.decode_one(code, body, warn)?;
            data = rest;
        }
        Ok(())
    }

    fn decode_one(&mut self, code: u8, b: &[u8], warn: &mut dyn FnMut(String)) -> Result<(), CapError> {
        match code {
            code::MULTIPROTOCOL => self.family_mut(Afi::from_bytes4(array(b)?)).ready = true,
            code::ROUTE_REFRESH => self.route_refresh = empty(b)?,
            code::EXT_NEXT_HOP => {
                for &[a, b, high, safi, e, f] in items(b)? {
                    // Unlike the MP capability, the SAFI occupies both octets.
                    let afi = Afi::new(u16::from_be_bytes([a, b]), safi);
                    if high == 0 && afi.supports_ext_next_hop() && u16::from_be_bytes([e, f]) == AFI_IPV6 {
                        self.family_mut(afi).ext_next_hop = true;
                    }
                }
            }
            code::EXT_MESSAGES => self.ext_messages = empty(b)?,
            code::MULTIPLE_LABELS => {
                let list = items(b)?;
                // Only the first copy is valid, and there the first item of a family.
                if !std::mem::replace(&mut self.multiple_labels, true) {
                    for (i, &[a, b, c, count]) in list.iter().enumerate() {
                        let is_first = !list[..i].iter().any(|x| x[..3] == [a, b, c]);
                        if is_first && count > 1 {
                            self.family_mut(Afi::from_bytes3([a, b, c])).labels = count;
                        }
                    }
                }
            }
            code::ROLE => {
                let [role] = array(b)?;
                if role == ROLE_UNDEFINED || self.role.is_some_and(|r| r != role) {
                    return Err(CapError::Role);
                }
                self.role = Some(role);
            }
            code::GRACEFUL_RESTART => self.decode_restart(b)?,
            code::AS4 => self.as4 = Some(u32::from_be_bytes(array(b)?)),
            code::ADD_PATH => {
                for &[a, b, c, value] in items(b)? {
                    match AddPath::from_code(value) {
                        Some(add_path) => self.family_mut(Afi::from_bytes3([a, b, c])).add_path = add_path,
                        None => {
                            warn(format!("Got ADD-PATH capability with unknown value {value}, ignoring"))
                        }
                    }
                }
            }
            code::ENHANCED_REFRESH => self.enhanced_refresh = empty(b)?,
            code::LLGR => {
                let list = items(b)?;
                self.clear_llgr();
                self.llgr_aware = true;
                for &[a, b, c, flags, t0, t1, t2] in list {
                    let f = self.family_mut(Afi::from_bytes3([a, b, c]));
                    (f.llgr_able, f.llgr_flags) = (true, flags);
                    f.llgr_time = u32::from_be_bytes([0, t0, t1, t2]);
                }
            }
            code::HOSTNAME => {
                let (host, rest) = counted_text(b)?;
                if rest.is_empty() {
                    return Err(CapError::Malformed);
                }
                self.hostname = Some(host);
                // The domain is just shown, so a wrong length of it is no reason to
                // refuse the neighbor.
                self.domain = counted_text(rest).ok().map(|d| d.0).filter(|d| !d.is_empty());
            }
            // All others can be safely ignored.
            _ => {}
        }
        Ok(())
    }
    fn decode_restart(&mut self, b: &[u8]) -> Result<(), CapError> {
        let (&[hi, lo], list) = b.split_first_chunk().ok_or(CapError::Malformed)?;
        let list = items(list)?;
        // Only the last instance is valid.
        for f in &mut self.families {
            (f.gr_able, f.gr_flags) = (false, 0);
        }
        self.gr_aware = true;
        self.gr_flags = hi & 0xf0;
        self.gr_time = u16::from_be_bytes([hi & 0x0f, lo]);
        for &[a, b, c, flags] in list {
            let f = self.family_mut(Afi::from_bytes3([a, b, c]));
            (f.gr_able, f.gr_flags) = (true, flags);
        }
        Ok(())
    }
    fn clear_llgr(&mut self) {
        self.llgr_aware = false;
        for f in &mut self.families {
            (f.llgr_able, f.llgr_flags, f.llgr_time) = (false, 0, 0);
        }
    }
    /// Checks after all optional parameters. LLGR must be advertised together with
    /// GR, otherwise it must be disregarded.
    pub fn finish(&mut self) {
        if !self.gr_aware {
            self.clear_llgr();
        }
    }
}

/// Names of the first capabilities in data of a notification, for logs. `None` when they are
/// malformed.
pub fn describe(mut data: &[u8]) -> Option<String> {
    let mut names: Vec<String> = vec![];
    while !data.is_empty() && names.len() < 16 {
        let (&[code, len], rest) = data.split_first_chunk()?;
        let (body, rest) = rest.split_at_checked(len as usize)?;
        names.push(match (code, body) {
            (code::MULTIPROTOCOL, &[a, b, c, d]) => {
                format!("multiprotocol {}", family_name(Afi::from_bytes4([a, b, c, d])))
            }
            (code::ROUTE_REFRESH, _) => "route refresh".into(),
            (code::EXT_NEXT_HOP, _) => "extended next hop".into(),
            (code::EXT_MESSAGES, _) => "extended messages".into(),
            (code::GRACEFUL_RESTART, _) => "graceful restart".into(),
            (code::AS4, _) => "as4".into(),
            (code::ADD_PATH, _) => "add paths".into(),
            (code::ENHANCED_REFRESH, _) => "enhanced route refresh".into(),
            (code::LLGR, _) => "long lived graceful restart".into(),
            (code::HOSTNAME, _) => "hostname".into(),
            _ => format!("capability {code}"),
        });
        data = rest;
    }
    Some(names.join(", "))
}

fn put(buf: &mut Vec<u8>, code: u8, body: impl FnOnce(&mut Vec<u8>)) {
    buf.extend([code, 0]);
    let start = buf.len();
    body(buf);
    buf[start - 1] = (buf.len() - start) as u8;
}
fn array<const N: usize>(b: &[u8]) -> Result<[u8; N], CapError> {
    b.try_into().map_err(|_| CapError::Malformed)
}
fn empty(b: &[u8]) -> Result<bool, CapError> {
    array::<0>(b).map(|_| true)
}
/// Split to items of a fixed size.
fn items<const N: usize>(b: &[u8]) -> Result<&[[u8; N]], CapError> {
    match b.as_chunks() {
        (items, []) => Ok(items),
        _ => Err(CapError::Malformed),
    }
}
fn counted_text(b: &[u8]) -> Result<(String, &[u8]), CapError> {
    let (&len, rest) = b.split_first().ok_or(CapError::Malformed)?;
    let (text, rest) = rest.split_at_checked(len as usize).ok_or(CapError::Malformed)?;
    Ok((clean_text(text), rest))
}

/// Text from the neighbor which is safe to be shown and logged.
pub fn clean_text(b: &[u8]) -> String {
    let text = String::from_utf8_lossy(b);
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect()
}
/// At most `max` octets of a text, whole characters.
pub fn cut_text(s: &str, max: usize) -> &str {
    &s[..(0..=max.min(s.len())).rev().find(|&i| s.is_char_boundary(i)).unwrap_or(0)]
}

/// Mode of route announcements needed for ADD-PATH and `secondary`.
pub fn ra_mode(add_path_tx: bool, secondary: bool) -> RaMode {
    match (add_path_tx, secondary) {
        (true, _) => RaMode::Any,
        (_, true) => RaMode::Accepted,
        _ => RaMode::Optimal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(b: &[u8]) -> Result<Caps, CapError> {
        let mut caps = Caps::default();
        caps.decode(b, &mut |_| ())?;
        caps.finish();
        Ok(caps)
    }

    #[test]
    fn extended_next_hop_tuples() {
        let mut local = Caps::default();
        for afi in [Afi::IPV4, Afi::IPV6, Afi::FLOW4] {
            local.family_mut(afi).ext_next_hop = true;
        }
        let mut encoded = vec![];
        local.encode(&mut encoded);
        assert_eq!(encoded, [5, 6, 0, 1, 0, 1, 0, 2]);
        let v4 = local.family(Afi::IPV4);
        for tuple in [[0, 1, 1, 1, 0, 2], [0, 1, 0, 133, 0, 2], [0, 2, 0, 1, 0, 2], [0, 1, 0, 1, 0, 1]] {
            let peer = decode(&[&[5, 6][..], &tuple].concat()).unwrap();
            assert!(peer.families.is_empty());
            assert!(!v4.ext_next_hop_with(&peer.family(Afi::IPV4)));
        }
        let peer = decode(&encoded).unwrap().family(Afi::IPV4);
        assert!(v4.ext_next_hop_with(&peer));
        assert!(!AfCaps::new(Afi::IPV4).ext_next_hop_with(&peer));
    }

    #[test]
    fn all_capabilities() {
        let mut caps = Caps {
            announced: true,
            as4: Some(0x10203),
            ext_messages: true,
            multiple_labels: true,
            route_refresh: true,
            enhanced_refresh: true,
            role: Some(3),
            gr_aware: true,
            gr_flags: GRF_RESTART,
            gr_time: 0x123,
            llgr_aware: true,
            hostname: Some("host".into()),
            domain: Some("example.net".into()),
            families: vec![],
        };
        *caps.family_mut(Afi::IPV4) = AfCaps {
            ready: true,
            gr_able: true,
            gr_flags: GRF_FORWARDING,
            llgr_able: true,
            llgr_flags: GRF_FORWARDING,
            llgr_time: 0x10203,
            ext_next_hop: true,
            add_path: AddPath::FULL,
            ..AfCaps::new(Afi::IPV4)
        };
        caps.family_mut(Afi::VPN6_MPLS).ready = true;
        caps.family_mut(Afi::VPN6_MPLS).labels = 5;
        let mut buf = vec![];
        caps.encode(&mut buf);
        let expected: &[&[u8]] = &[
            &[1, 4, 0, 1, 0, 1],
            &[1, 4, 0, 2, 0, 128],
            &[2, 0],
            &[5, 6, 0, 1, 0, 1, 0, 2],
            &[6, 0],
            &[8, 4, 0, 2, 128, 5],
            &[9, 1, 3],
            &[64, 6, 0x81, 0x23, 0, 1, 1, 0x80],
            &[65, 4, 0, 1, 2, 3],
            &[69, 4, 0, 1, 1, 3],
            &[70, 0],
            &[71, 7, 0, 1, 1, 0x80, 1, 2, 3],
            b"\x49\x11\x04host\x0bexample.net",
        ];
        assert_eq!(buf, expected.concat());
        assert_eq!(decode(&buf), Ok(caps));
    }

    #[test]
    fn malformed() {
        // Wrong lengths of each kind and data after the end.
        let bad: &[&[u8]] = &[
            &[1],
            &[1, 3, 0, 1, 0],
            &[1, 4, 0, 1, 0],
            &[2, 1, 0],
            &[5, 5, 0, 1, 0, 1, 0],
            &[6, 1, 0],
            &[8, 5, 0, 1, 4, 2, 0],
            &[9, 0],
            &[9, 2, 1, 1],
            &[64, 0],
            &[64, 5, 0, 1, 0, 1, 1],
            &[65, 3, 0, 0, 1],
            &[69, 3, 0, 1, 1],
            &[70, 2, 0, 0],
            &[71, 6, 0, 1, 1, 0, 0, 0],
            &[73, 0],
            &[73, 1, 0],
            &[73, 3, 2, b'a', 0],
        ];
        for b in bad {
            assert_eq!(decode(b), Err(CapError::Malformed), "{b:?}");
        }
        assert_eq!(decode(&[9, 1, 255]), Err(CapError::Role));
        assert_eq!(decode(&[9, 1, 1, 9, 1, 2]), Err(CapError::Role));
        assert_eq!(decode(&[9, 1, 1, 9, 1, 1]).map(|c| c.role), Ok(Some(1)));
        // The original does not look at the domain.
        let c = decode(&[73, 4, 1, b'a', 9, b'b']).unwrap();
        assert_eq!((c.hostname.as_deref(), c.domain), (Some("a"), None));
        // Unknown ones are ignored.
        assert!(decode(&[200, 2, 1, 2, 2, 0]).is_ok_and(|c| c.route_refresh));
    }

    /// Random changes of valid capabilities: nothing panics, and what is accepted is
    /// encoded and decoded again without a change.
    #[test]
    fn random_changes() {
        let valid: &[&[u8]] = &[
            &[1, 4, 0, 1, 0, 1, 2, 0, 9, 1, 3, 65, 4, 0, 1, 2, 3, 70, 0],
            &[5, 6, 0, 1, 0, 1, 0, 2, 69, 8, 0, 1, 1, 3, 0, 2, 1, 1],
            &[1, 4, 0, 1, 0, 4, 8, 8, 0, 1, 4, 2, 0, 1, 128, 255],
            &[1, 4, 0, 1, 0, 1, 64, 6, 0x81, 0x23, 0, 1, 1, 0x80, 71, 7, 0, 1, 1, 0x80, 1, 2, 3],
            b"\x49\x11\x04host\x0bexample.net",
        ];
        let mut state = 7u64;
        let mut below = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as usize % n
        };
        // Families in another order, and without those which have no capability. There
        // may be just unknown capabilities.
        let sorted = |mut c: Caps| {
            c.announced = true;
            c.families.retain(|f| *f != AfCaps::new(f.afi));
            c.families.sort_by_key(|f| f.afi.0);
            c
        };
        let mut accepted = 0;
        for _ in 0..40_000 {
            let mut data = valid[below(valid.len())].to_vec();
            for _ in 0..=below(3) {
                let pos = below(data.len());
                match below(4) {
                    0 if data.len() > 1 => data.truncate(pos.max(1)),
                    1 => data.insert(pos, below(256) as u8),
                    2 => data[pos] = [0, 1, 2, 0x7f, 0x80, 0xff][below(6)],
                    _ => data[pos] ^= 1 << below(8),
                }
            }
            let Ok(caps) = decode(&data) else { continue };
            accepted += 1;
            let mut again = vec![];
            caps.encode(&mut again);
            assert_eq!(decode(&again).map(sorted), Ok(sorted(caps)), "{data:?}");
        }
        assert!(accepted > 5000, "{accepted}");
    }

    #[test]
    fn unknown_values() {
        let mut caps = Caps::default();
        let mut log = vec![];
        caps.decode(&[69, 12, 0, 1, 1, 7, 0, 2, 1, 1, 0, 2, 2, 0], &mut |m| log.push(m)).unwrap();
        assert_eq!(caps.family(Afi::IPV4).add_path, AddPath::NONE);
        assert_eq!(caps.family(Afi::IPV6).add_path, AddPath { rx: true, tx: false });
        assert_eq!(log[0], "Got ADD-PATH capability with unknown value 7, ignoring");
        assert_eq!(log.len(), 2);
        // Extended next hop is defined only for IPv4 routes with IPv6 next hops.
        let caps = decode(&[5, 12, 0, 2, 0, 1, 0, 2, 0, 1, 0, 1, 0, 1]).unwrap();
        assert!(caps.families.is_empty());
    }

    /// RFC 8277 2.1
    #[test]
    fn numbers_of_labels() {
        let labels = |b: &[u8]| {
            let caps = decode(b).unwrap();
            [Afi::IPV4_MPLS, Afi::VPN4_MPLS].map(|a| caps.family(a).labels)
        };
        assert_eq!(labels(&[8, 8, 0, 1, 4, 2, 0, 1, 128, 255]), [2, 255]);
        // Values 0 and 1 are ignored, as are further items of a family and further copies.
        assert_eq!(labels(&[8, 8, 0, 1, 4, 1, 0, 1, 128, 0]), [0, 0]);
        assert_eq!(labels(&[8, 12, 0, 1, 4, 3, 0, 1, 4, 9, 0, 1, 128, 2]), [3, 2]);
        assert_eq!(labels(&[8, 8, 0, 1, 4, 1, 0, 1, 4, 9]), [0, 0]);
        assert_eq!(labels(&[8, 4, 0, 1, 4, 3, 8, 8, 0, 1, 4, 9, 0, 1, 128, 9]), [3, 0]);
    }

    #[test]
    fn restart_capabilities() {
        // The last instance replaces the previous one.
        let caps = decode(&[64, 6, 0, 9, 0, 1, 1, 0x80, 64, 6, 0x4f, 0xff, 0, 2, 1, 0]).unwrap();
        assert_eq!((caps.gr_time, caps.gr_flags), (0xfff, GRF_NOTIFICATION));
        assert!(!caps.family(Afi::IPV4).gr_able && caps.family(Afi::IPV6).gr_able);
        // LLGR without GR is not valid.
        let caps = decode(&[71, 7, 0, 1, 1, 0x80, 0, 0, 9]).unwrap();
        assert!(!caps.llgr_aware);
        assert_eq!(caps.family(Afi::IPV4), AfCaps::new(Afi::IPV4));
    }

    #[test]
    fn default_family() {
        assert!(Caps::default().family(Afi::IPV4).ready);
        assert!(!Caps::default().family(Afi::IPV6).ready);
        // Any other capability means that families have to be announced too.
        let caps = decode(&[2, 0]).unwrap();
        assert!(!caps.family(Afi::IPV4).ready);
    }

    #[test]
    fn hostnames() {
        let caps = decode(b"\x49\x09\x05a\tb\xc3\x87\x02d\x01").unwrap();
        assert_eq!(caps.hostname.as_deref(), Some("a b\u{c7}"));
        assert_eq!(caps.domain.as_deref(), Some("d "));
        // Names which do not fit are cut between characters.
        let long = Caps { hostname: Some("\u{e9}".repeat(200)), domain: Some("abc".into()), ..Caps::default() };
        let mut buf = vec![];
        long.encode(&mut buf);
        assert_eq!((buf[1], buf[2]), (255, 252));
        assert_eq!(buf[buf.len() - 2..], *b"\x01a");
        assert!(decode(&buf).is_ok());
        assert_eq!(cut_text("ab", 5), "ab");
    }
}
