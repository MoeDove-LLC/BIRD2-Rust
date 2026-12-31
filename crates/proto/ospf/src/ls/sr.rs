//! LSAs for segment routing (RFC 8665): router information (RFC 7770) and attributes of prefixes and
//! links (RFC 7684).

use super::tlv::*;
use crate::body::put_tlv;
use bird_core::lib::bytes::PutBytes;
use bird_core::linkstate::*;
use bird_core::prelude::{Ip4, NetAddr};
use bitflags::Flags;
use smallvec::SmallVec;

/// Sub-TLV of ranges of labels
const SID_LABEL: u16 = 1;

/// Label or index, `None` when the V-flag and the L-flag contradict each other or the label is reserved.
fn sid_value(is_label: bool, is_local: bool, v: &[u8]) -> Parsed<Option<SidValue>> {
    if is_label {
        let label = label_of(array(v)?);
        return Ok((is_local && label >= LabelBlocks::FIRST).then_some(SidValue::Label(label)));
    }
    let index = number(v)?;
    Ok((!is_local).then_some(SidValue::Index(index)))
}
fn label_of([a, b, c]: [u8; 3]) -> u32 {
    u32::from_be_bytes([0, a, b, c]) & 0xf_ffff
}
fn put_sid(b: &mut Vec<u8>, sid: SidValue) {
    match sid {
        SidValue::Index(i) => b.p32(i),
        SidValue::Label(l) => b.put(&l.to_be_bytes()[1..]),
    }
}
fn is_label(sid: SidValue) -> bool {
    matches!(sid, SidValue::Label(_))
}
/// Flags have other numbers in each kind of TLV.
fn from_bits<F: Flags + Copy>(bits: u8, names: &[(u8, F)]) -> F {
    names.iter().filter(|(bit, _)| bits & bit != 0).fold(F::empty(), |all, (_, f)| all.union(*f))
}
fn to_bits<F: Flags + Copy>(flags: F, names: &[(u8, F)]) -> u8 {
    names.iter().filter(|(_, f)| flags.contains(*f)).fold(0, |all, (bit, _)| all | bit)
}

// Router information

const ALGORITHMS: u16 = 8;
const GLOBAL_BLOCK: u16 = 9;
/// RFC 8476 2, also a sub-TLV of links with another number
const NODE_DEPTH: u16 = 12;
const LOCAL_BLOCK: u16 = 14;
const SERVER_PREFERENCE: u16 = 15;
/// Kind of a limit of the label stack: labels which can be added (RFC 8491 5)
const ADDED_LABELS: u8 = 1;

/// What router information LSAs say about segment routing.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct RouterInfo {
    algorithms: Option<SmallVec<[u8; 4]>>,
    global: Option<Vec<LabelBlock>>,
    local: Option<Vec<LabelBlock>>,
    max_depth: Option<Option<u8>>,
    server_preference: Option<u8>,
}

impl RouterInfo {
    /// Of repeated TLVs, the first one counts, except for blocks of labels (RFC 8665 3.1 to 3.4).
    pub fn parse(body: &[u8]) -> Parsed<RouterInfo> {
        let mut r = RouterInfo::default();
        for (ty, v) in items(body)? {
            match ty {
                ALGORITHMS => _ = r.algorithms.get_or_insert_with(|| v.into()),
                GLOBAL_BLOCK => r.global.get_or_insert_default().extend(parse_block(v)?),
                LOCAL_BLOCK => r.local.get_or_insert_default().extend(parse_block(v)?),
                NODE_DEPTH => _ = r.max_depth.get_or_insert(parse_depth(v)?),
                SERVER_PREFERENCE => _ = r.server_preference.get_or_insert(array::<4>(v)?[0]),
                _ => {}
            }
        }
        Ok(r)
    }
    /// Add what another LSA says, which goes behind this one: all TLVs of one type come from the same LSA
    /// (RFC 7770 3).
    pub fn or(self, o: RouterInfo) -> RouterInfo {
        RouterInfo {
            algorithms: self.algorithms.or(o.algorithms),
            global: self.global.or(o.global),
            local: self.local.or(o.local),
            max_depth: self.max_depth.or(o.max_depth),
            server_preference: self.server_preference.or(o.server_preference),
        }
    }
    /// A router without algorithms does not do segment routing (RFC 8665 3.1).
    pub fn caps(self) -> Option<SrCaps> {
        Some(SrCaps {
            algorithms: self.algorithms?,
            global: LabelBlocks::new(self.global.unwrap_or_default()),
            local: LabelBlocks::new(self.local.unwrap_or_default()),
            max_depth: self.max_depth.flatten(),
            server_preference: self.server_preference,
        })
    }
}
/// `None` unless there is exactly one label where the block begins (RFC 8665 3.2).
fn parse_block(v: &[u8]) -> Parsed<Option<LabelBlock>> {
    let ([a, b, c, _], rest) = head(v)?;
    let length = u32::from_be_bytes([0, *a, *b, *c]);
    let mut starts = vec![];
    for (_, v) in items(rest)?.filter(|(ty, _)| *ty == SID_LABEL) {
        // A SID with 4 octets has to be in the range of labels, too.
        starts.push(if v.len() == 3 { label_of(array(v)?) } else { number(v)? });
    }
    Ok(if let [start] = starts[..] { Some(LabelBlock { start, length }) } else { None })
}
fn parse_depth(v: &[u8]) -> Parsed<Option<u8>> {
    let (pairs, rest) = v.as_chunks::<2>();
    check(rest.is_empty())?;
    Ok(pairs.iter().find(|p| p[0] == ADDED_LABELS).map(|p| p[1]))
}

/// TLVs about this router; those in one part have to be in the same LSA. Without algorithms, there is
/// no segment routing (RFC 8665 3.1).
pub fn router_info(c: &SrCaps) -> Vec<Vec<u8>> {
    if c.algorithms.is_empty() {
        return vec![];
    }
    let tlv = |ty, v: &[u8]| {
        let mut b = vec![];
        put_tlv(&mut b, ty, v);
        b
    };
    let blocks = |ty, list: &LabelBlocks| {
        let one = |b: LabelBlock| {
            let mut v = (b.length << 8).to_be_bytes().to_vec();
            put_tlv(&mut v, SID_LABEL, &b.start.to_be_bytes()[1..]);
            tlv(ty, &v)
        };
        list.iter().flat_map(one).collect()
    };
    let depth = c.max_depth.map(|d| tlv(NODE_DEPTH, &[ADDED_LABELS, d]));
    let preference = c.server_preference.map(|p| tlv(SERVER_PREFERENCE, &[p, 0, 0, 0]));
    let mut parts =
        vec![tlv(ALGORITHMS, &c.algorithms), blocks(GLOBAL_BLOCK, &c.global), blocks(LOCAL_BLOCK, &c.local)];
    parts.extend(depth.into_iter().chain(preference));
    parts.retain(|p| !p.is_empty());
    parts
}

// Prefixes

const PREFIX: u16 = 1;
const PREFIX_RANGE: u16 = 2;
const PREFIX_SID: u16 = 2;

const INTRA_AREA: u8 = 1;
const INTER_AREA: u8 = 3;
/// Flag of a range
const RANGE_INTER_AREA: u8 = 0x80;
/// Flags of a prefix (RFC 7684 2.1, RFC 9089 3.1)
const PREFIX_FLAGS: [(u8, PrefixFlags); 3] =
    [(0x80, PrefixFlags::ATTACHED), (0x40, PrefixFlags::NODE), (0x20, PrefixFlags::ENTROPY)];
/// Flags of the SID of a prefix (RFC 8665 5)
const SID_FLAGS: [(u8, SidFlags); 2] = [(0x40, SidFlags::NO_PHP), (0x10, SidFlags::EXPLICIT_NULL)];
const SID_IS_MAPPED: u8 = 0x20;
const SID_IS_LABEL: u8 = 0x08;
const SID_IS_LOCAL: u8 = 0x04;

/// Prefix, or a range of them, with its SIDs.
#[derive(Clone, PartialEq, Debug)]
pub struct ExtPrefix {
    /// The first one of a range
    pub net: NetAddr,
    /// Number of prefixes when it is a range
    pub range: Option<u32>,
    pub flags: PrefixFlags,
    /// Those from a mapping server are marked.
    pub sids: SmallVec<[(bool, PrefixSid); 1]>,
}

/// Sub-TLVs in a TLV of an LSA about prefixes. `None` for unknown ones.
pub fn prefix_subs(ty: u16, v: &[u8]) -> Option<&[u8]> {
    let (af, head) = match ty {
        PREFIX => (v.get(2)?, 8),
        PREFIX_RANGE => (v.get(1)?, 12),
        _ => return None,
    };
    v.get(head..).filter(|_| *af == 0)
}

/// Prefixes in the order of the LSA. Those which cannot be right are left out.
pub fn parse_prefixes(body: &[u8]) -> Parsed<Vec<ExtPrefix>> {
    let mut list = vec![];
    for (ty, v) in items(body)? {
        list.extend(match ty {
            PREFIX => parse_prefix(v)?,
            PREFIX_RANGE => parse_range(v)?,
            _ => None,
        });
    }
    Ok(list)
}
fn prefix_of(addr: &[u8], pxlen: u8) -> Parsed<Option<NetAddr>> {
    let mut net = NetAddr::ip4(Ip4(number(addr)?), pxlen.min(32));
    net.normalize();
    Ok((pxlen <= 32).then_some(net))
}
fn parse_prefix(v: &[u8]) -> Parsed<Option<ExtPrefix>> {
    let ([route_type, pxlen, af, bits, addr @ ..], subs) = head::<8>(v)?;
    if *af != 0 {
        return Ok(None);
    }
    let sids = parse_prefix_sids(subs, 1)?;
    let mut flags = from_bits(*bits, &PREFIX_FLAGS);
    flags.set(PrefixFlags::INTER_AREA, *route_type == INTER_AREA);
    // It says so by announcing it as its own one.
    flags |= if *route_type == INTRA_AREA { PrefixFlags::ATTACHED } else { PrefixFlags::empty() };
    if *pxlen != 32 {
        flags.remove(PrefixFlags::NODE);
    }
    Ok(prefix_of(addr, *pxlen)?.map(|net| ExtPrefix { net, range: None, flags, sids }))
}
fn parse_range(v: &[u8]) -> Parsed<Option<ExtPrefix>> {
    let ([pxlen, af, size @ .., bits, _, _, _, a, b, c, d], subs) = head::<12>(v)?;
    if *af != 0 {
        return Ok(None);
    }
    let count = u16::from_be_bytes(*size) as u32;
    let sids = parse_prefix_sids(subs, count)?;
    let flags = from_bits(*bits, &[(RANGE_INTER_AREA, PrefixFlags::INTER_AREA)]);
    let net = prefix_of(&[*a, *b, *c, *d], *pxlen)?.filter(|n| is_range(n, count));
    Ok(net.map(|net| ExtPrefix { net, range: Some(count), flags, sids }))
}
/// A range has 16 bits for the number of prefixes and ends before addresses of groups (RFC 8665 4).
pub fn is_range(first: &NetAddr, count: u32) -> bool {
    if !matches!(first, NetAddr::Ip4 { .. }) || count > u16::MAX as u32 {
        return false;
    }
    let end = first.prefix().to_ip4().0 as u64 + ((count as u64) << (32 - first.pxlen()));
    count > 0 && end <= 0xe000_0000
}
fn parse_prefix_sids(subs: &[u8], count: u32) -> Parsed<SmallVec<[(bool, PrefixSid); 1]>> {
    let mut list = SmallVec::<[(bool, PrefixSid); 1]>::new();
    let mut count_of = [0u16; 256];
    for (_, v) in items(subs)?.filter(|(ty, _)| *ty == PREFIX_SID) {
        let ([bits, _, topology, algorithm], v) = head(v)?;
        let sid = sid_value(bits & SID_IS_LABEL != 0, bits & SID_IS_LOCAL != 0, v)?;
        // We take part in the first topology only.
        let Some(sid) = sid.filter(|_| *topology == 0) else { continue };
        count_of[*algorithm as usize] += 1;
        let is_mapped = bits & SID_IS_MAPPED != 0;
        let mut flags = from_bits(*bits, &SID_FLAGS);
        // RFC 8665 5: the server does not know what the owner of the prefix wants, and explicit null is
        // possible only when the router before does not remove the label.
        if is_mapped || !flags.contains(SidFlags::NO_PHP) {
            flags = SidFlags::empty();
        }
        list.push((is_mapped, PrefixSid { algorithm: *algorithm, flags, sid, count }));
    }
    // When there are more for the same algorithm, all of them are ignored.
    list.retain(|(_, s)| count_of[s.algorithm as usize] == 1);
    Ok(list)
}

pub fn prefix_body(p: &ExtPrefix) -> Vec<u8> {
    let addr = p.net.prefix().to_ip4().octets();
    let pxlen = p.net.pxlen();
    let is_inter_area = p.flags.contains(PrefixFlags::INTER_AREA);
    let mut v = vec![];
    match p.range {
        None => {
            let mut flags = p.flags;
            // Everybody knows it for the prefixes of an area.
            flags.set(PrefixFlags::ATTACHED, is_inter_area && flags.contains(PrefixFlags::ATTACHED));
            let route_type = if is_inter_area { INTER_AREA } else { INTRA_AREA };
            v.extend([route_type, pxlen, 0, to_bits(flags, &PREFIX_FLAGS)]);
        }
        Some(count) => {
            v.extend([pxlen, 0]);
            v.p16(count as u16);
            v.extend([if is_inter_area { RANGE_INTER_AREA } else { 0 }, 0, 0, 0]);
        }
    }
    v.put(&addr);
    for (is_mapped, s) in &p.sids {
        let kind = if is_label(s.sid) { SID_IS_LABEL | SID_IS_LOCAL } else { 0 };
        let flags = if *is_mapped { SID_IS_MAPPED } else { to_bits(s.flags, &SID_FLAGS) };
        let mut sid = vec![kind | flags, 0, 0, s.algorithm];
        put_sid(&mut sid, s.sid);
        put_tlv(&mut v, PREFIX_SID, &sid);
    }
    let mut b = vec![];
    put_tlv(&mut b, if p.range.is_none() { PREFIX } else { PREFIX_RANGE }, &v);
    b
}

// Links

const EXT_LINK: u16 = 1;
const ADJACENCY_SID: u16 = 2;
const LAN_ADJACENCY_SID: u16 = 3;
/// RFC 8476 3
const LINK_DEPTH: u16 = 6;

/// Flags of the SID of an adjacency (RFC 8665 6.1)
const LINK_SID_FLAGS: [(u8, SidFlags); 3] =
    [(0x80, SidFlags::PROTECTED), (0x10, SidFlags::GROUP), (0x08, SidFlags::PERSISTENT)];
const LINK_SID_IS_LABEL: u8 = 0x40;
const LINK_SID_IS_LOCAL: u8 = 0x20;

/// Attributes of the link in a router-LSA which has the same type, ID and data.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct ExtLink {
    pub ty: u8,
    pub id: u32,
    pub data: u32,
    pub sids: Vec<LinkSid>,
    pub max_depth: Option<u8>,
}
#[derive(Clone, PartialEq, Debug)]
pub struct LinkSid {
    /// Another router of the network than the designated one, `None` for that to which the link leads.
    pub neighbor: Option<u32>,
    pub flags: SidFlags,
    pub weight: u8,
    pub sid: SidValue,
}

/// Sub-TLVs in a TLV of an LSA about links. `None` for unknown ones.
pub fn link_subs(ty: u16, v: &[u8]) -> Option<&[u8]> {
    v.get(12..).filter(|_| ty == EXT_LINK)
}
/// Number of links in an LSA. The first one is used, and there should be no other.
pub fn count_links(body: &[u8]) -> usize {
    crate::body::tlvs(body).filter(|(ty, _)| *ty == EXT_LINK).count()
}
pub fn parse_link(body: &[u8]) -> Parsed<Option<ExtLink>> {
    let Some((_, v)) = items(body)?.find(|(ty, _)| *ty == EXT_LINK) else { return Ok(None) };
    let ([ty, _, _, _, rest @ ..], subs) = head::<12>(v)?;
    let mut l = ExtLink { ty: *ty, id: number(&rest[..4])?, data: number(&rest[4..])?, ..ExtLink::default() };
    let mut depth = None;
    for (ty, v) in items(subs)? {
        match ty {
            ADJACENCY_SID => l.sids.extend(parse_link_sid(v, false)?),
            LAN_ADJACENCY_SID => l.sids.extend(parse_link_sid(v, true)?),
            LINK_DEPTH => _ = depth.get_or_insert(parse_depth(v)?),
            _ => {}
        }
    }
    l.max_depth = depth.flatten();
    Ok(Some(l))
}
fn parse_link_sid(v: &[u8], has_neighbor: bool) -> Parsed<Option<LinkSid>> {
    let ([bits, _, topology, weight], mut v) = head(v)?;
    let mut neighbor = None;
    if has_neighbor {
        let (id, rest) = head::<4>(v)?;
        (neighbor, v) = (Some(u32::from_be_bytes(*id)), rest);
    }
    let sid = sid_value(bits & LINK_SID_IS_LABEL != 0, bits & LINK_SID_IS_LOCAL != 0, v)?;
    let flags = from_bits(*bits, &LINK_SID_FLAGS);
    Ok(sid.filter(|_| *topology == 0).map(|sid| LinkSid { neighbor, flags, weight: *weight, sid }))
}

pub fn link_body(l: &ExtLink) -> Vec<u8> {
    let mut v = vec![l.ty, 0, 0, 0];
    v.p32(l.id);
    v.p32(l.data);
    for s in &l.sids {
        let kind = if is_label(s.sid) { LINK_SID_IS_LABEL | LINK_SID_IS_LOCAL } else { 0 };
        let mut sid = vec![kind | to_bits(s.flags, &LINK_SID_FLAGS), 0, 0, s.weight];
        if let Some(n) = s.neighbor {
            sid.p32(n);
        }
        put_sid(&mut sid, s.sid);
        put_tlv(&mut v, if s.neighbor.is_some() { LAN_ADJACENCY_SID } else { ADJACENCY_SID }, &sid);
    }
    let mut b = vec![];
    put_tlv(&mut b, EXT_LINK, &v);
    b
}
