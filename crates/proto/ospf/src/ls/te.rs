//! LSAs for traffic engineering (RFC 3630): the address of a router, and one LSA for each of its links.

use super::tlv::*;
use crate::body::put_tlv;
use bird_core::lib::bytes::PutBytes;
use bird_core::linkstate::{Bandwidth, Groups, TeAttrs};
use smallvec::SmallVec;

// TLVs
const ROUTER_ADDRESS: u16 = 1;
const LINK: u16 = 2;
/// In LSAs of the scope of a link (RFC 4203 3)
const LINK_LOCAL: u16 = 4;
const LINK_LOCAL_ID: u16 = 1;

// Sub-TLVs of a link
const LINK_TYPE: u16 = 1;
const LINK_ID: u16 = 2;
const LOCAL_ADDRESS: u16 = 3;
const REMOTE_ADDRESS: u16 = 4;
const METRIC: u16 = 5;
const MAX_BANDWIDTH: u16 = 6;
const MAX_RESERVABLE: u16 = 7;
const UNRESERVED: u16 = 8;
const GROUPS: u16 = 9;
/// RFC 4203 1.1
const IDENTIFIERS: u16 = 11;
/// RFC 4203 1.3
const SRLG: u16 = 16;
/// RFC 7308
const EXTENDED_GROUPS: u16 = 26;
/// RFC 7471 4.1
const DELAY: u16 = 27;
const DELAY_MASK: u32 = 0xff_ffff;

/// Link as traffic engineering sees it.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct TeLink {
    /// Point-to-point, otherwise a network with a designated router.
    pub is_ptp: bool,
    /// The same as in the router-LSA: router ID of the neighbor, or address of the designated router.
    pub id: u32,
    pub local: SmallVec<[u32; 1]>,
    /// Addresses of the neighbor on a point-to-point link.
    pub remote: SmallVec<[u32; 1]>,
    /// Numbers of the interfaces on both sides for links without addresses of their own, 0 when it is
    /// not known.
    pub local_id: u32,
    pub remote_id: u32,
    pub attrs: TeAttrs,
    /// The first 32 groups are not the same in both sub-TLVs.
    pub has_wrong_groups: bool,
}

/// What an LSA says. Usually it is one of both, but FRR repeats the address in each LSA.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct TeLsa {
    pub router_addr: Option<u32>,
    pub link: Option<TeLink>,
}

/// Bandwidth is a number of octets per second. Nobody has a negative or an infinite one.
fn rate(bits: u32) -> f32 {
    Some(f32::from_bits(bits)).filter(|x| x.is_finite() && *x > 0.0).unwrap_or(0.0)
}

pub fn parse(body: &[u8]) -> Parsed<TeLsa> {
    let mut lsa = TeLsa::default();
    // There should be just one TLV of each type.
    for (ty, v) in items(body)? {
        match ty {
            ROUTER_ADDRESS if lsa.router_addr.is_none() => lsa.router_addr = Some(number(v)?),
            LINK if lsa.link.is_none() => lsa.link = parse_link(v)?,
            _ => {}
        }
    }
    Ok(lsa)
}
/// `None` for unknown types of links.
fn parse_link(b: &[u8]) -> Parsed<Option<TeLink>> {
    let mut l = TeLink::default();
    let (mut kind, mut id) = (None, None);
    let (mut groups, mut extended) = (None, vec![]);
    let mut seen = Seen::default();
    for (ty, v) in items(b)?.filter(|(ty, _)| seen.is_first(*ty)) {
        let a = &mut l.attrs;
        match ty {
            LINK_TYPE => kind = Some(array::<1>(v)?[0]),
            LINK_ID => id = Some(number(v)?),
            LOCAL_ADDRESS => l.local.extend(numbers(v)?),
            // Zero is allowed instead of nothing (RFC 3630 2.5.4).
            REMOTE_ADDRESS => l.remote.extend(numbers(v)?.filter(|a| *a != 0)),
            METRIC => a.metric = Some(number(v)?),
            MAX_BANDWIDTH => a.bandwidth.maximum = rate(number(v)?),
            MAX_RESERVABLE => a.bandwidth.reservable = rate(number(v)?),
            UNRESERVED => {
                check(v.len() == 32)?;
                a.bandwidth.unreserved.iter_mut().zip(numbers(v)?).for_each(|(free, x)| *free = rate(x));
            }
            GROUPS => groups = Some(number(v)?),
            IDENTIFIERS => {
                check(v.len() == 8)?;
                (l.local_id, l.remote_id) = (number(&v[..4])?, number(&v[4..])?);
            }
            SRLG => a.srlg = numbers(v)?.collect(),
            EXTENDED_GROUPS => extended = numbers(v)?.collect(),
            DELAY => a.delay = Some(number(v)? & DELAY_MASK),
            _ => {}
        }
    }
    let is_known = matches!(kind, Some(1 | 2));
    let Some(id) = id.filter(|_| is_known) else { return Ok(None) };
    (l.is_ptp, l.id) = (kind == Some(1), id);
    // RFC 7308 2.3.1: the older sub-TLV decides about the groups which it has.
    if let Some(first) = groups {
        l.has_wrong_groups = extended.first().is_some_and(|x| *x != first);
        extended = [first].into_iter().chain(extended.into_iter().skip(1)).collect();
    }
    l.attrs.groups = Groups::from_words(extended);
    Ok(Some(l))
}

pub fn router_address_body(a: u32) -> Vec<u8> {
    let mut b = vec![];
    put_tlv(&mut b, ROUTER_ADDRESS, &a.to_be_bytes());
    b
}
/// LSA with one link. A bandwidth of zero is the same as none, and nobody measures delays here.
pub fn link_body(l: &TeLink) -> Vec<u8> {
    let octets = |list: &[u32]| list.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<_>>();
    let mut b = vec![];
    let mut put = |ty, words: &[u32]| put_tlv(&mut b, ty, &octets(words));
    put(LINK_ID, &[l.id]);
    for (ty, list) in [(LOCAL_ADDRESS, &l.local), (REMOTE_ADDRESS, &l.remote)] {
        if !list.is_empty() {
            put(ty, list);
        }
    }
    let a = &l.attrs;
    if let Some(m) = a.metric {
        put(METRIC, &[m]);
    }
    if a.bandwidth != Bandwidth::default() {
        put(MAX_BANDWIDTH, &[a.bandwidth.maximum.to_bits()]);
        put(MAX_RESERVABLE, &[a.bandwidth.reservable.to_bits()]);
        put(UNRESERVED, &a.bandwidth.unreserved.map(f32::to_bits));
    }
    let groups: Vec<u32> = a.groups.words().collect();
    if let Some(first) = groups.first() {
        put(GROUPS, &[*first]);
    }
    if (l.local_id, l.remote_id) != (0, 0) {
        put(IDENTIFIERS, &[l.local_id, l.remote_id]);
    }
    if !a.srlg.is_empty() {
        put(SRLG, &a.srlg);
    }
    if groups.len() > 1 {
        put(EXTENDED_GROUPS, &groups);
    }
    let mut link = vec![];
    put_tlv(&mut link, LINK_TYPE, &[if l.is_ptp { 1 } else { 2 }]);
    link.put(&b);
    let mut lsa = vec![];
    put_tlv(&mut lsa, LINK, &link);
    lsa
}

/// LSA for neighbors on a link without addresses of its own: the number of our interface, which they
/// announce as that of the other end (RFC 4203 3).
pub fn link_local_body(id: u32) -> Vec<u8> {
    let (mut tlv, mut b) = (vec![], vec![]);
    put_tlv(&mut tlv, LINK_LOCAL_ID, &id.to_be_bytes());
    put_tlv(&mut b, LINK_LOCAL, &tlv);
    b
}
pub fn parse_link_local(body: &[u8]) -> Parsed<Option<u32>> {
    let Some((_, v)) = items(body)?.find(|(ty, _)| *ty == LINK_LOCAL) else { return Ok(None) };
    let id = items(v)?.find(|(ty, _)| *ty == LINK_LOCAL_ID);
    id.map(|(_, v)| number(v)).transpose()
}
