//! Bodies of LSAs: validation, access to their parts and construction
//! (`lsalib.c` and the LSA part of `ospf.h`).
//!
//! Functions reading a body never panic, but give sensible values just for bodies
//! accepted by [`lsa_validate`].

use crate::lsa::*;
use crate::*;
use bird_core::lib::bytes::PutBytes;

const SUM2_TOS: u32 = 0xff00_0000;
const EXT2_TOS: u32 = 0x7f00_0000;

/// Body of a summary or external LSA. The longest one has a prefix and an address of
/// IPv6.
pub struct ShortBody {
    data: [u8; 44],
    len: usize,
}
impl ShortBody {
    fn new() -> ShortBody {
        ShortBody { data: [0; 44], len: 0 }
    }
}
impl PutBytes for ShortBody {
    #[inline]
    fn put(&mut self, b: &[u8]) {
        self.data[self.len..][..b.len()].copy_from_slice(b);
        self.len += b.len();
    }
}
impl std::ops::Deref for ShortBody {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Word of a body, zero beyond its end.
fn word(b: &[u8], i: usize) -> u32 {
    match b.get(i * 4..i * 4 + 4) {
        Some(w) => u32::from_be_bytes([w[0], w[1], w[2], w[3]]),
        None => 0,
    }
}
fn words(b: &[u8]) -> impl Iterator<Item = u32> + '_ {
    b.as_chunks::<4>().0.iter().map(|w| u32::from_be_bytes(*w))
}

/// Length of a prefix with a non-contiguous mask, as in the original.
const PXLEN_INVALID: u8 = 255;

/// Network of an address with a mask in OSPFv2. That with an invalid mask is refused
/// by [`is_valid_prefix`].
pub fn net_from_mask(addr: u32, mask: u32) -> NetAddr {
    NetAddr::ip4(Ip4(addr & mask), Ip4(mask).masklen().unwrap_or(PXLEN_INVALID))
}
/// Received networks may have an invalid mask (OSPFv2), or an IPv4 prefix may be
/// longer than 32 bits (address families of OSPFv3). See `ospf_valid_prefix`.
pub fn is_valid_prefix(n: &NetAddr) -> bool {
    match n {
        NetAddr::Ip4 { pxlen, .. } => *pxlen <= 32,
        _ => n.pxlen() <= 128,
    }
}
pub fn mask_of(pxlen: u8) -> u32 {
    Ip4::mkmask(pxlen).0
}

// Router-LSA

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LinkType {
    Ptp = 1,
    Net = 2,
    Stub = 3,
    Vlink = 4,
}
impl LinkType {
    fn from_u8(v: u8) -> Option<LinkType> {
        match v {
            1 => Some(LinkType::Ptp),
            2 => Some(LinkType::Net),
            3 => Some(LinkType::Stub),
            4 => Some(LinkType::Vlink),
            _ => None,
        }
    }
}

/// Link of a router-LSA.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RtLink {
    pub ty: LinkType,
    pub metric: u16,
    /// OSPFv2: link ID; OSPFv3: ID of the neighbor
    pub id: u32,
    /// OSPFv2 only
    pub data: u32,
    /// OSPFv3 only: interface ID
    pub lif: u32,
    /// OSPFv3 only: interface ID of the neighbor
    pub nif: u32,
}

/// The first word of a router-LSA: flags and the number of links (OSPFv2) or
/// options (OSPFv3).
pub fn rt_options(body: &[u8]) -> u32 {
    word(body, 0)
}
/// Links of one router-LSA (`lsa_walk_rt`).
pub fn rt_links(body: &[u8], is_v2: bool) -> RtLinks<'_> {
    RtLinks { rest: body.get(4..).unwrap_or_default(), is_v2 }
}
#[derive(Clone)]
pub struct RtLinks<'a> {
    rest: &'a [u8],
    is_v2: bool,
}
impl Iterator for RtLinks<'_> {
    type Item = RtLink;
    fn next(&mut self) -> Option<RtLink> {
        let (link, len) = if self.is_v2 { rt2_link(self.rest) } else { rt3_link(self.rest) }?;
        self.rest = self.rest.get(len..).unwrap_or_default();
        Some(link)
    }
}
/// Link and its length including metrics for types of service.
fn rt2_link(b: &[u8]) -> Option<(RtLink, usize)> {
    let b = b.get(..12)?;
    let ty = LinkType::from_u8(b[8])?;
    let metric = u16::from_be_bytes([b[10], b[11]]);
    let link = RtLink { ty, metric, id: word(b, 0), data: word(b, 1), lif: 0, nif: 0 };
    Some((link, 12 + b[9] as usize * 4))
}
fn rt3_link(b: &[u8]) -> Option<(RtLink, usize)> {
    let b = b.get(..16)?;
    let ty = LinkType::from_u8(b[0])?;
    let metric = u16::from_be_bytes([b[2], b[3]]);
    Some((RtLink { ty, metric, id: word(b, 3), data: 0, lif: word(b, 1), nif: word(b, 2) }, 16))
}
/// Append a link to the body of an own router-LSA.
pub fn put_rt_link(body: &mut Vec<u8>, l: &RtLink, is_v2: bool) {
    if is_v2 {
        body.p32(l.id);
        body.p32(l.data);
        body.p8(l.ty as u8);
        body.p8(0);
        body.p16(l.metric);
    } else {
        body.p8(l.ty as u8);
        body.p8(0);
        body.p16(l.metric);
        body.p32(l.lif);
        body.p32(l.nif);
        body.p32(l.id);
    }
}

// Network-LSA

/// Netmask for OSPFv2, options for OSPFv3.
pub fn net_optx(body: &[u8]) -> u32 {
    word(body, 0)
}
/// Network described by a network-LSA of OSPFv2.
pub fn net2_prefix(id: u32, body: &[u8]) -> NetAddr {
    net_from_mask(id, net_optx(body))
}
pub fn net_routers(body: &[u8]) -> impl Iterator<Item = u32> + '_ {
    words(body.get(4..).unwrap_or_default())
}

// Prefixes of OSPFv3

/// Address family of prefixes in LSAs of OSPFv3. IPv4 addresses are put to the
/// first 32 bits (RFC 5838).
pub fn addr_from6(a: Ip6, af: NetType) -> IpAddr {
    if af == NetType::Ip4 {
        Ip4(a.word(0)).into()
    } else {
        a.into()
    }
}
pub fn addr_to6(a: IpAddr) -> Ip6 {
    if a.is_ip4() {
        Ip6::build(a.to_ip4().0, 0, 0, 0)
    } else {
        a.to_ip6()
    }
}

/// Prefix in an LSA of OSPFv3 with its options and 16 bits of another meaning.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Prefix {
    pub net: NetAddr,
    pub opts: u8,
    pub rest: u16,
}

/// Octets of an encoded prefix of this length (`IPV6_PREFIX_SPACE`).
pub fn prefix_space(pxlen: u8) -> usize {
    (pxlen as usize + 63) / 32 * 4
}
/// Read a prefix and return it with the rest of data (`ospf3_get_prefix`).
fn get_prefix(b: &[u8], af: NetType) -> Option<(Prefix, &[u8])> {
    let head = word(b.get(..4)?, 0);
    let pxlen = (head >> 24) as u8;
    let (this, rest) = b.split_at_checked(prefix_space(pxlen))?;
    let px = Ip6::build(word(this, 1), word(this, 2), word(this, 3), word(this, 4));
    let px = px.and(Ip6::mkmask(pxlen.min(128)));
    let net = match af {
        NetType::Ip4 => NetAddr::ip4(Ip4(px.word(0)), pxlen),
        _ => NetAddr::ip6(px, pxlen),
    };
    Some((Prefix { net, opts: (head >> 16) as u8, rest: head as u16 }, rest))
}
/// Append a prefix (`ospf3_put_prefix`).
pub fn put_prefix(b: &mut impl PutBytes, p: &Prefix) {
    let pxlen = p.net.pxlen();
    let px = addr_to6(p.net.prefix());
    b.p8(pxlen);
    b.p8(p.opts);
    b.p16(p.rest);
    b.put(&px.octets()[..prefix_space(pxlen).min(20) - 4]);
}

/// Encoded prefixes following each other.
#[derive(Clone)]
pub struct Prefixes<'a> {
    rest: &'a [u8],
    count: u32,
    af: NetType,
}
impl Iterator for Prefixes<'_> {
    type Item = Prefix;
    fn next(&mut self) -> Option<Prefix> {
        self.count = self.count.checked_sub(1)?;
        let (p, rest) = get_prefix(self.rest, self.af)?;
        self.rest = rest;
        Some(p)
    }
}

// Summary-LSAs

/// Parsed (net) summary-LSA or inter-area-prefix-LSA.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SumNet {
    pub net: NetAddr,
    pub pxopts: u8,
    pub metric: u32,
}
/// `lsa_parse_sum_net`
pub fn parse_sum_net(h: &LsaHeader, body: &[u8], is_v2: bool, af: NetType) -> SumNet {
    if is_v2 {
        let pxopts = if h.options() as u32 & OPT_DN != 0 { OPT_PX_DN } else { 0 };
        let net = net_from_mask(h.id, word(body, 0));
        return SumNet { net, pxopts, metric: word(body, 1) & LSA_METRIC_MASK };
    }
    let metric = word(body, 0) & LSA_METRIC_MASK;
    match get_prefix(body.get(4..).unwrap_or_default(), af) {
        Some((p, _)) => SumNet { net: p.net, pxopts: p.opts, metric },
        None => SumNet { net: net_from_mask(0, 1), pxopts: 0, metric },
    }
}
pub fn sum_net_body(net: &NetAddr, metric: u32, is_v2: bool) -> ShortBody {
    let mut b = ShortBody::new();
    if is_v2 {
        b.p32(mask_of(net.pxlen()));
        b.p32(metric);
    } else {
        b.p32(metric);
        put_prefix(&mut b, &Prefix { net: net.clone(), opts: 0, rest: 0 });
    }
    b
}

/// Parsed ASBR-summary-LSA or inter-area-router-LSA.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SumRt {
    /// Destination router
    pub drid: u32,
    pub metric: u32,
    pub options: u32,
}
/// `lsa_parse_sum_rt`
pub fn parse_sum_rt(h: &LsaHeader, body: &[u8], is_v2: bool) -> SumRt {
    let metric = word(body, 1) & LSA_METRIC_MASK;
    if is_v2 {
        SumRt { drid: h.id, metric, options: 0 }
    } else {
        SumRt { drid: word(body, 2), metric, options: word(body, 0) & LSA_OPTIONS_MASK }
    }
}
pub fn sum_rt_body(r: &SumRt, is_v2: bool) -> ShortBody {
    let mut b = ShortBody::new();
    if is_v2 {
        b.p32(0);
        b.p32(r.metric);
    } else {
        b.p32(r.options & LSA_OPTIONS_MASK);
        b.p32(r.metric);
        b.p32(r.drid);
    }
    b
}

// AS-external-LSA and NSSA-LSA

/// Content of an external LSA (`struct ospf_lsa_ext_local`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExtLsa {
    pub net: NetAddr,
    /// Zero when there is none
    pub fwaddr: IpAddr,
    pub metric: u32,
    /// The metric is of type 2.
    pub ebit: bool,
    pub tag: u32,
    /// P-bit
    pub propagate: bool,
    /// DN-bit
    pub downwards: bool,
    pub pxopts: u8,
}
impl ExtLsa {
    /// `lsa_parse_ext`
    pub fn parse(h: &LsaHeader, body: &[u8], is_v2: bool, af: NetType) -> ExtLsa {
        if is_v2 {
            let metric = word(body, 1);
            return ExtLsa {
                net: net_from_mask(h.id, word(body, 0)),
                fwaddr: match word(body, 2) {
                    0 => IpAddr::NONE,
                    a => Ip4(a).into(),
                },
                metric: metric & LSA_METRIC_MASK,
                ebit: metric & LSA_EXT2_EBIT != 0,
                tag: word(body, 3),
                propagate: h.options() as u32 & OPT_P != 0,
                downwards: h.options() as u32 & OPT_DN != 0,
                pxopts: 0,
            };
        }
        let metric = word(body, 0);
        let body = body.get(4..).unwrap_or_default();
        let invalid = || (Prefix { net: net_from_mask(0, 1), opts: 0, rest: 0 }, &[][..]);
        let (px, mut rest) = get_prefix(body, af).unwrap_or_else(invalid);
        let mut fwaddr = IpAddr::NONE;
        if metric & LSA_EXT3_FBIT != 0 {
            let a = Ip6::build(word(rest, 0), word(rest, 1), word(rest, 2), word(rest, 3));
            // An empty address is the same as none.
            fwaddr = if a.is_zero() { IpAddr::NONE } else { addr_from6(a, af) };
            rest = rest.get(16..).unwrap_or_default();
        }
        ExtLsa {
            net: px.net,
            fwaddr,
            metric: metric & LSA_METRIC_MASK,
            ebit: metric & LSA_EXT3_EBIT != 0,
            tag: if metric & LSA_EXT3_TBIT != 0 { word(rest, 0) } else { 0 },
            propagate: px.opts & OPT_PX_P != 0,
            downwards: px.opts & OPT_PX_DN != 0,
            pxopts: px.opts,
        }
    }
    pub fn has_fwaddr(&self) -> bool {
        !self.fwaddr.is_zero2()
    }
    /// Body of an own LSA. P-bit and DN-bit are part of it in OSPFv3 only; in
    /// OSPFv2 they are among options of the header.
    pub fn body(&self, is_v2: bool) -> ShortBody {
        let mut b = ShortBody::new();
        let metric = self.metric & LSA_METRIC_MASK;
        if is_v2 {
            b.p32(mask_of(self.net.pxlen()));
            b.p32(metric | if self.ebit { LSA_EXT2_EBIT } else { 0 });
            b.p32(if self.has_fwaddr() { self.fwaddr.to_ip4().0 } else { 0 });
            b.p32(self.tag);
            return b;
        }
        let flags =
            [(self.ebit, LSA_EXT3_EBIT), (self.has_fwaddr(), LSA_EXT3_FBIT), (self.tag != 0, LSA_EXT3_TBIT)];
        b.p32(metric | flags.iter().filter(|(on, _)| *on).map(|(_, f)| f).sum::<u32>());
        let opts = if self.propagate { OPT_PX_P } else { 0 } | if self.downwards { OPT_PX_DN } else { 0 };
        put_prefix(&mut b, &Prefix { net: self.net.clone(), opts, rest: 0 });
        if self.has_fwaddr() {
            b.put(&addr_to6(self.fwaddr).octets());
        }
        if self.tag != 0 {
            b.p32(self.tag);
        }
        b
    }
}

// Link-LSA

/// Content of a link-LSA of OSPFv3.
#[derive(Clone)]
pub struct LinkLsa<'a> {
    pub options: u32,
    /// Link-local address of the router, or its IPv4 address
    pub lladdr: Ip6,
    pub prefixes: Prefixes<'a>,
}
const LINK_HDRLEN: usize = 24;
impl<'a> LinkLsa<'a> {
    pub fn parse(body: &'a [u8], af: NetType) -> LinkLsa<'a> {
        let head = word(body, 0);
        LinkLsa {
            options: head & LSA_OPTIONS_MASK,
            lladdr: Ip6::build(word(body, 1), word(body, 2), word(body, 3), word(body, 4)),
            prefixes: Prefixes {
                rest: body.get(LINK_HDRLEN..).unwrap_or_default(),
                count: word(body, 5),
                af,
            },
        }
    }
    /// Address for next hops, `None` when it is missing (`link_lsa_lladdr`).
    pub fn next_hop(&self) -> Option<IpAddr> {
        (!self.lladdr.is_zero()).then(|| addr_from6(self.lladdr, self.prefixes.af))
    }
}
pub fn link_lsa_body(options: u32, priority: u8, lladdr: Ip6, prefixes: &[Prefix]) -> Vec<u8> {
    let mut b = Vec::with_capacity(LINK_HDRLEN + prefixes.len() * 20);
    b.p32((priority as u32) << 24 | options & LSA_OPTIONS_MASK);
    b.put(&lladdr.octets());
    b.p32(prefixes.len() as u32);
    prefixes.iter().for_each(|p| put_prefix(&mut b, p));
    b
}

// Intra-area-prefix-LSA

/// Content of an intra-area-prefix-LSA of OSPFv3.
#[derive(Clone)]
pub struct PrefixLsa<'a> {
    pub ref_type: LsaType,
    pub ref_id: u32,
    pub ref_rt: u32,
    /// Metrics are in [`Prefix::rest`].
    pub prefixes: Prefixes<'a>,
}
const PREFIX_HDRLEN: usize = 12;
impl<'a> PrefixLsa<'a> {
    pub fn parse(body: &'a [u8], af: NetType) -> PrefixLsa<'a> {
        let head = word(body, 0);
        PrefixLsa {
            ref_type: LsaType(head as u16),
            ref_id: word(body, 1),
            ref_rt: word(body, 2),
            prefixes: Prefixes { rest: body.get(PREFIX_HDRLEN..).unwrap_or_default(), count: head >> 16, af },
        }
    }
}
pub fn prefix_lsa_body(ref_type: LsaType, ref_id: u32, ref_rt: u32, prefixes: &[Prefix]) -> Vec<u8> {
    let mut b = Vec::with_capacity(PREFIX_HDRLEN + prefixes.len() * 20);
    b.p16(prefixes.len() as u16);
    b.p16(ref_type.0);
    b.p32(ref_id);
    b.p32(ref_rt);
    prefixes.iter().for_each(|p| put_prefix(&mut b, p));
    b
}

// LSAs with TLVs: Grace-LSA and router information LSA

/// Type and value
type Tlv<'a> = (u16, &'a [u8]);

/// The first TLV and what follows, `None` when it does not fit. Octets which fill up its last word may
/// be missing at the end of another TLV.
fn split_tlv(b: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    let head = word(b.get(..4)?, 0);
    let len = head as u16 as usize;
    let val = b.get(4..4 + len)?;
    let rest = b.get(4 + len.next_multiple_of(4)..).unwrap_or_default();
    Some((((head >> 16) as u16, val), rest))
}
/// Walk over TLVs, ends at a malformed one.
pub fn tlvs(body: &[u8]) -> impl Iterator<Item = Tlv<'_>> {
    let mut rest = body;
    std::iter::from_fn(move || {
        let (tlv, next) = split_tlv(rest)?;
        rest = next;
        Some(tlv)
    })
}
/// Value of the first TLV of this type, zero unless it has 4 octets
/// (`lsa_get_tlv_u32`).
pub fn tlv_u32(body: &[u8], ty: u16) -> u32 {
    tlvs(body).find(|(t, _)| *t == ty).filter(|(_, v)| v.len() == 4).map_or(0, |(_, v)| word(v, 0))
}
pub fn put_tlv(b: &mut Vec<u8>, ty: u16, val: &[u8]) {
    b.p16(ty);
    b.p16(val.len() as u16);
    b.put(val);
    b.resize(b.len().next_multiple_of(4), 0);
}

// Validation

/// Whether TLVs fit in the body and fill it (`lsa_validate_tlvs`).
pub fn validate_tlvs(mut b: &[u8]) -> bool {
    while !b.is_empty() {
        let Some((_, rest)) = split_tlv(b) else { return false };
        b = rest;
    }
    true
}
/// The same for TLVs, some of which have others inside (RFC 7684 5).
fn validate_nested(b: &[u8], inside: fn(u16, &[u8]) -> Option<&[u8]>) -> bool {
    validate_tlvs(b) && tlvs(b).all(|(ty, val)| inside(ty, val).is_none_or(validate_tlvs))
}
fn validate_rt(body: &[u8], is_v2: bool) -> bool {
    let Some(mut rest) = body.get(4..) else { return false };
    let mut count = 0;
    while !rest.is_empty() {
        let link = if is_v2 { rt2_link(rest) } else { rt3_link(rest) };
        // Stub links exist only in OSPFv2.
        let Some((_, len)) = link.filter(|(l, _)| is_v2 || l.ty != LinkType::Stub) else { return false };
        match rest.get(len..) {
            Some(r) => rest = r,
            None => return false,
        }
        count += 1;
    }
    !is_v2 || count == rt_options(body) & 0xffff
}
/// Whether the prefixes exactly fill the data.
fn validate_prefixes(b: Option<&[u8]>, count: u32) -> bool {
    let Some(mut b) = b else { return false };
    for _ in 0..count {
        match b.first() {
            Some(pxlen) if *pxlen <= 128 && b.len() >= prefix_space(*pxlen) => b = &b[prefix_space(*pxlen)..],
            _ => return false,
        }
    }
    b.is_empty()
}
fn validate_ext3(body: &[u8]) -> bool {
    let Some(px) = body.get(4..).filter(|b| b.len() >= 4) else { return false };
    let pxlen = px[0];
    if pxlen > 128 {
        return false;
    }
    let flags = word(body, 0);
    let mut len = 4 + prefix_space(pxlen);
    if flags & LSA_EXT3_FBIT != 0 {
        len += 16;
    }
    if flags & LSA_EXT3_TBIT != 0 {
        len += 4;
    }
    // ID of a referenced LSA
    if word(px, 0) & 0xffff != 0 {
        len += 4;
    }
    body.len() == len
}

/// Check the structure of a body: minimal length and consistency
/// (`lsa_validate`). Masks and prefix lengths are checked by users of the LSA,
/// see [`is_valid_prefix`].
pub fn lsa_validate(ty: LsaType, is_v2: bool, body: &[u8]) -> bool {
    // First fields should have TOS = 0, we ignore other TOS fields.
    match ty {
        LsaType::RT => validate_rt(body, is_v2),
        LsaType::NET => body.len() >= 4,
        LsaType::SUM_NET | LsaType::SUM_RT if is_v2 => body.len() >= 8 && word(body, 1) & SUM2_TOS == 0,
        LsaType::EXT | LsaType::NSSA if is_v2 => body.len() >= 16 && word(body, 1) & EXT2_TOS == 0,
        LsaType::SUM_NET => validate_prefixes(body.get(4..), 1),
        LsaType::SUM_RT => body.len() == 12,
        LsaType::EXT | LsaType::NSSA => validate_ext3(body),
        LsaType::LINK if !is_v2 => validate_prefixes(body.get(LINK_HDRLEN..), word(body, 5)),
        LsaType::PREFIX if !is_v2 => validate_prefixes(body.get(PREFIX_HDRLEN..), word(body, 0) >> 16),
        LsaType::GR => validate_tlvs(body),
        // Whatever router information contains is accepted and flooded like unknown opaque LSAs, as in C.
        LsaType::RI_LINK | LsaType::RI_AREA | LsaType::RI_AS => true,
        LsaType::EXT_PREFIX_AREA | LsaType::EXT_PREFIX_AS if is_v2 => validate_nested(body, ls::prefix_subs),
        LsaType::EXT_LINK_AREA if is_v2 => validate_nested(body, ls::link_subs),
        LsaType::OPAQUE_LINK | LsaType::OPAQUE_AREA | LsaType::OPAQUE_AS => true,
        // Other unknown LSAs are fine in OSPFv3; in OSPFv2 they are rejected
        // before.
        _ => !is_v2 || ty.is_opaque(),
    }
}

#[cfg(test)]
mod tests;
