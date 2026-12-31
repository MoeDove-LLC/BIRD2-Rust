//! Encoding of networks in UPDATE messages (NLRI).
//!
//! Labels of labelled families are a part of NLRI, although for us they are an
//! attribute of the route. For EVPN they are kept as plain 24-bit fields: such a
//! field is a VNI with VXLAN and a label in the upper 20 bits with MPLS.

use crate::af::AfDesc;
use bird_core::lib::bytes::{PutBytes, Reader, Short};
use bird_core::lib::flowspec::{FlowError, FlowSpec, FLOW_MAX_LENGTH};
use bird_core::prelude::*;
use smallvec::SmallVec;
use std::rc::Rc;

/// Field `Compatibility` in withdrawn labelled networks, RFC 8277 2.4.
const WITHDRAW_LABEL: u32 = 0x80_0000;
const BOTTOM_OF_STACK: u32 = 1;
/// The longest network except flowspec: EVPN of an unknown type with a path ID.
pub const MAX_NLRI: usize = 4 + 2 + 255;

pub type Labels = SmallVec<[u32; 2]>;

/// Subcodes of `UPDATE Message Error`.
pub const ERR_MALFORMED: u8 = 1;
pub const ERR_OPTIONAL_ATTR: u8 = 9;
pub const ERR_INVALID_NETWORK: u8 = 10;

/// Error in a message which resets the session.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NlriError {
    /// Subcode of `UPDATE Message Error`.
    Malformed(u8),
    Flow(FlowError),
}

impl NlriError {
    pub fn subcode(self) -> u8 {
        match self {
            NlriError::Malformed(c) => c,
            NlriError::Flow(_) => ERR_MALFORMED,
        }
    }
}
impl From<Short> for NlriError {
    fn from(_: Short) -> Self {
        NlriError::Malformed(ERR_MALFORMED)
    }
}
const SHORT: NlriError = NlriError::Malformed(ERR_MALFORMED);
const INVALID: NlriError = NlriError::Malformed(ERR_INVALID_NETWORK);

type Decoded<T> = Result<T, NlriError>;

/// One network from a message.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Nlri {
    /// ADD-PATH includes an identifier even when its value is zero.
    pub path_id: Option<u32>,
    pub net: NetAddr,
    /// Nothing for networks of plain families, which are by far the most common.
    pub own: Option<Box<OwnAttrs>>,
}

/// Attributes of a route which are a part of NLRI.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnAttrs {
    /// Labels, present in announcements of labelled families and of some types of
    /// EVPN routes.
    pub labels: Option<Labels>,
    /// Zero if not present
    pub esi: EvpnEsi,
    /// Overlay index of an EVPN IP prefix route.
    pub gateway: IpAddr,
}
impl OwnAttrs {
    pub const NONE: OwnAttrs = OwnAttrs { labels: None, esi: EvpnEsi::NONE, gateway: IpAddr::NONE };
}

/// Decoder of a sequence of networks. It ends after the first error.
pub struct NlriReader<'a> {
    data: Reader<'a>,
    af: &'static AfDesc,
    add_path: bool,
    /// Announced networks, not withdrawn ones.
    reach: bool,
    /// Labels are a stack.
    has_stacks: bool,
}

impl<'a> NlriReader<'a> {
    pub fn new(af: &'static AfDesc, data: &'a [u8], add_path: bool, reach: bool) -> Self {
        NlriReader { data: Reader::new(data), af, add_path, reach, has_stacks: true }
    }
    /// Without the capability for multiple labels, every network has just one label, whatever
    /// its bottom-of-stack bit is (RFC 8277 2.2).
    pub fn with_stacks(self, has_stacks: bool) -> Self {
        NlriReader { has_stacks, ..self }
    }

    fn read(&mut self) -> Decoded<Nlri> {
        let r = &mut self.data;
        let path_id = if self.add_path { Some(r.u32()?) } else { None };
        let mut own = OwnAttrs::NONE;
        let net = match self.af.net {
            NetType::Ip4 | NetType::Ip6 if !self.af.mpls => {
                let net = read_ip(r, self.af.net == NetType::Ip6)?;
                return Ok(Nlri { path_id, net, own: None });
            }
            NetType::Flow4 | NetType::Flow6 => read_flow(r, self.af.net == NetType::Flow6)?,
            NetType::Evpn => read_evpn(r, &mut own)?,
            ty => {
                let has_stack = self.reach && self.has_stacks;
                let (net, labels) = read_prefix(r, ty, self.af.mpls, has_stack)?;
                own.labels = labels;
                net
            }
        };
        if !self.reach {
            own.labels = None;
        }
        let has_own = own != OwnAttrs::NONE;
        Ok(Nlri { path_id, net, own: has_own.then(|| Box::new(own)) })
    }
}

impl Iterator for NlriReader<'_> {
    type Item = Decoded<Nlri>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.data.is_empty() {
            return None;
        }
        let n = self.read();
        if n.is_err() {
            self.data = Reader::new(&[]);
        }
        Some(n)
    }
}

/// Networks of plain IP families.
#[inline]
fn read_ip(r: &mut Reader, is_ip6: bool) -> Decoded<NetAddr> {
    let pxlen = r.u8()?;
    // The whole field has to be there even if its content is wrong.
    let bytes = r.bytes(pxlen.div_ceil(8).into())?;
    if pxlen > if is_ip6 { IP6_MAX } else { IP4_MAX } {
        return Err(INVALID);
    }
    // Bits behind the prefix are ignored.
    Ok(if is_ip6 {
        let mut addr = [0; 16];
        addr[..bytes.len()].copy_from_slice(bytes);
        NetAddr::ip6(Ip6::from_bytes(addr).and(Ip6::mkmask(pxlen)), pxlen)
    } else {
        let addr = bytes.iter().fold(0, |a, b| a << 8 | u64::from(*b)) << 32 >> (8 * bytes.len());
        NetAddr::ip4(Ip4(addr as u32).and(Ip4::mkmask(pxlen)), pxlen)
    })
}

/// Networks of labelled and VPN families.
fn read_prefix(
    r: &mut Reader,
    ty: NetType,
    mpls: bool,
    has_stack: bool,
) -> Decoded<(NetAddr, Option<Labels>)> {
    let mut bits = r.u8()? as usize;
    // The whole field has to be there even if its content is wrong.
    let mut body = r.sub(bits.div_ceil(8))?;
    let labels = if mpls { Some(read_labels(&mut body, &mut bits, has_stack)?) } else { None };
    let rd = if ty.is_vpn() {
        bits = bits.checked_sub(64).ok_or(SHORT)?;
        Rd(body.u64()?)
    } else {
        Rd::NONE
    };
    let is_ip6 = matches!(ty, NetType::Ip6 | NetType::Vpn6);
    let max = if is_ip6 { IP6_MAX } else { IP4_MAX };
    if bits > max as usize {
        return Err(INVALID);
    }
    let pxlen = bits as u8;
    let mut addr = [0; 16];
    let bytes = body.bytes(bits.div_ceil(8))?;
    addr[..bytes.len()].copy_from_slice(bytes);
    let ip6 = Ip6::from_bytes(addr);
    let ip4 = Ip4::from_bytes([addr[0], addr[1], addr[2], addr[3]]);
    let mut net = match ty {
        NetType::Vpn4 => NetAddr::Vpn4 { rd, prefix: ip4, pxlen },
        NetType::Vpn6 => NetAddr::vpn6(rd, ip6, pxlen),
        _ if is_ip6 => NetAddr::ip6(ip6, pxlen),
        _ => NetAddr::ip4(ip4, pxlen),
    };
    net.normalize();
    Ok((net, labels))
}
const IP4_MAX: u8 = bird_core::lib::ip::IP4_MAX_PREFIX_LENGTH;
const IP6_MAX: u8 = bird_core::lib::ip::IP6_MAX_PREFIX_LENGTH;

/// Label stack up to the label with the bottom-of-stack bit. Withdrawn networks
/// have a field of the size of one label instead, which has to be ignored
/// (RFC 8277 2.4).
fn read_labels(r: &mut Reader, bits: &mut usize, has_stack: bool) -> Decoded<Labels> {
    let mut labels = Labels::new();
    loop {
        *bits = bits.checked_sub(24).ok_or(SHORT)?;
        let field = r.u24()?;
        labels.push(field >> 4);
        if !has_stack || field & BOTTOM_OF_STACK != 0 {
            return Ok(labels);
        }
    }
}

fn read_flow(r: &mut Reader, ipv6: bool) -> Decoded<NetAddr> {
    let first = r.u8()? as usize;
    let len = if first >= 0xf0 { (first & 0xf) << 8 | r.u8()? as usize } else { first };
    let flow = FlowSpec::decode(ipv6, r.bytes(len)?).map_err(NlriError::Flow)?;
    let flow = Rc::new(flow);
    Ok(if ipv6 { NetAddr::Flow6(flow) } else { NetAddr::Flow4(flow) })
}

fn read_evpn(r: &mut Reader, n: &mut OwnAttrs) -> Decoded<NetAddr> {
    let subtype = r.u8()?;
    let len = r.u8()? as usize;
    let mut r = r.sub(len)?;
    let net = match subtype {
        1 => {
            let (rd, esi, tag) = (Rd(r.u64()?), EvpnEsi(r.array()?), r.u32()?);
            n.labels = Some([r.u24()?].as_slice().into());
            EvpnNet::Ead { rd, tag, esi }
        }
        2 => read_evpn_mac(&mut r, n)?,
        3 => EvpnNet::Imet { rd: Rd(r.u64()?), tag: r.u32()?, rtr: read_evpn_ip(&mut r)? },
        4 => EvpnNet::Es { rd: Rd(r.u64()?), esi: EvpnEsi(r.array()?), rtr: read_evpn_ip(&mut r)? },
        5 => read_evpn_prefix(&mut r, n)?,
        // All types defined so far begin with a route distinguisher.
        _ => {
            let data = r.bytes(r.remaining())?;
            let rd = if (1..=10).contains(&subtype) { Rd(Reader::new(data).u64()?) } else { Rd::NONE };
            EvpnNet::Raw { subtype, rd, data: data.into() }
        }
    };
    if !r.is_empty() {
        return Err(SHORT);
    }
    Ok(NetAddr::Evpn(Rc::new(net)))
}

fn read_evpn_mac(r: &mut Reader, n: &mut OwnAttrs) -> Decoded<EvpnNet> {
    let (rd, esi, tag) = (Rd(r.u64()?), EvpnEsi(r.array()?), r.u32()?);
    if r.u8()? != 48 {
        return Err(INVALID);
    }
    let mac = MacAddr(r.array()?);
    let ip = if r.rest().first() == Some(&0) {
        r.skip(1)?;
        None
    } else {
        // An all-zero address is the same network as one without an address.
        Some(read_evpn_ip(r)?).filter(|a| !a.is_zero())
    };
    let mut labels = Labels::new();
    labels.push(r.u24()?);
    if r.remaining() >= 3 {
        labels.push(r.u24()?);
    }
    n.labels = Some(labels);
    n.esi = esi;
    Ok(EvpnNet::Mac { rd, tag, mac, ip })
}

/// IP prefix route, RFC 9136 3.1. The prefix and the gateway have the same family,
/// which follows from the length of the route.
fn read_evpn_prefix(r: &mut Reader, n: &mut OwnAttrs) -> Decoded<EvpnNet> {
    let is_ip4 = r.remaining() == 34;
    let ip =
        |r: &mut Reader| if is_ip4 { r.ip4().map(IpAddr::from_ip4) } else { r.ip6().map(IpAddr::from_ip6) };
    let (rd, esi, tag, pxlen) = (Rd(r.u64()?), EvpnEsi(r.array()?), r.u32()?, r.u8()?);
    let prefix = ip(r)?;
    if pxlen > if is_ip4 { IP4_MAX } else { IP6_MAX } {
        return Err(INVALID);
    }
    let mut net = NetAddr::from_ipa(prefix, pxlen);
    net.normalize();
    n.esi = esi;
    n.gateway = Some(ip(r)?).filter(|a| !a.is_zero2()).unwrap_or(IpAddr::NONE);
    n.labels = Some([r.u24()?].as_slice().into());
    Ok(EvpnNet::Prefix { rd, tag, prefix: net.prefix(), pxlen })
}

/// The length is in bits.
fn read_evpn_ip(r: &mut Reader) -> Decoded<IpAddr> {
    let bits = r.u8()?;
    let mut body = r.sub(bits as usize / 8)?;
    match bits {
        IP4_MAX => Ok(IpAddr::from_ip4(body.ip4()?)),
        IP6_MAX => Ok(IpAddr::from_ip6(body.ip6()?)),
        _ => Err(INVALID),
    }
}

/// What precedes a network of a labelled family.
#[derive(Clone, Copy)]
pub enum LabelField<'a> {
    /// The family has no labels.
    None,
    Withdraw,
    Stack(&'a [u32]),
}

/// Append a network, unless it would be longer than `room`. Tells whether it was
/// written.
///
/// `ea` has the attributes which are a part of EVPN routes.
#[inline]
pub fn write_nlri(
    out: &mut Vec<u8>,
    net: &NetAddr,
    path_id: Option<u32>,
    labels: LabelField,
    ea: &EaList,
    room: usize,
) -> bool {
    // This is the usual case. Everything is written at once, and what is too much is
    // removed.
    if let (NetAddr::Ip4 { prefix, pxlen }, None, LabelField::None) = (net, path_id, labels) {
        let len = 1 + usize::from(pxlen.div_ceil(8));
        if len <= room {
            let end = out.len() + len;
            out.extend_from_slice(&(u64::from(*pxlen) << 56 | u64::from(prefix.0) << 24).to_be_bytes());
            out.truncate(end);
        }
        return len <= room;
    }
    write_any_nlri(out, net, path_id, labels, ea, room)
}
fn write_any_nlri(
    out: &mut Vec<u8>,
    net: &NetAddr,
    path_id: Option<u32>,
    labels: LabelField,
    ea: &EaList,
    room: usize,
) -> bool {
    let start = out.len();
    if let Some(id) = path_id {
        out.p32(id);
    }
    match net {
        NetAddr::Ip4 { prefix, pxlen } => write_prefix(out, labels, None, &prefix.octets(), *pxlen),
        NetAddr::Ip6 { prefix, pxlen } => write_prefix(out, labels, None, &prefix.octets(), *pxlen),
        NetAddr::Vpn4 { rd, prefix, pxlen } => write_prefix(out, labels, Some(*rd), &prefix.octets(), *pxlen),
        NetAddr::Vpn6(n) => write_prefix(out, labels, Some(n.rd), &n.prefix.octets(), n.pxlen),
        NetAddr::Flow4(f) | NetAddr::Flow6(f) => out.put(f.data()),
        NetAddr::Evpn(n) => write_evpn(out, n, labels, ea),
        // Tables of BGP channels have no other networks.
        _ => {}
    }
    let fits = out.len() - start <= room;
    if !fits {
        out.truncate(start);
    }
    fits
}

#[inline]
fn write_prefix<const N: usize>(
    out: &mut Vec<u8>,
    labels: LabelField,
    rd: Option<Rd>,
    addr: &[u8; N],
    pxlen: u8,
) {
    if let (LabelField::None, None) = (labels, rd) {
        // Copies of a constant length are much faster.
        let end = out.len() + 1 + usize::from(pxlen.div_ceil(8));
        out.push(pxlen);
        out.extend_from_slice(addr);
        return out.truncate(end);
    }
    let len_pos = out.len();
    out.p8(0);
    match labels {
        LabelField::None => {}
        LabelField::Withdraw => out.p24(WITHDRAW_LABEL),
        LabelField::Stack(stack) => {
            for (i, l) in stack.iter().enumerate() {
                out.p24(l << 4 | u32::from(i + 1 == stack.len()));
            }
        }
    }
    if let Some(rd) = rd {
        out.p64(rd.0);
    }
    // Bounded by the check of the label stack during export.
    out[len_pos] = ((out.len() - len_pos - 1) * 8 + pxlen as usize) as u8;
    out.put(&addr[..pxlen.div_ceil(8) as usize]);
}

fn write_evpn(out: &mut Vec<u8>, net: &EvpnNet, labels: LabelField, ea: &EaList) {
    let label = |i| match labels {
        LabelField::Stack(l) => l.get(i).copied(),
        _ => None,
    };
    out.p8(net.subtype());
    let len_pos = out.len();
    out.p8(0);
    match net {
        EvpnNet::Ead { rd, tag, esi } => {
            out.p64(rd.0);
            out.put(&esi.0);
            out.p32(*tag);
            out.p24(label(0).unwrap_or(0));
        }
        EvpnNet::Mac { rd, tag, mac, ip } => {
            out.p64(rd.0);
            out.put(&esi_of(ea));
            out.p32(*tag);
            out.p8(48);
            out.put(&mac.0);
            match ip {
                Some(ip) => write_evpn_ip(out, *ip),
                None => out.p8(0),
            }
            out.p24(label(0).unwrap_or(0));
            if let Some(l) = label(1) {
                out.p24(l);
            }
        }
        EvpnNet::Imet { rd, tag, rtr } => {
            out.p64(rd.0);
            out.p32(*tag);
            write_evpn_ip(out, *rtr);
        }
        EvpnNet::Es { rd, esi, rtr } => {
            out.p64(rd.0);
            out.put(&esi.0);
            write_evpn_ip(out, *rtr);
        }
        EvpnNet::Prefix { rd, tag, prefix, pxlen } => {
            out.p64(rd.0);
            out.put(&esi_of(ea));
            out.p32(*tag);
            out.p8(*pxlen);
            let gateway = ea.get_data(EA_EVPN_GATEWAY).and_then(|d| d.first_chunk());
            let gateway = gateway.map_or(IpAddr::NONE, |d| IpAddr::from_octets(*d));
            // Both have the same family, so another one cannot be expressed.
            if prefix.is_ip4() {
                out.p_ip4(prefix.to_ip4());
                out.p_ip4(if gateway.is_ip4() { gateway.to_ip4() } else { Ip4::NONE });
            } else {
                out.p_ip6(prefix.to_ip6());
                out.p_ip6(if gateway.is_ip4() { Ip6::NONE } else { gateway.to_ip6() });
            }
            out.p24(label(0).unwrap_or(0));
        }
        EvpnNet::Raw { data, .. } => out.put(&data[..data.len().min(255)]),
    }
    out[len_pos] = (out.len() - len_pos - 1) as u8;
}

/// Ethernet segment identifier from the attribute, or zero.
fn esi_of(ea: &EaList) -> [u8; 10] {
    ea.get_data(EA_EVPN_ESI).and_then(|d| d[..].try_into().ok()).unwrap_or_default()
}
fn write_evpn_ip(out: &mut Vec<u8>, a: IpAddr) {
    out.p8(a.max_pxlen());
    if a.is_ip4() {
        out.p_ip4(a.to_ip4())
    } else {
        out.p_ip6(a.to_ip6())
    }
}
/// The longest flowspec rule has a two octet length and maybe a path ID.
pub const MAX_FLOW_NLRI: usize = 4 + 2 + FLOW_MAX_LENGTH;
