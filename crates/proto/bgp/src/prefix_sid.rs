//! Attribute Prefix-SID: indexes of labels (RFC 8669) and SIDs of services over SRv6 (RFC 9252).
//!
//! Routes keep the attribute as it was received, so parts which nobody here knows are passed on. It is
//! checked once for the networks of a message ([`finish_received`], [`ServiceSids`]). Later on,
//! everybody reads just what is needed.
//!
//! A service over SRv6 (VPN, EVPN, plain IP) needs the SID of the last router. The variable part of the
//! SID may be in the label field of the network, which must not be taken for a label then
//! ([`is_srv6_service`]). [`service_sid`] puts both parts together.

use crate::af::Afi;
use crate::attrs::{
    bgp_ea, label_stack, pmsi_label, set_data, BA_EXT_COMMUNITY, BA_PMSI_TUNNEL, BA_PREFIX_SID,
    EA_LABEL_STACK, EA_PREFIX_SID,
};
use crate::proto::SessionInfo;
use bird_core::lib::bytes::{get_u24, PutBytes, Reader, Short};
use bird_core::lib::evpn::EvpnNet;
use bird_core::lib::ip::MPLS_NULL;
use bird_core::linkstate::LabelBlock;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_core::sets;

// TLVs of the attribute
const LABEL_INDEX: u8 = 1;
const ORIGINATOR_SRGB: u8 = 3;
const L3_SERVICE: u8 = 5;
const L2_SERVICE: u8 = 6;
/// Sub-TLV of a service.
const SID_INFORMATION: u8 = 1;
/// Sub-sub-TLV of a SID.
const SID_STRUCTURE: u8 = 1;

/// Extended community with the label of an ethernet segment, RFC 7432 7.5.
const EC_ESI_LABEL: u64 = 0x0601;
/// Ethernet tag in routes for a whole segment, RFC 7432 8.2.1.
const TAG_OF_SEGMENT: u32 = u32::MAX;

/// TLVs, sub-TLVs and sub-sub-TLVs. All of them have a type of one octet and a length of two. The last
/// item is an error with the type when there are too few octets for it.
struct Tlvs<'a>(Reader<'a>);

impl<'a> Tlvs<'a> {
    fn new(data: &'a [u8]) -> Tlvs<'a> {
        Tlvs(Reader::new(data))
    }
}
impl<'a> Iterator for Tlvs<'a> {
    type Item = Result<(u8, &'a [u8]), u8>;
    fn next(&mut self) -> Option<Self::Item> {
        let ty = self.0.u8().ok()?;
        let value = self.0.u16().and_then(|len| self.0.bytes(len.into()));
        if value.is_err() {
            self.0 = Reader::new(&[]);
        }
        Some(value.map(|v| (ty, v)).map_err(|_| ty))
    }
}
fn put_tlv(out: &mut Vec<u8>, ty: u8, value: &[u8]) {
    out.p8(ty);
    out.p16(value.len() as u16);
    out.put(value);
}
/// The attribute without some of its TLVs.
fn retain(data: &[u8], mut keep: impl FnMut(u8) -> bool) -> Vec<u8> {
    let mut out = vec![];
    for (ty, value) in Tlvs::new(data).flatten().filter(|t| keep(t.0)) {
        put_tlv(&mut out, ty, value);
    }
    out
}
/// Value of the first TLV of the type. Only this one is used, RFC 8669 6 and RFC 9252 7.
fn find(data: &[u8], ty: u8) -> Option<&[u8]> {
    Tlvs::new(data).flatten().find(|t| t.0 == ty).map(|t| t.1)
}
fn is_service(ty: u8) -> bool {
    matches!(ty, L3_SERVICE | L2_SERVICE)
}
/// Tells of types one after the other whether the TLV stays. Those which we know are discarded when they
/// are repeated, RFC 8669 6.
fn first_ones() -> impl FnMut(u8) -> bool {
    let mut is_missing = [LABEL_INDEX, ORIGINATOR_SRGB, L3_SERVICE, L2_SERVICE].map(|ty| (ty, true));
    move |ty| {
        let known = is_missing.iter_mut().find(|(t, _)| *t == ty);
        known.is_none_or(|(_, is_first)| std::mem::take(is_first))
    }
}

// Labels from an index, RFC 8669

/// Index of the label in the block of every router.
pub fn label_index(data: &[u8]) -> Option<u32> {
    index_in(find(data, LABEL_INDEX)?)
}
fn index_in(value: &[u8]) -> Option<u32> {
    // There is a reserved octet and flags before it.
    value.get(3..)?.first_chunk().map(|b| u32::from_be_bytes(*b))
}
/// The attribute with another index.
pub fn set_label_index(data: &[u8], index: u32) -> Vec<u8> {
    let mut value = vec![0; 3];
    value.p32(index);
    let mut out = vec![];
    put_tlv(&mut out, LABEL_INDEX, &value);
    out.put(&retain(data, |ty| ty != LABEL_INDEX));
    out
}
/// Blocks of labels of the router which has announced the network, as it says.
pub fn originator_srgb(data: &[u8]) -> impl Iterator<Item = LabelBlock> + '_ {
    blocks_in(find(data, ORIGINATOR_SRGB).unwrap_or(&[]))
}
fn blocks_in(value: &[u8]) -> impl Iterator<Item = LabelBlock> + '_ {
    // Behind the flags
    let blocks = value.get(2..).unwrap_or(&[]).as_chunks::<6>().0;
    blocks.iter().map(|b| LabelBlock { start: get_u24(b), length: get_u24(&b[3..]) })
}

// Services over SRv6, RFC 9252

/// What a SID is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Service {
    /// IP packets, called L3 service in the RFC.
    Ip,
    /// Ethernet frames, an L2 service.
    Ethernet,
}
impl Service {
    fn tlv(self) -> u8 {
        match self {
            Service::Ip => L3_SERVICE,
            Service::Ethernet => L2_SERVICE,
        }
    }
}

/// SID of a service with all of its bits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ServiceSid {
    pub addr: Ip6,
    /// Code point of the endpoint behavior, RFC 8986 10.2.
    pub behavior: u16,
    /// Missing when the neighbor does not tell it.
    pub structure: Option<SidStructure>,
}
/// Lengths of the parts of a SID in bits, RFC 8986 3.1.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SidStructure {
    pub block: u8,
    pub node: u8,
    pub function: u8,
    pub argument: u8,
}

/// Bits of a SID which are in a label field and zero in the address. The field begins with them (erratum 7652
/// of RFC 9252).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Transposed {
    length: u8,
    offset: u8,
}
impl Transposed {
    const NONE: Transposed = Transposed { length: 0, offset: 0 };

    /// The mask of the bits in the address, and the number of bits behind them.
    fn place(self) -> (u128, u32) {
        let shift = 128 - u32::from(self.offset) - u32::from(self.length);
        (((1 << self.length) - 1) << shift, shift)
    }
    /// The whole address. The field has `size` bits.
    fn join(self, addr: Ip6, field: u32, size: u8) -> Ip6 {
        if self.length == 0 {
            return addr;
        }
        let (mask, shift) = self.place();
        let bits = u128::from(field >> (size - self.length)) << shift;
        Ip6::from_u128(addr.to_u128() & !mask | bits & mask)
    }
    /// The address without the bits, and the field.
    fn split(self, addr: Ip6, size: u8) -> (Ip6, u32) {
        if self.length == 0 {
            // Implicit null in the upper 20 bits of the field
            return (addr, if size > 0 { MPLS_NULL << (size - 20) } else { 0 });
        }
        let (mask, shift) = self.place();
        let bits = (addr.to_u128() & mask) >> shift;
        (Ip6::from_u128(addr.to_u128() & !mask), (bits as u32) << (size - self.length))
    }
}

/// Sub-TLV SID Information, RFC 9252 3.1.
#[derive(Clone, Copy)]
struct SidInfo {
    addr: Ip6,
    behavior: u16,
    /// An error is a wrong number of octets.
    structure: Option<Result<(SidStructure, Transposed), usize>>,
}
impl SidInfo {
    fn read(value: &[u8]) -> Result<SidInfo, String> {
        let mut r = Reader::new(value);
        let mut fixed = || {
            // Octets which are left out are reserved or flags.
            r.skip(1)?;
            let addr = r.ip6()?;
            r.skip(1)?;
            let behavior = r.u16()?;
            r.skip(1)?;
            Ok(SidInfo { addr, behavior, structure: None })
        };
        let mut info = fixed().map_err(|_: Short| format!("SID information of {} octets", value.len()))?;
        for t in Tlvs(r) {
            let (ty, value) = t.map_err(|ty| too_long("sub-sub-TLV", ty))?;
            if ty == SID_STRUCTURE && info.structure.is_none() {
                info.structure = Some(match *value {
                    [block, node, function, argument, length, offset] => {
                        Ok((SidStructure { block, node, function, argument }, Transposed { length, offset }))
                    }
                    _ => Err(value.len()),
                });
            }
        }
        Ok(info)
    }
    /// SIDs of a service TLV, which begins with a reserved octet.
    fn all(service: &[u8]) -> impl Iterator<Item = SidInfo> + '_ {
        // There is seldom more than one. They are examined for every network of a message.
        const MAX: usize = 16;
        let sids = Tlvs::new(service.get(1..).unwrap_or(&[])).flatten().filter(|t| t.0 == SID_INFORMATION);
        sids.take(MAX).filter_map(|t| SidInfo::read(t.1).ok())
    }
    /// SIDs which the attribute has for the service.
    fn of(data: &[u8], service: Service) -> impl Iterator<Item = SidInfo> + '_ {
        SidInfo::all(find(data, service.tlv()).unwrap_or(&[]))
    }
    /// The whole SID, or why it is not valid (RFC 9252 7).
    fn complete(&self, e: &Encoding, field: Option<u32>) -> Result<ServiceSid, String> {
        let size = if field.is_some() { e.size } else { 0 };
        let (structure, transposed) = match self.structure {
            None => (None, Transposed::NONE),
            Some(Ok((s, t))) => (Some(s), t),
            Some(Err(n)) => return Err(format!("SID structure of {n} octets")),
        };
        if let Some(s) = &structure {
            let Transposed { length, offset } = transposed;
            let sum: u32 = [s.block, s.node, s.function, s.argument].into_iter().map(u32::from).sum();
            if sum > 128 {
                return Err(format!("SID of {sum} bits"));
            }
            if length == 0 && offset != 0 {
                return Err(format!("transposition offset {offset} without a length"));
            }
            // Both may be equal, erratum 7817.
            if u32::from(offset) + u32::from(length) > sum {
                return Err(format!("transposed bits behind the end of the SID ({offset} + {length})"));
            }
            let limit = size.min(if e.is_argument { s.argument } else { s.function });
            if length > limit {
                return Err(format!("{length} transposed bits where {limit} are possible"));
            }
            if s.argument != 0 && !takes_argument(self.behavior) {
                return Err(format!("argument for {}", behavior_name(self.behavior)));
            }
        }
        // Bits of the address at this place should be zero. They are not used.
        let addr = transposed.join(self.addr, field.unwrap_or(0), size);
        Ok(ServiceSid { addr, behavior: self.behavior, structure })
    }
}
fn too_long(what: &str, ty: u8) -> String {
    format!("{what} {ty} is longer than what contains it")
}

/// Behaviors of services in the order of their code points in the registry of IANA.
const BEHAVIORS: [&str; 9] =
    ["End.DX6", "End.DX4", "End.DT6", "End.DT4", "End.DT46", "End.DX2", "End.DX2V", "End.DT2U", "End.DT2M"];
/// Code points of the first one for each flavor: RFC 8986 10.2, the registry of IANA (these are not in an
/// RFC), RFC 9800 12.1.
const FLAVORS: [(u16, &str); 3] = [(16, ""), (60, " with NEXT-CSID"), (116, " with REPLACE-CSID")];
const END_DT2M: u16 = 24;

/// Name and flavor of a behavior of services.
fn find_behavior(code: u16) -> Option<(&'static str, &'static str)> {
    FLAVORS.iter().find_map(|(first, flavor)| {
        let name = BEHAVIORS.get(usize::from(code.checked_sub(*first)?))?;
        Some((*name, *flavor))
    })
}
pub fn behavior_name(code: u16) -> String {
    match find_behavior(code) {
        Some((name, flavor)) => format!("{name}{flavor}"),
        None => format!("behavior {code}"),
    }
}
/// SIDs with an argument have to be ignored when nobody here knows whether the behavior has one,
/// RFC 9252 3.2.1. Compressed SIDs have it (RFC 9800 4), and others for flooding only.
fn takes_argument(behavior: u16) -> bool {
    behavior == END_DT2M || find_behavior(behavior).is_some_and(|(_, flavor)| !flavor.is_empty())
}

/// How a route announces a service, RFC 9252 5 and 6.
struct Encoding {
    service: Service,
    field: Field,
    /// Bits of the field.
    size: u8,
    /// The field has a part of the argument and not of the function.
    is_argument: bool,
}
impl Encoding {
    const fn new(service: Service, field: Field, size: u8) -> Encoding {
        Encoding { service, field, size, is_argument: matches!(field, Field::Segment) }
    }
}
/// Field for the transposed bits.
#[derive(Clone, Copy)]
enum Field {
    None,
    /// Label of the network with this position.
    Label(usize),
    /// In the attribute PMSI_TUNNEL.
    Tunnel,
    /// In the extended community ESI Label.
    Segment,
}
impl Field {
    fn value(self, labels: &[u32], attrs: &EaList) -> Option<u32> {
        match self {
            Field::None => None,
            Field::Label(i) => labels.get(i).copied(),
            Field::Tunnel => attrs.get_data(bgp_ea(BA_PMSI_TUNNEL)).map(|d| pmsi_label(d)),
            Field::Segment => {
                let communities = attrs.get_data(bgp_ea(BA_EXT_COMMUNITY))?;
                let label = sets::iter::<u64>(communities).find(|ec| ec >> 48 == EC_ESI_LABEL);
                label.map(|ec| ec as u32 & 0xff_ffff)
            }
        }
    }
}

const VPN: &[Encoding] = &[Encoding::new(Service::Ip, Field::Label(0), 20)];
const PLAIN_IP: &[Encoding] = &[Encoding::new(Service::Ip, Field::None, 0)];
const SEGMENT: &[Encoding] = &[Encoding::new(Service::Ethernet, Field::Segment, 24)];
const EVPN_INSTANCE: &[Encoding] = &[Encoding::new(Service::Ethernet, Field::Label(0), 24)];
const MAC: &[Encoding] =
    &[Encoding::new(Service::Ethernet, Field::Label(0), 24), Encoding::new(Service::Ip, Field::Label(1), 24)];
const FLOODING: &[Encoding] = &[Encoding::new(Service::Ethernet, Field::Tunnel, 24)];
const EVPN_PREFIX: &[Encoding] = &[Encoding::new(Service::Ip, Field::Label(0), 24)];

/// Services which routes to the network can announce.
fn encodings(n: &NetAddr) -> &'static [Encoding] {
    match n {
        NetAddr::Vpn4 { .. } | NetAddr::Vpn6(_) => VPN,
        NetAddr::Ip4 { .. } | NetAddr::Ip6 { .. } => PLAIN_IP,
        NetAddr::Evpn(n) => match **n {
            EvpnNet::Ead { tag: TAG_OF_SEGMENT, .. } => SEGMENT,
            EvpnNet::Ead { .. } => EVPN_INSTANCE,
            EvpnNet::Mac { .. } => MAC,
            EvpnNet::Imet { .. } => FLOODING,
            EvpnNet::Prefix { .. } => EVPN_PREFIX,
            // They are the same as without SRv6 (6.4, 6.6).
            EvpnNet::Es { .. } | EvpnNet::Raw { .. } => &[],
        },
        _ => &[],
    }
}

/// The first valid SID, or what is wrong with the first one. `None` when there is none.
fn find_sid(
    e: &Encoding,
    sids: impl Iterator<Item = SidInfo>,
    labels: &[u32],
    attrs: &EaList,
) -> Option<Result<ServiceSid, String>> {
    let field = e.field.value(labels, attrs);
    let mut sids = sids.map(|i| i.complete(e, field));
    let first = sids.next()?;
    Some(first.or_else(|error| sids.find_map(Result::ok).ok_or(error)))
}

/// SID which leads packets of a service to the network, with the bits from its label field. This is for
/// routes in tables, whose attribute is well-formed.
pub fn service_sid(n: &NetAddr, attrs: &EaList, service: Service) -> Option<ServiceSid> {
    let e = encodings(n).iter().find(|e| e.service == service)?;
    let labels = attrs.get_data(EA_LABEL_STACK).map_or(vec![], |d| label_stack(d));
    find_sid(e, SidInfo::of(attrs.get_data(EA_PREFIX_SID)?, service), &labels, attrs)?.ok()
}

impl ServiceSid {
    /// Network which leads to the router of the SID, when it is known.
    pub fn locator(&self) -> Option<NetAddr> {
        let len = self.structure.map(|s| s.block.saturating_add(s.node))?;
        Some(NetAddr::ip6(self.addr.and(Ip6::mkmask(len)), len))
    }
    /// Attribute which announces the SID, and the label field with the given number of bits: 20, or 24 for
    /// EVPN, or none. The function goes to the field, so networks with different ones can share the
    /// attribute (RFC 9252 4). When it is longer than the field, these are its last bits.
    pub fn encode(&self, service: Service, size: u8) -> (Vec<u8>, u32) {
        let transposed = self.structure.map_or(Transposed::NONE, |s| {
            let length = s.function.min(size);
            let end = u32::from(s.block) + u32::from(s.node) + u32::from(s.function);
            match end.checked_sub(length.into()) {
                Some(offset) if length > 0 && end <= 128 => Transposed { length, offset: offset as u8 },
                _ => Transposed::NONE,
            }
        });
        let (addr, field) = transposed.split(self.addr, size);
        // Zero octets are reserved or flags.
        let mut sid = vec![0];
        sid.p_ip6(addr);
        sid.p8(0);
        sid.p16(self.behavior);
        sid.p8(0);
        if let Some(s) = self.structure {
            let Transposed { length, offset } = transposed;
            put_tlv(&mut sid, SID_STRUCTURE, &[s.block, s.node, s.function, s.argument, length, offset]);
        }
        let mut value = vec![0];
        put_tlv(&mut value, SID_INFORMATION, &sid);
        let mut out = vec![];
        put_tlv(&mut out, service.tlv(), &value);
        (out, field)
    }
}

/// Is every route of the family one of a service, which needs a label or a SID?
fn has_only_services(af: Afi) -> bool {
    matches!(af, Afi::VPN4_MPLS | Afi::VPN6_MPLS | Afi::EVPN)
}
/// Does a route of a VPN or EVPN announce a service over SRv6? Its label fields have no labels then.
pub fn is_srv6_service(attrs: &EaList) -> bool {
    let data = attrs.get_data(EA_PREFIX_SID);
    data.is_some_and(|d| Tlvs::new(d).flatten().any(|(ty, _)| is_service(ty)))
}
/// The same for a route of any family. Labelled networks (RFC 8277) are no services over SRv6.
pub(crate) fn has_service(af: Afi, attrs: &EaList) -> bool {
    (has_only_services(af) || matches!(af, Afi::IPV4 | Afi::IPV6)) && is_srv6_service(attrs)
}

// Received routes

/// What to do with a wrong attribute, RFC 7606 2.
#[derive(Debug, PartialEq, Eq)]
enum Fault {
    Discard(String),
    Withdraw(String),
}
use Fault::{Discard, Withdraw};

/// Check the attribute when the family of networks is known. An error means that they are withdrawn.
/// `is_allowed` is the option `prefix sid` of the channel.
pub(crate) fn finish_received(
    s: &SessionInfo,
    af: Afi,
    is_allowed: bool,
    attrs: &mut EaList,
) -> Result<(), String> {
    let Some(a) = attrs.find(EA_PREFIX_SID) else { return Ok(()) };
    let (data, flags) = (a.val.data(), a.flags);
    match if is_allowed { check(af, data) } else { refuse(af, data) } {
        Ok(()) => {
            let mut is_first = first_ones();
            if !Tlvs::new(data).flatten().all(|t| is_first(t.0)) {
                let new = retain(data, first_ones());
                set_data(attrs, BA_PREFIX_SID, flags, new);
            }
        }
        Err(Discard(msg)) => {
            s.report(Level::Remote, format_args!("{msg}"));
            attrs.remove(EA_PREFIX_SID);
        }
        Err(Withdraw(msg)) => return Err(msg),
    }
    Ok(())
}
/// Families for labels from an index. Others ignore the index and the block, RFC 8669 3.1 and 3.2.
fn is_labelled(af: Afi) -> bool {
    matches!(af, Afi::IPV4_MPLS | Afi::IPV6_MPLS)
}

/// The neighbor does not belong to our domain of segment routing, RFC 8669 4.
fn refuse(af: Afi, data: &[u8]) -> Result<(), Fault> {
    let is_doubtful = |t: Result<(u8, _), u8>| t.map_or(true, |(ty, _)| is_service(ty));
    Err(if has_only_services(af) && Tlvs::new(data).any(is_doubtful) {
        // Without the SID, its bits in the label field would be taken for a label.
        Withdraw("Service over SRv6 received on channel without option prefix sid".into())
    } else {
        Discard("Discarding PREFIX_SID attribute received on channel without option prefix sid".into())
    })
}

fn check(af: Afi, data: &[u8]) -> Result<(), Fault> {
    let malformed = |e: String| format!("Malformed PREFIX_SID attribute - {e}");
    let mut error = data.is_empty().then(|| "it is empty".to_string());
    let mut is_needed = has_only_services(af);
    for t in Tlvs::new(data) {
        match t {
            // RFC 9252 7 is about every one of them, also if just the first one is used.
            Ok((ty, value)) if is_service(ty) => {
                check_service_tlv(value).map_err(|e| Withdraw(malformed(e)))?;
                is_needed |= !is_labelled(af);
            }
            Err(ty) if is_service(ty) => return Err(Withdraw(malformed(too_long("TLV", ty)))),
            Err(ty) => error = Some(too_long("TLV", ty)),
            Ok(_) => {}
        }
    }
    if is_labelled(af) && error.is_none() {
        let len = |ty| find(data, ty).map(<[u8]>::len);
        error = match (len(LABEL_INDEX), len(ORIGINATOR_SRGB)) {
            (None, _) => Some("no label index".into()),
            (Some(n), _) if n != 7 => Some(format!("label index of {n} octets")),
            (_, Some(n)) if n < 8 || n % 6 != 2 => Some(format!("SRGB of {n} octets")),
            _ => None,
        };
    }
    match error {
        None => Ok(()),
        // RFC 7606 2: an attribute which decides about forwarding must not be discarded.
        Some(e) if is_needed => Err(Withdraw(malformed(e))),
        // RFC 8669 6
        Some(e) => Err(Discard(malformed(e))),
    }
}
fn check_service_tlv(value: &[u8]) -> Result<(), String> {
    let subs = value.get(1..).ok_or("empty service TLV")?;
    for t in Tlvs::new(subs) {
        let (ty, value) = t.map_err(|ty| too_long("sub-TLV", ty))?;
        if ty == SID_INFORMATION {
            SidInfo::read(value)?;
        }
    }
    Ok(())
}

/// SIDs of a message, which are read only once for all of its networks.
pub(crate) struct ServiceSids {
    ip: Vec<SidInfo>,
    ethernet: Vec<SidInfo>,
}
impl ServiceSids {
    /// `None` when networks of the family do not belong to a service over SRv6.
    pub(crate) fn read(af: Afi, attrs: &EaList) -> Option<ServiceSids> {
        let data = attrs.get_data(EA_PREFIX_SID).filter(|_| has_service(af, attrs))?;
        let [ip, ethernet] = [Service::Ip, Service::Ethernet].map(|s| SidInfo::of(data, s).collect());
        Some(ServiceSids { ip, ethernet })
    }
    /// Has the network a valid SID? Without it, the route must not be selected (RFC 9252 7), so it is treated
    /// as withdrawn. `labels` are those of the network.
    pub(crate) fn check(&self, n: &NetAddr, labels: &[u32], attrs: &EaList) -> Result<(), String> {
        let list = encodings(n);
        let mut found = list.iter().filter_map(|e| {
            let sids = match e.service {
                Service::Ip => &self.ip,
                Service::Ethernet => &self.ethernet,
            };
            find_sid(e, sids.iter().copied(), labels, attrs)
        });
        match found.next() {
            None if !list.is_empty() => Err("no SID for this service over SRv6".into()),
            Some(Err(e)) if !found.any(|s| s.is_ok()) => Err(e),
            _ => Ok(()),
        }
    }
}

// Sent routes

/// Prepare the attribute for a neighbor. An error means that the route cannot be sent. `is_moved` tells that
/// the route was received and gets another next hop.
pub(crate) fn finish_sent(
    af: Afi,
    is_allowed: bool,
    is_moved: bool,
    attrs: &mut EaList,
) -> Result<(), String> {
    let Some(a) = attrs.find(EA_PREFIX_SID) else { return Ok(()) };
    let (data, flags) = (a.val.data(), a.flags);
    let rest = match () {
        _ if !is_allowed => vec![],
        // Packets would come to us, but we have no SID for them (RFC 9252 2).
        _ if is_moved && has_only_services(af) && is_srv6_service(attrs) => {
            return Err("Next hop of a service over SRv6 cannot be changed".into());
        }
        _ if is_moved => retain(data, |ty| !is_service(ty)),
        _ => return Ok(()),
    };
    if rest.is_empty() {
        attrs.remove(EA_PREFIX_SID);
    } else if rest.len() != data.len() {
        set_data(attrs, BA_PREFIX_SID, flags, rest);
    }
    Ok(())
}

// Text and filters

/// The first SID of a service. Bits which are in a label field are zero.
pub(crate) fn incomplete_sid(data: &[u8], service: Service) -> Option<Ip6> {
    SidInfo::of(data, service).next().map(|i| i.addr)
}

/// Contents for `show route all`.
pub(crate) fn text(data: &[u8]) -> String {
    let mut parts = vec![];
    for (ty, value) in Tlvs::new(data).flatten() {
        let before = parts.len();
        match ty {
            LABEL_INDEX => parts.extend(index_in(value).map(|i| format!("index {i}"))),
            ORIGINATOR_SRGB => {
                let end = |b: &LabelBlock| (b.start + b.length).saturating_sub(1);
                parts.extend(blocks_in(value).map(|b| format!("srgb {}-{}", b.start, end(&b))));
            }
            L3_SERVICE => parts.extend(SidInfo::all(value).map(|i| i.text("l3"))),
            L2_SERVICE => parts.extend(SidInfo::all(value).map(|i| i.text("l2"))),
            _ => {}
        }
        if parts.len() == before {
            parts.push(format!("type {ty}"));
        }
    }
    parts.join(", ")
}
impl SidInfo {
    fn text(&self, service: &str) -> String {
        let mut out = format!("{service} {} {}", self.addr, behavior_name(self.behavior));
        if let Some(Ok((s, t))) = self.structure {
            out += &format!(" structure {}/{}/{}/{}", s.block, s.node, s.function, s.argument);
            if t.length > 0 {
                let end = u32::from(t.offset) + u32::from(t.length) - 1;
                out += &format!(" bits {}-{end} in label", t.offset);
            }
        }
        out
    }
}
