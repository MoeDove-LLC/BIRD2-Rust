//! Path attributes: their properties, decoding with checks of RFC 7606, encoding,
//! normalization before export and text form.
//!
//! In routes they are extended attributes of the class of BGP. Networks and next
//! hops of multiprotocol extensions are just located here, see
//! [`crate::update`].

use crate::af::{AfDesc, Afi};
use crate::config::{BgpChannelConfig, Role};
use crate::nexthop::NextHop;
use crate::nlri::{ERR_MALFORMED, ERR_OPTIONAL_ATTR};
use crate::prefix_sid;
use crate::proto::SessionInfo;
use bird_core::aspath;
use bird_core::attrs::NumberOrBytesRef::{Bytes, Number};
use bird_core::attrs::{EA_AGG_INPUTS, EA_OTC_MEMBERS};
use bird_core::filter::AttrPart;
use bird_core::lib::bytes::{get_u16, get_u24, get_u32, get_u64, put_u16, Hex, PutBytes, Reader, Short};
use bird_core::lib::ip::RouterId;
use bird_core::log::Level;
use bird_core::prelude::*;
use bird_core::sets::{self, Lc};
use std::fmt::Write;

// Flags of attributes, `BAF_*`.
pub const BAF_OPTIONAL: u8 = 0x80;
pub const BAF_TRANSITIVE: u8 = 0x40;
pub const BAF_PARTIAL: u8 = 0x20;
const BAF_EXT_LEN: u8 = 0x10;
const OPT_TRANS: u8 = BAF_OPTIONAL | BAF_TRANSITIVE;

// Codes, `BA_*`.
pub const BA_ORIGIN: u8 = 1;
pub const BA_AS_PATH: u8 = 2;
pub const BA_NEXT_HOP: u8 = 3;
pub const BA_MULTI_EXIT_DISC: u8 = 4;
pub const BA_LOCAL_PREF: u8 = 5;
pub const BA_ATOMIC_AGGR: u8 = 6;
pub const BA_AGGREGATOR: u8 = 7;
pub const BA_COMMUNITY: u8 = 8;
pub const BA_ORIGINATOR_ID: u8 = 9;
pub const BA_CLUSTER_LIST: u8 = 10;
pub const BA_MP_REACH_NLRI: u8 = 14;
pub const BA_MP_UNREACH_NLRI: u8 = 15;
pub const BA_EXT_COMMUNITY: u8 = 16;
pub const BA_AS4_PATH: u8 = 17;
pub const BA_AS4_AGGREGATOR: u8 = 18;
pub const BA_PMSI_TUNNEL: u8 = 22;
pub const BA_AIGP: u8 = 26;
pub const BA_LARGE_COMMUNITY: u8 = 32;
pub const BA_OTC: u8 = 35;
pub const BA_PREFIX_SID: u8 = 40;

pub const ORIGIN_IGP: u32 = 0;
pub const ORIGIN_INCOMPLETE: u32 = 2;

// Well-known communities.
pub use bird_core::attrs::{COMM_LLGR_STALE, COMM_NO_ADVERTISE, COMM_NO_EXPORT, COMM_NO_EXPORT_SUBCONFED};
pub const COMM_NO_LLGR: u32 = 0xffff_0007;

/// Code of an attribute of BGP in routes.
pub const fn bgp_ea(code: u8) -> EaCode {
    ea_code(ProtoClassId::Bgp, code)
}
pub const EA_AS_PATH: EaCode = bgp_ea(BA_AS_PATH);
pub const EA_NEXT_HOP: EaCode = bgp_ea(BA_NEXT_HOP);
pub const EA_AIGP: EaCode = bgp_ea(BA_AIGP);
pub const EA_PREFIX_SID: EaCode = bgp_ea(BA_PREFIX_SID);
/// Labels of the route. They are encoded in NLRI, never as an attribute.
pub const EA_LABEL_STACK: EaCode = EA_BGP_LABEL_STACK;

/// Attribute known to us (`struct bgp_attr_desc`).
pub struct AttrDesc {
    pub code: u8,
    /// Name for users.
    pub name: &'static str,
    /// Name in messages about errors.
    title: &'static str,
    pub flags: u8,
    pub ty: EaType,
}

const fn desc(code: u8, name: &'static str, title: &'static str, flags: u8, ty: EaType) -> AttrDesc {
    AttrDesc { code, name, title, flags, ty }
}
const KNOWN: &[AttrDesc] = &[
    desc(BA_ORIGIN, "origin", "ORIGIN", BAF_TRANSITIVE, EaType::Int),
    desc(BA_AS_PATH, "as_path", "AS_PATH", BAF_TRANSITIVE, EaType::AsPath),
    desc(BA_NEXT_HOP, "next_hop", "NEXT_HOP", BAF_TRANSITIVE, EaType::IpAddress),
    desc(BA_MULTI_EXIT_DISC, "med", "MULTI_EXIT_DISC", BAF_OPTIONAL, EaType::Int),
    desc(BA_LOCAL_PREF, "local_pref", "LOCAL_PREF", BAF_TRANSITIVE, EaType::Int),
    desc(BA_ATOMIC_AGGR, "atomic_aggr", "ATOMIC_AGGR", BAF_TRANSITIVE, EaType::Opaque),
    desc(BA_AGGREGATOR, "aggregator", "AGGREGATOR", OPT_TRANS, EaType::Opaque),
    desc(BA_COMMUNITY, "community", "COMMUNITY", OPT_TRANS, EaType::IntSet),
    desc(BA_ORIGINATOR_ID, "originator_id", "ORIGINATOR_ID", BAF_OPTIONAL, EaType::RouterId),
    desc(BA_CLUSTER_LIST, "cluster_list", "CLUSTER_LIST", BAF_OPTIONAL, EaType::IntSet),
    desc(BA_MP_REACH_NLRI, "mp_reach_nlri", "MP_REACH_NLRI", BAF_OPTIONAL, EaType::Opaque),
    desc(BA_MP_UNREACH_NLRI, "mp_unreach_nlri", "MP_UNREACH_NLRI", BAF_OPTIONAL, EaType::Opaque),
    desc(BA_EXT_COMMUNITY, "ext_community", "EXT_COMMUNITY", OPT_TRANS, EaType::EcSet),
    desc(BA_AS4_PATH, "as4_path", "AS4_PATH", OPT_TRANS, EaType::AsPath),
    desc(BA_AS4_AGGREGATOR, "as4_aggregator", "AS4_AGGREGATOR", OPT_TRANS, EaType::Opaque),
    desc(BA_PMSI_TUNNEL, "pmsi_tunnel", "PMSI_TUNNEL", OPT_TRANS, EaType::Opaque),
    desc(BA_AIGP, "aigp", "AIGP", BAF_OPTIONAL, EaType::Opaque),
    desc(BA_LARGE_COMMUNITY, "large_community", "LARGE_COMMUNITY", OPT_TRANS, EaType::LcSet),
    desc(BA_OTC, "otc", "OTC", OPT_TRANS, EaType::Int),
    desc(BA_PREFIX_SID, "prefix_sid", "PREFIX_SID", OPT_TRANS, EaType::Opaque),
];

/// Positions in `KNOWN` by code
const INDEX: [u8; 256] = {
    let mut index = [u8::MAX; 256];
    let mut i = 0;
    while i < KNOWN.len() {
        index[KNOWN[i].code as usize] = i as u8;
        i += 1;
    }
    index
};
/// Properties of an attribute with the given code in routes.
pub fn attr_desc(code: u8) -> Option<&'static AttrDesc> {
    KNOWN.get(usize::from(INDEX[usize::from(code)]))
}

/// Name of a known attribute, which cannot be defined again in the configuration.
pub fn attr_name(code: u8) -> Option<&'static str> {
    attr_desc(code).map(|d| d.name)
}

fn new_attr(code: u8, flags: u8, val: EaVal) -> Eattr {
    let (known, ty) = attr_desc(code).map_or((OPT_TRANS, EaType::Opaque), |d| (d.flags, d.ty));
    Eattr::new(bgp_ea(code), known | flags & BAF_PARTIAL, ty, val)
}
/// Set an attribute known to us (`bgp_set_attr_u32`).
pub fn set_int(to: &mut EaList, code: u8, flags: u8, val: u32) {
    to.set(new_attr(code, flags, val.into()))
}
/// Set an attribute known to us (`bgp_set_attr_data`).
pub fn set_data(to: &mut EaList, code: u8, flags: u8, val: impl Into<Adata>) {
    to.set(new_attr(code, flags, val.into().into()))
}

const WELL_KNOWN: u8 = BAF_TRANSITIVE;

const fn attr(name: &'static str, ty: EaType, f_type: Ty, id: u8, flags: u8) -> AttrDef {
    AttrDef::new(name, ty, f_type, bgp_ea(id)).flags(flags)
}

/// Attributes available in filters.
pub static ATTRS: &[AttrDef] = &[
    attr("bgp_origin", EaType::Int, Ty::EnumBgpOrigin, BA_ORIGIN, WELL_KNOWN),
    attr("bgp_path", EaType::AsPath, Ty::Path, BA_AS_PATH, WELL_KNOWN),
    attr("bgp_next_hop", EaType::IpAddress, Ty::Ip, BA_NEXT_HOP, WELL_KNOWN),
    attr("bgp_med", EaType::Int, Ty::Int, BA_MULTI_EXIT_DISC, BAF_OPTIONAL),
    attr("bgp_local_pref", EaType::Int, Ty::Int, BA_LOCAL_PREF, WELL_KNOWN),
    // Opaque in BIRD 2.20, so it could not be set
    attr("bgp_atomic_aggr", EaType::Opaque, Ty::Bool, BA_ATOMIC_AGGR, WELL_KNOWN).part(&ATOMIC_AGGR),
    attr("bgp_aggregator", EaType::Opaque, Ty::EnumEmpty, BA_AGGREGATOR, OPT_TRANS),
    attr("bgp_community", EaType::IntSet, Ty::Clist, BA_COMMUNITY, OPT_TRANS),
    attr("bgp_originator_id", EaType::RouterId, Ty::Quad, BA_ORIGINATOR_ID, BAF_OPTIONAL),
    attr("bgp_cluster_list", EaType::IntSet, Ty::Clist, BA_CLUSTER_LIST, BAF_OPTIONAL),
    attr("bgp_ext_community", EaType::EcSet, Ty::Eclist, BA_EXT_COMMUNITY, OPT_TRANS),
    attr("bgp_pmsi_tunnel", EaType::Opaque, Ty::EnumEmpty, BA_PMSI_TUNNEL, OPT_TRANS),
    attr("bgp_aigp", EaType::Opaque, Ty::EnumEmpty, BA_AIGP, BAF_OPTIONAL),
    attr("bgp_large_community", EaType::LcSet, Ty::Lclist, BA_LARGE_COMMUNITY, OPT_TRANS),
    attr("bgp_otc", EaType::Int, Ty::Int, BA_OTC, OPT_TRANS),
    // Parts of opaque attributes, not in BIRD 2.20
    attr("bgp_aggregator_asn", EaType::Opaque, Ty::Int, BA_AGGREGATOR, OPT_TRANS).part(&AGGREGATOR_ASN),
    attr("bgp_aggregator_id", EaType::Opaque, Ty::Quad, BA_AGGREGATOR, OPT_TRANS).part(&AGGREGATOR_ID),
    attr("bgp_aigp_metric", EaType::Opaque, Ty::Int, BA_AIGP, BAF_OPTIONAL).part(&AIGP_METRIC),
    attr("bgp_pmsi_type", EaType::Opaque, Ty::Int, BA_PMSI_TUNNEL, OPT_TRANS).part(&PMSI_TYPE).readonly(),
    attr("bgp_pmsi_label", EaType::Opaque, Ty::Int, BA_PMSI_TUNNEL, OPT_TRANS).part(&PMSI_LABEL).readonly(),
    attr("bgp_pmsi_endpoint", EaType::Opaque, Ty::Ip, BA_PMSI_TUNNEL, OPT_TRANS)
        .part(&PMSI_ENDPOINT)
        .readonly(),
    attr("bgp_prefix_sid", EaType::Opaque, Ty::EnumEmpty, BA_PREFIX_SID, OPT_TRANS),
    attr("bgp_prefix_sid_index", EaType::Opaque, Ty::Int, BA_PREFIX_SID, OPT_TRANS).part(&LABEL_INDEX),
    attr("bgp_srv6_l3_sid", EaType::Opaque, Ty::Ip, BA_PREFIX_SID, OPT_TRANS).part(&SRV6_L3_SID).readonly(),
    attr("bgp_srv6_l2_sid", EaType::Opaque, Ty::Ip, BA_PREFIX_SID, OPT_TRANS).part(&SRV6_L2_SID).readonly(),
];

/// Replace four octets of an attribute with a fixed length of 8 octets.
fn set_word(old: &[u8], pos: usize, v: &Val) -> Vec<u8> {
    let mut data: [u8; 8] = old.try_into().unwrap_or_default();
    if let Val::Int(v) | Val::Quad(v) = v {
        data[pos..pos + 4].copy_from_slice(&v.to_be_bytes());
    }
    data.into()
}
/// The attribute has no contents.
static ATOMIC_AGGR: AttrPart = AttrPart { get: |_| Some(Val::Bool(true)), set: |_, _| vec![] };
static AGGREGATOR_ASN: AttrPart = AttrPart {
    get: |d| d.first_chunk().map(|w| Val::Int(u32::from_be_bytes(*w))),
    set: |old, v| set_word(old, 0, &v),
};
static AGGREGATOR_ID: AttrPart = AttrPart {
    get: |d| d.last_chunk().map(|w| Val::Quad(u32::from_be_bytes(*w))),
    set: |old, v| set_word(old, 4, &v),
};
/// Integers in filters have 32 bits, longer metrics are cut to the largest one.
static AIGP_METRIC: AttrPart = AttrPart {
    get: |d| aigp_metric(d).map(|m| Val::Int(m.try_into().unwrap_or(u32::MAX))),
    set: |old, v| if let Val::Int(m) = v { aigp_set_metric(old, m.into()) } else { old.into() },
};
static PMSI_TYPE: AttrPart =
    AttrPart { get: |d| Some(Val::Int(pmsi_type(d).into())), set: |old, _| old.into() };
static PMSI_LABEL: AttrPart = AttrPart { get: |d| Some(Val::Int(pmsi_label(d))), set: |old, _| old.into() };
static PMSI_ENDPOINT: AttrPart = AttrPart {
    get: |d| Some(pmsi_endpoint(d)).filter(|a| !a.is_zero()).map(Val::Ip),
    set: |old, _| old.into(),
};
static LABEL_INDEX: AttrPart = AttrPart {
    get: |d| prefix_sid::label_index(d).map(Val::Int),
    set: |old, v| if let Val::Int(i) = v { prefix_sid::set_label_index(old, i) } else { old.into() },
};
fn srv6_sid(d: &[u8], service: prefix_sid::Service) -> Option<Val> {
    prefix_sid::incomplete_sid(d, service).map(|a| Val::Ip(IpAddr::from_ip6(a)))
}
static SRV6_L3_SID: AttrPart =
    AttrPart { get: |d| srv6_sid(d, prefix_sid::Service::Ip), set: |old, _| old.into() };
static SRV6_L2_SID: AttrPart =
    AttrPart { get: |d| srv6_sid(d, prefix_sid::Service::Ethernet), set: |old, _| old.into() };

// Decoding

/// Networks from the attribute MP_REACH_NLRI.
#[derive(Clone, Copy, Debug)]
pub struct MpReach<'a> {
    pub af: Afi,
    pub next_hop: &'a [u8],
    pub nlri: &'a [u8],
}
/// Networks from the attribute MP_UNREACH_NLRI.
#[derive(Clone, Copy, Debug)]
pub struct MpUnreach<'a> {
    pub af: Afi,
    pub nlri: &'a [u8],
}

/// Result of decoding of a list of attributes.
#[derive(Debug, Default)]
pub struct Decoded<'a> {
    /// Attributes for announced routes. `None` when they are to be withdrawn or
    /// there are not any.
    pub attrs: Option<EaList>,
    /// Routes are withdrawn because of an error.
    pub err_withdraw: bool,
    /// Value of the attribute NEXT_HOP.
    pub next_hop: &'a [u8],
    pub mp_reach: Option<MpReach<'a>>,
    pub mp_unreach: Option<MpUnreach<'a>>,
}

/// What to do with a wrong attribute, RFC 7606 2.
enum Fault {
    Discard(String),
    Withdraw(String),
    /// Reset the session with the subcode.
    Reset(u8),
}
use Fault::{Discard, Reset, Withdraw};

/// Set of attribute codes.
#[derive(Default)]
struct Seen([u64; 4]);

impl Seen {
    fn has(&self, code: u8) -> bool {
        self.0[code as usize / 64] & 1 << (code % 64) != 0
    }
    /// Tells whether the code was not there.
    fn insert(&mut self, code: u8) -> bool {
        let is_new = !self.has(code);
        self.0[code as usize / 64] |= 1 << (code % 64);
        is_new
    }
}

#[derive(Clone, Copy)]
struct RawAttr<'a> {
    flags: u8,
    code: u8,
    data: &'a [u8],
}

/// There are seldom more attributes, the local preference and next hop included.
const USUAL_ATTRS: usize = 8;

/// Read the next attribute. An error has the length of the attribute, zero if it
/// is not known.
fn read_attr<'a>(r: &mut Reader<'a>) -> Result<RawAttr<'a>, usize> {
    let [flags, code] = r.array().map_err(|_| 0usize)?;
    let len = if flags & BAF_EXT_LEN != 0 { r.u16().map(usize::from) } else { r.u8().map(usize::from) };
    let len = len.map_err(|_| 0usize)?;
    let data = r.bytes(len).map_err(|_| len)?;
    Ok(RawAttr { flags, code, data })
}

/// Decode the list of attributes of an UPDATE (`bgp_decode_attrs`). `has_ip_nlri`
/// tells whether the message has announced networks outside of attributes.
///
/// Fails with a subcode when the session has to be reset.
pub fn decode_attrs<'a>(s: &SessionInfo, data: &'a [u8], has_ip_nlri: bool) -> Result<Decoded<'a>, u8> {
    let mut out = Decoded::default();
    let mut attrs = EaList::with_capacity(USUAL_ATTRS);
    let mut seen = Seen::default();
    let mut r = Reader::new(data);
    while !r.is_empty() {
        // The length may be cut too.
        let a = match read_attr(&mut r) {
            Ok(a) => a,
            Err(len) => {
                // Attribute framing error, RFC 7606 4
                let (left, pos) = (r.remaining(), r.pos());
                report(s, format_args!("Malformed attribute list - framing error ({len}/{left}) at {pos}"));
                out.err_withdraw = true;
                break;
            }
        };
        match decode_attr(s, &a, &mut seen, &mut attrs, &mut out) {
            Ok(()) => {}
            Err(Discard(msg)) => report(s, format_args!("{msg}")),
            Err(Withdraw(msg)) => {
                report(s, format_args!("{msg}"));
                out.err_withdraw = true;
            }
            Err(Reset(code)) => return Err(code),
        }
    }

    let has_nlri = has_ip_nlri || out.mp_reach.is_some_and(|m| !m.nlri.is_empty());
    if !has_nlri {
        // Without any networks an error cannot be handled by their withdrawal,
        // RFC 7606 5.2
        return if out.err_withdraw { Err(ERR_MALFORMED) } else { Ok(out) };
    }
    // Missing mandatory attributes, RFC 7606 3 (d)
    let mandatory = [(BA_ORIGIN, true), (BA_AS_PATH, true), (BA_NEXT_HOP, has_ip_nlri)];
    if !out.err_withdraw {
        if let Some((code, _)) = mandatory.into_iter().find(|&(code, needed)| needed && !seen.has(code)) {
            let title = attr_desc(code).map_or("", |d| d.title);
            report(s, format_args!("Missing mandatory {title} attribute"));
            out.err_withdraw = true;
        }
    }
    if out.err_withdraw {
        return Ok(out);
    }

    if !s.as4_session {
        merge_as4_attrs(&mut attrs);
    }
    // Loops are common, they are not reported.
    if is_loop(s, &attrs) {
        return Ok(out);
    }
    if attrs.find(bgp_ea(BA_LOCAL_PREF)).is_none() {
        set_int(&mut attrs, BA_LOCAL_PREF, 0, s.conf.default_local_pref);
    }
    out.attrs = Some(attrs);
    Ok(out)
}

/// The same text as in errors of [`aspath::valid`]
const ZERO_AS: &str = "reserved AS number (0)";

fn report(s: &SessionInfo, msg: std::fmt::Arguments) {
    s.report(Level::Remote, msg)
}

fn decode_attr<'a>(
    s: &SessionInfo,
    a: &RawAttr<'a>,
    seen: &mut Seen,
    to: &mut EaList,
    out: &mut Decoded<'a>,
) -> Result<(), Fault> {
    let code = a.code;
    if !seen.insert(code) {
        // RFC 7606 3 (g)
        return Err(match code {
            BA_MP_REACH_NLRI | BA_MP_UNREACH_NLRI => Reset(ERR_MALFORMED),
            _ => Discard(format!("Discarding duplicate attribute (code {code})")),
        });
    }
    let Some(d) = attr_desc(code) else {
        return decode_unknown(a, to);
    };
    // RFC 7606 3 (c)
    if (a.flags ^ d.flags) & OPT_TRANS != 0 {
        let msg = |name| format!("Malformed {name} attribute - conflicting flags ({:02x})", a.flags);
        // RFC 7311 3.2 wants to ignore a wrong AIGP.
        return Err(if code == BA_AIGP { Discard(msg(d.title)) } else { Withdraw(msg(d.name)) });
    }
    decode_known(s, d, a, to, out)
}

fn decode_unknown(a: &RawAttr, to: &mut EaList) -> Result<(), Fault> {
    if a.flags & BAF_OPTIONAL == 0 {
        let msg = format!("Unknown attribute (code {}) - conflicting flags ({:02x})", a.code, a.flags);
        return Err(Withdraw(msg));
    }
    to.set_data(bgp_ea(a.code), a.flags & (OPT_TRANS | BAF_PARTIAL), EaType::Opaque, a.data);
    Ok(())
}

/// RFC 8097 section 2. Never import a neighbor's origin validation
/// decision across the AS boundary, even between route-server clients.
fn without_origin_validation(s: &SessionInfo, data: &[u8]) -> Option<Adata> {
    let keep = |ec: &u64| ec >> 48 != 0x4300;
    if s.is_internal || sets::iter::<u64>(data).all(|ec| keep(&ec)) {
        return None;
    }
    Some(sets::from_iter(sets::iter::<u64>(data).filter(keep)))
}

fn decode_known<'a>(
    s: &SessionInfo,
    d: &AttrDesc,
    a: &RawAttr<'a>,
    to: &mut EaList,
    out: &mut Decoded<'a>,
) -> Result<(), Fault> {
    let RawAttr { mut flags, code, data } = *a;
    let bad_length = || format!("Malformed {} attribute - invalid length ({})", d.title, data.len());
    let bad_value = |v: u8| format!("Malformed {} attribute - invalid value ({v})", d.title);
    let from_ebgp = || format!("Discarding {} attribute received from EBGP neighbor", d.title);
    let from_as4 = || format!("Discarding {} attribute received from AS4-aware neighbor", d.title);
    let withdraw_unless = |ok: bool| if ok { Ok(()) } else { Err(Withdraw(bad_length())) };
    let discard_unless = |ok: bool| if ok { Ok(()) } else { Err(Discard(bad_length())) };
    let is_list_of = |size: usize| !data.is_empty() && data.len().is_multiple_of(size);
    // RFC 7607 2
    let discard_as_zero = |asn: &[u8]| match asn.iter().all(|b| *b == 0) {
        true => Err(Discard(format!("Malformed {} attribute - {ZERO_AS}", d.title))),
        false => Ok(()),
    };

    match code {
        BA_ORIGIN => {
            withdraw_unless(data.len() == 1)?;
            if data[0] > 2 {
                return Err(Withdraw(bad_value(data[0])));
            }
            set_int(to, code, flags, data[0].into());
        }
        BA_AS_PATH => {
            let path = decode_as_path(s, data)
                .map_err(|e| Withdraw(format!("Malformed AS_PATH attribute - {e}")))?;
            set_data(to, code, flags, path);
        }
        BA_NEXT_HOP => {
            withdraw_unless(data.len() == 4)?;
            // It belongs to networks outside of attributes only.
            out.next_hop = data;
        }
        BA_LOCAL_PREF if !s.is_interior && !s.conf.allow_local_pref => return Err(Discard(from_ebgp())),
        BA_ORIGINATOR_ID | BA_CLUSTER_LIST if !s.is_internal => return Err(Discard(from_ebgp())),
        BA_MULTI_EXIT_DISC | BA_LOCAL_PREF | BA_ORIGINATOR_ID | BA_OTC => {
            withdraw_unless(data.len() == 4)?;
            set_int(to, code, flags, get_u32(data));
        }
        BA_ATOMIC_AGGR => {
            discard_unless(data.is_empty())?;
            set_data(to, code, flags, data);
        }
        BA_AGGREGATOR if !s.as4_session => {
            discard_unless(data.len() == 6)?;
            discard_as_zero(&data[..2])?;
            set_data(to, code, flags, [&[0u8, 0], data].concat());
        }
        BA_AGGREGATOR => {
            discard_unless(data.len() == 8)?;
            discard_as_zero(&data[..4])?;
            set_data(to, code, flags, data);
        }
        BA_COMMUNITY | BA_CLUSTER_LIST => {
            withdraw_unless(is_list_of(4))?;
            set_data(to, code, flags, data);
        }
        BA_EXT_COMMUNITY => {
            withdraw_unless(is_list_of(8))?;
            match without_origin_validation(s, data) {
                Some(list) if !list.is_empty() => set_data(to, code, flags, list),
                Some(_) => {}
                None => set_data(to, code, flags, data),
            }
        }
        BA_LARGE_COMMUNITY => {
            withdraw_unless(is_list_of(12))?;
            // RFC 8092 3
            let list = sets::without_repeated::<Lc>(data);
            set_data(to, code, flags, list.unwrap_or_else(|| data.into()));
        }
        BA_AS4_PATH | BA_AS4_AGGREGATOR if s.as4_session => return Err(Discard(from_as4())),
        BA_AS4_AGGREGATOR => {
            discard_unless(data.len() == 8)?;
            discard_as_zero(&data[..4])?;
            set_data(to, code, flags, data);
        }
        BA_AS4_PATH => {
            discard_unless(data.len() >= 6)?;
            aspath::valid(data, 4, s.conf.allow_as_sets, true)
                .map_err(|e| Discard(format!("Malformed AS4_PATH attribute - {e}")))?;
            if aspath::contains_confed(data) {
                // RFC 6793 6
                report(s, format_args!("Discarding AS_CONFED* segment from AS4_PATH attribute"));
                set_data(to, code, flags, aspath::strip_confed(data));
            } else {
                set_data(to, code, flags, data);
            }
        }
        BA_MP_REACH_NLRI => out.mp_reach = Some(decode_mp_reach(data).map_err(|_| Reset(ERR_OPTIONAL_ATTR))?),
        BA_MP_UNREACH_NLRI => {
            let mut r = Reader::new(data);
            let af = r.array().map_err(|_| Reset(ERR_OPTIONAL_ATTR))?;
            out.mp_unreach = Some(MpUnreach { af: Afi::from_bytes3(af), nlri: r.rest() });
        }
        BA_PMSI_TUNNEL => {
            withdraw_unless(data.len() >= 5)?;
            let id_len = data.len() - 5;
            match pmsi_type(data) {
                PMSI_NO_INFO => withdraw_unless(id_len == 0)?,
                PMSI_INGRESS_REPLICATION => withdraw_unless(id_len == 4 || id_len == 16)?,
                _ => flags |= BAF_PARTIAL,
            }
            set_data(to, code, flags, data);
        }
        BA_AIGP => {
            aigp_check(data).map_err(|e| Discard(format!("Malformed AIGP attribute - {e}")))?;
            set_data(to, code, flags, data);
        }
        // It is checked by `finish_attrs`, as errors have other consequences for other families.
        BA_PREFIX_SID => set_data(to, code, flags, data),
        _ => {}
    }
    Ok(())
}

fn decode_mp_reach(data: &[u8]) -> Result<MpReach<'_>, Short> {
    let mut r = Reader::new(data);
    let af = Afi::from_bytes3(r.array()?);
    let len = r.u8()? as usize;
    let next_hop = r.bytes(len)?;
    // Reserved octet
    r.skip(1)?;
    Ok(MpReach { af, next_hop, nlri: r.rest() })
}

/// Check the path and convert it to four-octet AS numbers.
fn decode_as_path(s: &SessionInfo, data: &[u8]) -> Result<Adata, String> {
    let size = if s.as4_session { 4 } else { 2 };
    aspath::valid(data, size, s.conf.allow_as_sets, s.conf.confederation != 0 && s.is_interior)?;
    let path = if s.as4_session { data.into() } else { Adata::from(aspath::from_16(data)) };
    // RFC 5065 5
    if s.is_interior && !s.is_internal && path.first() != Some(&aspath::AS_PATH_CONFED_SEQUENCE) {
        return Err("missing initial AS_CONFED_SEQUENCE".into());
    }
    // RFC 4271 6.3
    if !s.is_internal && s.conf.enforce_first_as && !begins_with(&path, s.remote_as) {
        return Err("First AS differs from neigbor AS".into());
    }
    Ok(path)
}

/// `bgp_as_path_first_as_equal`
fn begins_with(path: &[u8], asn: u32) -> bool {
    matches!(path, [aspath::AS_PATH_SEQUENCE | aspath::AS_PATH_CONFED_SEQUENCE, 1..=u8::MAX, a, b, c, d, ..]
        if u32::from_be_bytes([*a, *b, *c, *d]) == asn)
}

/// Reconstruct AS_PATH and AGGREGATOR received from a neighbor without support of
/// four-octet AS numbers, RFC 6793 4.2.3 (`bgp_process_as4_attrs`).
fn merge_as4_attrs(attrs: &mut EaList) {
    let path4 = attrs.remove(bgp_ea(BA_AS4_PATH));
    let aggr4 = attrs.remove(bgp_ea(BA_AS4_AGGREGATOR));
    let get = |attrs: &EaList, code| attrs.find(bgp_ea(code)).cloned();
    if let (Some(a2), Some(a4)) = (get(attrs, BA_AGGREGATOR), aggr4) {
        // Routes were aggregated by an old router, so both AS4 attributes are
        // invalid.
        if get_u32(a2.val.data()) != aspath::AS_TRANS {
            return;
        }
        attrs.set(Eattr { val: a4.val, ..a2 });
    }
    if let (Some(p2), Some(p4)) = (get(attrs, BA_AS_PATH), path4) {
        let (old, new) = (p2.val.data(), p4.val.data());
        if let Some(count) = aspath::len(old).checked_sub(aspath::len(new)) {
            let path = aspath::merge(&aspath::cut(old, count), new);
            attrs.set(Eattr { val: EaVal::from(path), ..p2 });
        }
    }
}

/// Has the route been here already?
fn is_loop(s: &SessionInfo, attrs: &EaList) -> bool {
    let path = attrs.get_data(EA_AS_PATH).map_or(&[][..], |p| p);
    // All occurrences are allowed when the number is not limited.
    let is_in_path = |asn| {
        let limit = s.conf.allow_local_as.checked_add(1);
        limit.is_some_and(|n| aspath::contains(path, asn, n))
    };
    is_in_path(s.local_as)
        // Confederation, RFC 5065 4
        || s.public_as != s.local_as && is_in_path(s.public_as)
        // Reflection, RFC 4456 8
        || s.is_internal && attrs.find(bgp_ea(BA_ORIGINATOR_ID)).is_some_and(|a| a.val.int() == s.local_id)
        || is_in_cluster(&s.clusters, attrs)
}

/// Is one of the clusters in the attribute CLUSTER_LIST?
pub fn is_in_cluster(clusters: &[u32], attrs: &EaList) -> bool {
    let list = attrs.get_data(bgp_ea(BA_CLUSTER_LIST));
    list.is_some_and(|l| clusters.iter().any(|id| sets::contains(l, *id)))
}

/// Family of networks in the first multiprotocol attribute of a list.
pub fn find_mp_family(data: &[u8]) -> Option<Afi> {
    let mut r = Reader::new(data);
    loop {
        let a = read_attr(&mut r).ok()?;
        if matches!(a.code, BA_MP_REACH_NLRI | BA_MP_UNREACH_NLRI) {
            return a.data.first_chunk().map(|b| Afi::from_bytes3(*b));
        }
    }
}

// Encoding

/// Append a header and a value.
fn write_attr(out: &mut Vec<u8>, code: u8, flags: u8, data: &[u8]) {
    match u8::try_from(data.len()) {
        Ok(len) => out.put(&[flags & !BAF_EXT_LEN, code, len]),
        Err(_) => {
            out.put(&[flags | BAF_EXT_LEN, code]);
            // Longer ones are refused by the limit of the whole list.
            out.p16(data.len().min(0xffff) as u16);
        }
    }
    out.put(data);
}

/// Append attributes in the form of messages (`bgp_encode_attrs`). Attributes of
/// other classes and labels are left out, they belong to networks. So does the next
/// hop, unless it is written as an attribute; that is possible for IPv4 only.
pub fn encode_attrs(out: &mut Vec<u8>, attrs: &EaList, as4: bool, with_next_hop: bool) {
    for a in attrs.range(bgp_ea(0), 0x100) {
        let (code, data) = (ea_id(a.id), a.val.data());
        match (code, a.val.get()) {
            (BA_NEXT_HOP, _) => match NextHop::from_attr(data) {
                nh if with_next_hop && nh.global.is_ip4() && nh.link.is_zero() => {
                    write_attr(out, code, a.flags, &nh.global.to_ip4().octets());
                }
                _ => {}
            },
            (BA_AS_PATH, _) if !as4 => write_attr(out, code, a.flags, &aspath::to_16(data)),
            (BA_AGGREGATOR, _) if !as4 && data.len() == 8 => {
                write_attr(out, code, a.flags, &aggregator_to_16(data));
            }
            (BA_ORIGIN, Number(v)) => write_attr(out, code, a.flags, &[v as u8]),
            (_, Number(v)) => write_attr(out, code, a.flags, &v.to_be_bytes()),
            _ => write_attr(out, code, a.flags, data),
        }
    }
}

/// Append an attribute whose length is not known in advance.
pub fn write_long_attr(out: &mut Vec<u8>, code: u8, flags: u8, value: impl FnOnce(&mut Vec<u8>)) {
    out.put(&[flags | BAF_EXT_LEN, code, 0, 0]);
    let start = out.len();
    value(out);
    let len = (out.len() - start) as u16;
    put_u16(&mut out[start - 2..], len);
}

fn aggregator_to_16(data: &[u8]) -> [u8; 6] {
    let asn = u16::try_from(get_u32(data)).unwrap_or(aspath::AS_TRANS as u16);
    let [a, b] = asn.to_be_bytes();
    [a, b, data[4], data[5], data[6], data[7]]
}

/// Add attributes for a neighbor without support of four-octet AS numbers,
/// RFC 6793 4.2.2.
pub fn split_as4_attrs(attrs: &mut EaList) {
    if let Some(path) = attrs.get_data(EA_AS_PATH).filter(|p| aspath::contains_as4(p)).cloned() {
        set_data(attrs, BA_AS_PATH, 0, aspath::to_old(&path));
        set_data(attrs, BA_AS4_PATH, 0, aspath::strip_confed(&path));
    }
    let aggregator = attrs.get_data(bgp_ea(BA_AGGREGATOR)).filter(|d| d.len() == 8 && get_u16(d) != 0);
    if let Some(a) = aggregator.cloned() {
        let mut old = a.to_vec();
        old[..4].copy_from_slice(&aspath::AS_TRANS.to_be_bytes());
        set_data(attrs, BA_AGGREGATOR, 0, old);
        set_data(attrs, BA_AS4_AGGREGATOR, 0, a);
    }
}

// Export

/// Restrict the list to attributes which are sent to the neighbor, and make them
/// valid and normalized (`bgp_export_attrs`). An error means that the route cannot
/// be announced.
///
/// `from` identifies a direct session. A route can still have `learned` BGP
/// attributes after VPN conversion or aggregation without such a session.
pub fn normalize_exported(
    s: &SessionInfo,
    attrs: &mut EaList,
    aigp: bool,
    from: Option<&SessionInfo>,
    learned: bool,
) -> Result<(), String> {
    // We originate a new aggregate, but forward a VPN-converted route.
    let forwarded = learned && (from.is_some() || attrs.find(EA_AGG_INPUTS).is_none());
    // Between clients of a route server, attributes are not removed when they are not
    // transitive, RFC 7947 2.2.
    let is_transparent = s.transparent_to(from);
    let mut result = Ok(());
    // Some attributes of other classes are a part of networks.
    let is_foreign = |a: &Eattr| matches!(a.id, EA_EVPN_ESI | EA_EVPN_GATEWAY | EA_LABEL_STACK);
    let mut has_undefined = false;
    for a in attrs.iter_mut() {
        if a.undef || is_foreign(a) {
            has_undefined |= a.undef;
            continue;
        }
        match attr_desc(ea_id(a.id)) {
            _ if a.id >> 8 != bgp_ea(0) >> 8 => a.undef = true,
            Some(d) => {
                a.flags = a.flags & BAF_PARTIAL | d.flags;
                // An optional transitive attribute was attached to a route which is
                // not local.
                if forwarded && a.originated && d.flags & OPT_TRANS == OPT_TRANS {
                    a.flags |= BAF_PARTIAL;
                }
                match normalize_known(s, d, a, aigp, is_transparent) {
                    Ok(keep) => a.undef = !keep,
                    Err(e) => result = Err(e),
                }
            }
            // Unknown attributes are passed when they are transitive. We are the ones
            // who understand those defined in our configuration.
            None => {
                let is_transitive = a.flags & BAF_TRANSITIVE != 0;
                a.undef = !(is_transitive || is_transparent);
                if learned && is_transitive {
                    a.flags |= BAF_PARTIAL;
                }
            }
        }
        a.fresh = false;
        a.originated = false;
        has_undefined |= a.undef;
    }
    if has_undefined {
        attrs.retain(|a| !a.undef);
    }
    result
}

/// Check labels which are written into NLRI (`bgp_export_mpls_label_stack`).
pub fn check_labels(af: &AfDesc, n: &NetAddr, attrs: &EaList) -> Result<(), String> {
    let Some(data) = attrs.get_data(EA_LABEL_STACK) else { return Ok(()) };
    if !af.mpls {
        return Err("Unexpected MPLS stack".into());
    }
    let labels = label_stack(data);
    if labels.is_empty() {
        return Err("Malformed MPLS stack - empty".into());
    }
    // Labels are a part of the prefix, whose length has 8 bits. For EVPN they are
    // whole fields of 24 bits.
    let is_evpn = af.afi == Afi::EVPN;
    let rd_bits = if n.net_type().is_vpn() { 64 } else { 0 };
    if !is_evpn && 24 * labels.len() + rd_bits + n.pxlen() as usize > 255 {
        return Err(format!("Malformed MPLS stack - too many labels ({})", labels.len()));
    }
    let max = if is_evpn { 0xff_ffff } else { 0xf_ffff };
    match labels.iter().find(|&&l| l > max) {
        Some(l) => Err(format!("Malformed MPLS stack - invalid label ({l})")),
        None => Ok(()),
    }
}

/// Tells whether the attribute is to be sent.
fn normalize_known(
    s: &SessionInfo,
    d: &AttrDesc,
    a: &mut Eattr,
    aigp: bool,
    is_transparent: bool,
) -> Result<bool, String> {
    let sorted = match (d.code, a.val.get()) {
        (BA_ORIGIN, Number(v)) if v > 2 => {
            return Err(format!("Malformed ORIGIN attribute - invalid value ({v})"));
        }
        // Filters can set AS 0, but it must not be sent, RFC 7607 2.
        (BA_AS_PATH, Bytes(v)) if aspath::asns(v).any(|asn| asn == 0) => {
            return Err(format!("Malformed AS_PATH attribute - {ZERO_AS}"));
        }
        (BA_AGGREGATOR, Bytes(v)) if v.starts_with(&[0; 4]) => {
            s.report(Level::Warn, format_args!("Discarding AGGREGATOR attribute with {ZERO_AS}"));
            return Ok(false);
        }
        (BA_LOCAL_PREF, _) => return Ok(s.is_interior || s.conf.allow_local_pref),
        (BA_ORIGINATOR_ID, _) => return Ok(s.is_internal),
        (BA_CLUSTER_LIST, _) => return Ok(s.is_internal && !a.val.data().is_empty()),
        (BA_AIGP, _) => return Ok(aigp),
        (BA_COMMUNITY, Bytes(v)) => sets::sorted::<u32>(v),
        (BA_EXT_COMMUNITY, Bytes(v)) if !s.is_internal => {
            if s.is_interior || is_transparent {
                sets::sorted::<u64>(without_origin_validation(s, v).as_ref().unwrap_or(v))
            } else {
                sets::sorted::<u64>(&sets::ec_del_nontrans(v))
            }
        }
        (BA_EXT_COMMUNITY, Bytes(v)) => sets::sorted::<u64>(v),
        (BA_LARGE_COMMUNITY, Bytes(v)) => {
            // Items may be repeated by own routes and filters, RFC 8092 3.
            let list = sets::sorted::<Lc>(v);
            sets::without_repeated::<Lc>(&list).unwrap_or(list)
        }
        _ => return Ok(true),
    };
    let keep = !sorted.is_empty();
    a.val = EaVal::from(sorted);
    Ok(keep)
}

// PMSI tunnel, RFC 6514

pub const PMSI_NO_INFO: u8 = 0;
pub const PMSI_INGRESS_REPLICATION: u8 = 6;

/// Value of the attribute for ingress replication
/// (`bgp_pmsi_new_ingress_replication`).
pub fn pmsi_ingress_replication(addr: IpAddr, label: u32) -> Adata {
    let mut v = vec![0, PMSI_INGRESS_REPLICATION];
    v.p24(label);
    if addr.is_ip4() {
        v.p_ip4(addr.to_ip4())
    } else {
        v.p_ip6(addr.to_ip6())
    }
    v.into()
}
/// Type of a tunnel, [`PMSI_NO_INFO`] for a value which is too short.
pub fn pmsi_type(data: &[u8]) -> u8 {
    data.get(1).copied().unwrap_or(PMSI_NO_INFO)
}
/// Field with a label. It is a plain 24-bit value, a VNI with VXLAN.
pub fn pmsi_label(data: &[u8]) -> u32 {
    data.get(2..5).map_or(0, get_u24)
}
/// Remote end of ingress replication, zero if there is none.
pub fn pmsi_endpoint(data: &[u8]) -> IpAddr {
    let id = data.get(5..).unwrap_or(&[]);
    let ip4 = <[u8; 4]>::try_from(id).map(|b| IpAddr::from_ip4(Ip4::from_bytes(b)));
    ip4.or_else(|_| <[u8; 16]>::try_from(id).map(IpAddr::from_octets)).unwrap_or(IpAddr::NONE)
}

// Accumulated IGP metric, RFC 7311

const AIGP_TLV_METRIC: u8 = 1;
/// The worst metric.
pub const AIGP_MAX: u64 = u64::MAX;

/// Description of an error in TLVs and the reported length.
type TlvError = (&'static str, usize);

/// Split off the first TLV.
fn aigp_next_tlv(data: &[u8]) -> Result<(&[u8], &[u8]), TlvError> {
    let framing = |n| ("TLV framing error", n);
    if data.len() < 3 {
        return Err(framing(data.len()));
    }
    let len = get_u16(&data[1..]) as usize;
    let tlv = data.split_at_checked(len).ok_or(framing(len))?;
    match data[0] {
        _ if len < 3 => Err(("Bad TLV length", len)),
        AIGP_TLV_METRIC if len != 11 => Err(("Bad AIGP TLV length", len)),
        _ => Ok(tlv),
    }
}
/// TLVs up to the first malformed one.
fn aigp_tlvs(mut data: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (tlv, rest) = aigp_next_tlv(data).ok()?;
        data = rest;
        Some(tlv)
    })
}
fn aigp_check(data: &[u8]) -> Result<(), String> {
    let mut rest = data;
    while !rest.is_empty() {
        let pos = data.len() - rest.len();
        (_, rest) = aigp_next_tlv(rest).map_err(|(what, len)| format!("{what} ({len}) at {pos}"))?;
    }
    Ok(())
}

/// Metric in the attribute (`bgp_aigp_get_metric`).
pub fn aigp_metric(data: &[u8]) -> Option<u64> {
    aigp_tlvs(data).find(|t| t[0] == AIGP_TLV_METRIC).map(|t| get_u64(&t[3..]))
}
/// The attribute with another metric; other TLVs are kept
/// (`bgp_aigp_set_metric`).
pub fn aigp_set_metric(data: &[u8], metric: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 11);
    let mut new = Some(metric);
    let put_new = |out: &mut Vec<u8>, new: &mut Option<u64>| {
        if let Some(m) = new.take() {
            out.put(&[AIGP_TLV_METRIC, 0, 11]);
            out.p64(m);
        }
    };
    let mut is_replaced = false;
    for t in aigp_tlvs(data) {
        // TLVs are sorted by type.
        if t[0] >= AIGP_TLV_METRIC {
            put_new(&mut out, &mut new);
        }
        if t[0] == AIGP_TLV_METRIC && !is_replaced {
            is_replaced = true;
        } else {
            out.put(t);
        }
    }
    put_new(&mut out, &mut new);
    out
}

/// Metric from the attribute and the cost of the way to the next hop
/// (`bgp_total_aigp_metric_`), `None` for a route without the attribute.
pub fn total_aigp(a: &Rta) -> Option<u64> {
    let aigp = aigp_metric(a.eattrs.get_data(EA_AIGP)?)?;
    let step = match a.igp_metric {
        _ if a.resolution_failed => AIGP_MAX,
        IGP_METRIC_UNKNOWN.. => AIGP_MAX,
        // Every step costs something.
        m => m.max(1).into(),
    };
    Some(aigp.saturating_add(step))
}

// Text

/// Text of an attribute for `show route all` (`bgp_get_attr`).
pub fn attr_text(_: &Core, a: &Eattr) -> AttrText {
    let code = ea_id(a.id);
    let Some(d) = attr_desc(code) else {
        let transitive = if a.flags & BAF_TRANSITIVE != 0 { " [t]" } else { "" };
        return AttrText::Name(format!("{code:02x}{transitive}").into());
    };
    let data = a.val.data();
    let text = match code {
        BA_ORIGIN => ["IGP", "EGP", "Incomplete"].get(a.val.int() as usize).copied().unwrap_or("?").into(),
        BA_NEXT_HOP => match NextHop::from_attr(data) {
            nh if nh.link.is_zero() => nh.global.to_string(),
            nh => format!("{} {}", nh.global, nh.link),
        },
        BA_AGGREGATOR if data.len() == 8 => aggregator_text(data),
        BA_CLUSTER_LIST => sets::format::<u32>(data, |id| RouterId(id).to_string()),
        BA_PMSI_TUNNEL => pmsi_text(data),
        BA_AIGP => aigp_metric(data).map_or("?".into(), |m| m.to_string()),
        BA_PREFIX_SID => prefix_sid::text(data),
        _ => return AttrText::Name(d.name.into()),
    };
    AttrText::Full(format!("{}: {text}", d.name))
}

/// Text of the attribute AGGREGATOR.
pub fn aggregator_text(data: &[u8]) -> String {
    format!("{} AS{}", RouterId(get_u32(&data[4..])), get_u32(data))
}

fn pmsi_text(data: &[u8]) -> String {
    let mut out = match pmsi_type(data) {
        PMSI_NO_INFO => "no-info".into(),
        PMSI_INGRESS_REPLICATION => format!("ingress-replication {}", pmsi_endpoint(data)),
        ty => format!("type {ty}"),
    };
    if pmsi_label(data) != 0 {
        let _ = write!(out, " mpls {}", pmsi_label(data));
    }
    if !matches!(pmsi_type(data), PMSI_NO_INFO | PMSI_INGRESS_REPLICATION) {
        let _ = write!(out, " {}", Hex(data.get(5..).unwrap_or(&[])));
    }
    out
}

/// Labels from the attribute [`EA_LABEL_STACK`].
pub fn label_stack(data: &[u8]) -> Vec<u32> {
    data.as_chunks::<4>().0.iter().map(|b| u32::from_be_bytes(*b)).collect()
}
/// Set the attribute [`EA_LABEL_STACK`].
pub fn set_label_stack(to: &mut EaList, labels: &[u32]) {
    let data: Vec<u8> = labels.iter().flat_map(|l| l.to_be_bytes()).collect();
    to.set_data(EA_LABEL_STACK, 0, EaType::IntSet, &data)
}

/// Only the confederation segments identify member AS numbers. An OTC
/// matching an unrelated AS in the public path is still valid.
fn record_members(s: &SessionInfo, attrs: &mut EaList) {
    let confed = s.conf.confederation;
    if confed == 0 || !s.is_interior {
        return;
    }
    let path = attrs.get_data(EA_AS_PATH).map_or(&[][..], |p| p);
    let members = || {
        let segments = aspath::segments(path).filter(|(kind, _)| {
            matches!(*kind, aspath::AS_PATH_CONFED_SEQUENCE | aspath::AS_PATH_CONFED_SET)
        });
        [s.local_as, s.remote_as].into_iter().chain(segments.flat_map(|(_, ns)| ns))
    };
    let pair = |n| u64::from(confed) << 32 | u64::from(n);
    let data = if let Some(otc) = attrs.bgp_otc() {
        if otc == confed {
            return;
        }
        if members().any(|n| n == otc) {
            attrs.record_confed_otc(confed);
            return;
        }
        // A different session may identify this number later. Keep the
        // source confederation across a merge or VPN conversion.
        sets::from_iter([pair(s.local_as)])
    } else {
        // Policy may first remove the path and then add an OTC.
        sets::from_iter(members().map(pair))
    };
    attrs.set(Eattr::new(EA_OTC_MEMBERS, 0, EaType::Opaque, data.into()));
}

/// Checks done when the family of networks and the next hop are known
/// (`bgp_finish_attrs`). An error means that routes are withdrawn.
pub fn finish_attrs(
    s: &SessionInfo,
    af: Afi,
    conf: &BgpChannelConfig,
    attrs: &mut EaList,
) -> Result<(), String> {
    if !conf.aigp && attrs.remove(EA_AIGP).is_some() {
        report(s, format_args!("Discarding AIGP attribute received on non-AIGP session"));
    }
    prefix_sid::finish_received(s, af, conf.prefix_sid, attrs)?;
    if !af.is_role_applicable() {
        return Ok(());
    }
    // Route leaks, RFC 9234 5
    let otc = attrs.bgp_otc();
    match (s.conf.local_role, otc) {
        (Some(Role::Provider | Role::RsServer), Some(_)) => {
            return Err("Route leak detected - OTC attribute from downstream".into());
        }
        (Some(Role::Peer), Some(asn)) if asn != s.remote_as => {
            return Err(format!("Route leak detected - OTC attribute with mismatched ASN ({asn})"));
        }
        (Some(Role::Customer | Role::Peer | Role::RsClient), None) => {
            set_int(attrs, BA_OTC, 0, s.remote_as);
        }
        _ => {}
    }
    record_members(s, attrs);
    Ok(())
}
