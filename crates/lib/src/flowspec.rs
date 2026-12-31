//! Flow specification networks, RFC 8955 and RFC 8956 (`lib/flowspec.[ch]`).
//!
//! A rule is a sequence of components in ascending order of their types. A
//! component is either a prefix, or a list of operators with values, where the
//! operators are joined by logical AND (binding tighter) or OR.

use crate::ip::{Ip4, Ip6, IpAddr};
use crate::net::NetAddr;
use std::collections::BTreeMap;
use std::fmt;

/// Longest rule which the length field can describe.
pub const FLOW_MAX_LENGTH: usize = 0xfff;

/// Numeric comparisons, the low three bits of an operator (`FLOW_OP_*`).
pub const FLOW_OP_FALSE: u8 = 0;
pub const FLOW_OP_EQ: u8 = 1;
pub const FLOW_OP_GT: u8 = 2;
pub const FLOW_OP_GEQ: u8 = 3;
pub const FLOW_OP_LT: u8 = 4;
pub const FLOW_OP_LEQ: u8 = 5;
pub const FLOW_OP_NEQ: u8 = 6;
pub const FLOW_OP_TRUE: u8 = 7;
/// Join with the previous operator.
pub const FLOW_OP_OR: u8 = 0;
pub const FLOW_OP_AND: u8 = 0x40;
/// Bits of a bitmask operator.
const FLOW_BIT_MATCH: u8 = 0x01;
/// Negation of a bitmask condition.
pub const FLOW_BIT_NOT: u8 = 0x02;
/// Last operator of a component.
const FLOW_OP_END: u8 = 0x80;

/// A flowspec NLRI together with its destination prefix.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FlowSpec {
    /// Destination prefix regardless of its offset, or the zero address of the
    /// family when there is no such component. Use [`FlowSpec::dst_net`] to
    /// look up the destination.
    pub prefix: IpAddr,
    pub pxlen: u8,
    ipv6: bool,
    /// Wire form including the NLRI length field.
    data: Box<[u8]>,
}

/// Component types.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
#[repr(u8)]
pub enum FlowType {
    DstPrefix = 1,
    SrcPrefix = 2,
    /// `proto` for IPv4, `next header` for IPv6.
    IpProtocol = 3,
    Port = 4,
    DstPort = 5,
    SrcPort = 6,
    IcmpType = 7,
    IcmpCode = 8,
    TcpFlags = 9,
    PacketLength = 10,
    Dscp = 11,
    Fragment = 12,
    Label = 13,
}

impl FlowType {
    const ALL: [FlowType; 13] = [
        FlowType::DstPrefix,
        FlowType::SrcPrefix,
        FlowType::IpProtocol,
        FlowType::Port,
        FlowType::DstPort,
        FlowType::SrcPort,
        FlowType::IcmpType,
        FlowType::IcmpCode,
        FlowType::TcpFlags,
        FlowType::PacketLength,
        FlowType::Dscp,
        FlowType::Fragment,
        FlowType::Label,
    ];

    pub fn from_u8(v: u8) -> Option<FlowType> {
        FlowType::ALL.get((v as usize).checked_sub(1)?).copied()
    }
    /// Keyword of the configuration (`flow_type_str`).
    pub fn name(self, ipv6: bool) -> &'static str {
        match self {
            FlowType::DstPrefix => "dst",
            FlowType::SrcPrefix => "src",
            FlowType::IpProtocol if ipv6 => "next header",
            FlowType::IpProtocol => "proto",
            FlowType::Port => "port",
            FlowType::DstPort => "dport",
            FlowType::SrcPort => "sport",
            FlowType::IcmpType => "icmp type",
            FlowType::IcmpCode => "icmp code",
            FlowType::TcpFlags => "tcp flags",
            FlowType::PacketLength => "length",
            FlowType::Dscp => "dscp",
            FlowType::Fragment => "fragment",
            FlowType::Label => "label",
        }
    }
    pub fn is_prefix(self) -> bool {
        matches!(self, FlowType::DstPrefix | FlowType::SrcPrefix)
    }
    pub fn is_bitmask(self) -> bool {
        matches!(self, FlowType::TcpFlags | FlowType::Fragment)
    }
    /// Longest value field allowed by RFC 8955, in octets.
    fn max_value_length(self) -> usize {
        match self {
            FlowType::TcpFlags => 2,
            FlowType::Dscp | FlowType::Fragment => 1,
            _ => 8,
        }
    }
    /// Highest meaningful number.
    fn max_value(self) -> u32 {
        match self {
            FlowType::IpProtocol | FlowType::IcmpType | FlowType::IcmpCode => 0xff,
            FlowType::Port | FlowType::DstPort | FlowType::SrcPort | FlowType::PacketLength => 0xffff,
            FlowType::Dscp => 0x3f,
            FlowType::Label => 0xf_ffff,
            FlowType::DstPrefix | FlowType::SrcPrefix | FlowType::TcpFlags | FlowType::Fragment => !0,
        }
    }
}

/// Result of validation (`enum flow_validated_state`); `Ok` is `FLOW_ST_VALID`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FlowError {
    UnknownComponent,
    NotComplete,
    ExceedMaxPrefixLength,
    ExceedMaxPrefixOffset,
    ExceedMaxValueLength,
    BadTypeOrder,
    NonzeroPadding,
    FirstAndBitSet,
    ZeroBitSet,
    InvalidTcpFlags,
    InvalidFragment,
    /// The rule does not fit into the length field.
    ExceedMaxLength,
}

impl FlowError {
    /// Text of `flow_validated_state_str`.
    pub fn text(self) -> &'static str {
        match self {
            FlowError::UnknownComponent => "Unknown component",
            FlowError::NotComplete => "Not complete",
            FlowError::ExceedMaxPrefixLength => "Exceed maximal prefix length",
            FlowError::ExceedMaxPrefixOffset => "Exceed maximal prefix offset",
            FlowError::ExceedMaxValueLength => "Exceed maximal value length",
            FlowError::BadTypeOrder => "Bad component order",
            FlowError::NonzeroPadding => "Nonzero prefix padding",
            FlowError::FirstAndBitSet => "The first AND-bit is set",
            FlowError::ZeroBitSet => "Zero-bit is set",
            FlowError::InvalidTcpFlags => "Invalid TCP flags bitmask operand",
            FlowError::InvalidFragment => "Invalid fragment bitmask operand",
            FlowError::ExceedMaxLength => "Exceed maximal length",
        }
    }
}

impl fmt::Display for FlowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.text())
    }
}

/// One operator of a component with its value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FlowOp {
    bits: u8,
    pub value: u64,
}

impl FlowOp {
    /// Joined with the previous operator by AND.
    pub fn is_and(self) -> bool {
        self.bits & FLOW_OP_AND != 0
    }
    /// Comparison of a numeric operator (`FLOW_OP_EQ` and others).
    pub fn num_op(self) -> u8 {
        self.bits & 0x07
    }
    fn is_not(self) -> bool {
        self.bits & FLOW_BIT_NOT != 0
    }
    fn is_match(self) -> bool {
        self.bits & FLOW_BIT_MATCH != 0
    }
    fn value_length(bits: u8) -> usize {
        1 << (bits >> 4 & 3)
    }
}

/// Operators of a raw valid component, which starts with its type.
fn ops(part: &[u8]) -> impl Iterator<Item = FlowOp> + '_ {
    let mut rest = part.get(1..).unwrap_or_default();
    std::iter::from_fn(move || {
        let (&bits, tail) = rest.split_first()?;
        let (value, tail) = tail.split_at_checked(FlowOp::value_length(bits))?;
        rest = tail;
        Some(FlowOp { bits, value: value.iter().fold(0, |a, b| a << 8 | *b as u64) })
    })
}

/// Checks of the encoding shared by [`validate`] and [`FlowSpec::decode`].
struct Checker {
    ipv6: bool,
    /// Report bits which must be zero instead of clearing them.
    strict: bool,
}

impl Checker {
    /// Clear bits which must be zero on encoding and ignored on decoding.
    fn clear(&self, byte: &mut u8, bits: u8, err: FlowError) -> Result<(), FlowError> {
        if self.strict && *byte & bits != 0 {
            return Err(err);
        }
        *byte &= !bits;
        Ok(())
    }

    fn check(&self, components: &mut [u8]) -> Result<(), FlowError> {
        let mut last_type = 0;
        let mut rest = components;
        while let Some((ty, body)) = std::mem::take(&mut rest).split_first_mut() {
            if *ty <= last_type {
                return Err(FlowError::BadTypeOrder);
            }
            last_type = *ty;
            let used = match FlowType::from_u8(*ty) {
                None => return Err(FlowError::UnknownComponent),
                Some(FlowType::Label) if !self.ipv6 => return Err(FlowError::UnknownComponent),
                Some(t) if t.is_prefix() => self.check_prefix(body)?,
                Some(t) => self.check_ops(t, body)?,
            };
            rest = &mut body[used..];
        }
        Ok(())
    }

    /// Returns the length of the component without its type.
    fn check_prefix(&self, body: &mut [u8]) -> Result<usize, FlowError> {
        let header = if self.ipv6 { 2 } else { 1 };
        if body.len() < header {
            return Err(FlowError::NotComplete);
        }
        let (pxlen, offset) = (body[0], if self.ipv6 { body[1] } else { 0 });
        if pxlen > if self.ipv6 { 128 } else { 32 } {
            return Err(FlowError::ExceedMaxPrefixLength);
        }
        // RFC 8956 3.1: the offset must be lower than the length, unless both
        // are zero.
        if offset >= pxlen && offset != 0 {
            return Err(FlowError::ExceedMaxPrefixOffset);
        }
        let bits = (pxlen - offset) as usize;
        let end = header + bits.div_ceil(8);
        if body.len() < end {
            return Err(FlowError::NotComplete);
        }
        if !bits.is_multiple_of(8) {
            self.clear(&mut body[end - 1], 0xff >> (bits % 8), FlowError::NonzeroPadding)?;
        }
        Ok(end)
    }

    fn check_ops(&self, t: FlowType, body: &mut [u8]) -> Result<usize, FlowError> {
        let mut pos = 0;
        loop {
            let len = FlowOp::value_length(*body.get(pos).ok_or(FlowError::NotComplete)?);
            if len > t.max_value_length() {
                return Err(FlowError::ExceedMaxValueLength);
            }
            let (op, value) = body
                .get_mut(pos..=pos + len)
                .and_then(<[u8]>::split_first_mut)
                .ok_or(FlowError::NotComplete)?;
            if pos == 0 {
                self.clear(op, FLOW_OP_AND, FlowError::FirstAndBitSet)?;
            }
            self.clear(op, if t.is_bitmask() { 0x0c } else { 0x08 }, FlowError::ZeroBitSet)?;
            match t {
                FlowType::TcpFlags if len == 2 => {
                    self.clear(&mut value[0], 0xf0, FlowError::InvalidTcpFlags)?
                }
                FlowType::Fragment => {
                    let zero = if self.ipv6 { 0xf1 } else { 0xf0 };
                    self.clear(&mut value[0], zero, FlowError::InvalidFragment)?
                }
                _ => {}
            }
            pos += 1 + len;
            if *op & FLOW_OP_END != 0 {
                return Ok(pos);
            }
        }
    }
}

/// Check that components (without the length field) are valid and normalized
/// (`flow4_validate`, `flow6_validate`).
pub fn validate(ipv6: bool, components: &[u8]) -> Result<(), FlowError> {
    Checker { ipv6, strict: true }.check(&mut components.to_vec())
}

/// Length field of an NLRI (`flow_write_length`).
fn encode_length(len: usize) -> Vec<u8> {
    match len {
        0..0xf0 => vec![len as u8],
        _ => (len as u16 | 0xf000).to_be_bytes().to_vec(),
    }
}

impl FlowSpec {
    /// Decode a received NLRI without its length field. Bits which must be
    /// ignored are cleared, so equal rules have equal forms (`flow4_decode`,
    /// `flow6_decode`).
    pub fn decode(ipv6: bool, components: &[u8]) -> Result<FlowSpec, FlowError> {
        if components.len() > FLOW_MAX_LENGTH {
            return Err(FlowError::ExceedMaxLength);
        }
        let mut normalized = components.to_vec();
        Checker { ipv6, strict: false }.check(&mut normalized)?;
        let mut data = encode_length(normalized.len());
        data.append(&mut normalized);

        let zero = if ipv6 { IpAddr::NONE } else { IpAddr::NONE4 };
        let mut flow = FlowSpec { prefix: zero, pxlen: 0, ipv6, data: data.into() };
        if let Some(p) = flow.prefix_part(FlowType::DstPrefix) {
            (flow.prefix, flow.pxlen) = (p.prefix, p.pxlen);
        }
        Ok(flow)
    }
    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }
    /// Whole NLRI including the length field.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    /// Components without the length field.
    pub fn components(&self) -> &[u8] {
        let header = if self.data[0] >= 0xf0 { 2 } else { 1 };
        &self.data[header..]
    }
    /// All components in the order of types. Each slice starts with the type
    /// octet.
    pub fn parts(&self) -> impl Iterator<Item = (FlowType, &[u8])> {
        let mut rest = self.components();
        std::iter::from_fn(move || {
            let ty = FlowType::from_u8(*rest.first()?)?;
            let (part, tail) = rest.split_at_checked(part_length(ty, self.ipv6, rest))?;
            rest = tail;
            Some((ty, part))
        })
    }
    /// Raw component of the given type, starting with the type octet
    /// (`flow4_get_part`).
    pub fn part(&self, t: FlowType) -> Option<&[u8]> {
        self.parts().find(|(ty, _)| *ty == t).map(|(_, p)| p)
    }
    /// Destination prefix as an IP network, `None` when the component is absent
    /// or has a nonzero offset (RFC 8955 section 6 a, RFC 8956 section 5).
    pub fn dst_net(&self) -> Option<NetAddr> {
        self.prefix_part(FlowType::DstPrefix).filter(|p| p.offset == 0).map(PrefixPart::net)
    }
    /// Source prefix component for the `.src` filter operator. Like
    /// [`FlowSpec::prefix`] it does not regard the offset.
    pub fn src_net(&self) -> Option<NetAddr> {
        self.prefix_part(FlowType::SrcPrefix).map(PrefixPart::net)
    }
    fn prefix_part(&self, t: FlowType) -> Option<PrefixPart> {
        self.part(t).map(|p| PrefixPart::read(self.ipv6, p))
    }
    /// Sorted disjoint intervals of values which are matched by a numeric
    /// component (`flow_explicate_part`).
    pub fn explicate(&self, t: FlowType) -> Option<Vec<(u64, u64)>> {
        self.part(t).filter(|_| !t.is_prefix() && !t.is_bitmask()).map(|p| explicate(ops(p)))
    }
}

/// Length of the first component of valid data, including its type.
fn part_length(t: FlowType, ipv6: bool, data: &[u8]) -> usize {
    let octet = |i: usize| data.get(i).copied().unwrap_or(0);
    if t.is_prefix() {
        let (header, offset) = if ipv6 { (3, octet(2)) } else { (2, 0) };
        return header + octet(1).saturating_sub(offset).div_ceil(8) as usize;
    }
    let mut pos = 1;
    loop {
        let op = octet(pos);
        pos += 1 + FlowOp::value_length(op);
        if op & FLOW_OP_END != 0 || pos >= data.len() {
            return pos;
        }
    }
}

struct PrefixPart {
    prefix: IpAddr,
    pxlen: u8,
    offset: u8,
    ipv6: bool,
}

impl PrefixPart {
    /// Read a valid component (`flow_read_ip4_part`, `flow_read_ip6_part`).
    fn read(ipv6: bool, part: &[u8]) -> PrefixPart {
        let (header, offset) = if ipv6 { (3, part[2]) } else { (2, 0) };
        let mut octets = [0; 16];
        octets[..part.len() - header].copy_from_slice(&part[header..]);
        let prefix = if ipv6 {
            Ip6::from_bytes(octets).shift_right(offset).into()
        } else {
            Ip4::from_bytes([octets[0], octets[1], octets[2], octets[3]]).into()
        };
        PrefixPart { prefix, pxlen: part[1], offset, ipv6 }
    }
    fn net(self) -> NetAddr {
        if self.ipv6 {
            NetAddr::ip6(self.prefix.to_ip6(), self.pxlen)
        } else {
            NetAddr::ip4(self.prefix.to_ip4(), self.pxlen)
        }
    }
}

/// The list is a union of conjunctions. Every operator is one interval, except
/// for "not equal", which cuts a value out of the result of its conjunction.
fn explicate(ops: impl Iterator<Item = FlowOp>) -> Vec<(u64, u64)> {
    struct Conjunction {
        /// `None` is the empty interval.
        range: Option<(u64, u64)>,
        excluded: Vec<u64>,
    }
    let mut union: Vec<Conjunction> = vec![];
    for op in ops {
        let v = op.value;
        if !op.is_and() || union.is_empty() {
            union.push(Conjunction { range: Some((0, u64::MAX)), excluded: vec![] });
        }
        let Some(c) = union.last_mut() else { continue };
        let limits = match op.num_op() {
            FLOW_OP_FALSE => None,
            FLOW_OP_EQ => Some((v, v)),
            FLOW_OP_GT => v.checked_add(1).map(|v| (v, u64::MAX)),
            FLOW_OP_GEQ => Some((v, u64::MAX)),
            FLOW_OP_LT => v.checked_sub(1).map(|v| (0, v)),
            FLOW_OP_LEQ => Some((0, v)),
            _ => Some((0, u64::MAX)),
        };
        c.range = c.range.zip(limits).map(|(a, b)| (a.0.max(b.0), a.1.min(b.1))).filter(|r| r.0 <= r.1);
        if op.num_op() == FLOW_OP_NEQ {
            c.excluded.push(v);
        }
    }

    let mut all = vec![];
    for mut c in union {
        c.excluded.sort_unstable();
        let mut range = c.range;
        for v in c.excluded {
            let Some((lo, hi)) = range.filter(|r| (r.0..=r.1).contains(&v)) else { continue };
            if v > lo {
                all.push((lo, v - 1));
            }
            range = (v < hi).then(|| (v + 1, hi));
        }
        all.extend(range);
    }
    all.sort_unstable();

    let mut merged: Vec<(u64, u64)> = vec![];
    for (lo, hi) in all {
        match merged.last_mut() {
            Some(last) if lo <= last.1.saturating_add(1) => last.1 = last.1.max(hi),
            _ => merged.push((lo, hi)),
        }
    }
    merged
}

/// `flow4 { dst 10.0.0.0/8; port 25; }`, the same text as `flow4_net_format`
/// but never shortened. The configuration parser accepts it.
impl fmt::Display for FlowSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(if self.ipv6 { "flow6 { " } else { "flow4 { " })?;
        for (t, part) in self.parts() {
            write!(f, "{} ", t.name(self.ipv6))?;
            if t.is_prefix() {
                let p = PrefixPart::read(self.ipv6, part);
                // A mapped IPv6 prefix keeps its IPv6 form.
                match self.ipv6 {
                    true => write!(f, "{}/{}", p.prefix.to_ip6(), p.pxlen)?,
                    false => write!(f, "{}/{}", p.prefix, p.pxlen)?,
                }
                if p.offset != 0 {
                    write!(f, " offset {}", p.offset)?;
                }
            } else if t.is_bitmask() {
                format_bitmask(f, t, part)?;
            } else {
                format_numbers(f, part)?;
            }
            f.write_str("; ")?;
        }
        f.write_str("}")
    }
}
impl fmt::Debug for FlowSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

fn num_op_str(op: u8) -> &'static str {
    ["false", "=", ">", ">=", "<", "<=", "!=", "true"][op as usize & 7]
}

/// Numbers and intervals are separated by commas, everything else is an
/// expression with logical operators.
fn format_numbers(f: &mut fmt::Formatter<'_>, part: &[u8]) -> fmt::Result {
    let mut it = ops(part).peekable();
    // Whether the previous item was a number or an interval.
    let mut after_plain = None;
    while let Some(op) = it.next() {
        let is_and = op.is_and() && after_plain.is_some();
        let upper = it
            .peek()
            .filter(|n| !is_and && op.num_op() == FLOW_OP_GEQ && n.is_and() && n.num_op() == FLOW_OP_LEQ)
            .map(|n| n.value);
        let plain = !is_and && (op.num_op() == FLOW_OP_EQ || upper.is_some());
        f.write_str(match after_plain {
            None => "",
            Some(true) if plain => ",",
            Some(_) if is_and => " && ",
            Some(_) => " || ",
        })?;
        match upper {
            Some(upper) => {
                it.next();
                write!(f, "{}..{upper}", op.value)?;
            }
            None if plain => write!(f, "{}", op.value)?,
            None => write!(f, "{} {}", num_op_str(op.num_op()), op.value)?,
        }
        after_plain = Some(plain);
    }
    Ok(())
}

/// ```text
/// Not Match  Meaning          Text
///  0    0    any bit is set   !0/B
///  0    1    all bits set      B/B
///  1    0    no bit is set     0/B
///  1    1    some bit is zero !B/B
/// ```
fn format_bitmask(f: &mut fmt::Formatter<'_>, t: FlowType, part: &[u8]) -> fmt::Result {
    for (i, op) in ops(part).enumerate() {
        if i > 0 {
            f.write_str(if op.is_and() { " && " } else { " || " })?;
        }
        let v = op.value;
        let name = if t == FlowType::Fragment { fragment_name(v) } else { None };
        match name {
            // For one bit, "any" and "all" are the same.
            Some(name) => write!(f, "{}{name}", if op.is_not() { "!" } else { "" })?,
            None => {
                let neg = if op.is_not() == op.is_match() { "!" } else { "" };
                write!(f, "{neg}0x{:x}/0x{v:x}", if op.is_match() { v } else { 0 })?
            }
        }
    }
    Ok(())
}

fn fragment_name(v: u64) -> Option<&'static str> {
    match v {
        1 => Some("dont_fragment"),
        2 => Some("is_fragment"),
        4 => Some("first_fragment"),
        8 => Some("last_fragment"),
        _ => None,
    }
}

/// Assembles a flowspec from configuration (`struct flow_builder`).
///
/// Set the type of a component by [`set_type`](Self::set_type) and then add a
/// prefix or operators. Components may come in any order. Operators for the
/// component which was added last extend its list, as in `port 1; port 2;`. The
/// methods return `false` when the component is already present and cannot be
/// extended. The C parser ignores that and silently loses a part of the rule.
pub struct FlowBuilder {
    ipv6: bool,
    this_type: Option<FlowType>,
    /// Type of the component which got the last data.
    open: Option<FlowType>,
    /// Position of the last operator in the open component.
    last_op: usize,
    parts: BTreeMap<FlowType, Vec<u8>>,
}

impl FlowBuilder {
    pub fn new(ipv6: bool) -> FlowBuilder {
        FlowBuilder { ipv6, this_type: None, open: None, last_op: 0, parts: BTreeMap::new() }
    }
    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }
    pub fn set_type(&mut self, t: FlowType) {
        self.this_type = Some(t);
    }
    /// Is a finished component of the type there already? Another one is not added then.
    pub fn is_repeated(&self, t: FlowType) -> bool {
        self.parts.contains_key(&t) && (t.is_prefix() || self.open != Some(t))
    }
    pub fn this_type(&self) -> Option<FlowType> {
        self.this_type
    }
    /// Add a prefix component; `offset` is only for IPv6.
    #[must_use]
    pub fn add_prefix(&mut self, n: &NetAddr, offset: u8) -> bool {
        let Some(t) = self.this_type.filter(|t| t.is_prefix() && !self.parts.contains_key(t)) else {
            return false;
        };
        let mut part = vec![t as u8];
        match n {
            NetAddr::Ip4 { prefix, pxlen } if !self.ipv6 => {
                part.push(*pxlen);
                part.extend(&prefix.octets()[..pxlen.div_ceil(8) as usize]);
            }
            // An offset equal to the length matches everything, but peers
            // regard this form as malformed.
            NetAddr::Ip6 { pxlen, .. } if self.ipv6 && offset == *pxlen => part.extend([0, 0]),
            NetAddr::Ip6 { prefix, pxlen } if self.ipv6 && offset < *pxlen => {
                part.extend([*pxlen, offset]);
                let len = (*pxlen - offset).div_ceil(8) as usize;
                part.extend(&prefix.shift_left(offset).octets()[..len]);
            }
            _ => return false,
        }
        self.parts.insert(t, part);
        self.open = Some(t);
        true
    }
    /// Add an operator and a value (`flow_builder_add_op_val`).
    #[must_use]
    pub fn add_op_val(&mut self, op: u8, value: u32) -> bool {
        let Some(t) = self.this_type.filter(|t| !t.is_prefix()) else { return false };
        if self.is_repeated(t) {
            return false;
        }
        let is_open = self.open == Some(t);
        let part = self.parts.entry(t).or_insert_with(|| vec![t as u8]);
        let mut op = op | FLOW_OP_END;
        if is_open {
            part[self.last_op] &= !FLOW_OP_END;
        } else {
            // There is nothing to join with.
            op &= !FLOW_OP_AND;
        }
        self.last_op = part.len();
        self.open = Some(t);

        let octets = value.to_be_bytes();
        // Label values SHOULD be encoded as 4-octet quantities.
        if value > 0xffff || t == FlowType::Label {
            part.push(op | 0x20);
            part.extend(octets);
        } else if value > 0xff {
            part.push(op | 0x10);
            part.extend(&octets[2..]);
        } else {
            part.extend([op, octets[3]]);
        }
        true
    }
    /// Add bitmask operators for bits which are set in `value` and for those
    /// which are not (`flow_builder_add_val_mask`).
    #[must_use]
    pub fn add_val_mask(&mut self, op: u8, value: u32, mask: u32) -> bool {
        let (set, clear) = (value & mask, !value & mask);
        let mut op = op;
        if set != 0 {
            if !self.add_op_val(op ^ FLOW_BIT_MATCH, set) {
                return false;
            }
            op |= FLOW_OP_AND;
        }
        clear == 0 || self.add_op_val(op ^ FLOW_BIT_NOT, clear)
    }
    /// Check a numeric argument from the configuration
    /// (`flow_check_cf_numeric_arg`); the error is the full message.
    pub fn check_numeric(&self, val: u32) -> Result<(), String> {
        match self.this_type {
            Some(t) if val > t.max_value() => {
                Err(format!("{} value {val} out of range (0-{})", t.name(self.ipv6), t.max_value()))
            }
            _ => Ok(()),
        }
    }
    /// Check a bitmask argument (`flow_check_cf_bitmask_arg`).
    pub fn check_bitmask(&self, neg: bool, val: u32, mask: u32) -> Result<(), String> {
        if neg && val != 0 && val != mask {
            return Err("For negation, value must be zero or bitmask".into());
        }
        let valid = match self.this_type {
            Some(FlowType::TcpFlags) => 0xfff,
            Some(FlowType::Fragment) if self.ipv6 => 0x0e,
            Some(FlowType::Fragment) => 0x0f,
            _ => !0,
        };
        if mask & !valid != 0 {
            return Err(format!("Invalid mask 0x{mask:x}, must not exceed 0x{valid:x}"));
        }
        if val & !mask != 0 {
            return Err(format!("Value 0x{val:x} outside bitmask 0x{mask:x}"));
        }
        Ok(())
    }
    /// Sort components, add the length and validate.
    pub fn finalize(self) -> Result<FlowSpec, FlowError> {
        let components = self.parts.into_values().collect::<Vec<_>>().concat();
        validate(self.ipv6, &components)?;
        FlowSpec::decode(self.ipv6, &components)
    }
}

#[cfg(test)]
#[path = "flowspec_test.rs"]
mod tests;
