//! Flow specification networks, RFC 8955 and RFC 8956 (`lib/flowspec.[ch]`).

use crate::ip::IpAddr;
use crate::net::NetAddr;
use std::fmt;

/// A flowspec NLRI together with its destination prefix.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct FlowSpec {
    /// Destination prefix, or the zero address of the family when there is no
    /// such component (or it has a nonzero offset). Always IPv4-mapped for
    /// flow4 and never for flow6.
    pub prefix: IpAddr,
    pub pxlen: u8,
    ipv6: bool,
    /// Wire form including the NLRI length field.
    data: Box<[u8]>,
}

/// Component types.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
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
}

impl FlowError {
    /// Text of `flow_validated_state_str`.
    pub fn text(self) -> &'static str {
        todo!()
    }
}

impl FlowSpec {
    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }
    /// Whole NLRI including the length field.
    pub fn data(&self) -> &[u8] {
        &self.data
    }
    /// Components without the length field.
    pub fn components(&self) -> &[u8] {
        todo!()
    }
    /// Raw component of the given type, starting with the type octet
    /// (`flow4_get_part`).
    pub fn part(&self, t: FlowType) -> Option<&[u8]> {
        let _ = t;
        todo!()
    }
    /// Decode a received NLRI without its length field, with full validation.
    /// The order of components and canonical encoding are checked as in
    /// `flow4_decode` / `flow6_decode`.
    pub fn decode(ipv6: bool, components: &[u8]) -> Result<FlowSpec, FlowError> {
        let _ = (ipv6, components);
        todo!()
    }
    /// Destination prefix as an IP network, `None` when the component is absent
    /// or has a nonzero offset (RFC 8955 section 6 a).
    pub fn dst_net(&self) -> Option<NetAddr> {
        todo!()
    }
    /// Source prefix component with zero offset, for the `.src` filter operator.
    pub fn src_net(&self) -> Option<NetAddr> {
        todo!()
    }
}

/// `flow4 { dst 10.0.0.0/8; port 25; }`, the same text as `flow4_net_format`.
impl fmt::Display for FlowSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _ = f;
        todo!()
    }
}
impl fmt::Debug for FlowSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Assembles a flowspec from configuration (`struct flow_builder`).
///
/// Methods return `false` or an error exactly where the C builder does, so the
/// configuration parser can report the same messages.
pub struct FlowBuilder {
    ipv6: bool,
    this_type: Option<FlowType>,
    last_type: Option<FlowType>,
    last_op_offset: usize,
    data: Vec<u8>,
    parts: Vec<(FlowType, std::ops::Range<usize>)>,
}

impl FlowBuilder {
    pub fn new(ipv6: bool) -> FlowBuilder {
        FlowBuilder { ipv6, this_type: None, last_type: None, last_op_offset: 0, data: vec![], parts: vec![] }
    }
    pub fn is_ipv6(&self) -> bool {
        self.ipv6
    }
    pub fn set_type(&mut self, t: FlowType) {
        self.last_type = self.this_type;
        self.this_type = Some(t);
    }
    pub fn this_type(&self) -> Option<FlowType> {
        self.this_type
    }
    /// Add a prefix component; `offset` is only for IPv6.
    pub fn add_prefix(&mut self, n: &NetAddr, offset: u8) -> bool {
        let _ = (n, offset);
        todo!()
    }
    /// Add an operator and a value (`flow_builder_add_op_val`).
    pub fn add_op_val(&mut self, op: u8, value: u32) -> bool {
        let _ = (op, value);
        todo!()
    }
    /// Add a bitmask operator (`flow_builder_add_val_mask`).
    pub fn add_val_mask(&mut self, op: u8, value: u32, mask: u32) -> bool {
        let _ = (op, value, mask);
        todo!()
    }
    /// Check a numeric argument from the configuration
    /// (`flow_check_cf_numeric_arg`); the error is the full message.
    pub fn check_numeric(&self, val: u32) -> Result<(), String> {
        let _ = val;
        todo!()
    }
    /// Check a bitmask argument (`flow_check_cf_bitmask_arg`).
    pub fn check_bitmask(&self, neg: bool, val: u32, mask: u32) -> Result<(), String> {
        let _ = (neg, val, mask);
        todo!()
    }
    /// Sort components, add the length and validate.
    pub fn finalize(self) -> Result<FlowSpec, FlowError> {
        todo!()
    }
}
