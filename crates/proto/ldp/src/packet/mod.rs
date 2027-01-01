//! Messages of LDP: RFC 5036 section 3, capabilities (RFC 5561), typed wildcards (RFC 5918), the
//! end of the first labels (RFC 5919), graceful restart (RFC 3478 2) and the flag for TTL security
//! (RFC 6720 2.1).

mod decode;
mod encode;
mod status;
#[cfg(test)]
mod tests;

pub use decode::{first_pdu, Fault, Pdu};
pub use encode::{datagram, Writer};
pub use status::Status;

pub use bird_core::mpls::{EXPLICIT_NULL, EXPLICIT_NULL6, IMPLICIT_NULL};
use bird_core::mpls::{MPLS_FIRST_LABEL, MPLS_MAX_LABEL};
use bird_lib::ip::RouterId;
use bird_lib::{Ip4, Ip6, IpAddr, NetAddr};
use smallvec::SmallVec;
use std::fmt;

/// For Hellos by UDP and sessions by TCP.
pub const LDP_PORT: u16 = 646;
const VERSION: u16 = 1;
/// Longest PDU which we propose, and which is allowed before proposals were exchanged.
pub const MAX_PDU: u16 = 4096;
/// Version and length, which the length of a PDU does not count.
const PDU_PREFIX: usize = 4;
const LDP_ID_LEN: usize = 6;
const MESSAGE_HEADER: usize = 8;
const TLV_HEADER: usize = 4;

/// First label without a meaning of its own, and the last label.
const FIRST_LABEL: u32 = MPLS_FIRST_LABEL;
const LAST_LABEL: u32 = MPLS_MAX_LABEL - 1;

/// Types of messages, without the bit U.
mod kind {
    pub const NOTIFICATION: u16 = 0x0001;
    pub const HELLO: u16 = 0x0100;
    pub const INIT: u16 = 0x0200;
    pub const KEEPALIVE: u16 = 0x0201;
    pub const CAPABILITY: u16 = 0x0202;
    pub const ADDRESS: u16 = 0x0300;
    pub const ADDRESS_WITHDRAW: u16 = 0x0301;
    pub const MAPPING: u16 = 0x0400;
    pub const REQUEST: u16 = 0x0401;
    pub const WITHDRAW: u16 = 0x0402;
    pub const RELEASE: u16 = 0x0403;
    pub const ABORT: u16 = 0x0404;
}

/// Types of TLVs, without the bits U and F.
mod tlv {
    pub const FEC: u16 = 0x0100;
    pub const ADDRESS_LIST: u16 = 0x0101;
    pub const HOP_COUNT: u16 = 0x0103;
    pub const PATH_VECTOR: u16 = 0x0104;
    pub const LABEL: u16 = 0x0200;
    pub const STATUS: u16 = 0x0300;
    pub const EXTENDED_STATUS: u16 = 0x0301;
    pub const RETURNED_PDU: u16 = 0x0302;
    pub const RETURNED_MESSAGE: u16 = 0x0303;
    pub const RETURNED_TLVS: u16 = 0x0304;
    pub const COMMON_HELLO: u16 = 0x0400;
    pub const IP4_TRANSPORT: u16 = 0x0401;
    pub const SEQUENCE: u16 = 0x0402;
    pub const IP6_TRANSPORT: u16 = 0x0403;
    pub const COMMON_SESSION: u16 = 0x0500;
    pub const FT_SESSION: u16 = 0x0503;
    pub const DYNAMIC_CAPABILITY: u16 = 0x0506;
    pub const TYPED_WILDCARD: u16 = 0x050b;
    pub const REQUEST_ID: u16 = 0x0600;
    pub const UNKNOWN_NOTIFICATION: u16 = 0x0603;
    /// The receiver ignores the TLV when it does not know it.
    pub const U: u16 = 0x8000;
    /// It passes it on, too.
    pub const F: u16 = 0x4000;
}

/// Types of FEC elements.
mod element {
    pub const WILDCARD: u8 = 1;
    pub const PREFIX: u8 = 2;
    pub const TYPED_WILDCARD: u8 = 5;
}

/// Identifies a router and one of its label spaces.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct LdpId {
    pub router: u32,
    pub space: u16,
}
impl LdpId {
    /// The space common to all interfaces.
    pub const fn platform(router: u32) -> LdpId {
        LdpId { router, space: 0 }
    }
}
impl fmt::Display for LdpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", RouterId(self.router), self.space)
    }
}
impl fmt::Debug for LdpId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// Address families with their numbers assigned by IANA.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    Ip4 = 1,
    Ip6 = 2,
}
impl Family {
    pub fn of(a: IpAddr) -> Family {
        if a.is_ip4() {
            Family::Ip4
        } else {
            Family::Ip6
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Message {
    pub id: u32,
    pub body: Body,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Body {
    Notification(Notification),
    Hello(Hello),
    Init(Init),
    KeepAlive,
    Capability(Vec<Capability>),
    Address(AddressMessage),
    Label(LabelMessage),
}
impl Body {
    /// The type of the message.
    pub fn kind(&self) -> u16 {
        match self {
            Body::Notification(_) => kind::NOTIFICATION,
            Body::Hello(_) => kind::HELLO,
            Body::Init(_) => kind::INIT,
            Body::KeepAlive => kind::KEEPALIVE,
            Body::Capability(_) => kind::CAPABILITY,
            Body::Address(a) if a.withdraw => kind::ADDRESS_WITHDRAW,
            Body::Address(_) => kind::ADDRESS,
            Body::Label(m) => m.kind.number(),
        }
    }
}

/// Contents of the Status TLV.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Event {
    pub status: Status,
    /// Identifier and type of the message which has caused it, or zeros.
    pub message: u32,
    pub kind: u16,
}
impl From<Status> for Event {
    fn from(status: Status) -> Event {
        Event { status, message: 0, kind: 0 }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub struct Notification {
    pub event: Event,
    pub extended: Option<u32>,
    /// Beginnings of the PDU and of the message with an error, and TLVs which were not
    /// understood.
    pub pdu: Option<Vec<u8>>,
    pub message: Option<Vec<u8>>,
    pub tlvs: Option<Vec<u8>>,
    /// Labels of these classes were announced (`END_OF_LIB`).
    pub fec: Option<Fec>,
    /// The label request which was aborted.
    pub request: Option<u32>,
}
impl From<Event> for Notification {
    fn from(event: Event) -> Notification {
        Notification { event, extended: None, pdu: None, message: None, tlvs: None, fec: None, request: None }
    }
}

/// Hold time which means the usual one, and the one which never ends.
pub const DEFAULT_HOLD: u16 = 0;
pub const INFINITE_HOLD: u16 = 0xffff;

#[derive(Clone, PartialEq, Debug)]
pub struct Hello {
    /// Seconds.
    pub hold: u16,
    pub targeted: bool,
    /// The sender would like to get targeted Hellos.
    pub request: bool,
    /// The sender supports TTL security (RFC 6720).
    pub ttl_security: bool,
    pub transport: Option<Ip4>,
    pub transport6: Option<Ip6>,
    /// Changes with each new configuration of the sender.
    pub sequence: Option<u32>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Init {
    /// Seconds.
    pub keepalive: u16,
    /// Labels just on request instead of unsolicited.
    pub on_demand: bool,
    pub loop_detection: bool,
    pub path_limit: u8,
    pub max_pdu: u16,
    pub receiver: LdpId,
    pub restart: Option<Restart>,
    pub capabilities: Vec<Capability>,
}

/// Graceful restart: how long to wait for the sender when the session is lost, and how long it
/// keeps what it has preserved. In milliseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Restart {
    pub reconnect: u32,
    pub recovery: u32,
}

/// Capabilities which we know.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Capability {
    /// Capability messages are understood.
    Dynamic,
    /// Typed wildcards are understood.
    TypedWildcard,
    /// Notifications with unknown codes do no harm.
    UnknownNotification,
}

#[derive(Clone, PartialEq, Debug)]
pub struct AddressMessage {
    pub withdraw: bool,
    pub family: Family,
    pub addresses: Vec<IpAddr>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LabelKind {
    Mapping,
    Request,
    Withdraw,
    Release,
    /// Label Abort Request
    Abort,
}
impl LabelKind {
    /// The type of these messages.
    pub const fn number(self) -> u16 {
        match self {
            LabelKind::Mapping => kind::MAPPING,
            LabelKind::Request => kind::REQUEST,
            LabelKind::Withdraw => kind::WITHDRAW,
            LabelKind::Release => kind::RELEASE,
            LabelKind::Abort => kind::ABORT,
        }
    }
}

/// The five messages about labels have the same parameters, some of which are not used by some.
#[derive(Clone, PartialEq, Debug)]
pub struct LabelMessage {
    pub kind: LabelKind,
    pub fec: Fec,
    pub label: Option<u32>,
    /// Identifier of the request which is answered or aborted.
    pub request: Option<u32>,
    /// Number of routers to the egress, zero when it is not known.
    pub hops: Option<u8>,
    /// The way which the message went, the last router first.
    pub path: Option<Vec<u32>>,
    pub event: Option<Event>,
    /// Unknown TLVs with the bits U and F, to be passed on with the label.
    pub unknown: Vec<u8>,
}
impl LabelMessage {
    pub fn new(kind: LabelKind, fec: Fec, label: Option<u32>) -> LabelMessage {
        LabelMessage { kind, fec, label, request: None, hops: None, path: None, event: None, unknown: vec![] }
    }
}

/// Forwarding equivalence classes, to which labels are bound.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Fec {
    /// Wildcard: all of them.
    All,
    /// Typed wildcard: all networks of a family.
    Family(Family),
    /// At least one. More of them are allowed in Label Mapping only.
    Nets(SmallVec<[NetAddr; 1]>),
}
impl From<NetAddr> for Fec {
    fn from(net: NetAddr) -> Fec {
        Fec::Nets(smallvec::smallvec![net])
    }
}
