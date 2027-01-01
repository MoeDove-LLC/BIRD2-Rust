//! Messages of RSVP: RFC 2205 3.1 and appendix A, objects for LSPs (RFC 3209 3 to 5), traffic parameters
//! (RFC 2210 3) and IP headers with the option router alert (RFC 2113).
//!
//! Decoded messages borrow from the received octets. What a router passes on without looking at it stays
//! as whole objects in the form in which they came.

mod decode;
mod encode;
mod error;
mod ip;
mod route;
#[cfg(test)]
mod tests;
mod traffic;

pub use decode::{decode, Fault, Refusal};
pub(crate) use encode::{explicit_route, FILTER_LEN, RESV_LEN};
pub use error::Error;
pub use ip::ip_packets;
pub use route::{Prefix, Record, Records, Step, Steps};
pub(crate) use traffic::ended_flow;
pub use traffic::{advertise, first_advertisement, Bucket, Flow, Service};

pub use bird_core::mpls::{EXPLICIT_NULL, EXPLICIT_NULL6, IMPLICIT_NULL};
use bird_core::mpls::{MPLS_FIRST_LABEL, MPLS_MAX_LABEL};
use bird_lib::Ip4;

/// Number of the protocol in IP.
pub const IP_PROTOCOL: u8 = 46;
const VERSION: u8 = 1;
/// The common header, and that of an object.
const HEADER: usize = 8;
const OBJECT_HEADER: usize = 4;

/// First label without a meaning of its own, and the last label.
pub const FIRST_LABEL: u32 = MPLS_FIRST_LABEL;
pub const LAST_LABEL: u32 = MPLS_MAX_LABEL - 1;

/// Protocols in an LSP, as in Ethernet.
pub const L3_IP4: u16 = 0x0800;
pub const L3_IP6: u16 = 0x86dd;

/// Types of messages.
mod kind {
    pub const PATH: u8 = 1;
    pub const RESV: u8 = 2;
    pub const PATH_ERR: u8 = 3;
    pub const RESV_ERR: u8 = 4;
    pub const PATH_TEAR: u8 = 5;
    pub const RESV_TEAR: u8 = 6;
    pub const RESV_CONF: u8 = 7;
    pub const HELLO: u8 = 20;
}

/// Class and C-Type of objects in one number, as errors return them.
mod object {
    pub const SESSION: u16 = 0x0107;
    pub const HOP: u16 = 0x0301;
    pub const TIME_VALUES: u16 = 0x0501;
    pub const ERROR_SPEC: u16 = 0x0601;
    pub const STYLE: u16 = 0x0801;
    pub const FLOWSPEC: u16 = 0x0902;
    pub const FILTER_SPEC: u16 = 0x0a07;
    pub const SENDER_TEMPLATE: u16 = 0x0b07;
    pub const SENDER_TSPEC: u16 = 0x0c02;
    pub const ADSPEC: u16 = 0x0d02;
    pub const RESV_CONFIRM: u16 = 0x0f01;
    pub const LABEL: u16 = 0x1001;
    pub const LABEL_REQUEST: u16 = 0x1301;
    /// With a range of labels for ATM and frame relay.
    pub const LABEL_REQUEST_ATM: u16 = 0x1302;
    pub const LABEL_REQUEST_FRAME_RELAY: u16 = 0x1303;
    pub const EXPLICIT_ROUTE: u16 = 0x1401;
    pub const RECORD_ROUTE: u16 = 0x1501;
    pub const HELLO_REQUEST: u16 = 0x1601;
    pub const HELLO_ACK: u16 = 0x1602;
    pub const ATTRIBUTE_GROUPS: u16 = 0xcf01;
    pub const ATTRIBUTE: u16 = 0xcf07;
}

/// All LSPs of a tunnel (RFC 3209 4.6.1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Session {
    pub endpoint: Ip4,
    pub tunnel: u16,
    /// Usually the address of the ingress, but it may be anything.
    pub extended: u32,
}

/// One LSP of a session (RFC 3209 4.6.2).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Sender {
    pub address: Ip4,
    pub lsp: u16,
}

/// The router which has sent a message. `handle` identifies the interface of the router which sends Path.
/// The other one returns it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RsvpHop {
    pub address: Ip4,
    pub handle: u32,
}

/// Which senders share a reservation (RFC 2205 A.7). The style WF is not one for LSPs with explicit routes
/// (RFC 3209 2.4.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Style {
    /// FF: each LSP has its own reservation.
    Fixed,
    /// SE: LSPs of one session share it.
    Shared,
}
impl Style {
    pub const fn bits(self) -> u16 {
        match self {
            Style::Fixed => 0x0a,
            Style::Shared => 0x12,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ErrorSpec {
    /// Who has found the error.
    pub node: Ip4,
    pub flags: u8,
    pub error: Error,
}
impl ErrorSpec {
    /// The reservation which was there before is still there.
    pub const IN_PLACE: u8 = 0x01;
    /// The router which sent PathErr has forgotten the LSP (RFC 3473 4.4).
    pub const STATE_REMOVED: u8 = 0x04;
}

/// Whole objects which are sent on as they came.
#[derive(Clone, Default, Debug)]
pub struct Objects<'a>(Vec<&'a [u8]>);
impl<'a> Objects<'a> {
    pub fn new(octets: &'a [u8]) -> Objects<'a> {
        Objects([octets].into_iter().filter(|o| !o.is_empty()).collect())
    }
    pub(crate) fn push(&mut self, object: &'a [u8]) {
        self.0.push(object);
    }
    pub fn len(&self) -> usize {
        self.0.iter().map(|o| o.len()).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Are they the same octets?
    pub fn is(&self, stored: &[u8]) -> bool {
        let mut rest = stored;
        self.0.iter().all(|o| rest.strip_prefix(*o).map(|r| rest = r).is_some()) && rest.is_empty()
    }
    pub fn to_box(&self) -> Box<[u8]> {
        self.0.concat().into()
    }
}
impl PartialEq for Objects<'_> {
    fn eq(&self, o: &Objects<'_>) -> bool {
        self.is(&o.0.concat())
    }
}

/// The single objects of some which were kept together.
pub(crate) fn split_objects(mut octets: &[u8]) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let len = usize::from(u16::from_be_bytes(*octets.first_chunk()?));
        let (first, rest) = octets.split_at_checked(len.max(OBJECT_HEADER))?;
        octets = rest;
        Some(first)
    })
}

/// SESSION_ATTRIBUTE (RFC 3209 4.7). Routers on the path send it on unchanged.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Attribute<'a> {
    /// Priorities for getting and for keeping bandwidth, 0 is the highest.
    pub setup: u8,
    pub hold: u8,
    pub flags: u8,
    pub name: &'a [u8],
    /// Groups of links: exclude any, include any, include all.
    pub groups: Option<[u32; 3]>,
}
impl Attribute<'_> {
    pub const LABEL_RECORDING: u8 = 0x02;
    pub const SHARED: u8 = 0x04;
    /// Without the object, an LSP has the lowest priorities and no wishes.
    pub const NONE: Attribute<'static> = Attribute { setup: 7, hold: 7, flags: 0, name: b"", groups: None };
}

/// The octets of routes have no header of an object, others are whole objects.
#[derive(Clone, PartialEq, Debug)]
pub struct Path<'a> {
    pub ttl: u8,
    pub session: Session,
    pub hop: RsvpHop,
    /// Time between messages, in milliseconds.
    pub refresh: u32,
    /// EXPLICIT_ROUTE, see [`Steps`].
    pub route: Option<&'a [u8]>,
    /// The protocol in the LSP.
    pub l3pid: u16,
    pub attribute: Option<&'a [u8]>,
    /// POLICY_DATA, and unknown objects which are to be passed on.
    pub passed: Objects<'a>,
    pub sender: Sender,
    pub traffic: &'a [u8],
    pub adspec: Option<&'a [u8]>,
    /// RECORD_ROUTE, see [`Records`].
    pub record: Option<&'a [u8]>,
}

/// One sender in messages about reservations.
#[derive(Clone, PartialEq, Debug)]
pub struct Filter<'a> {
    /// FLOWSPEC, may be empty in ResvTear.
    pub flow: &'a [u8],
    pub sender: Sender,
    /// Only in Resv.
    pub label: Option<u32>,
    pub record: Option<&'a [u8]>,
    /// Unknown objects behind the sender.
    pub passed: Objects<'a>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Resv<'a> {
    pub ttl: u8,
    pub session: Session,
    pub hop: RsvpHop,
    pub refresh: u32,
    /// Who wants to hear that the reservation was successful.
    pub confirm: Option<Ip4>,
    pub passed: Objects<'a>,
    pub style: Style,
    pub filters: Vec<Filter<'a>>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct PathErr<'a> {
    pub ttl: u8,
    pub session: Session,
    pub error: ErrorSpec,
    /// POLICY_DATA, the rest of an explicit route, and unknown objects.
    pub passed: Objects<'a>,
    pub sender: Sender,
    /// SENDER_TSPEC and ADSPEC
    pub traffic: Objects<'a>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct ResvErr<'a> {
    pub ttl: u8,
    pub session: Session,
    pub hop: RsvpHop,
    pub error: ErrorSpec,
    pub passed: Objects<'a>,
    pub style: Style,
    pub filters: Vec<Filter<'a>>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct PathTear<'a> {
    pub ttl: u8,
    pub session: Session,
    pub hop: RsvpHop,
    pub passed: Objects<'a>,
    pub sender: Sender,
}

#[derive(Clone, PartialEq, Debug)]
pub struct ResvTear<'a> {
    pub ttl: u8,
    pub session: Session,
    pub hop: RsvpHop,
    pub passed: Objects<'a>,
    pub style: Style,
    pub filters: Vec<Filter<'a>>,
}

#[derive(Clone, PartialEq, Debug)]
pub struct ResvConf<'a> {
    pub ttl: u8,
    pub session: Session,
    pub error: ErrorSpec,
    pub confirm: Ip4,
    pub passed: Objects<'a>,
    pub style: Style,
    pub filters: Vec<Filter<'a>>,
}

/// RFC 3209 5.2
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hello {
    pub ttl: u8,
    /// It has to be answered. Otherwise this is an answer.
    pub is_request: bool,
    /// Number of the present life of the sender, never zero, and what it knows of that of the receiver.
    pub source: u32,
    pub destination: u32,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Message<'a> {
    Path(Path<'a>),
    Resv(Resv<'a>),
    PathErr(PathErr<'a>),
    ResvErr(ResvErr<'a>),
    PathTear(PathTear<'a>),
    ResvTear(ResvTear<'a>),
    ResvConf(ResvConf<'a>),
    Hello(Hello),
}
