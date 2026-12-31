//! Contents of EXPLICIT_ROUTE (RFC 3209 4.3.3) and RECORD_ROUTE (4.4.1).

use super::OBJECT_HEADER;
use bird_lib::bytes::PutBytes;
use bird_lib::Ip4;
use std::fmt;

/// Types of subobjects. In explicit routes, the first bit is the flag "loose".
const IP4: u8 = 1;
const IP6: u8 = 2;
const LABEL: u8 = 3;
const AS_NUMBER: u8 = 32;
const LOOSE: u8 = 0x80;
/// C-Type of the label in a recorded route.
const GENERIC_LABEL: u8 = 1;

/// All routers with an address in this network. Bits behind the prefix are zero.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Prefix {
    pub address: Ip4,
    pub len: u8,
}
impl Prefix {
    pub const fn new(address: Ip4, len: u8) -> Prefix {
        Prefix { address: address.and(Ip4::mkmask(len)), len }
    }
    pub const fn host(address: Ip4) -> Prefix {
        Prefix { address, len: 32 }
    }
    pub const fn contains(&self, a: Ip4) -> bool {
        a.in_net(self.address, self.len)
    }
}
impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.len)
    }
}

/// One step of an explicit route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// Go to one of these routers: directly, or `loose` through any others.
    Node { to: Prefix, loose: bool },
    /// Routers of an autonomous system or with IPv6 addresses. We are none of them, and know no way there.
    Foreign { loose: bool },
    /// A newer kind of step (RFC 3209 4.3.6), or an address with a wrong length.
    Unknown,
}
impl Step {
    pub const fn strict(address: Ip4) -> Step {
        Step::Node { to: Prefix::host(address), loose: false }
    }
    pub const fn loose(address: Ip4) -> Step {
        Step::Node { to: Prefix::host(address), loose: true }
    }
    pub fn is_loose(&self) -> bool {
        matches!(self, Step::Node { loose: true, .. } | Step::Foreign { loose: true })
    }
    /// Append it to an explicit route. Only nodes with IPv4 addresses are made here.
    pub fn push(&self, out: &mut Vec<u8>) {
        if let Step::Node { to, loose } = self {
            out.put(&[IP4 | if *loose { LOOSE } else { 0 }, 8]);
            out.p_ip4(to.address);
            out.put(&[to.len, 0]);
        }
    }
}

/// The first subobject: its type, its contents, and the octets behind it. `None` when it is damaged.
fn split(octets: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&kind, &len) = (octets.first()?, octets.get(1)?);
    let len = usize::from(len);
    if len < OBJECT_HEADER || len % 4 != 0 {
        return None;
    }
    let (subobject, rest) = octets.split_at_checked(len)?;
    Some((kind, &subobject[2..], rest))
}
/// Whether the octets are subobjects, one after another.
fn is_sound(mut octets: &[u8]) -> bool {
    while !octets.is_empty() {
        match split(octets) {
            Some((_, _, rest)) => octets = rest,
            None => return false,
        }
    }
    true
}

/// An address with the octets behind it: length of the prefix, and flags.
fn ip4(contents: &[u8]) -> Option<(Ip4, u8, u8)> {
    let [a, b, c, d, len @ 0..=32, flags] = *contents else { return None };
    Some((Ip4::new(a, b, c, d), len, flags))
}

/// Steps of an explicit route.
#[derive(Clone, Copy, Debug)]
pub struct Steps<'a>(&'a [u8]);
impl<'a> Steps<'a> {
    /// `None` when the octets are damaged.
    pub fn new(octets: &'a [u8]) -> Option<Steps<'a>> {
        is_sound(octets).then_some(Steps(octets))
    }
    /// Octets of the steps which are left.
    pub fn octets(&self) -> &'a [u8] {
        self.0
    }
    /// The next step, which stays.
    pub fn first(&self) -> Option<Step> {
        { *self }.next()
    }
}
impl Iterator for Steps<'_> {
    type Item = Step;

    fn next(&mut self) -> Option<Step> {
        let (kind, contents, rest) = split(self.0)?;
        self.0 = rest;
        let loose = kind & LOOSE != 0;
        Some(match kind & !LOOSE {
            IP4 => match ip4(contents) {
                Some((address, len, _)) => Step::Node { to: Prefix::new(address, len), loose },
                None => Step::Unknown,
            },
            IP6 | AS_NUMBER => Step::Foreign { loose },
            _ => Step::Unknown,
        })
    }
}

/// An item of a recorded route. The last router is the first item, and labels are behind the address of
/// their router.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Record {
    Address {
        address: Ip4,
        flags: u8,
    },
    Label {
        label: u32,
        flags: u8,
    },
    /// An IPv6 address, or something newer.
    Other,
}
impl Record {
    /// The label is valid on every interface.
    pub const GLOBAL_LABEL: u8 = 0x01;

    pub fn push(&self, out: &mut Vec<u8>) {
        match *self {
            Record::Address { address, flags } => {
                out.put(&[IP4, 8]);
                out.p_ip4(address);
                out.put(&[32, flags]);
            }
            Record::Label { label, flags } => {
                out.put(&[LABEL, 8, flags, GENERIC_LABEL]);
                out.p32(label);
            }
            Record::Other => {}
        }
    }
}

/// Items of a recorded route.
#[derive(Clone, Copy, Debug)]
pub struct Records<'a>(&'a [u8]);
impl<'a> Records<'a> {
    /// `None` when the octets are damaged. A route without an item is illegal (RFC 3209 4.4.1).
    pub fn new(octets: &'a [u8]) -> Option<Records<'a>> {
        (!octets.is_empty() && is_sound(octets)).then_some(Records(octets))
    }
}
impl Iterator for Records<'_> {
    type Item = Record;

    fn next(&mut self) -> Option<Record> {
        let (kind, contents, rest) = split(self.0)?;
        self.0 = rest;
        Some(match (kind, contents) {
            (IP4, c) => match ip4(c) {
                Some((address, _, flags)) => Record::Address { address, flags },
                None => Record::Other,
            },
            (LABEL, &[flags, GENERIC_LABEL, a, b, c, d]) => {
                Record::Label { label: u32::from_be_bytes([a, b, c, d]), flags }
            }
            _ => Record::Other,
        })
    }
}
