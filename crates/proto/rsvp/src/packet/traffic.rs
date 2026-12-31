//! Traffic parameters and advertised services: RFC 2210 3, with the null service of RFC 2997 4. How they
//! are merged is in RFC 2211 8, and how routers change an advertisement in RFC 2215 3.
//!
//! All three objects have the same form: a word with the version and the length, then services, each of
//! which has parameters. Lengths are in words and do not count the word in which they are.

use super::{object, Error, OBJECT_HEADER};
use bird_lib::bytes::{put_u32, PutBytes, Reader, Short};

/// Numbers of services.
const GENERAL: u8 = 1;
const GUARANTEED: u8 = 2;
const CONTROLLED_LOAD: u8 = 5;
const NULL_SERVICE: u8 = 6;
/// Numbers of parameters.
const HOPS: u8 = 4;
const BANDWIDTH: u8 = 6;
const LATENCY: u8 = 8;
const MTU: u8 = 10;
const TOKEN_BUCKET: u8 = 127;
const PACKET_SIZE: u8 = 128;
const GUARANTEED_RATE: u8 = 130;
/// Flag of a service in an advertisement: some router does not have it.
const BREAK: u8 = 0x80;

const UNKNOWN_LATENCY: u32 = u32::MAX;
const UNKNOWN_BANDWIDTH: f32 = 0.0;

/// What a sender sends at most. Rates are in octets per second, sizes in octets.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Bucket {
    pub rate: f32,
    pub burst: f32,
    /// May be infinite.
    pub peak: f32,
    /// Shorter packets count as packets of this length.
    pub min_packet: u32,
    pub max_packet: u32,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Service {
    ControlledLoad,
    /// Rate and slack term.
    Guaranteed {
        rate: f32,
        slack: u32,
    },
    /// Nothing but the length of packets is known (RFC 2997).
    Null,
}

/// What a receiver wants to have: FLOWSPEC.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Flow {
    pub service: Service,
    pub bucket: Bucket,
}

/// Services with their numbers and flags. Nothing follows after an error.
struct Services<'a>(Reader<'a>);
impl<'a> Services<'a> {
    /// `object` is a whole object.
    fn new(object: &'a [u8]) -> Result<Services<'a>, Short> {
        let mut r = Reader::new(object);
        r.skip(OBJECT_HEADER)?;
        let (version, _, words) = (r.u8()?, r.u8()?, r.u16()?);
        let body = r.sub(4 * usize::from(words))?;
        if version >> 4 != 0 || !r.is_empty() {
            return Err(Short);
        }
        Ok(Services(body))
    }
    fn next(&mut self) -> Result<Option<(u8, Parameters<'a>)>, Short> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (number, _flags, words) = (self.0.u8()?, self.0.u8()?, self.0.u16()?);
        Ok(Some((number, Parameters(self.0.sub(4 * usize::from(words))?))))
    }
}
struct Parameters<'a>(Reader<'a>);
impl<'a> Parameters<'a> {
    fn next(&mut self) -> Result<Option<(u8, Reader<'a>)>, Short> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let (number, _flags, words) = (self.0.u8()?, self.0.u8()?, self.0.u16()?);
        Ok(Some((number, self.0.sub(4 * usize::from(words))?)))
    }
}

fn float(r: &mut Reader<'_>) -> Result<f32, Short> {
    r.u32().map(f32::from_bits)
}

impl Bucket {
    /// Only the length of packets is known.
    const fn of_packets(max_packet: u32) -> Bucket {
        Bucket { rate: 0.0, burst: 0.0, peak: 0.0, min_packet: 0, max_packet }
    }
    fn read(r: &mut Reader<'_>) -> Result<Bucket, Short> {
        Ok(Bucket {
            rate: float(r)?,
            burst: float(r)?,
            peak: float(r)?,
            min_packet: r.u32()?,
            max_packet: r.u32()?,
        })
    }
    fn write(&self, out: &mut Vec<u8>) {
        parameter(out, TOKEN_BUCKET, 5);
        [self.rate, self.burst, self.peak].iter().for_each(|x| out.p32(x.to_bits()));
        out.p32(self.min_packet);
        out.p32(self.max_packet);
    }
    /// A minimum of zero is illegal but exists.
    fn is_sound(&self) -> bool {
        self.rate.is_finite()
            && self.rate >= 0.0
            && self.burst >= 0.0
            && self.peak >= 0.0
            && self.min_packet <= self.max_packet
    }
    /// The contents of a SENDER_TSPEC object. `None` when it makes no sense.
    pub fn parse(object: &[u8]) -> Option<Bucket> {
        let read = || {
            let mut services = Services::new(object)?;
            let mut found = None;
            while let Some((service, mut parameters)) = services.next()? {
                while let Some((number, mut r)) = parameters.next()? {
                    match (service, number) {
                        (GENERAL, TOKEN_BUCKET) => found = Some(Bucket::read(&mut r)?),
                        (NULL_SERVICE, PACKET_SIZE) if found.is_none() => {
                            found = Some(Bucket::of_packets(r.u32()?));
                        }
                        _ => {}
                    }
                }
            }
            found.ok_or(Short)
        };
        read().ok().filter(Bucket::is_sound)
    }
    /// A SENDER_TSPEC object.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(36);
        header(&mut out, object::SENDER_TSPEC, GENERAL, 6);
        self.write(&mut out);
        out
    }
}

/// Header of an object with one service whose parameters have so many words.
fn header(out: &mut Vec<u8>, kind: u16, service: u8, words: u16) {
    out.p16(4 * (words + 3));
    out.p16(kind);
    out.p16(0);
    out.p16(words + 1);
    out.put(&[service, 0]);
    out.p16(words);
}
fn parameter(out: &mut Vec<u8>, number: u8, words: u16) {
    out.put(&[number, 0]);
    out.p16(words);
}

impl Flow {
    /// The contents of a FLOWSPEC object. `None` when it makes no sense.
    pub fn parse(object: &[u8]) -> Option<Flow> {
        let read = || {
            let mut services = Services::new(object)?;
            let (service, mut parameters) = services.next()?.ok_or(Short)?;
            let (mut bucket, mut guaranteed) = (None, None);
            while let Some((number, mut r)) = parameters.next()? {
                match number {
                    TOKEN_BUCKET => bucket = Some(Bucket::read(&mut r)?),
                    PACKET_SIZE if service == NULL_SERVICE => bucket = Some(Bucket::of_packets(r.u32()?)),
                    GUARANTEED_RATE => guaranteed = Some((float(&mut r)?, r.u32()?)),
                    _ => {}
                }
            }
            let service = match (service, guaranteed) {
                (CONTROLLED_LOAD, _) => Service::ControlledLoad,
                (NULL_SERVICE, _) => Service::Null,
                (GUARANTEED, Some((rate, slack))) if rate.is_finite() && rate >= 0.0 => {
                    Service::Guaranteed { rate, slack }
                }
                _ => return Err(Short),
            };
            Ok(Flow { service, bucket: bucket.ok_or(Short)? })
        };
        read().ok().filter(|f| f.bucket.is_sound())
    }
    /// The same with the reason why it cannot be used.
    pub fn check(object: &[u8]) -> Result<Flow, Error> {
        Flow::parse(object).ok_or_else(|| match first_service(object) {
            Some(GUARANTEED | CONTROLLED_LOAD | NULL_SERVICE) | None => Error::BAD_FLOWSPEC,
            Some(_) => Error::UNSUPPORTED_SERVICE,
        })
    }
    /// A FLOWSPEC object.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(48);
        match self.service {
            Service::ControlledLoad => {
                header(&mut out, object::FLOWSPEC, CONTROLLED_LOAD, 6);
                self.bucket.write(&mut out);
            }
            Service::Guaranteed { rate, slack } => {
                header(&mut out, object::FLOWSPEC, GUARANTEED, 9);
                self.bucket.write(&mut out);
                parameter(&mut out, GUARANTEED_RATE, 2);
                out.p32(rate.to_bits());
                out.p32(slack);
            }
            Service::Null => {
                header(&mut out, object::FLOWSPEC, NULL_SERVICE, 2);
                parameter(&mut out, PACKET_SIZE, 1);
                out.p32(self.bucket.max_packet);
            }
        }
        out
    }
    /// What an egress wants for the traffic of a sender: controlled load, unless the sender says nothing
    /// but the length of its packets. The path may have a smaller MTU.
    pub fn answer(traffic: &[u8], adspec: Option<&[u8]>) -> Option<Flow> {
        let bucket = Bucket::parse(traffic)?;
        let (service, number) = match first_service(traffic)? {
            NULL_SERVICE => (Service::Null, NULL_SERVICE),
            _ => (Service::ControlledLoad, CONTROLLED_LOAD),
        };
        let mtu = adspec.and_then(|a| path_mtu(a, number)).unwrap_or(u32::MAX);
        let max_packet = bucket.max_packet.min(mtu.max(bucket.min_packet));
        Some(Flow { service, bucket: Bucket { max_packet, ..bucket } })
    }
    /// Octets per second to be reserved.
    pub fn bandwidth(&self) -> f32 {
        match self.service {
            Service::Guaranteed { rate, .. } => rate.max(self.bucket.rate),
            _ => self.bucket.rate,
        }
    }
    /// The smallest request which includes both. `None` for different services.
    pub fn merge(&self, o: &Flow) -> Option<Flow> {
        let service = match (self.service, o.service) {
            (Service::Guaranteed { rate, slack }, Service::Guaranteed { rate: r, slack: s }) => {
                Service::Guaranteed { rate: rate.max(r), slack: slack.min(s) }
            }
            (Service::ControlledLoad, Service::ControlledLoad) | (Service::Null, Service::Null) => {
                self.service
            }
            _ => return None,
        };
        let (a, b) = (&self.bucket, &o.bucket);
        let bucket = Bucket {
            rate: a.rate.max(b.rate),
            burst: a.burst.max(b.burst),
            peak: a.peak.max(b.peak),
            min_packet: a.min_packet.min(b.min_packet),
            max_packet: a.max_packet.min(b.max_packet),
        };
        // Lengths of packets need not fit together.
        Some(Flow {
            service,
            bucket: Bucket { min_packet: bucket.min_packet.min(bucket.max_packet), ..bucket },
        })
    }
    /// Is this request strictly greater than the other one in everything which can fail? Otherwise it
    /// blockades the other one (RFC 2205 3.5).
    pub fn is_greater(&self, o: &Flow) -> bool {
        let (a, b) = (&self.bucket, &o.bucket);
        self.bandwidth() > o.bandwidth() && a.burst >= b.burst && a.peak >= b.peak
    }
}

fn first_service(object: &[u8]) -> Option<u8> {
    Services::new(object).ok()?.next().ok()?.map(|(number, _)| number)
}
/// MTU of the path in an advertisement. A service may have a smaller one of its own (RFC 2210 2.3.2).
fn path_mtu(adspec: &[u8], service: u8) -> Option<u32> {
    let mut services = Services::new(adspec).ok()?;
    let mut smallest: Option<u32> = None;
    while let Some((number, mut parameters)) = services.next().ok()? {
        while let Some((parameter, mut r)) = parameters.next().ok()? {
            if parameter == MTU && (number == GENERAL || number == service) {
                let mtu = r.u32().ok()?;
                smallest = Some(smallest.map_or(mtu, |m| m.min(mtu)));
            }
        }
    }
    smallest
}

/// The advertisement (ADSPEC) of an ingress before [`advertise`] has added this router: no routers and no
/// limits. Its receiver learns the smallest MTU of the path (RFC 2210 2.3.2, RFC 3209 2.6).
pub fn first_advertisement() -> Vec<u8> {
    const VALUES: [(u8, u32); 4] =
        [(HOPS, 0), (BANDWIDTH, f32::INFINITY.to_bits()), (LATENCY, 0), (MTU, u16::MAX as u32)];
    let words = 2 * VALUES.len() as u16;
    let mut out = Vec::with_capacity(48);
    out.p16(4 * (words + 4));
    out.p16(object::ADSPEC);
    out.p16(0);
    out.p16(words + 2);
    parameter(&mut out, GENERAL, words);
    for (number, value) in VALUES {
        parameter(&mut out, number, 1);
        out.p32(value);
    }
    // This service is offered.
    parameter(&mut out, CONTROLLED_LOAD, 0);
    out
}

/// What messages which end a state say about its traffic. Everybody has to ignore that (RFC 2205 3.1.5 and
/// 3.1.6), but freeRtr does not understand messages without it.
const NO_TRAFFIC: Bucket = Bucket::of_packets(0);
/// SENDER_TSPEC and ADSPEC for PathTear.
pub(super) fn ended_traffic() -> Vec<u8> {
    [NO_TRAFFIC.encode(), first_advertisement()].concat()
}
/// FLOWSPEC for ResvTear.
pub(crate) fn ended_flow() -> Vec<u8> {
    Flow { service: Service::ControlledLoad, bucket: NO_TRAFFIC }.encode()
}

/// An advertisement (ADSPEC) with the changes of one more router (RFC 2210 3.3.2, RFC 2215 3). We know
/// neither the bandwidth which is free nor the delay and say so. Guaranteed and unknown services get
/// their flag for a router which does not have them. `None` when the object is damaged.
pub fn advertise(adspec: &[u8], mtu: u32) -> Option<Vec<u8>> {
    let mut out = adspec.to_vec();
    let position = |r: &Reader<'_>| adspec.len() - r.remaining();
    let mut change = || {
        let mut services = Services::new(adspec)?;
        while !services.0.is_empty() {
            let start = position(&services.0);
            let Some((service, mut parameters)) = services.next()? else { break };
            if !matches!(service, GENERAL | CONTROLLED_LOAD | NULL_SERVICE) {
                out[start + 1] |= BREAK;
                continue;
            }
            let mut at = start + 4;
            while let Some((number, mut value)) = parameters.next()? {
                let len = value.remaining();
                let now = match (number, value.u32()) {
                    (HOPS, Ok(hops)) => Some((hops + u32::from(hops < 255)).min(255)),
                    (BANDWIDTH, Ok(_)) => Some(UNKNOWN_BANDWIDTH.to_bits()),
                    (LATENCY, Ok(_)) => Some(UNKNOWN_LATENCY),
                    (MTU, Ok(old)) => Some(old.min(mtu)),
                    _ => None,
                };
                if let Some(v) = now {
                    put_u32(&mut out[at + 4..], v);
                }
                at += 4 + len;
            }
        }
        Ok::<(), Short>(())
    };
    change().ok()?;
    Some(out)
}
