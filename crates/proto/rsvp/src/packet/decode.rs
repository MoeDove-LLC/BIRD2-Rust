//! Reading of messages. Nothing here depends on states: a message is understood, or it is dropped, or
//! its sender has to hear what was wrong (RFC 2205 3.10 and appendix B).

use super::route::{Records, Steps};
use super::*;
use bird_lib::bytes::{Reader, Short};
use bird_lib::checksum::ipsum_verify;
use smallvec::SmallVec;

/// A message which cannot be used.
#[derive(Clone, PartialEq, Debug)]
pub enum Fault<'a> {
    /// It breaks the rules of the format. Nobody is told, as nobody could do anything (RFC 2205 B).
    Malformed(&'static str),
    /// It was made by somebody who knows more than we do, or wants something impossible.
    Refused(Refusal<'a>),
}
type Decoded<'a, T> = Result<T, Fault<'a>>;

/// A Path or Resv message which is answered by PathErr or ResvErr. Its objects are returned as they are, since
/// just their types may be unknown.
#[derive(Clone, PartialEq, Debug)]
pub struct Refusal<'a> {
    pub error: Error,
    /// Who has sent it. The answer goes to this address.
    pub from: RsvpHop,
    pub(super) is_path: bool,
    pub(super) session: &'a [u8],
    /// Sender descriptor, or style and flow descriptor.
    pub(super) about: Objects<'a>,
}

/// What to do with an object, by its class and C-Type (RFC 2205 3.10).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Treatment {
    Use,
    Ignore,
    /// It is a part of the state and of all messages which follow from it.
    PassOn,
    RefuseClass,
    RefuseType,
}
fn treatment(kind: u16) -> Treatment {
    use object::*;
    match kind {
        SESSION
        | HOP
        | TIME_VALUES
        | ERROR_SPEC
        | STYLE
        | FLOWSPEC
        | FILTER_SPEC
        | SENDER_TEMPLATE
        | SENDER_TSPEC
        | ADSPEC
        | RESV_CONFIRM
        | LABEL
        | LABEL_REQUEST
        | LABEL_REQUEST_ATM
        | LABEL_REQUEST_FRAME_RELAY
        | EXPLICIT_ROUTE
        | RECORD_ROUTE
        | HELLO_REQUEST
        | HELLO_ACK
        | ATTRIBUTE_GROUPS
        | ATTRIBUTE => return Treatment::Use,
        _ => {}
    }
    match kind >> 8 {
        // NULL; INTEGRITY, as we have no keys; SCOPE, which belongs to the style WF
        0 | 4 | 7 => Treatment::Ignore,
        // POLICY_DATA
        14 => Treatment::PassOn,
        1 | 3 | 5 | 6 | 8..=13 | 15 | 16 | 19..=22 | 207 => Treatment::RefuseType,
        0x80..=0xbf => Treatment::Ignore,
        0xc0.. => Treatment::PassOn,
        _ => Treatment::RefuseClass,
    }
}

#[derive(Clone, Copy)]
struct Object<'a> {
    kind: u16,
    passes: bool,
    raw: &'a [u8],
}
impl<'a> Object<'a> {
    fn data(&self) -> &'a [u8] {
        &self.raw[OBJECT_HEADER..]
    }
    /// Contents of an object which has always the same length.
    fn fixed<const N: usize>(&self) -> Decoded<'a, [u8; N]> {
        self.data().try_into().map_err(|_| Fault::Malformed("wrong length of an object"))
    }
    fn number(&self) -> Decoded<'a, u32> {
        self.fixed().map(u32::from_be_bytes)
    }
}

/// The objects of a message without those which are ignored.
struct Body<'a> {
    objects: SmallVec<[Object<'a>; 16]>,
    /// The first object because of which the whole message has to be refused.
    unknown: Option<Error>,
}

/// Decode one message, which is a whole datagram.
pub fn decode(data: &[u8]) -> Result<Message<'_>, Fault<'_>> {
    let mut r = Reader::new(data);
    let header: [u8; HEADER] = r.array().map_err(|_| Fault::Malformed("too short"))?;
    let [version, kind, sum1, sum2, ttl, _, len1, len2] = header;
    if version >> 4 != VERSION {
        return Err(Fault::Malformed("unknown version"));
    }
    if usize::from(u16::from_be_bytes([len1, len2])) != data.len() {
        return Err(Fault::Malformed("wrong length"));
    }
    if (sum1, sum2) != (0, 0) && !ipsum_verify(&[data]) {
        return Err(Fault::Malformed("wrong checksum"));
    }
    let body = Body::read(r)?;
    Ok(match kind {
        kind::PATH => Message::Path(body.path(ttl)?),
        kind::RESV => Message::Resv(body.resv(ttl)?),
        kind::PATH_ERR => Message::PathErr(body.path_err(ttl)?),
        kind::RESV_ERR => Message::ResvErr(body.resv_err(ttl)?),
        kind::PATH_TEAR => Message::PathTear(body.path_tear(ttl)?),
        kind::RESV_TEAR => Message::ResvTear(body.resv_tear(ttl)?),
        kind::RESV_CONF => Message::ResvConf(body.resv_conf(ttl)?),
        kind::HELLO => Message::Hello(body.hello(ttl)?),
        _ => return Err(Fault::Malformed("unknown type of message")),
    })
}

impl<'a> Body<'a> {
    fn read(mut r: Reader<'a>) -> Decoded<'a, Body<'a>> {
        let mut body = Body { objects: SmallVec::new(), unknown: None };
        while !r.is_empty() {
            let rest = r.rest();
            let mut read = || {
                let (len, kind) = (r.u16()?, r.u16()?);
                let len = usize::from(len);
                r.skip(len.checked_sub(OBJECT_HEADER).ok_or(Short)?)?;
                Ok((len, kind))
            };
            let (len, kind) = match read() {
                Ok((len, kind)) if len % 4 == 0 => (len, kind),
                Ok(_) | Err(Short) => {
                    return Err(Fault::Malformed("wrong length of an object"));
                }
            };
            let treatment = treatment(kind);
            match treatment {
                Treatment::Ignore => continue,
                Treatment::RefuseClass => body.unknown = body.unknown.or(Some(Error::unknown_class(kind))),
                Treatment::RefuseType => body.unknown = body.unknown.or(Some(Error::unknown_ctype(kind))),
                Treatment::Use | Treatment::PassOn => {}
            }
            body.objects.push(Object { kind, passes: treatment == Treatment::PassOn, raw: &rest[..len] });
        }
        Ok(body)
    }

    /// Only the first object of a kind has a meaning (RFC 3209 4.3, 4.4, 4.7.4).
    fn find(&self, kind: u16) -> Option<Object<'a>> {
        self.objects.iter().find(|o| o.kind == kind).copied()
    }
    fn need(&self, kind: u16) -> Decoded<'a, Object<'a>> {
        self.find(kind).ok_or(Fault::Malformed("a required object is missing"))
    }
    fn of_class(&self, class: u16) -> Option<Object<'a>> {
        self.objects.iter().find(|o| o.kind >> 8 == class).copied()
    }
    /// Unknown objects of these messages are errors which nobody has to hear.
    fn refuse_unknown(&self) -> Decoded<'a, ()> {
        match self.unknown {
            Some(_) => Err(Fault::Malformed("an unknown object")),
            None => Ok(()),
        }
    }

    fn session(&self) -> Decoded<'a, Session> {
        let [a, b, c, d, _, _, t1, t2, e1, e2, e3, e4] = self.need(object::SESSION)?.fixed()?;
        Ok(Session {
            endpoint: host(Ip4::new(a, b, c, d))?,
            tunnel: u16::from_be_bytes([t1, t2]),
            extended: u32::from_be_bytes([e1, e2, e3, e4]),
        })
    }
    fn hop(&self) -> Decoded<'a, RsvpHop> {
        let [a, b, c, d, h1, h2, h3, h4] = self.need(object::HOP)?.fixed()?;
        Ok(RsvpHop { address: host(Ip4::new(a, b, c, d))?, handle: u32::from_be_bytes([h1, h2, h3, h4]) })
    }
    fn refresh(&self) -> Decoded<'a, u32> {
        self.need(object::TIME_VALUES)?.number()
    }
    fn error(&self) -> Decoded<'a, ErrorSpec> {
        let [a, b, c, d, flags, code, v1, v2] = self.need(object::ERROR_SPEC)?.fixed()?;
        let error = Error { code, value: u16::from_be_bytes([v1, v2]) };
        Ok(ErrorSpec { node: Ip4::new(a, b, c, d), flags, error })
    }
    /// `None` for styles which are not for LSPs with explicit routes.
    fn style(&self) -> Decoded<'a, Option<Style>> {
        // Reserved bits are ignored.
        let bits = self.need(object::STYLE)?.number()? as u16 & 0x1f;
        Ok([Style::Fixed, Style::Shared].into_iter().find(|s| s.bits() == bits))
    }
    fn known_style(&self) -> Decoded<'a, Style> {
        self.style()?.ok_or(Fault::Malformed("unknown style"))
    }
    fn passed(&self) -> Objects<'a> {
        let mut passed = Objects::default();
        self.objects.iter().filter(|o| o.passes).for_each(|o| passed.push(o.raw));
        passed
    }

    /// Senders with what belongs to each of them, and unknown objects which belong to none
    /// (RFC 3209 3.2).
    fn filters(&self) -> Decoded<'a, (Vec<Filter<'a>>, Objects<'a>)> {
        let (mut filters, mut common) = (Vec::<Filter<'a>>::new(), Objects::default());
        let mut flow: &[u8] = &[];
        for o in &self.objects {
            let last = filters.last_mut();
            match (o.kind, last) {
                (object::FLOWSPEC, _) => flow = o.raw,
                (object::FILTER_SPEC, _) => filters.push(Filter {
                    flow,
                    sender: sender(o)?,
                    label: None,
                    record: None,
                    passed: Objects::default(),
                }),
                (object::LABEL, Some(f)) if f.label.is_none() => f.label = Some(o.number()?),
                (object::RECORD_ROUTE, Some(f)) if f.record.is_none() => f.record = Some(record(o)?),
                (_, Some(f)) if o.passes => f.passed.push(o.raw),
                (_, None) if o.passes => common.push(o.raw),
                _ => {}
            }
        }
        if filters.is_empty() {
            return Err(Fault::Malformed("no sender"));
        }
        Ok((filters, common))
    }

    /// An answer to Path.
    fn refuse_path(&self, error: Error) -> Fault<'a> {
        let about = [object::SENDER_TEMPLATE, object::SENDER_TSPEC, object::ADSPEC];
        self.refuse(error, true, &about.map(|k| self.of_class(k >> 8)))
    }
    /// An answer to Resv. It has one flow descriptor, with all senders of a shared reservation.
    fn refuse_resv(&self, error: Error) -> Fault<'a> {
        let is_shared = self.style() == Ok(Some(Style::Shared));
        let filters = self.objects.iter().filter(|o| o.kind >> 8 == object::FILTER_SPEC >> 8);
        let filters = filters.take(if is_shared { usize::MAX } else { 1 }).copied().map(Some);
        let style = [object::STYLE, object::FLOWSPEC].map(|k| self.of_class(k >> 8));
        self.refuse(error, false, &style.into_iter().chain(filters).collect::<Vec<_>>())
    }
    fn refuse(&self, error: Error, is_path: bool, objects: &[Option<Object<'a>>]) -> Fault<'a> {
        let (from, session) = match (self.hop(), self.of_class(object::SESSION >> 8)) {
            (Ok(from), Some(session)) => (from, session.raw),
            // There is nobody who could be told.
            _ => return Fault::Malformed("a required object is missing"),
        };
        let mut about = Objects::default();
        objects.iter().flatten().for_each(|o| about.push(o.raw));
        Fault::Refused(Refusal { error, from, is_path, session, about })
    }

    fn path(&self, ttl: u8) -> Decoded<'a, Path<'a>> {
        if let Some(e) = self.unknown {
            return Err(self.refuse_path(e));
        }
        let path = Path {
            ttl,
            session: self.session()?,
            hop: self.hop()?,
            refresh: self.refresh()?,
            route: self.find(object::EXPLICIT_ROUTE).map(|o| o.data()),
            l3pid: self.label_request()?,
            attribute: self.attribute()?,
            passed: self.passed(),
            sender: sender(&self.need(object::SENDER_TEMPLATE)?)?,
            traffic: self.need(object::SENDER_TSPEC)?.raw,
            adspec: self.find(object::ADSPEC).map(|o| o.raw),
            record: self.find(object::RECORD_ROUTE).map(|o| record(&o)).transpose()?,
        };
        if Bucket::parse(path.traffic).is_none() {
            return Err(self.refuse_path(Error::BAD_TSPEC));
        }
        if path.adspec.is_some_and(|a| advertise(a, u32::MAX).is_none()) {
            return Err(self.refuse_path(Error::BAD_ADSPEC));
        }
        if path.route.is_some_and(|r| Steps::new(r).is_none()) {
            return Err(self.refuse_path(Error::BAD_ROUTE));
        }
        Ok(path)
    }
    /// The protocol in the LSP. We have no labels for ATM and frame relay (RFC 3209 4.2.4).
    fn label_request(&self) -> Decoded<'a, u16> {
        if [object::LABEL_REQUEST_ATM, object::LABEL_REQUEST_FRAME_RELAY]
            .iter()
            .any(|k| self.find(*k).is_some())
        {
            return Err(self.refuse_path(Error::NO_LABEL));
        }
        self.need(object::LABEL_REQUEST)?.number().map(|n| n as u16)
    }
    fn attribute(&self) -> Decoded<'a, Option<&'a [u8]>> {
        let Some(o) = self.of_class(object::ATTRIBUTE >> 8) else { return Ok(None) };
        match Attribute::parse(o.raw) {
            Some(_) => Ok(Some(o.raw)),
            None => Err(Fault::Malformed("a name longer than its object")),
        }
    }

    fn resv(&self, ttl: u8) -> Decoded<'a, Resv<'a>> {
        if let Some(e) = self.unknown {
            return Err(self.refuse_resv(e));
        }
        let (session, hop, refresh) = (self.session()?, self.hop()?, self.refresh()?);
        let Some(style) = self.style()? else { return Err(self.refuse_resv(Error::UNKNOWN_STYLE)) };
        let (filters, passed) = self.filters()?;
        if filters.iter().any(|f| f.flow.is_empty() || f.label.is_none()) {
            return Err(Fault::Malformed("a sender without a label or a flowspec"));
        }
        let confirm = self.find(object::RESV_CONFIRM).map(|o| self.address(&o)).transpose()?;
        Ok(Resv { ttl, session, hop, refresh, confirm, passed, style, filters })
    }
    fn address(&self, o: &Object<'a>) -> Decoded<'a, Ip4> {
        o.fixed().and_then(|a| host(Ip4::from_bytes(a)))
    }

    fn path_err(&self, ttl: u8) -> Decoded<'a, PathErr<'a>> {
        self.refuse_unknown()?;
        let (mut passed, mut traffic) = (Objects::default(), Objects::default());
        for o in &self.objects {
            match o.kind {
                object::SENDER_TSPEC | object::ADSPEC => traffic.push(o.raw),
                // The rest of a bad route (RFC 3209 4.3.6)
                object::EXPLICIT_ROUTE => passed.push(o.raw),
                _ if o.passes => passed.push(o.raw),
                _ => {}
            }
        }
        let sender = sender(&self.need(object::SENDER_TEMPLATE)?)?;
        Ok(PathErr { ttl, session: self.session()?, error: self.error()?, passed, sender, traffic })
    }
    fn resv_err(&self, ttl: u8) -> Decoded<'a, ResvErr<'a>> {
        self.refuse_unknown()?;
        let (session, hop, error) = (self.session()?, self.hop()?, self.error()?);
        let style = self.known_style()?;
        let (filters, passed) = self.filters()?;
        Ok(ResvErr { ttl, session, hop, error, passed, style, filters })
    }
    fn path_tear(&self, ttl: u8) -> Decoded<'a, PathTear<'a>> {
        self.refuse_unknown()?;
        let sender = sender(&self.need(object::SENDER_TEMPLATE)?)?;
        Ok(PathTear { ttl, session: self.session()?, hop: self.hop()?, passed: self.passed(), sender })
    }
    fn resv_tear(&self, ttl: u8) -> Decoded<'a, ResvTear<'a>> {
        self.refuse_unknown()?;
        let (session, hop, style) = (self.session()?, self.hop()?, self.known_style()?);
        let (filters, passed) = self.filters()?;
        Ok(ResvTear { ttl, session, hop, passed, style, filters })
    }
    fn resv_conf(&self, ttl: u8) -> Decoded<'a, ResvConf<'a>> {
        self.refuse_unknown()?;
        let (session, error, style) = (self.session()?, self.error()?, self.known_style()?);
        let confirm = self.address(&self.need(object::RESV_CONFIRM)?)?;
        let (filters, passed) = self.filters()?;
        Ok(ResvConf { ttl, session, error, confirm, passed, style, filters })
    }
    fn hello(&self, ttl: u8) -> Decoded<'a, Hello> {
        self.refuse_unknown()?;
        let request = self.find(object::HELLO_REQUEST);
        let o = request.map_or_else(|| self.need(object::HELLO_ACK), Ok)?;
        let [a, b, c, d, e, f, g, h] = o.fixed()?;
        Ok(Hello {
            ttl,
            is_request: request.is_some(),
            source: u32::from_be_bytes([a, b, c, d]),
            destination: u32::from_be_bytes([e, f, g, h]),
        })
    }
}

/// An address which a router can have.
fn host<'a>(a: Ip4) -> Decoded<'a, Ip4> {
    match a.is_unicast() && !a.is_zero() {
        true => Ok(a),
        false => Err(Fault::Malformed("an illegal address")),
    }
}
fn sender<'a>(o: &Object<'a>) -> Decoded<'a, Sender> {
    let [a, b, c, d, _, _, l1, l2] = o.fixed()?;
    Ok(Sender { address: host(Ip4::new(a, b, c, d))?, lsp: u16::from_be_bytes([l1, l2]) })
}
fn record<'a>(o: &Object<'a>) -> Decoded<'a, &'a [u8]> {
    Records::new(o.data()).map(|_| o.data()).ok_or(Fault::Malformed("a damaged recorded route"))
}

impl<'a> Attribute<'a> {
    /// Contents of a whole SESSION_ATTRIBUTE object. `None` when its name is longer than the object.
    pub fn parse(raw: &'a [u8]) -> Option<Attribute<'a>> {
        let mut r = Reader::new(raw);
        r.skip(2).ok()?;
        let mut read = || {
            let groups = match r.u16()? {
                object::ATTRIBUTE_GROUPS => Some([r.u32()?, r.u32()?, r.u32()?]),
                _ => None,
            };
            let [setup, hold, flags, len] = r.array()?;
            Ok::<_, Short>(Attribute { setup, hold, flags, name: r.bytes(len.into())?, groups })
        };
        read().ok()
    }
}
