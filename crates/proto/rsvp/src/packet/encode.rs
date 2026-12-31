//! Writing of messages, with objects in the order of RFC 3209 3.1 and 3.2.

use super::traffic::ended_traffic;
use super::*;
use bird_lib::bytes::{put_u16, PutBytes};
use bird_lib::checksum::ipsum;

struct Writer(Vec<u8>);

impl Writer {
    fn new(kind: u8) -> Writer {
        let mut out = Vec::with_capacity(256);
        out.put(&[VERSION << 4, kind, 0, 0, 0, 0, 0, 0]);
        Writer(out)
    }
    fn object(mut self, kind: u16, contents: &[u8]) -> Writer {
        self.0.p16((OBJECT_HEADER + contents.len()) as u16);
        self.0.p16(kind);
        self.0.put(contents);
        self
    }
    fn number(self, kind: u16, n: u32) -> Writer {
        self.object(kind, &n.to_be_bytes())
    }
    /// An object which has its header already, or nothing.
    fn raw(mut self, object: &[u8]) -> Writer {
        self.0.put(object);
        self
    }
    fn objects(self, all: &Objects<'_>) -> Writer {
        all.0.iter().fold(self, |w, o| w.raw(o))
    }
    /// An object which may be missing, without its header.
    fn optional(self, kind: u16, contents: Option<&[u8]>) -> Writer {
        match contents {
            Some(c) => self.object(kind, c),
            None => self,
        }
    }

    fn session(self, s: &Session) -> Writer {
        let mut c = Vec::with_capacity(12);
        c.p_ip4(s.endpoint);
        c.p32(s.tunnel.into());
        c.p32(s.extended);
        self.object(object::SESSION, &c)
    }
    fn hop(self, h: &RsvpHop) -> Writer {
        let mut c = Vec::with_capacity(8);
        c.p_ip4(h.address);
        c.p32(h.handle);
        self.object(object::HOP, &c)
    }
    fn sender(self, kind: u16, s: &Sender) -> Writer {
        let mut c = Vec::with_capacity(8);
        c.p_ip4(s.address);
        c.p32(s.lsp.into());
        self.object(kind, &c)
    }
    fn error(self, e: &ErrorSpec) -> Writer {
        let mut c = Vec::with_capacity(8);
        c.p_ip4(e.node);
        c.put(&[e.flags, e.error.code]);
        c.p16(e.error.value);
        self.object(object::ERROR_SPEC, &c)
    }
    /// Style and flow descriptors. A flowspec is written once for all senders which have it.
    fn filters(self, style: Style, filters: &[Filter<'_>]) -> Writer {
        let mut w = self.number(object::STYLE, style.bits().into());
        let mut flow: &[u8] = &[];
        for f in filters {
            if f.flow != flow {
                flow = f.flow;
                w = w.raw(flow);
            }
            w = w.sender(object::FILTER_SPEC, &f.sender);
            if let Some(l) = f.label {
                w = w.number(object::LABEL, l);
            }
            w = w.optional(object::RECORD_ROUTE, f.record).objects(&f.passed);
        }
        w
    }

    fn finish(self, ttl: u8) -> Vec<u8> {
        let mut out = self.0;
        out[4] = ttl;
        // A longer one is not sent.
        let len = u16::try_from(out.len()).unwrap_or(u16::MAX);
        put_u16(&mut out[6..], len);
        // Zero would mean that there is no checksum. Both numbers are the same for the receiver.
        let sum = match ipsum(&[&out]) {
            0 => 0xffff,
            sum => sum,
        };
        put_u16(&mut out[2..], sum);
        out
    }
}

/// Octets of a filter in Resv: sender and label, without what else may be there.
pub(crate) const FILTER_LEN: usize = 12 + 8;
/// The same for a whole Resv without filters, flowspec and optional objects.
pub(crate) const RESV_LEN: usize = HEADER + 16 + 12 + 8 + 8;

impl Path<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new(kind::PATH)
            .session(&self.session)
            .hop(&self.hop)
            .number(object::TIME_VALUES, self.refresh)
            .optional(object::EXPLICIT_ROUTE, self.route)
            .number(object::LABEL_REQUEST, self.l3pid.into())
            .raw(self.attribute.unwrap_or_default())
            .objects(&self.passed)
            .sender(object::SENDER_TEMPLATE, &self.sender)
            .raw(self.traffic)
            .raw(self.adspec.unwrap_or_default())
            .optional(object::RECORD_ROUTE, self.record)
            .finish(self.ttl)
    }
}
impl Resv<'_> {
    pub fn encode(&self) -> Vec<u8> {
        let w = Writer::new(kind::RESV)
            .session(&self.session)
            .hop(&self.hop)
            .number(object::TIME_VALUES, self.refresh);
        let w = match self.confirm {
            Some(a) => w.number(object::RESV_CONFIRM, a.0),
            None => w,
        };
        w.objects(&self.passed).filters(self.style, &self.filters).finish(self.ttl)
    }
}
impl PathErr<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new(kind::PATH_ERR)
            .session(&self.session)
            .error(&self.error)
            .objects(&self.passed)
            .sender(object::SENDER_TEMPLATE, &self.sender)
            .objects(&self.traffic)
            .finish(self.ttl)
    }
}
impl ResvErr<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new(kind::RESV_ERR)
            .session(&self.session)
            .hop(&self.hop)
            .error(&self.error)
            .objects(&self.passed)
            .filters(self.style, &self.filters)
            .finish(self.ttl)
    }
}
impl PathTear<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new(kind::PATH_TEAR)
            .session(&self.session)
            .hop(&self.hop)
            .objects(&self.passed)
            .sender(object::SENDER_TEMPLATE, &self.sender)
            .raw(&ended_traffic())
            .finish(self.ttl)
    }
}
impl ResvTear<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new(kind::RESV_TEAR)
            .session(&self.session)
            .hop(&self.hop)
            .objects(&self.passed)
            .filters(self.style, &self.filters)
            .finish(self.ttl)
    }
}
impl ResvConf<'_> {
    pub fn encode(&self) -> Vec<u8> {
        Writer::new(kind::RESV_CONF)
            .session(&self.session)
            .error(&self.error)
            .number(object::RESV_CONFIRM, self.confirm.0)
            .objects(&self.passed)
            .filters(self.style, &self.filters)
            .finish(self.ttl)
    }
}
impl Hello {
    pub fn encode(&self) -> Vec<u8> {
        let mut c = Vec::with_capacity(8);
        c.p32(self.source);
        c.p32(self.destination);
        let kind = if self.is_request { object::HELLO_REQUEST } else { object::HELLO_ACK };
        Writer::new(kind::HELLO).object(kind, &c).finish(self.ttl)
    }
}
impl Message<'_> {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            Message::Path(m) => m.encode(),
            Message::Resv(m) => m.encode(),
            Message::PathErr(m) => m.encode(),
            Message::ResvErr(m) => m.encode(),
            Message::PathTear(m) => m.encode(),
            Message::ResvTear(m) => m.encode(),
            Message::ResvConf(m) => m.encode(),
            Message::Hello(m) => m.encode(),
        }
    }
}

impl Refusal<'_> {
    /// The answer from this address of ours. An answer to Resv returns the handle of the hop.
    pub fn answer(&self, node: Ip4, ttl: u8) -> Vec<u8> {
        let error = ErrorSpec { node, flags: 0, error: self.error };
        let w = Writer::new(if self.is_path { kind::PATH_ERR } else { kind::RESV_ERR }).raw(self.session);
        let w = if self.is_path { w } else { w.hop(&RsvpHop { address: node, handle: self.from.handle }) };
        w.error(&error).objects(&self.about).finish(ttl)
    }
}

impl Attribute<'_> {
    /// A whole SESSION_ATTRIBUTE object. A name has at most 255 octets.
    pub fn encode(&self) -> Vec<u8> {
        let name = &self.name[..self.name.len().min(u8::MAX.into())];
        let mut c = Vec::with_capacity(16 + name.len() + 3);
        self.groups.iter().flatten().for_each(|g| c.p32(*g));
        c.put(&[self.setup, self.hold, self.flags, name.len() as u8]);
        c.put(name);
        c.resize(c.len().next_multiple_of(4), 0);
        let kind = if self.groups.is_some() { object::ATTRIBUTE_GROUPS } else { object::ATTRIBUTE };
        let mut out = Vec::with_capacity(OBJECT_HEADER + c.len());
        out.p16((OBJECT_HEADER + c.len()) as u16);
        out.p16(kind);
        out.put(&c);
        out
    }
}

/// A whole EXPLICIT_ROUTE object for the passed objects of PathErr.
pub(crate) fn explicit_route(steps: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(OBJECT_HEADER + steps.len());
    out.p16((OBJECT_HEADER + steps.len()) as u16);
    out.p16(object::EXPLICIT_ROUTE);
    out.put(steps);
    out
}
