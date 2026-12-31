//! Writing of messages and their packing into PDUs.

use super::decode::{
    HELLO_REQUEST, HELLO_TARGETED, HELLO_TTL_SECURITY, INIT_LOOP_DETECTION, INIT_ON_DEMAND,
    LEARN_FROM_NETWORK, STATE_ON,
};
use super::*;
use bird_lib::bytes::{put_u16, PutBytes};

/// Packs messages into PDUs. The octets of all PDUs wait here one after another.
///
/// ldpd of FRR drops the rest of a PDU after an advisory error, for example after a class or a
/// code which it does not know. So only messages about labels of networks of one family are
/// together, and every other message has a PDU of its own.
pub struct Writer {
    id: LdpId,
    /// The longest PDU, as its length field counts.
    max: usize,
    out: Vec<u8>,
    /// Beginning of the last PDU, and the family of its networks when it may get more messages.
    last: usize,
    group: Option<Family>,
    next_id: u32,
}

impl Writer {
    pub fn new(id: LdpId) -> Writer {
        Writer { id, max: MAX_PDU.into(), out: vec![], last: 0, group: None, next_id: 1 }
    }
    pub fn set_max(&mut self, max: usize) {
        self.max = max;
        self.group = None;
    }
    pub fn len(&self) -> usize {
        self.out.len()
    }
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }
    /// All PDUs which wait.
    pub fn take(&mut self) -> Vec<u8> {
        self.group = None;
        std::mem::take(&mut self.out)
    }
    /// Append a message and return its identifier.
    pub fn push(&mut self, body: &Body) -> u32 {
        let id = self.next_id;
        // Zero means "no message" in the Status TLV.
        self.next_id = self.next_id.checked_add(1).unwrap_or(1);
        let group = match body {
            Body::Label(LabelMessage { fec: Fec::Nets(nets), .. }) => {
                nets.first().map(|n| Family::of(n.prefix()))
            }
            _ => None,
        };
        let start = self.out.len();
        write_message(&mut self.out, id, body);
        let len = self.out.len() - start;
        let has_space = self.out.len() - self.last - PDU_PREFIX <= self.max;
        if group.is_none() || group != self.group || !has_space {
            debug_assert!(len + LDP_ID_LEN <= self.max, "a message of {len} octets");
            let mut header = [0; PDU_PREFIX + LDP_ID_LEN];
            put_u16(&mut header, VERSION);
            header[4..8].copy_from_slice(&self.id.router.to_be_bytes());
            put_u16(&mut header[8..], self.id.space);
            self.out.splice(start..start, header);
            self.last = start;
            self.group = group;
        }
        let len = self.out.len() - self.last - PDU_PREFIX;
        put_u16(&mut self.out[self.last + 2..], len as u16);
        id
    }
    /// How many addresses have space in one message.
    pub fn max_addresses(&self, family: Family) -> usize {
        let size = match family {
            Family::Ip4 => 4,
            Family::Ip6 => 16,
        };
        (self.max - LDP_ID_LEN - MESSAGE_HEADER - TLV_HEADER - 2) / size
    }
}

/// One message as a datagram.
pub fn datagram(sender: LdpId, body: &Body) -> Vec<u8> {
    let mut w = Writer::new(sender);
    w.push(body);
    w.take()
}

fn write_message(out: &mut Vec<u8>, id: u32, body: &Body) {
    let start = out.len();
    out.p16(kind_of(body));
    out.p16(0);
    out.p32(id);
    match body {
        Body::Notification(n) => notification(out, n),
        Body::Hello(h) => hello(out, h),
        Body::Init(i) => init(out, i),
        Body::KeepAlive => {}
        Body::Capability(all) => all.iter().for_each(|c| capability(out, *c)),
        Body::Address(a) => address(out, a),
        Body::Label(m) => label(out, m),
    }
    let len = out.len() - start - 4;
    put_u16(&mut out[start + 2..], len as u16);
}

fn kind_of(body: &Body) -> u16 {
    match body {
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

fn tlv(out: &mut Vec<u8>, code: u16, value: impl FnOnce(&mut Vec<u8>)) {
    out.p16(code);
    let start = out.len();
    out.p16(0);
    value(out);
    let len = out.len() - start - 2;
    put_u16(&mut out[start..], len as u16);
}

fn event(out: &mut Vec<u8>, code: u16, e: &Event) {
    tlv(out, code, |out| {
        out.p32(e.status.0);
        out.p32(e.message);
        out.p16(e.kind);
    });
}

fn notification(out: &mut Vec<u8>, n: &Notification) {
    event(out, tlv::STATUS, &n.event);
    if let Some(code) = n.extended {
        tlv(out, tlv::EXTENDED_STATUS, |out| out.p32(code));
    }
    let returned = [
        (tlv::RETURNED_PDU, &n.pdu),
        (tlv::RETURNED_MESSAGE, &n.message),
        (tlv::U | tlv::RETURNED_TLVS, &n.tlvs),
    ];
    for (code, data) in returned {
        if let Some(data) = data {
            tlv(out, code, |out| out.put(data));
        }
    }
    if let Some(classes) = &n.fec {
        fec(out, classes);
    }
    if let Some(id) = n.request {
        tlv(out, tlv::REQUEST_ID, |out| out.p32(id));
    }
}

fn flag(is_set: bool, bit: u8) -> u8 {
    if is_set {
        bit
    } else {
        0
    }
}

fn hello(out: &mut Vec<u8>, h: &Hello) {
    tlv(out, tlv::COMMON_HELLO, |out| {
        out.p16(h.hold);
        out.p8(flag(h.targeted, HELLO_TARGETED)
            | flag(h.request, HELLO_REQUEST)
            | flag(h.ttl_security, HELLO_TTL_SECURITY));
        out.p8(0);
    });
    if let Some(a) = h.transport {
        tlv(out, tlv::IP4_TRANSPORT, |out| out.p_ip4(a));
    }
    if let Some(a) = h.transport6 {
        tlv(out, tlv::IP6_TRANSPORT, |out| out.p_ip6(a));
    }
    if let Some(n) = h.sequence {
        tlv(out, tlv::SEQUENCE, |out| out.p32(n));
    }
}

fn init(out: &mut Vec<u8>, i: &Init) {
    tlv(out, tlv::COMMON_SESSION, |out| {
        out.p16(VERSION);
        out.p16(i.keepalive);
        out.p8(flag(i.on_demand, INIT_ON_DEMAND) | flag(i.loop_detection, INIT_LOOP_DETECTION));
        out.p8(i.path_limit);
        out.p16(i.max_pdu);
        out.p32(i.receiver.router);
        out.p16(i.receiver.space);
    });
    if let Some(r) = i.restart {
        tlv(out, tlv::U | tlv::FT_SESSION, |out| {
            out.p16(LEARN_FROM_NETWORK);
            out.p16(0);
            out.p32(r.reconnect);
            out.p32(r.recovery);
        });
    }
    i.capabilities.iter().for_each(|c| capability(out, *c));
}

fn capability(out: &mut Vec<u8>, c: Capability) {
    let code = match c {
        Capability::Dynamic => tlv::DYNAMIC_CAPABILITY,
        Capability::TypedWildcard => tlv::TYPED_WILDCARD,
        Capability::UnknownNotification => tlv::UNKNOWN_NOTIFICATION,
    };
    tlv(out, tlv::U | code, |out| out.p8(STATE_ON));
}

fn address(out: &mut Vec<u8>, m: &AddressMessage) {
    tlv(out, tlv::ADDRESS_LIST, |out| {
        out.p16(m.family as u16);
        for a in &m.addresses {
            match m.family {
                Family::Ip4 => out.p_ip4(a.to_ip4()),
                Family::Ip6 => out.p_ip6(a.to_ip6()),
            }
        }
    });
}

/// The order is that of the figures in RFC 5036. FRR wants the label right after the class.
fn label(out: &mut Vec<u8>, m: &LabelMessage) {
    fec(out, &m.fec);
    if let Some(l) = m.label {
        tlv(out, tlv::LABEL, |out| out.p32(l));
    }
    if let Some(id) = m.request {
        tlv(out, tlv::REQUEST_ID, |out| out.p32(id));
    }
    if let Some(n) = m.hops {
        tlv(out, tlv::HOP_COUNT, |out| out.p8(n));
    }
    if let Some(path) = &m.path {
        tlv(out, tlv::PATH_VECTOR, |out| path.iter().for_each(|r| out.p32(*r)));
    }
    if let Some(e) = &m.event {
        // Who does not expect it in this message may ignore it.
        event(out, tlv::U | tlv::STATUS, e);
    }
    out.put(&m.unknown);
}

fn fec(out: &mut Vec<u8>, classes: &Fec) {
    tlv(out, tlv::FEC, |out| match classes {
        Fec::All => out.p8(element::WILDCARD),
        Fec::Family(f) => {
            out.p8(element::TYPED_WILDCARD);
            out.p8(element::PREFIX);
            // The text of RFC 5918 6 has two octets for the length, its erratum 2474 one.
            out.p8(2);
            out.p16(*f as u16);
        }
        Fec::Nets(nets) => nets.iter().for_each(|n| prefix(out, n)),
    });
}

fn prefix(out: &mut Vec<u8>, net: &NetAddr) {
    let family = Family::of(net.prefix());
    out.p8(element::PREFIX);
    out.p16(family as u16);
    out.p8(net.pxlen());
    let len = usize::from(net.pxlen()).div_ceil(8);
    match family {
        Family::Ip4 => out.put(&net.prefix().to_ip4().octets()[..len]),
        Family::Ip6 => out.put(&net.prefix().to_ip6().octets()[..len]),
    }
}
