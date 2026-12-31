//! Reading of PDUs and messages. Nothing here depends on the state of a session: a message is
//! understood, or there is a [`Fault`] with the status which RFC 5036 3.5.1.2 has for it.

use super::*;
use bird_lib::bytes::Reader;

/// Shortest PDU: the identifier and an empty message.
const MIN_PDU: usize = LDP_ID_LEN + MESSAGE_HEADER;
/// Everything about graceful restart is as RFC 3478 says (the flag L), and not as RFC 3479.
pub(super) const LEARN_FROM_NETWORK: u16 = 1;
/// The capability is announced and not withdrawn.
pub(super) const STATE_ON: u8 = 0x80;

pub(super) const HELLO_TARGETED: u8 = 0x80;
pub(super) const HELLO_REQUEST: u8 = 0x40;
pub(super) const HELLO_TTL_SECURITY: u8 = 0x20;
pub(super) const INIT_ON_DEMAND: u8 = 0x80;
pub(super) const INIT_LOOP_DETECTION: u8 = 0x40;

/// A message or a part of a PDU which cannot be used.
#[derive(Clone, PartialEq, Debug)]
pub struct Fault {
    pub event: Event,
    /// The TLV which was not understood.
    pub tlv: Option<Vec<u8>>,
    /// The message is unknown, and its sender says that this does not matter (the bit U).
    pub is_quiet: bool,
}

/// What is wrong with the contents of a message.
struct Problem {
    status: Status,
    tlv: Option<Vec<u8>>,
}
impl From<Status> for Problem {
    fn from(status: Status) -> Problem {
        Problem { status, tlv: None }
    }
}
type Decoded<T> = Result<T, Problem>;

/// A PDU, which is read by its iterator. After an error of the length of a message, there are no
/// more messages.
#[derive(Clone, Debug)]
pub struct Pdu<'a> {
    pub sender: LdpId,
    messages: Reader<'a>,
}

/// The first PDU of the data with its whole length, `None` when it is not complete. Its length
/// field may have up to `max`.
pub fn first_pdu(data: &[u8], max: usize) -> Result<Option<(Pdu<'_>, usize)>, Status> {
    let mut r = Reader::new(data);
    let Ok(version) = r.u16() else { return Ok(None) };
    if version != VERSION {
        return Err(Status::BAD_VERSION);
    }
    let Ok(len) = r.u16() else { return Ok(None) };
    let len = usize::from(len);
    if !(MIN_PDU..=max).contains(&len) {
        return Err(Status::BAD_PDU_LENGTH);
    }
    let Ok(mut messages) = r.sub(len) else { return Ok(None) };
    let sender = ldp_id(&mut messages).ok_or(Status::BAD_PDU_LENGTH)?;
    Ok(Some((Pdu { sender, messages }, PDU_PREFIX + len)))
}

fn ldp_id(r: &mut Reader<'_>) -> Option<LdpId> {
    Some(LdpId { router: r.u32().ok()?, space: r.u16().ok()? })
}

impl Iterator for Pdu<'_> {
    type Item = Result<Message, Fault>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.messages.is_empty() {
            return None;
        }
        let r = &mut self.messages;
        let code = r.u16().unwrap_or(0);
        let kind = code & !tlv::U;
        let len = r.u16().map_or(usize::MAX, usize::from);
        // The identifier is wanted for the notification, also when the length is wrong.
        let id = r.clone().u32().unwrap_or(0);
        let fault = |p: Problem| Fault {
            event: Event { status: p.status, message: id, kind },
            tlv: p.tlv,
            is_quiet: p.status == Status::UNKNOWN_MESSAGE && code & tlv::U != 0,
        };
        let message = r.sub(len).and_then(|mut m| m.skip(4).map(|()| m));
        let Ok(message) = message else {
            self.messages = Reader::new(&[]);
            return Some(Err(fault(Status::BAD_MESSAGE_LENGTH.into())));
        };
        Some(body(kind, message).map(|body| Message { id, body }).map_err(fault))
    }
}

struct Tlv<'a> {
    /// The type with the bits U and F.
    code: u16,
    /// The whole TLV.
    raw: &'a [u8],
}

impl<'a> Tlv<'a> {
    fn next(r: &mut Reader<'a>) -> Decoded<Option<Tlv<'a>>> {
        let rest = r.rest();
        if rest.is_empty() {
            return Ok(None);
        }
        let mut read = || {
            let code = r.u16()?;
            let len = r.u16()?;
            r.skip(len.into())?;
            Ok((code, TLV_HEADER + usize::from(len)))
        };
        let (code, len) = read().map_err(|_: bird_lib::bytes::Short| Status::BAD_TLV_LENGTH)?;
        Ok(Some(Tlv { code, raw: &rest[..len] }))
    }
    fn kind(&self) -> u16 {
        self.code & !(tlv::U | tlv::F)
    }
    fn value(&self) -> &'a [u8] {
        &self.raw[TLV_HEADER..]
    }
    /// Value of a TLV which has always the same length.
    fn fixed<const N: usize>(&self) -> Decoded<[u8; N]> {
        self.value().try_into().map_err(|_| Status::BAD_TLV_LENGTH.into())
    }
    fn number(&self) -> Decoded<u32> {
        self.fixed().map(u32::from_be_bytes)
    }
    fn problem(&self, status: Status) -> Problem {
        Problem { status, tlv: Some(self.raw.to_vec()) }
    }
    /// The type has no meaning in this message.
    fn unknown(&self) -> Decoded<()> {
        if self.code & tlv::U != 0 {
            Ok(())
        } else {
            Err(self.problem(Status::UNKNOWN_TLV))
        }
    }
    /// The same in a message about capabilities (RFC 5561 6).
    fn unknown_capability(&self) -> Decoded<()> {
        self.unknown().map_err(|p| Problem { status: Status::UNSUPPORTED_CAPABILITY, ..p })
    }
}

fn body(kind: u16, r: Reader<'_>) -> Decoded<Body> {
    Ok(match kind {
        kind::NOTIFICATION => Body::Notification(notification(r)?),
        kind::HELLO => Body::Hello(hello(r)?),
        kind::INIT => Body::Init(init(r)?),
        kind::KEEPALIVE => {
            let mut r = r;
            while let Some(t) = Tlv::next(&mut r)? {
                t.unknown()?;
            }
            Body::KeepAlive
        }
        kind::CAPABILITY => Body::Capability(capabilities(r)?),
        kind::ADDRESS | kind::ADDRESS_WITHDRAW => Body::Address(address(kind, r)?),
        kind::MAPPING => Body::Label(label(LabelKind::Mapping, r)?),
        kind::REQUEST => Body::Label(label(LabelKind::Request, r)?),
        kind::WITHDRAW => Body::Label(label(LabelKind::Withdraw, r)?),
        kind::RELEASE => Body::Label(label(LabelKind::Release, r)?),
        kind::ABORT => Body::Label(label(LabelKind::Abort, r)?),
        _ => return Err(Status::UNKNOWN_MESSAGE.into()),
    })
}

fn event(t: &Tlv<'_>) -> Decoded<Event> {
    let [a, b, c, d, e, f, g, h, i, j] = t.fixed()?;
    Ok(Event {
        status: Status::from_wire(u32::from_be_bytes([a, b, c, d])),
        message: u32::from_be_bytes([e, f, g, h]),
        kind: u16::from_be_bytes([i, j]),
    })
}

fn notification(mut r: Reader<'_>) -> Decoded<Notification> {
    let mut found = None;
    let mut n = Notification::from(Event::from(Status::SUCCESS));
    while let Some(t) = Tlv::next(&mut r)? {
        match t.kind() {
            tlv::STATUS => found = Some(event(&t)?),
            tlv::EXTENDED_STATUS => n.extended = Some(t.number()?),
            tlv::RETURNED_PDU => n.pdu = Some(t.value().to_vec()),
            tlv::RETURNED_MESSAGE => n.message = Some(t.value().to_vec()),
            tlv::RETURNED_TLVS => n.tlvs = Some(t.value().to_vec()),
            tlv::FEC => n.fec = Some(fec(t.value())?),
            tlv::REQUEST_ID => n.request = Some(t.number()?),
            _ => t.unknown()?,
        }
    }
    n.event = found.ok_or(Status::MISSING_PARAMETERS)?;
    Ok(n)
}

fn hello(mut r: Reader<'_>) -> Decoded<Hello> {
    let mut common = None;
    let (mut transport, mut transport6, mut sequence) = (None, None, None);
    while let Some(t) = Tlv::next(&mut r)? {
        match t.kind() {
            tlv::COMMON_HELLO => {
                let [a, b, flags, _] = t.fixed()?;
                common = Some((u16::from_be_bytes([a, b]), flags));
            }
            tlv::IP4_TRANSPORT => transport = Some(Ip4::from_bytes(t.fixed()?)),
            tlv::IP6_TRANSPORT => transport6 = Some(Ip6::from_bytes(t.fixed()?)),
            tlv::SEQUENCE => sequence = Some(t.number()?),
            _ => t.unknown()?,
        }
    }
    let (hold, flags) = common.ok_or(Status::MISSING_PARAMETERS)?;
    Ok(Hello {
        hold,
        targeted: flags & HELLO_TARGETED != 0,
        request: flags & HELLO_REQUEST != 0,
        ttl_security: flags & HELLO_TTL_SECURITY != 0,
        transport,
        transport6,
        sequence,
    })
}

fn init(mut r: Reader<'_>) -> Decoded<Init> {
    let (mut common, mut restart, mut capabilities) = (None, None, vec![]);
    while let Some(t) = Tlv::next(&mut r)? {
        match t.kind() {
            tlv::COMMON_SESSION => common = Some(common_session(&t)?),
            tlv::FT_SESSION => restart = ft_session(&t)?.or(restart),
            _ => match capability(&t)? {
                // The state is always "on" here (RFC 5561 6).
                Some((c, _)) => add_capability(&mut capabilities, c, &t)?,
                None => t.unknown_capability()?,
            },
        }
    }
    let common = common.ok_or(Status::MISSING_PARAMETERS)?;
    Ok(Init { restart, capabilities, ..common })
}

fn common_session(t: &Tlv<'_>) -> Decoded<Init> {
    let value: [u8; 14] = t.fixed()?;
    let mut r = Reader::new(&value);
    let mut read = || {
        let version = r.u16().ok()?;
        let (keepalive, flags, path_limit) = (r.u16().ok()?, r.u8().ok()?, r.u8().ok()?);
        let init = Init {
            keepalive,
            on_demand: flags & INIT_ON_DEMAND != 0,
            loop_detection: flags & INIT_LOOP_DETECTION != 0,
            path_limit,
            max_pdu: r.u16().ok()?,
            receiver: ldp_id(&mut r)?,
            restart: None,
            capabilities: vec![],
        };
        Some((version, init))
    };
    let (version, init) = read().ok_or(Status::BAD_TLV_LENGTH)?;
    if version != VERSION {
        return Err(Status::BAD_VERSION.into());
    }
    Ok(init)
}

/// `None` for the procedures of RFC 3479, which we do not have.
fn ft_session(t: &Tlv<'_>) -> Decoded<Option<Restart>> {
    let [_, flags, _, _, a, b, c, d, e, f, g, h] = t.fixed()?;
    let restart =
        Restart { reconnect: u32::from_be_bytes([a, b, c, d]), recovery: u32::from_be_bytes([e, f, g, h]) };
    Ok((u16::from(flags) & LEARN_FROM_NETWORK != 0).then_some(restart))
}

/// A known capability with its state.
fn capability(t: &Tlv<'_>) -> Decoded<Option<(Capability, bool)>> {
    let c = match t.kind() {
        tlv::DYNAMIC_CAPABILITY => Capability::Dynamic,
        tlv::TYPED_WILDCARD => Capability::TypedWildcard,
        tlv::UNKNOWN_NOTIFICATION => Capability::UnknownNotification,
        _ => return Ok(None),
    };
    let [state] = t.fixed()?;
    Ok(Some((c, state & STATE_ON != 0)))
}

/// Each capability may be there once (RFC 5561 3).
fn add_capability(all: &mut Vec<Capability>, c: Capability, t: &Tlv<'_>) -> Decoded<()> {
    if all.contains(&c) {
        return Err(t.problem(Status::MALFORMED_TLV));
    }
    all.push(c);
    Ok(())
}

/// Capability message. It cannot change any of those which we know: they are announced at the
/// beginning of a session only (RFC 5561 9, RFC 5918 5, RFC 5919 3), so their state is not
/// interesting.
fn capabilities(mut r: Reader<'_>) -> Decoded<Vec<Capability>> {
    let mut all = vec![];
    while let Some(t) = Tlv::next(&mut r)? {
        match capability(&t)? {
            Some((c, _)) => add_capability(&mut all, c, &t)?,
            // It does not belong here and is ignored (RFC 5561 4).
            None if t.kind() == tlv::FT_SESSION => {}
            None => t.unknown_capability()?,
        }
    }
    Ok(all)
}

fn family(r: &mut Reader<'_>) -> Decoded<Family> {
    match r.u16() {
        Ok(1) => Ok(Family::Ip4),
        Ok(2) => Ok(Family::Ip6),
        Ok(_) => Err(Status::UNSUPPORTED_FAMILY.into()),
        Err(_) => Err(Status::MALFORMED_TLV.into()),
    }
}

fn address(kind: u16, mut r: Reader<'_>) -> Decoded<AddressMessage> {
    let mut list = None;
    while let Some(t) = Tlv::next(&mut r)? {
        match t.kind() {
            tlv::ADDRESS_LIST => {
                let mut r = Reader::new(t.value());
                let family = family(&mut r)?;
                let mut addresses = vec![];
                while !r.is_empty() {
                    let a = match family {
                        Family::Ip4 => r.ip4().map(IpAddr::from),
                        Family::Ip6 => r.ip6().map(IpAddr::from),
                    };
                    addresses.push(a.map_err(|_| Status::MALFORMED_TLV)?);
                }
                list = Some((family, addresses));
            }
            _ => t.unknown()?,
        }
    }
    let (family, addresses) = list.ok_or(Status::MISSING_PARAMETERS)?;
    Ok(AddressMessage { withdraw: kind == kind::ADDRESS_WITHDRAW, family, addresses })
}

fn label(kind: LabelKind, mut r: Reader<'_>) -> Decoded<LabelMessage> {
    let mut classes = None;
    let mut m = LabelMessage::new(kind, Fec::All, None);
    while let Some(t) = Tlv::next(&mut r)? {
        match t.kind() {
            tlv::FEC => classes = Some(fec(t.value())?),
            tlv::LABEL => m.label = Some(label_value(&t)?),
            tlv::REQUEST_ID => m.request = Some(t.number()?),
            tlv::HOP_COUNT => m.hops = Some(t.fixed::<1>()?[0]),
            tlv::PATH_VECTOR => m.path = Some(path_vector(t.value())?),
            tlv::STATUS => m.event = Some(event(&t)?),
            _ => {
                t.unknown()?;
                if t.code & tlv::F != 0 {
                    m.unknown.extend_from_slice(t.raw);
                }
            }
        }
    }
    m.fec = classes.ok_or(Status::MISSING_PARAMETERS)?;
    let is_complete = match kind {
        LabelKind::Mapping => m.label.is_some(),
        LabelKind::Abort => m.request.is_some(),
        LabelKind::Request | LabelKind::Withdraw | LabelKind::Release => true,
    };
    if !is_complete {
        return Err(Status::MISSING_PARAMETERS.into());
    }
    check_fec(&m)?;
    Ok(m)
}

/// May the message have these classes?
fn check_fec(m: &LabelMessage) -> Decoded<()> {
    let is_withdrawal = matches!(m.kind, LabelKind::Withdraw | LabelKind::Release);
    match &m.fec {
        Fec::All if !is_withdrawal => Err(Status::UNKNOWN_FEC.into()),
        Fec::Family(_) if m.kind == LabelKind::Mapping => Err(Status::UNKNOWN_FEC.into()),
        Fec::Nets(nets) if m.kind != LabelKind::Mapping && nets.len() > 1 => {
            Err(Status::MALFORMED_TLV.into())
        }
        // An explicit null says which protocol is below it (RFC 3032 2.1).
        Fec::Nets(nets) if m.kind == LabelKind::Mapping => {
            let wrong = match m.label {
                Some(EXPLICIT_NULL) => Family::Ip6,
                Some(EXPLICIT_NULL6) => Family::Ip4,
                _ => return Ok(()),
            };
            match nets.iter().any(|n| Family::of(n.prefix()) == wrong) {
                true => Err(Status::MALFORMED_TLV.into()),
                false => Ok(()),
            }
        }
        _ => Ok(()),
    }
}

/// The figure in RFC 5036 3.4.2.1 has the label on the left, but everybody sends a number of 32
/// bits.
fn label_value(t: &Tlv<'_>) -> Decoded<u32> {
    match t.number()? {
        l @ (EXPLICIT_NULL | EXPLICIT_NULL6 | IMPLICIT_NULL | FIRST_LABEL..=LAST_LABEL) => Ok(l),
        _ => Err(t.problem(Status::MALFORMED_TLV)),
    }
}

fn path_vector(value: &[u8]) -> Decoded<Vec<u32>> {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return Err(Status::BAD_TLV_LENGTH.into());
    }
    Ok(value.chunks_exact(4).map(bird_lib::bytes::get_u32).collect())
}

fn fec(value: &[u8]) -> Decoded<Fec> {
    let malformed = |_| Status::MALFORMED_TLV;
    let mut r = Reader::new(value);
    let mut nets = SmallVec::new();
    let mut has_wildcard = false;
    while !r.is_empty() {
        match r.u8().map_err(malformed)? {
            element::WILDCARD => has_wildcard = true,
            element::PREFIX => nets.push(prefix(&mut r)?),
            // Other elements beside it are ignored (RFC 5918 4).
            element::TYPED_WILDCARD => return typed_wildcard(&mut r).map(Fec::Family),
            _ => return Err(Status::UNKNOWN_FEC.into()),
        }
    }
    match (has_wildcard, nets.len()) {
        (true, 0) => Ok(Fec::All),
        (false, 1..) => Ok(Fec::Nets(nets)),
        _ => Err(Status::MALFORMED_TLV.into()),
    }
}

fn prefix(r: &mut Reader<'_>) -> Decoded<NetAddr> {
    let family = family(r)?;
    let mut read = || {
        let len = r.u8().ok()?;
        let octets = r.bytes(usize::from(len).div_ceil(8)).ok()?;
        // The number of octets is limited by the longest prefix.
        let mut net = match family {
            Family::Ip4 => {
                let mut a = [0; 4];
                a.get_mut(..octets.len())?.copy_from_slice(octets);
                NetAddr::ip4(Ip4::from_bytes(a), len)
            }
            Family::Ip6 => {
                let mut a = [0; 16];
                a.get_mut(..octets.len())?.copy_from_slice(octets);
                NetAddr::ip6(Ip6::from_bytes(a), len)
            }
        };
        net.normalize();
        Some(net)
    };
    read().ok_or(Status::MALFORMED_TLV.into())
}

fn typed_wildcard(r: &mut Reader<'_>) -> Decoded<Family> {
    let malformed = |_| Status::MALFORMED_TLV;
    let class = r.u8().map_err(malformed)?;
    let len = r.u8().map_err(malformed)?;
    let mut info = r.sub(len.into()).map_err(malformed)?;
    if class != element::PREFIX {
        return Err(Status::UNKNOWN_FEC.into());
    }
    let family = family(&mut info)?;
    if !info.is_empty() {
        return Err(Status::MALFORMED_TLV.into());
    }
    Ok(family)
}
