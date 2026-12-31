"""Neighbor for LDP made by hand (RFC 5036), which knows the rules and breaks those it is told to.

    ldp = Speaker("192.0.2.9", node, ["to-b"], labels={"192.0.2.9/32": IMPLICIT_NULL}, hold=6)
    s = ldp.session("192.0.2.1")                    # waits until it is operational
    ldp.wait(lambda: s.labels.get("192.0.2.1/32"), "a label")
    ldp.releases = False                            # Withdraw is not answered from now on
    s.send(mapping("198.51.100.0/24", 5))           # a reserved label; send_raw() for any octets
    s.wait_closed(MALFORMED_VALUE)
    check(not ldp.problems, ldp.problems)           # what the other side has done wrong

A speaker answers mistakes of the other side as the RFC says. `MISTAKES` and `REFUSED` list them with
the right answers, for tests of others; `check_mistake` makes one. Messages are made of functions such as `mapping`; others and
damaged ones of `Message`, `Tlv` and `pdu`.
"""

import contextlib
import ipaddress
import socket
import struct
import time
from collections import defaultdict, namedtuple
from dataclasses import dataclass, field

from netlab import Failure, check
from scenarios._speaker import IP_MINTTL, IP_PKTINFO, IP_RECVTTL, TCP_MD5SIG, BaseSpeaker

PORT, ALL_ROUTERS = 646, "224.0.0.2"
IPV4, IPV6 = 1, 2
EXPLICIT_NULL, EXPLICIT_NULL_IP6, IMPLICIT_NULL = 0, 2, 3
# Before the end of the negotiation, and when 255 or less is proposed
DEFAULT_MAX_PDU = 4096
MAX_HOPS = 254
# Seconds for a neighbor which does not read
SEND_TIMEOUT = 10

# Messages
NOTIFICATION, HELLO, INITIALIZATION, KEEPALIVE = 0x0001, 0x0100, 0x0200, 0x0201
ADDRESS, ADDRESS_WITHDRAW = 0x0300, 0x0301
MAPPING, REQUEST, WITHDRAW, RELEASE, ABORT = 0x0400, 0x0401, 0x0402, 0x0403, 0x0404

# TLVs
FEC, ADDRESS_LIST, HOP_COUNT, PATH_VECTOR = 0x0100, 0x0101, 0x0103, 0x0104
LABEL, STATUS, EXTENDED_STATUS, RETURNED_PDU, RETURNED_MESSAGE, RETURNED_TLVS = 0x0200, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304
HELLO_PARAMETERS, TRANSPORT, CONFIGURATION, TRANSPORT_IP6 = 0x0400, 0x0401, 0x0402, 0x0403
SESSION_PARAMETERS, RESTART, REQUEST_ID = 0x0500, 0x0503, 0x0600
DYNAMIC_CAPABILITY, TYPED_WILDCARD, UNKNOWN_NOTIFICATION = 0x0506, 0x050B, 0x0603
CAPABILITIES = {DYNAMIC_CAPABILITY, TYPED_WILDCARD, UNKNOWN_NOTIFICATION}

# Status codes; the first bit of a fatal one is set.
FATAL = 1 << 31
BAD_LDP_ID, BAD_VERSION, BAD_PDU_LENGTH, BAD_MESSAGE_LENGTH = FATAL | 1, FATAL | 2, FATAL | 3, FATAL | 5
BAD_TLV_LENGTH, MALFORMED_VALUE, HOLD_EXPIRED, SHUTDOWN = FATAL | 7, FATAL | 8, FATAL | 9, FATAL | 0x0A
NO_HELLO, BAD_MODE, BAD_MAX_PDU, KEEPALIVE_EXPIRED, BAD_KEEPALIVE = FATAL | 0x10, FATAL | 0x11, FATAL | 0x12, FATAL | 0x14, FATAL | 0x18
SUCCESS, UNKNOWN_MESSAGE, UNKNOWN_TLV, LOOP_DETECTED, UNKNOWN_FEC, NO_ROUTE = 0, 4, 6, 0x0B, 0x0C, 0x0D
NO_LABELS, LABELS_AVAILABLE, REQUEST_ABORTED, MISSING_PARAMETERS, UNSUPPORTED_FAMILY = 0x0E, 0x0F, 0x15, 0x16, 0x17
UNSUPPORTED_CAPABILITY, END_OF_LIB = 0x2E, 0x2F


class Refused(Exception):
    """Received data deserve a Notification with this status, which returns some TLVs (RFC 5561 8)."""

    def __init__(self, status, text="", returned=()):
        super().__init__(f"status {status:#x} {text}")
        self.status, self.returned = status, returned


# Encoding and decoding of TLVs


@dataclass
class Tlv:
    kind: int
    data: bytes
    u: bool = False
    f: bool = False

    def encode(self):
        return struct.pack("!HH", self.u << 15 | self.f << 14 | self.kind, len(self.data)) + self.data

    @property
    def value(self):
        """The meaning of a known TLV, otherwise its octets."""
        return DECODERS[self.kind](self.data) if self.kind in DECODERS else self.data


SessionParameters = namedtuple("SessionParameters", "version keepalive flags loop_limit max_pdu receiver space")
ON_DEMAND, LOOP_DETECTION = 0x80, 0x40
HelloParameters = namedtuple("HelloParameters", "hold flags")
TARGETED, WANTS_TARGETED, GTSM = 0x8000, 0x4000, 0x2000
Status = namedtuple("Status", "code message_id message_type")
# What follows element 5 in RFC 5918 for all prefixes of a family
WILDCARDS = {"* ipv4": bytes([5, 2, 2, 0, 1]), "* ipv6": bytes([5, 2, 2, 0, 2]), "*": bytes([1])}


def packed(address):
    return ipaddress.ip_address(address).packed


def fec(*elements):
    """Elements are prefixes, `*`, `* ipv4` or `* ipv6` for all of them, or octets."""
    out = b""
    for e in elements:
        if isinstance(e, bytes):
            out += e
        elif e in WILDCARDS:
            out += WILDCARDS[e]
        else:
            n = ipaddress.ip_network(e)
            family = IPV4 if n.version == 4 else IPV6
            out += struct.pack("!BHB", 2, family, n.prefixlen) + n.network_address.packed[: (n.prefixlen + 7) // 8]
    return Tlv(FEC, out)


def label(number):
    """The figure in RFC 5036 3.4.2.1 has the label on the left side. All implementations use the
    whole field as a number."""
    return Tlv(LABEL, struct.pack("!I", number))


def address_list(addresses):
    family = IPV6 if addresses and ":" in addresses[0] else IPV4
    return Tlv(ADDRESS_LIST, struct.pack("!H", family) + b"".join(map(packed, addresses)))


def status(code, message_id=0, message_type=0, u=False):
    return Tlv(STATUS, struct.pack("!IIH", code, message_id, message_type), u)


def hop_count(n):
    return Tlv(HOP_COUNT, bytes([n]))


def path_vector(*routers):
    return Tlv(PATH_VECTOR, b"".join(map(packed, routers)))


def request_id(n):
    return Tlv(REQUEST_ID, struct.pack("!I", n))


def capability(kind, data=b"", state=True, u=True):
    return Tlv(kind, bytes([state << 7]) + data, u)


# A TLV which is too short for its value has a wrong length, see item 11 in section 7 of RFC 5036. A
# wrong value in the right space is malformed.


def exactly(size, data):
    if len(data) != size:
        raise Refused(BAD_TLV_LENGTH, f"{len(data)} octets instead of {size}")
    return data


def decode_prefix(data):
    """One prefix element, and what follows it."""
    if len(data) < 4:
        raise Refused(BAD_TLV_LENGTH, "short prefix")
    _, family, length = struct.unpack_from("!BHB", data)
    if family not in (IPV4, IPV6):
        raise Refused(UNSUPPORTED_FAMILY)
    size, octets = 4 if family == IPV4 else 16, (length + 7) // 8
    if length > size * 8:
        raise Refused(MALFORMED_VALUE, f"prefix of {length} bits")
    if len(data) < 4 + octets:
        raise Refused(BAD_TLV_LENGTH, "short prefix")
    address = ipaddress.ip_address(data[4 : 4 + octets].ljust(size, b"\0"))
    return str(ipaddress.ip_network((address, length), strict=False)), data[4 + octets :]


def decode_fec(data):
    elements = []
    while data:
        if data[0] == 2:
            element, data = decode_prefix(data)
        else:
            element = next((name for name, octets in WILDCARDS.items() if data.startswith(octets)), None)
            if not element:
                raise Refused(UNKNOWN_FEC)
            data = data[len(WILDCARDS[element]) :]
        elements.append(element)
    if not elements:
        raise Refused(BAD_TLV_LENGTH, "no element")
    if "*" in elements and len(elements) > 1:
        raise Refused(MALFORMED_VALUE, "the wildcard is not alone")
    # RFC 5918 4: others beside a typed wildcard are ignored.
    typed = [e for e in elements if e.startswith("* ")]
    return typed[:1] or elements


def decode_label(data):
    n = struct.unpack("!I", exactly(4, data))[0]
    if n not in (EXPLICIT_NULL, EXPLICIT_NULL_IP6, IMPLICIT_NULL) and not 16 <= n < 1 << 20:
        raise Refused(MALFORMED_VALUE, f"label {n}")
    return n


def decode_addresses(data):
    if len(data) < 2:
        raise Refused(BAD_TLV_LENGTH, "no address family")
    family, data = struct.unpack_from("!H", data)[0], data[2:]
    if family not in (IPV4, IPV6):
        raise Refused(UNSUPPORTED_FAMILY)
    size = 4 if family == IPV4 else 16
    if len(data) % size:
        raise Refused(BAD_TLV_LENGTH, "incomplete address")
    return [str(ipaddress.ip_address(data[i : i + size])) for i in range(0, len(data), size)]


def decode_routers(data):
    if not data or len(data) % 4:
        raise Refused(BAD_TLV_LENGTH, "incomplete path vector")
    return [socket.inet_ntoa(data[i : i + 4]) for i in range(0, len(data), 4)]


def decode_session(data):
    p = SessionParameters(*struct.unpack("!HHBBH4sH", exactly(14, data)))
    return p._replace(receiver=socket.inet_ntoa(p.receiver))


DECODERS = {
    FEC: decode_fec,
    ADDRESS_LIST: decode_addresses,
    HOP_COUNT: lambda d: exactly(1, d)[0],
    PATH_VECTOR: decode_routers,
    LABEL: decode_label,
    STATUS: lambda d: Status(*struct.unpack("!IIH", exactly(10, d))),
    HELLO_PARAMETERS: lambda d: HelloParameters(*struct.unpack("!HH", exactly(4, d))),
    TRANSPORT: lambda d: str(ipaddress.ip_address(exactly(4, d))),
    TRANSPORT_IP6: lambda d: str(ipaddress.ip_address(exactly(16, d))),
    CONFIGURATION: lambda d: struct.unpack("!I", exactly(4, d))[0],
    SESSION_PARAMETERS: decode_session,
    REQUEST_ID: lambda d: struct.unpack("!I", exactly(4, d))[0],
    RETURNED_TLVS: lambda d: decode_tlvs(d),
}
# Others which are known, but not used
KNOWN = set(DECODERS) | CAPABILITIES | {EXTENDED_STATUS, RETURNED_PDU, RETURNED_MESSAGE, RESTART}
# Mandatory parameters in their order
MESSAGES = {
    NOTIFICATION: [STATUS],
    HELLO: [HELLO_PARAMETERS],
    INITIALIZATION: [SESSION_PARAMETERS],
    KEEPALIVE: [],
    ADDRESS: [ADDRESS_LIST],
    ADDRESS_WITHDRAW: [ADDRESS_LIST],
    MAPPING: [FEC, LABEL],
    REQUEST: [FEC],
    WITHDRAW: [FEC],
    RELEASE: [FEC],
    ABORT: [FEC, REQUEST_ID],
}


# Messages


@dataclass
class Message:
    kind: int
    tlvs: list = field(default_factory=list)
    # Zero is replaced by the next number when the message is sent.
    id: int = 0
    u: bool = False

    def encode(self):
        body = struct.pack("!I", self.id) + b"".join(t.encode() for t in self.tlvs)
        return struct.pack("!HH", self.u << 15 | self.kind, len(body)) + body

    def tlv(self, kind):
        return next((t for t in self.tlvs if t.kind == kind), None)

    def __getitem__(self, kind):
        """Meaning of a TLV, `None` when it is missing."""
        t = self.tlv(kind)
        return t and t.value

    def validate(self):
        """Find mistakes in a received message. Returns whether it is to be processed."""
        if self.kind not in MESSAGES:
            if self.u:
                return False
            raise Refused(UNKNOWN_MESSAGE, f"message {self.kind:#x}")
        if unknown := [t for t in self.tlvs if t.kind not in KNOWN and not t.u]:
            # RFC 5561 6: what is not known there is a capability.
            raise Refused(UNSUPPORTED_CAPABILITY if self.kind == INITIALIZATION else UNKNOWN_TLV, f"{unknown}", unknown)
        wanted = MESSAGES[self.kind]
        if [t.kind for t in self.tlvs[: len(wanted)]] != wanted:
            raise Refused(MISSING_PARAMETERS)
        for t in self.tlvs:
            _ = t.value
        found = set()
        for t in self.tlvs:
            if t.kind in found:
                raise Refused(MALFORMED_VALUE, "a capability is there twice (RFC 5561 3)", [t])
            found |= {t.kind} & CAPABILITIES
        return True


def decode_tlvs(data):
    tlvs = []
    while data:
        if len(data) < 4:
            raise Refused(BAD_TLV_LENGTH)
        kind, size = struct.unpack_from("!HH", data)
        if 4 + size > len(data):
            raise Refused(BAD_TLV_LENGTH)
        tlvs.append(Tlv(kind & 0x3FFF, data[4 : 4 + size], bool(kind & 0x8000), bool(kind & 0x4000)))
        data = data[4 + size :]
    return tlvs


def decode_messages(data):
    """Messages of a PDU without its header, each with the exception of its TLVs or `None`."""
    while data:
        if len(data) < 8:
            raise Refused(BAD_MESSAGE_LENGTH)
        kind, size, number = struct.unpack_from("!HHI", data)
        if size < 4 or 4 + size > len(data):
            raise Refused(BAD_MESSAGE_LENGTH)
        m, wrong = Message(kind & 0x7FFF, [], number, bool(kind & 0x8000)), None
        try:
            m.tlvs = decode_tlvs(data[8 : 4 + size])
        except Refused as e:
            wrong = e
        yield m, wrong
        data = data[4 + size :]


def pdu(router, *messages, space=0, version=1, length=None):
    """A PDU of messages or octets. A wrong length can be given."""
    body = packed(router) + struct.pack("!H", space) + b"".join(m if isinstance(m, bytes) else m.encode() for m in messages)
    return struct.pack("!HH", version, len(body) if length is None else length) + body


def notification(code, about=None, *more):
    """`about` is the message which is the reason."""
    cause = (about.id, about.u << 15 | about.kind) if about else ()
    return Message(NOTIFICATION, [status(code, *cause), *more])


def keepalive():
    return Message(KEEPALIVE)


def address(*addresses):
    return Message(ADDRESS, [address_list(addresses)])


def address_withdraw(*addresses):
    return Message(ADDRESS_WITHDRAW, [address_list(addresses)])


def mapping(network, number, *more):
    networks = network if isinstance(network, (list, tuple)) else [network]
    return Message(MAPPING, [fec(*networks), label(number), *more])


def request(network, *more):
    return Message(REQUEST, [fec(network), *more])


def abort(network, number):
    return Message(ABORT, [fec(network), request_id(number)])


def withdraw(network, number=None, *more):
    return Message(WITHDRAW, [fec(network), *([] if number is None else [label(number)]), *more])


def release(network, number=None, *more):
    return Message(RELEASE, [fec(network), *([] if number is None else [label(number)]), *more])


def end_of_lib(family="* ipv4"):
    return Message(NOTIFICATION, [status(END_OF_LIB), fec(family)])


# Neighbors


@dataclass
class Adjacency:
    """Hellos from one router on one interface, or from one targeted address."""

    transport: str
    hold: float
    gtsm: bool
    expires: float
    heard: float


CLOSED, INITIALIZED, OPENSENT, OPENREC, OPERATIONAL = "closed", "initialized", "opensent", "openrec", "operational"


class Session:
    """A connection with another router."""

    def __init__(self, speaker, sock, remote, is_active):
        self.speaker, self.sock, self.remote, self.is_active = speaker, sock, remote, is_active
        self.state, self.peer = INITIALIZED, None
        # Status sent or received as the last one, zero when the connection just ended
        self.reason = None
        self.max_pdu, self.keepalive, self.gets_end_of_lib = DEFAULT_MAX_PDU, speaker.keepalive or 180, False
        self.buffer, self.is_reading, self.was_operational = b"", True, False
        self.heard = self.said = self.began = time.monotonic()
        # Initialization from a router whose Hello has not come yet
        self.early = None
        # Everything received since the last `expect`
        self.inbox = []
        # Labels and addresses of the other side, and labels it knows from us
        self.labels, self.addresses, self.known = {}, set(), {}
        self.requests, self.has_addresses = {}, False
        # Labels which we have not released, although the other side does not use them any more
        self.unreleased = defaultdict(set)

    # Sending

    def send(self, *messages):
        """Send messages, or octets of them, in as few PDUs as possible."""
        sp = self.speaker
        with sp.lock:
            part, size = [], 6
            for m in messages:
                if not isinstance(m, bytes):
                    m.id = m.id or sp.new_id()
                    m = m.encode()
                if part and size + len(m) > self.max_pdu:
                    self.send_raw(pdu(sp.id, *part))
                    part, size = [], 6
                part.append(m)
                size += len(m)
            self.send_raw(pdu(sp.id, *part))

    def send_raw(self, data):
        with self.speaker.lock:
            self.said = time.monotonic()
            try:
                self.sock.sendall(data)
            except OSError:
                self.close(0)

    def close(self, reason, tells=False):
        """End the session, with a Notification when `tells`."""
        with self.speaker.lock:
            if self.state == CLOSED:
                return
            self.state, self.reason = CLOSED, reason
            if tells:
                with contextlib.suppress(OSError):
                    self.sock.sendall(pdu(self.speaker.id, notification(reason)))
            self.sock.close()
            self.speaker.session_ended(self)

    # Waiting

    def expect(self, kind, what="", where=lambda m: True, timeout=10):
        """Wait for a message, which is returned. It and earlier ones are forgotten."""
        return self.speaker.expect_in(self.inbox, lambda m: m.kind == kind and where(m), what or f"message {kind:#x}", timeout)

    def wait_closed(self, reason=None, timeout=10):
        self.speaker.wait(lambda: self.state == CLOSED, "the end of the session", timeout)
        if reason is not None and self.reason != reason:
            raise Failure(f"the session ended with the status {self.reason:#x} instead of {reason:#x}")

    # Receiving

    def read(self):
        if self.state == CLOSED or not self.is_reading:
            return
        try:
            data = self.sock.recv(1 << 16)
        except OSError:
            data = b""
        if not data:
            return self.close(0)
        self.buffer += data
        while self.state != CLOSED and len(self.buffer) >= 4:
            version, length = struct.unpack_from("!HH", self.buffer)
            try:
                if version != 1:
                    raise Refused(BAD_VERSION)
                if not 14 <= length <= self.max_pdu:
                    raise Refused(BAD_PDU_LENGTH)
                if len(self.buffer) < 4 + length:
                    return
                body, self.buffer = self.buffer[4 : 4 + length], self.buffer[4 + length :]
                self.receive_pdu(body)
            except Refused as e:
                self.refuse(e, None)

    def receive_pdu(self, body):
        router, space = socket.inet_ntoa(body[:4]), struct.unpack_from("!H", body, 4)[0]
        if space or self.peer not in (None, router):
            raise Refused(BAD_LDP_ID)
        self.peer, self.heard = router, time.monotonic()
        for m, wrong in decode_messages(body[6:]):
            if self.state == CLOSED:
                return
            self.inbox.append(m)
            try:
                if wrong:
                    raise wrong
                self.receive(m)
            except Refused as e:
                self.refuse(e, m)

    def refuse(self, e, m):
        """Answer a mistake."""
        # RFC 5561 6: this one ends the session, although its code is not fatal.
        ends = e.status & FATAL or e.status == UNSUPPORTED_CAPABILITY
        if self.speaker.reports:
            returned = [Tlv(RETURNED_TLVS, b"".join(t.encode() for t in e.returned), u=True)] if e.returned else []
            self.send(notification(e.status, m, *returned))
        if ends and self.speaker.closes:
            self.close(e.status)

    def receive(self, m):
        if self.state != OPERATIONAL and m.kind not in (NOTIFICATION, INITIALIZATION, KEEPALIVE):
            # RFC 5036 2.5.3: unknown messages with the U-bit are no exception.
            raise Refused(SHUTDOWN)
        if not m.validate():
            return
        if m.kind == NOTIFICATION:
            self.receive_notification(m)
        elif m.kind == INITIALIZATION and self.state in (INITIALIZED, OPENSENT):
            self.receive_init(m)
        elif m.kind == KEEPALIVE and self.state in (OPENREC, OPERATIONAL):
            if self.state == OPENREC:
                self.start()
        elif self.state != OPERATIONAL or m.kind in (INITIALIZATION, HELLO):
            raise Refused(SHUTDOWN)
        else:
            self.receive_labels(m)

    def receive_notification(self, m):
        sp, code = self.speaker, m[STATUS].code
        if code == END_OF_LIB and UNKNOWN_NOTIFICATION not in [c.kind for c in sp.capabilities]:
            sp.complain("End-of-LIB without the capability (RFC 5919 4)")
        if code & FATAL and sp.closes:
            # Shutdown is answered by the same, see the table in 2.5.4.
            self.close(code, tells=code == SHUTDOWN and sp.reports)

    def send_init(self):
        sp = self.speaker
        flags = ON_DEMAND * sp.on_demand | LOOP_DETECTION * bool(sp.loop_limit)
        p = SessionParameters(1, sp.keepalive, flags, sp.loop_limit, sp.max_pdu, self.peer or sp.id_of(self.remote), 0)
        p = p._replace(**sp.init)
        parameters = Tlv(SESSION_PARAMETERS, struct.pack("!HHBBH4sH", *p._replace(receiver=packed(p.receiver))))
        self.send(Message(INITIALIZATION, [parameters, *sp.capabilities]))

    def receive_init(self, m):
        sp, p = self.speaker, m[SESSION_PARAMETERS]
        if (p.receiver, p.space) != (sp.id, 0):
            raise Refused(NO_HELLO)
        if not sp.has_adjacency(self.peer):
            # Its Hello may be on the way, and a refusal would cost it a long pause.
            if time.monotonic() - self.began < sp.hello_patience:
                self.early = m
                return
            raise Refused(NO_HELLO)
        if p.keepalive == 0:
            raise Refused(BAD_KEEPALIVE)
        if p.flags & 0x3F:
            sp.complain("reserved bits in Initialization (RFC 5036 3.5.3)")
        if p.loop_limit and not p.flags & LOOP_DETECTION:
            sp.complain("a path vector limit without loop detection (RFC 5036 3.5.3)")
        others = p.max_pdu if p.max_pdu > 255 else DEFAULT_MAX_PDU
        own = sp.max_pdu if sp.max_pdu > 255 else DEFAULT_MAX_PDU
        self.max_pdu = min(own, others)
        self.keepalive = min(self.keepalive, p.keepalive)
        self.gets_end_of_lib = m.tlv(UNKNOWN_NOTIFICATION) is not None
        if self.state == INITIALIZED:
            self.send_init()
        if sp.accepts:
            self.send(keepalive())
        self.state = OPENREC

    def start(self):
        sp = self.speaker
        self.state, self.was_operational = OPERATIONAL, True
        if sp.sends_addresses and sp.addresses:
            self.send(address(*sp.addresses))
        self.known = dict(sp.labels)
        if self.known:
            self.send(*(mapping(*x) for x in self.known.items()))
        if sp.sends_end_of_lib and self.gets_end_of_lib:
            self.send(end_of_lib())

    def receive_labels(self, m):
        if m.kind == ADDRESS:
            self.addresses.update(m[ADDRESS_LIST])
            self.has_addresses = True
            return
        if m.kind == ADDRESS_WITHDRAW:
            return self.addresses.difference_update(m[ADDRESS_LIST])
        if m.kind in (MAPPING, REQUEST) and not self.has_addresses:
            self.speaker.complain("labels before addresses (RFC 5036 3.5.5.1)")
        elements = m[FEC]
        # RFC 5036 3.4.1 and RFC 5918 4; there is no status for it.
        allowed = {MAPPING: (), ABORT: (), REQUEST: ("* ipv4", "* ipv6")}.get(m.kind, WILDCARDS)
        if any(e in WILDCARDS and e not in allowed for e in elements):
            raise Refused(MALFORMED_VALUE, f"a wildcard in the message {m.kind:#x}")
        if len(elements) > 1 and m.kind != MAPPING:
            self.speaker.complain(f"several networks in the message {m.kind:#x} (RFC 5036 3.4.1)")
        {
            MAPPING: self.receive_mapping,
            REQUEST: self.receive_request,
            WITHDRAW: self.receive_withdraw,
            RELEASE: self.receive_release,
            ABORT: self.receive_abort,
        }[m.kind](m, elements, m[LABEL])

    def is_loop(self, m):
        path, limit = m[PATH_VECTOR] or [], self.speaker.loop_limit
        return (m[HOP_COUNT] or 0) > MAX_HOPS or self.speaker.id in path or 0 < limit < len(path)

    def receive_mapping(self, m, networks, number):
        if self.is_loop(m):
            for n in networks:
                if self.labels.get(n) == number:
                    # A.1.2: it was all right before.
                    del self.labels[n]
                self.send(release(n, number, status(LOOP_DETECTED, m.id, MAPPING, u=True)))
            return
        for n in networks:
            old = self.labels.get(n)
            if number >= 16 and any(number in used for other, used in self.unreleased.items() if other != n):
                self.speaker.complain(f"label {number} was used again before its release (RFC 5036 A.1.14)")
            self.labels[n] = number
            if old in (None, number):
                continue
            # A.1.2: just one label for a network
            if self.speaker.releases:
                self.send(release(n, old))
            else:
                self.unreleased[n].add(old)

    def selected(self, table, element, number):
        """Networks of the table which an element with an optional label means."""
        family = {"* ipv4": ".", "* ipv6": ":"}.get(element, "")
        names = [n for n in table if family in n] if element.startswith("*") else [n for n in table if n == element]
        return [n for n in names if number in (None, table[n])]

    def receive_withdraw(self, m, elements, number):
        for n in self.selected(self.labels, elements[0], number):
            old = self.labels.pop(n)
            if not self.speaker.releases:
                self.unreleased[n].add(old)
        if self.speaker.releases:
            self.send(release(elements[0], number))

    def receive_release(self, m, elements, number):
        for n in self.selected(self.known, elements[0], number):
            del self.known[n]

    def receive_request(self, m, elements, number):
        sp = self.speaker
        if not sp.answers:
            self.requests[m.id] = elements[0]
        elif self.is_loop(m):
            self.send(notification(LOOP_DETECTED, m))
        elif elements[0].startswith("* "):
            for n in self.selected(sp.labels, elements[0], None):
                self.known[n] = sp.labels[n]
                self.send(mapping(n, sp.labels[n], request_id(m.id)))
            if self.gets_end_of_lib:
                self.send(end_of_lib(elements[0]))
        elif elements[0] in sp.labels:
            n = elements[0]
            self.known[n] = sp.labels[n]
            self.send(mapping(n, sp.labels[n], request_id(m.id)))
        else:
            self.send(notification(NO_ROUTE, m, request_id(m.id)))

    def receive_abort(self, m, elements, number):
        # An answered request is not there any more, and nothing is sent then (3.5.9.1).
        if self.requests.pop(m[REQUEST_ID], None):
            self.send(notification(REQUEST_ABORTED, m, request_id(m[REQUEST_ID])))

    def check_time(self, now):
        sp = self.speaker
        if self.early and (sp.has_adjacency(self.peer) or now - self.began > sp.hello_patience):
            m, self.early = self.early, None
            try:
                self.receive_init(m)
            except Refused as e:
                self.refuse(e, m)
        elif self.state != OPERATIONAL:
            if now - self.began > sp.patience:
                self.close(SHUTDOWN, tells=sp.reports)
        elif now - self.heard > self.keepalive and sp.reports:
            self.close(KEEPALIVE_EXPIRED, tells=True)
        elif now - self.said > self.keepalive / 3 and sp.sends_keepalives:
            self.send(keepalive())


class Speaker(BaseSpeaker):
    """One LSR. All interfaces are of one node, which has the transport address too."""

    # What can be changed, also later: values for messages ...
    hold = 15
    keepalive = 180
    max_pdu = DEFAULT_MAX_PDU
    loop_limit = 0
    on_demand = False
    gtsm = True
    hello_ttl = 1
    configuration = None  # number of the configuration in Hellos
    capabilities = (capability(TYPED_WILDCARD), capability(UNKNOWN_NOTIFICATION))
    init = {}  # other values for `SessionParameters` which are sent
    password = None
    # ... and rules which are followed
    sends_hellos = True
    sends_transport = True
    connects = True
    waits = True  # for a connection when the other side has the higher address
    accepts = True  # the other side by a KeepAlive
    sends_keepalives = True
    sends_addresses = True
    sends_end_of_lib = True
    releases = True  # withdrawn and replaced labels
    answers = True  # requests for labels
    reports = True  # mistakes of the other side
    closes = True  # after fatal errors
    # Pause after a refused session (2.5.3), which is doubled up to eight times, and between other attempts
    pause = 15
    retry = 0.5
    # Limit for the beginning of a session, and for a Hello after a connection
    patience = 15
    hello_patience = 5

    def __init__(self, router, node=None, ifaces=(), transport=None, addresses=(), labels=None, targets=(), **options):
        """`addresses` are those which are told to others, `labels` ours by networks, `targets`
        addresses for targeted Hellos."""
        super().__init__(router, node, options)
        self.transport, self.addresses, self.labels = transport or router, list(addresses), dict(labels or {})
        self.targets = list(targets)
        self.adjacencies, self.sessions, self.transports = {}, [], {}
        self.last_id, self.refusals, self.next_connect, self.next_hello = 0, 0, 0, 0
        with self.namespace():
            self.ifaces = {socket.if_nametoindex(i): i for i in ifaces}
            self.udp, self.listener = self.open_udp(), self.open_tcp()
        self.listener.bind((self.transport, PORT))
        self.listener.listen()
        self.thread.start()

    def open_udp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        s.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        for index in self.ifaces:
            s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, struct.pack("=4s4si", packed(ALL_ROUTERS), b"", index))
        s.bind(("", PORT))
        return s

    def open_tcp(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 255)
        return s

    def stop(self):
        """End as the RFC wants it, by a Shutdown."""
        with self.lock:
            self.connects = False
            for s in self.sessions:
                s.close(SHUTDOWN, tells=True)
        self.stop_thread()
        self.udp.close()
        self.listener.close()

    def new_id(self):
        self.last_id += 1
        return self.last_id

    def operational(self):
        return [s for s in self.sessions if s.state == OPERATIONAL]

    def advertise(self, network, number):
        with self.lock:
            self.labels[network] = number
            for s in self.operational():
                s.known[network] = number
                s.send(mapping(network, number))

    def withdraw(self, network):
        with self.lock:
            number = self.labels.pop(network)
            for s in self.operational():
                s.send(withdraw(network, number))

    def state(self):
        return f"sessions: {[f'{s.peer or s.remote} {s.state} {s.reason}' for s in self.sessions]}"

    def session(self, router=None, state=OPERATIONAL, timeout=20):
        """The last session with a router, or with any one, when it gets to the state."""
        found = lambda: next((s for s in reversed(self.sessions) if router in (None, s.peer) and s.state == state), None)
        return self.wait(found, f"a session with {router}", timeout)

    # Hellos

    def hello(self, flags):
        flags |= GTSM if self.gtsm and not flags & TARGETED else 0
        more = [Tlv(TRANSPORT, packed(self.transport))] if self.sends_transport else []
        if self.configuration is not None:
            more.append(Tlv(CONFIGURATION, struct.pack("!I", self.configuration)))
        return pdu(self.id, Message(HELLO, [Tlv(HELLO_PARAMETERS, struct.pack("!HH", self.hold, flags)), *more], self.new_id()))

    def send_udp(self, data, to, index=0, ttl=255):
        self.udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, ttl)
        source = b"" if index else packed(self.transport)
        info = (socket.IPPROTO_IP, IP_PKTINFO, struct.pack("=i4s4s", index, source, b""))
        with contextlib.suppress(OSError):
            self.udp.sendmsg([data], [info], 0, (to, PORT))

    def send_hellos(self):
        for index in self.ifaces:
            self.send_udp(self.hello(0), ALL_ROUTERS, index, self.hello_ttl)
        for a in self.targets:
            self.send_udp(self.hello(TARGETED | WANTS_TARGETED), a)

    def receive_hello(self):
        data, control, _, (source, _) = self.udp.recvmsg(1 << 16, 256)
        options = {kind: value for _, kind, value in control}
        index, target = struct.unpack("=i4x4s", options[IP_PKTINFO])
        ttl = struct.unpack("=i", options[socket.IP_TTL])[0]
        try:
            # What is wrong is dropped silently (3.5.1.2.1).
            version, length = struct.unpack_from("!HH", data)
            router, space = socket.inet_ntoa(data[4:8]), struct.unpack_from("!H", data, 8)[0]
            m, wrong = next(decode_messages(data[10 : 4 + length]))
            if wrong or version != 1 or not m.validate() or m.kind != HELLO or router == self.id:
                return
        except (Refused, struct.error, OSError, StopIteration):
            return
        p = m[HELLO_PARAMETERS]
        is_targeted = bool(p.flags & TARGETED)
        if is_targeted and source not in self.targets or not is_targeted and (index not in self.ifaces or target != packed(ALL_ROUTERS)):
            return
        if p.flags & 0x1FFF or space:
            self.complain("reserved bits or a label space in Hello (RFC 5036 3.5.2)")
        if not is_targeted and ttl != 1:
            self.complain(f"Hello with the TTL {ttl} (RFC 6720 2.2)")
        self.note_hello(router, source if is_targeted else index, p, m[TRANSPORT] or source)

    def note_hello(self, router, place, p, transport):
        now, is_targeted = time.monotonic(), bool(p.flags & TARGETED)
        default = 45 if is_targeted else 15
        hold = min(p.hold or default, self.hold or default)
        if self.transports.setdefault(router, transport) != transport:
            self.complain("different transport addresses in Hellos (RFC 5036 2.5.2)")
        old = self.adjacencies.get((router, place))
        if not old:
            # It has to know us before one of us connects.
            self.next_hello = 0
            if self.password:
                self.set_password(self.listener, transport)
        # Some of the time is for a busy computer.
        if old and now - old.heard > hold / 3 * 1.2 + 1:
            self.complain(f"{now - old.heard:.1f} s between Hellos with the hold time {hold} (RFC 5036 3.5.2.1)")
        expires = now + hold if hold != 0xFFFF else float("inf")
        # RFC 6720 2.1: the flag has a meaning only in Hellos on links.
        gtsm = bool(p.flags & GTSM) and not is_targeted
        self.adjacencies[router, place] = Adjacency(transport, hold, gtsm, expires, now)

    def has_adjacency(self, router):
        return any(r == router for r, _ in self.adjacencies)

    def id_of(self, transport):
        return next((r for (r, _), a in self.adjacencies.items() if a.transport == transport), "0.0.0.0")

    # Sessions

    def session_ended(self, session):
        """The pause before the next attempt grows after refused sessions only (2.5.3)."""
        if session.was_operational:
            self.refusals = 0
        elif session.is_active:
            self.next_connect = time.monotonic() + self.pause * min(8, 2**self.refusals)
            self.refusals += 1
        self.changed.notify_all()

    def set_security(self, s, transport):
        if self.gtsm and any(a.gtsm for a in self.adjacencies.values() if a.transport == transport):
            s.setsockopt(socket.IPPROTO_IP, IP_MINTTL, 255)

    def set_password(self, s, transport):
        """TCP-MD5 for one neighbor, which works for a listening socket too."""
        key = self.password.encode()
        remote = struct.pack("=HH4s", socket.AF_INET, 0, packed(transport)).ljust(128, b"\0")
        s.setsockopt(socket.IPPROTO_TCP, TCP_MD5SIG, remote + struct.pack("=BBHi", 0, 0, len(key), 0) + key.ljust(80, b"\0"))

    def has_role(self, transport):
        """RFC 5036 2.5.2: the side with the higher transport address connects."""
        return packed(self.transport) > packed(transport)

    def connect(self, now):
        if not self.connects or now < self.next_connect:
            return
        for transport in {a.transport for a in self.adjacencies.values()}:
            if self.waits and not self.has_role(transport) or any(s.remote == transport and s.state != CLOSED for s in self.sessions):
                continue
            self.next_connect = now + self.retry
            s = self.open_tcp()
            s.settimeout(1)
            try:
                if self.password:
                    self.set_password(s, transport)
                self.set_security(s, transport)
                s.bind((self.transport, 0))
                s.connect((transport, PORT))
            except OSError:
                s.close()
                continue
            s.settimeout(SEND_TIMEOUT)
            session = Session(self, s, transport, True)
            self.sessions.append(session)
            session.send_init()
            session.state = OPENSENT

    def accept(self):
        s, (remote, _) = self.listener.accept()
        s.settimeout(SEND_TIMEOUT)
        if self.has_role(remote):
            self.complain("a connection from the side which has to wait (RFC 5036 2.5.2)")
        if any(x.remote == remote and x.state != CLOSED for x in self.sessions):
            # Just one session for a pair of label spaces
            return s.close()
        self.set_security(s, remote)
        self.sessions.append(Session(self, s, remote, False))

    def readers(self):
        reading = {s.sock: s.read for s in self.sessions if s.state != CLOSED and s.is_reading}
        return {self.udp: self.receive_hello, self.listener: self.accept, **reading}

    def check_time(self, now):
        hold = min([self.hold or 15, *(a.hold for a in self.adjacencies.values())])
        if self.sends_hellos and now >= self.next_hello:
            self.next_hello = now + min(hold, 180) / 3
            self.send_hellos()
        for key in [k for k, a in self.adjacencies.items() if a.expires < now]:
            del self.adjacencies[key]
        self.connect(now)
        for s in self.sessions:
            if s.state != CLOSED:
                if s.peer and not self.has_adjacency(s.peer) and s.state == OPERATIONAL:
                    s.close(HOLD_EXPIRED, tells=True)
                else:
                    s.check_time(now)


# Mistakes in an operational session: what a session sends, the status of the answer, and whether
# the session survives. No status means that nothing is answered.
Mistake = namedtuple("Mistake", "name data status survives")
# A network which the tested router does not have
NET = "198.51.100.0/24"


def wrong_tlv(kind, *tlvs):
    return lambda s: pdu(s.speaker.id, Message(kind, list(tlvs), 77))


def filler(size):
    """A message of this size with nothing but a TLV to be ignored"""
    return Message(KEEPALIVE, [Tlv(0x0BAD, bytes(size - 12), u=True)], 77)


def damaged(message, length, at=2):
    """A message whose length is changed, or that of its first TLV at 10."""
    data = message.encode()
    return lambda s: pdu(s.speaker.id, data[:at] + struct.pack("!H", length) + data[at + 2 :])


MISTAKES = [
    Mistake("another LDP identifier", lambda s: pdu("198.51.100.99", keepalive()), BAD_LDP_ID, False),
    Mistake("another label space", lambda s: pdu(s.speaker.id, keepalive(), space=1), BAD_LDP_ID, False),
    Mistake("another version", lambda s: pdu(s.speaker.id, keepalive(), version=2), BAD_VERSION, False),
    Mistake("a PDU without a message", lambda s: pdu(s.speaker.id), BAD_PDU_LENGTH, False),
    # With all its octets, as some wait for them before they look at the length
    Mistake("a PDU above the limit", lambda s: pdu(s.speaker.id, filler(s.max_pdu + 1 - 6)), BAD_PDU_LENGTH, False),
    Mistake("a message beyond its PDU", damaged(keepalive(), 5), BAD_MESSAGE_LENGTH, False),
    Mistake("a message without space for its ID", damaged(keepalive(), 3), BAD_MESSAGE_LENGTH, False),
    Mistake("a TLV beyond its message", damaged(address("192.0.2.77"), 7, at=10), BAD_TLV_LENGTH, False),
    Mistake("a short label", wrong_tlv(MAPPING, fec(NET), Tlv(LABEL, b"\0\0\1")), BAD_TLV_LENGTH, False),
    Mistake("a reserved label", wrong_tlv(MAPPING, fec(NET), label(5)), MALFORMED_VALUE, False),
    Mistake("a label of 21 bits", wrong_tlv(MAPPING, fec(NET), label(1 << 20)), MALFORMED_VALUE, False),
    Mistake("a prefix of 33 bits", wrong_tlv(MAPPING, fec(b"\2\0\1\x21\xc6\x33\x64\0\0"), label(77)), MALFORMED_VALUE, False),
    Mistake("a prefix without its end", wrong_tlv(MAPPING, fec(b"\2\0\1\x18\xc6\x33"), label(77)), BAD_TLV_LENGTH, False),
    Mistake("an incomplete address", wrong_tlv(ADDRESS, Tlv(ADDRESS_LIST, b"\0\1\xc0\0\2")), BAD_TLV_LENGTH, False),
    Mistake("Shutdown", lambda s: pdu(s.speaker.id, notification(SHUTDOWN)), SHUTDOWN, False),
    Mistake("an unknown message", lambda s: pdu(s.speaker.id, Message(0x0BAD, [], 77)), UNKNOWN_MESSAGE, True),
    Mistake("an unknown message with the U-bit", lambda s: pdu(s.speaker.id, Message(0x0BAD, [], 77, u=True)), None, True),
    Mistake("an unknown TLV", wrong_tlv(MAPPING, fec(NET), label(77), Tlv(0x0BAD, b"x")), UNKNOWN_TLV, True),
    Mistake("an unknown TLV with the U-bit", wrong_tlv(ADDRESS, address_list(["192.0.2.77"]), Tlv(0x0BAD, b"x", u=True)), None, True),
    Mistake("a mapping without a label", wrong_tlv(MAPPING, fec(NET)), MISSING_PARAMETERS, True),
    Mistake("addresses without a list", wrong_tlv(ADDRESS), MISSING_PARAMETERS, True),
    Mistake("a network of another family", wrong_tlv(MAPPING, fec(b"\2\0\x19\x08\x0a"), label(77)), UNSUPPORTED_FAMILY, True),
    Mistake("an address of another family", wrong_tlv(ADDRESS, Tlv(ADDRESS_LIST, b"\0\x19\1\2\3\4")), UNSUPPORTED_FAMILY, True),
    Mistake("another type of FEC", wrong_tlv(MAPPING, fec(b"\x7e\0\5\0"), label(77)), UNKNOWN_FEC, True),
    Mistake("a request for an unknown network", wrong_tlv(REQUEST, fec(NET)), NO_ROUTE, True),
    Mistake("a request which came in a circle", wrong_tlv(REQUEST, fec(NET), hop_count(255)), LOOP_DETECTED, True),
    # Answered by a Release with the status
    Mistake("a mapping which came in a circle", wrong_tlv(MAPPING, fec(NET), label(77), hop_count(255)), LOOP_DETECTED, True),
    Mistake("an unknown advisory status", lambda s: pdu(s.speaker.id, notification(0x3BAD)), None, True),
]
# Options of a speaker which make others refuse its session, with the status
REFUSED = [
    ("keepalive time of zero", {"init": {"keepalive": 0}}, BAD_KEEPALIVE),
    ("the identifier of somebody else", {"init": {"receiver": "198.51.100.99"}}, NO_HELLO),
    ("an unknown capability which is needed", {"capabilities": (capability(0x0BAD, u=False),)}, UNSUPPORTED_CAPABILITY),
    ("the same capability twice", {"capabilities": (capability(TYPED_WILDCARD),) * 2}, MALFORMED_VALUE),
]


def check_mistake(s, mistake, timeout=10):
    """Make a mistake in an operational session. Its answer has to be right, which is returned, and only
    fatal mistakes end the session."""
    s.inbox.clear()
    s.send_raw(mistake.data(s))
    answer = None
    if mistake.status is not None:
        is_answer = lambda m: m.tlv(STATUS) and m[STATUS].code != END_OF_LIB
        answer = s.speaker.expect_in(s.inbox, is_answer, f"the answer to {mistake.name}", timeout)
        check(answer[STATUS].code == mistake.status, f"{mistake.name}: status {answer[STATUS].code:#x} instead of {mistake.status:#x}")
    if not mistake.survives:
        s.wait_closed(mistake.status, timeout)
        return answer
    again = request(NET)
    s.send(again)
    s.expect(NOTIFICATION, f"an answer after {mistake.name}", lambda m: m[STATUS].message_id == again.id, timeout)
    return answer
