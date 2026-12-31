"""Neighbor for RSVP-TE made by hand (RFC 2205, RFC 3209): an ingress and an egress router, which know
the rules and break those they are told to.

    a = Speaker("192.0.2.1", node, {"to-r": "10.0.1.1"})
    lsp = a.path("192.0.2.9", "to-r", "10.0.1.2", route=["10.0.1.2", "loose 192.0.2.9"], record=True)
    a.wait(lambda: lsp.label is not None, "a label")
    a.refreshes = False                             # its state should be gone after some time
    a.edit = lambda kind, objects: without(objects, LABEL_REQUEST)     # before messages are sent
    check(not a.problems, a.problems)               # what the other side has done wrong

A speaker is the egress for its addresses and answers other sessions by errors. `MISTAKES` lists wrong
Path and Resv messages with the right answers, for tests of others. Messages are made of objects,
which are made by functions such as `label`; others and damaged ones of `Object`, `Message` and octets.
"""

import contextlib
import ipaddress
import math
import random
import socket
import struct
import time
from collections import namedtuple
from dataclasses import dataclass, field

from scenarios._speaker import IP_PKTINFO, IP_RECVTTL, IP_ROUTER_ALERT, BaseSpeaker

PROTOCOL = 46
IPV4 = 0x0800
IMPLICIT_NULL = 3
ALERT_OPTION = bytes([148, 4, 0, 0])

# Messages
PATH, RESV, PATH_ERR, RESV_ERR, PATH_TEAR, RESV_TEAR, RESV_CONF, HELLO = 1, 2, 3, 4, 5, 6, 7, 20
# They carry the option router alert and go to the address of the session.
TO_EGRESS = (PATH, PATH_TEAR, RESV_CONF)

# Objects: class and C-Type
SESSION, HOP, TIME_VALUES, ERROR_SPEC, STYLE = (1, 7), (3, 1), (5, 1), (6, 1), (8, 1)
FLOWSPEC, FILTER_SPEC, SENDER_TEMPLATE, SENDER_TSPEC, ADSPEC = (9, 2), (10, 7), (11, 7), (12, 2), (13, 2)
RESV_CONFIRM, LABEL, LABEL_REQUEST, EXPLICIT_ROUTE, RECORD_ROUTE = (15, 1), (16, 1), (19, 1), (20, 1), (21, 1)
HELLO_REQUEST, HELLO_ACK, SESSION_ATTRIBUTE, SESSION_ATTRIBUTE_GROUPS = (22, 1), (22, 2), (207, 7), (207, 1)
KNOWN = {
    *(SESSION, HOP, TIME_VALUES, ERROR_SPEC, STYLE, FLOWSPEC, FILTER_SPEC, SENDER_TEMPLATE, SENDER_TSPEC, ADSPEC),
    *(RESV_CONFIRM, LABEL, LABEL_REQUEST, EXPLICIT_ROUTE, RECORD_ROUTE),
    *(HELLO_REQUEST, HELLO_ACK, SESSION_ATTRIBUTE, SESSION_ATTRIBUTE_GROUPS),
}
# NULL objects are skipped. SCOPE and POLICY_DATA are known, but nobody looks at them.
NULL_CLASS, UNUSED_CLASSES = 0, {7, 14}

FF, SE = 0x0A, 0x12
LOCAL_PROTECTION, LABEL_RECORDING, SE_STYLE = 0x01, 0x02, 0x04

# Errors: code and value
NO_PATH, NO_SENDER, UNKNOWN_STYLE = (3, 0), (4, 0), (6, 0)
UNKNOWN_CLASS, UNKNOWN_CTYPE = 13, 14
BAD_TSPEC = (21, 4)
BAD_ROUTE, BAD_STRICT, BAD_LOOSE, BAD_FIRST, NO_ROUTE, BAD_LABEL, LOOP = (24, 1), (24, 2), (24, 3), (24, 4), (24, 5), (24, 6), (24, 7)
UNSUPPORTED_L3PID = (24, 10)


class Dropped(Exception):
    """A message which cannot be understood: nobody is told (RFC 2205 3.1.1)."""


class Refused(Exception):
    """A message which is answered by PathErr or ResvErr, with some more objects."""

    def __init__(self, error, *more):
        super().__init__(f"error {error}")
        self.error, self.more = error, more


# Encoding and decoding of objects


@dataclass
class Object:
    kind: tuple
    data: bytes

    def encode(self):
        return struct.pack("!HBB", 4 + len(self.data), *self.kind) + self.data

    @property
    def value(self):
        """The meaning of a known object, otherwise its octets."""
        try:
            return DECODERS[self.kind](self.data) if self.kind in DECODERS else self.data
        except struct.error as e:
            raise Dropped(f"object {self.kind} with {len(self.data)} octets") from e


Session = namedtuple("Session", "endpoint tunnel extended")
Hop = namedtuple("Hop", "address interface")
Error = namedtuple("Error", "node flags code value")
Sender = namedtuple("Sender", "address lsp")
Traffic = namedtuple("Traffic", "rate burst peak minimum maximum")
Attribute = namedtuple("Attribute", "setup hold flags name")
Hello = namedtuple("Hello", "source destination")
# A step of an explicit route; `octets` are those of an unknown kind.
Step = namedtuple("Step", "network is_loose octets", defaults=[None])
# An item of a recorded route has an address or a label.
Record = namedtuple("Record", "address label flags", defaults=[0])


def ip4(address):
    return socket.inet_aton(address)


def text(octets):
    return socket.inet_ntoa(octets)


def session(endpoint, tunnel, extended):
    return Object(SESSION, ip4(endpoint) + struct.pack("!HH", 0, tunnel) + ip4(extended))


def hop(address, interface):
    return Object(HOP, ip4(address) + struct.pack("!I", interface))


def time_values(seconds):
    return Object(TIME_VALUES, struct.pack("!I", round(seconds * 1000)))


def error_spec(node, code, value=0, flags=0):
    return Object(ERROR_SPEC, ip4(node) + struct.pack("!BBH", flags, code, value))


def style(which):
    return Object(STYLE, struct.pack("!I", which))


def sender_template(address, lsp, kind=SENDER_TEMPLATE):
    return Object(kind, ip4(address) + struct.pack("!HH", 0, lsp))


def filter_spec(address, lsp):
    return sender_template(address, lsp, FILTER_SPEC)


def traffic(kind, t):
    """RFC 2210 3.1 and 3.2: token bucket of service 1 in Path, of controlled load (5) in Resv.
    Lengths are in words without the header which has them."""
    service = 1 if kind == SENDER_TSPEC else 5
    return Object(kind, struct.pack("!BBHBBHBBHfffII", 0, 0, 7, service, 0, 6, 127, 0, 5, *t))


def label(number):
    return Object(LABEL, struct.pack("!I", number))


def label_request(protocol=IPV4):
    return Object(LABEL_REQUEST, struct.pack("!HH", 0, protocol))


def session_attribute(name="", setup=7, hold=7, flags=0, groups=None):
    """`groups` are the masks exclude any, include any and include all."""
    data = name.encode()
    body = struct.pack("!BBBB", setup, hold, flags, len(data)) + data + b"\0" * (-len(data) % 4)
    if groups:
        return Object(SESSION_ATTRIBUTE_GROUPS, struct.pack("!III", *groups) + body)
    return Object(SESSION_ATTRIBUTE, body)


def explicit_route(*steps):
    """Steps are texts such as `10.0.1.2` or `loose 10.0.0.0/8`, or octets."""
    out = b""
    for s in steps:
        if isinstance(s, bytes):
            out += s
            continue
        is_loose, network = s.startswith("loose "), ipaddress.ip_network(s.removeprefix("loose "))
        out += struct.pack("!BB4sBB", is_loose << 7 | 1, 8, network.network_address.packed, network.prefixlen, 0)
    return Object(EXPLICIT_ROUTE, out)


def record_route(*records):
    """Addresses, and labels as numbers, which belong to the address before them. Labels have the
    flag that they are valid on every interface."""
    out = b""
    for r in records:
        out += struct.pack("!BBBBI", 3, 8, 1, 1, r) if isinstance(r, int) else struct.pack("!BB4sBB", 1, 8, ip4(r), 32, 0)
    return Object(RECORD_ROUTE, out)


def hello(kind, source, destination):
    return Object(kind, struct.pack("!II", source, destination))


def fields(make, form):
    """Decoder of a structure, whose fields of four octets are addresses."""
    return lambda d: make(*(text(v) if isinstance(v, bytes) else v for v in struct.unpack(form, d)))


def decode_attribute(data):
    setup, hold, flags, size = struct.unpack_from("!BBBB", data)
    if 4 + size > len(data):
        raise Dropped("a name longer than its object")
    return Attribute(setup, hold, flags, data[4 : 4 + size].decode(errors="replace"))


def items(data, error):
    """Octets of the parts of a route."""
    while data:
        if len(data) < 4 or data[1] < 4 or data[1] % 4 or data[1] > len(data):
            raise error
        yield data[: data[1]]
        data = data[data[1] :]


def decode_steps(data):
    steps = []
    for x in items(data, Refused(BAD_ROUTE)):
        if x[0] & 0x7F == 1 and len(x) == 8 and x[6] <= 32:
            network = ipaddress.ip_network((x[2:6], x[6]), strict=False)
            steps.append(Step(str(network), bool(x[0] & 0x80)))
        else:
            steps.append(Step(None, bool(x[0] & 0x80), x))
    return steps


def decode_records(data):
    records = []
    for x in items(data, Dropped("damaged recorded route")):
        if x[0] == 1 and len(x) == 8:
            records.append(Record(text(x[2:6]), None, x[7]))
        elif x[0] == 3 and len(x) == 8:
            records.append(Record(None, struct.unpack_from("!I", x, 4)[0], x[2]))
    return records


def only(value):
    return value


DECODERS = {
    SESSION: fields(Session, "!4s2xH4s"),
    HOP: fields(Hop, "!4sI"),
    TIME_VALUES: fields(lambda ms: ms / 1000, "!I"),
    ERROR_SPEC: fields(Error, "!4sBBH"),
    STYLE: fields(lambda v: v & 0xFFFFFF, "!I"),
    FILTER_SPEC: fields(Sender, "!4s2xH"),
    SENDER_TEMPLATE: fields(Sender, "!4s2xH"),
    # Controlled load and Path; services with more parameters have them behind these.
    SENDER_TSPEC: lambda d: Traffic(*struct.unpack_from("!fffII", d, 12)),
    FLOWSPEC: lambda d: Traffic(*struct.unpack_from("!fffII", d, 12)),
    LABEL: fields(only, "!I"),
    LABEL_REQUEST: fields(only, "!2xH"),
    EXPLICIT_ROUTE: decode_steps,
    RECORD_ROUTE: decode_records,
    SESSION_ATTRIBUTE: decode_attribute,
    SESSION_ATTRIBUTE_GROUPS: lambda d: decode_attribute(d[12:]),
    HELLO_REQUEST: fields(Hello, "!II"),
    HELLO_ACK: fields(Hello, "!II"),
}


# Messages


def checksum(data):
    data += b"\0" * (len(data) % 2)
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


@dataclass
class Message:
    kind: int
    objects: list = field(default_factory=list)
    ttl: int = 0
    flags: int = 0
    version: int = 1

    def encode(self):
        body = b"".join(o.encode() for o in self.objects)
        head = struct.pack("!BBHBBH", self.version << 4 | self.flags, self.kind, 0, self.ttl, 0, 8 + len(body))
        # Zero means that there is none.
        return head[:2] + struct.pack("!H", checksum(head + body) or 0xFFFF) + head[4:] + body

    def objects_of(self, kind):
        return [o for o in self.objects if o.kind == kind]

    def __getitem__(self, kind):
        """Meaning of the first object of a kind, `None` when there is none."""
        return next((o.value for o in self.objects if o.kind == kind), None)

    def need(self, *kinds):
        if missing := [k for k in kinds if not self.objects_of(k)]:
            raise Dropped(f"message {self.kind} without {missing}")

    def filters(self):
        """Senders in Resv, each with the objects which belong to it (RFC 3209 3.2)."""
        groups = []
        for o in self.objects:
            if o.kind == FILTER_SPEC:
                groups.append(Message(self.kind, [o]))
            elif groups:
                groups[-1].objects.append(o)
        return groups


def decode(data):
    """A message, whose classes may be unknown."""
    if len(data) < 8:
        raise Dropped("short message")
    first, kind, total, ttl, _, length = struct.unpack_from("!BBHBBH", data)
    if first >> 4 != 1:
        raise Dropped(f"version {first >> 4}")
    if length != len(data):
        raise Dropped(f"length {length} instead of {len(data)}")
    if total and checksum(data):
        raise Dropped("wrong checksum")
    if kind not in (PATH, RESV, PATH_ERR, RESV_ERR, PATH_TEAR, RESV_TEAR, RESV_CONF, HELLO):
        raise Dropped(f"message {kind}")
    objects, at = [], 8
    while at < length:
        size = struct.unpack_from("!H", data, at)[0] if at + 4 <= length else 0
        if size < 4 or size % 4 or at + size > length:
            raise Dropped(f"object with the length {size}")
        if data[at + 2] != NULL_CLASS:
            objects.append(Object((data[at + 2], data[at + 3]), data[at + 4 : at + size]))
        at += size
    return Message(kind, objects, ttl, first & 0xF)


# Order of objects (RFC 3209 3.1 and 3.2); lists of flows in Resv are not here.
ORDER = {
    PATH: [SESSION, HOP, TIME_VALUES, EXPLICIT_ROUTE, LABEL_REQUEST, SESSION_ATTRIBUTE, SESSION_ATTRIBUTE_GROUPS, SENDER_TEMPLATE, SENDER_TSPEC, ADSPEC, RECORD_ROUTE],
    PATH_TEAR: [SESSION, HOP, SENDER_TEMPLATE, SENDER_TSPEC, ADSPEC],
    PATH_ERR: [SESSION, ERROR_SPEC, SENDER_TEMPLATE, SENDER_TSPEC, ADSPEC],
    RESV: [SESSION, HOP, TIME_VALUES, RESV_CONFIRM, STYLE],
    RESV_TEAR: [SESSION, HOP, STYLE, FILTER_SPEC],
    RESV_ERR: [SESSION, HOP, ERROR_SPEC, STYLE, FLOWSPEC, FILTER_SPEC],
}


# Functions for `edit` and for lists of mistakes


def added(objects, new):
    """Objects of Path with one more at its place."""
    order = ORDER[PATH]
    before = [o for o in objects if order.index(o.kind) < order.index(new.kind)]
    return [*before, new, *objects[len(before) :]]


def without(objects, *kinds):
    return [o for o in objects if o.kind not in kinds]


def instead(objects, *new):
    """Replace the first object of the same kind."""
    objects = list(objects)
    for n in new:
        objects[[o.kind for o in objects].index(n.kind)] = n
    return objects


# Neighbors


class Lsp:
    """An LSP which begins here."""

    def __init__(self, key, iface, next_hop, objects, refresh):
        self.key, self.iface, self.next_hop, self.objects, self.refresh = key, iface, next_hop, objects, refresh
        self.next_refresh = 0
        # From the last Resv
        self.label, self.route, self.style, self.expires = None, [], None, None
        self.errors, self.confirmed = [], False


class Reservation:
    """An LSP which ends here."""

    def __init__(self, key, iface, hop):
        self.key, self.iface, self.hop = key, iface, hop
        self.message, self.source, self.expires, self.next_refresh = None, None, 0, 0
        self.heard, self.period, self.errors = None, None, []
        # Our label, given when the first Resv is sent
        self.label = None


Received = namedtuple("Received", "message iface source target ttl has_alert")
Key = namedtuple("Key", "endpoint tunnel extended sender lsp")


def key_of(s, sender):
    return Key(*s, *sender)


class Speaker(BaseSpeaker):
    """One router. Interfaces are given with our addresses on them."""

    # What can be changed, also later: values ...
    refresh = 30
    labels = None  # an iterator of labels for LSPs which end here; implicit null by default
    protocols = (IPV4, 0x86DD, 0)
    # Changes objects of messages before they are sent. It may return octets of a whole message, or
    # `None` when nothing is to be sent.
    edit = staticmethod(lambda kind, objects: objects)
    # ... and rules which are followed
    refreshes = True
    reserves = True  # answers Path by Resv
    acknowledges = True  # answers requests in Hello
    reports = True  # mistakes of the other side
    expires = True  # forgets what is not refreshed
    alerts = True  # option router alert

    def __init__(self, router, node, ifaces, **options):
        super().__init__(router, node, options)
        self.ifaces = dict(ifaces)
        self.lsps, self.reservations, self.inbox, self.dropped = {}, {}, [], []
        self.instance, self.neighbors = random.randrange(1, 1 << 32), {}
        with self.namespace():
            self.indexes = {socket.if_nametoindex(i): i for i in self.ifaces}
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, PROTOCOL)
            # It gets packets with their headers and receives nothing.
            self.out = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
        self.sock.setsockopt(socket.IPPROTO_IP, IP_ROUTER_ALERT, 1)
        self.sock.setsockopt(socket.IPPROTO_IP, IP_PKTINFO, 1)
        self.sock.setsockopt(socket.IPPROTO_IP, IP_RECVTTL, 1)
        self.thread.start()

    def stop(self):
        """End as a router which is shut down: neighbors forget its LSPs."""
        with self.lock:
            for lsp in list(self.lsps.values()):
                self.tear(lsp)
            for r in list(self.reservations.values()):
                self.release(r)
        self.stop_thread()
        self.sock.close()
        self.out.close()

    def state(self):
        return f"LSPs {[(k, x.label, x.errors) for k, x in self.lsps.items()]}, reservations {list(self.reservations)}, dropped {self.dropped}"

    def expect(self, kind, what="", where=lambda m: True, timeout=10):
        """Wait for a message, which is returned with its addresses. It and earlier ones are
        forgotten."""
        return self.expect_in(self.inbox, lambda r: r.message.kind == kind and where(r.message), what or f"message {kind}", timeout)

    # Sending

    def send(self, kind, objects, iface, to, source=None, next_hop=None, ttl=255):
        """Send a message. It has an address of ours and is sent directly to `to`, or with those of the
        ends of an LSP and through `next_hop`."""
        data = self.edit(kind, objects)
        if data is not None:
            data = data if isinstance(data, bytes) else Message(kind, data, ttl).encode()
            self.send_raw(data, iface, to, source, next_hop, ttl)

    def send_raw(self, data, iface, to, source=None, next_hop=None, ttl=255):
        option = ALERT_OPTION if next_hop and self.alerts else b""
        # Zeros are filled in by the kernel.
        head = struct.pack("!BBHHHBBH", 0x45 + len(option) // 4, 0xC0, 0, 0, 0, ttl, PROTOCOL, 0)
        packet = head + ip4(source or self.ifaces[iface]) + ip4(to) + option + data
        info = (socket.IPPROTO_IP, IP_PKTINFO, struct.pack("=i4s4s", self.index_of(iface), b"", b""))
        with contextlib.suppress(OSError):
            self.out.sendmsg([packet], [info], 0, (next_hop or to, 0))

    # The ingress

    def path(self, endpoint, iface, next_hop, tunnel=1, lsp=1, route=None, record=False, rate=0, name="", flags=0, setup=7, hold=7, more=()):
        """Begin an LSP. `route` are steps for `explicit_route` and `more` objects at the end."""
        sender = Sender(self.id, lsp)
        objects = [
            session(endpoint, tunnel, self.id),
            hop(self.ifaces[iface], self.index_of(iface)),
            time_values(self.refresh),
            *([explicit_route(*route)] if route is not None else []),
            label_request(),
            session_attribute(name, setup, hold, flags),
            sender_template(*sender),
            traffic(SENDER_TSPEC, Traffic(rate, rate, math.inf, 20, 1500)),
            *([record_route(self.ifaces[iface])] if record else []),
            *more,
        ]
        with self.lock:
            key = Key(endpoint, tunnel, self.id, *sender)
            x = self.lsps[key] = Lsp(key, iface, next_hop, objects, self.refresh)
            self.send_path(x)
            return x

    def index_of(self, iface):
        return next(n for n, name in self.indexes.items() if name == iface)

    def send_path(self, x):
        self.send(PATH, x.objects, x.iface, x.key.endpoint, self.id, x.next_hop)
        x.next_refresh = time.monotonic() + x.refresh * random.uniform(0.5, 1.5)

    def tear(self, x):
        with self.lock:
            del self.lsps[x.key]
            kinds = (SESSION, HOP, SENDER_TEMPLATE, SENDER_TSPEC)
            self.send(PATH_TEAR, [o for o in x.objects if o.kind in kinds], x.iface, x.key.endpoint, self.id, x.next_hop)

    # The egress

    def resv_objects(self, r):
        """Resv for one LSP in the order of RFC 3209 3.2."""
        m = r.message
        flags = (m[SESSION_ATTRIBUTE] or m[SESSION_ATTRIBUTE_GROUPS] or Attribute(0, 0, 0, "")).flags
        asked = m.objects_of(LABEL_REQUEST)
        own = [self.ifaces[r.iface], *([r.label] if flags & LABEL_RECORDING and asked else [])]
        return [
            *m.objects_of(SESSION),
            hop(self.ifaces[r.iface], r.hop.interface),
            time_values(self.refresh),
            style(SE if flags & SE_STYLE else FF),
            traffic(FLOWSPEC, m[SENDER_TSPEC]._replace(peak=math.inf)),
            filter_spec(r.key.sender, r.key.lsp),
            *([label(r.label)] if asked else []),
            *([record_route(*own)] if m.objects_of(RECORD_ROUTE) else []),
        ]

    def send_resv(self, r):
        if r.label is None:
            r.label = next(self.labels) if self.labels else IMPLICIT_NULL
        self.send(RESV, self.resv_objects(r), r.iface, r.hop.address)
        r.next_refresh = time.monotonic() + self.refresh * random.uniform(0.5, 1.5)

    def release(self, r):
        """End a reservation, which leaves the state of the Path."""
        with self.lock:
            if r.label is None:
                return
            objects = [o for o in self.resv_objects(r) if o.kind in (SESSION, HOP, STYLE, FILTER_SPEC)]
            r.label = None
            self.send(RESV_TEAR, objects, r.iface, r.hop.address)

    # Receiving

    def readers(self):
        return {self.sock: self.receive}

    def receive(self):
        data, control, _, _ = self.sock.recvmsg(1 << 16, 256)
        options = {kind: value for _, kind, value in control}
        iface = self.indexes.get(struct.unpack_from("=i", options[IP_PKTINFO])[0])
        if not iface:
            # The protocol does not run there.
            return
        size = (data[0] & 15) * 4
        source, target = text(data[12:16]), text(data[16:20])
        try:
            m = decode(data[size:])
            r = Received(m, iface, source, target, data[8], ALERT_OPTION[:2] in data[20:size])
            self.inbox.append(r)
            self.check_message(r)
            self.handle(r)
        except Dropped as e:
            self.dropped.append(str(e))

    def check_message(self, r):
        """Rules whose violation has no answer."""
        m = r.message
        if m.ttl != r.ttl:
            self.complain(f"Send_TTL {m.ttl} in a packet with the TTL {r.ttl} (RFC 2205 3.1.1)")
        if m.kind in TO_EGRESS and not r.has_alert:
            self.complain(f"message {m.kind} without router alert (RFC 2205 3.3)")
        if m.kind in (RESV, RESV_TEAR, RESV_ERR) and m.objects_of(HOP) and m[HOP].address != r.source:
            self.complain(f"message {m.kind} from {r.source} with the hop {m[HOP].address} (RFC 2205 3.1.4)")
        if m.kind in (PATH, PATH_TEAR) and m.objects_of(SENDER_TEMPLATE) and m[SENDER_TEMPLATE].address != r.source:
            self.complain(f"message {m.kind} from {r.source} for the sender {m[SENDER_TEMPLATE].address} (RFC 2205 3.1.3)")
        order = [o.kind for o in m.objects if o.kind in ORDER.get(m.kind, ())]
        if order != sorted(order, key=ORDER.get(m.kind, ()).index):
            self.complain(f"objects of the message {m.kind} are in another order (RFC 3209 3.1 and 3.2)")

    def handle(self, r):
        m = r.message
        handler = {
            PATH: self.receive_path,
            RESV: self.receive_resv,
            PATH_ERR: self.receive_path_err,
            RESV_ERR: self.receive_resv_err,
            PATH_TEAR: self.receive_path_tear,
            RESV_TEAR: self.receive_resv_tear,
            RESV_CONF: self.receive_conf,
            HELLO: self.receive_hello,
        }[m.kind]
        try:
            if m.kind in (PATH, RESV):
                check_classes(m)
            handler(r)
        except Refused as e:
            if self.reports and m.kind in (PATH, RESV):
                self.report(r, e)

    def report(self, r, e):
        """Send PathErr or ResvErr to the neighbor which sent the message (RFC 2205 3.1.7, 3.1.8)."""
        m, own = r.message, self.ifaces[r.iface]
        m.need(SESSION, HOP)
        about = error_spec(own, *e.error)
        if m.kind == PATH:
            objects = [*m.objects_of(SESSION), about, *m.objects_of(SENDER_TEMPLATE), *m.objects_of(SENDER_TSPEC), *e.more]
            return self.send(PATH_ERR, objects, r.iface, m[HOP].address)
        flow = [o for k in (STYLE, FLOWSPEC, FILTER_SPEC) for o in m.objects_of(k)[:1]]
        self.send(RESV_ERR, [*m.objects_of(SESSION), hop(own, m[HOP].interface), about, *flow], r.iface, m[HOP].address)

    def receive_path(self, r):
        m = r.message
        m.need(SESSION, HOP, TIME_VALUES, SENDER_TEMPLATE, SENDER_TSPEC)
        for o in m.objects:
            _ = o.value
        s, t = m[SESSION], m[SENDER_TSPEC]
        if s.endpoint != self.id and s.endpoint not in self.ifaces.values():
            raise Refused(NO_ROUTE)
        if math.isnan(t.rate) or t.rate < 0 or t.minimum > t.maximum:
            raise Refused(BAD_TSPEC)
        if m[LABEL_REQUEST] not in (None, *self.protocols):
            raise Refused(UNSUPPORTED_L3PID)
        if any(x.address in (self.id, self.ifaces[r.iface]) for x in m[RECORD_ROUTE] or []):
            raise Refused(LOOP)
        if m.objects_of(EXPLICIT_ROUTE):
            self.follow(m.objects_of(EXPLICIT_ROUTE)[0])

        now, key = time.monotonic(), key_of(s, m[SENDER_TEMPLATE])
        x = self.reservations.get((key, m[HOP].address))
        is_new = not x
        if is_new:
            x = self.reservations[key, m[HOP].address] = Reservation(key, r.iface, m[HOP])
        elif now - x.heard > x.period * 1.5 * 1.2 + 0.5:
            self.complain(f"{now - x.heard:.1f} s between messages with the period {x.period} (RFC 2205 3.7)")
        is_changed = x.message and encoded(x.message) != encoded(m)
        x.message, x.source, x.hop, x.heard, x.period = m, r.source, m[HOP], now, m[TIME_VALUES]
        x.expires = now + lifetime(x.period)
        if (is_new or is_changed) and self.reserves:
            self.send_resv(x)

    def follow(self, route):
        """Process an explicit route which has to end here (RFC 3209 4.3.4.1)."""
        own = [ipaddress.ip_address(a) for a in (self.id, *self.ifaces.values())]
        if not route.data:
            raise Refused(BAD_ROUTE)
        for i, step in enumerate(route.value):
            if step.octets:
                # 4.3.6: the route is returned, beginning with this step.
                raise Refused(BAD_ROUTE, explicit_route(*list(items(route.data, None))[i:]))
            if not any(a in ipaddress.ip_network(step.network) for a in own):
                raise Refused(BAD_FIRST if i == 0 else BAD_LOOSE if step.is_loose else BAD_STRICT)

    def receive_path_tear(self, r):
        m = r.message
        m.need(SESSION, HOP, SENDER_TEMPLATE)
        # Without a match, or from another previous hop, it is forgotten (RFC 2205 3.1.5).
        self.reservations.pop((key_of(m[SESSION], m[SENDER_TEMPLATE]), m[HOP].address), None)

    def receive_resv(self, r):
        m = r.message
        m.need(SESSION, HOP, TIME_VALUES, STYLE)
        for o in m.objects:
            _ = o.value
        if m[STYLE] not in (FF, SE):
            raise Refused(UNKNOWN_STYLE)
        m.need(FLOWSPEC, FILTER_SPEC)
        known = [x for k, x in self.lsps.items() if k[:3] == tuple(m[SESSION])]
        if not known:
            raise Refused(NO_PATH)
        for f in m.filters():
            x = next((x for x in known if x.key[3:] == tuple(f[FILTER_SPEC])), None)
            if not x:
                raise Refused(NO_SENDER)
            self.accept(x, m, f, r)

    def accept(self, x, m, f, r):
        """One sender in Resv"""
        asked = any(o.kind == LABEL_REQUEST for o in x.objects)
        if asked != (len(f.objects_of(LABEL)) == 1) or asked and f.objects[1].kind != LABEL:
            self.complain("no label directly behind its filter, or an unwanted one (RFC 3209 3.2)")
        number = f[LABEL]
        if number is not None and (number >= 1 << 20 or number < 16 and number not in (0, IMPLICIT_NULL)):
            raise Refused(BAD_LABEL)
        if m[HOP].interface != self.index_of(x.iface):
            self.complain(f"the interface {m[HOP].interface} in Resv is not ours (RFC 2205 A.2)")
        records = f[RECORD_ROUTE] or []
        if records and not any(o.kind == RECORD_ROUTE for o in x.objects):
            self.complain("a recorded route which nobody wanted (RFC 3209 4.4.3)")
        if any(a.address == self.ifaces[x.iface] for a in records):
            return self.dropped.append("a loop in the recorded route")
        x.label, x.route, x.style = number, records, m[STYLE]
        x.expires = time.monotonic() + lifetime(m[TIME_VALUES])

    def receive_resv_tear(self, r):
        m = r.message
        m.need(SESSION, HOP, STYLE, FILTER_SPEC)
        for o in m.objects_of(FILTER_SPEC):
            x = self.lsps.get(key_of(m[SESSION], o.value))
            if not x or x.label is None:
                continue
            if (m[STYLE], m[HOP].interface) != (x.style, self.index_of(x.iface)):
                self.complain("ResvTear with the style or the interface of another reservation (RFC 2205 3.1.6)")
                continue
            x.label = x.expires = None

    def receive_path_err(self, r):
        m = r.message
        m.need(SESSION, ERROR_SPEC, SENDER_TEMPLATE)
        if x := self.lsps.get(key_of(m[SESSION], m[SENDER_TEMPLATE])):
            x.errors.append(m[ERROR_SPEC])

    def receive_resv_err(self, r):
        m = r.message
        m.need(SESSION, HOP, ERROR_SPEC, STYLE)
        senders = [o.value for o in m.objects_of(FILTER_SPEC)]
        for x in self.reservations.values():
            if x.key[:3] == tuple(m[SESSION]) and Sender(*x.key[3:]) in senders:
                x.errors.append(m[ERROR_SPEC])

    def receive_conf(self, r):
        m = r.message
        m.need(SESSION, STYLE, FILTER_SPEC)
        for x in self.reservations.values():
            if x.key == key_of(m[SESSION], m[FILTER_SPEC]):
                x.confirmed = True

    def receive_hello(self, r):
        m = r.message
        kind = next((k for k in (HELLO_REQUEST, HELLO_ACK) if m.objects_of(k)), None)
        if not kind or not m[kind].source:
            raise Dropped("Hello without an instance")
        if kind == HELLO_ACK and m[kind].destination != self.instance:
            self.complain(f"Hello for the instance {m[kind].destination} instead of {self.instance} (RFC 3209 5.3)")
        self.neighbors[r.source] = m[kind]
        if kind == HELLO_REQUEST and self.acknowledges:
            self.send(HELLO, [hello(HELLO_ACK, self.instance, m[kind].source)], r.iface, r.source, ttl=1)

    def say_hello(self, iface, to):
        """Send a request; `neighbors` has the answer."""
        with self.lock:
            known = self.neighbors.get(to)
            self.send(HELLO, [hello(HELLO_REQUEST, self.instance, known.source if known else 0)], iface, to, ttl=1)

    # Time

    def check_time(self, now):
        for x in list(self.lsps.values()):
            if self.refreshes and now > x.next_refresh:
                self.send_path(x)
            if self.expires and x.expires and now > x.expires:
                x.label = x.expires = None
        for k, x in list(self.reservations.items()):
            if self.expires and now > x.expires:
                del self.reservations[k]
            elif self.refreshes and x.label is not None and now > x.next_refresh:
                self.send_resv(x)


def lifetime(period):
    """RFC 2205 3.7: at least (K + 0.5) * 1.5 * R with K = 3"""
    return 3.5 * 1.5 * period


def encoded(m):
    return [o.encode() for o in m.objects]


def check_classes(m):
    """RFC 2205 3.10: the first two bits of an unknown class say what happens. Objects to be ignored are
    removed."""
    known = {c for c, _ in KNOWN} | UNUSED_CLASSES
    for o in m.objects:
        number, ctype = o.kind
        if number not in known and not number & 0x80:
            raise Refused((UNKNOWN_CLASS, number << 8 | ctype))
        if number in known - UNUSED_CLASSES and o.kind not in KNOWN:
            raise Refused((UNKNOWN_CTYPE, number << 8 | ctype))
    m.objects = [o for o in m.objects if o.kind[0] in known or o.kind[0] >= 0xC0]


# Wrong messages: `change` gets the objects of a right one and an address of the receiver, and returns
# what `Speaker.edit` may return. Then the code and value of the answer, `None` when there is none, and
# whether the message is used.
Mistake = namedtuple("Mistake", "name kind change error is_used")
UNKNOWN = b"\1\2\3\4"


def damaged(change):
    """Change octets of the message, which has no checksum."""

    def f(objects, _to, kind=PATH):
        data = Message(kind, objects, 255).encode()
        return change(data[:2] + b"\0\0" + data[4:])

    return f


def with_length(data, more):
    """Add octets, which the length of the message includes."""
    return data[:6] + struct.pack("!H", len(data) + len(more)) + data[8:] + more


MISTAKES = [
    Mistake("another version", PATH, damaged(lambda d: b"\x20" + d[1:]), None, False),
    Mistake("a wrong checksum", PATH, damaged(lambda d: d[:2] + b"\x12\x34" + d[4:]), None, False),
    Mistake("an unknown type of message", PATH, damaged(lambda d: d[:1] + b"\x63" + d[2:]), None, False),
    Mistake("a length above that of the packet", PATH, damaged(lambda d: d[:6] + struct.pack("!H", len(d) + 4) + d[8:]), None, False),
    Mistake("an object without its header", PATH, damaged(lambda d: with_length(d, b"\0\0\xe0\1")), None, False),
    Mistake("an object of 6 octets", PATH, damaged(lambda d: with_length(d, b"\0\6\xe0\1\0\0")), None, False),
    Mistake("an object beyond the message", PATH, damaged(lambda d: with_length(d, b"\0\x10\xe0\1\0\0\0\0")), None, False),
    Mistake("Path without a hop", PATH, lambda o, to: without(o, HOP), None, False),
    Mistake("Path without a sender", PATH, lambda o, to: without(o, SENDER_TEMPLATE), None, False),
    Mistake("a name longer than its object", PATH, lambda o, to: instead(o, Object(SESSION_ATTRIBUTE, b"\7\7\0\x09abcd")), None, False),
    Mistake("objects in another order", PATH, lambda o, to: o[::-1], None, True),
    Mistake("a NULL object", PATH, lambda o, to: [*o, Object((0, 9), UNKNOWN)], None, True),
    Mistake("an unknown class", PATH, lambda o, to: [*o, Object((0x70, 1), UNKNOWN)], (UNKNOWN_CLASS, 0x7001), False),
    Mistake("an unknown class to be ignored", PATH, lambda o, to: [*o, Object((0xA0, 1), UNKNOWN)], None, True),
    Mistake("an unknown class to be passed on", PATH, lambda o, to: [*o, Object((0xE0, 1), UNKNOWN)], None, True),
    Mistake("an unknown C-Type", PATH, lambda o, to: [*o, Object((207, 9), UNKNOWN)], (UNKNOWN_CTYPE, 207 << 8 | 9), False),
    Mistake("an empty explicit route", PATH, lambda o, to: added(o, explicit_route()), BAD_ROUTE, False),
    Mistake("a damaged explicit route", PATH, lambda o, to: added(o, explicit_route(b"\1\x10\0\0")), BAD_ROUTE, False),
    Mistake("an unknown step at the beginning", PATH, lambda o, to: added(o, explicit_route(b"\x55\4\0\0", to)), BAD_ROUTE, False),
    Mistake("a route which begins elsewhere", PATH, lambda o, to: added(o, explicit_route("198.51.100.1", to)), BAD_FIRST, False),
    Mistake("a strict step to nowhere", PATH, lambda o, to: added(o, explicit_route(to, "198.51.100.1")), BAD_STRICT, False),
    Mistake("a loose step to nowhere", PATH, lambda o, to: added(o, explicit_route(to, "loose 198.51.100.1")), BAD_LOOSE, False),
    Mistake("an unknown protocol in the LSP", PATH, lambda o, to: instead(o, label_request(0x1234)), UNSUPPORTED_L3PID, False),
    Mistake("a loop", PATH, lambda o, to: added(o, record_route(to)), LOOP, False),
    Mistake("a negative rate", PATH, lambda o, to: instead(o, traffic(SENDER_TSPEC, (-1, 0, 0, 20, 1500))), BAD_TSPEC, False),
    Mistake("a session nobody asked for", RESV, lambda o, to: instead(o, session("198.51.100.1", 9, to)), NO_PATH, False),
    Mistake("a sender nobody knows", RESV, lambda o, to: instead(o, filter_spec("198.51.100.1", 9)), NO_SENDER, False),
    Mistake("an unknown style", RESV, lambda o, to: instead(o, style(0x99)), UNKNOWN_STYLE, False),
    Mistake("an unknown class in Resv", RESV, lambda o, to: [*o, Object((0x70, 1), UNKNOWN)], (UNKNOWN_CLASS, 0x7001), False),
    Mistake("a reserved label", RESV, lambda o, to: instead(o, label(5)), BAD_LABEL, False),
    Mistake("a label of 21 bits", RESV, lambda o, to: instead(o, label(1 << 20)), BAD_LABEL, False),
    Mistake("Resv without a sender", RESV, lambda o, to: without(o, FILTER_SPEC, LABEL), None, False),
]
