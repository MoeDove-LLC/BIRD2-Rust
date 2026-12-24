"""Strict decoder of BMP written from the RFCs: 7854, 8671 (Adj-RIB-Out), 9069
(Loc-RIB) and 9972 (statistics). It keeps what a monitoring station knows: peers and
their routes. Anything which is not allowed there is a failure."""

import ipaddress
import os
import struct
import sys

from netlab import check

sys.path.append(os.path.join(os.path.dirname(__file__), "../tools"))
from bgp_speaker import networks  # noqa: E402

VIEWS = {0x00: "pre", 0x40: "post", 0x10: "out-pre", 0x50: "out-post"}
# Lengths of known statistics
COUNTERS = {0, 1, 2, 3, 4, 5, 6, 11, 12, 13}
GAUGES = {7, 8, 14, 15, 18, 20}
FAMILY_GAUGES = {9, 10, 16, 17, 19, 21, 22, 23, 26, 27, 28, 38}


class Peer:
    def __init__(self, asn, bgp_id, families, add_path):
        self.asn, self.bgp_id = asn, bgp_id
        self.families, self.add_path = families, add_path
        self.routes = {}
        self.ends = set()
        self.statistics = {}


def text_of(addr, is_ip6):
    if is_ip6:
        return str(ipaddress.IPv6Address(addr))
    check(addr[:12] == bytes(12), "IPv4 address without zeros before it")
    return str(ipaddress.IPv4Address(addr[12:]))


def bgp_message(b, kind):
    """The body of the first message and the rest."""
    check(len(b) >= 19 and b[:16] == b"\xff" * 16, f"wrong marker {b[:19].hex()}")
    size, typ = struct.unpack("!HB", b[16:19])
    check(typ == kind and 19 <= size <= len(b), f"BGP message of type {typ} and length {size}, expected type {kind}")
    return b[19:size], b[size:]


def capabilities(open_body):
    """AS number, identifier, families and those with received and sent path identifiers."""
    version, asn, _, bgp_id, size = struct.unpack("!BHH4sB", open_body[:10])
    params = open_body[10:]
    if size == 255 and params[:1] == b"\xff":
        # RFC 9072
        size, params, wide = struct.unpack("!H", params[1:3])[0], params[3:], True
    else:
        wide = False
    check(version == 4 and size == len(params), "wrong OPEN")
    families, add_path = set(), {}
    while params:
        typ, n, head = (params[0], struct.unpack("!H", params[1:3])[0], 3) if wide else (params[0], params[1], 2)
        value, params = params[head : head + n], params[head + n :]
        check(typ == 2 and len(value) == n, f"parameter {typ} of OPEN")
        while value:
            code, n = value[:2]
            data, value = value[2 : 2 + n], value[2 + n :]
            check(len(data) == n, "short capability")
            if code == 1:
                afi, _, safi = struct.unpack("!HBB", data)
                families.add((afi, safi))
            elif code == 65:
                asn = struct.unpack("!I", data)[0]
            elif code == 69:
                for i in range(0, len(data), 4):
                    afi, safi, mode = struct.unpack("!HBB", data[i : i + 4])
                    add_path[afi, safi] = mode
    return asn, bgp_id, families or {(1, 1)}, add_path


def tlvs(b):
    out = []
    while b:
        check(len(b) >= 4, "short TLV")
        typ, n = struct.unpack("!HH", b[:4])
        check(len(b) >= 4 + n, "TLV longer than the message")
        out.append((typ, b[4 : 4 + n]))
        b = b[4 + n :]
    return out


def key_of(n, f):
    """Network without labels, which are not a part of its identity, and the labels."""
    path, _, n = n.rpartition(" ")
    b = bytes.fromhex(n)
    labels = b""
    if f[1] == 128:
        end = 4
        # A stack ends by its flag, or is a single value used for withdrawals.
        while not b[end - 1] & 1 and b[end - 3 : end] not in (b"\x80\0\0", b"\0\0\0"):
            end += 3
        labels, b = b[1:end], bytes([b[0] - 8 * (end - 1)]) + b[end:]
    elif f == (25, 70) and b[0] == 1:
        labels, b = b[-3:], b[:-3]
    elif f == (25, 70) and b[0] == 2:
        size = 2 + 8 + 10 + 4 + 1 + 6 + 1
        size += b[size - 1] // 8
        # Neither is the ethernet segment (RFC 7432 7.2).
        labels, b = b[size:] + b[10:20], b[:1] + b[2:10] + b[20:size]
    return f"{f[0]}/{f[1]} {path} {b.hex()}", labels.hex()


def update(b, add_path):
    """Withdrawn and announced networks with attributes, or the family of End-of-RIB."""
    n = struct.unpack("!H", b[:2])[0]
    gone, b = b[2 : 2 + n], b[2 + n :]
    n = struct.unpack("!H", b[:2])[0]
    attrs, nets = b[2 : 2 + n], b[2 + n :]
    check(len(attrs) == n, "attributes longer than the message")
    if not gone and not attrs and not nets:
        return [], [], (1, 1)
    base, codes, reach, unreach = [], [], None, None
    while attrs:
        flags, code = attrs[:2]
        head = 4 if flags & 0x10 else 3
        n = int.from_bytes(attrs[2:head], "big")
        value, attrs = attrs[head : head + n], attrs[head + n :]
        check(len(value) == n, "attribute longer than the message")
        codes.append(code)
        if code == 14:
            reach = value
        elif code == 15:
            unreach = value
        else:
            base.append(f"{flags & 0xEF:02x} {code} {value.hex()}")
    check(len(set(codes)) == len(codes), f"repeated attributes {codes}")
    list = lambda f, data: [key_of(x, f) for x in networks(data, *f, f in add_path)]
    withdrawn, announced = list((1, 1), gone), list((1, 1), nets)
    if unreach is not None:
        f = struct.unpack("!HB", unreach[:3])
        if len(unreach) == 3:
            check(codes == [15] and not gone and not nets, "End-of-RIB with something else")
            return [], [], f
        withdrawn += list(f, unreach[3:])
    if reach is not None:
        afi, safi, n = struct.unpack("!HBB", reach[:4])
        base.append(f"next hop {reach[4 : 4 + n].hex()}")
        announced += list((afi, safi), reach[5 + n :])
    if announced:
        check({1, 2} <= set(codes) and (3 in codes or 14 in codes), f"missing mandatory attributes: {codes}")
    return [n for n, _ in withdrawn], [(n, [*sorted(base), f"labels {l}"]) for n, l in announced], None


class Station:
    """State of one monitored router."""

    def __init__(self):
        self.peers = {}
        self.info = None
        self.ended = False
        # Counts of kinds of messages, reasons of ends of peers
        self.counts, self.reasons = {}, []
        self.mirrored = []
        # Withdrawals of routes which were not announced
        self.unknown = 0

    def receive(self, m):
        check(m[0] == 3 and not self.ended, "wrong version or a message after Termination")
        typ, b = m[1], m[2:]
        self.counts[typ] = self.counts.get(typ, 0) + 1
        if typ == 4:
            check(self.info is None, "another Initiation")
            self.info = dict(tlvs(b))
            check({1, 2} <= set(self.info), "Initiation without sysDescr or sysName")
            return
        check(self.info is not None, "Initiation has to be the first message")
        if typ == 5:
            info = tlvs(b)
            check(any(t == 1 and len(v) == 2 for t, v in info), "Termination without a reason")
            self.ended = True
            return
        kind, flags, rd, addr, asn, bgp_id, sec, usec = struct.unpack("!BB8s16sI4sII", b[:42])
        body = b[42:]
        check(kind <= 3 and usec < 1000000, f"type of peer {kind}, time {usec}")
        if kind == 3:
            check(addr == bytes(16) and flags & 0x7F == 0, "Loc-RIB with an address or unknown flags")
            address = ""
        else:
            address = text_of(addr, flags & 0x80)
            check(flags & 0x0F == 0, f"unknown flags {flags:x}")
            check(kind != 0 or rd == bytes(8), "global instance with a distinguisher")
            check(kind != 1 or rd != bytes(8), "RD instance without a distinguisher")
        key = (kind, rd.hex(), address)
        if typ == 3:
            return self.peer_up(key, asn, bgp_id, body, flags)
        peer = self.peers.get(key)
        check(peer is not None, f"message of type {typ} for an unknown peer {key}")
        check((peer.asn, peer.bgp_id) == (asn, bgp_id), f"another AS number or identifier of {key}")
        if typ == 2:
            return self.peer_down(key, body)
        if typ == 1:
            return self.report(peer, body)
        if typ == 6:
            for t, v in tlvs(body):
                check(t in (0, 1), f"unknown TLV {t} of Route Mirroring")
                if t == 0:
                    whole = v[:16] == b"\xff" * 16 and struct.unpack("!H", v[16:18])[0] == len(v)
                    check(whole, f"mirrored message {v.hex()}")
                    self.mirrored.append((key, v))
            return
        check(typ == 0, f"unknown type {typ}")
        check(1 < sec, "time is missing")
        view = "best" if kind == 3 else VIEWS[flags & 0x50]
        body, rest = bgp_message(body, 2)
        check(not rest, "data after UPDATE")
        add_path = peer.add_path["out" if "out" in view else "in"] if kind != 3 else set()
        gone, new, end = update(body, add_path)
        routes = peer.routes.setdefault(view, {})
        for n in gone:
            self.unknown += routes.pop(n, None) is None
        for n, attrs in new:
            routes[n] = attrs
        for f in {tuple(map(int, n.split()[0].split("/"))) for n in [*gone, *(x[0] for x in new)]} | ({end} if end else set()):
            check(f in peer.families, f"family {f} of {key} was not negotiated")
        if end:
            peer.ends.add((view, end))

    def peer_up(self, key, asn, bgp_id, body, flags):
        check(key not in self.peers, f"another Peer Up for {key}")
        local, body = body[:20], body[20:]
        sent, body = bgp_message(body, 1)
        received, body = bgp_message(body, 1)
        info = tlvs(body)
        a, b = capabilities(sent), capabilities(received)
        if key[0] == 3:
            check(local == bytes(20) and any(t == 3 and v for t, v in info), "wrong Peer Up of Loc-RIB")
        else:
            text_of(local[:16], flags & 0x80)
        check(b[:2] == (asn, bgp_id), f"OPEN of AS{b[0]} {b[1].hex()}, header of AS{asn} {bgp_id.hex()}")
        # Modes: 1 receives, 2 sends
        both = lambda mine, their: {f for f in a[3] if a[3][f] & mine and b[3].get(f, 0) & their}
        self.peers[key] = Peer(asn, bgp_id, a[2] & b[2], {"in": both(1, 2), "out": both(2, 1)})

    def peer_down(self, key, body):
        reason, rest = body[0], body[1:]
        check(1 <= reason <= 6, f"reason {reason} of Peer Down")
        if reason in (1, 3):
            bgp_message(rest, 3)
        elif reason == 2:
            check(len(rest) == 2, "event of the state machine")
        elif reason == 6:
            check(key[0] == 3 and tlvs(rest), "end of Loc-RIB")
        else:
            check(not rest, f"data after the reason {reason}")
        self.reasons.append((key, reason))
        del self.peers[key]

    def report(self, peer, body):
        count = struct.unpack("!I", body[:4])[0]
        list = tlvs(body[4:])
        check(count == len(list), f"{count} statistics announced, {len(list)} sent")
        peer.statistics = {}
        for t, v in list:
            size = 4 if t in COUNTERS else 8 if t in GAUGES else 11 if t in FAMILY_GAUGES else None
            check(size == len(v), f"statistics {t} with {len(v)} octets")
            name = (t, *struct.unpack("!HB", v[:3])) if size == 11 else t
            check(name not in peer.statistics, f"statistics {name} twice")
            peer.statistics[name] = int.from_bytes(v[-8:], "big")

    def routes(self):
        """All routes as pairs of a description and attributes."""
        return {f"{key} {view} {n}": attrs for key, p in self.peers.items() for view, r in p.routes.items() for n, attrs in r.items()}

    def ends(self):
        return {(key, *e) for key, p in self.peers.items() for e in p.ends}


def decode(path, ignore_types=False):
    """States of all sessions whose messages are in a file made by the collector. The
    original gives another type to internal neighbors."""
    stations = []
    with open(path) as f:
        lines = f.read().split("\n")[:-1]
    for i, line in enumerate(lines):
        m = bytes.fromhex(line)
        if ignore_types and m[1] <= 3 and m[2] == 2:
            m = m[:2] + b"\0" + m[3:]
        if m[1] == 4:
            stations.append(Station())
        check(stations, "Initiation has to be the first message")
        try:
            stations[-1].receive(m)
        except Exception as e:
            check(False, f"message {i} {line[:400]}: {type(e).__name__} {e}")
    return stations
