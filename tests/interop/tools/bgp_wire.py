"""BGP wire format shared by the interop peers and load replay."""

import socket
import struct

OPEN, UPDATE, NOTIFICATION, KEEPALIVE, REFRESH = 1, 2, 3, 4, 5
BEGIN, END = 1, 2


def message(kind, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def capability(code, value=b""):
    return bytes([code, len(value)]) + value


def family(text):
    afi, safi = text.split("/")
    return int(afi), int(safi)


def open_message(local, asn, families, options, extra, extensions=b""):
    """Both peers request enhanced refresh and disable periodic keepalives."""
    caps = b"".join(capability(1, struct.pack("!HBB", afi, 0, safi)) for afi, safi in families)
    caps += capability(2) + capability(70) + extra
    if "no_as4" not in options:
        caps += capability(65, struct.pack("!I", asn))
    if "add_path" in options:
        caps += capability(69, b"".join(struct.pack("!HBB", afi, safi, 3) for afi, safi in families))
    caps += extensions
    for option in options:
        if option.startswith("role="):
            caps += capability(9, bytes([int(option[5:])]))
    params = bytes([2, len(caps)]) + caps
    short_as = 23456 if asn > 65535 else asn
    body = struct.pack("!BHH4sB", 4, short_as, 0, socket.inet_aton(local), len(params))
    return message(OPEN, body + params)


class Wrong(Exception):
    """The daemon has sent something invalid."""


def need(cond, what):
    if not cond:
        raise Wrong(what)


def header(data, *, extended):
    need(len(data) == 19 and data[:16] == b"\xff" * 16, "short or invalid BGP header")
    size, kind = struct.unpack("!HB", data[16:])
    limit = 65535 if extended and kind != OPEN else 4096
    need(19 <= size <= limit, f"invalid BGP length {size}")
    return size, kind


def messages(data, *, extended=False):
    """Split a complete stream. A trailing fragment is an error."""
    pos = 0
    while pos < len(data):
        size, kind = header(data[pos : pos + 19], extended=extended)
        need(pos + size <= len(data), "incomplete BGP message")
        yield kind, data[pos + 19 : pos + size]
        pos += size


def attributes(data):
    """Flags, code, value and all octets of each attribute."""
    while data:
        need(len(data) >= 3, "short attribute")
        flags, code = data[:2]
        head = 4 if flags & 0x10 else 3
        end = head + int.from_bytes(data[2:head], "big")
        need(len(data) >= end, f"attribute {code} is too long")
        yield flags, code, data[head:end], data[:end]
        data = data[end:]


def parts(body):
    """Withdrawn networks, attributes and announced networks of an UPDATE."""
    need(len(body) >= 4, "short UPDATE")
    size = struct.unpack("!H", body[:2])[0]
    need(4 + size <= len(body), "incomplete withdrawals")
    withdrawn, body = body[2 : 2 + size], body[2 + size :]
    size = struct.unpack("!H", body[:2])[0]
    need(2 + size <= len(body), "length of attributes")
    return withdrawn, body[2 : 2 + size], body[2 + size :]


def nlris(data, afi=None, safi=1, add_path=False):
    """Yield path IDs and encoded networks. IPv4 and IPv6 unicast share the default framing."""
    pos = 0
    while pos < len(data):
        path = b""
        if add_path:
            need(pos + 4 < len(data), "short path identifier")
            path = data[pos : pos + 4]
            pos += 4
        if safi in (133, 134):
            head = 2 if data[pos] >= 0xF0 else 1
            need(pos + head <= len(data), "short FlowSpec length")
            size = head + (int.from_bytes(data[pos : pos + head], "big") & 0xFFF)
        elif afi == 25:
            need(pos + 2 <= len(data), "short EVPN route")
            size = 2 + data[pos + 1]
        else:
            size = 1 + (data[pos] + 7) // 8
        need(pos + size <= len(data), "short network")
        yield path, data[pos : pos + size]
        pos += size


# Lengths of addresses in bits
FAMILIES = {f"{afi}/{safi}": bits for afi, bits in ((1, 32), (2, 128)) for safi in (1, 2, 4, 128, 129)}


def networks(data, fam, add_path, withdrawn):
    """Path identifiers, networks, their labels, and all of it as it was received."""
    afi, safi = family(fam)
    for identifier, encoded in nlris(data, afi, safi, add_path):
        path = int.from_bytes(identifier, "big")
        raw = identifier + encoded
        if safi in (133, 134):
            yield path, encoded.hex(), "", raw
            continue
        if afi == 25:
            # Segment and labels can change between announcement and withdrawal.
            segment, end = (encoded[10:20], 32 + encoded[31] // 8) if encoded[0] == 2 else (b"", len(encoded))
            key = encoded[:10] + encoded[10 + len(segment) : end]
            yield path, key.hex(), (segment + encoded[end:]).hex(), raw
            continue
        bits, net = encoded[0], encoded[1:]
        labels = ""
        if safi in (4, 128):
            if withdrawn:
                net, bits = net[3:], bits - 24
            else:
                end = False
                while not end:
                    need(bits >= 24, "no bottom of the label stack")
                    end, labels = net[2] & 1, labels + net[:3].hex()
                    net, bits = net[3:], bits - 24
        plain = bits - (64 if safi in (128, 129) else 0)
        need(0 <= plain <= FAMILIES[fam], f"length {bits}")
        if plain % 8:
            need(net[-1] & (0xFF >> plain % 8) == 0, "bits behind the prefix")
        yield path, f"{net.hex()}/{plain}", labels, raw


def changes(body, *, strict=False):
    """Family, encoded NLRI and attributes. None withdraws, empty NLRI ends a table."""
    withdrawn, attrs, nets = parts(body)
    if not withdrawn and not attrs and not nets:
        yield "1/1", b"", None
        return
    base, last, reach, unreach, has_hop = [], 0, None, None, False
    for flags, code, value, _ in attributes(attrs):
        # Only the width of the length field can differ without changing the observation.
        flags &= ~0x10
        if code == 14:
            need(reach is None, "MP_REACH_NLRI twice")
            need(len(value) >= 5 and len(value) > 5 + value[3], "short or empty MP_REACH")
            afi, safi, size = struct.unpack("!HBB", value[:4])
            need(value[4 + size] == 0, "reserved octet")
            reach = f"{afi}/{safi}", value[5 + size :], f"next hop {value[4 : 4 + size].hex()} flags {flags:02x}"
        elif code == 15:
            need(unreach is None, "MP_UNREACH_NLRI twice")
            need(flags == 0x80 and len(value) >= 3, f"invalid MP_UNREACH {flags:02x} {value.hex()}")
            unreach = "{}/{}".format(*struct.unpack("!HB", value[:3])), value[3:]
        else:
            need(not strict or code > last, f"attribute {code} after {last}")
            last, has_hop = code, has_hop or code == 3
            base.append(f"{flags:02x} {code} {value.hex()}")
    if withdrawn:
        yield "1/1", withdrawn, None
    if unreach:
        fam, data = unreach
        need(data or not (withdrawn or base or reach or nets), "end mark with something else")
        yield fam, data, None
    if reach:
        fam, data, hop = reach
        need(not strict or not has_hop, "two next hops")
        yield fam, data, [hop, *base]
    if nets:
        need(not strict or has_hop, "no next hop")
        yield "1/1", nets, base
    elif strict and not reach:
        need(not base, "attributes without networks")
