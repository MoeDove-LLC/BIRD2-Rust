"""UPDATE messages of all families and random changes of them."""

import re
import struct

IP4, IP6, VPN4, VPN6 = "1/1", "2/1", "1/128", "2/128"
FLOW4, FLOW6, EVPN = "1/133", "2/133", "25/70"
FAMILIES = [IP4, IP6, VPN4, VPN6, FLOW4, FLOW6, EVPN]

RD = "0000fde800000001"
ESI = "00112233445566778899"
GLOBAL6 = "20010db8000100000000000000000009"
LINK6 = "fe800000000000000000000000000009"

NEXT_HOPS = {
    IP4: "0a010009",
    IP6: GLOBAL6,
    VPN4: "00" * 8 + "0a010009",
    VPN6: "00" * 8 + GLOBAL6,
    FLOW4: "",
    FLOW6: "",
    EVPN: "0a010009",
}
NETWORKS = {
    IP4: ["180b0102", "080c", "200b010203", "00"],
    IP6: ["3020010db80005", "8020010db8000500000000000000000001", "00"],
    VPN4: [f"70000641{RD}0b0102", f"88000640000c81{RD}0b0103"],
    VPN6: [f"88000641{RD}20010db80005"],
    FLOW4: ["0f01180b010202100b01038106048119", "0b01180b01020c8104058150", "0f01180b010206110bb89505dc0b812e"],
    FLOW6: ["0c01300020010db80005038106", "0e02400020010db8000100020d8105"],
    EVPN: [
        # The first ones have no labels, the original would give them those of a
        # network before them.
        f"0311{RD}00000005200b000001",
        f"0417{RD}{ESI}200b000001",
        f"0119{RD}{ESI}0000000500000a",
        f"0221{RD}{ESI}00000005300200000000010000000a",
        # Labels over 2^20 are not exported by the original.
        f"0228{RD}{ESI}0000000530020000000002200b00000100000a00000b",
    ],
}

ORIGIN = (0x40, 1, "00")
PATH4 = (0x40, 2, "02030000fdea0001000000000007")
PATH2 = (0x40, 2, "0203fdea5ba00007")
LOCAL_PREF = (0x40, 5, "000000c8")
PREFIX_SID = 40
# Attributes which may be added to any message
OTHERS = [
    (0x80, 4, "00000007"),
    (0x40, 6, ""),
    (0xC0, 7, "0000fdea0a000009"),
    (0xC0, 7, "fdea0a000009"),
    (0xC0, 8, "fde80001fde80002"),
    (0xC0, 8, "ffffff01"),
    (0xC0, 8, "ffffff02"),
    (0x80, 9, "0a000007"),
    (0x80, 10, "0a0000080a000009"),
    (0xC0, 16, "00020001000000ff" + "4004000000000001"),
    (0xC0, 16, "0002fdea00000001"),
    (0xC0, 17, "02020001000000000007"),
    (0xC0, 18, "000100000a000009"),
    (0xC0, 32, "000000010000000200000003"),
    (0x80, 26, "01000b0000000000000005"),
    (0xC0, 35, "00000001"),
    (0xC0, 22, "0006000064" + "0a010009"),
    (0xC0, 99, "0102"),
    (0x80, 98, "03"),
    # The original does not show such a long value to the end.
    (0xD0, 97, "0a" * 100),
]


class Message:
    """Parts of a message; lengths are computed when it is written."""

    def __init__(self, withdrawn="", attrs=(), nets=""):
        self.withdrawn, self.nets = bytes.fromhex(withdrawn), bytes.fromhex(nets)
        self.attrs = [(f, c, bytes.fromhex(v) if isinstance(v, str) else v) for f, c, v in attrs]

    def hex(self):
        out = b""
        for f, c, v in self.attrs:
            f |= 0x10 if len(v) > 255 else 0
            size = struct.pack("!H", len(v)) if f & 0x10 else bytes([len(v)])
            out += bytes([f, c]) + size + v
        parts = [struct.pack("!H", len(self.withdrawn)), self.withdrawn, struct.pack("!H", len(out)), out, self.nets]
        return b"".join(parts).hex()


def head(fam):
    afi, safi = map(int, fam.split("/"))
    return struct.pack("!HB", afi, safi).hex()


def reach(fam, nets, hop=None):
    hop = NEXT_HOPS[fam] if hop is None else hop
    return (0x80, 14, head(fam) + f"{len(hop) // 2:02x}{hop}00" + "".join(nets))


def unreach(fam, nets):
    return (0x80, 15, head(fam) + "".join(nets))


def valid(rnd, fam, base):
    """Random valid message with networks of a family."""
    nets = sorted(rnd.sample(NETWORKS[fam], rnd.randint(1, len(NETWORKS[fam]))), key=NETWORKS[fam].index)
    attrs = [*base, *rnd.sample(OTHERS, rnd.randint(0, 4))]
    if fam == IP4 and rnd.random() < 0.7:
        return Message(rnd.choice(["", "180b0909"]), [*attrs, (0x40, 3, NEXT_HOPS[IP4])], "".join(nets))
    if rnd.random() < 0.1:
        return Message(attrs=[unreach(fam, nets)])
    hop = None
    if fam in (IP6, VPN6) and rnd.random() < 0.3:
        zeros = "00" * 8 if fam == VPN6 else ""
        hop = zeros + GLOBAL6 + zeros + LINK6
    if fam == EVPN and rnd.random() < 0.3:
        hop = GLOBAL6
    return Message(attrs=[*attrs, reach(fam, nets, hop)])


def octet(rnd):
    return rnd.choice([0, 1, 2, 0x18, 0x20, 0x21, 0x7F, 0x80, 0x81, 0xF0, 0xFF, rnd.randrange(256)])


def change(rnd, data):
    """Change octets, or insert and remove some."""
    data = bytearray(data)
    for _ in range(rnd.randint(1, 2)):
        pos = rnd.randint(0, len(data))
        what = rnd.randrange(8)
        if what == 0:
            data.insert(pos, octet(rnd))
        elif what == 1:
            del data[pos : pos + rnd.randint(1, 5)]
        elif what == 2:
            data[pos:pos] = data[pos : pos + rnd.randint(1, 12)]
        elif pos < len(data):
            data[pos] = octet(rnd) if what < 5 else data[pos] ^ 1 << rnd.randrange(8)
    return bytes(data)


def damaged(rnd, m):
    """Change a valid message in one or two places."""
    for _ in range(rnd.randint(1, 2)):
        what = rnd.randrange(10)
        i = rnd.randrange(len(m.attrs)) if m.attrs else 0
        if not m.attrs or what == 0:
            m.nets = change(rnd, m.nets)
            continue
        f, c, v = m.attrs[i]
        if what == 1:
            del m.attrs[i]
        elif what == 2:
            m.attrs.insert(rnd.randrange(len(m.attrs)), m.attrs[i])
        elif what == 3:
            m.attrs[i] = (rnd.choice([0x40, 0x80, 0xC0, 0xE0, 0x00, 0x60]), c, v)
        elif what == 4:
            # The original does not know Prefix-SID, so it does not check it.
            code = rnd.randrange(130)
            m.attrs[i] = (f, 41 if code == PREFIX_SID else code, v)
        elif what == 5:
            rnd.shuffle(m.attrs)
        else:
            m.attrs[i] = (f, c, change(rnd, v))
    return m


# Options with which the new implementation does what the original does, where an RFC wants
# something else (docs/RFC.md). Those after them in the same block are stronger.
AS_ORIGINAL = [
    (r"\b(?:template|protocol) bgp(?: \w+)? \{", "deterministic med off; interpret communities; allow local cluster id;"),
    (r"\bflow[46] \{", "validate off;"),
    (r"\b(?:ipv4|ipv6|vpn4|vpn6) mpls \{", "multiple labels always;"),
]


def as_original(impl, conf):
    """The same configuration for comparisons of both implementations."""
    for start, options in AS_ORIGINAL if impl == "new" else []:
        conf = re.sub(start, lambda m: f"{m[0]} {options}", conf)
    return conf
