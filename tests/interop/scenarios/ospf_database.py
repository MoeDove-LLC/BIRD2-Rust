"""Random link state databases. Hand-made neighbors send the same LSAs to the original and to
this implementation, whose routes, own LSAs and outputs of commands have to be equal. The
database need not make sense: there are links to nowhere, wrong prefixes and routers with
contradictory flags.

Opaque LSAs of OSPFv2 are among them, many of them damaged. Only we refuse those which cannot be read
(RFC 7684 5) and tell in words what is in them, so just their headers are compared.

The seed is in BIRD_SEED, the number of changes in BIRD_PROGRAMS."""

import ipaddress
import os
import random
import re
import socket
import struct
import time

from netlab import Failure
from scenarios import rounds
from scenarios._ospf_original import as_original
from scenarios._ospf_speaker import EXT, LINK, MAX_AGE, NET, NSSA, PREFIX, RT, SUM_NET, SUM_RT, Peer, Speaker, ip, lsa
from scenarios._raw import inside
from scenarios.ospf_networks import command, configure, normalize, outputs, sort_runs
from scenarios.ospf_random import differences, original_first, seed_for

HEAD = """
router id 10.255.0.1;
protocol device { scan time 1; }
"""
OPAQUE_AREA, OPAQUE_AS = 10, 11
# Added to IDs of LSAs which only the original takes
REFUSED = 0x100
FAST = "hello 1; dead 12; wait 2; retransmit 2;"
COMMANDS = (
    "show ospf",
    "show ospf topology",
    "show ospf topology all",
    "show ospf state",
    "show ospf state all",
    "show ospf lsadb",
    "show ospf lsadb global o2",
    "show ospf lsadb area 0",
    "show ospf lsadb area 0.0.0.1 type 1 o2",
    "show ospf lsadb type 0x4005 router 10.255.0.3",
    "show ospf lsadb link type 8",
    "show ospf lsadb self",
    "show ospf lsadb self area 1 type 3",
    "show route all",
)
ME, ROUTERS, DR = 1, range(2, 9), 8
NETS = ["10.50.0.0/24", "10.50.1.0/24", "10.50.2.0/24", "10.50.4.0/24", "10.50.5.0/24", "10.50.0.0/22", "10.50.4.0/22", "10.50.1.0/25", "10.50.2.7/32", "0.0.0.0/0"]
EXT_NETS = ["172.16.0.0/24", "172.16.1.0/24", "172.16.4.0/24", "172.16.0.0/22", "172.16.4.0/22", "10.50.1.0/24", "10.50.0.0/22", "0.0.0.0/0", "172.16.1.1/32"]
OPT_E, OPT_P, OPT_DN = 0x02, 0x08, 0x80
FLAG_B, FLAG_E, FLAG_V, FLAG_NT = 1 << 24, 2 << 24, 4 << 24, 16 << 24


def rid(n):
    return f"10.255.0.{ME}" if n == ME else f"10.0.0.{n}"


def mask(length):
    return (0xFFFFFFFF << (32 - length)) & 0xFFFFFFFF


def to_ip6(text):
    """Replace networks and addresses of OSPFv2 in a text by those for OSPFv3."""

    def one(m):
        a, b, c, d = m[1].split(".")
        length = "" if not m[2] else f"/{0 if m[2] == '/0' else 128 if m[2] == '/32' else 40 + int(m[2][1:])}"
        if a == "0":
            return "::" + length
        return ("2001:db8:%s:%s::%s" % (b, c, d) if a == "10" else f"2001:db9:0:{c}::{d}").replace("::0", "::") + length

    return re.sub(r"(?<![\d.])((?:10\.(?!255\.|0\.0\.)|172\.16\.|0\.0\.)[\d.]+)(/\d+)?", one, text)


def is_readable(kind, body):
    """Do TLVs of an opaque LSA fit into it, and those of prefixes and links into others?"""

    def walk(b, heads):
        while b:
            ty, size = struct.unpack_from("!HH", b) if len(b) >= 4 else (0, len(b))
            value = b[4 : 4 + size]
            if len(b) < 4 + size:
                return False
            # Nothing is known about other address families.
            is_known = ty in heads and (kind == 8 or value[3 - ty : 4 - ty] == b"\0")
            if is_known and len(value) >= heads[ty] and not walk(value[heads[ty] :], {}):
                return False
            b = b[4 + (size + 3) // 4 * 4 :]
        return True

    return kind not in (4, 7, 8) or walk(body, {4: {}, 7: {1: 8, 2: 12}, 8: {1: 12}}[kind])


def split(net):
    addr, length = net.split("/")
    return ip(addr), int(length)


class Model:
    def __init__(self, rnd):
        self.rnd = rnd
        kinds = [rnd.choice(("", "", "stub;", "nssa;")) for _ in range(rnd.randrange(4))]
        # The first area is not the backbone when it is the only one.
        self.areas = [0 if kinds else rnd.randrange(2)] + list(range(1, len(kinds) + 1))
        self.kinds = dict(zip(self.areas, [""] + kinds))
        if self.areas == [1]:
            self.kinds[1] = rnd.choice(("nssa;", "stub;"))
        self.lsas = {}
        # The peer of the virtual link is reached through a network of the area 1.
        self.has_vlink = self.kinds.get(1) == "" and len(self.areas) > 1 and rnd.random() < 0.6
        self.pe = rnd.random() < 0.2
        self.rfc1583 = "yes" if rnd.choice((True, False)) and type(self) is Model else "no"
        # Some prefix-LSAs refer to LSAs of other routers. The original does not show the
        # rest of the router then.
        self.has_wrong_refs = rnd.random() < 0.4
        self.has_fragments = rnd.random() < 0.4
        self.ecmp = rnd.choice(("no", "no", "yes"))
        self.new_options()

    def fill(self):
        for a in self.areas:
            for r in ROUTERS:
                self.lsas[a, RT, ip(rid(r)), ip(rid(r))] = self.router(a, r)
            for lan in (1, 2, 3):
                self.lsas[a, NET, ip(f"10.{a}.{lan}.{DR}"), ip(rid(DR))] = self.network(a, lan)

    def options_of(self, area):
        return {"": OPT_E, "stub;": 0, "nssa;": OPT_P}[self.kinds[area]]

    def new_options(self):
        rnd = self.rnd
        maybe = lambda p, text: text if rnd.random() < p else ""
        self.cost = {(a, i): rnd.randrange(1, 5) for a in self.areas for i in (1, 2)}
        self.options = f"ecmp {self.ecmp};" + maybe(0.5, "merge external yes;") + maybe(0.2, "stub router yes;")
        self.options += maybe(0.2, "graceful restart yes;") + f"rfc1583compat {self.rfc1583};" + ("vpn pe yes;" if self.pe else "")
        self.area_options = {}
        # A range in two areas has another meaning in the original.
        nets, ext_nets = rnd.sample(NETS[:9], 4), rnd.sample(EXT_NETS[:7], 4)
        for a in self.areas:
            text = maybe(0.7, f"networks {{ {nets[a]}{rnd.choice(('', ' hidden'))}; }};")
            text += maybe(0.3, f"stubnet {rnd.choice(NETS[:9])} {{ {rnd.choice(('hidden', 'cost 3'))}; }};")
            if self.kinds[a]:
                text += maybe(0.7, "summary;") + maybe(0.5, f"default cost {rnd.randrange(1, 9)};")
            if self.kinds[a] == "nssa;":
                text += "translator stability 1;" + maybe(0.4, "translator;") + maybe(0.7, f"external {{ {ext_nets[a]} {rnd.choice(('', 'hidden', 'tag 7'))}; }};")
                text += maybe(0.4, "summary; default nssa;" + maybe(0.5, "default cost2 5;"))
            self.area_options[a] = text
        vias = ["blackhole"] + [f"via 10.{a}.1.77" for a in self.areas if not any(self.kinds.values())]
        self.statics = "".join(
            f"route {n} {rnd.choice(vias)} {{ {rnd.choice(('', 'ospf_metric1 = 3;', 'ospf_metric2 = 5; ospf_tag = 6;'))} }};"
            for n in rnd.sample(EXT_NETS, rnd.randrange(4))
        )

    def config(self):
        text = HEAD
        is_stub = len(self.areas) == 1 and self.kinds[self.areas[0]] == "stub;"
        if not is_stub:
            text += f"protocol static {{ ipv4; {self.statics} }}\n"
        text += f"protocol ospf v2 o2 {{ ipv4 {{ import all; export {'none' if is_stub else 'where source = RTS_STATIC'}; }}; {self.options}\n"
        for a in self.areas:
            text += f"area {a} {{ {self.kinds[a]} {self.area_options[a]}\n"
            text += f'interface "p{a}" {{ type ptp; cost {self.cost[a, 1]}; {FAST} }};\n'
            text += f'interface "n{a}" {{ type broadcast; priority 0; cost {self.cost[a, 2]}; {FAST} }};\n'
            text += f"virtual link {rid(DR)} {{ {FAST} }};\n" if self.has_vlink and a == 1 else ""
            text += "};\n"
        return text + "}\n"

    # Contents of LSAs

    def metric(self):
        return self.rnd.choice((1, 1, 2, 2, 3, 4, 4, 5, 0, 200, 0xFFFF))

    def link(self, ty, id, data, metric, tos=0):
        return struct.pack("!IIBBH", id, data, ty, tos, metric) + b"\0\0\0\7" * tos

    def router(self, a, r):
        rnd = self.rnd
        links = []
        if r == 2 and rnd.random() < 0.95:
            links.append(self.link(1, ip(rid(ME)), ip(f"10.{a}.111.2"), self.metric()))
        for other in ROUTERS:
            if other != r and rnd.random() < 0.3:
                links.append(self.link(1, ip(rid(other)), ip(f"10.9.{other}.{r}"), self.metric()))
        for lan in (1, 2, 3):
            # Sometimes, there are more interfaces in one network.
            if rnd.random() < (0.95 if (r, lan) == (DR, 1) else 0.35):
                links.append(self.link(2, ip(f"10.{a}.{lan}.{DR}"), ip(f"10.{a}.{lan}.{r}"), self.metric()))
        for n in rnd.sample(NETS, rnd.randrange(3)):
            addr, length = split(n)
            links.append(self.link(3, addr, mask(length), self.metric()))
        if rnd.random() < 0.05:
            links.append(self.link(3, ip("10.50.6.0"), rnd.choice((0xFF00FF00, 0xFFFFFF00)), 1, rnd.randrange(3)))
        if r == DR and a == 0 and self.has_vlink and rnd.random() < 0.95:
            links.append(self.link(4, ip(rid(ME)), ip(f"10.1.1.{DR}"), self.metric()))
        rnd.shuffle(links)
        flags = sum(f for f, p in ((FLAG_B, 0.6), (FLAG_E, 0.7), (FLAG_V, 0.2), (FLAG_NT, 0.1)) if rnd.random() < p)
        return self.options_of(a), struct.pack("!I", flags | len(links)) + b"".join(links)

    def network(self, a, lan):
        members = [r for r in ROUTERS if self.rnd.random() < 0.7]
        if lan == 1:
            members += [ME] * (self.rnd.random() < 0.95)
        self.rnd.shuffle(members)
        return self.options_of(a), struct.pack("!I", mask(24)) + b"".join(struct.pack("!I", ip(rid(r))) for r in members)

    def external(self, area=None):
        """Content of an external LSA, or of that of an NSSA. Unlike the original, we do not use forwarding
        addresses in stub areas and NSSAs, except for those of the same NSSA (RFC 3101 2.5)."""
        rnd = self.rnd
        is_nssa = area is not None
        a = area if is_nssa else rnd.choice(self.areas)
        addrs = ("0.0.0.0", "0.0.0.0", "10.50.4.9", "10.50.5.9", f"10.{a}.1.77", f"10.{a}.2.77", f"10.{a}.111.77", "10.99.0.1")
        # Any address may be reached by a default route of a stub area.
        fwaddr = rnd.choice(addrs) if is_nssa or not any(self.kinds.values()) else "0.0.0.0"
        metric = rnd.choice((1, 2, 3, 4, 0, 0xFFFFFF)) | rnd.choice((0, 1 << 31))
        # The original overflows when such networks are aggregated.
        metric = rnd.choice((metric, metric, 0xFFFF00 | 1 << 31))
        options = OPT_E if not is_nssa else OPT_P if fwaddr != "0.0.0.0" and rnd.random() < 0.7 else 0
        options |= OPT_DN if rnd.random() < 0.1 else 0
        return options, metric, ip(fwaddr), rnd.choice((0, 0, 5))

    def opaque(self):
        """Body of TLVs, such as those of RFC 3630, 7684, 7770 and 8665, half of them damaged. The structure
        of LSAs with prefixes and links has to be right, others are taken as they are."""
        rnd = self.rnd
        tlv = lambda ty, value: struct.pack("!HH", ty, len(value)) + value + bytes(-len(value) % 4)
        word = lambda: struct.pack("!I", rnd.choice((0, 1, 32, 16000, ip(rid(ME)), 0xFFFFFFFF)))
        kind = rnd.choice((1, 4, 7, 8, 77))
        if kind == 1:
            subs = (tlv(1, b"\1"), tlv(2, word()), tlv(3, word()), tlv(5, word()), tlv(8, word() * 8), tlv(16, word() * 3))
            body = rnd.choice((tlv(1, word()), tlv(2, b"".join(x for x in subs if rnd.random() < 0.8))))
        elif kind == 4:
            block = word()[1:] + b"\0" + tlv(1, word()[1:])
            body = b"".join(x for x in (tlv(1, word()), tlv(8, b"\0\1"), tlv(9, block), tlv(14, block), tlv(12, b"\1\5")) if rnd.random() < 0.8)
        elif kind == 7:
            sid = tlv(2, bytes((rnd.choice((0, 0x60, 0x0C)), 0, 0, 0)) + word())
            body = tlv(1, bytes((1, rnd.choice((24, 32, 33)), 0, 0x40)) + word() + sid) + tlv(2, bytes((32, 0, 0, 5, 0, 0, 0, 0)) + word() + sid)
        elif kind == 8:
            body = tlv(1, b"\1\0\0\0" + word() * 2 + tlv(2, b"\x60\0\0\0" + word()[1:]) + tlv(3, b"\x60\0\0\0" + word() * 2))
        else:
            body = word() * rnd.randrange(1, 5)
        body = bytearray(body or word())
        if rnd.random() < 0.5:
            body[rnd.randrange(len(body))] = rnd.choice((0, 1, 3, 4, 9, 0xFF))
        if rnd.random() < 0.1:
            body = body[: rnd.randrange(4, len(body) + 1, 4)]
        # Those which we refuse have their own IDs.
        id = kind << 24 | rnd.randrange(3) + (0 if is_readable(kind, bytes(body)) else REFUSED)
        return id, bytes(body)

    def change(self):
        rnd = self.rnd
        a = rnd.choice(self.areas)
        r = rnd.choice(ROUTERS)
        rt = ip(rid(r))
        kind = rnd.randrange(14)
        if kind < 3:
            key, new = (a, RT, rt, rt), self.router(a, r)
        elif kind < 5:
            lan = rnd.choice((1, 2, 3))
            key, new = (a, NET, ip(f"10.{a}.{lan}.{DR}"), ip(rid(DR))), self.network(a, lan)
        elif kind < 8:
            addr, length = split(rnd.choice(NETS + ["10.%d.1.0/24" % a]))
            metric = rnd.choice((self.metric(), self.metric(), 0xFFFFFF, 0xFFFFF0))
            options = self.options_of(a) | (OPT_DN if rnd.random() < 0.1 else 0)
            bits = (32 - length) if length < 32 else 0
            key, new = (a, SUM_NET, addr + bits, rt), (options, struct.pack("!II", mask(length), metric))
        elif kind < 9:
            key = (a, SUM_RT, ip(rid(rnd.randrange(1, 11))), rt)
            new = (self.options_of(a), struct.pack("!II", 0, rnd.choice((self.metric(), 0xFFFFFF))))
        elif kind >= 12:
            id, body = self.opaque()
            is_everywhere = rnd.random() < 0.3 and not all(self.kinds.values())
            key = (0, OPAQUE_AS, id, rt) if is_everywhere else (a, OPAQUE_AREA, id, rt)
            new = (self.options_of(a), body)
        else:
            is_nssa = self.kinds[a] == "nssa;"
            if not is_nssa and all(self.kinds.values()):
                return
            if is_nssa:
                # There is no rule for equal LSAs of one router in two areas.
                r = rnd.choice([r for r in ROUTERS if r % 3 == a % 3])
            addr, length = split(rnd.choice(EXT_NETS))
            bits = (32 - length) if length < 32 else 0
            options, metric, fwaddr, tag = self.external(a if is_nssa else None)
            key = (a, NSSA, addr + bits, ip(rid(r))) if is_nssa else (0, EXT, addr + bits, ip(rid(r)))
            new = (options, struct.pack("!IIII", mask(length), metric, fwaddr, tag))
        if kind >= 5 and rnd.random() < 0.35:
            self.lsas.pop(key, None)
        else:
            self.lsas[key] = new


class Model3(Model):
    """The same for OSPFv3. Networks are in separate LSAs, and links have identifiers of
    interfaces: 1000 + the other router, or 10 * the network + the router."""

    KINDS = {RT: 0x20, NET: 0x20, SUM_NET: 0x20, SUM_RT: 0x20, EXT: 0x40, NSSA: 0x20, LINK: 0, PREFIX: 0x20}

    def config(self):
        text = to_ip6(super().config())
        return text.replace("ospf v2 o2 { ipv4", "ospf v3 o2 { ipv6").replace("static { ipv4", "static { ipv6")

    def comparable_state(self, text, original):
        """A cross-router prefix reference can split the referenced node
        in the original's verbose display and hide its prefix list."""
        affected = {}
        for (area, ty, _, advertiser), (_, body) in self.lsas.items():
            if ty != PREFIX:
                continue
            kind, index, owner = struct.unpack_from("!HII", body, 2)
            if owner == advertiser:
                continue
            domain = f"area {ipaddress.IPv4Address(area)}"
            router = ipaddress.IPv4Address(owner)
            if kind == (0x2000 | NET):
                affected[domain, f"\tnetwork [{router}-{index}]"] = "\t\taddress "
            elif kind == (0x2000 | RT):
                affected[domain, f"\trouter {router}"] = "\t\tstubnet "
        if not affected:
            return text

        domain, node, repeated = "", "", False
        seen, lines = {}, []
        for line in text.splitlines():
            if line.startswith("area "):
                domain = line
            if line and not line.startswith("\t\t"):
                node = line
                repeated = original and (domain, node) in seen
            if field := affected.get((domain, node)):
                block = seen.setdefault((domain, node), set())
                if line.startswith(field) or (repeated and line in block):
                    continue
                block.add(line)
            if line:
                lines.append(line)
        return "\n".join(lines)

    def options_of(self, area):
        return super().options_of(area) | 0x11

    @staticmethod
    def prefix(net, options, value=0):
        addr, length = to_ip6(net).split("/")
        length = int(length)
        return struct.pack("!BBH", length, options, value) + ipaddress.ip_address(addr).packed[: (length + 31) // 32 * 4]

    def put(self, area, ty, id, r, body):
        self.lsas[area, ty, id, ip(rid(r))] = (self.KINDS[ty], body)

    def drop(self, area, ty, r, id=None):
        for k in [k for k in self.lsas if k[:2] == (area, ty) and k[3] == ip(rid(r)) and id in (None, k[2])]:
            del self.lsas[k]

    def put_router(self, a, r):
        rnd = self.rnd
        links = []
        link = lambda ty, metric, own, other, r: links.append(struct.pack("!BBHIII", ty, 0, metric, own, other, ip(rid(r))))
        if r == 2 and rnd.random() < 0.95:
            link(1, self.metric(), 102, self.ifaces[f"p{a}"], ME)
        for other in ROUTERS:
            if other != r and rnd.random() < 0.4:
                link(1, self.metric(), 1000 + other, 1000 + r, other)
        for lan in (1, 2, 3):
            if rnd.random() < (0.95 if (r, lan) == (DR, 1) else 0.35):
                link(2, self.metric(), 10 * lan + r, 10 * lan + DR, DR)
        if r == DR and a == 0 and self.has_vlink and rnd.random() < 0.95:
            link(4, self.metric(), 900, 0x80000001, ME)
        rnd.shuffle(links)
        flags = sum(f for f, p in ((FLAG_B, 0.6), (FLAG_E, 0.7), (FLAG_V, 0.2), (FLAG_NT, 0.1)) if rnd.random() < p)
        options = self.options_of(a) & ~rnd.choice((0, 0, 0, 0, 0, 0, 1, 0x10))
        self.drop(a, RT, r)
        # Links may be divided to more LSAs, of which the first one may have any identifier.
        cut, ids = len(links), (0, 5)
        if self.has_fragments:
            cut, ids = rnd.randrange(len(links) + 1), rnd.choice(((0, 5), (0, 5), (3, 1)))
        for id, part in zip(ids, (links[:cut], links[cut:])):
            if part or id == ids[0]:
                self.put(a, RT, id, r, struct.pack("!I", flags | options) + b"".join(part))

    def put_prefixes(self, a, r, id, ty, ref_id, ref_rt, nets):
        rnd = self.rnd
        list = [self.prefix(n, rnd.choice((0, 0, 0, 0, 0, 1)) | (2 if n.endswith("/32") else 0), self.metric()) for n in nets]
        ref = struct.pack("!HHII", len(list), 0x2000 | ty, ref_id, ip(rid(ref_rt)))
        self.put(a, PREFIX, id, r, ref + b"".join(list))

    def change(self):
        rnd = self.rnd
        a = rnd.choice(self.areas)
        r = rnd.choice(ROUTERS)
        kind = rnd.randrange(14)
        if kind < 3:
            self.put_router(a, r)
        elif kind < 5:
            lan = rnd.choice((1, 2, 3))
            self.put_network(a, lan)
        elif kind < 7:
            ref = RT, 0, r
            if self.has_wrong_refs:
                ref = rnd.choice((ref, ref, (RT, 5, r), (RT, 0, 2), (NET, 10 * 2 + DR, DR), (LINK, 0, r)))
            self.put_prefixes(a, r, rnd.randrange(2), *ref, rnd.sample(NETS, rnd.randrange(4)))
        elif kind < 8:
            self.put_link(a, r)
        elif kind < 10:
            net = rnd.choice(NETS + [f"10.{a}.1.0/24"])
            self.drop(a, SUM_NET, r, id := NETS.index(net) if net in NETS else 77)
            if rnd.random() < 0.65:
                metric = rnd.choice((self.metric(), self.metric(), 0xFFFFFF, 0xFFFFF0))
                options = rnd.choice((0, 0, 0, 0, 1, 16))
                self.put(a, SUM_NET, id, r, struct.pack("!I", metric) + self.prefix(net, options))
        elif kind < 11:
            to = rnd.randrange(1, 11)
            self.drop(a, SUM_RT, r, to)
            if rnd.random() < 0.65:
                metric = rnd.choice((self.metric(), 0xFFFFFF))
                self.put(a, SUM_RT, to, r, struct.pack("!III", self.options_of(a), metric, ip(rid(to))))
        else:
            is_nssa = self.kinds[a] == "nssa;"
            if not is_nssa and all(self.kinds.values()):
                return
            if is_nssa:
                r = rnd.choice([r for r in ROUTERS if r % 3 == a % 3])
            ty, area = (NSSA, a) if is_nssa else (EXT, 0)
            net = rnd.choice(EXT_NETS)
            self.drop(area, ty, r, id := EXT_NETS.index(net))
            if rnd.random() < 0.65:
                options, metric, fwaddr, tag = self.external(a if is_nssa else None)
                px = (8 if options & OPT_P and is_nssa else 0) | (16 if options & OPT_DN else 0) | rnd.choice((0,) * 9 + (1,))
                metric = metric & 0xFFFFFF | (1 << 26 if metric >> 31 else 0) | (1 << 25 if fwaddr else 0) | (1 << 24 if tag else 0)
                body = struct.pack("!I", metric) + self.prefix(net, px)
                if fwaddr:
                    body += ipaddress.ip_address(to_ip6(str(ipaddress.ip_address(fwaddr)))).packed
                self.put(area, ty, id, r, body + (struct.pack("!I", tag) if tag else b""))

    def put_network(self, a, lan):
        self.put(a, NET, 10 * lan + DR, DR, self.network(a, lan)[1])

    def put_link(self, a, r):
        """Link-LSA on our broadcast interface. When it is missing, the original finds no path
        to the router even when there is one of the same cost through another network."""
        link = f"n{a}"
        self.drop(link, LINK, r)
        if self.ecmp == "yes" or self.rnd.random() < 0.9:
            addr = b"\0" * 16 if self.ecmp == "no" and self.rnd.random() < 0.05 else ipaddress.ip_address(f"fe80::1:{r}").packed
            self.put(link, LINK, 10 + r, r, struct.pack("!I", self.options_of(a)) + addr + struct.pack("!I", 0))

    def fill(self):
        for a in self.areas:
            for r in ROUTERS:
                self.put_router(a, r)
                self.put_link(a, r)
                self.put_prefixes(a, r, 0, RT, 0, r, self.rnd.sample(NETS, 2) + [f"10.{a}.77.{r}/32"])
            for lan in (1, 2, 3):
                self.put_network(a, lan)
                self.put_prefixes(a, DR, 10 + lan, NET, 10 * lan + DR, DR, [f"10.{a}.{lan}.0/24"])


class Side:
    def __init__(self, lab, model, impl, name):
        self.impl, self.model = impl, model
        self.node, self.other = lab.node(name), lab.node(f"{name}-peers")
        self.is_v2, peers = type(model) is Model, []
        for a in model.areas:
            for name, n, link in ((f"p{a}", 2, 111), (f"n{a}", DR, 1)):
                addrs = [f"10.{a}.{link}.{i}" for i in (1, n)]
                if not self.is_v2:
                    addrs = [to_ip6(x) for x in addrs]
                lab.link(self.node, self.other, names=(name, name))
                macs = [f"02:00:00:00:0{i}:{link:02x}" for i in (1, 2)]
                for node, i, j in ((self.node, 0, 1), (self.other, 1, 0)):
                    node.ip("link", "set", name, "down")
                    node.ip("link", "set", name, "address", macs[i], "addrgenmode", "none")
                    node.ip("link", "set", name, "up")
                    if self.is_v2:
                        node.ip("addr", "add", f"{addrs[i]}/24", "dev", name)
                        for addr, m in ((addrs[j], macs[j]), ("224.0.0.5", "01:00:5e:00:00:05"), ("224.0.0.6", "01:00:5e:00:00:06")):
                            node.ip("neigh", "replace", addr, "lladdr", m, "dev", name, "nud", "permanent")
                    else:
                        node.ip("addr", "add", f"{addrs[i]}/64", "dev", name, "nodad")
                        node.ip("addr", "add", f"fe80::{link}:{(1, n)[i]}/64", "dev", name, "nodad")
                iface_id = 102 if n == 2 else 10 + DR
                peers.append(Peer(name, addrs[1], rid(n), a, model.options_of(a), dr=n == DR, iface_id=iface_id))
        # A neighbor to send LSAs in an area or on a link
        self.main = {p.area: p for p in reversed(peers)} | {p.iface: p for p in peers}
        if model.has_vlink:
            addrs = [x if self.is_v2 else to_ip6(x) for x in (f"10.1.1.{DR}", "10.1.1.1")]
            peers.append(Peer("n1", addrs[0], rid(DR), 0, model.options_of(0), unicast=addrs[1], iface_id=900))
        with inside(self.node):
            model.ifaces = {p.iface: socket.if_nametoindex(p.iface) for p in peers}
        self.node.start(impl, self.config())
        self.speaker = Speaker(self.other, peers)
        self.count = 2 * len(model.areas)

    def config(self):
        return as_original(self.model.config()) if self.impl == "new" else self.model.config()

    def wait(self, lab):
        full = lambda: self.node.show("show ospf neighbors o2").count("Full/") >= self.count
        lab.wait(full, 60, f"neighbors of {self.impl}")

    def view(self):
        texts = {}
        for c, text in outputs(self.node, COMMANDS):
            text = re.sub(r"(\[\w+) \d\d:\d\d:\d\d\.\d+", r"\1", text)
            # Empty entries are included.
            text = re.sub(r"(Number of LSAs in DB:\t)\d+", r"\1", text)
            # Words about opaque LSAs, and those which only the original has
            text = re.sub(r"^\t\t(te|capabilities|sr|prefix|adjacency|link|unusable)[ ,].*\n", "", text + "\n", flags=re.M)[:-1]
            text = re.sub(r"^( 000[ab]  .{51}[0-9a-f]{4}).*$", r"\1", text, flags=re.M)
            text = re.sub(rf"^ 000[ab]  \d+\.0\.{REFUSED >> 8}\.\d .*\n", "", text + "\n", flags=re.M)[:-1]
            # Ages, and also sequence numbers of own LSAs
            text = re.sub(r"^( [0-9a-f]{4}  .{16}10\.255\.0\.1 .*?)[0-9a-f]{8} +\d+    [0-9a-f]{4}$", r"\1", text, flags=re.M)
            text = re.sub(r"^( [0-9a-f]{4}  .*  [0-9a-f]{8}) +\d+ ", r"\1", text, flags=re.M)
            # The original does not sort addresses more than 2^31 apart in the right order.
            texts[c] = sort_runs(text, r" [0-9a-f]{4}  ")
        own = sorted(self.speaker.own.items(), key=str)
        texts["own LSAs"] = "\n".join(f"{a} {ty} {id:08x} {o:02x} {b.hex(' ', 4)}" for (a, ty, id), (o, b) in own)
        if not self.is_v2:
            for command in ("show ospf state", "show ospf state all"):
                texts[command] = self.model.comparable_state(texts[command], self.impl == "ref")
            # LSAs of the same age are in the order of their arrival.
            for kind in ("stubnet|address", "router", "network"):
                texts = {k: sort_runs(normalize(t, "o3"), rf"\t\t({kind}) ") for k, t in texts.items()}
            # Identifiers depend on the order of origination.
            texts["own LSAs"] = "\n".join(sorted(re.sub(r"^(\S+ [3457]) \S+", r"\1", x) for x in texts["own LSAs"].splitlines()))
        return texts


def test_databases(lab, a, b):
    return run(lab, a, b, Model)


def test_databases3(lab, a, b):
    return run(lab, a, b, Model3)


def run(lab, a, b, kind):
    steps = rounds("BIRD_PROGRAMS", 20)
    seed = seed_for(a, b)
    model = kind(random.Random(seed))
    sides = [Side(lab, model, impl, f"side{i}") for i, impl in enumerate(original_first(a, b))]
    [s.wait(lab) for s in sides]
    model.fill()
    [model.change() for _ in range(60)]
    sent, seqs = {}, {}
    try:
        for step in range(steps + 1):
            if step:
                [model.change() for _ in range(model.rnd.randrange(1, 9))]
            by_area = {area: [] for area in [*model.areas, *model.ifaces]}
            for key in sent.keys() | model.lsas.keys():
                old, new = sent.get(key), model.lsas.get(key)
                if old == new:
                    continue
                area, ty, id, rt = key
                seqs[key] = seqs.get(key, 0x80000000) + 1
                options, body = new or old
                x = lsa(ty, id, rt, options, body, seqs[key], 1 if new else MAX_AGE)
                by_area[area if ty not in (EXT, OPAQUE_AS) else next(k for k in model.areas if not model.kinds[k])].append(x)
            sent = dict(model.lsas)
            for s in sides:
                for area, lsas in by_area.items():
                    s.speaker.update(s.main[area], sorted(lsas))
            # Removing an absent LSA or restoring one in the same batch
            # can leave nothing to send. Exercise both reloads in that case.
            if step % 7 == 6 or not any(by_area.values()):
                model.new_options()
                for s in sides:
                    configure(s.node, s.config())
            # MinLSArrival and the period of calculations
            time.sleep(1.5)
            end, reloaded = time.monotonic() + 30, time.monotonic()
            while found := differences(*(s.view() for s in sides)):
                if time.monotonic() > end:
                    if directory := os.environ.get("BIRD_KEEP"):
                        keep(directory, model, sides)
                    raise Failure(f"seed {seed}, step {step}\n" + "\n".join(found) + "\n" + model.config())
                if time.monotonic() - reloaded > 8:
                    # The original forgets some requests for a calculation.
                    command(sides[0].node, "reload o2")
                    reloaded = time.monotonic()
                time.sleep(0.3)
    finally:
        [s.speaker.stop() for s in sides]
    return f"seed {seed}"


def keep(directory, model, sides):
    for s in sides:
        with open(os.path.join(directory, s.node.name), "w") as f:
            f.write(model.config() + "".join(f"\n### {c}\n{t}\n" for c, t in s.view().items()))


test_databases.weight = test_databases3.weight = 3
test_databases.differential = test_databases3.differential = True
