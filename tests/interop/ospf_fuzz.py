#!/usr/bin/env python3
"""The same OSPF packets for both programs.

    ospf_fuzz.py --new target/release/bird --ref /path/to/original/bird [--seeds 1-100]

Simulated routers send valid, old and damaged packets, time passes, links fail and the
configuration changes, everything at random but the same for both daemons. After each step,
sent packets, messages, neighbors, interfaces and databases have to be equal, apart from
intended differences (docs/DIFFERENCES.md), which this program knows. Where this
implementation follows RFCs instead (docs/RFC.md), options give the old behaviour.

A failed seed is repeated with `--seeds N -v`, which shows the steps.
"""

import os
import random
import re
import socket
import struct
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "tools")]
import frozen  # noqa: E402
import netlab  # noqa: E402
import ospf_packets as O  # noqa: E402
from ospf_packets import INITSN, MAXAGE, MAXSN, NAMES, ip4, ip4s  # noqa: E402
from scenarios._ospf_original import as_original  # noqa: E402

DUTRID = ip4("10.0.0.20")
MCAST = {2: ("224.0.0.5", "224.0.0.6"), 3: ("ff02::5", "ff02::6")}
I, M, MS = 4, 2, 1


def bare(line):
    """A line without ages, which are written as `@5@`. The original updates them just once
    in a second, so LSAs near the maximum age may have it already in one program."""
    return re.sub(r"@(\d+)@", lambda m: "MAX" if int(m[1]) >= 3596 else "", line)


def ages(line):
    return [int(a) for a in re.findall(r"@(\d+)@", line)]


def differ(xs, ys, slack=0):
    """Lines which are just in one of the lists; ages may differ a little. With `slack`,
    numbers of repeated lines may differ."""
    cx, cy = Counter(map(bare, xs)), Counter(map(bare, ys))
    old = {bare(t) for t in xs + ys if any(a >= 3590 for a in ages(t))}
    bad = {k for k in cx | cy if abs(cx[k] - cy[k]) > (slack if cx[k] and cy[k] else 0) and k not in old}
    if bad:
        return sorted(x for x in xs if bare(x) in bad), sorted(y for y in ys if bare(y) in bad)
    if slack:
        return None
    for a, b in zip(sorted(xs, key=bare), sorted(ys, key=bare)):
        if bare(a) == bare(b) and any(abs(i - j) > 3 for i, j in zip(ages(a), ages(b))):
            return [a], [b]
    return None


class Fake:
    """A simulated router."""

    def __init__(self, link, n, rid, ver):
        self.link, self.n, self.rid = link, n, ip4(rid)
        self.ip = (f"10.{link}.0.{n}" if ver == 2 else f"fe80::{n:x}")
        self.mac = bytes([2, 0, 0, 0, 1 + link, n])
        self.ver = ver
        self.dd = {}  # per daemon: imms, dds of its last packet
        self.seq = 0
        self.chunks = []
        self.state = "none"
        self.db = {}
        self.unacked = {}
        self.wanted = {}
        self.role = (0, 0)
        self.prio = 1
        self.csn = 1

    @property
    def master(self):
        return self.rid > DUTRID


class Dut(frozen.Daemon):
    """A tested daemon with interfaces eth0 and eth1, whose other ends are here."""

    def __init__(self, lab, clock, impl):
        self.name = impl
        super().__init__(lab, clock, lab.node(impl), impl)
        self.socks = []
        n = self.node
        for i in (0, 1):
            dev, out = f"eth{i}", f"{impl}{i}"
            netlab.sh("ip", "link", "add", out, "type", "veth", "peer", "name", dev, "netns", n.ns)
            netlab.sh("ip", "link", "set", out, "up")
            n.ip("link", "set", dev, "address", f"02:00:00:00:00:{i + 1:02x}")
            n.ip("link", "set", dev, "addrgenmode", "none")
            n.ip("addr", "add", f"10.{i}.0.20/24", "dev", dev)
            n.ip("addr", "add", "fe80::20/64", "dev", dev, "nodad")
            n.ip("addr", "add", f"2001:db8:{i}::20/64", "dev", dev, "nodad")
            n.ip("link", "set", dev, "up")
            self.add_neighbors(i)
            self.socks.append(frozen.packet_socket(out))
        self.early = []
        self.logpos = 0

    def add_neighbors(self, i):
        fakes = [(a, f"02:00:00:00:{1 + i:02x}:{k:02x}") for k in (11, 12, 31, 41) for a in (f"10.{i}.0.{k}", f"fe80::{k:x}")]
        for a, mac in fakes + frozen.OSPF_GROUPS:
            self.node.ip("neigh", "replace", a, "lladdr", mac, "dev", f"eth{i}", "nud", "permanent")

    def drain(self):
        """Packets sent since the last call."""
        self.collect()
        out, self.early = self.early, []
        return out

    def collect(self):
        for i, s in enumerate(self.socks):
            for f in frozen.frames(s):
                p = O.parse(f[14:]) if f[12:14] in (b"\x08\0", b"\x86\xdd") else None
                if p:
                    self.early.append((i, p))

    def send(self, link, mac, dst, ipp):
        own = bytes([2, 0, 0, 0, 0, link + 1])
        if ":" in dst:
            to = b"\x33\x33" + socket.inet_pton(socket.AF_INET6, dst)[12:] if dst.startswith("ff") else own
            kind = b"\x86\xdd"
        else:
            to = bytes([1, 0, 0x5E, 0, 0, int(dst.split(".")[3])]) if dst.startswith("224") else own
            kind = b"\x08\0"
        try:
            self.socks[link].send(to + mac + kind + ipp)
        except OSError:
            # The link is down
            pass

    def newlog(self):
        t = self.node.log()
        new, self.logpos = t[self.logpos :], len(t)
        return [re.sub(r"^\S+ \S+ ", "", x) for x in new.splitlines()]


class Fuzz:
    """One run with random steps."""
    def __init__(self, lab, seed, steps, verbose):
        self.lab, self.steps, self.verbose = lab, steps, verbose
        self.r = r = random.Random(seed)
        self.ver = r.choice([2, 2, 3])
        self.clock = frozen.Clock(lab)
        # With a tick in each step, the time of removal of flushed LSAs does not matter
        self.with_ticks = seed % 2 == 0
        self.with_restarts = seed % 3 == 0
        kind = r.choice(["none", "none", "none", "simple", "md5", "sha256"]) if self.ver == 2 else r.choice(["none", "none", "sha256"])
        self.cf = {
            "area": r.choice(["", "", "", "stub;", "nssa;"]),
            "type0": r.choice(["broadcast", "broadcast", "broadcast", "ptp", "nbma", "ptmp"]),
            "type1": r.choice(["ptp", "broadcast"]),
            "auth": kind,
            "prio": r.choice([1, 1, 1, 0, 5]),
            "area1": r.choice([0, 0, 0, 1]),
            "extra": "",
            "opts": "",
            "nroutes": r.choice([0, 1, 3]),
            "nb": [1, 1, 0],
            "pw2": "",
            "stubnets": "",
            "eth1": True,
            "nets": "",
        }
        self.fakes = [Fake(0, 11, "10.0.0.11", self.ver), Fake(0, 31, "10.0.0.31", self.ver), Fake(0, 41, "10.0.0.41", self.ver), Fake(1, 12, "10.0.0.5", self.ver)]
        if self.cf["type0"] == "ptp":
            del self.fakes[r.choice([0, 1])], self.fakes[1]
        self.log = []

    def auth(self):
        k = self.cf["auth"]
        return O.Auth(k, b"secretkey" if k != "simple" else b"secret")

    def auth_conf(self):
        k = self.cf["auth"]
        if k == "none":
            return ""
        if k == "simple":
            return 'authentication simple; password "secret";'
        alg = {"md5": "keyed md5", "sha256": "hmac sha256"}[k]
        return f'authentication cryptographic; password "secretkey" {{ id 1; algorithm {alg}; }};' + self.cf["pw2"]

    def config(self, path):
        c = self.cf
        exp = "none" if c["area"] == "stub;" and not c["area1"] else "all"
        ch = f"ipv{4 if self.ver == 2 else 6} {{ import all; export {exp}; }};"
        nb = ""
        if c["type0"] in ("nbma", "ptmp"):
            a = (lambda k: f"10.0.0.{k}") if self.ver == 2 else (lambda k: f"fe80::{k:x}")
            nb = "neighbors { " + " ".join(a(k) + {0: ";", 1: " eligible;"}[e] for k, e in zip((11, 31, 41), c["nb"]) if e < 2) + " };"
        com = f"hello 10; dead 37; retransmit 5; wait 33; {self.auth_conf()}"
        i0 = f'interface "eth0" {{ type {c["type0"]}; priority {c["prio"]}; {com} {nb} {c["extra"]} }};'
        i1 = f'interface "eth1" {{ type {c["type1"]}; {com} }};' if c["eth1"] else ""
        i0 += c["stubnets"]
        if c["area1"]:
            areas = f'area 0 {{ {i1} }}; area 1 {{ {c["area"]} {i0} }};'
        else:
            areas = f'area {"0" if not c["area"] else "2"} {{ {c["area"]} {i0} {i1} }};'
        if self.ver == 2:
            routes = "".join(f"route 192.168.{k}.0/24 blackhole;" for k in range(c["nroutes"]))
        else:
            routes = "".join(f"route 2001:db8:f{k}::/48 blackhole;" for k in range(c["nroutes"]))
        fam = "ipv4" if self.ver == 2 else "ipv6"
        return (
            f'log "{path}" all;\nrouter id 10.0.0.20;\nwatchdog warning 100000 s;\n'
            "debug protocols all;\nprotocol device { scan time 100000; }\n"
            f"protocol static st {{ {fam}; {routes} }}\n"
            f"protocol ospf v{self.ver} o {{ {ch} {c['opts']} {areas} }}\n"
        )

    def config_of(self, d):
        text = self.config(d.node.path("bird.log"))
        return as_original(text) if d.impl == "new" else text

    # Communication

    def sync(self):
        for d in self.duts:
            d.sync()

    def send(self, f, ty, bodies, dst=None, rid=None, area=None, inst=0, mutate=None, ttl=1, auth=None):
        """bodies: one for each daemon."""
        dst = dst or MCAST[self.ver][0]
        a = auth or self.auth()
        f.csn += 1
        for d, b in zip(self.duts, bodies):
            if b is None:
                continue
            ar = self.area_of(f) if area is None else area
            src = f.ip
            p = a.pack(self.ver, ty, f.rid if rid is None else rid, ar, b, inst, f.csn + 2_000_000_000, src, dst)
            if mutate:
                p = mutate(p)
            ipp = O.ip4_packet(src, dst, p, ttl) if self.ver == 2 else O.ip6_packet(src, dst, p, ttl)
            if len(ipp) <= 1500:
                d.send(f.link, f.mac, dst, ipp)

    def area_of(self, f):
        c = self.cf
        if c["area1"]:
            return 1 if f.link == 0 else 0
        return 0 if not c["area"] else 2

    def optsof(self, f):
        """Options in hello packets"""
        special = self.cf["area"] if (f.link == 0 or not self.cf["area1"]) else ""
        o = {"": 2, "stub;": 0, "nssa;": 8}[special]
        return o if self.ver == 2 else o | 0x11

    def unicast(self, f):
        return f"10.{f.link}.0.20" if self.ver == 2 else "fe80::20"

    def same(self, b):
        return [b, b]

    # Actions

    def a_hello(self, f):
        r = self.r
        k = r.random()
        if k < 0.75:
            f.prio = f.prio if r.random() < 0.8 else r.choice([0, 1, 1, 7])
            me = ip4(f.ip) if self.ver == 2 else f.rid
            others = [ip4(x.ip) if self.ver == 2 else x.rid for x in self.fakes if x.link == f.link]
            dut = ip4(self.unicast(f)) if self.ver == 2 else DUTRID
            if r.random() < 0.4:
                f.role = (r.choice([0, me, dut] + others), r.choice([0, 0, me, dut] + others))
            nb = [DUTRID] if r.random() < 0.93 else []
            nb += [x.rid for x in self.fakes if x.link == f.link and x is not f and r.random() < 0.5]
            b = O.hello(self.ver, 0xFFFFFF00, 10, 37, self.optsof(f), f.prio, *f.role, nb, ifid=5 if r.random() < 0.97 else 6)
            self.note(f"hello from {ip4s(f.rid)} prio {f.prio} dr/bdr {tuple(map(ip4s, f.role))} twoway {DUTRID in nb}")
            unicast = self.cf["type0"] in ("nbma", "ptmp") and f.link == 0
            self.send(f, 1, self.same(b), dst=self.unicast(f) if unicast else None)
        else:
            bad = r.choice(["interval", "dead", "opts", "mask", "short", "rid0", "ownrid", "area", "inst", *(["ver", "len", "sum"] if self.ver == 2 else ["sum"]), "auth", "type", "trail" if self.ver == 2 else "type", "rid" if self.ver == 2 and self.cf[f"type{f.link}"] != "ptp" else "type", "src"])
            self.note(f"bad hello from {ip4s(f.rid)}: {bad}")
            mask = {"mask": r.choice([0xFFFF0000, 0])}.get(bad, 0xFFFFFF00)
            o = self.optsof(f) ^ (r.choice([2, 8, 0x40, 1]) if bad == "opts" else 0)
            b = O.hello(self.ver, mask, 11 if bad == "interval" else 10, 41 if bad == "dead" else 37, o, f.prio, *f.role, [DUTRID])
            kw = {}
            if bad == "short":
                b = b[: r.choice([0, 4, 16])]
            if bad == "rid0":
                kw["rid"] = 0
            if bad == "ownrid":
                kw["rid"] = DUTRID
            if bad == "rid":
                kw["rid"] = f.rid + 1
            if bad == "area":
                kw["area"] = r.choice([0, 77])
            if bad == "inst":
                kw["inst"] = 3
            if bad == "ver":
                kw["mutate"] = lambda p: bytes([p[0] ^ 1]) + p[1:]
            if bad == "len":
                n = r.choice([0, 12, 23, 47, 48, 52, 4000])
                kw["mutate"] = lambda p: p[:2] + struct.pack("!H", n) + p[4:]
            if bad == "sum":
                kw["mutate"] = lambda p: p[:12] + bytes([p[12] ^ 0x5A]) + p[13:]
            if bad == "auth":
                kw["auth"] = O.Auth(r.choice(["none", "simple", "md5"] if self.ver == 2 else ["none", "sha256"]), b"wrong", r.choice([1, 2]))
            if bad == "type":
                t = r.choice([0, 6, 200])
                self.send(f, t, self.same(b))
                return
            if bad == "trail":
                kw["mutate"] = lambda p: p + bytes(8)
            if bad == "src":
                old = f.ip
                f.ip = "10.9.0.77" if self.ver == 2 else "2001:db8:0::77"
                self.send(f, 1, self.same(b))
                f.ip = old
                return
            self.send(f, 1, self.same(b), **kw)

    def dd_flags(self, f):
        views = [f.dd.get(d.name) for d in self.duts]
        return views if all(views) else None

    def new_chunks(self, f):
        r = self.r
        for _ in range(r.choice([0, 1, 3, 12])):
            self.new_lsa(f)
        hs = [x[:20] for x in f.db.values() if struct.unpack("!H", x[:2])[0] < MAXAGE or r.random() < 0.1]
        r.shuffle(hs)
        out = []
        while hs:
            k = r.choice([1, 5, 60])
            out.append(hs[:k])
            hs = hs[k:]
        return out

    def a_dbdes(self, f):
        v = self.dd_flags(f)
        r = self.r
        if not v or r.random() < 0.06:
            return self.bad_dd(f, v)
        o = 0x42 if self.ver == 2 else 0x13
        dut_i = v[0][0] & I
        if f.master:
            if dut_i:
                f.seq = r.randrange(1 << 32)
                f.chunks = self.new_chunks(f)
                fl, hs, seqs = I | M | MS, [], [f.seq] * 2
            else:
                f.seq = (f.seq + 1) & 0xFFFFFFFF
                hs = f.chunks.pop(0) if f.chunks else []
                fl, seqs = MS | (M if f.chunks else 0), [f.seq] * 2
        else:
            if dut_i:
                f.chunks = self.new_chunks(f)
            hs = f.chunks.pop(0) if f.chunks else []
            fl, seqs = (M if f.chunks else 0), [x[1] for x in v]
        self.note(f"dbdes from {ip4s(f.rid)} flags {fl} with {len(hs)}")
        f.last = (fl, seqs, hs)
        self.send(f, 2, [O.dbdes(self.ver, 1500, o, fl, s, hs) for s in seqs], dst=self.unicast(f))

    def bad_dd(self, f, v):
        r = self.r
        o = 0x42 if self.ver == 2 else 0x13
        bad = r.choice(["mtu", "mtu0", "flags", "seq", "opts", "short", "repeat", "badlsa"])
        fl, seqs, hs = getattr(f, "last", (7, [5, 5], []))
        self.note(f"bad dbdes from {ip4s(f.rid)}: {bad}")
        mtu = {"mtu": 1400, "mtu0": 0}.get(bad, 1500)
        if bad == "flags":
            fl ^= r.randrange(8)
        if bad == "seq":
            k = r.choice([1, 2, -1, -1])
            seqs = [s + k for s in seqs]
        if bad == "opts":
            o ^= 1
        if bad == "badlsa":
            ty = r.choice([0, 6, 8, 12]) if self.ver == 2 else r.choice([0x6001, 0x6009, 0xE123])
            hs = [O.lsa(ty, 1, f.rid, INITSN, 1, bytes(8), v3=self.ver == 3)[:20]]
        bodies = [O.dbdes(self.ver, mtu, o, fl, s, hs) for s in seqs]
        if bad == "short":
            n = r.choice([0, 4])
            bodies = [b[:n] for b in bodies]
        self.send(f, 2, bodies, dst=self.unicast(f))

    def body(self, ty, f):
        r = self.r
        if self.ver == 2:
            if ty == 1:
                n = r.randrange(4)
                links = b"".join(
                    r.choice(
                        [
                            struct.pack("!IIBBH", DUTRID, ip4(f.ip), 1, 0, r.choice([1, 10, 65535])),
                            struct.pack("!IIBBH", ip4("10.0.0.20"), ip4(f.ip), 2, 0, 10),
                            struct.pack("!IIBBH", ip4(f"172.16.{r.randrange(4)}.0"), 0xFFFFFF00, 3, 0, 5),
                            struct.pack("!IIBBH", self.fakes[0].rid, ip4(f.ip), 1, 0, 7),
                        ]
                    )
                    for _ in range(n)
                )
                return struct.pack("!BBH", r.choice([0, 1, 2, 3]), 0, n) + links
            if ty == 2:
                return struct.pack("!III", 0xFFFFFF00, f.rid, DUTRID)
            if ty in (3, 4):
                return struct.pack("!II", 0xFFFFFF00 if ty == 3 else 0, r.choice([1, 100, 0xFFFFFF]))
            if ty in (5, 7):
                return struct.pack("!IIII", 0xFFFFFF00, r.choice([0, 0x80000000]) | r.randrange(100), 0, r.randrange(3))
            return b"".join(struct.pack("!HHI", r.choice([1, 7, 9]), 4, r.randrange(500)) for _ in range(r.choice([1, 2])))
        if ty == 0x2001:
            n = r.randrange(3)
            return struct.pack("!I", r.choice([0, 1, 2, 3]) << 24 | 0x13) + b"".join(struct.pack("!BBHIII", 1, 0, 10, 5, r.choice([2, 3, 7]), DUTRID) for _ in range(n))
        if ty == 0x2002:
            return struct.pack("!III", 0x13, f.rid, DUTRID)
        if ty == 0x2003:
            return struct.pack("!IBBHQ", r.choice([1, 100]), 64, 0, 0, 0x20010DB8AAAA0000 + r.randrange(4))
        if ty == 0x2004:
            return struct.pack("!III", 0x13, 5, ip4("10.7.7.7"))
        if ty in (0x4005, 0x2007):
            return struct.pack("!IBBHQ", r.choice([0, 0x04000000]) | r.randrange(100), 64, 0, 0, 0x20010DB8BBBB0000 + r.randrange(8))
        if ty == 0x0008:
            return struct.pack("!I", 1 << 24 | 0x13) + socket.inet_pton(socket.AF_INET6, "fe80::1") + struct.pack("!IBBHQ", 1, 64, 0, 0, 0x20010DB800000000)
        if ty == 0x2009:
            return struct.pack("!HHIIBBHQ", 1, 0x2001, 0, f.rid, 64, 0, 5, 0x20010DB8CCCC0000 + r.randrange(4))
        return b"".join(struct.pack("!HHI", r.choice([1, 7, 9]), 4, r.randrange(500)) for _ in range(2))

    def new_lsa(self, f, wild=False):
        """New or changed LSA of this router in its database."""
        r = self.r
        types = ([1, 2, 3, 4, 5, 7, 9, 10, 11] if self.ver == 2 else [0x2001, 0x2002, 0x2003, 0x2004, 0x4005, 0x2007, 0x0008, 0x2009, 0x000B, 0x8123, 0xA123, 0xC123, 0x0123, 0x2123])
        stub = self.optsof(f) & 2 == 0
        ty = r.choice(types)
        if stub and not wild and (ty in (4, 5, 11) or ty in (0x4005, 0x2004, 0xC123)):
            ty = types[0]
        rt = f.rid
        if r.random() < 0.15:
            rt = r.choice([DUTRID, self.fakes[0].rid, self.fakes[1].rid, ip4("9.9.9.9")])
        if ty == 1:
            id = rt
        elif ty in (3, 5, 7):
            id = ip4(f"172.{16 + ty}.{r.randrange(5)}.0")
        elif ty in (9, 10, 11):
            # C refuses opaque type 3 with other scopes than the link
            id = r.choice([1, 3 if ty == 9 else 1, 4, 77]) << 24 | r.randrange(3)
        elif ty == 2:
            id = r.choice([ip4(f.ip) if self.ver == 2 else 5, ip4("10.77.0.1")])
        else:
            id = r.randrange(4)
        key = (ty, id, rt)
        old = f.db.get(key)
        osn = struct.unpack("!I", old[12:16])[0] if old else INITSN - 1
        k = r.random()
        if k < 0.75:
            sn = (osn + 1) & 0xFFFFFFFF if osn != MAXSN else MAXSN
        elif k < 0.85:
            sn = osn if osn != INITSN - 1 else INITSN
        elif k < 0.9:
            sn = max(osn - 1, INITSN) if osn >= INITSN else osn
        else:
            sn = r.choice([MAXSN, MAXSN - 1, INITSN, 0x80000000, 5])
        age = r.choice([1, 1, 1, 1, 0, 5, 300, 899, 901, 1801, 3590, 3600, 3600, 3599])
        body = self.body(ty, f)
        if r.random() < 0.3 and old:
            body = old[20:]
        x = O.lsa(ty, id, rt, sn, age, body, opts=self.optsof(f), v3=self.ver == 3)
        f.db[key] = x
        self.had.setdefault(ip4s(f.rid), set()).add(O.hdr(x)[1:6])
        return x

    def a_lsupd(self, f):
        r = self.r
        ls = []
        for _ in range(r.choice([1, 1, 2, 5])):
            if f.wanted and r.random() < 0.8:
                k = r.choice(sorted(f.wanted))
                x = f.db.get(k)
                f.wanted.pop(k)
                if x:
                    ls.append(x)
            else:
                ls.append(self.new_lsa(f))
        self.note(f"lsupd from {ip4s(f.rid)}: " + ", ".join(self.lsatext(x) for x in ls))
        self.send(f, 4, self.same(O.lsupd(ls)), dst=self.r.choice([None, self.unicast(f)]))

    def a_serve(self, f):
        """Answer all requests"""
        ls = []
        for k in sorted(f.wanted):
            x = f.db.get(k)
            if x and sum(map(len, ls)) + len(x) < 1300:
                ls.append(x)
                f.wanted.pop(k)
        if ls:
            self.note(f"serve from {ip4s(f.rid)}: " + ", ".join(self.lsatext(x) for x in ls))
            self.send(f, 4, self.same(O.lsupd(ls)), dst=self.unicast(f))

    def lsatext(self, x):
        a, t, i, rt, s, c, n = O.hdr(x)
        return f"{t:04x}/{ip4s(i)}/{ip4s(rt)}/{s:08x}/@{a}@"

    def a_badlsupd(self, f):
        r = self.r
        x = self.new_lsa(f, wild=True)
        bad = r.choice(["sum", "sum0", "count", "short", "lsalen", "type", "body", "scope", "old", "len20"])
        n = None
        if bad == "sum":
            x = x[:16] + bytes([x[16] ^ 1]) + x[17:]
        if bad == "sum0":
            x = x[:16] + b"\0\0" + x[18:]
        if bad == "count":
            n = r.choice([0, 2, 0xFFFFFFFF])
        if bad == "short":
            x = x[: r.choice([4, 19, 20])]
        if bad == "lsalen":
            x = x[:18] + struct.pack("!H", r.choice([0, 19, 20, 21, 23, len(x) + 4, 65535])) + x[20:]
        if bad == "type":
            x = O.lsa(r.choice([0, 6, 8, 12, 255]) if self.ver == 2 else r.choice([0, 0x6005, 0xFFFF]), 1, f.rid, INITSN, 1, bytes(8), v3=self.ver == 3)
        if bad == "body":
            ty = r.choice([1, 2, 3, 4, 5, 7]) if self.ver == 2 else r.choice([0x2001, 0x2002, 0x2003, 0x2004, 0x4005, 0x2007, 8, 0x2009, 0xB])
            x = O.lsa(ty, r.randrange(5), f.rid, INITSN + r.randrange(9), 1, bytes(r.choice([255, 0, 1]) for _ in range(4 * r.randrange(1, 8))), v3=self.ver == 3)
        if bad == "scope":
            x = O.lsa(r.choice([4, 5, 11]) if self.ver == 2 else r.choice([0x2004, 0x4005, 0xC123, 0x4123]), 1, f.rid, INITSN, 1, bytes(16), v3=self.ver == 3)
        if bad == "len20":
            x = O.lsa(1, f.rid, f.rid, INITSN, 1, b"", v3=self.ver == 3)
        ls = [x]
        if r.random() < 0.3:
            ls.insert(r.randrange(2), self.new_lsa(f))
        self.note(f"bad lsupd from {ip4s(f.rid)}: {bad} " + ", ".join(self.lsatext(x.ljust(20, b'\0')) for x in ls))
        self.send(f, 4, self.same(O.lsupd(ls, n)), dst=self.unicast(f))

    def a_ack(self, f):
        r = self.r
        hs = list(f.unacked.values())
        if not hs:
            return
        if r.random() < 0.3:
            hs = r.sample(hs, r.randrange(1, len(hs) + 1))
        out = []
        for h in hs:
            k = O.hdr(h)[1:4]
            f.unacked.pop(k, None)
            if r.random() < 0.05:
                h = h[:12] + struct.pack("!I", (O.hdr(h)[4] - 1) & 0xFFFFFFFF) + h[16:]
            out.append(h)
        self.had.setdefault(ip4s(f.rid), set()).update(O.hdr(h)[1:6] for h in out)
        self.note(f"lsack from {ip4s(f.rid)}: " + ", ".join(map(self.lsatext, out)))
        self.send(f, 5, self.same(b"".join(out[:60])), dst=r.choice([None, self.unicast(f)]))

    def a_grace(self, f):
        """Acknowledge everything and announce a graceful restart, or its end."""
        if self.last_state(f) != "Full":
            return self.a_coop(f)
        if f.unacked:
            hs = list(f.unacked.values())
            f.unacked.clear()
            self.had.setdefault(ip4s(f.rid), set()).update(O.hdr(h)[1:6] for h in hs)
            for i in range(0, len(hs), 60):
                self.send(f, 5, self.same(b"".join(hs[i : i + 60])))
            self.sync()
        r = self.r
        ty, id = (9, 3 << 24) if self.ver == 2 else (0x000B, 5)
        old = f.db.get((ty, id, f.rid))
        sn = struct.unpack("!I", old[12:16])[0] + 1 if old else INITSN
        body = struct.pack("!HHIHHI", 1, 4, r.choice([7, 60, 60, 120, 5000]), 2, 1, 1 << 24)
        body += struct.pack("!HHI", 3, 4, ip4(f.ip)) if self.ver == 2 else b""
        x = O.lsa(ty, id, f.rid, sn, MAXAGE if old and r.random() < 0.6 else 1, body, opts=self.optsof(f), v3=self.ver == 3)
        f.db[ty, id, f.rid] = x
        self.note(f"grace from {ip4s(f.rid)}: {self.lsatext(x)}")
        self.send(f, 4, self.same(O.lsupd([x])))

    def a_lsreq(self, f):
        r = self.r
        keys = [k for k in self.known if k in self.live]
        if not keys:
            return
        ks = r.sample(keys, min(len(keys), r.choice([1, 3])))
        if r.random() < 0.03:
            ks.append((1, 1, 1))
        self.asked = f, ks
        self.note(f"lsreq from {ip4s(f.rid)}: {[(hex(a), ip4s(b), ip4s(c)) for a, b, c in ks]}")
        self.send(f, 3, self.same(O.lsreq(ks)), dst=self.unicast(f))

    def a_coop(self, f):
        """Continue as a correct router."""
        if f.state == "none" and self.last_state(f) in ("none", "Init"):
            # Hello with the present designated routers
            nb = [DUTRID] + [x.rid for x in self.fakes if x.link == f.link and x is not f]
            b = O.hello(self.ver, 0xFFFFFF00, 10, 37, self.optsof(f), f.prio, *f.role, nb)
            unicast = self.cf["type0"] in ("nbma", "ptmp") and f.link == 0
            self.note(f"coop hello {ip4s(f.rid)}")
            return self.send(f, 1, self.same(b), dst=self.unicast(f) if unicast else None)
        if f.wanted:
            return self.a_serve(f)
        if self.last_state(f) in ("ExStart", "Exchange") and self.dd_flags(f):
            return self.a_dbdes(f)
        if f.unacked:
            return self.a_ack(f)
        self.a_hello(f)

    def last_state(self, f):
        return self.nstates.get(ip4s(f.rid), "none")

    def a_time(self, _):
        r = self.r
        t = r.choice([0.3, 0.9, 1, 1, 2, 2, 5, 5, 6, 11, 41])
        if r.random() < 0.08:
            t = r.choice([200, 901, 1801, 3601])
        jump = None
        if r.random() < 0.03:
            jump = r.choice([-1000, 100000])
        self.note(f"time {t} (real {jump})")
        self.pass_time(t, jump)

    def pass_time(self, t, jump=None):
        # Small steps, so that order of timers is the same.
        self.clock.advance(0, jump or 0)
        while t > 0:
            s = min(t, 0.5 if t <= 60 else 0.95)
            self.clock.advance(s)
            self.sync()
            t -= s
            for d in self.duts:
                d.collect()
        # Keep living neighbors
        for d in self.duts:
            d.sync(1)

    def a_reconf(self, _):
        r = self.r
        k = r.choice(["extra", "extra", "prio", "nroutes", "opts", "type0", "auth", "area", "same", "nb", "pw2", "stubnets", "eth1", "type1", "area1"])
        c = self.cf
        if k == "extra":
            c["extra"] = r.choice(
                ["cost 20;", "transmit delay 5;", "cost 21;", "tx length 600;", "rx buffer large;", "wait 5;", "check link;", "strict nonbroadcast yes;", "stub;", "ecmp weight 5;", "ttl security tx only;", "", "", "bfd;", "poll 7;", "dead 53;", "hello 12;", "ptp netmask no;" if self.ver == 2 else "cost 23;", "real broadcast;" if self.ver == 2 else "cost 22;", "link lsa suppression;" if self.ver == 3 else "ptp address no;"]
            )
        elif k == "nb":
            c["nb"] = [r.choice([0, 1, 1, 2]) for _ in range(3)]
        elif k == "pw2":
            alg = {"md5": "keyed md5"}.get(c["auth"], "hmac sha256")
            c["pw2"] = r.choice(["", f' password "other" {{ id {r.choice([2, 7])}; algorithm {alg}; generate to "2001-01-01"; }};'])
        elif k == "stubnets":
            v2 = r.choice(["", "stubnet 172.30.0.0/16;", "stubnet 172.30.0.0/16 { cost 7; }; stubnet 10.0.0.0/16 { summary; };", "stubnet 10.0.0.0/24 { hidden; };"])
            v3 = r.choice(["", "stubnet 2001:db8:77::/48;", "stubnet 2001:db8::/32 { hidden; summary; };", "stubnet 2001:db8:0::/64 { cost 9; };"])
            c["stubnets"] = v2 if self.ver == 2 else v3
        elif k == "eth1":
            c["eth1"] = not c["eth1"] or r.random() < 0.5
        elif k == "type1":
            c["type1"] = r.choice(["ptp", "broadcast"])
        elif k == "area1":
            if r.random() < 0.3:
                c["area1"] = 1 - c["area1"]
        elif k == "prio":
            c["prio"] = r.choice([0, 1, 3, 200])
        elif k == "nroutes":
            c["nroutes"] = r.randrange(6)
        elif k == "opts":
            compat = "rfc1583compat yes;" if self.ver == 2 else "rfc1583compat no;"
            c["opts"] = r.choice([
                "", "stub router yes;", "ecmp yes limit 4;", "merge external yes;",
                "graceful restart no;", "graceful restart yes;", compat, "tick 2;", "instance id 3;",
            ])
        elif k == "type0":
            if r.random() < 0.3:
                c["type0"] = r.choice(["broadcast", "ptp", "nbma", "ptmp"])
        elif k == "auth":
            c["auth"] = r.choice(["none", "sha256"]) if self.ver == 3 else r.choice(["none", "simple", "md5", "sha256"])
        elif k == "area":
            if r.random() < 0.3:
                c["area"] = r.choice(["", "stub;", "nssa;"])
        self.note(f"configure {k}: extra={c['extra']} opts={c['opts']} prio={c['prio']} n={c['nroutes']} nb={c['nb']} pw2={c['pw2']} sn={c['stubnets']} eth1={c['eth1']} {c['type1']} area1={c['area1']} type={c['type0']} auth={c['auth']} area={c['area']}")
        for d in self.duts:
            d.configure(self.config_of(d))
        self.sync()
        self.pass_time(0.02)

    def a_link(self, _):
        r = self.r
        i = r.randrange(2)
        self.note(f"link {i} down and up")
        for d in self.duts:
            netlab.sh("ip", "link", "set", f"{d.name}{i}", "down")
        self.wait_links(False, i)
        self.sync()
        self.pass_time(1)
        for d in self.duts:
            netlab.sh("ip", "link", "set", f"{d.name}{i}", "up")
        self.wait_links(True, i)
        self.sync()

    def wait_links(self, is_up, only=None):
        for d in self.duts:
            for i in (0, 1):
                if only in (None, i):
                    frozen.wait_link(self.lab, d.node, f"eth{i}", is_up, f"{d.name}{i}" if is_up else None)

    # Checks

    def note(self, s):
        self.log.append(s)
        if self.verbose:
            print(f"{self.step}: {s}", flush=True)

    def dds(self, d, f, v):
        if abs((v - f.seq + 2**31) % 2**32 - 2**31) < 50:
            return f"f{(v - f.seq + 2**31) % 2**32 - 2**31:+}"
        k = (d.name, f.rid)
        b = self.ddbase.get(k)
        if b is None or not 0 <= v - b < 1000:
            self.ddbase[k] = v
            return "d0"
        return f"d+{v - b}"

    def norm(self, d, link, p):
        f = next((x for x in self.fakes if x.link == link and x.ip == p.dst), None)
        dst = p.dst
        if self.cf[f"type{link}"] == "ptp" and p.ty > 1:
            f = f or next(x for x in self.fakes if x.link == link)
            fs = [x for x in self.fakes if x.link == link]
            if p.ty == 2 and len(fs) > 1 and p.dst in MCAST[self.ver]:
                f = None
        h = f"eth{link} {p.src}>{dst} {NAMES.get(p.ty)} area {p.area} at {p.autype}"
        if p.ty == 1:
            return h + f" mask {p.mask:x} {p.hello}/{p.dead} opts {p.opts:x} prio {p.prio} dr {ip4s(p.dr)} bdr {ip4s(p.bdr)} nbrs {sorted(map(ip4s, p.nbrs))}"
        if p.ty == 2:
            s = self.dds(d, f, p.dds) if f else "?"
            if f:
                f.dd[d.name] = (p.imms, p.dds)
            return h + f" mtu {p.mtu} opts {p.opts & ~0x400:x} imms {p.imms} seq {s}: " + " ".join(sorted(map(self.lsatext, p.lsas)))
        if p.ty == 3:
            return h + " " + " ".join(f"{a:x}/{ip4s(b)}/{ip4s(c)}" for a, b, c in p.reqs)
        if p.ty == 4:
            return h + " " + " ".join(sorted(self.lsatext(x) + "/" + x[16:].hex()[:60] for x in p.lsas))
        return h + " " + " ".join(sorted(map(self.lsatext, p.lsas)))

    def learn(self, out, state):
        """What the first daemon has sent determines what follows."""
        self.live, self.live_sn = set(), set()
        for t in state["lsadb"]:
            w = t.split()
            if len(w) == 6 and "MAX" not in bare(t) and "@" in t:
                k = (int(w[0], 16), ip4(w[1]), ip4(w[2]))
                self.live.add(k)
                self.live_sn.add((*k, int(w[3], 16)))
        self.nstates = {}
        for line in state["neighbors"]:
            w = line.split()
            if len(w) > 3 and w[0][0].isdigit():
                self.nstates[w[0]] = w[2].split("/")[0]
                self.reached.add(self.nstates[w[0]])
        for link, p in out:
            tos = [f for f in self.fakes if f.link == link and (p.dst == f.ip or p.dst.startswith(("224", "ff")))]
            for f in tos:
                if p.ty == 3:
                    for q in p.reqs:
                        f.wanted[q] = 1
                if p.ty == 4:
                    for x in p.lsas:
                        self.had.setdefault(ip4s(f.rid), set())
                        k = O.hdr(x)[1:4]
                        k = (k[0] & 0xFF if self.ver == 2 else k[0], k[1], k[2])
                        f.unacked[O.hdr(x)[1:4]] = x[:20]
                        self.known[k] = 1
                        if self.r.random() < 0.5:
                            f.db[k] = x
                if p.ty == 2:
                    for x in p.lsas:
                        k = O.hdr(x)[1:4]
                        self.known[(k[0] & 0xFF if self.ver == 2 else k[0], k[1], k[2])] = 1

    def state(self, d):
        """Replies to commands, with ages marked."""
        rows = [re.sub(r"\s+", " ", x) for x in d.command("show ospf lsadb")]
        # Only we tell in words what opaque LSAs say.
        rows = [re.sub(r"^( 000[9ab] \S+ \S+ \S+ \d+ [0-9a-f]{4}) .*", r"\1", x) for x in rows]
        return {
            "neighbors": [re.sub(r"\s+", " ", x) for x in d.command("show ospf neighbors")],
            "interface": d.command("show ospf interface"),
            "lsadb": [re.sub(r"^( \S+ \S+ \S+ \S+) (\d+) ", r"\1 @\2@ ", x) for x in rows],
        }

    def compare(self):
        """The machine may be busy, so look again before a difference is reported."""
        outs, raws, logs = ({d.name: [] for d in self.duts} for _ in range(3))
        for wait in (0, 0.05, 0.3, 1.0):
            time.sleep(wait)
            states = {}
            for d in self.duts:
                d.sync(3)
                new = d.drain()
                raws[d.name] += new
                for link, p in new:
                    self.given(d, link, p)
                    if p.ty == 3 and d.name == "new":
                        to = [f for f in self.fakes if f.link == link and p.dst in (f.ip, *MCAST[self.ver])]
                        self.requests.update((f, p.reqs) for f in to)
                        self.asking.update(to)
                outs[d.name] += [self.norm(d, link, p) for link, p in new]
                states[d.name] = self.state(d)
                logs[d.name] += d.newlog()
            diffs = self.differences(outs, states, logs)
            if not diffs:
                break
        self.learn(raws["ref"], states["ref"])
        for t in logs["ref"]:
            m = re.search(r"([Nn]eighbor|nbr) (\S+) on \S+ (.*graceful restart)|[Gg]raceful restart .* nbr (\S+) on", t)
            if m and m[3] == "started graceful restart":
                self.restarting.add(m[2])
            elif m:
                self.restarting.discard(m[2] or m[4])
        for f in self.asking:
            f.wanted.update((q, 1) for q in self.requests[f] if q in self.flushed)
        self.asking.clear()
        if diffs:
            self.report(diffs)

    def differences(self, outs, states, logs):
        diffs = []
        a, b = states["ref"], states["new"]
        for t in a["lsadb"] + b["lsadb"]:
            if "MAX" in bare(t):
                ty, id, rt = t.split()[:3]
                self.flushed.add((int(ty, 16), ip4(id), ip4(rt)))
        for k in a:
            la, lb = a[k], b[k]
            if k == "lsadb":
                # The time of removal of flushed LSAs differs
                dead = lambda t: t.split()[:3] if "MAX" in bare(t) else None
                ka, kb = [t.split()[:3] for t in la], [t.split()[:3] for t in lb]
                la = [t for t in la if not dead(t) or t.split()[:3] in kb]
                lb = [t for t in lb if not dead(t) or t.split()[:3] in ka]
                la, lb = ([t for t in z if len(t.split()) > 5 and not self.is_external("/".join(t.split()[:3]))] for z in (la, lb))
            la, lb = ([t for t in z if "Type LS ID" not in t] for z in (la, lb))
            if k == "neighbors":
                lb = [t if t in la or not self.is_asking_flushed(t.split(" ")[0]) else t.replace("Loading", "Full") for t in lb]
            e = differ(la, lb)
            if e:
                diffs.append((f"state {k}", *e))
        e = differ(self.filter(outs["ref"]), self.filter(outs["new"]), int(self.log[-1].startswith("time")))
        if e:
            diffs.append(("packets", *e))
        m = self.missing()
        if m:
            diffs.append(("sent LSAs", m.get("ref", []), m.get("new", [])))
        x, y = ([t for t in logs[n] if re.match(r"<(RMT|WARN|ERR|AUTH|BUG|INFO)>", t)] for n in ("ref", "new"))
        x, y = ([re.sub(r"\(rcv.*|sequence number mismatch \(\d+\)|^<INFO> (Reconfigur.*|Loading.*)", "", t) for t in z] for z in (x, y))
        # Frequent messages are limited, but limits are not exactly the same
        now = self.clock.mono
        self.messages = [t for t in self.messages if t > now - 12 * 10**9] + [now] * max(len(x), len(y))
        if x != y and len(self.messages) < 4:
            diffs.append(("messages", x, y))
        return diffs

    def is_asking_flushed(self, rid):
        """Does only the new daemon wait for LSAs, because it has forgotten flushed ones sooner?"""
        f = next((f for f in self.fakes if ip4s(f.rid) == rid), None)
        last = self.requests.get(f) if f else None
        return bool(last) and any(q in self.flushed for q in last)

    def filter(self, out):
        """Packets divided to LSAs without those being flushed. Updates are compared here only
        when they answer a request, others depend on phases of timers."""
        r = []
        for x in out:
            m = re.match(r"(.* LSREQ area \S+ at \d+)(.*)", x)
            if m:
                # LSAs which were flushed may be forgotten sooner by one of the daemons
                asked = [(int(t, 16), ip4(id), ip4(rt)) for t, id, rt in (y.split("/") for y in m[2].split())]
                r += [f"{m[1]} {q}" for q in asked if q not in self.flushed]
                continue
            m = re.match(r"(.* (LSUPD|LSACK|DBDES) area \S+ at \d+)(.*)", x)
            if not m:
                r.append(x)
                continue
            head, kind, tail = m.groups()
            if kind == "LSUPD":
                # A retransmission may come at the same time
                lsas = {bare(y): y for y in tail.split() if self.is_asked(head, y)}
                there = {bare(y) for y in r}
                lsas = [y for t, y in lsas.items() if f"{head} {t}" not in there]
            elif kind == "DBDES" and "tx length" not in self.cf["extra"]:
                fields, _, tail = tail.partition(": ")
                r.append(head + fields)
                lsas = tail.split()
            else:
                # Division to small packets depends on the order of the database
                continue
            r += [f"{head} {y}" for y in lsas if "MAX" not in bare(y) and not self.is_external(y)]
        return r

    def is_asked(self, head, lsa):
        """Was the LSA requested in this step by the target of the packet?"""
        if not self.asked or f">{self.asked[0].ip} " not in head:
            return False
        ty, id, rt = lsa.split("/")[:3]
        return (int(ty, 16) & (0xFF if self.ver == 2 else 0xFFFF), ip4(id), ip4(rt)) in self.asked[1]

    def is_external(self, y):
        """External LSAs of the tested router, whose origination differs on purpose."""
        w = y.split("/")
        return w[2] == "10.0.0.20" and int(w[0], 16) & (0xFF if self.ver == 2 else 0x1FFF) in (5, 7)

    def given(self, d, link, p):
        """Remember which instances were sent to neighbors."""
        if p.ty == 4:
            for f in self.fakes:
                if f.link == link and (p.dst == f.ip or p.dst.startswith(("224", "ff"))):
                    for x in p.lsas:
                        h = O.hdr(x)
                        self.sent[d.name].setdefault((ip4s(f.rid), *h[1:6]), (self.clock.mono, h[0]))

    def missing(self):
        """Instances which only one of them has sent to a neighbor, although there was enough
        time. Those which the neighbor had are not needed."""
        out = {}
        old = self.clock.mono - 12 * 10**9
        states = {ip4s(f.rid): self.last_state(f) for f in self.fakes}
        for a, b in (("ref", "new"), ("new", "ref")):
            for k, (at, age) in self.sent[a].items():
                if k in self.sent[b] or at > old or states.get(k[0]) != "Full" or age > 3500:
                    continue
                t = f"{k[1]:04x}/{ip4s(k[2])}/{ip4s(k[3])}/{k[4]:08x}/@{age}@"
                live = (k[1] & 0xFF if self.ver == 2 else k[1], k[2], k[3], k[4]) in self.live_sn
                if live and k[1:] not in self.had.get(k[0], ()) and not self.is_external(t):
                    out.setdefault(a, []).append(f"sent to {k[0]}: {t}")
        return out

    def report(self, diffs):
        text = [f"v{self.ver}, step {self.step} of {self.steps}"]
        text += [f"   did: {t[:400]}" for t in self.log[-8:]]
        for what, *lists in diffs:
            text.append(f"  {what}:")
            for name, lines in zip(("ref", "new"), lists):
                text += [f"    {name}: {n} x {t[:400]}" for t, n in Counter(map(bare, lines)).items()]
        raise netlab.Failure("\n".join(text))

    def run(self):
        self.duts = [Dut(self.lab, self.clock, impl) for impl in ("ref", "new")]
        self.step, self.known, self.nstates, self.ddbase, self.reached = 0, {}, {}, {}, set()
        self.live, self.live_sn, self.asked = set(), set(), None
        self.sent, self.had = {"ref": {}, "new": {}}, {}
        self.flushed, self.messages, self.requests = set(), [], {}
        self.restarting, self.asking = set(), set()
        self.wait_links(True)
        for d in self.duts:
            d.start(self.config_of(d))
        self.note("start: " + self.config("log"))
        for d in self.duts:
            d.sync(5)
        self.pass_time(2)
        self.compare()
        acts = [
            (self.a_coop, 40),
            (self.a_hello, 6),
            (self.a_dbdes, 3),
            (self.a_lsupd, 10),
            (self.a_badlsupd, 3),
            (self.a_ack, 8),
            (self.a_lsreq, 4),
            (self.a_time, 12),
            (self.a_reconf, 4),
            (self.a_link, 0.4),
            (self.a_grace, 3 if self.with_restarts else 0),
        ]
        for self.step in range(1, self.steps + 1):
            f, self.asked = self.r.choice(self.fakes), None
            self.r.choices([a for a, _ in acts], [w for _, w in acts])[0](f)
            self.compare()
            if any(self.nstates.get(rid) != "Full" for rid in self.restarting):
                # The original forgets this neighbor in its LSAs and routes
                return f"v{self.ver}, a neighbor is restarting since step {self.step}"
            self.clock.advance(self.r.randrange(1, 23) / 1000 + (1 if self.with_ticks else 0))
            self.sync()
        helped = len(re.findall("started graceful restart", self.duts[0].node.log()))
        return f"v{self.ver}, neighbors were in states {', '.join(sorted(self.reached))}, {helped} graceful restarts"


def run(lab, seed, steps, verbose):
    return Fuzz(lab, seed, steps, verbose).run()


if __name__ == "__main__":
    sys.exit(frozen.main("The same OSPF packets for both programs.", run, 150))
