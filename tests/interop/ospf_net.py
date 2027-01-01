#!/usr/bin/env python3
"""Networks of routers of both programs with random failures.

    ospf_net.py --new target/release/bird --ref /path/to/original/bird [--seeds 1-50]

Frames between routers are carried by this program, which loses, repeats, delays and replays
them. Routers are killed and restarted, links fail and change their addresses and MTU, costs,
priorities, router IDs, passwords, types of areas and routes change, some LSAs are longer than
the MTU. When everything works again, all adjacencies have to be
established, routers on a network must agree on designated ones, and databases have to be equal.

Defaults of both programs differ, but the choice of external routes (`rfc1583compat`) has to be
the same everywhere.

Defects of the original are ignored: after a restart of the protocol during an exchange of the
database it keeps flushed LSAs forever, routes exported to an NSSA before its interfaces are
known are lost, and so may be those exported during its graceful restart.
"""

import os
import random
import re
import signal
import sys
import time
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "tools")]
import frozen  # noqa: E402
import netlab  # noqa: E402
from netlab import Failure  # noqa: E402

OSPF = 89
AUTHS = ["", "", *(f'authentication cryptographic; password "{k}" {{ algorithm hmac sha256; }};' for k in ("abc", "defg"))]
FRAGMENT = 44
LSUPD = 4


def is_update(f):
    """A link state update or a part of something longer. When it arrives long after the LSA was
    flushed, the LSA returns to routers other than its origin, which nobody can recognize without
    authentication."""
    if f[12:14] == b"\x86\xdd":
        return f[20] == FRAGMENT or f[55] == LSUPD
    return bool(f[20] & 0x3F or f[21]) or f[14 + 4 * (f[14] & 15) + 1] == LSUPD


def is_too_big(f):
    """An ICMP message about MTU, which routers on virtual links need."""
    return f[20] == 58 and f[54] == 2 if f[12:14] == b"\x86\xdd" else f[23] == 1 and f[34:36] == b"\x03\x04"


class Port:
    """An interface of a router, connected to a segment."""

    def __init__(self, r, i, seg):
        self.r, self.i, self.seg = r, i, seg
        self.up, self.cut, self.has_addr = True, False, True
        self.mac = bytes([2, 0, 0, seg.n, 0, r.n])
        self.v4 = f"10.1.{seg.n}.{r.n}"
        self.v6 = f"fe80::{seg.n:x}:{r.n:x}"
        self.global6 = f"2001:db8:1{seg.n:x}00::{r.n:x}"
        self.dev = f"p{r.n}-{i}"


class Segment:
    def __init__(self, n, kind, area):
        self.n, self.kind, self.area = n, kind, area
        self.ports = []
        self.late = []
        self.old = []


class Router(frozen.Daemon):
    def __init__(self, sim, n, impl):
        super().__init__(sim.lab, sim.clock, sim.lab.node(f"r{n}"), impl)
        self.sim, self.n = sim, n
        self.ports = []
        self.routes = {n * 10}
        self.cost = {}
        self.extra = {}
        self.opts = ""
        self.big = 0
        self.rid = f"10.0.0.{n}"
        self.lost_exports = False

    def alive(self):
        return self.ctl is not None

    def config(self):
        s = self.sim
        areas = {}
        for p in self.ports:
            c = self.cost.get(p.i, 10)
            ty = {"lan": "broadcast", "ptp": "ptp", "nbma": "nbma", "ptmp": "ptmp"}[p.seg.kind]
            nb = ""
            if p.seg.kind in ("nbma", "ptmp"):
                others = [q for q in p.seg.ports if q is not p]
                nb = "neighbors { " + " ".join(f"{q.v4 if s.ver == 2 else q.v6} eligible;" for q in others) + " };"
            areas.setdefault(p.seg.area, []).append(
                f'interface "eth{p.i}" {{ type {ty}; hello 2; dead 9; wait 5; retransmit 3; poll 5; cost {c}; priority {self.extra.get(p.i, 1)}; {s.auth} {nb} }};'
            )
        fam = "ipv4" if s.ver == 2 else "ipv6"
        pfx = (lambda k: f"192.168.{k}.0/24") if s.ver == 2 else (lambda k: f"2001:db8:{k:x}::/48")
        routes = "".join(f"route {pfx(k)} blackhole;" for k in sorted(self.routes))
        at = {0: "", 1: s.area1, 2: ""}
        vl = [(b if a is self else a).n for a, b in s.vlinks if self in (a, b)]
        if vl:
            areas.setdefault(0, []).extend(f"virtual link 10.0.0.{n} {{ hello 2; dead 9; retransmit 3; {s.vauth} }};" for n in vl)
            # Virtual links belong to their transit area
            links = [t for t in areas[0] if t.startswith("virtual")]
            areas[0] = [t for t in areas[0] if not t.startswith("virtual")]
            areas[1] += links
        first = min(areas)
        sn = (lambda k: f"stubnet 172.{16 + self.n}.{k // 64}.{4 * (k % 64)}/30;") if s.ver == 2 else (lambda k: f"stubnet 2001:db8:{0xa000 + self.n:x}:{k:x}::/64;")
        areas[first].insert(0, " ".join(sn(k) for k in range(self.big)))
        body = " ".join(f"area {a} {{ {at[a]} {' '.join(i)} }};" for a, i in sorted(areas.items()))
        exp = "none" if set(areas) == {1} and "stub" in s.area1 else "all"
        gr = f"rfc1583compat {s.rfc1583}; graceful restart yes; graceful restart time 60;"
        return (
            f'log "{self.node.path("bird.log")}" all;\nrouter id {self.rid};\nwatchdog warning 100000 s;\n'
            "debug protocols { states, events };\n"
            f"graceful restart wait 60;\nprotocol device {{ scan time 100000; }}\nprotocol static st {{ {fam}; {routes} }}\n"
            + (f"protocol kernel {{ scan time 20; {fam} {{ export where source != RTS_STATIC; }}; }}\n" if s.vlinks else "")
            + f"protocol ospf v{s.ver} o {{ {fam} {{ import all; export {exp}; }}; {gr} {self.opts} {body} }}\n"
        )

    def start(self, *opts):
        super().start(self.config(), "-D", "/dev/null", *opts)

    def reload(self):
        self.configure(self.config())


class Sim:
    def __init__(self, lab, seed, verbose):
        self.r = r = random.Random(seed)
        self.lab, self.verbose = lab, verbose
        self.clock = frozen.Clock(lab)
        self.ver = r.choice([2, 2, 3])
        self.rfc1583 = "yes" if self.ver == 2 and seed % 2 else "no"
        self.auth = r.choice(AUTHS)
        self.area1 = r.choice(["", "", "nssa;", "stub;"])
        self.vauth = self.auth if self.ver == 2 else ""
        self.loss = self.dup = self.late = self.replay = 0
        n = r.choice([4, 5, 6])
        impls = [r.choice(["ref", "new"]) for _ in range(n)]
        if len(set(impls)) == 1:
            impls[0] = "new" if impls[0] == "ref" else "ref"
        self.routers = [Router(self, i + 1, x) for i, x in enumerate(impls)]
        self.segs = []
        k = 0
        # A backbone LAN with all but one or two routers, and links between others
        members = r.sample(self.routers, r.randrange(3, n + 1))
        self.segment(k := k + 1, r.choice(["lan", "lan", "lan", "nbma", "ptmp"]), 0, members)
        rest = [x for x in self.routers if x not in members]
        two = r.random() < 0.5
        for x in rest:
            area = 1 if two else 0
            self.segment(k := k + 1, "ptp", area, [x, r.choice(members)])
        for _ in range(r.choice([1, 2])):
            a, b = r.sample(members, 2)
            self.segment(k := k + 1, "ptp", 0, [a, b])
        if r.random() < 0.6:
            self.segment(k := k + 1, "lan", 1 if two else 0, r.sample(self.routers, 3) if not two else [x for x in rest] + r.sample(members, 2))
        self.vlinks = []
        self.done = []
        if r.random() < 0.4:
            self.area1 = ""
            # ABRs a (backbone) and b connected by area 1 directly or through one more router
            free = [x for x in self.routers if x not in members] or [None]
            self.segs = [g for g in self.segs if g.area == 0]
            for x in self.routers:
                x.ports = [p for p in x.ports if p.seg.area == 0]
                for i, p in enumerate(x.ports):
                    p.i, p.dev = i, f"p{x.n}-{i}"
            extra = [Router(self, len(self.routers) + 1 + i, r.choice(["ref", "new"])) for i in range(3)]
            self.routers += extra
            a, c = r.sample([x for x in members], 2)
            m, b, e = extra
            kind = "lan" if self.ver == 2 else r.choice(["lan", "ptp"])
            if kind == "lan":
                self.segment(k := k + 1, "lan", 1, [a, c, m])
            else:
                self.segment(k := k + 1, "ptp", 1, [a, m])
            self.segment(k := k + 1, kind, 1, [m, b])
            self.segment(k := k + 1, r.choice(["lan", "ptp"]), 2, [b, e])
            self.vlinks = [(a, b)] + ([(c, b)] if kind == "lan" else [])
            self.routers = [x for x in self.routers if x.ports]

    def segment(self, n, kind, area, routers):
        if len(routers) < 2:
            return
        s = Segment(n, kind, area)
        self.segs.append(s)
        for x in routers:
            p = Port(x, len(x.ports), s)
            x.ports.append(p)
            s.ports.append(p)

    def setup(self):
        for x in self.routers:
            for p in x.ports:
                dev = f"eth{p.i}"
                netlab.sh("ip", "link", "add", p.dev, "type", "veth", "peer", "name", dev, "netns", x.node.ns)
                netlab.sh("ip", "link", "set", p.dev, "up")
                x.node.ip("link", "set", dev, "address", ":".join(f"{b:02x}" for b in p.mac))
                x.node.ip("link", "set", dev, "addrgenmode", "none")
                x.node.ip("addr", "add", p.v4 + "/24", "dev", dev)
                x.node.ip("addr", "add", p.v6 + "/64", "dev", dev, "nodad")
                x.node.ip("addr", "add", p.global6 + "/64", "dev", dev, "nodad")
                x.node.ip("link", "set", dev, "up")
                neigh = list(frozen.OSPF_GROUPS)
                for q in p.seg.ports:
                    if q is not p:
                        m = ":".join(f"{b:02x}" for b in q.mac)
                        neigh += [(q.v4, m), (q.v6, m), (q.global6, m)]
                p.neigh = neigh
                self.neighbors(p)
                p.sock = frozen.packet_socket(p.dev)
        for x in self.routers:
            for p in x.ports:
                frozen.wait_link(self.lab, x.node, f"eth{p.i}", True, p.dev)
        for x in self.routers:
            x.start()

    def neighbors(self, p):
        for a, m in p.neigh:
            p.r.node.ip("neigh", "replace", a, "lladdr", m, "dev", f"eth{p.i}", "nud", "permanent")

    def relay(self):
        """Carry frames, return whether there were any."""
        r, found = self.r, False
        for s in self.segs:
            frames = [(q, f) for due, q, f in s.late if due <= self.clock.mono]
            s.late = [x for x in s.late if x[0] > self.clock.mono]
            found |= bool(frames)
            for p in s.ports:
                for f in frozen.frames(p.sock):
                    if f[12:14] not in (b"\x08\0", b"\x86\xdd") or p.cut:
                        continue
                    if (f[23] if f[12] == 8 else f[20]) not in (OSPF, FRAGMENT) and not is_too_big(f):
                        continue
                    found = True
                    if not is_update(f):
                        s.old.append((p, f))
                    if len(s.old) > 300:
                        s.old.pop(r.randrange(200))
                    if s.old and r.random() < self.replay:
                        frames += [(q, g) for o, g in [r.choice(s.old)] for q in s.ports if q is not o and (g[0] & 1 or g[:6] == q.mac)]
                    for q in s.ports:
                        if q is p or not (f[0] & 1 or f[:6] == q.mac):
                            continue
                        if r.random() < self.loss:
                            continue
                        if r.random() < self.late:
                            delay = r.choice([0.01, 0.1, 0.3] if is_update(f) else [0.01, 0.3, 1, 4, 20])
                            s.late.append((self.clock.mono + int(delay * 1e9), q, f))
                            continue
                        frames.append((q, f))
                        if r.random() < self.dup:
                            frames.append((q, f))
            for q, f in frames:
                if q.up and not q.cut:
                    try:
                        q.sock.send(f)
                    except OSError:
                        pass
        return found

    def sync(self, times=2):
        for x in self.routers:
            if x.alive():
                x.sync(times)

    def run(self, t, step=0.25):
        while t > 0:
            self.clock.advance(min(step, t))
            t -= step
            self.sync()
            for _ in range(40):
                if not self.relay():
                    break
                self.sync()

    def note(self, s):
        self.done.append(f"{self.clock.mono / 1e9 - 1000:.1f}: {s}")
        if self.verbose:
            print(self.done[-1], flush=True)

    def event(self):
        r = self.r
        kind = r.choices(["cut", "link", "kill", "term", "gr", "route", "cost", "prio", "noise", "opts", "restart", "jump", "big", "address", "mtu", "id", "auth", "area"], [4, 3, 3, 2, 2, 4, 3, 2, 4, 2, 2, 1, 3, 2, 2, 1, 1, 1])[0]
        x = r.choice(self.routers)
        p = r.choice(x.ports) if x.ports else None
        if kind == "noise":
            self.loss, self.dup, self.late = r.choice([0, 0.05, 0.3]), r.choice([0, 0.1]), r.choice([0, 0.1, 0.3])
            self.replay = r.choice([0, 0, 0.02, 0.1])
            return self.note(f"loss {self.loss} dup {self.dup} late {self.late} replay {self.replay}")
        if kind == "jump":
            j = r.choice([-5000, 7000])
            self.clock.advance(0, jump=j)
            return self.note(f"clock jumps by {j}")
        if kind == "cut":
            p.cut = not p.cut
            return self.note(f"r{x.n} eth{p.i} cut {p.cut}")
        if kind == "link":
            p.up = not p.up
            netlab.sh("ip", "link", "set", p.dev, "up" if p.up else "down")
            frozen.wait_link(self.lab, x.node, f"eth{p.i}", p.up)
            self.neighbors(p)
            return self.note(f"r{x.n} eth{p.i} link {p.up}")
        if kind == "address":
            self.set_address(p, not p.has_addr)
            return self.note(f"r{x.n} eth{p.i} address {p.has_addr}")
        if kind == "mtu":
            mtu = r.choice([1300, 1500, 4000])
            for q in p.seg.ports:
                netlab.sh("ip", "link", "set", q.dev, "mtu", mtu)
                q.r.node.ip("link", "set", f"eth{q.i}", "mtu", mtu)
            return self.note(f"{p.seg.kind}{p.seg.n} mtu {mtu}")
        if kind in ("auth", "area"):
            if kind == "auth":
                self.auth = r.choice(AUTHS)
                self.vauth = self.auth if self.ver == 2 else ""
            elif not self.vlinks:
                self.area1 = r.choice(["", "nssa;", "stub;"])
            for y in self.routers:
                if y.alive():
                    y.reload()
            return self.note(f"area 1 {self.area1} authentication {self.auth[:40]}")
        if not x.alive():
            if kind in ("kill", "term", "gr", "restart", "route"):
                x.start()
                self.note(f"r{x.n} ({x.impl}) started")
            return
        if kind == "kill":
            x.stop(signal.SIGKILL)
            return self.note(f"r{x.n} ({x.impl}) killed")
        if kind == "term":
            x.stop(signal.SIGTERM)
            self.wait_end(x)
            return self.note(f"r{x.n} ({x.impl}) terminated")
        if kind == "gr":
            x.lost_exports |= x.impl == "ref"
            x.command("graceful restart")
            x.ctl = None
            self.wait_end(x)
            self.run(r.choice([0.5, 2, 12]))
            x.start("-R")
            return self.note(f"r{x.n} ({x.impl}) graceful restart")
        if kind == "restart":
            x.command("restart o")
            return self.note(f"r{x.n} ({x.impl}) protocol restarted")
        if kind == "route":
            k = x.n * 10 + r.randrange(4)
            x.routes ^= {k}
        if kind == "big":
            x.big = r.choice([0, 100, 300, 900])
        if kind == "cost":
            x.cost[p.i] = r.choice([1, 10, 100])
        if kind == "id" and not self.vlinks:
            x.rid = f"10.0.0.{x.n}" if x.rid != f"10.0.0.{x.n}" else f"10.0.0.{x.n + 100}"
        if kind == "prio":
            x.extra[p.i] = r.choice([0, 1, 5, 200])
        if kind == "opts":
            # Virtual links have just one path, on which every router has to forward packets
            x.opts = r.choice(["", "" if self.vlinks else "stub router yes;", "tick 2;", "ecmp yes;"])
        x.reload()
        self.note(f"r{x.n} ({x.impl}) {kind}: {x.rid} {x.big} {x.routes} {x.cost} {x.extra} {x.opts}")

    def set_address(self, p, is_there):
        """The address which the interface of OSPF is made for."""
        a = [p.v4 + "/24"] if self.ver == 2 else [p.v6 + "/64", "nodad"]
        p.r.node.ip("addr", "add" if is_there else "del", *a[: None if is_there else 1], "dev", f"eth{p.i}")
        p.has_addr = is_there
        if is_there:
            # The kernel forgets neighbors together with the last address
            self.neighbors(p)

    def wait_end(self, x):
        end = time.monotonic() + 30
        while x.node.proc.poll() is None:
            self.clock.advance(0.1)
            self.relay()
            self.sync(1)
            time.sleep(0.01)
            if time.monotonic() > end:
                raise Failure(f"r{x.n} ({x.impl}) does not end")
        if x.node.proc.returncode:
            raise Failure(f"r{x.n} ({x.impl}) exited with {x.node.proc.returncode}")

    def heal(self):
        self.loss = self.dup = self.late = self.replay = 0
        for x in self.routers:
            for p in x.ports:
                p.cut = False
                if not p.has_addr:
                    self.set_address(p, True)
                if not p.up:
                    p.up = True
                    netlab.sh("ip", "link", "set", p.dev, "up")
                    frozen.wait_link(self.lab, x.node, f"eth{p.i}", True)
                    self.neighbors(p)
            if not x.alive():
                x.start()
            for i, v in list(x.extra.items()):
                # Somebody has to be eligible
                if v == 0:
                    x.extra[i] = 1
                    x.reload()
        self.note("healed")

    def database(self, x):
        """LSAs of each area and external ones, without those of link scope and being flushed."""
        db, part, flushed = {}, None, []
        for t in x.command("show ospf lsadb"):
            if t.startswith(("Area", "Global", "Link")):
                part = t.strip()
            w = t.split()
            if len(w) == 6 and re.fullmatch("[0-9a-f]{4}", w[0]) and not (part or "").startswith("Link"):
                if int(w[4]) >= 3600:
                    flushed.append(" ".join([part or "", *w]))
                    continue
                db[part, w[0], w[1], w[2]] = (w[3], w[5], int(w[4]))
        return db, flushed

    def components(self, areas):
        """Routers connected by segments of these areas."""
        groups = []
        for s in self.segs:
            if s.area in areas:
                g = {p.r.n for p in s.ports}
                for h in [h for h in groups if h & g]:
                    groups.remove(h)
                    g |= h
                groups.append(g)
        if 0 in areas:
            for a, b in self.vlinks:
                g = {a.n, b.n}
                for h in [h for h in groups if h & g]:
                    groups.remove(h)
                    g |= h
                groups.append(g)
        return [sorted(g) for g in groups]

    def problem(self):
        """What is not converged."""
        for x in self.routers:
            t = "\n".join(x.command("show ospf neighbors"))
            have = Counter()
            for line in t.splitlines():
                m = re.search(r"(10\.0\.0\.\d+)\s+\d+\s+(\S+)/(\S*)\s.*(eth\d)", line)
                if m:
                    ok = m[2] == "Full" or m[2] == "2-Way" and m[3] == "Other"
                    if not ok:
                        return f"r{x.n}: {line.strip()}"
                    have[m[4]] += 1
            up = len(re.findall(r"Full/PtP\s+\S+\s+vlink", t))
            want = sum(x in v for v in self.vlinks)
            if up != want:
                return f"r{x.n} ({x.impl}) has {up} virtual links instead of {want}"
            for p in x.ports:
                if have[f"eth{p.i}"] != len(p.seg.ports) - 1:
                    return f"r{x.n} eth{p.i}: {have[f'eth{p.i}']} neighbors of {len(p.seg.ports) - 1}"
        for s in self.segs:
            if s.kind in ("lan", "nbma"):
                roles = {}
                for p in s.ports:
                    t = "\n".join(p.r.command(f'show ospf interface o "eth{p.i}"'))
                    m = re.findall(r"esignated router \(ID\): (\S+)", t)
                    pr = re.search(r"Priority: (\d+)", t)[1]
                    roles[p.r.n] = (*m, re.search(r"State: (\S+)", t)[1], pr)
                if len({v[:2] for v in roles.values()}) != 1:
                    return f"DR and BDR differ on {s.kind}{s.n}: {roles} ({[(x.n, x.impl) for x in self.routers]})"
        dbs = {x.n: self.database(x) for x in self.routers}
        areas = {}
        for x in self.routers:
            db, flushed = dbs[x.n]
            if flushed and x.impl == "new":
                return f"r{x.n} ({x.impl}): being flushed: {flushed[:4]}"
            for k, v in db.items():
                areas.setdefault(k[0], {}).setdefault(x.n, {})[k[1:]] = v
        parts = []
        for a, per in areas.items():
            if a.startswith("Area"):
                n = int(a.split()[1].split(".")[3])
                parts += [(a, per, who) for who in self.components({n})]
            else:
                parts += [(a, per, who) for who in self.components({0} if self.area1 else {0, 1, 2})]
        for a, per, who in parts:
            keys = set().union(*(per.get(i, {}) for i in who))
            for k in sorted(keys):
                vs = {i: per.get(i, {}).get(k) for i in who}
                if len({v and v[:2] for v in vs.values()}) != 1:
                    return f"{a} LSA {k} differs: {vs} ({[(x.n, x.impl) for x in self.routers]})"
                al = [v[2] for v in vs.values()]
                if max(al) - min(al) > 900:
                    return f"{a} LSA {k} ages differ: {vs}"
        # Routes of everybody
        for x in self.routers:
            areas_of = {p.seg.area for p in x.ports}
            if areas_of == {1} and self.area1:
                continue
            nets = "\n".join(x.command("show route protocol o"))
            for y in self.routers:
                want = y.big if min(p.seg.area for p in y.ports) in areas_of else None
                pat = rf"^172\.{16 + y.n}\." if self.ver == 2 else rf"^2001:db8:{0xa000 + y.n:x}:"
                have = len(re.findall(pat, nets, re.M))
                if y is not x and want is not None and have != want and not (y.big and self.vlinks):
                    return f"r{x.n} ({x.impl}) has {have} stub networks of r{y.n} ({y.impl}) instead of {want}"
            for y in self.routers:
                if y is x or {p.seg.area for p in y.ports} == {1} and "stub" in self.area1 or "stub router" in y.opts:
                    continue
                if any("stub router" in z.opts for z in self.routers):
                    continue
                if y.lost_exports or y.impl == "ref" and "nssa" in self.area1 and {p.seg.area for p in y.ports} == {1}:
                    continue
                for k in y.routes:
                    pf = f"192.168.{k}.0/24" if self.ver == 2 else f"2001:db8:{k:x}::/48"
                    if pf not in nets:
                        return f"r{x.n} ({x.impl}) has no route {pf} of r{y.n} ({y.impl})"
        return None

    def check(self, phases):
        self.slow = []
        self.setup()
        desc = [f"vlinks {[(a.n, b.n) for a, b in self.vlinks]}"] + [f"{s.kind}{s.n} area {s.area} {[p.r.n for p in s.ports]}" for s in self.segs]
        self.note(f"v{self.ver} {self.area1} {self.auth[:20]} {[(x.n, x.impl) for x in self.routers]} {desc}")
        self.run(20)
        self.converge("start")
        times = []
        for phase in range(phases):
            for _ in range(self.r.randrange(3, 12)):
                self.event()
                self.run(self.r.choice([0.3, 1, 1, 3, 6, 15]))
            self.heal()
            self.run(5)
            times.append(self.converge(f"phase {phase}"))
        return f"v{self.ver}, {len(self.routers)} routers, databases were equal after {times} s {'; '.join(self.slow)}".rstrip()

    def converge(self, what):
        # Dead routers are forgotten, MinLSInterval and retransmissions pass
        t = 0
        while True:
            why = self.problem()
            if not why:
                if t:
                    self.note(f"{what}: equal after {t} s, before that {last}")
                if t > 30:
                    self.slow.append(f"{what}, before that {last}")
                return t
            last = why
            if t > 90:
                for x in self.routers:
                    x.command("debug o all")
                self.run(12, 0.25)
                steps = "".join(f"\n   {t}" for t in self.done[-40:])
                raise Failure(f"{what}: {why}{steps}")
            self.run(2, 0.5)
            t += 2


def run(lab, seed, steps, verbose):
    return Sim(lab, seed, verbose).check(steps)


if __name__ == "__main__":
    sys.exit(frozen.main("Networks of routers of both programs with random failures.", run, 5))
