#!/usr/bin/env python3
"""Paths of packets through random OSPF networks with areas.

    ospf_paths.py --new target/release/bird --ref /path/to/original/bird [--seeds 1-50]

Networks have border routers of stub areas and NSSAs, ranges, translators, default routes from
several places, and external routes through hosts on local networks and tunnels. Links fail,
router IDs, costs and routes change. After each change, packets to all networks are followed from
router to router by their tables. When all routers run this implementation with default
options, there must be no loop, unless an area is divided, or a border router has lost the backbone
and does not know what routers inside of its areas know.

One reason of loops belongs to OSPF, but they are rare: a border router prefers a path to a
forwarding address inside of an area to a shorter one over the backbone. That is why a failure
tells whether the same network of the original has the loop, too.

Loops are counted also for a network with some routers of the original, which has them for
reasons which are repaired here.
"""

import ipaddress
import os
import random
import re
import signal
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "tools")]
import frozen  # noqa: E402
from netlab import Failure  # noqa: E402

FAST = "hello 1; dead 4; wait 2; retransmit 2;"
# Networks are written as those of IPv4: 10.<area>.<number>.0/24 and 172.16.<number>.0/24.
SIX = [
    (r"\b10\.(\d+)\.0\.0/16", r"2001:db8:\1::/48"),
    (r"\b172\.16\.0\.0/16", "2001:db8:16::/48"),
    (r"\b172\.16\.0\.0/21", "2001:db8:16::/61"),
    (r"\b172\.16\.(\d+)\.0/24", r"2001:db8:16:\1::/64"),
    (r"\b10\.(\d+)\.(\d+)\.0/24", r"2001:db8:\1:\2::/64"),
    (r"\b172\.16\.(\d+)\.(\d+)", r"2001:db8:16:\1::\2"),
    (r"\b10\.(\d+)\.(\d+)\.(\d+)", r"2001:db8:\1:\2::\3"),
    (r"\b0\.0\.0\.0/0", "::/0"),
    (r"\b8\.8\.8\.8", "2001:4860::8"),
    ("/24", "/64"),
    ("/32", "/128"),
]


class Router(frozen.Daemon):
    def __init__(self, sim, n, impl):
        super().__init__(sim.lab, sim.clock, sim.lab.node(f"{sim.name}{n}"), impl)
        self.n, self.rid = n, n
        self.static = {}
        # Areas of a local network with hosts, of a tunnel to a host and of a configured network
        self.lan = self.tunnel = self.stubnet = None


class Sim:
    """The same network for the same seed, with other programs."""

    def __init__(self, lab, seed, name):
        self.r = r = random.Random(seed)
        self.lab, self.name = lab, name
        self.clock = frozen.Clock(lab)
        self.is_v2 = seed % 3 != 0
        self.routers, self.links, self.gateways = {}, {}, {}
        choose_program = random.Random(-seed)
        impls = lambda: name if name != "mixed" else "new" if choose_program.random() < 0.5 else "ref"

        def routers(count):
            new = [Router(self, len(self.routers) + 1 + i, impls()) for i in range(count)]
            self.routers.update((x.n, x) for x in new)
            return new

        core, border = routers(r.choice([1, 2, 3])), routers(r.choice([2, 2, 3]))
        inside, other = routers(r.choice([1, 2, 3])), routers(r.choice([0, 1]))
        if name == "mixed" and len({x.impl for x in self.routers.values()}) == 1:
            core[0].impl = "new" if core[0].impl == "ref" else "ref"
        for x, y in zip(core, core[1:]):
            self.link(0, x, y)
        if len(core) == 3 and r.random() < 0.5:
            self.link(0, core[0], core[2])
        for x in border:
            self.link(0, x, r.choice(core))
        if r.random() < 0.3:
            self.link(0, border[0], border[1])
        for i, x in enumerate(inside):
            self.link(1, x, border[i % len(border)])
            if i:
                self.link(1, x, inside[i - 1])
        for x in border[len(inside) :]:
            self.link(1, x, r.choice(inside))
        if r.random() < 0.6:
            self.link(1, r.choice(border), r.choice(inside))
        for x in other:
            for y in r.sample(border, r.choice([1, 2])):
                self.link(2, x, y)

        nssa = ["nssa;", "nssa;", "nssa; summary;", "nssa; summary no;", *(f"nssa; summary; default nssa; default cost2 {n};" for n in (5000, 20000))]
        self.types = ["", r.choice(["", *nssa, "stub;", "stub; summary;"]), r.choice(["", "nssa;", "stub;"])]
        hidden = lambda: r.choice(["", "", " hidden"])
        self.ranges = f"networks {{ 10.1.0.0/16{hidden()}; }}; " if r.random() < 0.5 else ""
        if "nssa" in self.types[1] and r.random() < 0.5:
            self.ranges += f"external {{ {r.choice(['172.16.0.0/16', '172.16.0.0/21', '172.16.3.0/24'])}{hidden()}; }}; "
        self.translators = {x.n for x in border if r.random() < 0.2}
        compat = "yes" if r.choice([True, False]) and self.is_v2 else "no"
        self.options = f"rfc1583compat {compat}; ecmp {r.choice(['yes', 'no'])};"
        for x in self.routers.values():
            areas = sorted({k["area"] for k in self.links.values() if x.n in k["cost"]})
            x.areas = areas
            x.lan, x.tunnel, x.stubnet = (r.choice(areas) if r.random() < p else None for p in (0.5, 0.3, 0.4))
        self.add_routes(8)
        self.defaults = {core[0].n} if r.random() < 0.5 else set()
        if r.random() < 0.2:
            self.defaults.add(inside[0].n)

    def link(self, area, a, b):
        cost = {x.n: self.r.choice([1, 5, 10, 20]) for x in (a, b)}
        self.links[len(self.links) + 1] = {"area": area, "up": True, "cost": cost}

    def add_routes(self, count):
        r = self.r
        for _ in range(count):
            x = r.choice(list(self.routers.values()))
            how, via = r.choice(["blackhole", "lan", "tunnel"]), "blackhole"
            if how == "lan" and x.lan is not None:
                via = f"via 10.{x.lan}.{100 + x.n}.99"
            elif how == "tunnel" and x.tunnel is not None:
                via = f"via 10.9.{x.n}.2"
            x.static[r.randrange(1, 10)] = via + r.choice(["", "", " { ospf_metric1 = 7; }", " { ospf_metric2 = 7; }"])

    def text(self, t):
        if not self.is_v2:
            for a, b in SIX:
                t = re.sub(a, b, t)
        return t

    def can_export(self, x):
        return not any("stub" in self.types[a] for a in x.areas) or len(x.areas) > 1

    def config(self, x):
        areas = {a: [self.types[a], self.ranges if a == 1 else ""] for a in x.areas}
        if x.n in self.translators and "nssa" in self.types[1]:
            areas[1].append("translator;")
        for n, k in self.links.items():
            if x.n in k["cost"]:
                areas[k["area"]].append(f'interface "l{n}" {{ type ptp; cost {k["cost"][x.n]}; {FAST} }};')
        if x.lan is not None:
            areas[x.lan].append('interface "lan" { cost 3; hello 1; dead 4; wait 2; };')
        if x.tunnel is not None:
            # The original announces the other end only then. This is just for the hint about loops.
            stub = "stub;" if self.name == "ref" else ""
            areas[x.tunnel].append(f'interface "tunnel" {{ type ptp; cost 4; {stub} }};')
        if x.stubnet is not None:
            areas[x.stubnet].append(f"stubnet 10.{x.stubnet}.{200 + x.n}.0/24;")
        routes = "".join(f"route 172.16.{k}.0/24 {v}; " for k, v in x.static.items())
        if x.n in self.defaults:
            routes += "route 0.0.0.0/0 blackhole; "
        text = "".join(f"area {a} {{ {' '.join(items)} }}; " for a, items in areas.items())
        family, version = ("ipv4", 2) if self.is_v2 else ("ipv6", 3)
        return (
            f'log "{x.node.path("bird.log")}" all;\nrouter id 10.0.0.{x.rid};\nwatchdog warning 100000 s;\n'
            f"debug protocols {{ states, events }};\nprotocol device {{ scan time 100000; }}\n"
            f"protocol static st {{ {family}; {self.text(routes)} }}\n"
            f"protocol ospf v{version} o {{ {self.options} {family} {{ import all; export {'all' if self.can_export(x) else 'none'}; }};\n"
            f"{self.text(text)} }}\n"
        )

    def address(self, x, dev, n, *addr):
        """Addresses of an interface. Those of IPv6 disappear with the link."""
        options = [] if self.is_v2 else ["nodad"]
        if not self.is_v2:
            x.node.ip("link", "set", dev, "addrgenmode", "none")
            x.node.ip("addr", "replace", f"fe80::{n}:{x.n}/64", "dev", dev, *options)
        x.node.ip("addr", "replace", *map(self.text, addr), "dev", dev, *options)

    def setup(self):
        for n, k in self.links.items():
            a, b = (self.routers[i] for i in k["cost"])
            self.lab.link(a.node, b.node, names=(f"l{n}", f"l{n}"))
            for x in (a, b):
                self.gateways[f"10.{k['area']}.{n}.{x.n}"] = self.gateways[f"fe80::{n}:{x.n}"] = x.n, n
                self.address(x, f"l{n}", n, f"10.{k['area']}.{n}.{x.n}/24")
        for x in self.routers.values():
            for dev, area in (("lan", x.lan), ("tunnel", x.tunnel)):
                if area is not None:
                    x.node.ip("link", "add", dev, "type", "dummy")
                    x.node.ip("link", "set", dev, "up")
            self.local_addresses(x)
            x.start(self.config(x), "-D", "/dev/null")

    def local_addresses(self, x):
        if x.lan is not None:
            self.address(x, "lan", 1000, f"10.{x.lan}.{100 + x.n}.1/24")
        if x.tunnel is not None:
            self.address(x, "tunnel", 1001, f"10.9.{x.n}.1", "peer", f"10.9.{x.n}.2/32")

    def wait(self, seconds):
        for _ in range(seconds):
            self.clock.advance(1)
            for x in [*self.routers.values()] * 2:
                x.sync(1)

    def set_link(self, n, up):
        k = self.links[n]
        k["up"] = up
        for i in k["cost"]:
            self.routers[i].node.ip("link", "set", f"l{n}", "up" if up else "down")
        for i in k["cost"]:
            frozen.wait_link(self.lab, self.routers[i].node, f"l{n}", up)
            if up:
                self.address(self.routers[i], f"l{n}", n, f"10.{k['area']}.{n}.{i}/24")

    def change(self):
        r = self.r
        kind = r.choice(["down", "down", "backbone", "backbone", "up", "up", "cost", "routes", "id", "lan"])
        x = r.choice(list(self.routers.values()))
        if kind in ("down", "backbone"):
            working = [n for n, k in self.links.items() if k["up"] and (kind == "down" or k["area"] == 0)]
            if working:
                n = r.choice(working)
                self.set_link(n, False)
                return f"link {n} down"
        elif kind == "up":
            down = [n for n, k in self.links.items() if not k["up"]]
            if down:
                for n in down:
                    self.set_link(n, True)
                return f"links {down} up"
        elif kind == "cost":
            n, k = r.choice(list(self.links.items()))
            x = self.routers[r.choice(list(k["cost"]))]
            k["cost"][x.n] = r.choice([cost for cost in (1, 5, 10, 20, 50) if cost != k["cost"][x.n]])
            x.configure(self.config(x))
            return f"cost of link {n}"
        elif kind == "routes":
            if x.static:
                x.static.pop(r.choice(list(x.static)))
            self.add_routes(2)
            [y.configure(self.config(y)) for y in self.routers.values()]
            return "routes"
        elif kind == "id":
            x.rid = (x.rid + 50) % 200
            x.configure(self.config(x))
            return f"router ID of {x.n}"
        elif x.lan is not None:
            x.node.ip("link", "set", "lan", "down")
            self.wait(3)
            x.node.ip("link", "set", "lan", "up")
            self.local_addresses(x)
            return f"network of {x.n} down and up"
        # No LAN to flap, working backbone or failed link to restore.
        n = r.choice(list(self.links))
        self.set_link(n, not self.links[n]["up"])
        return f"link {n} toggled"

    def is_divided(self):
        """Some area is not connected, or a router with more areas has no link to the backbone."""
        for area in range(3):
            links = [set(k["cost"]) for k in self.links.values() if k["area"] == area and k["up"]]
            local = [{x.n} for x in self.routers.values() if area in (x.lan, x.tunnel, x.stubnet) or area == 0 and len(x.areas) > 1]
            parts = []
            for members in links + local:
                joined = [p for p in parts if p & members]
                parts = [p for p in parts if not p & members] + [members.union(*joined)]
            if len(parts) > 1:
                return True
        return False

    def table(self, x):
        """Best routes: type, next hops as pairs of a gateway and an interface"""
        routes, net, hops = {}, None, None
        for line in x.command("show route"):
            if m := re.match(r"([\da-f.:]+/\d+)?\s+(unicast|blackhole|unreachable) \[\w+ .*?\]( \*)?", line):
                net = ipaddress.ip_network(m[1]) if m[1] else net
                hops = [] if m[3] else None
                if m[3]:
                    routes[net] = m[2], hops
            elif (m := re.match(r"\s+(?:via (\S+) on|dev) (\S+)", line)) and hops is not None:
                hops.append((m[1], m[2]))
        for net, (kind, hops) in routes.items():
            if kind == "unicast" and not hops:
                raise Failure(f"r{x.n}: no next hop for {net}")
            for gw, dev in hops:
                if not gw or dev in ("lan", "tunnel"):
                    continue
                peer, link = self.gateways.get(gw, (None, None))
                if peer in (None, x.n) or dev != f"l{link}" or x.n not in self.links[link]["cost"]:
                    raise Failure(f"r{x.n}: unexpected next hop for {net}: {gw} on {dev}")
        return routes

    def loops(self, *, initial):
        """Loops on paths of packets to all networks"""
        tables = {n: self.table(x) for n, x in self.routers.items()}
        gateways = (gw for table in tables.values() for _, hops in table.values() for gw, _ in hops)
        if initial and not any(gw in self.gateways for gw in gateways):
            raise Failure("no next hop between routers before the first change")
        targets = [f"10.{k['area']}.{n}.77" for n, k in self.links.items()] + ["8.8.8.8"]
        for x in self.routers.values():
            targets += [f"10.{a}.{base + x.n}.77" for a, base in ((x.lan, 100), (x.stubnet, 200)) if a is not None]
            targets += [f"10.9.{x.n}.2"] if x.tunnel is not None else []
        targets += [f"172.16.{k}.77" for k in range(1, 10)]
        found = set()
        for target in targets:
            addr = ipaddress.ip_address(self.text(target))

            def walk(n, path):
                if n in path:
                    loop = path[path.index(n) :]
                    first = loop.index(min(loop))
                    found.add((target, "-".join(map(str, loop[first:] + loop[:first]))))
                    return
                x = self.routers[n]
                if target == f"10.{x.stubnet}.{200 + n}.77":
                    return  # Only the kernel knows how to deliver it.
                nets = [net for net in tables[n] if addr in net]
                if nets:
                    _, hops = tables[n][max(nets, key=lambda net: net.prefixlen)]
                    for gw, _ in hops:
                        if gw in self.gateways and self.links[self.gateways[gw][1]]["up"]:
                            walk(self.gateways[gw][0], [*path, n])

            for n in self.routers:
                walk(n, [])
        return found


def simulate(lab, seed, steps, name, note=lambda s, history, found: None):
    """Loops after each change, about which the function is told"""
    s = Sim(lab, seed, name)
    s.setup()
    s.wait(25)
    history, found = [], []
    for step in range(steps + 1):
        if step:
            history.append(s.change())
            s.wait(28)
        found.append(s.loops(initial=not step))
        note(s, history, found)
    for x in s.routers.values():
        log = open(x.node.path("bird.log")).read()
        if x.impl == "new" and (m := re.search(".*(<BUG>|collision).*", log)):
            raise Failure(f"{name}: {m[0]}")
        x.stop(signal.SIGKILL)
    return s, history, found


def run(lab, seed, steps, verbose):
    suspicious = []

    def note(s, history, found):
        if verbose:
            print(f"{s.name} {history[-1:]}: {sorted(found[-1])}")
        if found[-1] and not s.is_divided():
            suspicious.append(len(found) - 1)

    count = lambda found: sum(map(len, found))
    _, _, mixed = simulate(lab, seed, steps, "mixed")
    s, history, new = simulate(lab, seed, steps, "new", note)
    if suspicious:
        step = suspicious[0]
        _, _, ref = simulate(lab, seed, step, "ref")
        links = {n: (k["area"], *k["cost"]) for n, k in s.links.items()}
        hint = "the original has them, too" if new[step] <= ref[step] else "not in the original"
        raise Failure(
            f"v{2 if s.is_v2 else 3}, changes {history[:step]}: {sorted(new[step])}, {hint}\n"
            f"   links {links}\n   areas {s.types} {s.ranges}{s.options}"
        )
    return f"v{2 if s.is_v2 else 3}, {len(s.routers)} routers, loops: {count(new)}, together with the original: {count(mixed)}"


if __name__ == "__main__":
    sys.exit(frozen.main(__doc__, run, 5))
