"""A network of two providers in which every router runs several protocols of paths at once.

    r1 ---- r4 ---- r2        r1, r2, r3: customers in the VPNs red and blue, which have the same addresses,
     \\     /|\\     /           and services for IPv4 and IPv6
      \\   / | \\   /           r4, r5, r6: in the middle, without routes of BGP
       \\ /  |  \\ /            r7: route reflector, connected to r4 and r5
        r5 --+-- r6           r8: the other provider, which has labelled BGP with r3
          \\      /
            r3 ---- r8
"""

import os
import re
import shutil
import time
from collections import Counter

from cases.ldp import add_site
from flows import Flow, Flows
from netlab import check
from scenarios import others
from traffic import label_routes

LOOPBACK = "192.0.2.{}"
LINKS = [(1, 4), (1, 5), (4, 5), (4, 6), (5, 6), (2, 4), (2, 6), (3, 5), (3, 6), (4, 7), (5, 7)]
EDGES = (1, 2, 3)
VRFS = {"red": (100, 1), "blue": (200, 2)}

BASE = """
router id 192.0.2.{i}; {wait}
debug protocols {{ states, events }};
ipv4 table lsp4; ipv4 table lu4; {tables}
mpls domain labels {{ label range dynamic {{ start {dynamic[0]}; length {dynamic[1]}; }};
  label range srgb {{ start {srgb[0]}; length {srgb[1]}; }}; label range srlb {{ start {srlb[0]}; length {srlb[1]}; }}; {ranges} }}
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel k4 {{ ipv4 {{ export where source != RTS_DEVICE; }}; merge paths on; scan time 2; {gr} }}
protocol kernel klabels {{ mpls {{ table mtab; export all; }}; {setup} scan time 1; {gr} }}
"""
OSPF = """protocol ospf v2 o {{ ipv4 {{ import all; export none; }}; ecmp on; {gr}
  area 0 {{ interface "lo" {{ stub; }}; {costs} interface "to-*" {{ type ptp; hello 1; dead 3; retransmit 2; {bfd} }}; }}; }}
"""
LDP = """protocol ldp ldp1 {{ ipv4 {{ table {table}; }}; mpls {{ table mtab; {ldp_range} }}; interface "to-*" {{ {ldp_hello} }}; {ldp_options} {debug} }}
"""
SR = """protocol sr sr1 {{ ipv4 {{ table {table}; preference {sr_preference}; }}; mpls {{ table mtab; }};
  prefix sid 192.0.2.{i}/32 index {index} {{ {sid_flags} }}; }}
"""
RSVP = """protocol rsvp rsvp1 {{ ipv4 {{ table {table}; }}; mpls {{ table mtab; }}; interface "to-*" {{ {refresh} hello 1 s; }}; {rsvp_options} {debug}
  {tunnels} }}
"""
INDIRECT = "protocol indirect ind1 { mpls { table mtab; }; }\n"
# A path to the other provider, which is a route of BGP with a label
LABELLED = """protocol pipe plu {{ table lu4; peer table {table}; import none; export where source = RTS_BGP; }}
"""
EDGE = """
ipv4 table red4; ipv4 table blue4; vpn4 table vpntab;
{vrfs}
protocol kernel k6 {{ ipv6 {{ export where source = RTS_BGP; }}; merge paths on; scan time 2; {gr} }}
protocol static svc4 {{ ipv4; route 198.51.100.{i}/32 blackhole; }}
protocol static svc6 {{ ipv6; {svc6} }}
protocol bgp refl {{
  local 192.0.2.{i} as 65000; neighbor 192.0.2.7 as 65000; connect delay time 1; connect retry time 2; error wait time 1, 4; {bgp_gr}
  ipv4 {{ igp table {plain_igp}; {gateway} import all; export where proto = "svc4"; }};
  {ipv6} {{ extended next hop; igp table {table}; {gateway} import all; export where proto = "svc6"; }};
  ipv4 mpls {{ table lu4; igp table {table}; {gateway} import all; {lu_export} }};
  vpn4 mpls {{ table vpntab; igp table {table}; {gateway} import all; export all; }};
  mpls {{ table mtab; }};
}}
"""
VRF = """
protocol direct d{v} {{ vrf "{v}"; ipv4 {{ table {v}4; }}; interface "{v}-site"; }}
protocol kernel k{v} {{ vrf "{v}"; kernel table {t}; ipv4 {{ table {v}4; export where source != RTS_DEVICE; }}; merge paths on; scan time 2; {gr} }}
protocol l3vpn {v} {{ vrf "{v}"; ipv4 {{ table {v}4; }}; vpn4 {{ table vpntab; }}; mpls {{ table mtab; label policy {policy}; }};
  rd 65000:{i}{x}; route target (rt, 65000, {x}); }}
"""
# The border to the other provider: it hears paths to our edge routers and to the reflector, we hear of its loopback.
BORDER = """
protocol pipe ppaths {{ table {table}; peer table lu4; import none; export where source ~ [ RTS_LDP, RTS_SR, RTS_RSVP ] && net ~ [ 192.0.2.0/24{{32,32}} ]; }}
protocol static self {{ ipv4 {{ table lu4; }}; mpls {{ table mtab; label policy prefix; }}; route 192.0.2.{i}/32 via "lo"; }}
protocol bgp part {{ local 10.0.20.3 as 65000; neighbor 10.0.20.8 as 65001; connect delay time 1; connect retry time 2; error wait time 1, 4; {bgp_gr}
  ipv4 mpls {{ table lu4; import all; export where source != RTS_BGP; }};
  mpls {{ table mtab; }}; }}
"""
REFLECTOR = """
vpn4 table vpntab;
protocol pipe pbgp {{ table lu4; peer table master4; import none; export where source = RTS_BGP; }}
template bgp edges {{ local 192.0.2.7 as 65000; rr client; connect delay time 1; connect retry time 2; error wait time 1, 4; {bgp_gr}
  ipv4 {{ table svc4; igp table master4; import all; export all; next hop keep; }};
  {ipv6} {{ extended next hop; igp table master4; import all; export all; next hop keep; }};
  ipv4 mpls {{ table lu4; igp table {table}; import all; export all; next hop keep; }};
  vpn4 mpls {{ table vpntab; igp table master4; import all; export all; next hop keep; }};
  mpls {{ table mtab; }}; }}
protocol bgp r1 from edges {{ neighbor 192.0.2.1 as 65000; }}
protocol bgp r2 from edges {{ neighbor 192.0.2.2 as 65000; }}
protocol bgp r3 from edges {{ neighbor 192.0.2.3 as 65000; }}
protocol bgp r8 {{ local 192.0.2.7 as 65000; neighbor 192.0.2.8 as 65001; multihop; connect delay time 1; connect retry time 2; error wait time 1, 4; {bgp_gr}
  vpn4 mpls {{ table vpntab; igp table master4; import all; export all; next hop keep; }};
  mpls {{ table mtab; }}; }}
"""
OTHER = """
ipv4 table red4; ipv4 table blue4; vpn4 table vpntab;
{vrfs}
protocol static self {{ ipv4 {{ table lu4; }}; mpls {{ table mtab; label policy prefix; }}; route 192.0.2.8/32 via "lo"; }}
protocol pipe pbgp {{ table lu4; peer table master4; import none; export where source = RTS_BGP && net = 192.0.2.7/32; }}
protocol bgp part {{ local 10.0.20.8 as 65001; neighbor 10.0.20.3 as 65000; connect delay time 1; connect retry time 2; error wait time 1, 4; {bgp_gr}
  ipv4 mpls {{ table lu4; import all; export where source = RTS_STATIC; }};
  mpls {{ table mtab; }}; }}
protocol bgp refl {{ local 192.0.2.8 as 65001; neighbor 192.0.2.7 as 65000; multihop; connect delay time 1; connect retry time 2; error wait time 1, 4; {bgp_gr}
  vpn4 mpls {{ table vpntab; igp table lsp4; import all; export all; }};
  mpls {{ table mtab; }}; }}
"""
DEFAULTS = {
    "ldp": True,
    "sr": True,
    "rsvp": False,
    "indirect": False,
    "ospf": True,
    "gateway": "",
    "table": "lsp4",
    "sr_preference": 155,
    "dynamic": (1000, 9000),
    "srgb": (16000, 1000),
    "srlb": (15000, 1000),
    "ldp_options": "",
    "ldp_hello": "hello 1; hold 3;",
    "ldp_range": "",
    "ranges": "",
    "rsvp_options": "",
    "sid_flags": "",
    "policy": "vrf",
    "gr": "graceful restart;",
    "setup": "mpls setup on;",
    "bfd": "",
    "costs": {},
    "slow": (),
    "tunnels": (),
    "more": "",
    "debug": "",
    "wait": "",
    "refresh": "refresh 30 s;",
    "plain_igp": None,
    # IPv6 services have labels of their own (RFC 4798).
    "labelled6": False,
}


FRR_OSPFD_IFACE = """interface {}
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 3
exit
"""
FRR_OSPFD = """
{ifaces}
router ospf
 ospf router-id {id}
 network 0.0.0.0/0 area 0
 graceful-restart helper enable
 capability opaque
 mpls-te on
 mpls-te router-address {id}
 router-info area 0.0.0.0
 segment-routing on
 segment-routing global-block 16000 16999
 segment-routing node-msd 8
 segment-routing prefix {id}/32 index {i}
"""
FRR_LDPD = """
mpls ldp
 router-id {id}
 address-family ipv4
  discovery transport-address {id}
  discovery hello interval 1
  discovery hello holdtime 3
  label local allocate host-routes
  {ifaces}
 exit-address-family
"""


def tunnel(to, *hops, more=""):
    """A tunnel over given hops, and then along the way of the IGP"""
    way = f"path {{ {'; '.join(hops)}; }}; path igp;" if hops else ""
    return f'tunnel "to r{to}" {{ to {LOOPBACK.format(to)}; {way} switch delay 300 ms; {more} }};'


def kept(test):
    """When the case fails, files of all routers stay in target/tmp/union until the next failure."""

    def run(lab):
        try:
            return test(lab)
        except Exception:
            keep = os.path.join(os.path.dirname(__file__), "../../../target/tmp/union", f"{test.__name__}-{lab.kernel}")
            shutil.rmtree(keep, ignore_errors=True)
            for n in lab.nodes.values():
                shutil.copytree(n.dir, os.path.join(keep, n.name), ignore=shutil.ignore_patterns("ctl"))
            raise

    # They are longer than others, and remember every datagram.
    run.limit, run.memory = 600, "1536M"
    return run


class Union:
    def __init__(self, lab, partner=True, frr=()):
        self.lab, self.state = lab, {}
        self.routers = {i: lab.node(f"r{i}") for i in range(1, 9 if partner else 8)}
        self.frr, self.running = {i: None for i in frr}, set()
        self.names = {}
        for i, n in self.routers.items():
            n.run("sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
            n.ip("addr", "add", f"{LOOPBACK.format(i)}/32", "dev", "lo")
            # Linux has no other routes for IPv6 over labels.
            self.state[i] = dict(DEFAULTS, index=i, indirect=i in EDGES, gateway=i in EDGES)
        for k, (a, b) in enumerate(LINKS):
            names = self.names[a, b], self.names[b, a] = f"to-r{b}", f"to-r{a}"
            lab.link(self.routers[a], self.routers[b], (f"10.0.{k}.{a}/24", f"10.0.{k}.{b}/24"), names=names)
        if partner:
            lab.link(self.routers[3], self.routers[8], ("10.0.20.3/24", "10.0.20.8/24"), names=("ext", "ext"))
            for i in (3, 8):
                # BGP does not name its interfaces.
                self.write(i, "conf/ext/input", 1)
            self.state[8].update(ldp=False, sr=False, ospf=False)
        self.edges = [i for i in (*EDGES, 8) if i in self.routers]
        for i in self.edges:
            n = self.routers[i]
            for v, (table, _) in VRFS.items():
                add_site(n, i, v, f"{v}-site", table)
            n.ip("link", "add", "inside", "type", "dummy")
            n.ip("link", "set", "inside", "up")
            n.ip("addr", "add", f"198.51.100.{i}/32", "dev", "inside")
            n.ip("-6", "addr", "add", f"2001:db8:100::{i}/128", "dev", "inside", "nodad")
        self.before = {i: self.settings(i) for i in self.routers}
        self.steps = []

    def write(self, i, name, value):
        self.routers[i].run("sh", "-c", f"echo {value} > /proc/sys/net/mpls/{name}")

    def settings(self, i):
        """The limit of labels, and interfaces from which the kernel accepts them"""
        text = self.routers[i].run("sh", "-c", "cd /proc/sys/net/mpls; cat platform_labels; cd conf; grep -lv 0 */input || true").split()
        return int(text[0]), {name.split("/")[0] for name in text[1:]}

    def address(self, a, b):
        """The address of router b on the link to router a"""
        k = LINKS.index((a, b) if (a, b) in LINKS else (b, a))
        return f"10.0.{k}.{b}"

    def config(self, i):
        s = self.state[i]
        v = dict(s, i=i, bgp_gr=s["gr"], gateway="gateway indirect;" if s["gateway"] else "")
        v["costs"] = "".join(f'interface "to-r{j}" {{ type ptp; hello 1; dead 3; retransmit 2; cost {c}; {s["bfd"]} }};' for j, c in s["costs"].items())
        v["costs"] += "".join(f'interface "to-r{j}" {{ type ptp; hello 4; dead 16; }};' for j in s["slow"])
        v["tunnels"] = "\n  ".join(s["tunnels"])
        v["ipv6"] = "ipv6 mpls" if s["labelled6"] else "ipv6"
        net6 = f"2001:db8:100::{i}/128"
        v["svc6"] = f'mpls {{ table mtab; label policy prefix; }}; route {net6} via "lo";' if s["labelled6"] else f"route {net6} blackhole;"
        v["plain_igp"] = s["plain_igp"] or s["table"]
        v["lu_export"] = "export where source = RTS_BGP || source = RTS_STATIC; next hop self;" if i == 3 else "export none;"
        v["tables"] = "ipv4 table svc4;" if i == 7 else ""
        v["vrfs"] = "".join(VRF.format(v=name, t=t, x=x, i=i, gr=s["gr"], policy=s["policy"]) for name, (t, x) in VRFS.items())
        text = BASE.format(**v)
        for name, part in (("ospf", OSPF), ("ldp", LDP), ("sr", SR), ("rsvp", RSVP)):
            if s[name]:
                text += part.format(**v)
        if s["indirect"]:
            text += INDIRECT
        if s["bfd"]:
            text += "protocol bfd { }\n"
        if i in EDGES or i in (7, 8):
            text += LABELLED.format(**v)
        if i in EDGES:
            text += EDGE.format(**v)
        if i == 3 and 8 in self.routers:
            text += BORDER.format(**v)
        if i == 7:
            text += REFLECTOR.format(**v)
        if i == 8:
            text += OTHER.format(**v)
        return text + s["more"]

    def start_frr(self, i, **confs):
        """Ospfd with segment routing and ldpd, unless other configurations are given"""
        ifaces = [name for (a, _), name in self.names.items() if a == i]
        for name in ("lo", *ifaces):
            self.write(i, f"conf/{name}/input", 1)
        self.write(i, "platform_labels", 1048575)
        v = dict(id=LOOPBACK.format(i), i=i)
        confs = confs or {
            "ospfd": FRR_OSPFD.format(**v, ifaces="".join(map(FRR_OSPFD_IFACE.format, ifaces))),
            "ldpd": FRR_LDPD.format(**v, ifaces="\n  ".join(f"interface {x}\n  exit" for x in ifaces)),
        }
        self.frr[i] = others.Frr(self.lab, self.routers[i], **confs)

    def start(self, i, *options):
        self.routers[i].start("new", self.config(i), *options)
        self.running.add(i)

    def start_all(self):
        for i in self.routers:
            if i in self.frr:
                self.start_frr(i)
            else:
                self.start(i)

    def set(self, i, **values):
        """Change the configuration of a router, which is loaded at once."""
        self.state[i].update(values)
        reply = self.routers[i].reconfigure(self.config(i))
        text = " ".join(t for _, t in reply)
        check("Reconfigur" in text, f"r{i}: {text}")
        return text

    def ends(self):
        """Everybody who listens: customers of all VPNs on all routers, services and the routers themselves"""
        for i in self.edges:
            n = self.routers[i]
            for v in VRFS:
                yield n, f"10.{i}.0.1", v
            yield n, f"198.51.100.{i}", None
            yield n, f"2001:db8:100::{i}", None
        for i in self.routers:
            yield self.routers[i], LOOPBACK.format(i), None

    def flow(self, kind, a, b):
        x, y = self.routers[a], self.routers[b]
        form, vrf = {"red": ("10.{}.0.1", "red"), "blue": ("10.{}.0.1", "blue"), "v4": ("198.51.100.{}", None), "v6": ("2001:db8:100::{}", None), "lo": (LOOPBACK, None)}[kind]
        return Flow(f"{kind} {a}-{b}", (x, form.format(a), vrf), (y, form.format(b), vrf))

    def usual_flows(self):
        pairs = [("red", 1, 2), ("red", 2, 1), ("red", 1, 3), ("red", 3, 2), ("blue", 1, 2), ("blue", 2, 3), ("blue", 3, 1)]
        pairs += [("v4", 1, 2), ("v4", 2, 3), ("v4", 3, 1), ("v6", 1, 2), ("v6", 3, 1), ("lo", 1, 2), ("lo", 3, 1)]
        if 8 in self.routers:
            pairs += [("red", 1, 8), ("red", 8, 2), ("blue", 8, 1)]
        return [self.flow(*p) for p in pairs]

    def begin(self, flows=None, interval=0.025):
        flows = flows or self.usual_flows()
        self.flows, self.steps = Flows(flows, self.ends(), self.routers.values(), interval), []

    def step(self, name):
        """What follows belongs to this step."""
        self.steps.append((time.monotonic(), name))

    def settle(self, timeout=40, quiet=1.0):
        """Wait until all flows arrive again. Returns False when they do not."""
        time.sleep(quiet)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            self.missing, _ = self.flows.ask()
            if not self.missing:
                return True
            time.sleep(0.2)
        print(f"NOT SETTLED after step {self.steps[-1][1]}: {self.missing}", flush=True)
        return False

    def finish(self, show=True):
        """A table of pauses in milliseconds: a line for each step and a column for each flow"""
        f = self.flows.finish()
        ends = [t for t, _ in self.steps[1:]] + [f.sent[-1] + 1]
        self.table = {}
        rows = []
        for (begin, name), end in zip(self.steps, ends):
            losses = [f.lost(i, begin, end) * 1000 for i in range(len(f.flows))]
            self.table[name] = dict(zip((x.name for x in f.flows), losses))
            lost = sorted(((x, y.name) for x, y in zip(losses, f.flows) if x), reverse=True)
            rows.append(f"{name[:60]:60} {end - begin:5.1f}  " + (", ".join(f"{n.replace(' ', '')} {x:.0f}" for x, n in lost) or "-"))
        if show:
            print("step, seconds, milliseconds without packets of flows")
            print("\n".join(rows))
            print(f"{len(f.sent)} rounds of {len(f.flows)} flows, late {f.late}, astray {len(f.astray)}, doubled {f.doubled()}, loops {f.loops()}, drops of taps {f.drops}")
            print("errors of senders", {x.name: dict(e) for x, e in zip(f.flows, f.errors) if e}, flush=True)
            self.explain(f, ends)
            self.circles(f)
        if f.astray:
            for flow, k, end in f.astray[:10]:
                t = f.sent[k]
                step = [n for b, n in self.steps if b <= t][-1:]
                print(f"ASTRAY {f.flows[flow].name} number {k} came to {f.ends[end][0].name} {f.ends[end][1:]} in step {step}, way {f.ways[flow].get(k)}")
        return f

    def strangers(self):
        """Who has got datagrams of whom in which step"""
        f = self.flows
        step = lambda k: [x for t, x in self.steps if t <= f.sent[k]][-1]
        found = Counter((f.flows[i].name, f.ends[e][0].name, f.ends[e][2], step(k)) for i, k, e in f.astray)
        return "; ".join(f"{n} of {flow} at {node} {vrf} in {s}" for (flow, node, vrf, s), n in found.items())

    def circles(self, f, most=3):
        """Datagrams which came to a router again and again, by steps and flows, with the routers and labels of the circle"""
        found = {}
        for i, ways in enumerate(f.ways):
            for k, way in sorted(ways.items()):
                seen = {n: c for n, c in Counter((n, s) for n, _, s in way).items() if c > most}
                if seen:
                    step = [x for t, x in self.steps if t <= f.sent[k]][-1]
                    circle = " ".join(f"{n}[{'/'.join(map(str, s))}]" for n, s in sorted(seen))
                    found.setdefault((step, f.flows[i].name, circle), []).append(f.sent[k] - [t for t, x in self.steps if x == step][-1])
        for (step, name, circle), times in found.items():
            print(f"CIRCLE {step}, {name}: {len(times)} datagrams {times[0]:.2f}-{times[-1]:.2f} s: {circle}")
        return found

    def explain(self, f, ends, least=300):
        """Where datagrams of longer pauses were lost: the last router which got them with which labels"""
        for (begin, name), end in zip(self.steps, ends):
            for i, x in enumerate(f.flows):
                lost = [k for k, t in enumerate(f.sent) if begin <= t < end and k not in f.came[i]]
                if len(lost) * f.step() * 1000 < least:
                    continue
                places = {}
                for k in lost:
                    way = f.ways[i].get(k)
                    text = " ".join(f"{n}{'/'.join(map(str, s)) and '[' + '/'.join(map(str, s)) + ']'}" for n, _, s in way) if way else "not sent"
                    places.setdefault(text, []).append(f.sent[k] - begin)
                print(f"  {name}, {x.name}:", "; ".join(f"{len(v)} {k} {v[0]:.1f}-{v[-1]:.1f} s" for k, v in list(places.items())[:6]))

    def all_arrive(self, pairs=None, count=3):
        """One short exchange over all flows works."""
        f = Flows(pairs or self.usual_flows(), self.ends(), [], 0.02)
        time.sleep(0.02 * count + 0.1)
        f.finish()
        self.missing = [x.name for x, c in zip(f.flows, f.came) if len(c) < len(f.sent)]
        return not self.missing

    def wait_for_all(self, timeout=90, what="all flows"):
        try:
            self.lab.wait(self.all_arrive, timeout, what)
        except Exception:
            print("missing:", self.missing)
            raise
        return True

    def dump(self):
        """Files with everything that the daemons and kernels know, beside the logs"""
        commands = ["show protocols", "show route table lsp4 all", "show route table lu4 all", "show route table mtab", "show mpls labels", "show mpls kernel"]
        for i in self.running:
            n, text = self.routers[i], []
            more = ["show route table vpntab all", "show indirect", "show rsvp tunnels"] if i in EDGES else []
            for c in commands + more + ["show ldp neighbors", "show ldp bindings", "show sr sids", "show sr nodes", "show rsvp sessions", "show ospf neighbors"]:
                text.append(f"=== {c}\n{n.show(c)}")
            for c in ("route show table all", "-6 route show", "-f mpls route show", "nexthop show", "rule show"):
                text.append(f"=== ip {c}\n{n.ip(*c.split())}")
            n.write("dump", "\n".join(text))

    # What is left

    def rest(self, i):
        """Everything of the daemon which is in the kernel"""
        n = self.routers[i]
        routes = [x for f in ("-4", "-6") for x in n.ip("-N", f, "route", "show", "table", "all", "proto", "12").splitlines()]
        return {"labels": label_routes(n), "routes": routes, "objects": n.ip("nexthop", "show").splitlines(), "settings": self.settings(i)}

    def stop_all(self, others=()):
        """End all daemons and say what is left of them. `others` do not know the settings from before them."""
        mistakes = []
        for i in sorted(self.running):
            n = self.routers[i]
            before = self.settings(i)
            n.stop()
            self.running.discard(i)
            rest = self.rest(i)
            want = {"labels": {}, "routes": [], "objects": [], "settings": before if i in others else self.before[i]}
            if i in others:
                rest["settings"] = want["settings"] = None
            mistakes += [f"r{i} left {k}: {rest[k]} instead of {want[k]}" for k in want if rest[k] != want[k]]
        return mistakes

    def complaints(self, i):
        """Lines of the log which should not be there"""
        bad = re.compile(r"<BUG>|<ERR>|<FATAL>|Netlink: |panicked|refuse")
        return [line for line in self.routers[i].log().splitlines() if bad.search(line) and "Shutdown completed" not in line and "Connection lost" not in line]
