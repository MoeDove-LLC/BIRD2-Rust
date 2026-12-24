"""VPN protocols of both programs with the same random routes and configurations.
VPN_ROUNDS and VPN_SEED make longer or other tests."""

import os
import random
import re

from netlab import Failure, check
from scenarios import _bgp_messages as msgs
from scenarios.bgp_update import Speaker, shown

IP4, IP6, VPN4, VPN6 = msgs.IP4, msgs.IP6, msgs.VPN4, msgs.VPN6
# Name, address, AS number, families: two customers, two routers of the network
NEIGHBORS = [
    ("c1", "10.1.0.11", 65101, [IP4, IP6]),
    ("c2", "10.1.0.12", 65102, [IP4, IP6]),
    ("p1", "10.1.0.21", 65000, [VPN4, VPN6]),
    ("p2", "10.1.0.22", 65000, [VPN4, VPN6]),
]
TARGETS = ["(rt, 65000, 1)", "(rt, 65000, 2)", "[(rt, 65000, 1), (rt, 65000, 3)]", "[(rt, 65000, 2..3)]", "none", "[(rt, 65000, 1..2), (rt, 70000, 1)]"]


class Options:
    """Random configuration of two VRFs."""

    def __init__(self, rnd):
        self.rnd = rnd
        self.imports = [rnd.choice(TARGETS) for _ in "ab"]
        self.exports = ["(rt, 65000, 1)", "(rt, 65000, 2)"]
        self.policies = ["prefix", "aggregate"]
        self.limits = ["", ""]

    def change(self):
        i = self.rnd.randrange(2)
        what = self.rnd.randrange(4)
        if what == 0:
            self.imports[i] = self.rnd.choice([*TARGETS, "all"])
        elif what == 1:
            # The original attaches only the lowest value of a range.
            self.exports[i] = self.rnd.choice([t for t in TARGETS if ".." not in t])
        elif what == 2:
            self.policies[i] = self.rnd.choice(["prefix", "aggregate", "vrf"])
        else:
            self.limits[i] = self.rnd.choice(["", "import filter { if net.len > 24 then reject; accept; };", "export where source != RTS_STATIC;"])

    def text(self):
        conf = """router id 10.1.0.1;
mpls domain mdom { label range bgprange { start 2000; length 1000; }; };
mpls table mtab;
vpn4 table vpn4t; vpn6 table vpn6t;
protocol device { scan time 1; }
"""
        for i, v in enumerate("ab"):
            conf += f"""
ipv4 table {v}4; ipv6 table {v}6;
protocol static st{v} {{ ipv4 {{ table {v}4; }}; route 10.9{i}.0.0/16 blackhole; route 11.1.1.0/24 blackhole; }}
protocol l3vpn l{v} {{
  vrf "vrf{v}";
  ipv4 {{ table {v}4; {self.limits[i]} }}; ipv6 {{ table {v}6; }};
  vpn4 {{ table vpn4t; }}; vpn6 {{ table vpn6t; }};
  mpls {{ table mtab; label policy {self.policies[i]}; }};
  rd 65000:{i + 1}; import target {self.imports[i]}; export target {self.exports[i]};
}}
"""
        for (name, addr, asn, _), table in zip(NEIGHBORS, "abnn"):
            channels = (
                "vpn4 mpls { table vpn4t; import all; export all; next hop self; }; vpn6 mpls { table vpn6t; import all; export all; next hop self; extended next hop on; }; mpls { table mtab; };"
                if table == "n"
                else f"ipv4 {{ table {table}4; import all; export all; next hop self; }}; ipv6 {{ table {table}6; import all; export all; next hop self; }};"
            )
            conf += f"protocol bgp {name} {{ local 10.1.0.1 as 65000; neighbor {addr} as {asn}; passive; direct; error wait time 1, 1; hold time 240; {channels} }}\n"
        return conf


def comparable(node):
    """Tables with labels replaced by what they stand for, as their numbers depend on the
    order of routes."""
    tables = shown(node)
    entries = re.split(r"^(?=\d+ )", tables.pop("mtab", ""), flags=re.M)[1:]
    meaning = {e.split()[0]: e.split(None, 1)[1].strip().replace("\n", " ") for e in entries}
    label = lambda m: f"{m[1]}<{meaning.get(m[2], 'unknown ' + m[2])}>"
    out = {"mtab": sorted(meaning.values())}
    for name, text in tables.items():
        text = re.sub(r"^(\S+ \S+ mpls |\tmpls_label: )(\d+)\b", label, text, flags=re.M)
        out[name] = sorted(re.split(r"^(?=\S)", text, flags=re.M))
    return out


def customer_routes(rnd, asn):
    attrs = [msgs.ORIGIN, (0x40, 2, f"0201{asn:08x}")]
    if rnd.random() < 0.3:
        attrs.append((0xC0, 8, "fde80001"))
    if rnd.random() < 0.3:
        # A target and an origin given by the customer
        attrs.append((0xC0, 16, "0002fde800000003" + "0003fde800000001"))
    if rnd.random() < 0.6:
        nets = "".join(rnd.sample(["180b0100", "180b0101", "180b0102", "200b010203", "080c"], 2))
        return msgs.Message(attrs=[*attrs, (0x40, 3, "0a010009")], nets=nets) if rnd.random() < 0.7 else msgs.Message(nets)
    nets = rnd.sample(["3020010db80005", "3020010db80006"], 1)
    return msgs.Message(attrs=[*attrs, msgs.reach(IP6, nets)] if rnd.random() < 0.7 else [msgs.unreach(IP6, nets)])


def network_routes(rnd):
    target = lambda: f"0002fde8{rnd.randint(1, 4):08x}"
    targets = sorted({target() for _ in range(rnd.randint(0, 2))} | ({"0202000111700001"} if rnd.random() < 0.2 else set()))
    # Only the metric decides in the original, so other attributes must not matter.
    attrs = [msgs.ORIGIN, (0x40, 2, "0201000000ff"), (0x40, 5, "00000064")]
    if targets:
        attrs.append((0xC0, 16, "".join(targets)))
    fam, nets = rnd.choice([(VPN4, ["180b0100", "180b0101", "180b0102", "200b010203"]), (VPN6, ["3020010db80005", "3020010db80006"])])
    n = rnd.choice(nets)
    rd = f"0000fde8{rnd.choice([3, 3, 4, 1]):08x}"
    label = rnd.choice(["000641", "000651", "000031"])
    size = int(n[:2], 16) + 88
    net = f"{size:02x}{label}{rd}{n[2:]}"
    return msgs.Message(attrs=[*attrs, msgs.reach(fam, [net])] if rnd.random() < 0.7 else [msgs.unreach(fam, [net])])


def test_l3vpn(lab, a, b):
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("VPN_ROUNDS", 25), ("VPN_SEED", 1)))
    rnd = random.Random(seed)
    options = Options(rnd)
    nodes, speakers = [], []
    for name, impl in (("n1", a), ("n2", b)):
        n, p = lab.node(name), lab.node("p" + name[1:])
        lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), ("2001:db8:1::1/64", "2001:db8:1::2/64"), names=("eth0", "eth0"))
        for i, v in enumerate("ab"):
            n.ip("link", "add", f"vrf{v}", "type", "vrf", "table", str(100 + i))
            n.ip("link", "set", f"vrf{v}", "up")
        for _, addr, *_ in NEIGHBORS:
            p.ip("addr", "add", f"{addr}/16", "dev", "eth0")
        n.start(impl, options.text())
        s = Speaker(p)
        s.do("together", [("open", name, addr, "10.1.0.1", asn, fams, []) for name, addr, asn, fams in NEIGHBORS])
        nodes.append(n)
        speakers.append(s)
    count, history = 0, []
    for r in range(rounds):
        commands = []
        for name, _, asn, fams in NEIGHBORS:
            if rnd.random() < 0.7:
                list = [(network_routes(rnd) if VPN4 in fams else customer_routes(rnd, asn)).hex() for _ in range(rnd.randint(1, 3))]
                commands.append(("send", name, list))
        for s in speakers:
            s.ask("sequence", commands)
        results = [s.answer() for s in speakers]
        check(not any(x for r in results for x in r), f"refused messages {results} {commands}")
        if rnd.random() < 0.4:
            options.change()
            history.append(options.text())
            for n in nodes:
                check(n.reconfigure(options.text())[-1][0] in (3, 4), "configure")
        tables = lambda: [comparable(n) for n in nodes]

        def same():
            x, y = tables()
            return x == y

        try:
            lab.wait(same, 5, "the same tables")
        except Failure:
            x, y = tables()
            only = lambda p, q: "".join(e for e in p if e not in q)
            text = "\n".join(f"--- {t}\n{only(x[t], y[t])}\n+++\n{only(y[t], x[t])}" for t in x if x[t] != y[t])
            check(False, f"round {r}, messages {commands}\n{history[-1] if history else ''}\n{text}")
        count += sum(len(t) for t in tables()[0].values())
    return f"{count} routes"


test_l3vpn.weight = 2


# Keys and filters of aggregators, each of which has its own destination. The original
# crashes when a route without a next hop gets to a group with `gw` or `ifname`.
KEYS = [
    "net",
    "net, (defined(bgp_med))",
    "net, bgp_origin, gw",
    "net, preference, bgp_local_pref",
    "net, bgp_community",
    "net, (bgp_path.len)",
    "net, from",
    "net, dest, scope, (bgp_path.first)",
    "net, (bgp_origin), ifname",
]
MERGES = [
    "accept;",
    "for route r in routes do { if ! defined(bgp_med) || (defined(r.bgp_med) && r.bgp_med > bgp_med) then bgp_med = r.bgp_med; } accept;",
    "for route r in routes do { if defined(r.bgp_path) && (! defined(bgp_path) || r.bgp_path.len < bgp_path.len) then bgp_path = r.bgp_path; } accept;",
    "bgp_community = -empty-; for route r in routes do { if defined(r.bgp_community) then for pair c in r.bgp_community do bgp_community.add(c); } accept;",
    "if net.len > 24 then reject; accept;",
    "bgp_path = +empty+; for route r in routes do bgp_path.prepend(65001); accept;",
]
SOURCES = [("p1", "10.1.0.31", 65201), ("p2", "10.1.0.32", 65202), ("p3", "10.1.0.33", 65000)]


def aggregating(rnd, chosen):
    conf = "router id 10.1.0.1;\nprotocol device {}\nipv4 table src;\n"
    conf += "protocol static { ipv4 { table src; }; route 12.0.0.0/8 via 10.1.0.9 { bgp_med = 5; }; route 11.1.2.0/24 via 10.1.0.8; }\n"
    for name, addr, asn in SOURCES:
        conf += f"protocol bgp {name} {{ local 10.1.0.1 as 65000; neighbor {addr} as {asn}; passive; direct; error wait time 1, 1; hold time 240; ipv4 {{ table src; import all; export none; }}; }}\n"
    for i, (keys, merge) in enumerate(chosen):
        conf += f"ipv4 table agg{i};\nprotocol aggregator g{i} {{ table src; peer table agg{i}; export all; aggregate on {keys}; merge by {{ {merge} }}; }}\n"
    return conf


def test_aggregator(lab, a, b):
    """Groups and merged routes are the same."""
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("VPN_ROUNDS", 25), ("VPN_SEED", 1)))
    rnd = random.Random(seed)
    # The original crashes with `dest`, and lists in its keys point to memory which may
    # be used again.
    keys = [k for k in KEYS if "ref" not in (a, b) or not re.search("community|dest", k)]
    chosen = [(k, rnd.choice(MERGES)) for k in keys] + [(rnd.choice(keys), m) for m in MERGES]
    nodes, speakers = [], []
    for name, impl in (("n1", a), ("n2", b)):
        n, p = lab.node(name), lab.node("p" + name[1:])
        lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), names=("eth0", "eth0"))
        for _, addr, _ in SOURCES:
            p.ip("addr", "add", f"{addr}/16", "dev", "eth0")
        n.start(impl, aggregating(rnd, chosen))
        s = Speaker(p)
        s.do("together", [("open", name, addr, "10.1.0.1", asn, [IP4], []) for name, addr, asn in SOURCES])
        nodes.append(n)
        speakers.append(s)
    count = 0
    for r in range(rounds):
        commands = []
        for name, _, asn in SOURCES:
            path = [asn] if asn != 65000 else []
            path += rnd.choice([[], [7], [7, 8]])
            attrs = [(0x40, 1, f"0{rnd.choice([0, 0, 1, 2])}"), (0x40, 2, (f"02{len(path):02x}" + "".join(f"{x:08x}" for x in path)) if path else ""), (0x40, 3, rnd.choice(["0a010009", "0a010008"]))]
            if rnd.random() < 0.5:
                attrs.append((0x80, 4, rnd.choice(["00000005", "00000007"])))
            if asn == 65000:
                attrs.append((0x40, 5, rnd.choice(["00000064", "00000096"])))
            if rnd.random() < 0.5:
                attrs.append((0xC0, 8, rnd.choice(["fde80001", "fde80001fde80002", "fde80002"])))
            nets = "".join(rnd.sample(["180b0101", "180b0102", "200b010203", "080c"], rnd.randint(1, 3)))
            commands.append(("send", name, [(msgs.Message(attrs=attrs, nets=nets) if rnd.random() < 0.7 else msgs.Message(nets)).hex()]))
        for s in speakers:
            s.ask("sequence", commands)
        check(all(not any(s.answer()) for s in speakers), "refused messages")

        def differences():
            x, y = (shown(n) for n in nodes)
            return [f"--- {t} {chosen[int(t[3:])] if t.startswith('agg') else ''}\n{x.get(t)}\n+++\n{y.get(t)}" for t in sorted(set(x) | set(y)) if x.get(t) != y.get(t)]

        try:
            lab.wait(lambda: not differences(), 5, "the same tables")
        except Failure:
            check(False, f"round {r}, messages {commands}\n" + "\n".join(differences()[:3]))
        count += len(nodes[0].routes("table all"))
    return f"{count} networks"
