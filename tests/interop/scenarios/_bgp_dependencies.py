"""Independent expectations for the recursive unicast and FlowSpec scenario.

The generated UPDATEs and IGP changes determine both RIB and export. The
original and new daemon still have to agree on the input paths and their
attributes, even where eligibility or the winning peer intentionally differ.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network

from netlab import check
from scenarios import _bgp_messages as msgs


# Neighbors whose unicast routes decide about flowspec rules of the others.
RULERS = [(65002, "direct;"), (65003, "direct;"), (65004, "multihop;"), (65001, "direct;")]
WIRE = {
    msgs.IP4: {
        IPv4Network("11.2.2.0/24"): "180b0202",
        IPv4Network("11.2.0.0/16"): "100b02",
        IPv4Network("11.2.2.1/32"): "200b020201",
        IPv4Network("11.3.3.0/24"): "180b0303",
        IPv4Network("11.0.0.0/8"): "080b",
    },
    msgs.FLOW4: {
        IPv4Network("11.2.2.0/24"): "0501180b0202",
        IPv4Network("11.2.0.0/16"): "0401100b02",
        IPv4Network("11.3.3.0/24"): "0501180b0303",
        IPv4Network("11.0.0.0/8"): "0301080b",
    },
}


def daemon(copts, hole):
    discard = "route 10.99.2.0/24 unreachable;" if hole else ""
    conf = """router id 10.1.0.1;
protocol device { scan time 1; }
ipv4 table prefixes { trie; }; flow4 table rules; ipv4 table hops;
protocol static h0 { ipv4 { table hops; }; route 10.99.0.0/16 via 10.1.0.9; }
protocol static h1 { ipv4 { table hops; }; route 10.99.1.0/24 via 10.1.0.8; """ + discard + """ }
protocol static h2 { ipv4 { table hops; }; route 10.99.1.0/25 via 10.1.0.7 { igp_metric = 5; }; }
"""
    for j, (asn, session) in enumerate(RULERS):
        conf += f"""
protocol bgp i{j} {{
  local 10.1.0.1 as 65001; neighbor 10.1.0.{10 + j} as {asn}; {session} passive; error wait time 1, 1; hold time 240;
  ipv4 {{ table prefixes; igp table hops; gateway recursive; /*new allow unresolved next hop;*/ import all; export none; {copts} }};
  flow4 {{ table rules; base table prefixes; validate; import all; export none; {copts} }};
}}
"""
    return conf + """
protocol bgp o {
  local 10.1.0.1 as 65001; neighbor 10.1.0.40 as 65009; passive; error wait time 1, 1; hold time 240;
  ipv4 { table prefixes; igp table hops; import none; export all; };
  flow4 { table rules; import none; export all; };
}
"""


@dataclass
class Candidate:
    net: IPv4Network
    peer: int
    path: tuple
    originator: int | None
    hop: str | None
    gw: str | None = None
    discard_cost: bool = False

    def resolve(self, off, hole):
        self.gw = gateway(self.hop, off, hole)
        # C keeps the old cost when a discard vanishes without a covering
        # route. A fresh UPDATE or successful lookup resets that history.
        if self.gw is not None:
            self.discard_cost = self.gw == "discard"

    def rank(self, new):
        # Only i3 advertises LOCAL_PREF 200. All other attributes except
        # path length, IGP cost and peer address tie in this fixture.
        expensive = self.gw not in (None, "10.1.0.7") or (not new and self.discard_cost)
        return self.peer != 3, len(self.path), expensive, self.peer

    def export(self, via):
        path = (65001, *self.path)
        attrs = ["40 1 00", f"40 2 02{len(path):02x}" + "".join(f"{x:08x}" for x in path)]
        if self.hop is None:
            return ["next hop  flags 80", *attrs]
        # Only i2 is multihop. The direct peers share a subnet with o.
        hop = (via or "10.1.0.1") if self.peer == 2 else self.hop
        return [*attrs, "40 3 " + IPv4Address(hop).packed.hex()]


def valid_rule(rule, best, paths, new):
    # The original accepts an empty internal path unconditionally. RFC
    # 9117 only waives the originator comparison, not coverage or conflicts.
    if not new and not rule.path:
        return True
    cover = max((n for n in best if rule.net.subnet_of(n)), key=lambda n: n.prefixlen, default=None)
    if cover is None:
        return False
    base = best[cover]

    def origin(r):
        if r.originator is None:
            return r.peer
        return r.originator if new else ("id", r.originator)

    def first(r):
        return r.path[0] if r.path else (65001 if new else None)

    if rule.path and origin(rule) != origin(base):
        return False
    if not first(base) or (rule.peer != 3 and first(rule) != first(base)):
        return False
    # The original only inspects winning more specifics.
    subnets = paths if new else best.values()
    return all(first(r) == first(base) for r in subnets if r.net != rule.net and r.net.subnet_of(rule.net))


def gateway(hop, off, hole):
    if "h2" not in off and hop == "10.99.1.1":
        return "10.1.0.7"
    if "h1" not in off:
        if hop.startswith("10.99.1."):
            return "10.1.0.8"
        if hole and hop == "10.99.2.1":
            return "discard"
    if "h0" not in off:
        return "10.1.0.9"
    return None


def observations(text, new, flow, routes):
    """Key the candidate and its attributes independently of winner order."""
    seen, attrs = {}, {}
    for record in re.split(r"\n(?=[^\t\n])", text.strip("\n")):
        if not record:
            continue
        head, *lines = record.splitlines()
        if not head.startswith(" "):
            net = IPv4Network(re.search(r"[\d.]+/\d+", head)[0])
        peer = re.search(r"\[i(\d+)", head)
        check(peer, f"unexpected source {head}")
        key = net, int(peer[1])
        check(key not in seen, f"duplicate candidate {head}")
        if flow and new:
            invalid = "FlowSpec validation failed" in record
            lines = [line for line in lines if "FlowSpec validation failed" not in line]
        else:
            invalid = "unreachable" in head
        via = next((s.split()[1] for s in lines if s.startswith("\tvia ")), None)
        seen[key] = (" * " in head, invalid, via)
        # Compare source, preference, metric, origin and every attribute.
        # Only the original retains /- when the explicit discard disappears.
        info = head[peer.start():].replace(" * ", " ")
        r = routes.get(net, {}).get(key[1])
        if not new and r and r.discard_cost and r.gw is None:
            info = info.replace("/-)", ")")
        attrs[key] = info, lines
    return seen, attrs


def verify(impl, state, received, off):
    """Verify candidates and winners, then return common attributes and expected exports."""
    new = impl == "new"
    active = set(re.findall(r"\[(h\d)\]", state.get("hops", "")))
    check(active == {"h0", "h1", "h2"} - off, f"{impl} active IGP routes {active}, disabled {off}")
    common = dict(state)
    best, exported = {}, {}
    paths = [r for group in received[msgs.IP4].values() for r in group.values()]
    for family, table in [(msgs.IP4, "prefixes"), (msgs.FLOW4, "rules")]:
        flow = family == msgs.FLOW4
        seen, common[table] = observations(state[table], new, flow, received[family])
        expected = {}
        for net, candidates in received[family].items():
            ranks = {}
            for r in candidates.values():
                if flow:
                    valid = valid_rule(r, best, paths, new)
                    expected[net, r.peer] = (False, not valid, None)
                    if valid or not new:  # C elects a failed rule but suppresses its export.
                        ranks[r.peer] = not valid, r.rank(new)
                else:
                    gw = r.gw
                    via = None if gw == "discard" else gw
                    expected[net, r.peer] = (False, via is None, via)
                    # C treats an explicit discard as a resolution failure.
                    resolved = via is not None or new and gw == "discard"
                    ranks[r.peer] = not resolved, r.rank(new)
            if not ranks:
                continue
            winner = candidates[min(ranks, key=ranks.get)]
            key = net, winner.peer
            _, failed, via = expected[key]
            expected[key] = True, failed, via
            if not flow:
                best[net] = winner
            if not flow or not failed:
                exported[f"{family} {WIRE[family][net]}"] = winner.export(via)
        check(seen == expected, f"{impl} {table}: got {seen}, expected {expected}")
    return common, exported


def step(rnd, received, off, hole):
    """Update the input model and send the same change to both daemons."""
    if rnd.random() < 0.2:
        who = rnd.choice(["h0", "h1", "h2", "reload"])
        if who != "reload":
            off ^= {who}
            for group in received[msgs.IP4].values():
                for r in group.values():
                    r.resolve(off, hole)
        return who, None
    j = rnd.randrange(len(RULERS))
    fam = rnd.choice([msgs.IP4, msgs.FLOW4])
    dests = rnd.sample(list(WIRE[fam]), 2)
    nets = [WIRE[fam][n] for n in dests]
    routes = received[fam]
    if rnd.random() < 0.3:
        for n in dests:
            if n in routes:
                routes[n].pop(j, None)
                if not routes[n]:
                    del routes[n]
        return j, msgs.Message("".join(nets)) if fam == msgs.IP4 else msgs.Message(attrs=[msgs.unreach(fam, nets)])

    asn = RULERS[j][0]
    path = (() if asn == 65001 else (asn,)) + rnd.choice([(), (7,), (65002,)])
    attrs = [msgs.ORIGIN, (0x40, 2, (f"02{len(path):02x}" + "".join(f"{x:08x}" for x in path)) if path else "")]
    oid = hop = None
    if asn == 65001:
        attrs.append(msgs.LOCAL_PREF)
        if rnd.random() < 0.5:
            oid = rnd.choice([0, 1])
            attrs.append((0x80, 9, f"0a0100{10 + oid:02x}"))
    if fam == msgs.FLOW4:
        message = msgs.Message(attrs=[msgs.reach(fam, nets), *attrs])
    else:
        hop = rnd.choice(["10.99.1.1", "10.99.1.129", "10.99.2.1", "10.99.3.1"])
        message = msgs.Message("", [*attrs, (0x40, 3, IPv4Address(hop).packed)], "".join(nets))
    for n in dests:
        route = Candidate(n, j, path, oid, hop)
        if hop:
            route.resolve(off, hole)
        routes.setdefault(n, {})[j] = route
    return j, message
