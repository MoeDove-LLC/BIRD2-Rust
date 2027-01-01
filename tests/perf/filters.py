#!/usr/bin/env python3
"""Time needed by filters like those of route servers and transit providers.

    filters.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
               [--routes 50000] [--rounds 5] [--repeat 1] [names...]

Static routes with attributes of BGP are in a table of one daemon. The command
`show route count where ...` runs a function for each of them without any change of
tables, `true` shows the time of the walk through the table. Finally, the whole filter
is used by the export to another table.
"""

import random
import time
from ipaddress import ip_network

from bgp_table import Meter, compare, networks, static_routes
from benchmark import Lab, common_arguments, count, counts, enter_namespace, parse_loads, positive
from netlab import check
from phases import plan

TESTS = {
    "true": "true",
    "prefix sets": "is_martian() || net ~ CUSTOMERS || net ~ PEERS",
    "AS sets": "bgp_path ~ CUSTOMER_AS || bgp_path.last ~ PEER_AS || bgp_path.first = 64999",
    "path masks": "has_bad_path()",
    "communities": "communities_are_used()",
    "modification": "modify()",
    "functions, loops": "score(bgp_path) > 100",
    "case": "class() > 2",
}

MARTIANS = tuple(map(ip_network, (
    "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 "
    "192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3"
).split()))


def wrapped(items):
    """Sets are not on one line."""
    return "[\n  " + ",\n  ".join(items) + "\n]"


def configuration(nets, rnd):
    exact, covering = set(), set()

    def prefixes(n):
        for x in sorted(rnd.sample(nets, n)):
            length = int(x.split("/")[1])
            item = rnd.choice([x, x, f"{x}{{{length},24}}", f"{x}+"])
            exact.add(x)
            if item != x:
                covering.add(ip_network(x))
            yield item

    customers, peers = (wrapped(prefixes(len(nets) // d)) for d in (10, 5))
    customer_as, peer_as = (set(rnd.sample(range(70000, 400000), n)) for n in (3000, 30000))
    definitions = f"""
define MARTIANS = [ {', '.join(f'{n}+' for n in MARTIANS)}, 0.0.0.0/0{{25,32}} ];
define CUSTOMERS = {customers};
define PEERS = {peers};
define CUSTOMER_AS = {wrapped(map(str, sorted(customer_as)))};
define PEER_AS = {wrapped(map(str, sorted(peer_as)))};
define BAD_AS = [ 0, 23456, 64496..64511, 64512..65534, 65535, 65536..65551, 4200000000..4294967295 ];
define TRANSIT_AS = [ 174, 701, 1299, 2914, 3257, 3320, 3356, 5511, 6453, 6461, 6762, 6830, 7018, 12956 ];

function is_martian() -> bool {{ return net ~ MARTIANS || net.len < 8; }}

function has_bad_path() -> bool {{
  if bgp_path.len > 64 then return true;
  if bgp_path ~ BAD_AS then return true;
  if bgp_path ~ [= * TRANSIT_AS * =] then return true;
  if bgp_path ~ [= * 100000 200000 * =] || bgp_path ~ [= 70001 ? 70002 * =] then return true;
  return bgp_path ~ [= * [300000..300100] =];
}}

function communities_are_used() -> bool {{
  if (65535, 666) ~ bgp_community then return true;
  if bgp_community ~ [ (65000, 1..100), (65001, *), (65002, 7), (*, 77) ] then return true;
  if bgp_large_community ~ [ (65100, 1, *), (65100, 2, 0..50) ] then return true;
  return bgp_community.len > 4;
}}

function modify() -> bool {{
  bgp_community.delete([ (65000, *), (10000..20000, *) ]);
  bgp_community.add((65100, 1));
  bgp_large_community.add((65100, 1, bgp_path.last));
  bgp_ext_community.add((rt, 65100, 7));
  bgp_local_pref = 200;
  bgp_med = 50;
  bgp_path.prepend(65100);
  bgp_path.prepend(65100);
  return bgp_community.len + bgp_large_community.len > 3;
}}

function weight(int asn; int factor) -> int
int result;
{{
  result = asn - asn / 100 * 100;
  if result > 50 then result = 100 - result;
  return result * factor;
}}
function score(bgppath p) -> int
int sum; int i;
{{
  sum = 0;
  i = 1;
  for int asn in p do {{
    sum = sum + weight(asn, i);
    i = i + 1;
  }}
  for pair c in bgp_community do
    if c.asn > 1000 then sum = sum + 10;
  return sum;
}}

function class() -> int {{
  case net.len {{
    8..15: return 0;
    16: return 1;
    17, 18, 19: return 2;
  }}
  case bgp_path.last {{
    70000..99999: return 3;
    100000, 100002, 100004, 100006, 100008: return 4;
    150000..199999: return 5;
    else: return 1;
  }}
}}

filter whole {{
  if is_martian() then reject "martian ", net;
  if has_bad_path() then reject;
  if net ~ CUSTOMERS && bgp_path.last ~ CUSTOMER_AS then {{
    bgp_local_pref = 300;
    bgp_community.add((65100, 1));
  }} else if net ~ PEERS then {{
    bgp_local_pref = 200;
    bgp_community.add((65100, 2));
  }} else {{
    bgp_local_pref = 100;
    bgp_community.add((65100, 3));
  }}
  bgp_community.delete([ (65000, *) ]);
  bgp_large_community.add((65100, class(), 0));
  if communities_are_used() then bgp_med = 10;
  accept;
}}
"""
    counts, observe = expected_counts(exact, covering, customer_as, peer_as)
    config = "\n".join([
        "router id 192.0.2.1; protocol device {} ipv4 table t1; ipv4 table t2;",
        definitions,
        "protocol pipe p { disabled; table t1; peer table t2; import none; export filter whole; }",
        "protocol static s { disabled; ipv4 { table t1; };", *static_routes(rnd, nets, observe=observe), "}\n",
    ])
    return config, counts


def expected_counts(exact, covering, customer_as, peer_as):
    """Only the cases reachable from networks() and static_routes(), before any timing."""
    counts = dict.fromkeys([*TESTS, "filter of a pipe"], 0)

    def observe(key, prepends, pairs):
        counts["true"] += 1
        net = ip_network(key)
        # Generated lengths are 16..24. Both forms of a covering item extend to /24.
        martian = any(net.subnet_of(p) for p in MARTIANS)
        counts["prefix sets"] += martian or key in exact or any(
            net.supernet(new_prefix=n) in covering for n in range(16, net.prefixlen)
        )
        # There are one to four prepends, all in 70000..399999, outside BAD_AS and TRANSIT_AS.
        path = prepends[::-1]
        origin = path[-1]
        bad = (300000 <= origin <= 300100 or (100000, 200000) in zip(path, path[1:])
               or len(path) >= 3 and path[0] == 70001 and path[2] == 70002)
        counts["AS sets"] += origin in peer_as or not customer_as.isdisjoint(path)
        counts["path masks"] += bad
        counts["filter of a pipe"] += not (martian or bad)
        counts["case"] += net.prefixlen > 19 and (
            origin < 100000 or origin in range(100000, 100009, 2) or 150000 <= origin < 200000
        )
        # Initial communities have ASN < 65000, and there are no large communities.
        counts["communities"] += len(pairs) > 4 or any(b == 77 for _, b in pairs)
        counts["modification"] += sum(not 10000 <= a <= 20000 for a, _ in pairs) >= 2
        score = sum(i * min(a % 100, 100 - a % 100) for i, a in enumerate(path, 1))
        counts["functions, loops"] += score + 10 * sum(a > 1000 for a, _ in pairs) > 100

    return counts, observe


def run(args, impl, config, tests, expected, *, workload):
    with Lab.for_run(args) as lab:
        n = lab.node("dut")
        start = time.monotonic()
        n.start(impl, config)
        print(f"{workload}, {impl}: {args.routes} routes", flush=True)
        m = Meter(lab, n)
        # Hardware counters were attached after startup. Omit them for this phase.
        m.t, m.cpu, m.events = start, 0, []
        lab.wait(lambda: n.show("show status").count("Daemon is up"), 100, "the configuration")
        m.report("configuration (time only)")
        n.cli("enable s")
        lab.wait(lambda: count(n, table="t1") == args.routes, 100, "routes")
        for name, condition in tests.items():
            if args.names and name not in args.names:
                continue
            cmd = f"show route count table t1 where {condition}"

            def verify():
                for reply in replies:
                    passed = counts(reply, ["t1"], filtered=True, population=args.routes)["t1"]
                    if expected[name] is None:
                        expected[name] = passed
                    check(passed == expected[name], f"{name}: {passed} routes instead of {expected[name]}")

            replies = [None] * args.rounds
            m.restart()
            for i in range(args.rounds):
                replies[i] = n.cli(cmd)
            m.report(name, verify=verify)
        if "filter of a pipe" not in expected or args.names and "filter of a pipe" not in args.names:
            return
        m.restart()
        for _ in range(args.rounds):
            n.cli("enable p")
            lab.wait(m.is_idle, 100, "the end of the export")
            count(n, table="t2", population=expected["filter of a pipe"])
            n.cli("disable p")
            lab.wait(lambda: count(n, table="t2") == 0, 100, "removal of routes")
        m.report("filter of a pipe")


def filter_plan(args, names):
    selected = [name for name in names if not args.names or name in args.names]
    return plan("configuration (time only)", *selected)


def main():
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=positive, default=50_000)
    p.add_argument("--rounds", type=positive, default=5)
    names = [*TESTS, "filter of a pipe"]
    args = parse_loads(p, names)
    enter_namespace()
    config, expected = configuration(networks(args.routes), random.Random(1))
    compare(args, lambda impl: run(args, impl, config, TESTS, expected, workload="filters"),
            filter_plan(args, names))


if __name__ == "__main__":
    main()
