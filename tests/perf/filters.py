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

from bgp_table import Meter, compare, networks, static_routes
from benchmark import Lab, common_arguments, count, enter_namespace, parse_loads, positive
from netlab import check

# Conditions; none of them holds for all routes or for no one.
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

# Numbers of routes for which they hold
PASSED = {}


def wrapped(items):
    """Sets are not on one line."""
    return "[\n  " + ",\n  ".join(items) + "\n]"


def definitions(nets, rnd):
    def prefixes(n):
        for x in sorted(rnd.sample(nets, n)):
            length = int(x.split("/")[1])
            yield rnd.choice([x, x, f"{x}{{{length},24}}", f"{x}+"])

    numbers = lambda n: map(str, sorted(rnd.sample(range(70000, 400000), n)))
    return f"""
define MARTIANS = [ 0.0.0.0/8+, 10.0.0.0/8+, 100.64.0.0/10+, 127.0.0.0/8+, 169.254.0.0/16+, 172.16.0.0/12+,
  192.0.2.0/24+, 192.168.0.0/16+, 198.18.0.0/15+, 198.51.100.0/24+, 203.0.113.0/24+, 224.0.0.0/3+, 0.0.0.0/0{{25,32}} ];
define CUSTOMERS = {wrapped(prefixes(len(nets) // 10))};
define PEERS = {wrapped(prefixes(len(nets) // 5))};
define CUSTOMER_AS = {wrapped(numbers(3000))};
define PEER_AS = {wrapped(numbers(30000))};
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


def run(args, impl, config, tests, has_pipe=True):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    try:
        n = lab.node("dut")
        start = time.monotonic()
        n.start(impl, config)
        print(f"filters, {impl}: {args.routes} routes", flush=True)
        m = Meter(lab, n)
        # Everything since the start of the daemon
        m.t, m.cpu, m.events = start, 0, dict.fromkeys(m.events, 0)
        lab.wait(lambda: n.show("show status").count("Daemon is up"), 100, "the configuration")
        m.report("configuration (time only)")
        n.cli("enable s")
        lab.wait(lambda: count(n, table="t1") == args.routes, 100, "routes")
        for name, condition in tests.items():
            if args.names and name not in args.names:
                continue
            m.restart()
            passed = {count(n, f"where {condition}", table="t1") for _ in range(args.rounds)}
            m.report(name)
            # Both programs have to give the same result.
            check(passed == PASSED.setdefault(name, passed), f"{name}: {passed} routes instead of {PASSED[name]}")
            is_useful = len(passed) == 1 and (name == "true" or 0 < min(passed) < args.routes)
            check(is_useful or not has_pipe, f"{name}: {passed} routes")
        if not has_pipe or args.names and "filter of a pipe" not in args.names:
            return
        for _ in range(args.rounds):
            n.cli("enable p")
            lab.wait(m.is_idle, 100, "the end of the export")
            passed = count(n, table="t2")
            check(args.routes / 2 < passed < args.routes, f"{passed} exported routes")
            n.cli("disable p")
            lab.wait(lambda: count(n, table="t2") == 0, 100, "removal of routes")
        m.report("filter of a pipe")
        check(n.proc.poll() is None, "the daemon has died")
        m.counters.close()
    finally:
        lab.close()


def main():
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=positive, default=50_000)
    p.add_argument("--rounds", type=positive, default=5)
    args = parse_loads(p, [*TESTS, "filter of a pipe"])
    enter_namespace()
    rnd, nets = random.Random(1), networks(args.routes)
    config = "\n".join(
        [
            "router id 192.0.2.1; protocol device {} ipv4 table t1; ipv4 table t2;",
            definitions(nets, rnd),
            "protocol pipe p { disabled; table t1; peer table t2; import none; export filter whole; }",
            "protocol static s { disabled; ipv4 { table t1; };",
            *static_routes(rnd, nets),
            "}\n",
        ]
    )
    compare(args, lambda impl: run(args, impl, config, TESTS))


if __name__ == "__main__":
    main()
