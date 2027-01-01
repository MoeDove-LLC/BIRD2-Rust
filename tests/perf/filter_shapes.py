#!/usr/bin/env python3
"""Filters and attributes of unusual shapes: long lists and paths, large sets, deep calls.

    filter_shapes.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                     [--routes 5000] [--rounds 5] [--size 1] [--repeat 1] [names...]

It works as `filters.py`, which measures the usual ones. Lengths of lists and paths and
sizes of sets are multiplied by `--size`, so two runs show what grows faster than them.
"""

import random

from bgp_table import compare, networks
from filters import filter_plan, run, wrapped
from benchmark import common_arguments, enter_namespace, parse_loads, positive, scale

TESTS = {
    "true": "true",
    "list and large set": "bgp_community ~ PAIRS",
    "list and range": "bgp_community ~ [(1000, 5..70)]",
    "filtered list": "bgp_community.filter(PAIRS).len > 2",
    "deleted from list": "bgp_community.delete(PAIRS).len < COUNT - 2",
    "list without a list": "bgp_community.delete(bgp_community.filter([(*, 0..30000)])).len > COUNT / 2",
    "additions to list": "added(bgp_community) > COUNT + 20",
    "minimum of list": "bgp_community.min.asn > 300",
    "large communities": "bgp_large_community ~ LARGE",
    "extended communities": "bgp_ext_community.filter(EXTENDED).len > 2",
    "long path, set": "bgp_path ~ NUMBERS",
    "long path, masks": "bgp_path ~ [= * 100000 * =] || bgp_path ~ [= * [80000..90000, 100000..120000, 300000] ? ? 70000..90000 * =]",
    "long path, many items": "bgp_path ~ [= * 1..100000 * 100000..200000 * 1..100000 * 200000..400000 ? ? * 1..90000 * =]",
    "long path, repeated": "bgp_path ~ [= * 70000..200000 + 200001..400000 + 70000..100000 * =]",
    "long path, deletion": "bgp_path.delete(NUMBERS).len < COUNT - 1",
    "long path, cycle": "sum(bgp_path) > 1000 * COUNT",
    "prefix set": "net ~ NETS",
    "deep recursion": "depth(200) + net.len > 220",
    "many calls": "calls(net.len) > 20",
    "chain of conditions": "chain(net.len * 20) > 200",
    "large case": "choose(bgp_path.last) > 2",
    "texts": '("net " ++ format(net) ++ " from " ++ proto) ~ "net 1*.0/24 from s"',
    "addresses": "net.ip.mask(16) ~ 0.0.0.0/2 || net.ip ~ [1.0.0.0..99.0.0.0, 120.0.0.0..130.0.0.0]",
}


def chunk_of_attributes(rnd, length):
    """Commands which set long attributes"""
    add = lambda n, item: "".join(f"{n}.add({item()});" for _ in range(length))
    path = "".join(f"bgp_path.prepend({rnd.randrange(70000, 400000)});" for _ in range(length))
    word = lambda: rnd.randrange(1, 3000)
    return (
        "{" + path + add("bgp_community", lambda: f"({word()},{word()})")
        + add("bgp_ext_community", lambda: f"(rt,{word()},{word()})")
        + add("bgp_large_community", lambda: f"({word()},{word()},{word()})") + "}"
    )


def definitions(rnd, nets, size, length):
    count = round(20000 * size)
    word = lambda: rnd.randrange(1, 3000)
    several = lambda f, n=count: wrapped(f() for _ in range(n))
    asns = lambda n: map(str, sorted(rnd.sample(range(70000, 400000), min(n, 100_000))))
    cases = sorted(rnd.sample(range(70000, 400000), round(3000 * size)))
    chosen = lambda k: ", ".join(map(str, cases[k::5]))
    chain = "\n  else ".join(f"if x < {4 * i} then return {i};" for i in range(1, 150))
    return f"""
define COUNT = {length};
define PAIRS = {several(lambda: f"({word()},{word()})")};
define LARGE = {several(lambda: f"({word()},{word()},1..{word() + 3000})")};
define EXTENDED = {several(lambda: f"(rt,{word()},{word()}..3000)")};
define NUMBERS = {wrapped(asns(round(1000 * size)))};
define NETS = {wrapped(rnd.choice([n, n + "+", n + "{16,24}"]) for n in nets)};

function added(clist l) -> int {{
  for int asn in bgp_path do l.add((asn / 10, 5));
  for pair p in l do l.add((p.data, p.asn));
  return l.len;
}}
function sum(bgppath p) -> int int total; {{
  total = 0;
  for int asn in p do if asn > 100000 then total = total + asn / 100; else total = total + 1;
  return total;
}}
function depth(int n) -> int {{
  if n = 0 then return 0;
  return 1 + depth(n - 1);
}}
function f1(int a; int b; int c) -> int {{ return a + b - c; }}
function f2(int a; int b; int c) -> int {{ return f1(a, b, c) + f1(b, c, a) - f1(c, a, b); }}
function f3(int a; int b; int c) -> int {{ return f2(a, b, c) + f2(b, c, a) - f2(c, a, b); }}
function f4(int a; int b; int c) -> int {{ return f3(a, b, c) + f3(b, c, a) - f3(c, a, b); }}
function calls(int n) -> int {{ return f4(n, 1, 2) + f4(1, 2, 3); }}
function chain(int x) -> int {{ {chain}
  return 0;
}}
function choose(int x) -> int {{
  case x {{
    {"".join(f"{chosen(k)}: return {k};" for k in range(5))}
    else: return x / 100000;
  }}
}}
"""


def main():
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=positive, default=5_000)
    p.add_argument("--rounds", type=positive, default=5)
    p.add_argument("--size", type=scale, default=1)
    args = parse_loads(p, TESTS)
    enter_namespace()
    rnd, nets, length = random.Random(1), networks(args.routes), round(100 * args.size)
    routes = "".join(
        f"function a{i}() {chunk_of_attributes(rnd, length)}\n" for i in range(50)
    ) + "protocol static s { disabled; ipv4 { table t1; };\n" + "".join(
        f"route {n} blackhole {{ a{rnd.randrange(50)}(); }};\n" for n in nets
    )
    some = rnd.sample(networks(round(50_000 * args.size)), round(40_000 * args.size))
    config = (
        "router id 192.0.2.1; protocol device {} ipv4 table t1; ipv4 table t2;"
        + definitions(rnd, some, args.size, length) + routes + "}\n"
    )
    # Other expressions must agree across rounds and implementations of this input.
    expected = dict.fromkeys(TESTS) | {
        "true": len(nets),
        "chain of conditions": 0,  # The largest return value is 149.
        "many calls": len(nets),  # 35 - 5 * net.len wraps as an unsigned int.
        "deep recursion": sum(int(n.split("/")[1]) > 20 for n in nets),
    }
    compare(args, lambda impl: run(args, impl, config, TESTS, expected, workload="filter_shapes"),
            filter_plan(args, TESTS))


if __name__ == "__main__":
    main()
