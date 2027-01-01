#!/usr/bin/env python3
"""Loads which are not usual, but where a wrong choice of a data structure shows: many
tables, protocols and routes with the same key, long lists, unusual orders.

    unusual.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
               [--size N] [load...]

The size is a multiple of the usual one in percents, so that growth of times can be seen.
"""

import ipaddress
import os
import random

from benchmark import count
from bgp_table import attributes, networks
from kernel_table import batch, prepare, in_kernel
from phases import check, parse_arguments, plan, run_loads, start_measured

HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def scaled(args, n):
    return max(1, n * args.size // 100)


def kernel_tables(args, node, impl):
    """Many VRFs: a kernel table, a table and a protocol for each, with few routes"""
    tables, routes = scaled(args, 300), 100
    prepare(node)
    nets = networks(routes)
    config = HEAD + "".join(
        f"ipv4 table t{i}; protocol kernel k{i} {{ learn; scan time 3600; kernel table {1000 + i}; ipv4 {{ table t{i}; import all; export all; }}; }}\n"
        f"protocol static s{i} {{ ipv4 {{ table t{i}; }}; route 192.0.2.0/24 via 10.0.0.9; }}\n"
        for i in range(tables)
    )
    foreign = [f"{n} via 10.0.0.{2 + i % 9} proto static table {1000 + i}" for i in range(tables) for n in nets]
    meter = start_measured(node, impl, config)
    meter.wait_idle(1.5)
    meter.report("start")
    batch(node, "add", foreign)
    meter.wait_idle(1.5)
    check(count(node, table="t0") == routes + 1, "not learned")
    meter.report("routes of others are learned")
    batch(node, "del", foreign)
    meter.wait_idle(1.5)
    check(count(node, table="t0") == 1, "not forgotten")
    meter.report("they are deleted")
    meter.commands("configure", "configure")
    meter.commands("show protocols all", *["show protocols all"] * 5)
    keys = {"master4": set(), "master6": set()}
    keys.update({f"t{i}": "192.0.2.0/24" for i in range(tables)})
    meter.commands("show route table all", *["show route table all"] * 20, networks=keys, hops=1)
    return [meter]


def installed(args, node, impl, family, routes, options=""):
    prepare(node)
    node.ip("addr", "add", "fd00::1/64", "dev", "eth0")
    config = HEAD + (
        f"protocol kernel k {{ scan time 3600; {options} {family} {{ import none; export all; }}; }}\n"
        f"protocol static routes {{ disabled; {family};\n" + "\n".join(routes) + "}\n"
    )
    meter = start_measured(node, impl, config)
    meter.wait_idle(1.5)
    show = ["-6"] if family == "ipv6" else []
    wanted = lambda: len(node.ip(*show, "-o", "route", "show", "proto", "bird").splitlines())
    meter.commands("routes are installed", "enable routes")
    check(wanted() == len(routes), f"some routes were not installed: {wanted()} of {len(routes)}")
    # A scan is caused by the end of a feed.
    meter.commands("refeed and a scan", "reload out k")
    meter.commands("routes are removed", "disable routes")
    check(wanted() == 0, "some routes were not removed")
    return [meter]


def kernel_ipv6(args, node, impl):
    """IPv6 routes"""
    nets = networks(scaled(args, 50_000), True)
    return installed(args, node, impl, "ipv6", [f"route {n} via fd00::{2 + i // 3 % 9};" for i, n in enumerate(nets)])


def kernel_multipath(args, node, impl):
    """Routes with 16 next hops"""
    nets = networks(scaled(args, 30_000))
    hops = lambda i: "".join(f" via 10.0.0.{2 + (i // 2 + j) % 200} weight {1 + (i + j) % 5}" for j in range(16))
    return installed(args, node, impl, "ipv4", [f"route {n}{hops(i)};" for i, n in enumerate(nets)])


def kernel_metrics(args, node, impl):
    """Every route has other attributes"""
    nets = networks(scaled(args, 50_000))
    attrs = lambda i: f"{{ krt_metric = {1 + i}; krt_mtu = {1000 + i % 400}; krt_realm = {1 + i % 200}; krt_prefsrc = 10.0.0.1; }}"
    return installed(args, node, impl, "ipv4", [f"route {n} via 10.0.0.{2 + i % 200} {attrs(i)};" for i, n in enumerate(nets)], "metric 0;")


def many_tables(args, node, impl):
    """Tables with a pipe to each of them, and routes with a recursive next hop there"""
    tables, routes = scaled(args, 400), 1200
    nets = networks(routes)
    config = HEAD + "protocol static { ipv4;\n" + "".join(f"route {n} blackhole;\n" for n in nets) + "}\n"
    config += "".join(
        f"ipv4 table t{i}; protocol pipe p{i} {{ table master4; peer table t{i}; export all; import none; }}\n"
        f"protocol static s{i} {{ ipv4 {{ table t{i}; }}; igp table t{i}; route 192.0.2.0/24 recursive {nets[i % routes].split('/')[0]}; }}\n"
        for i in range(tables)
    )
    meter = start_measured(node, impl, config)
    meter.wait_idle(1.5)
    meter.report("start")
    check(count(node, table="t1") == routes + 1, "routes are missing")
    ip = nets[5].split("/")[0]
    best = next(net for net in reversed(nets) if net.startswith(ip + "/"))
    matches = {"master4": best, **{f"t{i}": best for i in range(tables)}}
    meter.commands("show route for, in all tables", *[f"show route for {ip} table all"] * 20, networks=matches)
    counts = {"master4": (routes,) * 3, "master6": (0, 0, 0)}
    keys = len(set(nets) | {"192.0.2.0/24"})
    counts.update({f"t{i}": (routes + 1, routes + 1, keys) for i in range(tables)})
    meter.commands("show route count table all", *["show route count table all"] * 5, tables=counts)
    meter.commands("show protocols all", *["show protocols all"] * 5)
    meter.commands("configure", "configure")
    meter.commands("reload", "reload in static1", quiet=1.5)
    meter.commands("routes are removed", "disable static1", quiet=1.5)
    return [meter]


def roas(args, node, impl, records, routes, family="4"):
    config = HEAD + f"roa{family} table r{family};\n" + (
        f"protocol static records {{ disabled; roa{family};\n" + "\n".join(f"route {r};" for r in records) + "}\n"
        f"protocol static routes {{ disabled; ipv{family} {{ import filter {{ if roa_check(r{family}, net, 65000) = ROA_VALID then accept; reject; }}; }};\n"
        + "\n".join(f"route {n} blackhole;" for n in routes) + "}\n"
    )
    meter = start_measured(node, impl, config)
    meter.wait_idle(1)
    meter.commands("records are added", "enable records", quiet=1)
    meter.commands("routes are checked", "enable routes", quiet=1)
    keys = {f"{ipaddress.ip_network(net)}-{limit} AS{asn}" for net, _, limit, _, asn in map(str.split, records)}
    meter.commands("show route of the ROA table", *[f"show route table r{family}"] * 3, networks={f"r{family}": keys})
    meter.commands("records are removed", "disable records", quiet=1.5)
    return [meter]


def roa_same_prefix(args, node, impl):
    """Many records for each of a few prefixes, as for an anycast prefix"""
    many = scaled(args, 4000)
    records = [f"198.18.{p}.0/24 max 32 as {70000 + i}" for p in range(5) for i in range(many)]
    return roas(args, node, impl, records, [f"198.18.{p}.{i}/32" for p in range(5) for i in range(256)])


def roa_ipv6(args, node, impl):
    """Records and routes of IPv6"""
    nets = networks(scaled(args, 100_000), True)
    records = [f"{n} max 48 as {65000 + (i % 3 == 0)}" for i, n in enumerate(nets)]
    return roas(args, node, impl, records, nets, "6")


def static_order(args, node, impl):
    """Routes of a large protocol are configured in another order, or with other next hops"""
    prepare(node)
    nets = networks(scaled(args, 50_000))
    route = lambda n, i: f"route {n} via 10.0.0.{2 + i % 9};"
    config = lambda list: HEAD + "protocol static { ipv4;\n" + "\n".join(list) + "}\n"
    routes = [route(n, i) for i, n in enumerate(nets)]
    meter = start_measured(node, impl, config(routes))
    meter.wait_idle(1)
    meter.report("start")
    log = f'log "{node.path("bird.log")}" {{ warning, error, fatal, bug }};\n'
    rnd = random.Random(3)
    shuffled = rnd.sample(routes, len(routes))
    for what, new in {
        "reversed order": routes[::-1], "random order": shuffled, "one more at the beginning": ["route 192.0.2.0/24 blackhole;"] + shuffled,
        "other next hops": [route(n, i + 1) for i, n in enumerate(nets)], "every second one": routes[::2],
    }.items():
        node.write("bird.conf", log + config(new))
        meter.commands(what, "configure", quiet=1)
    return [meter]


def static_multipath(args, node, impl):
    """Routes with many next hops, all of which go away and come back"""
    prepare(node)
    nets = networks(scaled(args, 10_000))
    hops = lambda i: "".join(f" via 10.0.0.{2 + (i + j) % 200}" for j in range(32))
    meter = start_measured(node, impl, HEAD + "protocol static { ipv4;\n" + "\n".join(f"route {n}{hops(i)};" for i, n in enumerate(nets)) + "}\n")
    meter.wait_idle(1)
    meter.report("start")
    meter.commands("show route all", "show route all", networks=set(nets), hops=32)
    meter.commands("show static", "show static")
    meter.commands("configure", "configure")
    meter.restart()
    node.ip("link", "set", "eth0", "down")
    meter.wait_idle(1.5)
    check(count(node) == 0, "routes are still there")
    meter.report("the interface goes down")
    node.ip("link", "set", "eth0", "up")
    meter.wait_idle(1.5)
    check(count(node) == len(nets), "routes are not there")
    meter.report("it comes up")
    return [meter]


def definitions(args, node, impl):
    """Constants, functions which call others, long expressions"""
    n = scaled(args, 20_000)
    text = [HEAD]
    text += [f"define NUMBER_{i} = {i} + 1;" if i % 2 else f"define NUMBER_{i} = NUMBER_{max(0, i - 1)} + {i};" if i else "define NUMBER_0 = 1;" for i in range(n)]
    text += [f"define NAMES_{i} = [ NUMBER_{i}, NUMBER_{i + 1}, 5..9 ];" for i in range(n - 1)]
    text += [f"function f{i}(int a; int b) -> int {{ int x = a + NUMBER_{i}; if x > b then return x; return {f'f{i - 1}(b, x)' if i % 50 else 'b'}; }}" for i in range(n)]
    text += ["filter big { if f%d(1, 2) > 5 then accept; %s reject; }" % (n - 1, " ".join(f"if net.len = {i % 32} && preference = NUMBER_{i} then accept;" for i in range(n)))]
    text += ["protocol static { ipv4 { import filter big; }; route 192.0.2.0/24 blackhole; }\n"]
    return config_phases(node, impl, "\n".join(text))


def config_phases(node, impl, config):
    meter = start_measured(node, impl, config)
    meter.wait_idle(1)
    meter.report("start")
    meter.commands("configure check", "configure check", quiet=1)
    meter.commands("configure without changes", "configure", quiet=1)
    meter.commands("show symbols", *["show symbols"] * 5)
    return [meter]


def sets(args, node, impl):
    """Sets of pairs, large communities, prefixes of IPv6, a long case and masks of paths"""
    n, rnd = scaled(args, 30_000), random.Random(9)
    num = lambda: rnd.randrange(1, 65000)
    nets6 = networks(n, True)
    rnd.shuffle(nets6)
    items = {
        "PAIRS": [f"({num()}, {num()})" for _ in range(n)],
        "RANGES": [f"({num()}, {i % 100}..{i % 100 + 500})" for i in range(n)],
        "LARGE": [f"({num()}, {num()}, {rnd.choice(['*', num()])})" for _ in range(n)],
        "NETS6": [x + rnd.choice(["", "+", "{%s,64}" % x.split("/")[1]]) for x in nets6],
        "ADDRS": [f"10.{i >> 16}.{i >> 8 & 255}.{i & 255}" for i in rnd.sample(range(1 << 22), n)],
        "EXT": [f"(rt, {num()}, {num()})" for _ in range(n)],
    }
    text = HEAD + "".join(f"define {k} = [ {', '.join(v)} ];\n" for k, v in items.items())
    labels = rnd.sample(range(1, 10_000_000), n)
    text += "function g(int x) -> int { case x { " + " ".join(f"{x}: return {i};" for i, x in enumerate(labels)) + " else: return 0; } }\n"
    text += "filter u { if net ~ NETS6 then accept; if bgp_community ~ PAIRS || bgp_large_community ~ LARGE || bgp_ext_community ~ EXT || g(5) = 1 then accept; reject; }\n"
    text += "protocol static { ipv6 { import filter u; }; route 2001:db8::/32 blackhole; }\n"
    return config_phases(node, impl, text)


def bgp_protocols(args, node, impl):
    """Sessions of BGP with their own filters in a block, most of them down"""
    n = scaled(args, 2000)
    text = HEAD + "".join(
        f"protocol bgp b{i} {{ local 10.0.0.1 as 65000; neighbor 10.{1 + (i >> 16)}.{i >> 8 & 255}.{i & 255} as {1000 + i}; passive; multihop;"
        f" ipv4 {{ import filter {{ if net ~ [ 10.{i % 256}.0.0/16+ ] then accept; reject; }}; export where bgp_path.len < {i}; }}; ipv6 {{ import none; export all; }}; }}\n"
        for i in range(n)
    )
    prepare(node)
    meter = start_measured(node, impl, text)
    meter.wait_idle(1)
    meter.report("start")
    meter.commands("configure without changes", "configure", quiet=1)
    meter.commands("show protocols", *["show protocols"] * 10)
    meter.commands("show protocols all", *["show protocols all"] * 3)
    meter.commands("show protocols of one", *[f"show protocols all b{i}" for i in range(0, n, max(1, n // 500))])
    meter.commands("restart all", "restart all", quiet=1.5)
    meter.commands("disable a pattern", 'disable "b*1"', quiet=1.5)
    node.write("bird.conf", f'log "{node.path("bird.log")}" {{ warning, error, fatal, bug }};\n' + HEAD)
    meter.commands("all are removed", "configure", quiet=1.5)
    return [meter]


def table_work(args, node, impl, routes):
    """What is done with a table of routes: output, dumps, a pipe and the kernel"""
    prepare(node)
    dumps = node.path("dumps")
    os.mkdir(dumps)
    config = HEAD + (
        "ipv4 table t2; protocol pipe p { disabled; table master4; peer table t2; export all; import none; }\n"
        "protocol kernel k { disabled; scan time 3600; ipv4 { export all; }; }\n"
        "protocol static s { ipv4;\n" + "\n".join(routes) + "}\n"
    )
    meter = start_measured(node, impl, config)
    meter.wait_idle(1.5)
    meter.report("start")
    keys = {route.split()[1] for route in routes}
    meter.commands("show route", "show route", networks=keys, hops=1)
    meter.commands("show route all", "show route all", networks=keys, hops=1)
    counts = {"master4": (len(routes), len(routes), len(keys)), "master6": (0, 0, 0)}
    meter.commands("show route count", *["show route count"] * 5, tables=counts)
    meter.commands("mrt dump", f'mrt dump table "master4" to "{dumps}/dump"', quiet=1.5)
    meter.commands("pipe is enabled", "enable p", quiet=1.5)
    meter.commands("reload of the static protocol", "reload in s", quiet=1.5)
    meter.commands("routes go to the kernel", "enable k", quiet=1.5)
    check(in_kernel(node, "proto", "bird") == len(routes), "some routes were not installed")
    meter.commands("routes are removed from the kernel", "disable k", quiet=1.5)
    meter.commands("routes are removed", "disable s", quiet=2)
    return [meter]


def random_order(args, node, impl):
    """Routes come in random order, each with attributes of its own"""
    rnd = random.Random(5)
    nets = networks(scaled(args, 100_000))
    rnd.shuffle(nets)
    return table_work(args, node, impl, [f"route {n} via 10.0.0.{2 + i % 200} {attributes(rnd)};" for i, n in enumerate(nets)])


def equal_attributes(args, node, impl):
    """All routes have the same attributes"""
    nets = networks(scaled(args, 100_000))
    return table_work(args, node, impl, [f"route {n} via 10.0.0.2 {{ bgp_community.add((1, 2)); }};" for n in nets])


def nested_prefixes(args, node, impl):
    """Prefixes of all lengths, many of which contain others"""
    rnd = random.Random(6)
    nets = set()
    while len(nets) < scaled(args, 100_000):
        length = rnd.randrange(8, 33)
        nets.add((rnd.randrange(20 << 24, 24 << 24) >> (32 - length) << (32 - length), length))
    text = lambda a, n: f"{a >> 24}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}/{n}"
    return table_work(args, node, impl, [f"route {text(*n)} via 10.0.0.{2 + i // 5 % 50};" for i, n in enumerate(sorted(nets))])


KERNEL = plan("routes are installed", "refeed and a scan", "routes are removed")
ROA = plan("records are added", "routes are checked", "show route of the ROA table", "records are removed")
CONFIG = plan("start", "configure check", "configure without changes", "show symbols")
TABLE = plan(
    "start", "show route", "show route all", "show route count", "mrt dump", "pipe is enabled", "reload of the static protocol",
    "routes go to the kernel", "routes are removed from the kernel", "routes are removed",
)
LOADS = {
    kernel_tables: plan("start", "routes of others are learned", "they are deleted", "configure", "show protocols all", "show route table all"),
    kernel_ipv6: KERNEL, kernel_multipath: KERNEL, kernel_metrics: KERNEL,
    many_tables: plan("start", "show route for, in all tables", "show route count table all", "show protocols all",
                      "configure", "reload", "routes are removed"),
    roa_same_prefix: ROA, roa_ipv6: ROA,
    static_order: plan("start", "reversed order", "random order", "one more at the beginning", "other next hops", "every second one"),
    static_multipath: plan("start", "show route all", "show static", "configure", "the interface goes down", "it comes up"),
    definitions: CONFIG, sets: CONFIG,
    bgp_protocols: plan("start", "configure without changes", "show protocols", "show protocols all", "show protocols of one",
                        "restart all", "disable a pattern", "all are removed"),
    random_order: TABLE, equal_attributes: TABLE, nested_prefixes: TABLE,
}

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, size=100), LOADS)
