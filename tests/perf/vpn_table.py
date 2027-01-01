#!/usr/bin/env python3
"""Load tests of protocols which convert routes: l3vpn, evpn, aggregator, pipe, and of
protocol bridge, which passes ethernet addresses to the kernel.

    vpn_table.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--routes 200000] [--instances 200] [--repeat 1] [load...]

Static routes go through the measured protocols inside of one daemon. The loads `many_*`
have many instances with a few routes each, as routers of providers do. Only the
`pipe` load checks the route keys in each listing.
"""

import random

from benchmark import count
from bgp_table import networks
from phases import check, parse_arguments, plan, run_loads, start_measured

HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def static(name, channel, routes, options="disabled;"):
    return "\n".join([f"protocol static {name} {{ {options} {channel}", *routes, "}\n"])


def phases(args, node, impl, config, restarted, tables, expected, names=("s1",), quiet=0.7, results=None, keys=None):
    """Load, changes and removal of routes, which come from the static protocols `names`.
    The protocol `changes` has better routes for a part of networks."""
    results = results or (lambda: count(node, table=tables[-1]))
    meter = start_measured(node, impl, HEAD + config)
    meter.wait_idle(1.5)
    others = results()  # Routes for multicast of EVPN

    def has(n):
        found = results() - others
        check(found == n, f"{found} routes instead of {n}")

    meter.report("configuration only")
    for p in names:
        meter.commands(f"routes of {p}", f"enable {p}", quiet=quiet)
        has(expected)
    meter.commands("changes of a part", "enable changes", quiet=quiet)
    meter.commands("changes are taken back", "disable changes", quiet=quiet)
    has(expected)
    meter.commands("reload of s1", "reload s1", quiet=quiet)
    has(expected)
    meter.commands("restart of the protocol", f"restart {restarted}", quiet=quiet)
    has(expected)
    # Protocols enabled by a command would be disabled again.
    for p in names:
        config = config.replace(f"protocol static {p} {{ disabled;", f"protocol static {p} {{")
    node.write("bird.conf", HEAD + config)
    meter.commands("configure", "configure", quiet=quiet)
    has(expected)
    for suffix in ("", " all"):
        meter.commands("show route" + suffix, *(f"show route table {t}{suffix}" for t in tables), quiet=0.7, networks=keys)
    meter.commands("show protocols all", *["show protocols all"] * 5, quiet=0.7)
    meter.commands("removal", *[f"disable {p}" for p in names], quiet=quiet)
    has(0)
    return [meter]


def ip_routes(nets, part=20):
    """Those of `s1`, and changes"""
    some = sorted(random.Random(2).sample(nets, max(1, len(nets) // part)))
    return [f"route {n} blackhole;" for n in nets], [f"route {n} prohibit;" for n in some]


L3VPN_TABLES = "vpn4 table v; mpls domain d; mpls table m;\n"


def l3vpn_protocol(name, table, rd, imports, exports):
    return (
        f"protocol l3vpn {name} {{ ipv4 {{ table {table}; }}; vpn4 {{ table v; }}; mpls {{ label policy aggregate; }};"
        f" rd 65000:{rd}; import target {imports}; export target {exports}; }}\n"
    )


def l3vpn(args, node, impl):
    """From one VRF to another one"""
    routes, changes = ip_routes(networks(args.routes))
    config = (
        "ipv4 table t1; ipv4 table t2;"
        + L3VPN_TABLES
        + l3vpn_protocol("vpn1", "t1", 1, "[]", "(rt, 65000, 1)")
        + l3vpn_protocol("vpn2", "t2", 2, "(rt, 65000, 1)", "[]")
        + static("s1", "ipv4 { table t1; };", routes)
        + static("changes", "ipv4 { table t1; preference 250; };", changes)
    )
    return phases(args, node, impl, config, "vpn2", ["t1", "v", "t2"], len(routes))


def many_l3vpn(args, node, impl):
    """Many VRFs, whose routes are imported by the next three ones"""
    n = args.instances
    nets = networks(args.routes // 10)
    targets = lambda i: ", ".join(f"(rt, 65000, {(i + k) % n})" for k in range(3))
    config = L3VPN_TABLES
    for i in range(n):
        config += f"ipv4 table t{i};\n" + l3vpn_protocol(f"vrf{i}", f"t{i}", i, f"[{targets(i + 1)}]", f"(rt, 65000, {i})")
        config += static(f"s{i}", f"ipv4 {{ table t{i}; }};", [f"route {x} blackhole;" for x in nets[i::n]], "")
    config += static("single", f"ipv4 {{ table t{n - 1}; }};", ["route 192.0.2.0/24 blackhole;"])
    return many(args, node, impl, config, f"vrf{n - 1}")


def many(args, node, impl, config, restarted):
    meter = start_measured(node, impl, HEAD + config)
    meter.wait_idle(1.5)
    meter.report("start")
    meter.commands("a route comes and goes, 20 times", *["enable single", "disable single"] * 20, quiet=0.7)
    meter.commands("configure", "configure", quiet=0.7)
    meter.commands("restart of a protocol, 5 times", *[f"restart {restarted}"] * 5, quiet=0.7)
    meter.commands("show protocols all", *["show protocols all"] * 5, quiet=0.7)
    meter.commands("configure undo", "configure undo", quiet=0.7)
    return [meter]


def make_bridges(node, count):
    """Bridges `br1`, `br2` and so on, each with a VXLAN device"""
    commands = [
        f"""link add br{i} type bridge
link add vx{i} type vxlan id {i} local 192.0.2.1 dstport 4789 nolearning
link set vx{i} master br{i}
link set br{i} up
link set vx{i} up
"""
        for i in range(1, count + 1)
    ]
    node.ip("-batch", node.write("links", "".join(commands)))


def evpn_protocol(i, rd, target=1):
    return (
        f"protocol evpn e{i} {{ eth {{ table t{i}; }}; evpn {{ table v; }}; rd 65000:{rd}; route target (rt, 65000, {target});"
        f' encapsulation vxlan {{ tunnel device "vx{i}"; }}; }}\n'
    )


def macs(count):
    numbers = random.Random(1).sample(range(1 << 32), count)
    return [f"02:00:{m >> 24:02x}:{m >> 16 & 255:02x}:{m >> 8 & 255:02x}:{m & 255:02x}" for m in numbers]


def evpn(args, node, impl):
    """From one bridge to another one"""
    make_bridges(node, 2)
    list = macs(args.routes)
    config = (
        "eth table t1; eth table t2; evpn table v;\n"
        + evpn_protocol(1, 1)
        + evpn_protocol(2, 2)
        + static("s1", "eth { table t1; };", [f'route eth {m} via "br1";' for m in list])
        + static("changes", "eth { table t1; preference 250; };", [f'route eth {m} via "br2";' for m in list[::20]])
    )
    return phases(args, node, impl, config, "e2", ["t1", "v", "t2"], len(list))


def many_evpn(args, node, impl):
    """Many bridges with the same addresses"""
    n = args.instances
    list = macs(args.routes // 10 // n)
    make_bridges(node, n)
    config = "evpn table v;\n"
    for i in range(n):
        config += f"eth table t{i + 1};\n" + evpn_protocol(i + 1, i, i // 2)
        config += static(f"s{i}", f"eth {{ table t{i + 1}; }};", [f'route eth {m} via "br{i + 1}";' for m in list], "")
    config += static("single", "eth { table t1; };", ['route eth 02:03:00:00:00:01 via "br1";'])
    return many(args, node, impl, config, "e1")


def aggregator(args, node, impl):
    """Several routes for each network, whose number of the MED decides"""
    protocol = (
        "ipv4 table t1; ipv4 table t2; protocol aggregator a { table t1; peer table t2; export all;"
        " aggregate on net; merge by { for route r in routes do"
        " { if ! defined(bgp_med) || r.bgp_med < bgp_med then bgp_med = r.bgp_med; } accept; }; }\n"
    )
    routes, changes = ip_routes(networks(args.routes))
    imported = lambda med: f"ipv4 {{ table t1; import filter {{ bgp_med = {med}; accept; }}; }};"
    config = protocol + "".join(static(f"s{i}", imported(10 - i), routes) for i in (1, 2, 3))
    config += static("changes", imported(1), changes)
    return phases(args, node, impl, config, "a", ["t1", "t2"], len(routes), ("s1", "s2", "s3"))


def pipe(args, node, impl):
    """A pipe with a filter which changes routes, and one without"""
    nets = networks(args.routes)
    routes, changes = ip_routes(nets)
    config = (
        "ipv4 table t1; ipv4 table t2; ipv4 table t3;"
        " protocol pipe p1 { table t1; peer table t2; import none; export all; }\n"
        " protocol pipe p2 { table t2; peer table t3; import none; export filter { bgp_local_pref = 100 + net.len; accept; }; }\n"
        + static("s1", "ipv4 { table t1; };", routes)
        + static("changes", "ipv4 { table t1; preference 250; };", changes)
    )
    return phases(args, node, impl, config, "p2", ["t1", "t2", "t3"], len(routes), keys=nets)


def many_pipes(args, node, impl):
    """A table whose routes go to many others"""
    n = args.instances
    routes, _ = ip_routes(networks(args.routes // 100))
    config = "ipv4 table c;\n" + "".join(
        f"ipv4 table t{i}; protocol pipe p{i} {{ table t{i}; peer table c; import all; export where source = RTS_STATIC; }}\n" for i in range(n)
    )
    config += static("s0", "ipv4 { table c; };", routes, "")
    config += static("single", "ipv4 { table c; };", ["route 192.0.2.0/24 blackhole;"])
    return many(args, node, impl, config, "p0")


def bridge(args, node, impl):
    """Addresses behind a few routers, installed to a bridge and its VXLAN device. The kernel
    needs much time for its lists, so there are fewer of them."""
    make_bridges(node, 1)
    protocol = 'eth table t2; protocol bridge b { scan time 3600 s; eth { table t2; import all; export all; }; bridge device "br1"; }\n'
    route = lambda i, to: f'route eth 02:00:00:{i >> 16:02x}:{i >> 8 & 255:02x}:{i & 255:02x} via 192.0.2.{2 + to % 7} dev "vx1" mpls 1;'
    n = args.routes // 4
    config = (
        protocol
        + static("s1", "eth { table t2; };", [route(i, i) for i in range(n)])
        + static("changes", "eth { table t2; preference 250; };", [route(i, i + 1) for i in range(0, n, 20)])
    )
    installed = lambda: sum(" dst 192.0.2." in x for x in node.run("/sbin/bridge", "fdb", "show", "dev", "vx1").splitlines())
    # Scans caused by lost notifications come some time later.
    return phases(args, node, impl, config, "b", ["t2"], n, quiet=3, results=installed)


TABLE = plan(
    "configuration only", "routes of s1", "changes of a part", "changes are taken back", "reload of s1",
    "restart of the protocol", "configure", "show route", "show route all", "show protocols all", "removal",
)
MANY = plan("start", "a route comes and goes, 20 times", "configure", "restart of a protocol, 5 times",
            "show protocols all", "configure undo")
LOADS = {
    l3vpn: TABLE, evpn: TABLE, aggregator: TABLE + plan("routes of s2", "routes of s3"), pipe: TABLE, bridge: TABLE,
    many_l3vpn: MANY, many_evpn: MANY, many_pipes: MANY,
}

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, routes=200_000, instances=200), LOADS)
