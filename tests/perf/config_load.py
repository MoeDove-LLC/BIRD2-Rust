#!/usr/bin/env python3
"""Load tests of large configuration files: start, check and reconfiguration.

    config_load.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                   [--routes 100000] [--prefixes 100000] [--protocols 1000] [load...]
"""

import random

from bgp_table import attributes, networks
from kernel_table import gateways, prepare
from phases import check, drain, parse_arguments, run_loads, start_measured

HEAD = "router id 192.0.2.1; protocol device { scan time 3600; }\n"


def phases(node, impl, config, changed):
    """`config` and `changed` are the original and a slightly changed configuration."""
    meter = start_measured(node, impl, config)
    meter.wait_idle()
    meter.report("start")

    def command(cmd, what):
        meter.restart()
        reply = drain(node, cmd)[1]
        # Configuration OK, Reconfigured, Reconfiguration in progress
        check(reply[:4] in ("0020", "0003", "0004"), f"{cmd}: {reply}")
        meter.wait_idle()
        meter.report(what)

    log = f'log "{node.path("bird.log")}" {{ warning, error, fatal, bug }};\n'
    command("configure check", "configure check")
    command("configure", "configure without changes")
    node.write("bird.conf", log + changed)
    command("configure", "configure with a small change")
    command("configure undo", "configure undo")
    node.write("bird.conf", log + HEAD)
    command("configure", "everything is removed")
    return [meter]


def static_routes(args, node, impl):
    """One protocol with many routes"""
    prepare(node)
    routes = [f"  route {n} via {g};" for n, g in zip(networks(args.routes), gateways(args.routes))]
    config = lambda routes: HEAD + "\n".join(["protocol static {", "  ipv4;", *routes, "}\n"])
    return phases(node, impl, config(routes), config(routes[:-10] + ["  route 192.0.2.0/24 blackhole;"]))


def static_attributes(args, node, impl):
    """Routes with attributes, as made by generators of configurations"""
    rnd = random.Random(3)
    nets = networks(args.routes // 2)
    routes = [f"  route {n} blackhole {attributes(rnd)};" for n in nets]
    config = lambda routes: HEAD + "\n".join(["protocol static {", "  ipv4;", *routes, "}\n"])
    return phases(node, impl, config(routes), config(routes[:-10]))


def prefix_sets(args, node, impl):
    """Large sets used by filters of a route server"""
    rnd = random.Random(4)
    nets = networks(args.prefixes)
    rnd.shuffle(nets)
    size = len(nets) // 10
    definitions = []
    for i in range(10):
        part = [n + rnd.choice(["", "", "+", "{%s,24}" % n.split("/")[1]]) for n in nets[i * size : (i + 1) * size]]
        numbers = [str(rnd.randrange(1, 400_000)) for _ in range(size // 4)]
        definitions += [f"define NETS_{i} = [", ",\n".join(f"  {n}" for n in part), "];"]
        definitions += [f"define AS_{i} = [ {', '.join(numbers)} ];"]
        definitions += [f"filter client_{i} {{ if net !~ NETS_{i} then reject; if bgp_path.last !~ AS_{i} then reject; accept; }}"]
    sets = "\n".join(definitions)
    config = HEAD + sets + "\n" + "".join(
        f"ipv4 table t{i}; protocol pipe p{i} {{ table master4; peer table t{i}; export filter client_{i}; }}\n" for i in range(10)
    )
    return phases(node, impl, config, config.replace(nets[0], nets[-1], 1))


def filter_code(args, node, impl):
    """Code of filters, as written by generators for each neighbor"""
    rnd = random.Random(5)
    number = lambda: rnd.randrange(1, 60_000)
    conditions = [
        lambda: f"bgp_path.len > {number()}", lambda: f"bgp_path ~ [= * {number()} * =]",
        lambda: f"({number()}, 1) ~ bgp_community", lambda: f"bgp_large_community ~ [({number()}, *, *)]",
        lambda: f"bgp_med < {number()} && net.len = {rnd.randrange(33)}",
    ]
    commands = [
        lambda: f"bgp_community.add(({number()}, {number()}));", lambda: "bgp_path.prepend(65001);",
        lambda: f"bgp_large_community.add((65001, {number()}, 1));", lambda: f"bgp_med = bgp_med + {number()};",
        lambda: f"if {rnd.choice(conditions)()} then reject;",
    ]
    some = lambda: " ".join(rnd.choice(commands)() for _ in range(rnd.randrange(1, 4)))
    block = lambda: f"  if {rnd.choice(conditions)()} then {{ {some()} }} else {{ {some()} }}"
    code = lambda i: f"filter neighbor_{i} {{\n  int limit = {number()};\n" + "\n".join(block() for _ in range(12)) + "\n  accept;\n}"
    filters = "\n".join(code(i) for i in range(args.prefixes // 50))
    use = "\nprotocol static { ipv4 { import filter neighbor_%d; }; route 192.0.2.0/24 blackhole; }\n"
    return phases(node, impl, HEAD + filters + use % 1, HEAD + filters + use % 2)


def protocols(args, node, impl):
    """A route server with a table, a pipe and a session for each client"""
    count = args.protocols // 2
    config = HEAD + "\n".join(
        [
            "define MY_AS = 65000;",
            "function basic_checks() -> bool { if net.len > 24 || net.len < 8 then return false;"
            " if bgp_path.len > 64 then return false; return true; }",
            "template bgp route_client { local 10.0.0.1 as MY_AS; passive; rs client; hold time 90; }",
        ]
    )
    client = """
ipv4 table t%(i)d;
filter in%(i)d {
  if ! basic_checks() then reject;
  if bgp_path.first != %(asn)d then reject;
  bgp_large_community.add((MY_AS, 1, %(asn)d));
  accept;
}
protocol pipe pipe%(i)d {
  table master4; peer table t%(i)d;
  import where bgp_community !~ [(0, %(asn)d)];
  export where bgp_large_community !~ [(MY_AS, 0, %(asn)d)];
}
protocol bgp client%(i)d from route_client {
  description "Client number %(i)d";
  neighbor 10.0.%(a)d.%(b)d as %(asn)d;
  ipv4 { table t%(i)d; import filter in%(i)d; export all; import limit %(limit)d action restart; };
}
"""
    prepare(node)
    clients = "".join(client % {"i": i, "asn": 1000 + i, "a": 1 + i // 200, "b": 2 + i % 200, "limit": 1000 + i} for i in range(count))
    return phases(node, impl, config + clients, config + clients.replace("Client number 7\"", "Changed\"").replace("limit 1009 ", "limit 2000 "))


LOADS = (static_routes, static_attributes, prefix_sets, filter_code, protocols)

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, routes=100_000, prefixes=100_000, protocols=1000), LOADS)
