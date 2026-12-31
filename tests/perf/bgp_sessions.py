#!/usr/bin/env python3
"""Time and memory needed by a route server with many clients.

    bgp_sessions.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                    [--sessions 300] [--routes 5000] [--repeat 1]

All clients are in one process of the original implementation, which takes all routes
and announces one network of each client.
"""

import random
import time

from bgp_table import Meter, compare, networks, static_routes
from benchmark import Lab, common_arguments, enter_namespace, positive
from netlab import check


def client(i):
    return f"10.0.{1 + i // 250}.{1 + i % 250}"


def server_config(sessions, nets):
    return "\n".join(
        [
            "router id 10.0.0.1; protocol device {}",
            "protocol static own { disabled; ipv4;",
            *static_routes(random.Random(1), nets),
            "}",
            "template bgp session { local 10.0.0.1 as 65000; rs client; passive; ipv4 { import all; export all; }; }",
            *(f"protocol bgp c{i} from session {{ neighbor {client(i)} as {i + 1}; }}" for i in range(sessions)),
        ]
    )


def clients_config(sessions):
    one = """ipv4 table t{i};
protocol static s{i} {{ ipv4 {{ table t{i}; }}; route 101.{high}.{low}.0/24 blackhole; }}
protocol bgp b{i} {{ local {address} as {asn}; neighbor 10.0.0.1 as 65000; strict bind;
  connect delay time 1; connect retry time 3; ipv4 {{ table t{i}; import none; export where source = RTS_STATIC; }}; }}"""
    texts = (one.format(i=i, high=i >> 8, low=i & 255, address=client(i), asn=i + 1) for i in range(sessions))
    return "router id 10.0.1.0; protocol device {}\n" + "\n".join(texts)


def run(args, impl, nets):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    try:
        server, clients = lab.node("server"), lab.node("clients")
        lab.link(server, clients, ("10.0.0.1/16", "10.0.1.0/16"))
        for i in range(args.sessions):
            clients.ip("addr", "add", f"{client(i)}/16", "dev", "to-server")
        server.start(impl, server_config(args.sessions, nets))
        m = Meter(lab, server)
        clients.start("ref", clients_config(args.sessions))
        up = lambda: clients.show("show protocols").count("Established")
        lab.wait(lambda: up() == args.sessions, 120, "sessions")
        lab.wait(m.is_idle, 60, "routes of clients")
        print(f"{impl}: {len(nets)} routes, {args.sessions} sessions", flush=True)
        m.report("all sessions established")

        def step(what, command):
            server.cli(command)
            time.sleep(1)
            lab.wait(m.is_idle, 600, what)
            m.report(what)

        step("routes sent to all", "enable own")
        step("routes sent again", "reload out all")
        step("routes withdrawn", "disable own")
        check(up() == args.sessions, "some sessions were lost")
        m.counters.close()
    finally:
        lab.close()


def main():
    p = common_arguments(__doc__)
    p.add_argument("--sessions", type=positive, default=300)
    p.add_argument("--routes", type=positive, default=5_000)
    args = p.parse_args()
    enter_namespace()
    nets = networks(args.routes)
    compare(args, lambda impl: run(args, impl, nets))


if __name__ == "__main__":
    main()
