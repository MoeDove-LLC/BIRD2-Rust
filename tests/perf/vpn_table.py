#!/usr/bin/env python3
"""Time and memory needed by protocols which convert routes: l3vpn, evpn, aggregator, and
by protocol bridge, which passes ethernet addresses to the kernel.

    vpn_table.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--routes 200000] [names...]

Static routes go through the measured protocols inside of one daemon. Measured is the
time until the last table has got its final state, and the CPU time and memory of the
daemon.
"""

import argparse
import random
import time

from bgp_table import Meter, count, networks
from netlab import Lab, check, enter_namespace  # found by bgp_table

HEAD = "router id 192.0.2.1; protocol device {}\n"


def static(name, channel, routes):
    return "\n".join([f"protocol static {name} {{ disabled; {channel}", *routes, "}\n"])


def l3vpn(node, count):
    """From one VRF to another one. Returns the configuration and the number of static
    protocols."""
    options = "import target {}; export target {};"
    protocols = "".join(
        f"protocol l3vpn vpn{i} {{ ipv4 {{ table t{i}; }}; vpn4 {{ table v; }}; mpls {{ label policy aggregate; }};"
        f" rd 65000:{i}; {options.format(*targets)} }}\n"
        for i, targets in ((1, ("[]", "(rt, 65000, 1)")), (2, ("(rt, 65000, 1)", "[]")))
    )
    tables = "ipv4 table t1; ipv4 table t2; vpn4 table v; mpls domain d; mpls table m;\n"
    return tables + protocols + static("s1", "ipv4 { table t1; };", [f"route {n} blackhole;" for n in networks(count)]), 1


def evpn(node, count):
    """From one bridge to another one."""
    for i in (1, 2):
        node.ip("link", "add", f"br{i}", "type", "bridge")
        node.ip("link", "add", f"vx{i}", "type", "vxlan", "id", i, "local", f"192.0.2.{i}", "dstport", 4788 + i, "nolearning")
        node.ip("link", "set", f"vx{i}", "master", f"br{i}")
        node.ip("link", "set", f"br{i}", "up")
        node.ip("link", "set", f"vx{i}", "up")
    protocols = "".join(
        f"protocol evpn e{i} {{ eth {{ table t{i}; }}; evpn {{ table v; }}; rd 65000:{i}; route target (rt, 65000, 1);"
        f' encapsulation vxlan {{ tunnel device "vx{i}"; }}; }}\n'
        for i in (1, 2)
    )
    macs = random.Random(1).sample(range(1 << 32), count)
    routes = [f'route eth 02:00:{m >> 24:02x}:{m >> 16 & 255:02x}:{m >> 8 & 255:02x}:{m & 255:02x} via "br1";' for m in macs]
    return "eth table t1; eth table t2; evpn table v;\n" + protocols + static("s1", "eth { table t1; };", routes), 1


def aggregator(node, count):
    """Several routes for each network, whose number of the MED decides."""
    protocol = (
        "ipv4 table t1; ipv4 table t2; protocol aggregator { table t1; peer table t2; export all;"
        " aggregate on net; merge by { for route r in routes do"
        " { if ! defined(bgp_med) || r.bgp_med < bgp_med then bgp_med = r.bgp_med; } accept; }; }\n"
    )
    copies = [
        static(f"s{i}", f"ipv4 {{ table t1; import filter {{ bgp_med = {10 - i}; accept; }}; }};", [f"route {n} blackhole;" for n in networks(count)])
        for i in (1, 2, 3)
    ]
    return protocol + "".join(copies), 3


def bridge(node, count):
    """Addresses behind a few routers, installed to a bridge and its VXLAN device. The kernel
    needs much time for its lists, so there are fewer of them."""
    node.ip("link", "add", "br1", "type", "bridge")
    node.ip("link", "add", "vx1", "type", "vxlan", "id", 1, "local", "192.0.2.1", "dstport", 4789, "nolearning")
    node.ip("link", "set", "vx1", "master", "br1")
    node.ip("link", "set", "br1", "up")
    node.ip("link", "set", "vx1", "up")
    protocol = 'eth table t2; protocol bridge b { eth { table t2; import all; export all; }; bridge device "br1"; }\n'
    routes = [f'route eth 02:00:00:{i >> 16:02x}:{i >> 8 & 255:02x}:{i & 255:02x} via 192.0.2.{2 + i % 7} dev "vx1" mpls 1;' for i in range(count // 4)]
    return protocol + static("s1", "eth { table t2; };", routes), 1


def installed(node):
    """Entries of the VXLAN device."""
    return sum(" dst 192.0.2." in x for x in node.run("/sbin/bridge", "fdb", "show", "dev", "vx1").splitlines())


def run(args, impl, test):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    try:
        n = lab.node("dut")
        config, copies = test(n, args.routes)
        n.start(impl, HEAD + config)
        time.sleep(1)
        total = args.routes // 4 if test is bridge else args.routes
        print(f"{test.__name__}, {impl}: {total} routes", flush=True)
        results = (lambda: installed(n)) if test is bridge else (lambda: count(n, "table t2"))
        # The multicast route of EVPN
        others = results()
        m = Meter(lab, n)
        m.report("configuration only")
        names = [f"s{i + 1}" for i in range(copies)]
        finished = lambda what: lab.wait(lambda: m.is_idle() and results() - others == what, 600, f"{what} routes")
        # The last second of waiting is a part of the time, but not of the CPU time.
        for p in names:
            n.cli(f"enable {p}")
            finished(total)
            m.report(f"routes of {p}")
        n.cli("reload s1")
        finished(total)
        m.report("reload of s1")
        for p in names:
            n.cli(f"disable {p}")
        finished(0)
        m.report("removal")
        check(n.proc.poll() is None, "the daemon has died")
    finally:
        lab.close()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ref", required=True)
    p.add_argument("--ref-libs")
    p.add_argument("--new")
    p.add_argument("--routes", type=int, default=200_000)
    p.add_argument("names", nargs="*")
    args = p.parse_args()
    enter_namespace()
    for test in (l3vpn, evpn, aggregator, bridge):
        if not args.names or test.__name__ in args.names:
            for impl in ["ref"] + (["new"] if args.new else []):
                run(args, impl, test)


if __name__ == "__main__":
    main()
