#!/usr/bin/env python3
"""Time and memory needed for data from an RPKI cache, dumps of tables in the format MRT
and monitoring by BMP.

    monitoring.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                  [--routes 300000] [--repeat 1] [names...]
"""

import os
import random
import socket
import struct
import sys

from bgp_table import Meter, compare, networks
from benchmark import Lab, common_arguments, count as route_count, enter_namespace, parse_loads, positive
from netlab import check
from phases import plan

HEAD = "router id 192.0.2.1; protocol device {}\n"
TOOL = [sys.executable, os.path.abspath(__file__), "--tool"]


def pdu(typ, field, body=b""):
    return struct.pack("!BBHI", 2, typ, field, 8 + len(body)) + body


def cache(count):
    """Cache server which has the records and changes a tenth of them after each refresh."""
    rnd = random.Random(1)
    roas = [struct.pack("!4sI", socket.inet_aton(n.split("/")[0]), rnd.randrange(1, 400000)) + bytes([int(n.split("/")[1])]) for n in networks(count)]

    def roa(r, announce):
        return pdu(4, 0, bytes([announce, r[8], max(r[8], 24), 0]) + r[:8])

    def aspa(i, announce):
        return pdu(11, announce << 8, struct.pack("!I", i + 1) + (struct.pack("!5I", *range(i + 2, i + 7)) if announce else b""))

    full = b"".join(roa(r, 1) for r in roas) + b"".join(aspa(i, 1) for i in range(count // 10))
    part = roas[: count // 10]
    changes = [b"".join(roa(r, a) for r in part) for a in (0, 1)]
    srv = socket.create_server(("", 3323))
    c = srv.accept()[0]
    serial = 1
    while head := c.recv(8, socket.MSG_WAITALL):
        _, typ, _, size = struct.unpack("!BBHI", head)
        c.recv(size - 8, socket.MSG_WAITALL) if size > 8 else None
        if typ == 1:
            serial += 1
        data = full if typ == 2 else changes[serial % 2]
        c.sendall(pdu(3, 7) + data + pdu(7, 7, struct.pack("!4I", serial, 3600, 600, 7200)))


def station():
    """Reads everything as fast as possible."""
    srv = socket.create_server(("", 1790))
    while True:
        c = srv.accept()[0]
        while c.recv(1 << 20):
            pass


def rpki(lab, m, n, p, count):
    """The original does not support a reload, so all data are asked for by a restart."""
    n.write("bird.conf", "")
    p.popen(*TOOL, "cache", str(count))
    lab.wait(lambda: ":3323" in p.run("ss", "-ltn"), 60, "cache")
    n.start(m, HEAD + "roa4 table r4; aspa table at; protocol rpki r { roa4 { table r4; }; aspa { table at; }; remote 192.0.2.2 port 3323; refresh keep 86400; retry keep 5; }\n")
    meter = Meter(lab, n)
    finished = lambda k: lab.wait(lambda: route_count(n, table="r4") == k and n.proto_state("r")[1] == "Established" and meter.is_idle(), 300, f"{k} records")
    finished(count)
    meter.report("records from a cache")


def mrt(lab, m, n, p, count):
    routes = "\n".join(f"route {x} blackhole;" for x in networks(count))
    n.start(m, HEAD + f"protocol static {{ ipv4 {{ import filter {{ bgp_path = +empty+; bgp_path.prepend(65001); bgp_path.prepend(65002 + net.len); bgp_next_hop = 10.0.0.1; bgp_origin = ORIGIN_IGP; bgp_community = -empty-; bgp_community.add((65001, net.len)); accept; }}; }};\n{routes}\n}}\n")
    meter = Meter(lab, n)
    lab.wait(meter.is_idle, 300, "routes")
    meter.report("configuration only")
    def dump(args):
        reply = n.cli(f"mrt dump table master4 {args}")
        check(reply == [(0, "")], str(reply))

    for i in range(5):
        dump(f'to "{n.path("dump")}{i}"')
    meter.report("5 dumps of the table")
    dump(f'to "{n.path("filtered")}" where net.len = 24 && bgp_path ~ [= * 65001 * =]')
    meter.report("dump with a filter")
    check(os.path.getsize(n.path("dump0")) > os.path.getsize(n.path("filtered")) > 0, "sizes of dumps")


def bmp(lab, m, n, p, count):
    """Routes come from a session and leave the tables at the end of it."""
    routes = "\n".join(f"route {x} blackhole;" for x in networks(count))
    p.popen(*TOOL, "station")
    p.start("ref", f"router id 192.0.2.2; protocol device {{}} protocol static s {{ ipv4 {{ import filter {{ bgp_community.add((1,net.len)); accept; }}; }};\n{routes}\n}}\nprotocol bgp b {{ local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001; ipv4 {{ import none; export all; }}; }}\n")
    n.start(m, HEAD + "protocol bmp m { disabled; station address ip 192.0.2.2 port 1790; monitoring rib in pre_policy; monitoring rib in post_policy; }\nprotocol bgp b { local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; ipv4 { import table; import all; export none; }; }\n")
    meter = Meter(lab, n)
    lab.wait(lambda: route_count(n) == count and meter.is_idle(), 300, "routes")
    meter.report("routes without monitoring")
    n.cli("enable m")
    lab.wait(lambda: n.proto_state("m")[1] == "Established" and meter.is_idle(), 300, "monitoring")
    meter.report("monitoring of the table")
    p.cli("disable s")
    lab.wait(lambda: route_count(n) == 0 and meter.is_idle(), 300, "withdrawals")
    meter.report("withdrawals with monitoring")
    p.cli("enable s")
    lab.wait(lambda: route_count(n) == count and meter.is_idle(), 300, "announcements")
    meter.report("announcements with monitoring")


def run(args, impl, test):
    with Lab.for_run(args) as lab:
        n, p = lab.node("dut"), lab.node("peer")
        lab.link(n, p, ("192.0.2.1/24", "192.0.2.2/24"))
        print(f"{test.__name__}, {impl}: {args.routes} routes", flush=True)
        test(lab, impl, n, p, args.routes)


def main():
    if sys.argv[1:2] == ["--tool"]:
        return cache(int(sys.argv[3])) if sys.argv[2] == "cache" else station()
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=positive, default=300_000)
    tests = {
        rpki: plan("records from a cache"),
        mrt: plan("configuration only", "5 dumps of the table", "dump with a filter"),
        bmp: plan("routes without monitoring", "monitoring of the table", "withdrawals with monitoring", "announcements with monitoring"),
    }
    args = parse_loads(p, (t.__name__ for t in tests))
    enter_namespace()
    selected = {t.__name__: t for t in tests if not args.names or t.__name__ in args.names}
    compare(args, lambda impl, name: run(args, impl, selected[name]), loads={name: tests[f] for name, f in selected.items()})


if __name__ == "__main__":
    main()
