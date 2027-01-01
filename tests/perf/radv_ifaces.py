#!/usr/bin/env python3
"""Time and memory needed by router advertisements on many interfaces.

    radv_ifaces.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--ifaces 200] [--routes 5000] [--advertised 50]

Every interface has a prefix of its own. Advertisements are sent as often as possible
and contain specific routes, and a table with more routes, which are refused by the
export filter, is changing. See `bgp_table.py` for other options.
"""

import time

from meter import Meter, common_arguments, main
from phases import plan


def config(args):
    route = lambda i: f"route 2001:db8:{i >> 16:x}:{i & 0xffff:x}::/64 blackhole;"
    routes = "\n".join(map(route, range(args.routes)))
    return f"""
router id 10.255.0.1;
protocol device {{}}
protocol static st {{ disabled; ipv6; {routes} }}
protocol radv r {{ propagate routes yes;
  ipv6 {{ export where net.ip < 2001:db8:0:{args.advertised:x}::; }};
  interface "d*" {{ min ra interval 3; max ra interval 4; prefix ::/0 {{ }}; }};
}}
"""


def run(args, impl, lab):
    dut = lab.node("dut")
    batch = "".join(
        f"link add d{i} type dummy\nlink set d{i} up\naddr add 2003:0:0:{i:x}::1/64 dev d{i}\n" for i in range(args.ifaces)
    )
    dut.ip("-batch", dut.write("ifaces", batch))
    dut.start(impl, config(args))
    lab.wait_up(dut, "r")
    m = Meter(lab, dut)
    m.settle(quiet=4)
    m.measure("30 s of advertisements", lambda: time.sleep(30), quiet=0.1)
    m.measure("routes exported", lambda: dut.cli("enable st"))
    m.measure("30 s with specific routes", lambda: time.sleep(30), quiet=0.1)
    m.measure("routes withdrawn", lambda: dut.cli("disable st"))
    m.measure("protocol restarted", lambda: dut.cli("restart r"))


if __name__ == "__main__":
    p = common_arguments(__doc__)
    p.add_argument("--ifaces", type=int, default=200)
    p.add_argument("--routes", type=int, default=5000)
    p.add_argument("--advertised", type=int, default=50, help="how many of them are in advertisements")
    main(p, run, lambda _: plan("30 s of advertisements", "routes exported", "30 s with specific routes",
                               "routes withdrawn", "protocol restarted"))
