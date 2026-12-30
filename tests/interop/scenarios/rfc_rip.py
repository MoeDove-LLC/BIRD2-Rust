"""RIP as RFCs want it, where the original does something else (branch `bird5`)."""

import signal
import time

from netlab import check

from .rip import FAST_DEMAND, alone, config, has, lacks, pair, routes4, routes6


def test_demand_dead(lab, a, b):
    """A neighbor on a demand circuit which is gone is noticed when it does not acknowledge a
    change (RFC 2091 6.3). Its routes are removed after the timeout, and it is asked again."""
    n1, n2 = pair(lab, a, b, config(1, iface=FAST_DEMAND), config(2, iface=FAST_DEMAND))
    nets = ("10.2.0.0/16", "2001:db8:2::/48")
    lab.wait(lambda: all(has(n1, net) for net in nets) and has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 15, "routes")
    n2.stop(signal.SIGKILL)
    # Nobody has to say anything.
    end = time.monotonic() + 8
    while time.monotonic() < end:
        check(all(has(n1, net) for net in nets), "lost routes of a silent neighbor")
        time.sleep(0.3)
    n1.reconfigure(config(1, "route 10.1.1.0/24 blackhole;", "route 2001:db8:1:1::/64 blackhole;", iface=FAST_DEMAND))
    lab.wait(lambda: all(lacks(n1, net) for net in nets), 12, "removal of routes")
    n2.start(b, config(2, iface=FAST_DEMAND))
    lab.wait(lambda: all(has(n1, net) for net in nets) and has(n2, "10.1.1.0/24") and has(n2, "2001:db8:1:1::/64"), 15, "return of routes")


def test_demand_next_hop(lab, a, b):
    """Routes on a demand circuit are always via this router (RFC 2091 5.3)."""
    third = "protocol static far { ipv4; route 10.99.0.0/16 via 192.0.2.3; } protocol static far6 { ipv6; route 2001:db8:99::/48 via fe80::3%'to-peer'; }"
    n, u4, u6 = alone(lab, a, iface="update time 60; garbage time 4;", extra=third)
    for iface, via4, via6 in (("", "192.0.2.3", "fe80::3"), ("demand circuit;", "0.0.0.0", "::")):
        n.reconfigure(config(1, iface=iface, extra=third))
        start = 8 if iface else 4
        for u, parse, net, via in ((u4, routes4, "10.99.0.0/16", via4), (u6, routes6, "2001:db8:99::/48", via6)):
            route = u.expect(lambda d, _: d[0] in (2, 10) and len(d) % 20 == start and parse(d, start).get(net), "the route")
            check(route == (1, 0, via), str(route))


for t in (test_demand_dead, test_demand_next_hop):
    t.new_only = True
