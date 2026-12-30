"""RIP as RFCs want it, where the original does something else (branch `bird5`)."""

import signal
import time

from netlab import check

from .rip import FAST_DEMAND, config, has, lacks, pair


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


for t in (test_demand_dead,):
    t.new_only = True
