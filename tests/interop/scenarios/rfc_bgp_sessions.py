"""Sessions of BGP where the RFC asks for something else than the original does."""

import os
import re
import signal

from netlab import check
from scenarios import bgp
from scenarios.bgp_combined import GR, is_restarting
from scenarios.bgp_state import edited, is_down, restart, start, up, wait_log


def test_dynamic_restart_with_a_slow_neighbor(lab, a, b):
    """RFC 4724 4.1: a dynamic peer advertises recovery and waits for the slow neighbor.
    Without proof of forwarding, the early neighbor drops the old routes before the new feed."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    lab.link(n1, n2, ("192.0.2.1/25", "192.0.2.2/25"))
    lab.link(n1, n3, ("192.0.2.129/25", "192.0.2.130/25"))
    c1 = edited(bgp.DYNAMIC.format(opts=GR.replace("time 60", "time 8")), ("local 192.0.2.1 ", "local "))
    conf = """
router id {i}.{i}.{i}.{i};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; }}
protocol bgp b1 {{
  debug {{ routes, events }}; local {own} as 6500{i}; neighbor {other} as 65001; connect delay time 1; graceful restart on; hold time 30;
  ipv4 {{ import all; export where source = RTS_STATIC; }};
}}
"""
    n1.start(a, c1)
    n2.start(b, conf.format(i=2, own="192.0.2.2", other="192.0.2.1"))
    n3.start(b, conf.format(i=3, own="192.0.2.130", other="192.0.2.129"))
    up(lab, n2, n3)
    nets = {"10.1.0.0/16", "10.3.0.0/16"}
    lab.wait(lambda: set(n2.routes("protocol b1")) == nets, 10, "routes")
    n1.stop(signal.SIGKILL)
    os.unlink(n1.path("ctl"))
    n3.cli("disable b1")
    lab.wait(lambda: is_down(n2), 10, "first session down")
    check(set(n2.routes("protocol b1")) == nets, "routes lost before OPEN")
    n1.start(a, c1, "-R")
    up(lab, n2)
    caps = n2.show("show protocols all b1").split("Neighbor capabilities")[1]
    check("Restart recovery" in caps and re.search(r"(?m)^ +AF preserved: *$", caps), caps)
    check(not n2.routes("protocol b1"), n2.show("show route"))
    n3.cli("enable b1")
    up(lab, n3)
    lab.wait(lambda: set(n2.routes("protocol b1")) == nets, 15, "complete feed after both peers")


def test_repeated_long_lived_restart(lab, a, b):
    """Only a peer advertising F may keep old routes through a repeated restart."""
    opts = "graceful restart on; graceful restart time 60; long lived graceful restart on; long lived stale time 60;"
    n1, n2, c1, c2 = start(lab, a, b, opts1=opts + " passive; debug { routes };", opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    nets = set(n1.routes("protocol b1"))
    # Another protocol keeps End-of-RIB away for the whole recovery time.
    wait = "graceful restart wait 60;\nprotocol bgp b9 { local 192.0.2.2 as 65002; neighbor 192.0.2.9 as 65009; graceful restart on; ipv4 { import all; export none; }; }\n"
    for _ in range(3):
        restart(n2, b, wait + c2, "-R")
        up(lab, n1, n2)
        check(is_restarting(n1) == (b == "ref"), n1.show("show protocols all b1"))
        check(set(n1.routes("protocol b1")) == (nets if b == "ref" else set()), n1.show("show route"))
    restart(n2, b, c2, "-R")
    up(lab, n1, n2)
    lab.wait(lambda: not is_restarting(n1), 10, "end of the restart")
    bgp.exchange(lab, n1, n2)


def test_missing_capability(lab, a, b):
    """RFC 5492 3, 5: the notification has a list, and only a change of the configuration makes
    the sender connect again. It accepts connections, so a change on the other side helps."""
    n1, n2, _, c2 = start(lab, a, b, opts1="require extended messages;")
    wait_log(lab, n1, "b1: Error: Required capability missing: extended messages")
    wait_log(lab, n2, "b1: Received: Required capability missing: " + ("extended messages" if b == "new" else "0600"))
    wait_log(lab, n1, "b1: Not connecting any more, waiting for the neighbor")
    lab.wait(lambda: n1.proto_state("b1")[1].startswith("Passive"), 10, "waiting for the neighbor")
    n2.reconfigure(edited(c2, ("hold time 9;", "hold time 9; enable extended messages;")))
    up(lab, n1, n2)


def test_disabled_neighbor(lab, a, b):
    """RFC 4486 4: a neighbor which was shut down is asked at growing intervals, but its session is
    there as soon as it wants."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    n1.start(a, edited(c1, ("error wait time 1, 2;", "error wait time 1, 60; debug { events };")))
    # Somebody else needs the port.
    n2.start(b, c2 + "protocol bgp b9 { local 192.0.2.2 as 65002; neighbor 192.0.2.9 as 65009; ipv4 { import all; export none; }; }\n")
    up(lab, n1, n2)
    n2.cli("disable b1")
    for delay in (1, 2, 4, 8, 16):
        wait_log(lab, n1, f"b1: Connect delayed by {delay} seconds", 20)
    if b == "new":
        check("b1: Received: Connection rejected" in n1.log(), n1.log())
    n2.cli("enable b1")
    lab.wait(lambda: not is_down(n1), 5, "session")
    bgp.exchange(lab, n1, n2)


NEW = (
    test_disabled_neighbor,
    test_dynamic_restart_with_a_slow_neighbor,
    test_missing_capability,
    test_repeated_long_lived_restart,
)
for t in NEW:
    t.new_only = True
