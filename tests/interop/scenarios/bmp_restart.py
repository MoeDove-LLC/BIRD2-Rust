"""BMP while a monitored neighbor restarts gracefully and its routes are kept in the import table."""

import signal

from netlab import check
from scenarios.monitoring import BMP, Collector, pair

NEIGHBOR = """router id 2.2.2.2;
protocol device {{ }}
protocol static s4 {{ ipv4; {routes} }}
protocol bgp b1 {{ local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001; connect delay time 0; connect retry time 1;
  error wait time 1, 1; graceful restart; ipv4 {{ import all; export where source = RTS_STATIC; }}; }}
"""
ROUTER = """router id 1.1.1.1;
protocol device { }
protocol bgp b1 { local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; passive; error wait time 1, 1; graceful restart;
  ipv4 { import table; import all; export none; }; }
"""


def table_of(messages, view):
    """What a station knows after the messages of a session."""
    routes = {}
    for m in messages:
        if f" {view} announce " in m:
            routes[m.split()[-1][-6:]] = m
        elif f" {view} withdraw " in m:
            routes.pop(m.split()[-1][-10:-4])
    return sorted(routes)


def test_restart(lab, a, b):
    r, p = pair(lab)
    c = Collector(lab, r)
    route = lambda *nets: " ".join(f"route 10.{n}.0.0/16 blackhole;" for n in nets)
    p.start(b, NEIGHBOR.format(routes=route(1, 2, 3)))
    r.start(a, BMP % "" + ROUTER)
    lab.wait_up(r, "b1", "Established")
    lab.wait(lambda: len(r.routes()) == 3, 10, "routes")
    c.take("synchronisation", (" pre announce", 3), (" post announce", 3))
    p.proc.send_signal(signal.SIGKILL)
    p.proc.wait()
    p.proc = None
    lab.wait(lambda: r.proto_state("b1")[0] == "start", 10, "the end of the session")
    p.start(b, NEIGHBOR.format(routes=route(2, 3, 4)), "-R")
    lab.wait_up(r, "b1", "Established")
    lab.wait(lambda: sorted(r.routes()) == [f"10.{n}.0.0/16" for n in (2, 3, 4)], 15, "routes of the restarted neighbor")
    c.take("the end of the restart", *((f" {view} withdraw", 1) for view in ("pre", "post")))
    messages = c.messages()
    last = max(i for i, m in enumerate(messages) if m.startswith("up"))
    for view in ("pre", "post"):
        known = table_of(messages[last:], view)
        check(known == ["100a02", "100a03", "100a04"], f"the station knows {known} of {view}")


test_restart.new_only = True
