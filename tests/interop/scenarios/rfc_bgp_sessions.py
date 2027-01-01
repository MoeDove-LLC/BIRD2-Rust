"""Sessions of BGP where the RFC asks for something else than the original does."""

import signal
import subprocess
import time

from netlab import check
from scenarios import bgp
from scenarios.bgp_combined import GR, is_restarting
from scenarios.bgp_state import edited, is_down, restart, start, up, wait_log


def removed(n):
    """Networks which have been removed from tables. The option `debug` is needed."""
    return [line for line in n.log().splitlines() if " removed " in line]


def test_dynamic_restart_with_a_slow_neighbor(lab, a, b):
    """RFC 4724 4.1: a restarted router with a dynamic BGP learns the route of one neighbor later
    than the session with the other one comes up. That one must not lose the route."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    lab.link(n1, n2, ("192.0.2.1/25", "192.0.2.2/25"))
    lab.link(n1, n3, ("192.0.2.129/25", "192.0.2.130/25"))
    c1 = edited(bgp.DYNAMIC.format(opts=GR.replace("time 60", "time 8")), ("local 192.0.2.1 ", "local "))
    conf = """
router id {i}.{i}.{i}.{i};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; }}
protocol bgp b1 {{
  debug {{ routes, events }}; local {own} as 6500{i}; neighbor {other} as 65001; connect delay time {delay}; graceful restart on; hold time 30;
  ipv4 {{ import all; export where source = RTS_STATIC; }};
}}
"""
    n1.start(a, c1)
    n2.start(b, conf.format(i=2, own="192.0.2.2", other="192.0.2.1", delay=1))
    n3.start(b, conf.format(i=3, own="192.0.2.130", other="192.0.2.129", delay=5))
    up(lab, n2, n3)
    nets = {"10.1.0.0/16", "10.3.0.0/16"}
    lab.wait(lambda: set(n2.routes("protocol b1")) == nets, 10, "routes")
    restart(n1, a, c1, "-R")
    up(lab, n2)
    check(is_restarting(n2), "End-of-RIB before the routes")
    up(lab, n3)
    lab.wait(lambda: not is_restarting(n2), 15, "end of the restart")
    check(set(n2.routes("protocol b1")) == nets, n2.show("show route"))
    check(not removed(n2), n2.log())


def test_routes_survive_a_notification(lab, a, b):
    """RFC 8538 4: the session ends by a notification and comes back. Both sides still have the
    routes and say so, so no route is removed at any time."""
    if b != "new":
        return "nothing to test in this pair"
    opts = "hold time 3; graceful restart on; graceful restart notification; debug { routes, events };"
    n1, n2, c1, _ = start(lab, a, b, opts1=opts, opts2=opts)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    n2.proc.send_signal(signal.SIGSTOP)
    try:
        wait_log(lab, n1, "b1: Error: Hold timer expired", 15)
    finally:
        n2.proc.send_signal(signal.SIGCONT)
    up(lab, n1, n2)
    # A change of options, too
    n1.reconfigure(edited(c1, ("hold time 3;", "hold time 4;")))
    wait_log(lab, n2, "Received: Other configuration change")
    up(lab, n1, n2)
    for n in (n1, n2):
        lab.wait(lambda: not is_restarting(n), 10, "end of the restart")
    bgp.exchange(lab, n1, n2)
    # The instance with the changed configuration is a new one, but its neighbor keeps the routes.
    check(not removed(n2), "\n".join(removed(n2)))


def test_repeated_long_lived_restart(lab, a, b):
    """RFC 9494 4.2: routes stay when the neighbor restarts again before it has announced them,
    and their time is not longer because of that."""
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
        check(is_restarting(n1), "restart is over")
        check(set(n1.routes("protocol b1")) == nets, n1.show("show route"))
    restart(n2, b, c2, "-R")
    up(lab, n1, n2)
    lab.wait(lambda: not is_restarting(n1), 10, "end of the restart")
    bgp.exchange(lab, n1, n2)
    check(not removed(n1), n1.log())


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


def test_end_of_the_daemon(lab, a, b):
    """RFC 4271 8.2.2: who ends a session says so, also when all protocols end together. The session is between loopbacks, over routes of the
    daemon itself, which protocol `kernel` removes at its end."""
    conf = """
router id 192.0.2.{i};
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol static {{ ipv4; route 192.0.2.{j}/32 via 10.0.0.{j}; }}
protocol bgp b1 {{ local 192.0.2.{i} as 65001; neighbor 192.0.2.{j} as 65001; multihop; hold time 60; connect delay time 1; connect retry time 2;
  ipv4 {{ import all; export none; }}; }}
"""
    ends = (
        ("stop", lambda n: n.stop(), "Administrative shutdown"),
        ("disable", lambda n: n.cli("disable all"), "Administrative shutdown"),
        ("restart", lambda n: n.cli("restart all"), "Administrative reset"),
        ("configure", lambda n: n.reconfigure("router id 192.0.2.1; protocol device { }"), "Peer de-configured"),
    )
    networks = []
    for name, end, _ in ends:
        n1, n2 = nodes = [lab.node(f"{name[0]}{i}") for i in (1, 2)]
        lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
        for i, n in enumerate(nodes, 1):
            n.ip("addr", "add", f"192.0.2.{i}/32", "dev", "lo")
            n.start(a if i == 1 else b, conf.format(i=i, j=3 - i))
        networks.append(nodes)
    for (name, end, message), (n1, n2) in zip(ends, networks):
        up(lab, n1, n2)
        end(n1)
        wait_log(lab, n2, f"b1: Received: {message}", 3)
        if name != "restart":
            lab.wait(lambda: not n1.ip("route", "show", "proto", "bird"), 3, f"the end of routes after {name}")


def test_start_of_the_computer(lab, a, b):
    """RFC 4724 4.1: the forwarding state bit says that routes of the previous daemon were kept. A start with `-R` after a start of the computer
    finds none, so n2 must not keep its stale routes over n1, such as that to n3, which does not come back. After a crash of the daemon
    alone, it keeps them."""
    with open("/proc/uptime") as f:
        new_start = ["unshare", "--time", "--boottime", str(60 - int(float(f.read().split()[0])))]
    with_it = subprocess.run([*new_start, "cat", "/proc/uptime"], capture_output=True, text=True).stdout
    if not with_it or float(with_it.split()[0]) > 100:
        return "skipped: this kernel has no time of its own for a program"
    session = """
protocol bgp b{j} {{ local 10.0.{net}.{i} as 6500{i}; neighbor 10.0.{net}.{j} as 6500{j}; connect delay time 1; connect retry time 2;
  graceful restart on; ipv4 {{ import all; export all; }}; }}
"""
    common = "router id {0}.{0}.{0}.{0}; protocol device {{ scan time 1; }} protocol kernel {{ graceful restart; ipv4 {{ export all; }}; }}\n"
    c1 = common.format(1) + session.format(net=2, i=1, j=2) + session.format(net=3, i=1, j=3)
    networks = [[lab.node(f"{kind}{i}") for i in (1, 2, 3)] for kind in "cd"]
    for n1, n2, n3 in networks:
        lab.link(n1, n2, ("10.0.2.1/24", "10.0.2.2/24"))
        lab.link(n1, n3, ("10.0.3.1/24", "10.0.3.3/24"))
        n1.start(a, c1)
        n2.start(b, common.format(2) + session.format(net=2, i=2, j=1))
        n3.start(b, common.format(3) + session.format(net=3, i=3, j=1) + "protocol static { ipv4; route 10.3.0.0/16 blackhole; }")
    for is_computer, (n1, n2, n3) in zip((True, False), networks):
        has_route = lambda: "10.3.0.0/16" in n2.routes("protocol b1")
        lab.wait(has_route, 20, "the route to n3")
        n1.proc.kill()
        n1.proc.wait()
        if is_computer:
            n1.ip("route", "flush", "proto", "bird")
            n1.wrap = new_start
        n3.stop()
        n1.start(a, c1, "-R")
        lab.wait_up(n2, "b1", "Established")
        kept = "AF preserved: ipv4" in n2.show("show protocols all b1").split("Neighbor capabilities")[1]
        check(kept == has_route() == (not is_computer), f"{n1.name}: kept: {kept}, route: {has_route()}")


def test_upgrade_without_kernel_routes(lab, a, b):
    """n1 passes routes on, but installs none: it is a route reflector, or a server with an address of its own. After an upgrade of its daemon,
    nothing says that forwarding state is lost, so n2 keeps its routes while n1 waits for n4, which is not there."""
    session = """
protocol bgp b{j} {{ local 10.0.{net}.{i} as 65000; neighbor 10.0.{net}.{j} as 65000; connect delay time 1; connect retry time 2;
  direct; rr client; graceful restart on; ipv4 {{ import all; export all; next hop self; }}; }}
"""
    common = "router id {0}.{0}.{0}.{0}; protocol device {{ scan time 1; }} protocol kernel {{ graceful restart; ipv4 {{ export {1}; }}; }}\n"
    for k, export in enumerate(("none", "where net = 10.9.0.0/16")):
        n1, n2, n3 = [lab.node(f"{'cd'[k]}{i}") for i in (1, 2, 3)]
        lab.link(n1, n2, ("10.0.2.1/24", "10.0.2.2/24"))
        lab.link(n1, n3, ("10.0.3.1/24", "10.0.3.3/24"))
        sessions = [(2, 2), (3, 3), (3, 4)]
        config = common.format(1, export) + "graceful restart wait 15;" + "".join(session.format(net=net, i=1, j=j) for net, j in sessions)
        n1.start(a, config + "protocol static { ipv4; route 10.1.0.0/16 blackhole; }")
        n2.start(b, common.format(2, "all") + session.format(net=2, i=2, j=1))
        n3.start(b, common.format(3, "all") + session.format(net=3, i=3, j=1) + "protocol static { ipv4; route 10.3.0.0/16 blackhole; }")
        nets = {"10.1.0.0/16", "10.3.0.0/16"}
        has_routes = lambda: nets <= set(n2.routes("protocol b1"))
        lab.wait(has_routes, 20, "routes of n1")
        n1.cli("graceful restart")
        n1.proc.wait(10)
        n1.start(a, config + "protocol static { ipv4; route 10.1.0.0/16 blackhole; }", "-R")
        lab.wait(lambda: n2.proto_state("b1")[0] == "start", 10, "the end of the session")
        lab.wait_up(n2, "b1", "Established")
        for _ in range(10):
            check(has_routes(), f"export {export}: n2 has just {n2.routes('protocol b1')}")
            time.sleep(0.1)


NEW = (
    test_disabled_neighbor,
    test_dynamic_restart_with_a_slow_neighbor,
    test_end_of_the_daemon,
    test_missing_capability,
    test_repeated_long_lived_restart,
    test_routes_survive_a_notification,
    test_start_of_the_computer,
)
for t in NEW:
    t.new_only = True
