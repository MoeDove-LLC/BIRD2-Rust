"""Actions and control replies shared by the damping scenarios."""

import re

from netlab import check
from scenarios import bgp

NET = "10.77.0.0/16"
# Two withdrawals suppress a route for a few seconds.
DAMP = "import damping { half life 4; reuse 750; suppress 1500; max suppress time 12; withdraw penalty 1000; change penalty 500; };"
# Penalties hardly decay during a test.
SLOW = "import damping { half life 1000; reuse 750; suppress 1500; max suppress time 4000; };"


def damped_pair(lab, a, b, damp=DAMP):
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    c1 = c1.replace("ipv4 { import all;", "ipv4 { import all; " + damp)
    c2 += f"protocol static flappy {{ ipv4; route {NET} blackhole; }}\n"
    n1.start(a, c1)
    n2.start(b, c2)
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    lab.wait(lambda: NET in n1.routes(), 10, "the flapping route")
    return n1, n2, c1, c2


def flap(lab, n1, n2, times):
    for _ in range(times):
        n2.protocol_command("disable flappy")
        lab.wait(lambda: NET not in n1.routes("all") and NET not in n1.routes("damped"), 5, "withdraw")
        n2.protocol_command("enable flappy")
        lab.wait(lambda: NET in n1.routes() or NET in n1.routes("damped"), 5, "return")


def damping_rows(node, args=""):
    """Read the whole listing before selecting any one path or channel."""
    cmd = f"show damping {args}".rstrip()
    reply = node.cli(cmd)
    columns = "Network Source Protocol Penalty Flaps Reuse State".split()
    check(reply and reply[0][0] == 2029 and reply[0][1].split() == columns and reply[-1] == (0, ""),
          f"{cmd}: {reply[:1]} ... {reply[-1:]}")
    rows = []
    for code, text in reply[1:-1]:
        row = re.fullmatch(r"(.+?)\s+([0-9]+)\s+(\S+\.\S+)\s+([0-9]+)\s+([0-9]+)\s+"
                           r"([0-9]+|---)\s+((?:history|suppressed)(?:, withdrawn)?)", text)
        check(code == 1029 and row, f"{cmd}: unexpected row {code} {text}")
        net, src, channel, penalty, flaps, reuse, state = row.groups()
        check((reuse == "---") == state.startswith("history"), f"{cmd}: invalid reuse time in {text}")
        rows.append((net, int(src), channel, int(penalty), int(flaps), reuse, state))
    return rows


def histories(node, args="", *, channel=None):
    """Penalty, flaps and state for each distinct network and source in one channel."""
    rows = {}
    for net, src, name, penalty, flaps, _, state in damping_rows(node, args):
        channel = channel or name
        check(name == channel, f"unexpected channel {name} for {net} source {src}")
        check((net, src) not in rows, f"multiple histories for {net} source {src} including {name}")
        rows[net, src] = penalty, flaps, state
    return rows


def check_penalties(rows, limits, routes):
    check(rows.keys() == {(net, 0) for net in limits}, f"unexpected histories {rows}")
    current = {net: rows[net, 0][0] for net in limits}
    for net, penalty in current.items():
        check(net in routes, f"missing route {net}")
        check(0 < penalty <= limits[net], f"{net}: expected penalty in (0, {limits[net]}], got {penalty}")
    return current


def check_suppressed(active, damped, imported=None):
    check(NET not in active, f"{NET} is still active")
    check(NET in damped, f"{NET} missing from suppressed routes")
    if imported is not None:
        check(NET in imported, f"{NET} missing from the import table")


def clear_suppressed(node, args="", *, count=1):
    cmd = f"clear damping {args}".rstrip()
    reply = node.cli(cmd)
    check(reply == [(30, f"{count} histories cleared, {count} routes released")], f"{cmd}: {reply}")


def reconfigure(node, config):
    reply = node.reconfigure(config)
    check([code for code, _ in reply] in ([2, 3], [2, 4]), f"configure: {reply}")
