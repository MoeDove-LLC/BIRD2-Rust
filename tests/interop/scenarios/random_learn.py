"""Random changes of kernel routes: what is learned from notifications has to be the same
as what a scan of the whole table finds. The seed is in BIRD_SEED."""

import os
import random
import re
import signal
import time

from netlab import check

CONFIG = """router id 1.1.1.1; debug protocols { packets, events };
protocol device { scan time 1000; }
protocol kernel k4 { ipv4; learn all; scan time 1000; netlink rx buffer 8192; }
protocol kernel k6 { ipv6; learn all; scan time 1000; }
"""
STEPS = 12


def next_hop(rnd, v):
    i = rnd.randrange(3)
    host = rnd.randrange(2, 5)
    if v == 4:
        hops = [f"via 10.0.{i}.{host}", f"dev eth{i}", f"via 172.16.0.1 dev eth{i} onlink", f"via inet6 fe80::9 dev eth{i}"]
    else:
        hops = [f"via 2001:db8:{i}::{host}", f"via fe80::{host} dev eth{i}", f"dev eth{i}"]
    return rnd.choice(hops)


def route_change(rnd):
    v = rnd.choice([4, 6])
    what = rnd.choice(["add", "replace", "del", "append", "prepend", "del", "change"])
    prefix = f"10.{rnd.randrange(100, 104)}.0.0/16" if v == 4 else f"2001:db8:{rnd.randrange(100, 104)}::/48"
    net = rnd.choice([prefix, prefix, "default"])
    options = rnd.choice(["", "", "metric 5", "metric 7"]) + " " + rnd.choice(["", "proto static", "proto ra", "proto 77"])
    if what != "del" and rnd.random() < 0.12:
        return f"-{v} route {what} {rnd.choice(['blackhole', 'unreachable', 'prohibit', 'throw'])} {net} {options}"
    if what == "del" and rnd.random() < 0.4:
        return f"-{v} route del {net} {options}"
    if rnd.random() < 0.12:
        return f"-{v} route {what} {net} {options} nhid {rnd.choice([1, 2, 5, 10])}"
    if what != "del":
        options += rnd.choice([" mtu 1400", " mtu lock 1300", "", "", "", ""])
    if rnd.random() < 0.7:
        return f"-{v} route {what} {net} {options} {next_hop(rnd, v)}"
    hops = (f"nexthop {next_hop(rnd, v)} weight {rnd.randrange(1, 5)}" for _ in range(rnd.randrange(2, 4)))
    return f"-{v} route {what} {net} {options} {' '.join(hops)}"


def other_change(rnd):
    i = rnd.randrange(3)
    return rnd.choice([
        f"nexthop replace id 1 via 10.0.0.{rnd.randrange(2, 9)} dev eth0",
        f"nexthop replace id 2 via 10.0.1.{rnd.randrange(2, 9)} dev eth1",
        f"nexthop replace id 10 group {rnd.choice(['1,3/2', '1/2,5', '2'])}",
        "nexthop replace id 5 via fe80::5 dev eth1",
        f"nexthop del id {rnd.choice([1, 2, 5, 10])}",
        f"link set eth{i} down",
        f"link set eth{i} up",
        f"link set eth{i} up",
        f"addr del 10.0.{i}.1/24 dev eth{i}",
        f"addr add 10.0.{i}.1/24 dev eth{i}",
        f"addr add 2001:db8:{i}::1/64 dev eth{i} nodad",
    ])


def test_notifications(lab, a, b):
    n = lab.node("n1")
    for i in range(3):
        n.ip("link", "add", f"eth{i}", "type", "dummy")
        n.ip("link", "set", f"eth{i}", "up")
        n.ip("addr", "add", f"10.0.{i}.1/24", "dev", f"eth{i}")
        n.ip("addr", "add", f"2001:db8:{i}::1/64", "dev", f"eth{i}", "nodad")
    n.start(a, CONFIG)
    scans = lambda: n.log().count("Pruning inherited routes")
    lab.wait(lambda: scans() >= 2, 10, "the first scan")
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))

    routes = lambda: {t: re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", n.show(f"show route table {t} all")) for t in ("master4", "master6")}

    lost = 0
    for step in range(STEPS):
        changes = [route_change(rnd) if rnd.random() < 0.75 else other_change(rnd) for _ in range(rnd.randrange(3, 9))]
        # Sometimes the daemon is too busy to read notifications, and some of them are lost.
        is_busy = rnd.random() < 0.25
        if is_busy:
            changes.insert(rnd.randrange(len(changes)), "busy")
            os.kill(n.proc.pid, signal.SIGSTOP)
        for c in changes:
            if c == "busy":
                burst = "".join(f"route {w} 10.200.{i}.0/24 dev lo\n" for w in ("add", "del") for i in range(100))
                n.ip("-force", "-batch", n.write("batch", burst))
            else:
                # Many of them have no sense.
                n.ip(*c.split(), check=False)
        if is_busy:
            os.kill(n.proc.pid, signal.SIGCONT)
            lost += 1
        # The kernel does not report everything, so there may be a scan after a second.
        time.sleep(1.6)
        old, done = routes(), scans()
        n.cli('reload in "k*"')
        lab.wait(lambda: scans() >= done + 2, 5, "a scan")
        for table, new in routes().items():
            same = sorted(new.splitlines()) == sorted(old[table].splitlines())
            check(same, f"step {step}: {table} is different after a scan\n{old[table]}\n---\n{new}\nafter\n" + "\n".join(changes))
    found = n.log().count("Kernel dropped some netlink messages")
    check(found >= lost, f"only {found} of {lost} losses were noticed")


test_notifications.new_only = True
test_notifications.weight = 25
