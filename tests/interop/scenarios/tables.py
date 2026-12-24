"""Random histories of changes, after which both implementations have to have the
same content of tables, including the order of routes."""

import os
import random
import re

from netlab import check
from scenarios.basic import normalise

BASE = """
router id 1.1.1.1;
ipv4 table t1 sorted;
ipv4 table t2;
protocol device {{ scan time 1; }}
protocol direct {{ ipv4 {{ table t2; }}; }}
protocol kernel k4 {{ ipv4 {{ export {k4}; }}; merge paths {merge}; }}
protocol pipe p1 {{ table t1; peer table t2; import {p1i}; export {p1e}; }}
protocol pipe p2 {{ table master4; peer table t1; import none; export {p2e}; }}
{statics}
"""
FILTERS = ["none", "where net ~ [10.0.0.0/13+]", "where net.len = 16", "filter { preference = 150; accept; }",
           "filter { if net ~ [10.2.0.0/16+, 10.9.0.0/16+] then reject; %s accept; }"] + ["all"] * 5
KEEPS_FILTERED = 3


def random_filter(rnd, attribute=""):
    return rnd.choice(FILTERS).replace("%s", attribute)


def random_route(rnd, net, recursive):
    gws = rnd.sample(["192.0.2.2", "192.0.2.3", "192.0.2.4"], 3)
    kind = rnd.randrange(8)
    if kind == 0:
        return f"route {net} {rnd.choice(['blackhole', 'unreachable', 'prohibit'])};"
    if kind < 3 and recursive:
        return f"route {net} recursive 10.{rnd.randrange(12)}.0.1;"
    if kind == 3:
        return f"route {net} via {gws[0]} weight {rnd.randrange(1, 4)} via {gws[1]};"
    return f"route {net} via {gws[0]};"


def channel_options(rnd, i):
    """Options of a static protocol. They are the same in the whole history, as the
    order of a reload caused by their change is different, see DIFFERENCES.md. One
    protocol keeps filtered routes."""
    table = rnd.choice(["master4", "master4", "t1", "t2"]) if i > 1 else "master4"
    pref, igp = rnd.choice([100, 100, 100, 150, 200]), "igp table master4;" if rnd.randrange(3) == 0 else ""
    if i == KEEPS_FILTERED:
        flt = "where net ~ [10.0.0.0/13+]; import keep filtered"
    elif table != "master4" and not igp:
        # Next hops are resolved through a table behind a pipe, which gets routes
        # later than in the original. That may change the order of equally good
        # routes, see DIFFERENCES.md, so there must not be any.
        pref, flt = 110 + i, "all"
    else:
        # Not in pipes: the original takes the same value set twice for a change.
        flt = random_filter(rnd, "igp_metric = 7;")
    return f"ipv4 {{ table {table}; preference {pref}; import {flt}; }}; {igp}"


def random_static(rnd, i, options):
    nets = rnd.sample([f"10.{n}.0.0/16" for n in range(12)] + ["10.0.0.0/8", "10.1.2.0/24"], rnd.randrange(3, 10))
    # In the original, a filtered recursive route prevents the use of other routes
    # to the same network for resolution, see DIFFERENCES.md.
    routes = "\n  ".join(random_route(rnd, n, i != KEEPS_FILTERED) for n in sorted(nets))
    return f"protocol static s{i} {{ {options}\n  {routes}\n}}"


class Config:
    """Every change is made to a part of the configuration."""

    def __init__(self, rnd):
        self.rnd = rnd
        self.parts = {"k4": "all", "merge": "yes", "p1i": "all", "p1e": "all", "p2e": "all"}
        self.options = [channel_options(rnd, i) for i in range(5)]
        self.statics = {i: random_static(rnd, i, self.options[i]) for i in range(4)}

    def change(self):
        if self.rnd.randrange(3) == 0:
            key = self.rnd.choice(["k4", "p1i", "p1e", "p2e"])
            self.parts[key] = random_filter(self.rnd)
        else:
            i = self.rnd.randrange(5)
            if i in self.statics and self.rnd.randrange(4) == 0:
                del self.statics[i]
            else:
                self.statics[i] = random_static(self.rnd, i, self.options[i])

    def text(self):
        return BASE.format(statics="\n".join(self.statics[i] for i in sorted(self.statics)), **self.parts)


def state(n):
    text = "\n".join(normalise(n.show(f"show route all {what}")) for what in ("table all", "filtered table all"))
    return text + "\n" + n.kernel_routes()


def counts(n):
    """Numbers of routes in statistics of all channels."""
    return re.findall(r"(?m)^(\S+).*\n|^ +Routes: +(.*)$", n.show("show protocols all"))


def run_history(lab, a, b, seed, steps):
    rnd = random.Random(seed)
    cf = Config(rnd)
    nodes = []
    for i, impl in enumerate((a, b)):
        n, p = lab.node(f"n{i}s{seed}"), lab.node(f"p{i}s{seed}")
        lab.link(n, p, ("192.0.2.1/24", "192.0.2.2/24"), names=("eth0", "eth0"))
        n.start(impl, cf.text())
        nodes.append(n)
    log = ["start"]

    def compare():
        # The kernel protocol works on its own schedule.
        def same():
            x, y = (state(n) for n in nodes)
            return x == y and state(nodes[0]) == x and [counts(n) for n in nodes][0] == counts(nodes[1])
        try:
            lab.wait(same, 6, "the same state")
        except Exception:
            x, y = (state(n) + "\n" + str(counts(n)) for n in nodes)
            check(x == y, f"seed {seed}, after {log}:\n--- {a}\n{x}\n--- {b}\n{y}\n--- configuration\n{cf.text()}")

    compare()
    for _ in range(steps):
        step = rnd.randrange(10)
        if step < 6:
            cf.change()
            for n in nodes:
                n.reconfigure(cf.text())
            log.append("reconfigure")
        elif step < 9:
            cmd = rnd.choice(["disable", "enable", "restart", "reload", "reload in", "reload out"])
            name = rnd.choice(["p1", "p2", "k4"] + [f"s{i}" for i in cf.statics])
            for n in nodes:
                n.cli(f"{cmd} {name}")
            log.append(f"{cmd} {name}")
        else:
            state_ = rnd.choice(["up", "down", "up"])
            for n in nodes:
                n.ip("link", "set", "eth0", state_)
            log.append(f"link {state_}")
        compare()


def test_random_history(lab, a, b):
    for seed in range(int(os.environ.get("SEEDS", 3))):
        run_history(lab, a, b, seed, 12)
