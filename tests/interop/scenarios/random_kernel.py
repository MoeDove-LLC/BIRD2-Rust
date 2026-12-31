"""Random changes of the configuration, of kernel routes and of interfaces, with starts of the
daemon in between: exported routes have to be in the kernel after them, and nothing else. The seed
is in BIRD_SEED, the number of steps in BIRD_STEPS."""

import os
import random
import re
import signal
import time

from netlab import Failure, check
from scenarios import rounds

HEAD = """router id 1.1.1.1; debug protocols { events, packets };
ipv4 table r4; ipv6 table r6;
protocol device { scan time 1; }
"""
INSTANCES = [("k4", "ipv4", "", 254), ("k6", "ipv6", "", 254), ("v4", "ipv4", "r4", 100), ("v6", "ipv6", "r6", 100)]


def network(rnd, v):
    i = rnd.randrange(8)
    return f"10.{100 + i}.0.0/16" if v == 4 else f"2001:db8:{100 + i}::/48"


def hop(rnd, v, vrf):
    i = 3 if vrf else rnd.randrange(3)
    host = rnd.randrange(2, 5)
    if v == 4:
        return rnd.choice([f"10.0.{i}.{host}", f"10.0.{i}.{host}", f"172.16.0.{host} dev eth{i} onlink", f"dev eth{i}"])
    return rnd.choice([f"2001:db8:{i}::{host}", f"fe80::{host} dev eth{i}", f"dev eth{i}"])


class State:
    """What is configured. With `common`, there is nothing what the original does differently, see
    DIFFERENCES.md: limits of merging smaller than the best route, next hops with and without a
    gateway in one route."""

    def __init__(self, rnd, common):
        self.rnd, self.common = rnd, common
        self.routes = {name: {} for name, *_ in INSTANCES}
        self.options = {name: "" for name, *_ in INSTANCES}
        self.present = {name for name, *_ in INSTANCES}
        for _ in range(12):
            self.change_route()

    def change_route(self):
        rnd = self.rnd
        name, family, *_ = rnd.choice(INSTANCES)
        v = int(family[3])
        net = network(rnd, v)
        if rnd.random() < 0.3:
            self.routes[name].pop((net, rnd.randrange(2)), None)
            return
        if rnd.random() < 0.2:
            to = rnd.choice(["blackhole", "unreachable", "prohibit"])
        else:
            hops = {hop(rnd, v, name[0] == "v") for _ in range(rnd.choice([1, 1, 1, 2, 3]))}
            with_gateway = {h for h in hops if not h.startswith("dev")}
            if self.common and with_gateway:
                hops = with_gateway
            weight = lambda h: "" if len(hops) == 1 or "eth" in h and "dev" not in h else rnd.choice(["", " weight 3"])
            to = " ".join(f"via {self.config_hop(h)}{weight(h)}" for h in sorted(hops))
        self.routes[name][net, rnd.randrange(2)] = to

    @staticmethod
    def config_hop(h):
        return re.sub(r"dev (\w+)", r'dev "\1"', h) if not h.startswith("dev") else f'"{h[4:]}"'

    def change_options(self):
        rnd = self.rnd
        name = rnd.choice(INSTANCES)[0]
        # The original leaves persistent routes in the kernel for ever when nothing takes them over.
        is_kept = self.common and "persist" in self.options[name]
        if rnd.random() < 0.15 and not is_kept:
            self.present ^= {name}
        metric = f"metric {self.metric(name)};" if is_kept else rnd.choice(["", "metric 40;", "metric 32;"])
        options = [metric, rnd.choice(["", "persist;"]), rnd.choice(["", "learn;"])]
        if not self.common:
            options.append(rnd.choice(["", "merge paths;", "merge paths limit 2;"]))
        self.options[name] = " ".join(options)

    def metric(self, name):
        return 40 if "metric 40;" in self.options[name] else 32

    def text(self):
        out = [HEAD]
        for name, family, table, number in INSTANCES:
            # Learned routes must not hide those which are exported.
            channel = f"{family} {{ {f'table {table};' if table else ''} preference 1; export all; }};"
            if name in self.present:
                out.append(f"protocol kernel {name} {{ {channel} kernel table {number}; scan time 1; graceful restart; netlink rx buffer 4096; {self.options[name]} }}")
            for i in range(2):
                routes = "".join(f"\n  route {n} {to};" for (n, j), to in sorted(self.routes[name].items()) if i == j)
                vrf = 'vrf "red"; ' if name[0] == "v" else ""
                out.append(f"protocol static s{name}{i} {{ {vrf}{family} {{ {f'table {table};' if table else ''} }};{routes}\n}}")
        return "\n".join(out) + "\n"


def foreign_change(rnd, common):
    """Change made by another program. With `common`, routes with the metric of the daemon are not
    added to others, as the original leaves both there."""
    v = rnd.choice([4, 6])
    vrf = rnd.random() < 0.4
    net, what = network(rnd, v), rnd.choice(["add", "replace", "append", "del", "del"])
    where = "table 100" if vrf else ""
    # Another daemon may own routes with another metric.
    proto = rnd.choice(["proto bird metric 32", "proto bird metric 32", "proto static metric 77"])
    if common and what == "append" and "bird" in proto:
        what = "add"
    if what == "del":
        return f"-{v} route del {net} {where} {proto}"
    h = hop(rnd, v, vrf)
    return f"-{v} route {what} {net} {where} {proto} {h if h.startswith('dev') else 'via ' + h}"


def devices(n):
    n.ip("link", "add", "red", "type", "vrf", "table", "100")
    n.ip("link", "set", "red", "up")
    for i in range(4):
        n.ip("link", "add", f"eth{i}", "address", f"02:00:00:00:00:0{i}", "type", "dummy")
        if i == 3:
            n.ip("link", "set", "eth3", "master", "red")
        # IPv6 addresses survive an interface which goes down.
        n.run("sh", "-c", f"echo 1 > /proc/sys/net/ipv6/conf/eth{i}/keep_addr_on_down")
        n.ip("link", "set", f"eth{i}", "up")
        n.ip("addr", "add", f"10.0.{i}.1/24", "dev", f"eth{i}")
        n.ip("addr", "add", f"2001:db8:{i}::1/64", "dev", f"eth{i}", "nodad")


def kernel(n):
    out = []
    for v in ("-4", "-6"):
        text = n.ip(v, "route", "show", "table", "all", "proto", "bird") + n.ip(v, "route", "show", "table", "all", "proto", "static")
        out += [" ".join(r.split()) for r in re.split(r"\n(?!\s)", text.strip()) if r]
    return sorted(out)


def differences(x, y):
    return "\n".join([f"- {r}" for r in x if r not in y] + [f"+ {r}" for r in y if r not in x])


def test_export(lab, a, b):
    steps = rounds("BIRD_STEPS", 8)
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))
    nodes = [lab.node("n1"), lab.node("n2")]
    both = (a, b)
    common = "ref" in both
    state = State(rnd, common)
    for n, impl in zip(nodes, both):
        devices(n)
        n.start(impl, state.text())

    def run(act):
        for n, impl in zip(nodes, both):
            act(n, impl)

    def ip(changes):
        # Many of them have no sense.
        run(lambda n, _: [n.ip(*c.split(), check=False) for c in changes])

    def end(n, how):
        if how == "kill":
            n.stop(signal.SIGKILL)
            # Otherwise the next one seems to be ready at once.
            os.unlink(n.path("ctl"))
        elif how == "graceful restart":
            n.cli(how)
            lab.wait(lambda: n.proc.poll() is not None, 20, "the end of the daemon")
            n.proc = None
        else:
            n.stop()

    def scan():
        ends = lambda n: [n.log().count(f" {name}: Pruning table") for name in sorted(state.present)]
        old = [ends(n) for n in nodes]
        done = lambda: all(x > y for n, o in zip(nodes, old) for x, y in zip(ends(n), o))
        lab.wait(done, 10, "scans")

    def restart():
        how = rnd.choice(["kill", "graceful restart", "stop"])
        run(lambda n, _: end(n, how))
        between = [foreign_change(rnd, common) for _ in range(rnd.randrange(3))]
        ip(between)
        for _ in range(rnd.randrange(3)):
            state.change_route()
        opts = ["-R"] if how != "stop" else []
        run(lambda n, impl: n.start(impl, state.text(), *opts))
        return [how, *between]

    def lose():
        """Many changes while the daemon cannot read about them"""
        changes = [foreign_change(rnd, common) for _ in range(5)]
        pids = [n.proc.pid for n in nodes]
        for p in pids:
            os.kill(p, signal.SIGSTOP)
        burst = "".join(f"route {w} 10.200.{i}.0/24 dev eth0 proto 99 metric 9\n" for w in ("add", "del") for i in range(200))
        run(lambda n, _: n.ip("-force", "-batch", n.write("batch", burst), check=False))
        ip(changes)
        for p in pids:
            os.kill(p, signal.SIGCONT)
        return ["lost notifications", *changes]

    def reconfigure():
        for _ in range(rnd.randrange(1, 5)):
            state.change_route()
        if rnd.random() < 0.4:
            # What was changed by others in a table or with a metric which are not used any more
            # is not corrected later.
            scan()
            state.change_options()
        how = rnd.choice(["configure", "configure", "configure soft"])
        run(lambda n, _: n.reconfigure(state.text(), how))
        return [how]

    def command():
        name = rnd.choice(sorted(state.present) or ["sk40"])
        c = rnd.choice([f"restart {name}", f"reload {name}", f"disable {name}"])
        run(lambda n, _: n.cli(c))
        if c.startswith("disable"):
            time.sleep(rnd.choice([0, 0.5]))
            run(lambda n, _: n.cli(f"enable {name}"))
        return [c]

    def foreign():
        changes = [foreign_change(rnd, common) for _ in range(rnd.randrange(1, 6))]
        ip(changes)
        return changes

    def interfaces():
        changes = [f"link set eth{rnd.randrange(4)} {rnd.choice(['down', 'up', 'up'])}"]
        ip(changes)
        return changes

    def fresh(n):
        """Routes installed to a table which has none"""
        for name in sorted(state.present):
            n.cli(f"disable {name}")
        for name, family, _, number in INSTANCES:
            if name in state.present:
                n.ip(f"-{family[3]}", "route", "flush", "table", number, "proto", "bird", "metric", state.metric(name), check=False)
        for name in sorted(state.present):
            n.cli(f"enable {name}")

    history = []
    for step in range(steps):
        actions = rnd.choices([restart, lose, reconfigure, command, foreign, interfaces], [2, 1, 5, 2, 4, 2], k=rnd.randrange(1, 5))
        for act in actions:
            history.append(f"{step}: " + "; ".join(act()))
            time.sleep(rnd.choice([0, 0, 0.3, 1.1]))

        def same():
            x, y = map(kernel, nodes)
            return x == y

        def verify(what):
            try:
                lab.wait(same, 15, "the same routes")
                time.sleep(1.2)
                lab.wait(same, 5, "the same routes later")
            except Failure as e:
                x, y = map(kernel, nodes)
                raise Failure(f"{what}: {e}\n{differences(x, y)}\n" + "\n".join(history[-12:]))

        verify(f"step {step}")
        for n in nodes:
            check(n.proc.poll() is None, f"{n.name} ended at step {step}")
        if step % 3 == 2:
            old = kernel(nodes[0])
            fresh(nodes[0])
            verify(f"step {step}, installed again")
            check(kernel(nodes[0]) == old, f"step {step}: old and new installation\n{differences(old, kernel(nodes[0]))}\n" + "\n".join(history[-12:]))
    return f"{len(kernel(nodes[0]))} routes"


test_export.weight = 25
