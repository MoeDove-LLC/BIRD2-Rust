"""RIP in random conditions: the same packets for both implementations, and networks with
unreliable links. `BIRD_SEED` chooses another sequence of events."""

import heapq
import os
import random
import re
import subprocess
import sys
import time

from netlab import check

from . import rip
from ._raw import Udp, no_generated_address, wait_ready

SEED = int(os.environ.get("BIRD_SEED", 1))


# The same packets for both implementations

NETS4 = [f"10.{i}.0.0/16" for i in range(7, 12)] + ["0.0.0.0/0", "10.7.7.0/24", "10.7.7.7/32"]
NETS6 = [f"2001:db8:{i}::/48" for i in range(7, 12)] + ["::/0", "2001:db8:7:7::/64", "2001:db8:7:7::7/128"]


def options(rnd):
    """Options of an interface which do not change what a neighbor has to send."""
    yes = lambda: rnd.choice(["yes", "no"])  # noqa: E731
    return f"split horizon {yes()}; poison reverse {yes()}; metric {rnd.randint(1, 4)}; ecmp weight {rnd.randint(1, 5)};"


def conf(rnd):
    ecmp = rnd.choice(["ecmp off;", "ecmp on limit 1;", "ecmp on limit 2;", "ecmp on;"])
    common = f"{ecmp} infinity {rnd.choice([16, 16, 10, 30])};"
    third = "".join(f"route 10.{k}.0.0/16 via 192.0.{k % 2}.{rnd.randint(2, 4)};" for k in range(20, 24))
    third6 = "".join(f"route 2001:db8:{k}::/48 via fe80::{rnd.choice('234')}%'to-p{k % 2}';" for k in range(20, 24))
    text = rip.BASE.format(rid="1.1.1.1") + rip.STATIC.format(i=1, more4=third, more6=third6)
    for v, name in (("", "r4"), ("ng", "r6")):
        ifaces = "".join(f'interface "to-p{k}" {{ update time 100; {options(rnd)} }};' for k in (0, 1))
        text += f"protocol rip {v} {name} {{ {common} ipv{name[1]} {{ import all; export all; }}; {ifaces} }}\n"
    return text, "off" in ecmp


def packet(rnd, is_ng, infinity):
    """A response with some changes, also wrong ones."""
    metrics = [1, 2, 3, 5, 8, infinity - 1, infinity, infinity, infinity + 1]
    out = b"" if is_ng else rip.header(2)
    if is_ng:
        out = rip.header(2, 1)
    for _ in range(rnd.choice([1, 1, 2, 3, 6])):
        tag, metric = rnd.choice([0, 0, 0, 5, 0xFFFF]), rnd.choice(metrics)
        if is_ng:
            if rnd.random() < 0.3:
                out += rip.hop6(rnd.choice(["::", "fe80::2", "fe80::3", "fe80::4", "fe80::1", "2001:db8::1"]))
            out += rip.block6(rnd.choice(NETS6), metric, tag)
        else:
            via = rnd.choice(["0.0.0.0"] * 4 + ["192.0.0.4", "192.0.1.3", "192.0.0.1", "10.9.9.9"])
            out += rip.block4(rnd.choice(NETS4), metric, tag, via)
    return out


class Subject:
    """A daemon with two links, whose ends are sockets of the test."""

    def __init__(self, lab, impl, i, text):
        self.node, self.peers = lab.node(f"n{i}"), []
        no_generated_address(self.node)
        for k in (0, 1):
            p = lab.node(f"p{i}{k}")
            no_generated_address(p)
            lab.link(self.node, p, (f"192.0.{k}.1/24", f"192.0.{k}.2/24"), ("fe80::1/64", "fe80::2/64"), names=(f"to-p{k}", "to-n"))
            p.ip("addr", "add", f"192.0.{k}.3/24", "dev", "to-n")
            p.ip("addr", "add", "fe80::3/64", "dev", "to-n", "nodad")
            wait_ready(lab, self.node, f"to-p{k}")
            sockets = {}
            for v, port, group in ((4, 520, "224.0.0.9"), (6, 521, "ff02::9")):
                for host in (2, 3):
                    addr = f"192.0.{k}.{host}" if v == 4 else f"fe80::{host}"
                    sockets[v, host] = Udp(p, "to-n", port, group, ttl=255, bind_addr=addr)
                sockets[v, 0] = Udp(p, "to-n", port, group, ttl=255)
            self.peers.append(sockets)
        self.node.start(impl, text)

    def send(self, k, v, host, data):
        self.peers[k][v, host].send(data, f"192.0.{k}.1" if v == 4 else "fe80::1")
        # Packets of several sockets would be processed in any order otherwise.
        self.node.session(["show status"] * 2)

    def table(self, k, v, infinity):
        """The whole table as advertised on a link."""
        u = self.peers[k][v, 2]
        u.drain()
        whole = rip.header(1) + bytes(16) + infinity.to_bytes(4) if v == 4 else rip.header(1, 1) + bytes(19) + infinity.to_bytes(1)
        self.send(k, v, 2, whole)
        parse = rip.routes4 if v == 4 else rip.routes6
        return u.expect(lambda d, _: d[0] == 2 and parse(d), "a table")

    def view(self, infinity, is_single):
        routes = {}
        for net, lines in self.node.routes("where source = RTS_RIP all").items():
            text = re.sub(r" [\d:]{8}(\.\d+)?", "", re.sub(r"\s+", " ", " ".join(lines)))
            # The original forgets the source of routes when multipath is enabled.
            routes[net] = text if is_single else re.sub(r" from \S+(?=\])", "", text)
        many = {net for net, text in routes.items() if text.count(" via ") > 1}
        out = {"routes": routes}
        for k in (0, 1):
            for v in (4, 6):
                # Split horizon on all interfaces is an improvement.
                out[f"table {k} {v}"] = {n: x for n, x in self.table(k, v, infinity).items() if n not in many}
        out["neighbors"] = [re.sub(r"\S+$", "", line) for line in self.node.show("show rip neighbors").splitlines() if ":" not in line[-1:]]
        return out


def forget_mixed_tags(x, y):
    """When next hops of a route come with different tags, the original has none, and the branch
    `bird5` the one of the first."""
    for net in x.keys() & y.keys():
        if x[net].count(" via ") > 1 and not all(re.search(r" \[[0-9a-f]{4}\]", t[net]) for t in (x, y)):
            x[net], y[net] = (re.sub(r" \[[0-9a-f]{4}\]| RIP.tag: [0-9a-f]{4}", "", t[net]) for t in (x, y))


def test_same_packets(lab, a, b):
    rnd = random.Random(SEED)
    text, is_single = conf(rnd)
    subjects = [Subject(lab, impl, i, text) for i, impl in enumerate((a, b))]

    def same():
        infinity = int(re.search(r"infinity (\d+)", text)[1])
        views = [s.view(infinity, is_single) for s in subjects]
        forget_mixed_tags(*(v["routes"] for v in views))
        for part in views[0]:
            check(views[0][part] == views[1][part], f"{part}:\n{views[0][part]}\n{views[1][part]}\n{text}")
        return True

    for s in subjects:
        lab.wait(lambda: s.node.show("show rip interfaces").count(" Up ") == 4, 10, "interfaces")
    lab.wait(same, 10, "the same state at the beginning")
    for step in range(40):
        sent = []
        for _ in range(rnd.randint(1, 5)):
            k, v, host = rnd.randint(0, 1), rnd.choice([4, 6]), rnd.choice([2, 3])
            data = packet(rnd, v == 6, int(re.search(r"infinity (\d+)", text)[1]))
            sent.append(f"{k} {v} {host} {data.hex()}")
            for s in subjects:
                s.send(k, v, host, data)
        if rnd.random() < 0.15:
            infinity = re.search(r"infinity (\d+)", text)[0]
            text, is_single = conf(rnd)
            text = re.sub(r"infinity \d+", infinity, text)
            for s in subjects:
                s.node.reconfigure(text)
        lab.wait(same, 10, f"the same state after step {step}, {sent}")


# Networks


class Switch:
    """Links between daemons on which datagrams may be lost, repeated and overtaken."""

    def __init__(self, lab, name, nodes, v4, rnd):
        self.node = lab.node(name)
        ports = []
        for i, n in nodes:
            no_generated_address(n)
            lab.link(n, self.node, (f"{v4}.{i}/24", f"{v4}.{100 + i}/24"), (f"fe80::{i}/64", f"fe80::{100 + i}/64"), names=(name, f"p{i}"))
            self.node.ip("addr", "flush", "dev", f"p{i}")
            ports.append(f"p{i}")
        for i, n in nodes:
            wait_ready(lab, n, name)
        path = os.path.join(os.path.dirname(__file__), "../tools/lossy_switch.py")
        self.proc = self.node.popen(sys.executable, path, str(rnd.random()).replace(".", ""), *ports, stdin=subprocess.PIPE, text=True)

    def tell(self, line):
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()


class Network:
    """Routers with random links and routes, and the state they should have."""

    INFINITY = 16

    def __init__(self, lab, impls, rnd, options):
        self.lab, self.rnd, self.options = lab, rnd, options
        self.is_demand = "demand" in options
        algorithm = rnd.choice(["", "plaintext", *rip.ALGORITHMS])
        key = 'password "0123456789abcdef"'
        self.auth = {"": "", "plaintext": f"authentication plaintext; {key};"}.get(
            algorithm, f"authentication cryptographic; {key} {{ id 9; algorithm {algorithm}; }};"
        )
        self.nodes = [lab.node(f"n{i}") for i in range(len(impls))]
        ids = range(len(impls))
        # Everybody is connected; some links have three routers.
        members = [{i, rnd.randrange(i)} for i in ids[1:]]
        members += [set(rnd.sample(ids, rnd.choice([2, 2, 3]))) for _ in range(len(ids) // 2)]
        self.links = [{i: rnd.choice([1, 1, 1, 2, 3]) for i in m} for m in members]
        self.switches = [
            Switch(lab, f"net{k}", [(i + 1, self.nodes[i]) for i in sorted(m)], f"192.0.{k}", rnd) for k, m in enumerate(self.links)
        ]
        self.cut = set()
        self.nets = [{i + 1} for i in ids]
        for i, impl in enumerate(impls):
            self.nodes[i].start(impl, self.config(i))

    def config(self, i):
        r4 = "".join(f"route 10.{100 + i}.{k}.0/24 blackhole;" for k in self.nets[i])
        r6 = "".join(f"route 2001:db8:{100 + i}:{k}::/64 blackhole;" for k in self.nets[i])
        ifaces = "".join(f'interface "net{k}" {{ {self.options} AUTH; metric {m[i]}; }};' for k, m in enumerate(self.links) if i in m)
        text = rip.BASE.format(rid=f"1.1.1.{i + 1}")
        text += f"protocol static s4 {{ ipv4; {r4} }}\nprotocol static s6 {{ ipv6; {r6} }}\n"
        for v, name in (("", "r4"), ("ng", "r6")):
            auth = "" if v else self.auth
            text += f"protocol rip {v} {name} {{ ipv{name[1]} {{ import all; export all; }}; {ifaces.replace('AUTH;', auth)} }}\n"
        return text

    def distances(self, start):
        """Metrics of routes to all others; the receiver of an update adds its metric."""
        best, queue = {start: 1}, [(1, start)]
        while queue:
            d, i = heapq.heappop(queue)
            for k, m in enumerate(self.links):
                if best[i] == d and i in m and (k, i) not in self.cut:
                    for j, metric in m.items():
                        # A path is found from its end, so the metric is that of the receiver.
                        new = d + m[i]
                        if j != i and (k, j) not in self.cut and new < min(best.get(j, self.INFINITY), self.INFINITY):
                            best[j] = new
                            heapq.heappush(queue, (new, j))
        return best

    def is_right(self):
        for i, n in enumerate(self.nodes):
            want = {}
            for j, d in self.distances(i).items():
                if j != i:
                    for k in self.nets[j]:
                        want[f"10.{100 + j}.{k}.0/24"] = want[f"2001:db8:{100 + j}:{k}::/64"] = d
            got = {net: int(re.search(r"\(120/(\d+)\)", lines[0])[1]) for net, lines in n.routes("where source = RTS_RIP").items()}
            # The original advertises routes with more next hops back to their source.
            got = {net: d for net, d in got.items() if not re.match(rf"10\.{100 + i}\.|2001:db8:{100 + i}:", net)}
            missing = {x: (want.get(x), got.get(x)) for x in want.keys() | got.keys() if want.get(x) != got.get(x)}
            check(not missing, f"n{i} ({n.impl}): expected and found metrics {missing}")
        return True

    def change(self):
        kind = self.rnd.choice(["add", "add", "remove", "cut", "join", "restart"])
        i = self.rnd.randrange(len(self.nodes))
        if kind == "add":
            self.nets[i].add(self.rnd.randint(1, 60))
        elif kind == "remove" and self.nets[i]:
            self.nets[i].remove(self.rnd.choice(sorted(self.nets[i])))
        if kind in ("add", "remove"):
            self.nodes[i].reconfigure(self.config(i))
        elif kind == "restart":
            self.nodes[i].stop()
            self.nodes[i].start(self.nodes[i].impl, self.config(i))
        elif kind == "cut":
            k = self.rnd.randrange(len(self.links))
            if not self.is_demand:
                port = (k, self.rnd.choice(sorted(self.links[k])))
                self.cut.add(port)
                self.switches[k].tell(f"cut p{port[1] + 1}")
            elif len(self.links[k]) == 2:
                # Neighbors on demand circuits are silent, so both have to see it.
                self.set_link(k, False)
        elif self.cut:
            port = self.rnd.choice(sorted(self.cut))
            if self.is_demand:
                self.set_link(port[0], True)
            else:
                self.cut.remove(port)
                self.switches[port[0]].tell(f"join p{port[1] + 1}")
        return f"{kind} at n{i}, {self.cut}"

    def set_link(self, k, is_up):
        for i in self.links[k]:
            (self.cut.discard if is_up else self.cut.add)((k, i))
            self.switches[k].node.ip("link", "set", f"p{i + 1}", "up" if is_up else "down")

    def rates(self, *values):
        for s in self.switches:
            s.tell("rates " + " ".join(map(str, values)))


def random_network(lab, impls, options, steps, patience, rates):
    rnd = random.Random(SEED)
    net = Network(lab, impls, rnd, options)
    lab.wait(net.is_right, patience, f"the first tables of {net.links}")
    for step in range(steps):
        net.rates(*rates)
        what = [net.change() for _ in range(rnd.randint(1, 4))]
        time.sleep(rnd.uniform(0, 4))
        net.rates(0, 0, 0)
        lab.wait(net.is_right, patience, f"right tables of {net.links} after step {step}: {what}")


def test_network(lab, a, b):
    """Lost, repeated and overtaken packets do not matter, as there are regular updates."""
    fast = "update time 1; timeout time 5; garbage time 4;"
    random_network(lab, [a, b, a, b, a], fast, 6, 60, (0.3, 0.3, 0.3))


def test_demand_network(lab, a):
    """Every loss is repaired on demand circuits, although nothing is sent regularly."""
    demand = "demand circuit; retransmit time 200 ms; timeout time 5; garbage time 4;"
    random_network(lab, [a] * 5, demand, 6, 90, (0.3, 0.3, 0.3))


test_demand_network.new_only = True


test_same_packets.differential = True
