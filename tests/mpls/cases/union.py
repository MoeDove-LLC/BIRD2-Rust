"""All protocols of paths at once in a network of eight routers, as its operator changes it. Datagrams of customers are sent all the
time, and nobody else may get them. Each case prints how long every flow was interrupted by every step.

`test_random` uses the variables SEED, DURATION and WIDE when it is run inside of a kernel by hand."""

import os
import random
import re
import time

from cases._union import EDGES, LINKS, LOOPBACK, Union, kept, tunnel
from netlab import check
from traffic import label_routes


def report(net):
    for i in net.running:
        for line in dict.fromkeys(x.split(" ", 2)[2] for x in net.complaints(i)):
            print(f"r{i}: {line[:250]}")


def end(net, others=()):
    for i in net.running:
        text = net.routers[i].show("show mpls labels")
        if "not in the kernel" in text:
            print(f"r{i}:", [x for x in text.splitlines() if "not in the kernel" in x])
    report(net)
    left = net.stop_all(others)
    check(not left, "; ".join(left))
    f = net.flows
    check(not f.astray, f"{len(f.astray)} datagrams came to another customer: {net.strangers()}")


def no_pause(net, allowed=0):
    """Nothing is lost by any step, but for so many milliseconds of each flow."""
    bad = {step: {x: round(ms) for x, ms in row.items() if ms > allowed} for step, row in net.table.items()}
    check(not any(bad.values()), f"milliseconds without packets: { {step: row for step, row in bad.items() if row} }")


def everything(lab, **more):
    """All routers of ours with all protocols, and tunnels between some of the edges"""
    net = Union(lab)
    for i in net.routers:
        if i != 8:
            net.state[i].update(rsvp=True, **more)
    net.state[1]["tunnels"] = tunnel(2, net.address(1, 5), net.address(5, 6), net.address(6, 2)), tunnel(3)
    net.state[2]["tunnels"] = (tunnel(1, net.address(2, 4), net.address(4, 1)),)
    net.state[3]["tunnels"] = (tunnel(1),)
    net.start_all()
    net.wait_for_all(60)
    for i in EDGES:
        lab.wait(lambda: "Down" not in net.routers[i].show("show rsvp tunnels"), 30, f"tunnels of r{i}")
    time.sleep(1)
    return net


def do(net, name, action, timeout=40):
    net.step(name)
    action()
    return net.settle(timeout)


@kept
def test_migration(lab):
    """From LDP to segment routing and back, router by router. No packet is lost."""
    net = Union(lab)
    core = [i for i in net.routers if i != 8]
    for i in core:
        net.state[i].update(sr=False)
    net.start_all()
    net.wait_for_all(40)
    net.begin()
    net.step("quiet")
    time.sleep(2)
    for i in core:
        net.step(f"r{i}: sr beside ldp")
        net.set(i, sr=True)
        net.settle()
    for i in core:
        net.step(f"r{i}: sr preferred")
        net.set(i, sr_preference=165)
        net.settle()
    for i in core:
        net.step(f"r{i}: no ldp")
        net.set(i, ldp=False)
        net.settle()
    for i in core:
        net.step(f"r{i}: ldp again")
        net.set(i, ldp=True)
        net.settle()
    for i in core:
        net.step(f"r{i}: ldp preferred")
        net.set(i, sr_preference=155)
        net.settle()
    for i in core:
        net.step(f"r{i}: no sr")
        net.set(i, sr=False)
        net.settle()
    net.finish()
    end(net)
    no_pause(net)


@kept
def test_ldp_removed(lab):
    """LDP goes away router by router and comes back, while everybody prefers its paths. Labels of segment routing take its place on
    the way, so nothing is lost."""
    net = Union(lab)
    core = [i for i in net.routers if i != 8]
    net.start_all()
    net.wait_for_all(60)
    time.sleep(3)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in core:
        do(net, f"r{i}: no ldp", lambda: net.set(i, ldp=False))
        # Hellos are missing for the hold time.
        time.sleep(4)
    for i in core:
        do(net, f"r{i}: ldp again", lambda: net.set(i, ldp=True))
    net.finish()
    end(net)
    no_pause(net, 50)


def restarts(lab, numbers, protocols):
    net = everything(lab)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in numbers:
        for p in protocols:
            if f" {p} " in net.config(i):
                do(net, f"r{i}: restart {p}", lambda: net.routers[i].cli(f"restart {p}"))
    net.finish()
    end(net)


@kept
def test_restarts_middle(lab):
    restarts(lab, (4, 5), ("ldp1", "sr1", "rsvp1", "klabels", "k4", "o"))


@kept
def test_restarts_edge(lab):
    restarts(lab, (1,), ("ldp1", "sr1", "rsvp1", "ind1", "klabels", "k4", "k6", "kred", "o", "plu", "refl", "red", "blue", "dred"))


@kept
def test_restarts_border(lab):
    restarts(lab, (3, 7, 8), ("ldp1", "sr1", "rsvp1", "ind1", "klabels", "k4", "o", "plu", "ppaths", "self", "part", "refl", "red"))


@kept
def test_reloads(lab):
    """Each protocol goes away and comes back on routers one after the other, in the order of all combinations."""
    net = everything(lab)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in (4, 1, 3, 5):
        for p in ("ldp", "sr", "rsvp", "indirect"):
            if net.state[i][p] and p != "indirect" or i in EDGES:
                do(net, f"r{i}: {p} removed", lambda: net.set(i, **{p: False}))
                do(net, f"r{i}: {p} added", lambda: net.set(i, **{p: True}))
    for i in (4, 1):
        for a, b in (("ldp", "sr"), ("sr", "ldp"), ("ldp", "rsvp"), ("rsvp", "sr")):
            do(net, f"r{i}: {a} removed", lambda: net.set(i, **{a: False}))
            do(net, f"r{i}: {a} for {b}", lambda: net.set(i, **{a: True, b: False}))
            do(net, f"r{i}: {b} added", lambda: net.set(i, **{b: True}))
    net.finish()
    end(net)


@kept
def test_ranges(lab):
    net = everything(lab)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in (4, 1, 3):
        do(net, f"r{i}: longer dynamic", lambda: net.set(i, dynamic=(1000, 12000)))
        do(net, f"r{i}: dynamic moves", lambda: net.set(i, dynamic=(30000, 5000)))
        do(net, f"r{i}: dynamic back", lambda: net.set(i, dynamic=(1000, 9000)))
        do(net, f"r{i}: srgb moves", lambda: net.set(i, srgb=(40000, 1000)))
        do(net, f"r{i}: srgb by one label", lambda: net.set(i, srgb=(40001, 1000)), 50)
        do(net, f"r{i}: srlb moves", lambda: net.set(i, srlb=(50000, 1000)))
        do(net, f"r{i}: paths in master4", lambda: net.set(i, table="master4"))
        do(net, f"r{i}: paths in lsp4", lambda: net.set(i, table="lsp4"))
        do(net, f"r{i}: explicit null", lambda: net.set(i, ldp_options="explicit null;", rsvp_options="explicit null;", sid_flags="explicit null;"))
        do(net, f"r{i}: implicit null", lambda: net.set(i, ldp_options="", rsvp_options="", sid_flags=""))
        if i != 4:
            do(net, f"r{i}: label policy prefix", lambda: net.set(i, policy="prefix"))
            do(net, f"r{i}: label policy vrf", lambda: net.set(i, policy="vrf"))
            do(net, f"r{i}: gateway recursive", lambda: net.set(i, gateway=False))
            do(net, f"r{i}: gateway indirect", lambda: net.set(i, gateway=True))
    net.finish()
    end(net)


def start_again(net, i, how):
    n = net.routers[i]
    if how == "graceful":
        n.cli("graceful restart")
        n.proc.wait(15)
        n.stop()
    elif how == "stopped":
        n.stop()
    else:
        n.stop(9)
    net.start(i, *(["-R"] if how in ("graceful", "killed -R") else []))


@kept
def test_daemons(lab):
    net = everything(lab)
    # OSPF helps nobody who has changes which are not acknowledged.
    time.sleep(8)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in (4, 1, 3, 7, 8):
        for how in ("graceful", "killed -R", "killed", "stopped"):
            do(net, f"r{i}: {how}", lambda: start_again(net, i, how), 60)
            time.sleep(6)
    net.finish()
    time.sleep(65)
    end(net, others=(1, 3, 4, 7, 8))


@kept
def test_links(lab):
    net = everything(lab)
    net.begin()
    do(net, "quiet", lambda: None)
    for a, b in ((1, 4), (5, 6), (3, 5), (2, 4), (4, 7)):
        n, name = net.routers[a], net.names[a, b]
        do(net, f"link {a}-{b} down", lambda: n.ip("link", "set", name, "down"))
        do(net, f"link {a}-{b} up", lambda: n.ip("link", "set", name, "up"))
    for i in (4, 5, 6):
        do(net, f"r{i} stops", lambda: net.routers[i].stop())
        do(net, f"r{i} starts", lambda: net.start(i))
    net.finish()
    end(net)


def set_up_by_hand(net, limit=20000):
    for i in net.routers:
        net.write(i, "platform_labels", limit)
        for name in ("lo", *(x for (a, _), x in net.names.items() if a == i)):
            net.write(i, f"conf/{name}/input", 1)


@kept
def test_limits(lab):
    """The administrator lowers the number of labels in the kernel, by steps and below everything, and raises it again. Then the
    daemon does the settings itself."""
    net = Union(lab)
    for i in net.routers:
        net.state[i].update(setup="", rsvp=i != 8)
    net.state[1]["tunnels"] = (tunnel(2), tunnel(3))
    net.state[2]["tunnels"] = (tunnel(1),)
    net.state[3]["tunnels"] = (tunnel(1),)
    set_up_by_hand(net)
    net.before = {i: net.settings(i) for i in net.routers}
    net.start_all()
    net.wait_for_all(60)
    time.sleep(2)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in (4, 1, 3):
        for limit in (16500, 10000, 1010, 1001, 0):
            do(net, f"r{i}: limit {limit}", lambda: net.write(i, "platform_labels", limit), 15)
            do(net, f"r{i}: limit 20000 after {limit}", lambda: net.write(i, "platform_labels", 20000), 25)
    for i in (4, 1):
        do(net, f"r{i}: mpls setup on", lambda: net.set(i, setup="mpls setup on;"))
        for limit in (16500, 0):
            do(net, f"r{i}: limit {limit} with setup", lambda: net.write(i, "platform_labels", limit), 25)
        do(net, f"r{i}: mpls setup off", lambda: net.set(i, setup=""))
    net.finish()
    # There are labels below the limit for some routers, and `gateway indirect` takes these at once. The others follow when it is raised.
    steps = ("r1: limit 1010", "red 1-2"), ("r1: limit 1010", "v4 1-2"), ("r1: limit 20000 after 1010", "v6 1-2")
    pauses = {f"{s}, {flow}": round(net.table[s][flow]) for s, flow in steps}
    end(net, others=(4, 1))
    check(max(pauses.values()) < 5000, f"milliseconds without packets: {pauses}")


class Chaos:
    """Random changes of a network, with times of rest in which everything has to work"""

    # Daemons of these routers live from the beginning to the end.
    STAY = (2, 6)

    def __init__(self, net, seed):
        self.net, self.rng, self.down, self.mistakes = net, random.Random(seed), set(), []
        # Ways over routers with customers. LDP stays everywhere, as its labels are taken off before a router without it.
        self.is_wide = bool(os.environ.get("WIDE"))

    def any_router(self):
        return self.rng.choice([i for i in self.net.routers if i != 8])

    def details(self, i):
        """Options which may differ between routers"""
        r, edge = self.rng, i in EDGES
        s = {}
        if r.random() < 0.3:
            s["dynamic"] = r.choice([(1000, 9000), (1000, 12000), (30000, 5000), (20000, 3000), (1000, 9000)])
        if r.random() < 0.3:
            s["srgb"] = r.choice([(16000, 1000), (17000, 1000), (40000, 2000), (16500, 1000)])
        if r.random() < 0.15:
            s["srlb"] = r.choice([(15000, 1000), (50000, 500)])
        if r.random() < 0.15 and i != 7:
            s["table"] = r.choice(["lsp4", "master4", "lsp4"])
        if r.random() < 0.3:
            s["sr_preference"] = r.choice([155, 165])
        if edge and r.random() < 0.3:
            s["policy"] = r.choice(["vrf", "prefix"])
        if r.random() < 0.3:
            s["costs"] = {b: r.choice([5, 10, 40, 100] if self.is_wide else [10, 12, 15, 18]) for (a, b) in self.net.names if a == i and r.random() < 0.5}
        if edge and r.random() < 0.3:
            s["tunnels"] = self.tunnels(i)
        if r.random() < 0.2:
            s["sid_flags"] = r.choice(["", "php off;"])
        return s

    def tunnels(self, i):
        net, r, found = self.net, self.rng, []
        for to in EDGES:
            if to != i and r.random() < 0.6:
                middle = r.choice([4, 5, 6])
                hops = (f"loose {LOOPBACK.format(middle)}", f"loose {LOOPBACK.format(to)}") if r.random() < 0.6 else ()
                found.append(tunnel(to, *hops))
        return tuple(found)

    def action(self):
        """Returns the name of a random change which was made."""
        net, r = self.net, self.rng
        kind = r.choices(
            ["protocol", "details", "restart", "disable", "link", "daemon", "limit", "objects"],
            [20, 20, 25, 8, 12, 8, 4, 2],
        )[0]
        i = self.any_router()
        n = net.routers[i]
        if kind == "protocol":
            p = r.choice(["ldp"] * (not self.is_wide) + ["sr", "rsvp"] + ["indirect"] * (i in EDGES))
            net.set(i, **{p: not net.state[i][p]})
            return f"r{i}: {p} {net.state[i][p]}"
        if kind == "details":
            s = self.details(i)
            net.set(i, **s)
            return f"r{i}: {s}"
        if kind in ("restart", "disable"):
            i = r.choice([i, i, i, 8])
            p = r.choice(re.findall(r"^protocol (?:kernel|ospf v2|ldp|sr|rsvp|indirect|pipe|direct|l3vpn|static|bgp) (\w+)", net.config(i), re.M))
            if kind == "restart":
                net.routers[i].cli(f"restart {p}")
                return f"r{i}: restart {p}"
            net.routers[i].cli(f"disable {p}")
            time.sleep(r.random() * 2)
            net.routers[i].cli(f"enable {p}")
            return f"r{i}: disable and enable {p}"
        if kind == "link":
            a, b = r.choice(LINKS)
            name = net.names[a, b]
            if (a, b) in self.down:
                self.down.discard((a, b))
                net.routers[a].ip("link", "set", name, "up")
                return f"link {a}-{b} up"
            self.down.add((a, b))
            net.routers[a].ip("link", "set", name, "down")
            return f"link {a}-{b} down"
        if kind == "daemon":
            i = r.choice([i for i in net.routers if i not in self.STAY])
            how = r.choice(["graceful", "killed -R", "stopped"])
            start_again(net, i, how)
            self.restarted.add(i)
            return f"r{i}: {how}"
        if kind == "limit":
            limit = r.choice([0, 1005, 1020, 10000, 16005])
            net.write(i, "platform_labels", limit)
            self.restarted.add(i)  # The daemon takes this for the value from before.
            return f"r{i}: limit {limit}"
        n.ip("nexthop", "flush", check=False)
        return f"r{i}: next hop objects flushed"

    def rest(self):
        """Every router gets a configuration which works with the others. The links are there."""
        net, r = self.net, self.rng
        for a, b in sorted(self.down):
            net.routers[a].ip("link", "set", net.names[a, b], "up")
        self.down.clear()
        ldp, sr = r.choice([(True, True), (True, False), (self.is_wide, True), (True, True)])
        for i in r.sample(sorted(net.routers), len(net.routers)):
            if i != 8:
                edge = i in EDGES
                net.set(i, ldp=ldp, sr=sr, rsvp=r.random() < 0.7 or net.state[i]["rsvp"], indirect=edge, gateway=edge)
        return f"rest: ldp {ldp}, sr {sr}"

    def run(self, duration, dump=True):
        net, r, self.restarted = self.net, self.rng, set()
        end, k = time.monotonic() + duration, 0
        while time.monotonic() < end:
            k += 1
            for _ in range(r.randint(1, 8)):
                began = time.monotonic()
                name = self.action()
                net.steps.append((began, f"{k} {name}"))
                time.sleep(r.choice([0, 0.05, 0.3, 1, 3]))
            net.step(f"{k} {self.rest()}")
            if not net.settle(75):
                print(f"{time.strftime('%H:%M:%S')} mistake after: " + "; ".join(x for _, x in net.steps if x.startswith(f"{k} ")))
                self.mistakes.append(k)
                if dump:
                    return


def sizes(net):
    found = {}
    for i, n in net.routers.items():
        with open(f"/proc/{n.proc.pid}/status") as f:
            rss = int(re.search(r"VmRSS:\s+(\d+)", f.read())[1])
        with open(f"/proc/{n.proc.pid}/stat") as f:
            ticks = sum(map(int, f.read().split()[13:15]))
        found[i] = len(os.listdir(f"/proc/{n.proc.pid}/fd")), f"{rss / 1024:.1f} MB", f"{ticks / os.sysconf('SC_CLK_TCK'):.2f} s CPU"
    return found


@kept
def test_random(lab):
    seed, duration = int(os.environ.get("SEED") or 1), float(os.environ.get("DURATION") or 120)
    net = Union(lab)
    for i in net.routers:
        # The recovery can wait for itself when a neighbor in BGP restarts as well and needs a new route for that.
        far = "".join(f"neighbor {LOOPBACK.format(j)} {{ ttl security off; }};" for j in range(1, 8) if j != i)
        net.state[i].update(rsvp=i != 8, wait="graceful restart wait 12;", ldp_options=far if os.environ.get("WIDE") else "")
    # Otherwise labels of r8 get another meaning at once, see `test_new_meaning`.
    net.state[8]["indirect"] = True
    net.start_all()
    net.wait_for_all(60)
    time.sleep(8)
    chaos, first = Chaos(net, seed), sizes(net)
    net.begin(interval=0.05)
    net.step("quiet")
    time.sleep(1)
    try:
        chaos.run(duration)
    finally:
        last = sizes(net)
        f = net.finish()
    print("seed", seed, "descriptors and memory of daemons which stayed", {i: (first[i], last[i]) for i in chaos.STAY})
    for (i, name), (count, times, k) in f.loops(4).items():
        if count > 5:
            print(f"LOOP of {f.flows[i].name} at {name}: {count} datagrams, {times} times, {[x for t, x in net.steps if t <= f.sent[k]][-1]}")
    if chaos.mistakes:
        net.dump()
    end(net, others=chaos.restarted)
    check(not chaos.mistakes, f"flows do not come back after {chaos.mistakes}")


def knows_frr(net):
    for i, f in net.frr.items():
        for c in ("show mpls table", "show ip route 192.0.2.1", "show ip route 192.0.2.2"):
            print(f"r{i} zebra: {c}", f.show("zebra", c))
        print(f"r{i} ldpd", f.show("ldpd", "show mpls ldp neighbor"), f.show("ldpd", "show mpls ldp binding"))
        print(f"r{i} ospfd", f.show("ospfd", "show ip ospf neighbor"), f.show("ospfd", "show ip ospf database segment-routing"))
        print(label_routes(net.routers[i]))


@kept
def test_frr(lab):
    """The router between r2 and r3 is FRR with ospfd, segment routing and ldpd, and ours migrate around it."""
    net = Union(lab, frr=(6,))
    ours = [i for i in net.routers if i not in (6, 8)]
    net.start_all()
    try:
        net.wait_for_all(60)
    except Exception:
        knows_frr(net)
        raise
    time.sleep(3)
    net.begin()
    do(net, "quiet", lambda: None)
    for i in ours:
        do(net, f"r{i}: sr preferred", lambda: net.set(i, sr_preference=165))
    for i in ours:
        do(net, f"r{i}: no ldp", lambda: net.set(i, ldp=False))
    for i in ours:
        do(net, f"r{i}: ldp again", lambda: net.set(i, ldp=True))
    for i in ours:
        do(net, f"r{i}: ldp preferred", lambda: net.set(i, sr_preference=155))
    for i in ours:
        do(net, f"r{i}: no sr", lambda: net.set(i, sr=False))
    for i in ours:
        do(net, f"r{i}: sr again", lambda: net.set(i, sr=True))
    for i, p in ((2, "ldp1"), (2, "sr1"), (2, "klabels"), (4, "ldp1"), (4, "sr1"), (5, "o"), (3, "ldp1"), (3, "sr1"), (3, "klabels")):
        do(net, f"r{i}: restart {p}", lambda: net.routers[i].cli(f"restart {p}"))
    f = net.frr[6]
    for name in ("ldpd", "ospfd"):
        do(net, f"r6: {name} ends", lambda: f.stop(name))
        do(net, f"r6: {name} starts", lambda: f.start(name))
    time.sleep(10)
    for i in (2, 4):
        do(net, f"r{i}: srgb moves", lambda: net.set(i, srgb=(40000, 1000)))
        do(net, f"r{i}: graceful", lambda: start_again(net, i, "graceful"), 60)
        time.sleep(8)
    for a, b in ((2, 6), (3, 6)):
        do(net, f"link {a}-{b} down", lambda: net.routers[a].ip("link", "set", net.names[a, b], "down"))
        do(net, f"link {a}-{b} up", lambda: net.routers[a].ip("link", "set", net.names[a, b], "up"))
    net.finish()
    knows_frr(net)
    end(net, others=(2, 4))


def restart_edges(lab, **more):
    """Every router with customers and the reflector are upgraded, with segment routing alone."""
    net = Union(lab)
    for i in net.routers:
        if i != 8:
            net.state[i].update(ldp=False)
        if i in EDGES:
            net.state[i].update(**more)
    net.start_all()
    flows = [f for f in net.usual_flows() if more.get("gateway", True) or not f.name.startswith("v6")]
    net.lab.wait(lambda: net.all_arrive(flows), 60, "all flows")
    time.sleep(10)
    net.begin(flows)
    do(net, "quiet", lambda: None)
    for k in range(2):
        for i in (1, 3, 7, 2, 8):
            do(net, f"r{i}: graceful {k}", lambda: start_again(net, i, "graceful"), 60)
            time.sleep(10)
    net.finish()
    time.sleep(62)
    end(net, others=(1, 2, 3, 7, 8))
    no_pause(net, 30)


@kept
def test_upgrade_indirect(lab):
    restart_edges(lab)


@kept
def test_upgrade_recursive(lab):
    restart_edges(lab, gateway=False, indirect=False)


def chain(lab, **more):
    """r1 - r4 - r2 - r6 - r3 is the way between two edges, with customers at r2 in the middle."""
    net = Union(lab)
    for i in net.routers:
        if i != 8:
            net.state[i].update(**more)
    for a, b in ((1, 5), (4, 5), (4, 6), (5, 7)):
        net.state[a]["costs"] = {**net.state[a]["costs"], b: 100}
        net.state[b]["costs"] = {**net.state[b]["costs"], a: 100}
    net.start_all()
    net.wait_for_all(60)
    time.sleep(3)
    return net


def short_failures(lab, **more):
    net = chain(lab, **more)
    net.begin([net.flow(*x) for x in (("red", 1, 3), ("blue", 1, 3), ("red", 3, 1), ("blue", 3, 1), ("v4", 3, 1), ("lo", 1, 3))], 0.01)
    do(net, "quiet", lambda: None)
    for k in range(3):
        for a, b in ((4, 2), (2, 6)):
            n, name = net.routers[a], net.names[a, b]
            do(net, f"link {a}-{b} down {k}", lambda: n.ip("link", "set", name, "down"), 20)
            time.sleep(6)
            do(net, f"link {a}-{b} up {k}", lambda: n.ip("link", "set", name, "up"), 20)
            time.sleep(6)
        for i in (2, 4):
            for p in ("ldp1", "o"):
                do(net, f"r{i}: restart {p} {k}", lambda: net.routers[i].cli(f"restart {p}"), 20)
                time.sleep(6)
        do(net, f"r2: stopped {k}", lambda: start_again(net, 2, "stopped"), 30)
        time.sleep(6)
    f = net.finish()
    end(net, others=(2,))


@kept
def test_short_failures(lab):
    short_failures(lab, sr=False)


@kept
def test_short_failures_sr(lab):
    short_failures(lab, ldp=False)


@kept
def test_middle_without_ldp(lab):
    """r1 - r4 - r2 - r6 - r3 is the way between two edges. All routers have LDP and segment routing. Then LDP goes away at r2, which
    is a router with customers, too. r4 puts its SID on packets in place of the label of LDP."""
    net = chain(lab)
    flows = [net.flow(*x) for x in (("red", 1, 3), ("blue", 1, 3), ("red", 3, 1), ("v4", 3, 1), ("lo", 1, 3))]
    net.begin(flows)
    do(net, "quiet", lambda: None)
    do(net, "r2: no ldp", lambda: net.set(2, ldp=False), 20)
    do(net, "r2: ldp again", lambda: net.set(2, ldp=True), 20)
    net.finish()
    end(net)


@kept
def test_middle_without_sr(lab):
    """The same chain, where everybody prefers segment routing, and r2 has LDP only, and then neither of them."""
    net = chain(lab, sr_preference=165)
    flows = [net.flow(*x) for x in (("red", 1, 3), ("blue", 1, 3), ("red", 3, 1), ("v4", 3, 1), ("lo", 1, 3))]
    net.begin(flows)
    do(net, "quiet", lambda: None)
    do(net, "r2: no sr", lambda: net.set(2, sr=False), 15)
    do(net, "r2: neither", lambda: net.set(2, ldp=False), 15)
    do(net, "r2: sr again", lambda: net.set(2, sr=True), 15)
    do(net, "r2: ldp again", lambda: net.set(2, ldp=True), 15)
    f = net.finish()
    end(net)


@kept
def test_border_without_labels(lab):
    """The range for LDP is full at the border router, so some networks have a path but no label there. The other provider
    has to hear of no way to them: with implicit null for our address, its packets come with the label of the VPN alone, which
    means something else here."""
    net = Union(lab)
    tiny = dict(ranges="label range tiny { start 500; length 2; };", ldp_range="label range tiny;")
    net.start_all()
    net.wait_for_all(60)
    net.begin([*net.usual_flows(), net.flow("blue", 8, 2), net.flow("red", 8, 1)])
    do(net, "quiet", lambda: None)
    do(net, "r3: few labels for LDP", lambda: net.set(3, **tiny), 10)
    do(net, "r3: many labels for LDP", lambda: net.set(3, ranges="", ldp_range=""), 30)
    do(net, "r3: no sr", lambda: net.set(3, sr=False), 30)
    do(net, "r3: few labels for LDP, no sr", lambda: net.set(3, **tiny), 10)
    net.finish()
    end(net)


def restart_beside_slow_links(lab, **protocols):
    """r5 is upgraded. Hellos of OSPF on its links are rare, as they are by default, except for that to r7, so the first thing which it
    knows again is a way over r7. Others still send packets to r5, so they would go in circles if it used that way."""
    net = Union(lab)
    for i in net.routers:
        if i != 8:
            net.state[i].update(**protocols)
    for i in (1, 3, 4, 6):
        net.state[i]["slow"] = (5,)
    net.state[5]["slow"] = (1, 3, 4, 6)
    net.start_all()
    net.wait_for_all(90)
    time.sleep(10)
    net.begin()
    do(net, "quiet", lambda: None)
    for k in range(3):
        do(net, f"r5: graceful {k}", lambda: start_again(net, 5, "graceful"), 60)
        time.sleep(12)
    f = net.finish()
    end(net, others=(5,))
    check(not f.loops(5), "packets went in circles")


@kept
def test_recovery_ldp(lab):
    restart_beside_slow_links(lab, sr=False)


@kept
def test_recovery_both(lab):
    restart_beside_slow_links(lab)


@kept
def test_recovery_sr(lab):
    restart_beside_slow_links(lab, ldp=False)


@kept
def test_reboot(lab):
    """A router is started again as a whole, and its daemon always begins with -R. Its kernel has no routes, so new ones must not wait for
    the end of a recovery, which needs them."""
    net = Union(lab)
    net.start_all()
    net.wait_for_all(60)
    time.sleep(8)
    net.begin(interval=0.05)
    do(net, "quiet", lambda: None)

    def reboot(*options):
        n = net.routers[1]
        n.stop()
        check(not n.ip("route", "show", "proto", "bird"), "routes are left")
        net.start(1, *options)

    do(net, "r1 reboots, without -R", reboot, 60)
    do(net, "r1 reboots, with -R", lambda: reboot("-R"), 60)
    net.finish()
    first, second = (max(net.table[f"r1 reboots, {x} -R"].values()) for x in ("without", "with"))
    check(second < first + 5000, f"no packets for {second / 1000:.0f} s with -R, and for {first / 1000:.0f} s without")
    end(net)


@kept
def test_new_meaning(lab):
    """A VPN has one label, then one for each network, and back. Others use the old ones for a moment, so they must not belong to another
    VPN at once. That is so where somebody takes labels directly, as LDP does at r1. At r8, only protocol `indirect` does."""
    net = Union(lab)
    net.state[8]["indirect"] = True
    net.start_all()
    net.wait_for_all(60)
    flows = [net.flow(*x) for x in (("red", 2, 1), ("blue", 3, 1), ("red", 1, 8), ("blue", 2, 8), ("red", 3, 8))]
    net.begin(flows, 0.005)
    for i in (1, 8):
        for k in range(6):
            do(net, f"r{i}: policy prefix {k}", lambda: net.set(i, policy="prefix"))
            do(net, f"r{i}: policy vrf {k}", lambda: net.set(i, policy="vrf"))
    net.finish()
    end(net)


def explicit_null(lab, **protocols):
    """IPv6 goes over the paths of IPv4, and the last router wants to have explicit null, which is that of IPv4. Linux takes a packet of
    IPv6 behind it for one of IPv4 and drops it, so services have labels of their own."""
    net = Union(lab)
    for i in net.routers:
        if i != 8:
            net.state[i].update(labelled6=True, **protocols)
    net.state[3]["tunnels"] = (tunnel(1),) if protocols["rsvp"] else ()
    net.start_all()
    net.wait_for_all(60)
    time.sleep(3)
    net.begin([net.flow("v4", 3, 1), net.flow("v6", 3, 1)])
    do(net, "quiet", lambda: None)
    do(net, "r1: explicit null", lambda: net.set(1, ldp_options="explicit null;", rsvp_options="explicit null;", sid_flags="explicit null;"), 5)
    # OSPF tells others after some seconds.
    time.sleep(8)
    net.finish()
    lost = net.table["r1: explicit null"]
    end(net)
    check(max(lost.values()) < 1000, f"milliseconds without packets: {lost}")


@kept
def test_ipv6_explicit_null_ldp(lab):
    explicit_null(lab, ldp=True, sr=False, rsvp=False)


@kept
def test_ipv6_explicit_null_sr(lab):
    explicit_null(lab, ldp=False, sr=True, rsvp=False)


@kept
def test_ipv6_explicit_null_rsvp(lab):
    explicit_null(lab, ldp=True, sr=True, rsvp=True)
