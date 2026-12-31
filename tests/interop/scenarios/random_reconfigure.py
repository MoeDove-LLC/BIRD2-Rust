"""Random changes of the configuration, while clients send commands and leave without
waiting for replies. Then the daemon has the same routes and protocols as another one which
starts with the last configuration. The seed is in BIRD_SEED, their number in BIRD_PROGRAMS."""

import os
import random
import re
import signal
import socket
import threading
import time

from netlab import Failure, check
from scenarios import rounds

HEAD = """router id 10.0.0.1;
protocol device { scan time 1; }
roa4 table roas;
attribute int mark;
"""
COMMANDS = """show route all; show route table all; show protocols all; show route filter f1 all; show route export p1;
show route where roa_check(roas, net, 1) != ROA_VALID; show route preexport p2; show route table t1 protocol s1; show symbols;
show route count; reload s1; reload in all; reload out p2; restart s2; disable p1; enable p1; restart b1; enable all; configure confirm;
show ospf state; show memory; dump routes "/dev/null"; eval 1 + 1""".replace("\n", " ").split("; ")


def configuration(rnd, *, resolved=False):
    """Tables connected by pipes to a tree, so no route has two ways."""
    one = lambda *x: rnd.choice(x)
    chance = lambda p, text: text if rnd.random() < p else ""
    text = HEAD + f"define MAX = {rnd.randrange(16, 33)};\nfunction good(int n) -> bool {{ if n > 1 then mark = n; return net.len <= MAX; }}\n"
    for i in range(3):
        change = one("", "bgp_med = 5;", f"bgp_community.add((1, {rnd.randrange(5)}));")
        roa = chance(0.4, f"if roa_check(roas, net, {rnd.randrange(3)}) = ROA_INVALID then reject;")
        text += f"filter f{i} {{ if ! good({rnd.randrange(4)}) then reject; {roa} {change} accept; }}\n"
    policy = lambda: one("all", "all", "none", f"filter f{rnd.randrange(3)}", f"where net.len < {rnd.randrange(16, 33)}", "where mark > 1")
    tables = ["master4"] + [f"t{i}" for i in range(4) if rnd.random() < 0.7]
    text += "".join(f"ipv4 table {t} {one('', 'sorted', '{ trie; }', '{ gc threshold 5; gc period 1 s; }')};\n" for t in tables[1:])
    # Exercise missing recursive paths during churn. In the final cross-version
    # comparison every lookup must succeed, as the two daemons rank failures
    # differently. The failed lookup has a separate, two-sided test in repairs.
    igp = ""
    if resolved:
        text += "ipv4 table underlay; protocol static support { ipv4 { table underlay; }; route 10.0.0.0/13 via 10.9.0.2; }\n"
        igp = "igp table underlay;"
    protocols = []
    for i in range(6):
        nets = {f"10.{rnd.randrange(6)}.{rnd.randrange(3) * 8}.0/{one(21, 24, 30)}" for _ in range(rnd.randrange(30))}
        via = lambda: one("blackhole", f"via 10.9.0.{rnd.randrange(2, 9)}", f"recursive 10.{rnd.randrange(6)}.0.1", 'via "eth1"')
        routes = " ".join(f"route {n} {via()} {chance(0.3, f'{{ mark = {rnd.randrange(4)}; }}')};" for n in sorted(nets))
        kept = chance(0.3, "import keep filtered;")
        channel = f"ipv4 {{ table {one(*tables)}; preference {100 + rnd.randrange(9) * 10 + i}; import {policy()}; {kept} }};"
        protocols.append(chance(0.7, f"protocol static s{i} {{ {chance(0.1, 'disabled;')} {channel} {igp} {routes} }}"))
    roas = "".join(f" route 10.{rnd.randrange(6)}.0.0/16 max {rnd.randrange(16, 25)} as {rnd.randrange(3)};" for _ in range(6))
    protocols.append(chance(0.8, f"protocol static rs {{ roa4 {{ table roas; }};{roas} }}"))
    for i, t in enumerate(tables[1:]):
        above = one(*tables[: i + 1])
        protocols.append(chance(0.7, f"protocol pipe p{i} {{ table {t}; peer table {above}; import {policy()}; export {policy()}; }}"))
    for i in range(2):
        channel = f"ipv4 {{ table {one(*tables)}; import {policy()}; export {policy()}; {one('', 'export table;')} }};"
        protocols.append(chance(0.5, f"protocol bgp b{i} {{ local 10.9.0.1 as 1; neighbor 10.9.0.{50 + i} as 2; {channel} }}"))
    area = f"area {rnd.randrange(2)} {{ interface \"eth*\" {{ stub {one('yes', 'no')}; cost {rnd.randrange(1, 9)}; }}; }};"
    protocols.append(chance(0.5, f"protocol ospf o1 {{ ipv4 {{ table {one(*tables)}; import {policy()}; export {policy()}; }}; {area} }}"))
    protocols.append(chance(0.5, f"protocol direct d1 {{ ipv4 {{ import {policy()}; }}; interface \"{one('eth*', 'eth0')}\"; }}"))
    rnd.shuffle(protocols)
    return text + "\n".join(p for p in protocols if p) + "\n"


def client(node, rnd, stop):
    """Sessions which may end in the middle of a reply."""
    while not stop.is_set():
        try:
            with socket.socket(socket.AF_UNIX) as s:
                s.settimeout(20)
                s.connect(node.path("ctl"))
                f = s.makefile("rw", newline="\n")
                node._reply(f)
                for _ in range(rnd.randrange(1, 6)):
                    f.write(rnd.choice(COMMANDS) + "\n")
                    f.flush()
                    if rnd.random() < 0.15:
                        break
                    node._reply(f)
        except (OSError, Failure):
            time.sleep(0.01)


def state(node):
    """All routes, and states of protocols, without times."""
    clean = lambda t: re.sub(r"\s+", " ", re.sub(r"\d\d:\d\d:\d\d\.\d+|\d{4}-\d\d-\d\d", "", t))
    routes, table, prefix = [], "", ""
    for code, t in node.route_reply("table all all"):
        if t.startswith("Table "):
            table = t
        elif code == 1007 and t and not t.startswith("\t"):
            # Alternatives omit the prefix. Keep each path's attributes with its header.
            if not t.startswith(" "):
                prefix = t.split()[0]
            routes.append([table, prefix, clean(t)])
        elif routes and t:
            routes[-1].append(clean(t))
    protocols = [" ".join(row[:4]) for row in node.protocol_rows()]
    return sorted("\n".join([*r[:3], *sorted(r[3:])]) for r in routes), sorted(protocols)


def test_same_as_fresh(lab, a, b):
    steps = rounds("BIRD_PROGRAMS", 100)
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))
    changed, fresh = lab.node("n1"), lab.node("n2")
    for n in (changed, fresh):
        for name, addr in (("eth0", "10.9.0.1/24"), ("eth1", "10.9.1.1/24")):
            n.ip("link", "add", name, "type", "dummy")
            n.ip("addr", "add", addr, "dev", name)
            n.ip("link", "set", name, "up")
    changed.start(a, configuration(rnd))
    stop = threading.Event()
    clients = [threading.Thread(target=client, args=(changed, random.Random(rnd.random()), stop)) for _ in range(3)]
    for t in clients:
        t.start()
    try:
        for _ in range(steps):
            kind, config = rnd.random(), configuration(rnd)
            if kind < 0.7:
                changed.reconfigure(config, rnd.choice(["configure", "configure", "configure soft", "configure timeout 1"]))
            elif kind < 0.85:
                changed.write("bird.conf", f'log "{changed.path("bird.log")}" all;\n' + config)
                changed.proc.send_signal(signal.SIGHUP)
            elif kind < 0.93:
                changed.cli("configure undo")
            else:
                changed.reconfigure("nonsense;")
            if rnd.random() < 0.2:
                changed.ip("link", "set", "eth1", rnd.choice(["down", "up"]))
            time.sleep(rnd.random() * 0.05)
    finally:
        stop.set()
        for t in clients:
            t.join()
    changed.ip("link", "set", "eth1", "up")

    final = configuration(rnd, resolved=True)
    done = lambda: changed.cli("configure status")[0][0] == 3
    lab.wait(done, 20, "the end of reconfiguration")
    check(changed.reconfigure(final)[-1][0] in (3, 4), "the last configuration is not accepted")
    lab.wait(done, 20, "the end of the last reconfiguration")
    # Commands have changed states, `configure soft` has left old routes.
    changed.cli("enable all")
    for name in re.findall(r"protocol \w+ (\w+) \{ disabled", final):
        changed.cli(f"disable {name}")
    changed.cli("reload all")
    fresh.start(b, final)
    expected = lambda: state(changed) == state(fresh)
    try:
        lab.wait(expected, 20, "the same state")
    except Failure:
        for x, y in zip(state(changed), state(fresh)):
            more, less = [t for t in x if t not in y], [t for t in y if t not in x]
            check(not more and not less, f"after changes {more[:3]}, after a start {less[:3]}\n{final}")
    return f"{steps} changes, {len(state(fresh)[0])} networks, {len(changed.log().splitlines())} lines of log"


# Crashes of the original after unusual orders of events are not interesting.
test_same_as_fresh.new_only = True
