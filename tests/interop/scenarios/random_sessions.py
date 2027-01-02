"""Random changes of the configuration of a router with sessions of BGP whose neighbor restarts gracefully
again and again. Tables of RPKI data are replaced, filters use them through functions, and channels of one
session share a table. At the end, the router has the same routes as one which has just started. The seed is
in BIRD_SEED, the number of changes in BIRD_PROGRAMS."""

import os
import random
import re
import signal
import time

from netlab import Failure, check

NEIGHBOR = """router id 2.2.2.2;
protocol device {{ }}
ipv4 table other;
{routes}
protocol bgp b1 {{ local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001; connect delay time 0; connect retry time 1;
  error wait time 1, 1; graceful restart; long lived graceful restart;
  ipv4 {{ import all; export where source = RTS_STATIC; }};
  ipv4 multicast {{ table other; import all; export where source = RTS_STATIC; }};
}}
"""


def neighbor(rnd):
    def static(name, table):
        nets = {f"10.{rnd.randrange(4)}.{rnd.randrange(3) * 8}.0/{rnd.choice((16, 21, 24))}" for _ in range(rnd.randrange(1, 12))}
        nets = {n if not n.endswith("/16") else re.sub(r"\.\d+\.0/", ".0.0/", n) for n in nets}
        attrs = lambda: rnd.choice(("", "bgp_med = 3;", "bgp_path.prepend(65003);", "bgp_community.add((65535, 7));", "bgp_community.add((1, 1));"))
        return f"protocol static {name} {{ ipv4 {{ table {table}; }}; " + " ".join(f"route {n} blackhole {{ {attrs()} }};" for n in sorted(nets)) + " }"

    return NEIGHBOR.format(routes=static("s1", "master4") + "\n" + static("s2", "other"))


def router(rnd, final=False):
    one = lambda *x: rnd.choice(x)
    chance = lambda p, text: text if rnd.random() < p else ""
    option = lambda: one("", "", "{ sorted; }", "{ trie; }", "{ trie; sorted; }")
    text = f"""router id 1.1.1.1;
protocol device {{ }}
roa4 table r1 {{ min settle time 1 ms; max settle time 5 ms; {one("", "sorted;", "trie;")} }};
roa4 table r2 {{ min settle time 1 ms; max settle time 5 ms; {one("", "sorted;", "trie;")} }};
aspa table a1 {{ min settle time 1 ms; max settle time 5 ms; {one("", "sorted;")} }};
ipv4 table t1 {option()};
ipv4 table t2 {option()};
function inner(int asn) -> bool {{ return roa_check({one("r1", "r2")}, net, asn) != ROA_INVALID; }}
function outer() -> bool {{ if ! inner({one(65002, 65002, 7)}) then return false; return {one("true", "roa_check(r1) != ROA_INVALID", "aspa_check(a1, bgp_path, true) != ASPA_INVALID")}; }}
filter f0 {{ if outer() then accept; reject; }}
filter f1 {{ bgp_med = {rnd.randrange(3)}; if outer() then accept; reject; }}
filter f2 {{ if net.len > {rnd.randrange(16, 25)} then reject; accept; }}
filter f3 {{ if source = RTS_BGP && ! outer() then reject; accept; }}
"""
    roas = lambda: " ".join(f"route 10.{rnd.randrange(4)}.0.0/16 max {one(16, 21, 24)} as {one(65002, 65002, 7)};" for _ in range(rnd.randrange(6)))
    policy = lambda: one("all", "filter f0", "filter f0", "filter f1", "filter f2", "filter f3")
    text += f"protocol static rs1 {{ {chance(0.1, 'disabled;')} roa4 {{ table r1; }}; {roas()} }}\n"
    text += f"protocol static rs2 {{ roa4 {{ table r2; }}; {roas()} }}\n"
    text += f"protocol static as1 {{ aspa {{ table a1; }}; route aspa 65003 {one('transit', 'providers 65002')}; }}\n"
    text += f"protocol pipe p1 {{ table t1; peer table master4; export {policy()}; import none; }}\n"
    text += f"protocol aggregator {{ table master4; peer table t2; export {policy()}; aggregate on net; merge by {{ for route r in routes do {{ if roa_check(r2, r.net, 65002) != ROA_INVALID then accept; }} reject; }}; }}\n"
    channel = lambda: f"{one('import table;', 'import table;', 'import table;', '')} import {policy()}; {chance(0.2, 'import keep filtered;')} {chance(0.2, 'export table;')} export {one('none', 'filter f0', 'where net.len < 24')}; {chance(0.1, 'rpki reload off;')}"
    table = one("table t1;", "table t1;", "")
    text += f"""protocol bgp b1 {{ local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; passive; error wait time 1, 1;
  graceful restart; long lived graceful restart; max graceful restart time {one(1, 2, 60)}; {chance(0.1 if not final else 0, 'disabled;')}
  ipv4 {{ {table} {channel()} }};
  ipv4 multicast {{ {one(table, "table t1;")} {channel()} }};
}}
"""
    return text


def state(node):
    clean = lambda t: re.sub(r"\s+", " ", re.sub(r"\d\d:\d\d:\d\d\.\d+|\d{4}-\d\d-\d\d", "", t))
    routes, table, net = [], "", ""
    for code, t in node.cli("show route table all all"):
        if t.startswith("Table "):
            table = t
        elif code == 1007 and t:
            if t[:1].strip():
                net = t.split(" ")[0]
            # Which of equal routes is the best one depends on their age.
            routes.append([table, net, clean(t.removeprefix(net)).replace(" *", "")])
        elif routes and t:
            routes[-1].append(clean(t))
    return sorted("\n".join(r) for r in routes)


def test_same_as_fresh(lab, a, b):
    seed = int(os.environ.get("BIRD_SEED", 1))
    rnd = random.Random(seed)
    nodes = [(lab.node(f"r{i}"), lab.node(f"p{i}")) for i in range(2)]
    for r, p in nodes:
        lab.link(r, p, ("192.0.2.1/24", "192.0.2.2/24"), names=("eth0", "eth0"))
    (r, p), (fresh, q) = nodes
    r.start(a, router(rnd))
    other = neighbor(rnd)
    p.start(b, other)
    history = []
    for _ in range(int(os.environ.get("BIRD_PROGRAMS", 60))):
        kind = rnd.random()
        if kind < 0.45:
            command = rnd.choice(("configure", "configure", "configure", "configure soft", "configure timeout 1"))
            reply = r.reconfigure(router(rnd), command)
            history.append(f"{command}: {reply[-1]}")
        elif kind < 0.55:
            history.append(f"undo: {r.cli('configure undo')[-1]}")
        elif kind < 0.65:
            history.append(rnd.choice(("reload in all", "reload out all", "restart b1", "restart rs1", "restart rs2", "disable b1", "enable b1", "restart p1", "disable rs1", "enable rs1")))
            r.cli(history[-1])
        elif kind < 0.85:
            # A restart of the neighbor, perhaps with other routes
            if p.proc and p.proc.poll() is None:
                p.proc.send_signal(signal.SIGKILL)
                p.proc.wait()
                p.proc = None
                history.append("neighbor killed")
            else:
                other = neighbor(rnd)
                # With `-R`, it asks others to keep its routes until it has announced them again.
                p.start(b, other, *rnd.choice(((), ("-R",), ("-R",), ("-R",))))
                history.append("neighbor started")
        elif p.proc:
            other = neighbor(rnd)
            p.reconfigure(other)
            history.append("neighbor changed")
        time.sleep(rnd.choice((0, 0, 0.02, 0.1, 0.5)))
        check(r.proc.poll() is None, f"the daemon has ended with {r.proc.poll()}:\n" + open(r.path("stderr")).read()[-3000:])
    done = lambda: r.cli("configure status")[0][0] == 3
    lab.wait(done, 20, "the end of reconfigurations after " + "\n".join(history[-15:]))
    final = router(rnd, final=True)
    check(r.reconfigure(final)[-1][0] in (3, 4), "the last configuration is not accepted")
    lab.wait(done, 20, "the end of the last reconfiguration after " + "\n".join(history[-15:]))
    r.cli("enable all")
    if "protocol static rs1 { disabled;" in final:
        r.cli("disable rs1")
    if not p.proc:
        p.start(b, other)
    fresh.start(a, final)
    q.start(b, other)
    for n in (r, fresh):
        lab.wait_up(n, "b1", "Established", 40)
    try:
        lab.wait(lambda: state(r) == state(fresh), 15, "the same state")
    except Failure:
        before = state(r)
        r.cli("reload in all")
        time.sleep(1)
        x, y = state(r), state(fresh)
        more, less = [t for t in before if t not in y], [t for t in y if t not in before]
        check(False, f"seed {seed}: after changes {more[:4]}, after a start {less[:4]}; a reload {'helps' if x == y else 'does not help'}\n" + "\n".join(history[-25:]) + "\n" + final)
    errors = [l for l in r.log().splitlines() if "<BUG>" in l or "still has some routes" in l]
    check(not errors, f"{errors[:5]}")
    return f"{len(history)} changes, {len(state(r))} routes"


test_same_as_fresh.new_only = True
test_same_as_fresh.weight = 2
