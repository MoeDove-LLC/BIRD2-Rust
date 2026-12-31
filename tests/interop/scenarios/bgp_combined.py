"""Two features of BGP sessions used together, and bursts of events."""

import os
import random
import re
import signal
import time

from netlab import Failure, check
from scenarios import bgp
from scenarios.bgp_state import UNNUMBERED, UP, edited, is_down, restart, start, up, wait_log

GR = "graceful restart on; graceful restart time 60;"
ACTIVE = "Neighbor graceful restart active"


def is_restarting(n, proto="b1"):
    return ACTIVE in n.show(f"show protocols all {proto}")


def test_groups_of_interfaces(lab, a, b):
    """The same range of neighbors on different interfaces belongs to different protocols. In
    the original, only the first of them works."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"), names=("up1", "to-n1"))
    lab.link(n1, n3, ("fe80::1/64", "fe80::2/64"), names=("down1", "to-n1"))
    conf = """
router id 1.1.1.1;
protocol device { scan time 1; }
template bgp t { local as 65001; neighbor range fe80::/64 external; strict bind; hold time 9; ipv6 { import all; export none; }; }
protocol bgp ups from t { interface range "up*"; dynamic name "u"; }
protocol bgp downs from t { interface range "down*"; dynamic name "d"; ipv6 { import filter { bgp_med = 5; accept; }; }; }
"""
    n1.start(a, conf)
    for n, i in ((n2, 2), (n3, 3)):
        n.start(b, LINK_LOCAL.format(id=f"{i}.{i}.{i}.{i}", n=i) + "protocol bgp b1 from common { local fe80::2; neighbor fe80::1%'to-n1' external; }\n")
    up(lab, n1, proto="u1")
    up(lab, n1, proto="d1")
    lab.wait(lambda: set(n1.routes("protocol u1")) == {"2001:db8:2::/48"} and set(n1.routes("protocol d1")) == {"2001:db8:3::/48"}, 10, "routes")
    # One group takes over interfaces of the other one.
    n1.reconfigure(edited(conf, ('"down*"; dynamic', '"other*"; dynamic'), ('"up*"', '"up*", "down*"')))
    lab.wait(lambda: n1.proto_state("d1")[0] is None, 10, "removal")
    up(lab, n1, proto="u2")
    n1.reconfigure(conf)
    lab.wait(lambda: n1.proto_state("u2")[0] is None, 10, "removal")
    up(lab, n1, proto="d1")
    up(lab, n1, proto="u1")


LINK_LOCAL = """
router id {id};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{n}.0.0/16 blackhole; }}
protocol static s6 {{ ipv6; route 2001:db8:{n}::/48 blackhole; }}
template bgp common {{
  local as 6500{n};
  hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2; graceful restart on;
  ipv4 {{ import all; export where source = RTS_STATIC; extended next hop; }};
  ipv6 {{ import all; export where source = RTS_STATIC; }};
}}
"""


def test_same_link_local_addresses(lab, a, b):
    """Two neighbors with the same address on different interfaces, and other passwords."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    lab.link(n1, n3, ("fe80::1/64", "fe80::2/64"))
    session = "protocol bgp {name} from common {{ local fe80::{own}; neighbor fe80::{other}%'{iface}' external; authentication md5; password \"{pw}\"; strict bind; }}\n"
    c1 = LINK_LOCAL.format(id="1.1.1.1", n=1)
    c1 += session.format(name="b2", own=1, other=2, iface="to-n2", pw="first")
    c1 += session.format(name="b3", own=1, other=2, iface="to-n3", pw="second")
    conf = lambda i, pw: LINK_LOCAL.format(id=f"{i}.{i}.{i}.{i}", n=i) + session.format(name="b1", own=2, other=1, iface="to-n1", pw=pw)
    n1.start(a, c1)
    n2.start(b, conf(2, "first"))
    n3.start(b, conf(3, "wrong"))
    up(lab, n1, proto="b2")
    up(lab, n2)
    time.sleep(3)
    check(is_down(n1, "b3") and is_down(n3), "session with a wrong password")
    n3.reconfigure(conf(3, "second"))
    up(lab, n1, proto="b3")
    up(lab, n3)
    for p, i in (("b2", 2), ("b3", 3)):
        lab.wait(lambda: {f"10.{i}.0.0/16", f"2001:db8:{i}::/48"} == set(n1.routes(f"protocol {p}")), 10, "routes")
        s = n1.show(f"show route protocol {p}")
        check(len(re.findall(rf"via fe80::2 on to-n{i}", s)) == 2, s)
    # Another password for one of them does not touch the other one.
    since = n1.show("show protocols b3").splitlines()[-1].split()[4]
    n1.reconfigure(c1.replace("first", "third"))
    n2.reconfigure(conf(2, "third"))
    lab.wait(lambda: is_down(n1, "b2"), 5, "restart")
    up(lab, n1, proto="b2")
    check(n1.show("show protocols b3").splitlines()[-1].split()[4] == since, n1.show("show protocols"))
    # The restart of one neighbor does not touch the other one either.
    restart(n3, b, conf(3, "second"), "-R")
    lab.wait(lambda: is_restarting(n1, "b3") or not is_down(n1, "b3"), 5, "restart")
    check(not is_restarting(n1, "b2") and "10.3.0.0/16" in n1.routes("protocol b3"), n1.show("show protocols all"))
    up(lab, n1, proto="b3")
    lab.wait(lambda: not is_restarting(n1, "b3"), 10, "end of the restart")


def test_restart_at_a_limit(lab, a, b):
    """Stale routes which come again are not counted twice."""
    routes = "protocol static more { ipv4; route 10.2.1.0/24 blackhole; route 10.2.2.0/24 blackhole; route 10.2.3.0/24 blackhole; }\n"
    # Connections of both sides at the same moment might look like one more restart.
    n1, n2, c1, c2 = start(lab, a, b, opts1=GR + " passive;", opts2=GR)
    limits = "ipv4 { receive limit 5 action disable; import limit 5 action disable;"
    c1, c2 = edited(c1, ("  ipv4 {", "  " + limits)), c2 + routes
    n1.reconfigure(c1)
    n2.reconfigure(c2)
    up(lab, n1, n2)
    nets = lambda: {n for n in n1.routes("protocol b1") if n.startswith("10.2.")}
    lab.wait(lambda: len(nets()) == 4, 10, "routes")
    for _ in range(3):
        restart(n2, b, c2, "-R")
        up(lab, n1, n2)
        lab.wait(lambda: not is_restarting(n1), 10, "end of the restart")
        time.sleep(0.5)
        check(len(nets()) == 4 and not is_down(n1), n1.show("show protocols all b1"))
    # Another route is too much, as the old ones are there until the end of the restart.
    restart(n2, b, c2.replace("10.2.3.0/24", "10.2.4.0/24"), "-R")
    lab.wait(lambda: n1.proto_state("b1")[0] == "down", 15, "disabled protocol")
    check("Route limit exceeded" in n1.show("show protocols all b1"), n1.show("show protocols all b1"))
    check(not nets(), "routes stay after a limit")


def test_long_lived_by_a_timeout(lab, a, b):
    """The neighbor stops responding, its routes become long-lived stale. Commands during that."""
    opts = "/* as original */ hold time 3; graceful restart on; graceful restart time 1; long lived graceful restart on; long lived stale time 60;"
    n1, n2, c1, c2 = start(lab, a, b, opts1=opts, opts2=opts)
    route = lambda: "\n".join(n1.routes("protocol b1 all").get("10.2.0.0/16", []))
    is_stale = lambda: "(65535,6)" in route()

    def freeze():
        up(lab, n1, n2)
        lab.wait(lambda: route() and not is_stale(), 10, "fresh route")
        n2.proc.send_signal(signal.SIGSTOP)
        lab.wait(is_stale, 20, "long-lived stale route")
        check("Neighbor GR:    Long-lived" in n1.show("show protocols all b1"), n1.show("show protocols all b1"))

    try:
        freeze()
        # Another filter is used for them too, if it can be.
        n1.cli("reload in b1")
        n1.cli("reload out b1")
        n1.cli("reload b1")
        time.sleep(0.5)
        check(is_stale(), "routes are lost: " + n1.show("show protocols all b1"))
        n1.reconfigure(edited(c1, ("hold time 3;", "hold time 4;")))
        lab.wait(lambda: not route(), 5, "flush by the restart")
        n2.proc.send_signal(signal.SIGCONT)
        for cmd in ("disable b1", "restart b1"):
            freeze()
            n1.cli(cmd)
            lab.wait(lambda: not route(), 5, f"flush by {cmd}")
            check(not is_restarting(n1) or a == "ref", n1.show("show protocols all b1"))
            n1.cli("enable b1")
            n2.proc.send_signal(signal.SIGCONT)
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
    finally:
        n2.proc.send_signal(signal.SIGCONT)


def test_bursts_of_commands(lab, a, b):
    """Many commands at once, for both routers."""
    n1, n2, c1, c2 = start(lab, a, b, opts1=GR, opts2=GR)
    up(lab, n1, n2)
    bursts = [
        ["restart b1"] * 5,
        ["disable b1", "enable b1"] * 5,
        ["disable b1", "enable b1", "restart b1", "reload in b1", "reload out b1", "reload b1", "disable b1", "enable b1"],
        ["restart b1", "configure", "configure", "configure undo", "restart b1", "configure"],
        ["disable b1", "configure", "restart b1", "enable b1", "configure soft", "reload in all", "restart all"],
        ["restart all", "disable all", "enable all", "configure"],
        ["disable s4", "restart b1", "enable s4", "reload out b1", "disable b1", "enable b1"],
    ]
    for i, burst in enumerate(bursts):
        for n in (n1, n2) if i % 2 else (n1,):
            n.session(burst)
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
    lab.wait(lambda: not is_restarting(n1) and not is_restarting(n2), 10, "end of restarts")


def test_restarts_at_once(lab, a, b):
    """Both routers connect at the same time, so there are collisions."""
    quick = "debug { events }; connect delay time 0; connect retry time 1; error wait time 1, 1;"
    n1, n2, *_ = start(lab, a, b, opts1=quick, opts2=quick)
    for _ in range(8):
        up(lab, n1, n2)
        for n in (n1, n2):
            n.cli("restart b1")
    up(lab, n1, n2)
    time.sleep(2)
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)
    for n in (n1, n2):
        out = n.run("ss", "-Htn", "state", "established")
        check(len(out.splitlines()) == 1, out)
    return f"{sum(n.log().count('collision') for n in (n1, n2))} collisions"


def test_ttl_security_over_hops(lab, a, b):
    """TTL security of a multihop session through a router, for both address families."""
    n1, n2, r = lab.node("n1"), lab.node("n2"), lab.node("r")
    lab.link(n1, r, ("10.0.1.1/24", "10.0.1.2/24"), ("fd01::1/64", "fd01::2/64"))
    lab.link(n2, r, ("10.0.2.1/24", "10.0.2.2/24"), ("fd02::1/64", "fd02::2/64"))
    conf = """
router id {i}.{i}.{i}.{i};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{i}{i}.0.0/16 blackhole; }}
template bgp t {{
  multihop {hops}; ttl security; hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2;
  authentication md5; password "x";
  ipv4 {{ import all; export where source = RTS_STATIC; extended next hop; }};
}}
protocol bgp v4 from t {{ local 10.0.{i}.1 as 6500{i}; neighbor 10.0.{j}.1 as 6500{j}; }}
protocol bgp v6 from t {{ local fd0{i}::1 as 6500{i}; neighbor fd0{j}::1 as 6500{j}; }}
"""
    for n, i, j in ((n1, 1, 2), (n2, 2, 1)):
        n.ip("route", "add", "default", "via", f"10.0.{i}.2")
        n.ip("-6", "route", "add", "default", "via", f"fd0{i}::2")
    n1.start(a, conf.format(i=1, j=2, hops=2))
    n2.start(b, conf.format(i=2, j=1, hops=2))
    for p in ("v4", "v6"):
        up(lab, n1, n2, proto=p)
    # The router in the middle is one hop too many.
    n1.reconfigure(conf.format(i=1, j=2, hops=1))
    time.sleep(6)
    for p in ("v4", "v6"):
        check(is_down(n1, p), n1.show(f"show protocols all {p}"))


def test_restart_of_a_discovered_neighbor(lab, a, b):
    """The neighbor is not in the neighbor table any more: it says so itself when it stops for
    a planned restart, otherwise its last advertisement expires. Its routes are kept anyway."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    # Routes of all neighbors have to be known before they are announced, but nobody knows how
    # many neighbors will come. The original announces them at once.
    conf = "graceful restart wait 5;\n" + edited(UNNUMBERED, ("hold time 9;", "hold time 9; " + GR))
    n1.start(a, conf.format(n=1))
    n2.start(b, conf.format(n=2))
    nets = {"10.2.0.0/16", "2001:db8:2::/48"}
    has = lambda: set(n1.routes("protocol auto_01")) == nets
    for is_planned in (True, False):
        up(lab, n1, proto="auto_01")
        up(lab, n2, proto="auto_01")
        lab.wait(has, 10, "routes")
        lab.wait(lambda: not is_restarting(n1, "auto_01"), 15, "end of the restart")
        if is_planned:
            n2.cli("graceful restart")
            n2.proc.wait(10)
            n2.proc = None
        else:
            n2.stop(signal.SIGKILL)
            os.unlink(n2.path("ctl"))
        lab.wait(lambda: "fe80::" not in n1.show("show route table peers"), 15, "loss of the neighbor")
        time.sleep(1)
        check(is_restarting(n1, "auto_01") and has(), n1.show("show protocols all auto_01"))
        n2.start(b, conf.format(n=2), "-R")
    up(lab, n1, proto="auto_01")
    lab.wait(lambda: not is_restarting(n1, "auto_01"), 15, "end of the restart")
    lab.wait(has, 10, "routes")


def test_restart_with_spawned_protocols(lab, a, b):
    """The restarted router has a dynamic BGP. Its neighbor keeps the routes until they come
    again."""
    n1, n2, _, c2 = bgp.pair(lab, a, b, start=False)
    # Who does not come in the restart time is not waited for.
    c1 = bgp.DYNAMIC.format(opts=GR.replace("time 60", "time 3"))
    c2 = edited(c2, ("hold time 9;", "hold time 9; debug { routes, events }; " + GR))
    n1.start(a, c1)
    n2.start(b, c2)
    up(lab, n2)
    nets = {"10.1.0.0/16"}
    lab.wait(lambda: set(n2.routes("protocol b1")) == nets, 10, "routes")
    for _ in range(2):
        restart(n1, a, c1, "-R")
        up(lab, n2)
        lab.wait(lambda: not is_restarting(n2), 10, "end of the restart")
        s = n2.show("show protocols all b1").split("Neighbor capabilities")[1]
        check("Restart recovery" in s and re.search(r"AF preserved: +ipv4", s), s)
    check(set(n2.routes("protocol b1")) == nets, "routes")
    check(" removed " not in n2.log(), n2.log())


def test_restart_of_a_neighbor_which_does_not_return(lab, a, b):
    """The spawned protocol is removed in the end."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("fe80::1/64", "fe80::2/64"))
    conf = edited(UNNUMBERED, ("hold time 9;", "hold time 9; graceful restart on; graceful restart time 4; long lived graceful restart on; long lived stale time 5;"))
    n1.start(a, conf.format(n=1))
    n2.start(b, conf.format(n=2))
    up(lab, n1, proto="auto_01")
    lab.wait(lambda: n1.routes("protocol auto_01"), 10, "routes")
    # When the neighbor connects before its first advertisement comes, the protocol is spawned by the
    # connection, and it stays for good unless the neighbor has been found and is lost.
    lab.wait(lambda: "fe80::" in n1.show("show route table peers"), 15, "the neighbor in the table")
    n2.cli("graceful restart")
    n2.proc.wait(10)
    n2.proc = None
    lab.wait(lambda: "Neighbor GR:    Long-lived" in n1.show("show protocols all auto_01"), 10, "long-lived restart")
    check(n1.routes("protocol auto_01"), "routes are lost")
    lab.wait(lambda: n1.proto_state("auto_01")[0] is None, 15, "removal")
    check("10.2.0.0/16" not in n1.routes(), "routes stay")


test_groups_of_interfaces.new_only = True
test_restart_with_spawned_protocols.new_only = True
test_restart_of_a_neighbor_which_does_not_return.new_only = True


# Options for `test_random_events`, the first of each line is used most often.
OPTIONS = [
    ["graceful restart on;", "", "graceful restart off;", "graceful restart on; graceful restart time 1;", "graceful restart on; min graceful restart time 3; max graceful restart time 4;"],
    ["long lived graceful restart on; long lived stale time 9;", "long lived graceful restart aware;", "long lived stale time 0;"],
    ["", "bfd;", "bfd graceful;"],
    ["", "passive;"],
    ["", "enable route refresh off;", "enable enhanced route refresh off;", "enable extended messages;"],
    ["", "connect delay time 0;", "connect delay time 3;"],
    ["", "check link no;", "disable after cease { connection rejected };"],
    ["", "authentication md5; password \"a\";"],
]
CHANNEL = [
    ["", "import table;", "export table;", "import table; export table;"],
    ["", "graceful restart off;", "long lived graceful restart off;"],
    ["", "add paths;", "add paths rx;"],
    ["", "import filter { bgp_local_pref = 7; accept; };"],
]


def test_random_events(lab, a, b):
    """Restarts, losses of the link, frozen daemons, commands and changes of options in any
    order. All routes and nothing else are there in the end. For a longer test, there are
    the variables BGP_ROUNDS and BGP_SEED."""
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("BGP_ROUNDS", 2), ("BGP_SEED", 1)))
    n1, n2, *base = bgp.pair(lab, a, b, start=False)
    base = ['protocol bfd { interface "*" { interval 100 ms; multiplier 3; }; }\n' + c for c in base]
    nodes, impls, confs, history = (n1, n2), (a, b), ["", ""], []
    nets = [{"4": set(), "6": set()}, {"4": set(), "6": set()}]
    rnd = random.Random(seed)

    def options(lists):
        return " ".join(rnd.choice(x[1:]) if rnd.random() < 0.35 else x[0] for x in lists)

    def configure(i, is_shared=None):
        """New options and routes; the password has to be the same on both sides."""
        opts = [options(OPTIONS[:-1]) + (is_shared or ""), options(CHANNEL)]
        if "graceful restart off;" in opts[0]:
            opts[0] = re.sub(r"long lived .*?;", "", opts[0])
        if i and "passive;" in confs[0]:
            opts[0] = opts[0].replace("passive;", "")
        text = edited(base[i], ("hold time 9;", "hold time 6; debug { states, events };" + opts[0]))
        text = text.replace("import all;", "import all; " + opts[1])
        for kind, net in (("4", "10.10%d.%d.0/24"), ("6", "2001:db8:10%d:%d::/64")):
            nets[i][kind] = {net % (i, k) for k in rnd.sample(range(1, 10), rnd.choice([0, 1, 5]))}
            routes = "".join(f"route {n} blackhole; " for n in sorted(nets[i][kind]))
            text += f"protocol static more{kind} {{ ipv{kind}; {routes} }}\n"
        confs[i] = text
        history.append(f"{nodes[i].name}: {opts} {nets[i]}")

    def step():
        i = rnd.randrange(2)
        n = nodes[i]
        what = rnd.choice(["kill", "kill", "planned", "quit", "freeze", "link", "command", "command", "configure", "configure", "wait"])
        history.append(f"{n.name}: {what}")
        if what in ("kill", "planned", "quit"):
            if what == "kill":
                n.stop(signal.SIGKILL)
                os.unlink(n.path("ctl"))
            else:
                n.cli("graceful restart" if what == "planned" else "down")
                n.proc.wait(20)
            time.sleep(rnd.choice([0, 0, 1, 5]))
            if rnd.random() < 0.3:
                configure(i)
            n.start(impls[i], confs[i], *(["-R"] if rnd.random() < 0.7 else []))
        elif what == "freeze":
            n.proc.send_signal(signal.SIGSTOP)
            time.sleep(rnd.choice([0.5, 2, 9]))
            n.proc.send_signal(signal.SIGCONT)
        elif what == "link":
            n.ip("link", "set", "dev", "to-n2" if i == 0 else "to-n1", "down")
            time.sleep(rnd.choice([0.1, 1, 8]))
            n.ip("link", "set", "dev", "to-n2" if i == 0 else "to-n1", "up")
            if i == 0:
                n.ip("addr", "replace", "2001:db8::1/64", "dev", "to-n2")
            else:
                n.ip("addr", "replace", "2001:db8::2/64", "dev", "to-n1")
        elif what == "command":
            cmds = ["disable b1", "enable b1", "restart b1", "reload in b1", "reload out b1", "reload b1", "disable more4", "enable more4", "configure"]
            cmds = [rnd.choice(cmds) for _ in range(rnd.choice([1, 2, 6]))]
            history[-1] += str(cmds)
            n.session(cmds)
        elif what == "configure":
            configure(i)
            r = n.reconfigure(confs[i])
            check(r[-1][0] < 8000, f"{r}")
        time.sleep(rnd.choice([0, 0.2, 1, 3]))

    def is_complete(i):
        """Has the node all routes of the other one, and no others?"""
        out = nodes[i].routes("protocol b1 all")
        j = 1 - i
        want = nets[j]["4"] | nets[j]["6"] | {f"10.{j + 1}.0.0/16", f"10.1{j + 1}.0.0/16", f"2001:db8:{j + 1}::/48"}
        return set(out) == want and not any("(65535, 6)" in x or "(65535,6)" in x for r in out.values() for x in r)

    for r in range(rounds):
        del history[:]
        shared = options(OPTIONS[-1:])
        for i, n in enumerate(nodes):
            configure(i, shared)
            n.reconfigure(confs[i]) if n.proc else n.start(impls[i], confs[i])
        for _ in range(8):
            step()
        shared = options(OPTIONS[-1:])
        for i, n in enumerate(nodes):
            configure(i, shared)
            n.reconfigure(confs[i])
            n.session(["enable all"])
        try:
            up(lab, n1, n2)
            lab.wait(lambda: is_complete(0) and is_complete(1), 25, "all routes")
            for n in nodes:
                lab.wait(lambda: not is_restarting(n), 25, f"end of the restart on {n.name}")
        except Failure as e:
            steps = "\n".join(history)
            raise Failure(f"round {r}: {e}\n{steps}\n{n1.show('show route protocol b1')}\n{n2.show('show route protocol b1')}")


test_random_events.weight = 5
