"""Protocols device and kernel: interfaces, installed and learned routes."""

import os
import re
import signal
import subprocess
import time

from netlab import Failure, check, sh
from scenarios.basic import normalise

BASE = "router id 1.1.1.1;\nprotocol device { scan time 1; }\n"
FAMILIES = ("-4", "-6")


def devices(n):
    """Dummy interfaces are created in a fixed order, so indices are the same."""
    for i, link in enumerate(("eth0", "eth1")):
        n.ip("link", "add", link, "address", f"02:00:00:00:00:0{i}", "type", "dummy")
        n.ip("link", "set", link, "up")
        n.ip("addr", "add", f"10.0.{i}.1/24", "dev", link)
        n.ip("addr", "add", f"2001:db8:{i}::1/64", "dev", link, "nodad")


def tables(n, *args):
    """Content of all kernel tables made by routing daemons."""
    out = []
    for f in FAMILIES:
        text = n.ip(f, "-d", "route", "show", "table", "all", "proto", "bird", *args)
        out += [f + " " + " ".join(r.split()) for r in re.split(r"\n(?!\s)", text.strip()) if r]
    return sorted(out)


def settled(lab, get, what, cond=lambda x: True):
    """Wait for a result which satisfies a condition and does not change."""
    seen = []

    def stable():
        seen.append(get())
        return len(seen) > 3 and seen[-1] == seen[-2] == seen[-4] and cond(seen[-1])

    lab.wait(stable, 10, what)
    return seen[-1]


def compare(names, results, what):
    for x, y in zip(*results):
        check(x == y, f"different {what}:\n--- {names[0]}\n{x}\n--- {names[1]}\n{y}")


def scan_time(text, seconds=1):
    return re.sub(r"(protocol kernel[^{]*\{)", rf"\1 scan time {seconds};", text)


EXPORT = BASE + """
ipv4 table t4; ipv6 table t6; ipv6 sadr table s6;
ipv4 table m4; ipv6 table m6;

filter attrs {
  if net ~ [10.2.0.0/16+] || net ~ [2001:db8:200::/40+] then {
    krt_mtu = 1400; krt_advmss = 1300; krt_hoplimit = 60; krt_lock_mtu = true; krt_congctl = "reno";
    krt_window = 5000; krt_rtt = 100; krt_rttvar = 50; krt_initcwnd = 20; krt_initrwnd = 30; krt_rto_min = 300;
    krt_quickack = 1; krt_feature_ecn = true; krt_ssthresh = 7; krt_cwnd = 9; krt_reordering = 4;
  }
  if net = 10.2.1.0/24 then { krt_prefsrc = 10.0.1.1; krt_realm = 8; }
  if net = 10.2.2.0/24 then { krt_mtu = 1000000; krt_scope = 200; }
  if net = 10.2.3.0/24 then gw = 10.0.0.77;
  if net = 10.2.4.0/24 then dest = RTD_PROHIBIT;
  if net = 10.2.5.0/24 then reject;
  if net = 2001:db8:201::/48 then krt_prefsrc = 2001:db8:1::1;
  krt_metric = 700;
  accept;
}
protocol kernel k4 { ipv4 { export filter attrs; }; }
protocol kernel k6 { ipv6 { export filter attrs; }; metric 100; }
protocol kernel k1 { ipv4 { table t4; export filter attrs; }; kernel table 1000; metric 0; }
protocol kernel k2 { ipv6 { table t6; export filter attrs; }; kernel table 1000; metric 0; }
protocol kernel k3 { ipv6 sadr { table s6; export all; }; kernel table 200; }
protocol kernel k5 { ipv4 { table m4; export all; }; kernel table 201; merge paths on; }
protocol kernel k7 { ipv6 { table m6; export all; }; kernel table 201; merge paths yes limit 2; }

template static routes4 { ipv4;
  route 10.1.0.0/16 via 10.0.0.2;
  route 10.1.1.0/24 via "eth1";
  route 10.1.2.0/24 blackhole;
  route 10.1.3.0/24 unreachable;
  route 10.1.4.0/24 prohibit;
  route 10.1.5.0/24 via 10.0.0.2 weight 3 via 10.0.1.3 weight 256 via 10.0.0.9;
  route 10.1.6.0/24 via 172.16.0.1 dev "eth0" onlink;
  route 10.1.7.0/24 via 172.16.0.1 dev "eth0" onlink via 10.0.1.2 dev "eth1" onlink;
  route 10.1.10.0/24 via "eth0" via "eth1";
  route 10.1.8.8/32 via 10.0.0.2 weight 9;
  route 10.1.9.0/24 via fe80::1 dev "eth0";
  route 0.0.0.0/0 via 10.0.0.2;
  route 10.2.1.0/24 via 10.0.0.2; route 10.2.2.0/24 via "eth0"; route 10.2.3.0/24 via 10.0.0.2;
  route 10.2.4.0/24 via 10.0.0.2; route 10.2.5.0/24 via 10.0.0.2; route 10.2.6.0/24 unreachable;
}
template static routes6 { ipv6;
  route 2001:db8:100::/48 via 2001:db8:0::2;
  route 2001:db8:101::/48 via "eth1";
  route 2001:db8:102::/48 blackhole;
  route 2001:db8:103::/48 unreachable;
  route 2001:db8:104::/48 prohibit;
  route 2001:db8:105::/48 via 2001:db8::2 weight 3 via fe80::5 dev "eth1" weight 7;
  route 2001:db8:106::/48 via 3000::1 dev "eth0" onlink;
  route ::/0 via 2001:db8::2;
  route 2001:db8:201::/48 via 2001:db8::2;
  route 2001:db8:202::/48 via 2001:db8::2 via 2001:db8:1::2;
}
protocol static from routes4 {}
protocol static from routes4 { ipv4 { table t4; }; }
protocol static from routes6 {}
protocol static from routes6 { ipv6 { table t6; }; }
protocol static { ipv6 sadr { table s6; };
  route 2001:db8:100::/48 from 2001:db8:200::/40 via 2001:db8:0::2;
  route 2001:db8:100::/48 from ::/0 via 2001:db8:0::3;
}
template static via4 { ipv4 { table m4; }; route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 blackhole; }
protocol static from via4 {}
protocol static from via4 { route 10.1.0.0/16 via 10.0.1.2; route 10.2.0.0/16 via 10.0.1.2; }
protocol static from via4 { route 10.1.0.0/16 via 10.0.1.3 weight 4; }
template static via6 { ipv6 { table m6; }; }
protocol static from via6 { route 2001:db8:100::/48 via 2001:db8::2; }
protocol static from via6 { route 2001:db8:100::/48 via 2001:db8::3; }
protocol static from via6 { route 2001:db8:100::/48 via 2001:db8::4; }
"""


def test_export(lab, a, b):
    """The same kernel tables from the same configuration."""
    results = []
    for name, impl in (("n1", a), ("n2", b)):
        n = lab.node(name)
        devices(n)
        n.start(impl, scan_time(EXPORT))
        first = settled(lab, lambda: tables(n), "kernel routes", lambda t: len(t) >= 40)
        # Another scan must not find any difference.
        n.cli('debug "k*" { packets, events }')
        size = len(n.log())
        lab.wait(lambda: n.log()[size:].count("Pruning table") > 20, 20, "scans")
        # Weight of a single next hop is dropped by the kernel, so the original
        # updates the route at every scan.
        done = "\n".join(l for l in n.log()[size:].splitlines() if impl == "new" or "10.1.8.8/32" not in l)
        check(": seen" in done, "no route was seen")
        for word in ("updating", "deleting", "installing"):
            check(word not in done, f"{impl}: routes are not stable:\n" + "\n".join(l for l in done.splitlines() if word in l))
        check(tables(n) == first, f"{impl}: changes without a reason")
        errors = sorted(re.sub(r"^.*?<", "<", l) for l in n.log().splitlines() if "<ERR>" in l or "<WARN>" in l)
        n.write("tables", "\n".join(first))
        results.append(["\n".join(first), "\n".join(errors), shown(n, "table all")])
        n.stop()
        check(tables(n) == [], f"{impl}: routes left after exit: {tables(n)}")
    compare((a, b), results, "kernel tables")


CHANGES = BASE + """
protocol kernel k4 { ipv4 { export filter { ATTRS accept; }; }; metric METRIC; }
protocol kernel k6 { ipv6 { export filter { ATTRS accept; }; }; metric METRIC; }
protocol static { ipv4; route 10.1.0.0/16 HOP4; route 10.2.0.0/16 via 10.0.0.9; }
protocol static { ipv6; route 2001:db8:100::/48 HOP6; }
"""
STEPS = [
    ("", "via 10.0.0.2", "via 2001:db8::2"),
    ("krt_mtu = 1400;", "via 10.0.0.2", "via 2001:db8::2"),
    ("", 'via "eth1"', 'via "eth1"'),
    ("", "blackhole", "blackhole"),
    ("", "via 10.0.0.2 via 10.0.1.2", "via 2001:db8::2 via 2001:db8:1::2"),
    ("", "via 10.0.1.2", "via 2001:db8:1::2"),
    ("", "unreachable", "unreachable"),
    ("krt_advmss = 1000;", "via 10.0.0.2", "via 2001:db8::2"),
]


def test_changes(lab, a, b):
    """Every change of a route replaces the old one."""
    results = []
    for name, impl in (("n1", a), ("n2", b)):
        n = lab.node(name)
        devices(n)
        out = []
        for metric in ("32", "0"):
            config = lambda s: CHANGES.replace("ATTRS", s[0]).replace("HOP4", s[1]).replace("HOP6", s[2]).replace("METRIC", metric)
            n.start(impl, config(STEPS[0]))
            lab.wait(lambda: len(tables(n)) == 3, 10, "routes")
            out.append("\n".join(tables(n)))
            for step in STEPS[1:]:
                old = tables(n)
                n.reconfigure(config(step), "configure soft" if step[0] else "configure")
                if step[0]:
                    n.cli("reload out all")
                new = settled(lab, lambda: tables(n), f"change to {step}", lambda t: len(t) == 3 and t != old)
                out.append("\n".join(new))
            n.stop()
        results.append(out)
    compare((a, b), results, "routes after a change")


def test_graceful_restart(lab, a, b):
    """Routes survive a graceful restart, old ones are removed at its end."""
    results = []
    for name, impl in (("n1", a), ("n2", b)):
        n = lab.node(name)
        devices(n)
        # Graceful restart needs time to notice that all protocols are ready.
        config = "graceful restart wait 4;\n" + SYNC.replace("; debug", "; graceful restart; debug").replace("debug { packets }", "debug all")
        n.start(impl, config)
        lab.wait(lambda: len(tables(n)) == 2, 5, "routes")
        info = n.show("show protocols all k4")
        n.cli("graceful restart")
        lab.wait(lambda: n.proc.poll() is not None, 10, "exit")
        check(len(tables(n)) == 2, f"{impl}: routes were removed: {tables(n)}")
        log = len(n.log())
        n.start(impl, config.replace("route 10.2.0.0/16 blackhole;", "route 10.3.0.0/16 blackhole;"), "-R")
        lab.wait(lambda: n.proto_state("k4")[0] == "up", 5, "start")
        status = n.show("show status")
        gone = lambda: "10.2.0.0/16" not in n.kernel_routes() and "10.3.0.0/16" in n.kernel_routes()
        while not gone():
            check("10.1.0.0/16" in n.kernel_routes(), f"{impl}: a route was lost during the restart")
            lab.wait(lambda: True, 1, "")
            check(n.log()[log:].count("Scanning routing table") < 15, f"{impl}: the old route is still there")
        lab.wait(lambda: "Graceful restart done" in n.log()[log:], 10, "the end")
        text = [t for t in ("Graceful restart started", "Graceful restart done") if t in n.log()[log:]]
        results.append([re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", info), "\n".join(text), str("Graceful restart recovery in progress" in status)])
    compare((a, b), results, "states")


FOREIGN = [
    ("-4", "10.5.0.0/16 via 10.0.0.2 metric 10 proto static"),
    ("-4", "10.5.0.0/16 via 10.0.0.3 metric 20 proto static"),
    ("-4", "10.6.0.0/16 dev eth1 proto boot src 10.0.1.1 mtu lock 1400 advmss 1200 congctl reno features ecn"),
    ("-4", "10.7.0.0/16 proto 99 nexthop via 10.0.0.2 weight 2 realm 5 nexthop via 10.0.1.2 dev eth1 realm 5"),
    ("-4", "10.8.0.0/16 via 172.16.0.1 dev eth0 onlink"),
    ("-4", "blackhole 10.9.0.0/16"),
    ("-4", "unreachable 10.9.1.0/24"),
    ("-4", "prohibit 10.9.2.0/24"),
    ("-4", "throw 10.9.3.0/24"),
    ("-4", "10.10.0.0/16 via inet6 fe80::7 dev eth0"),
    ("-4", "10.11.0.0/16 via 10.0.0.2 tos 8"),
    ("-4", "169.254.7.0/24 dev eth0"),
    ("-6", "2001:db8:500::/48 via 2001:db8::2"),
    ("-6", "2001:db8:500::/48 via 2001:db8::3 metric 20"),
    ("-6", "2001:db8:600::/48 dev eth1 mtu 1400 metric 7 src 2001:db8:1::1"),
    ("-6", "2001:db8:700::/48 nexthop via 2001:db8::2 weight 2 nexthop via fe80::2 dev eth1"),
    ("-6", "unreachable 2001:db8:900::/48"),
    ("-6", "blackhole 2001:db8:901::/48"),
    ("-6", "2001:db8:a00::/48 from 2001:db8:b00::/48 via 2001:db8::2"),
]
LEARN = BASE + """
protocol kernel k4 { ipv4 { import filter { preference = 50; accept; }; }; learn LEARN; scan time 60; }
protocol kernel k6 { ipv6; learn LEARN; scan time 60; }
"""


def shown(n, args):
    return normalise(n.show("show route " + args))


def test_learn(lab, a, b):
    """Routes of others are learned by a scan and by notifications."""
    results = []
    for name, impl in (("n1", a), ("n2", b)):
        n = lab.node(name)
        devices(n)
        out = []
        for f, r in FOREIGN[::2]:
            n.ip(f, "route", "add", *r.split())
        n.start(impl, LEARN.replace("LEARN", "on"))
        # The first scan is after one second.
        lab.wait(lambda: len(n.routes()) >= 7, 10, "routes found by a scan")
        out.append(shown(n, "all"))
        for f, r in FOREIGN[1::2]:
            n.ip(f, "route", "add", *r.split())
        lab.wait(lambda: len(n.routes()) >= 14, 5, "routes from notifications")
        out.append(shown(n, "all"))
        n.ip("route", "replace", *"10.6.0.0/16 via 10.0.0.8 proto boot".split())
        n.ip("route", "del", *"10.5.0.0/16 via 10.0.0.2 metric 10".split())
        n.ip("-6", "route", "del", *"2001:db8:700::/48".split())
        lab.wait(lambda: "2001:db8:700::/48" not in n.routes(), 5, "removal of a route")
        out.append(shown(n, "all"))
        n.ip("link", "set", "eth1", "down")
        lab.wait(lambda: "2001:db8:600::/48" not in n.routes(), 5, "removal of an interface")
        if "10.7.0.0/16" not in n.routes():
            # The original loses all next hops when it is quicker than the kernel.
            check(impl == "ref", "the usable next hop was lost")
            n.cli("reload in k4")
            lab.wait(lambda: "10.7.0.0/16" in n.routes(), 5, "the usable next hop")
        out.append(shown(n, "all"))
        n.reconfigure(LEARN.replace("LEARN", "all"))
        lab.wait(lambda: "10.0.0.0/24" in n.routes() and "2001:db8::/64" in n.routes(), 10, "routes of the kernel")
        lab.wait(lambda: "10.8.0.0/16" in n.routes(), 10, "routes of others")
        out.append(shown(n, "all"))
        n.reconfigure(LEARN.replace("LEARN", "off"))
        lab.wait(lambda: not n.routes(), 10, "removal of all routes")
        errors = sorted(re.sub(r"^.*?<", "<", l) for l in n.log().splitlines() if "<ERR>" in l or "<WARN>" in l)
        if impl == "ref":
            # From a scan between the loss of the interface and that of its next hops
            errors = [e for e in errors if not e.endswith("route 10.7.0.0/16 with strange next-hop 10.0.1.2")]
        out.append("\n".join(errors))
        results.append(out)
    compare((a, b), results, "learned routes")


SYNC = BASE + """
protocol kernel k4 { ipv4 { export all; }; scan time 1; debug { packets }; }
protocol static { ipv4; route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 blackhole; }
"""


def test_scan(lab, a, b):
    """Changes made by others are corrected by the next scan."""
    n = lab.node("n1")
    devices(n)
    # Left by a previous run
    n.ip("route", "add", *"10.1.0.0/16 via 10.0.0.7 proto bird metric 32".split())
    n.ip("route", "add", *"10.3.0.0/16 via 10.0.0.7 proto bird metric 32".split())
    n.ip("route", "add", *"10.3.1.0/24 proto bird metric 32 nexthop via 10.0.1.7 weight 3 nexthop via 10.0.0.7".split())
    n.ip("route", "add", *"10.4.0.0/16 via 10.0.0.7 proto static metric 32".split())
    n.start(a, SYNC)
    want = lambda: [r.split(" table")[0] for r in tables(n)] == [
        "-4 blackhole 10.2.0.0/16",
        "-4 unicast 10.1.0.0/16 via 10.0.0.2 dev eth0",
    ]
    lab.wait(want, 10, "routes")
    log = n.log()
    for text in ("10.1.0.0/16: updating", "10.2.0.0/16: installing", "10.3.0.0/16: deleting", "10.3.1.0/24: deleting", "10.4.0.0/16: [alien] ignored"):
        check(text in log, f"{text} is not in\n{log}")
    for change in (
        "del 10.1.0.0/16",
        "replace 10.1.0.0/16 via 10.0.1.9 proto bird metric 32",
        "replace unreachable 10.1.0.0/16 proto bird metric 32",
        "add 10.8.0.0/16 via 10.0.1.9 proto bird metric 32",
    ):
        n.ip("route", *change.split())
        lab.wait(want, 5, f"correction of {change}")
    check("static" in n.ip("route", "show", "10.4.0.0/16"), "route of another program was removed")

    # A route which cannot be installed
    n.ip("route", "add", *"10.9.0.0/16 via 10.0.0.7 proto static metric 32".split())
    n.reconfigure(SYNC + "protocol static { ipv4; route 10.9.0.0/16 via 10.0.0.2; }")
    lab.wait(lambda: "Netlink: File exists" in n.log(), 5, "an error")
    lines = "\n".join(sum(n.routes("10.9.0.0/16").values(), []))
    check("!" in lines, f"the error is not shown:\n{lines}")
    check("!" not in "\n".join(n.routes("10.1.0.0/16")["10.1.0.0/16"]), "wrong sign of an error")
    n.ip("route", "del", *"10.9.0.0/16 metric 32 proto static".split())
    lab.wait(lambda: "10.9.0.0/16" in n.kernel_routes(), 5, "installation after the obstacle is gone")
    check("!" not in "\n".join(n.routes("10.9.0.0/16")["10.9.0.0/16"]), "the error is still shown")



def test_two_daemons(lab, a, b):
    """Two daemons use one kernel table, each of them has its own metric."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    n2.ns = n1.ns
    devices(n1)
    config = lambda metric, more: SYNC.replace("; scan time 1;", f"; scan time 1; metric {metric};") + f"protocol static {{ ipv4; {more} }}"
    n1.start(a, config(32, "route 10.5.0.0/16 via 10.0.0.5;"))
    n2.start(b, config(64, "route 10.6.0.0/16 via 10.0.0.6;").replace("via 10.0.0.2", "via 10.0.0.3"))
    want = [
        "10.1.0.0/16 via 10.0.0.2 dev eth0 metric 32",
        "10.1.0.0/16 via 10.0.0.3 dev eth0 metric 64",
        "10.5.0.0/16 via 10.0.0.5 dev eth0 metric 32",
        "10.6.0.0/16 via 10.0.0.6 dev eth0 metric 64",
        "blackhole 10.2.0.0/16 metric 32",
        "blackhole 10.2.0.0/16 metric 64",
    ]
    routes = lambda: sorted(" ".join(r.split()) for r in n1.kernel_routes().splitlines())
    lab.wait(lambda: routes() == want, 10, "routes of both daemons")
    monitor = n1.path("monitor")
    n1.popen("sh", "-c", f"exec ip monitor route > {monitor}")
    sizes = [len(n.log()) for n in (n1, n2)]
    scans = lambda: min(n.log()[s:].count("10.2.0.0/16: seen") for n, s in zip((n1, n2), sizes))
    lab.wait(lambda: scans() > 3, 15, "scans")
    check("Deleted" not in open(monitor).read(), f"routes of the other daemon are removed:\n{open(monitor).read()}")
    check(routes() == want, f"changed routes: {routes()}")
    n1.stop()
    check(routes() == [r for r in want if "64" in r], f"routes after the end of one daemon: {routes()}")


def test_shutdown(lab, a, b):
    """Persistence, disabling, conflicting instances."""
    n = lab.node("n1")
    devices(n)
    config = lambda opts, more="": SYNC.replace("scan time 1; debug", opts + " scan time 1; debug") + more
    both = lambda: len(tables(n)) == 2
    n.start(a, config("persist;"))
    lab.wait(both, 5, "routes")
    n.cli("disable k4")
    lab.wait(lambda: n.proto_state("k4")[0] == "down", 5, "disable")
    check(both(), "persistent routes were removed")
    n.cli("enable k4")
    lab.wait(lambda: n.proto_state("k4")[0] == "up", 5, "enable")
    n.stop()
    check(both(), "persistent routes were removed at exit")
    size = len(n.log())
    n.start(a, config(""))
    lab.wait(lambda: n.proto_state("k4")[0] == "up", 5, "start")
    scans = lambda what: [n.log()[size:].count(f"{net}: {what}") for net in ("10.1.0.0/16", "10.2.0.0/16")]
    lab.wait(lambda: min(scans("seen")) > 1, 10, "scans")
    # The original installs routes left by the previous daemon again.
    check(scans("updating") == ([1, 1] if a == "ref" else [0, 0]), f"updates of inherited routes: {scans('updating')}")
    check(both(), "inherited routes were lost")
    n.cli("disable k4")
    lab.wait(lambda: tables(n) == [], 5, "removal of routes")
    n.cli("enable k4")
    lab.wait(both, 5, "routes again")
    n.cli("restart k4")
    lab.wait(both, 5, "routes after a restart")
    n.stop()
    check(tables(n) == [], "routes left after exit")

    n.start(a, config("", "ipv4 table t2; protocol kernel k5 { ipv4 { table t2; export all; }; }"))
    lab.wait(both, 5, "routes")
    check("<ERR> k5: Kernel table 254 already registered by k4" in n.log(), "conflict is not reported")
    check(n.proto_state("k5")[0] == "start", "state of the second protocol")


def test_defects(lab, a, b):
    """Behaviour which is wrong in the original, see DIFFERENCES.md."""
    n = lab.node("n1")
    devices(n)
    log = lambda text: lab.wait(lambda: text in n.log(), 5, f"'{text}' in the log")

    def kernel(want, what, table="main"):
        get = lambda: sorted(" ".join(r.split()) for r in n.ip("-4", "route", "show", "table", table, "proto", "bird", check=False).splitlines())
        try:
            lab.wait(lambda: get() == sorted(want), 5, what)
        except Failure:
            raise Failure(f"{what}: {get()}")

    r1, r2 = "10.1.0.0/16 via 10.0.0.2 dev eth0 metric 32", "blackhole 10.2.0.0/16 metric 32"

    # Made by an ICMP redirect
    n.ip("route", "add", *"10.7.0.7 via 10.0.0.7 proto redirect".split())
    n.start(a, SYNC)
    kernel([r1, r2], "routes")
    lab.wait(lambda: "10.7.0.7" not in n.ip("route"), 5, "removal of a redirect")

    # Attributes changed by others
    n.ip("route", "replace", *"10.1.0.0/16 via 10.0.0.2 proto bird metric 32 mtu 1300".split())
    kernel([r1, r2], "correction of attributes")

    # The route with the metric from the filter replaces the previous one.
    metric = lambda m: SYNC.replace("export all", "export filter { krt_metric = %d; accept; }" % m).replace("scan time 1;", "scan time 1; metric 0;", 2).replace("protocol device { scan time 1; metric 0;", "protocol device { scan time 1;")
    n.reconfigure(metric(70))
    kernel([r1.replace("32", "70"), r2.replace("32", "70")], "metric from the filter")
    n.reconfigure(metric(80), "configure soft")
    n.cli("reload out k4")
    kernel([r1.replace("32", "80"), r2.replace("32", "80")], "change of the metric")
    # As left by a previous run. It hides the right route.
    n.ip("route", "add", *"10.1.0.0/16 via 10.0.0.7 proto bird metric 5".split())
    kernel([r1.replace("32", "80"), r2.replace("32", "80")], "removal of a route with another metric")
    n.reconfigure(SYNC)
    kernel([r1, r2], "static metric")

    # Withdrawal does not touch a route of somebody else with another metric.
    n.ip("route", "add", *"10.1.0.0/16 via 10.0.0.9 proto bird metric 7".split())
    n.reconfigure(metric(70).replace("route 10.1.0.0/16 via 10.0.0.2;", ""))
    kernel([r2.replace("32", "70")], "withdrawal of the right route")

    # Next hops of both kinds in one route, and weight of the only next hop
    more = 'protocol static { ipv4; route 10.6.0.0/16 via "eth0" via 10.0.1.9; route 10.8.0.0/16 via 10.0.0.2 weight 9; }'
    size = len(n.log())
    n.reconfigure(SYNC + more)
    mixed = ["10.6.0.0/16 metric 32", "nexthop dev eth0 weight 1", "nexthop via 10.0.1.9 dev eth1 weight 1"]
    kernel([r1, r2, "10.8.0.0/16 via 10.0.0.2 dev eth0 metric 32", *mixed], "various next hops")
    lab.wait(lambda: n.log()[size:].count("10.8.0.0/16: seen") > 2, 10, "scans")
    check("10.8.0.0/16: updating" not in n.log(), "weight of a single next hop is taken for a change")
    n.reconfigure(SYNC.replace("; debug", "; kernel table 0; debug"))
    size = len(n.log())
    lab.wait(lambda: n.log()[size:].count("10.1.0.0/16: seen") > 2, 10, "routes in the table 0")
    kernel([r1, r2], "routes in the table 0")
    n.reconfigure(SYNC)
    kernel([r1, r2], "routes")

    # The kernel refuses the new route, so the old one must not stay.
    refused = SYNC.replace("route 10.1.0.0/16 via 10.0.0.2;", "route 10.1.0.0/16 via 10.0.0.3 { krt_prefsrc = 10.99.99.99; };")
    n.reconfigure(refused)
    kernel([r2], "removal of a route whose replacement was refused")
    n.reconfigure(SYNC)
    kernel([r1, r2], "routes")

    # Options which do not need a restart
    since = n.changed_at("k4")
    n.reconfigure(SYNC.replace("scan time 1; debug", "learn; scan time 2; debug"))
    n.ip("route", "add", *"10.5.0.0/16 via 10.0.0.2 proto static metric 9".split())
    lab.wait(lambda: "10.5.0.0/16" in n.routes(), 5, "a learned route")
    n.reconfigure(SYNC)
    lab.wait(lambda: "10.5.0.0/16" not in n.routes(), 5, "withdrawal of the learned route")
    check(n.is_unchanged("k4", since), "the protocol was restarted")

    # Persistence does not mean to leave routes in an abandoned table.
    persist = SYNC.replace("scan time 1; debug", "persist; scan time 1; debug")
    n.reconfigure(persist)
    n.reconfigure(persist.replace("persist;", "persist; kernel table 77;"))
    kernel([r1, r2], "routes in a new table", "77")
    kernel([], "removal from the old table")
    n.reconfigure(BASE + "protocol static { ipv4; }")
    kernel([], "removal with the protocol", "77")

    # One table is copied to more kernel tables, with learned routes of the others.
    n.reconfigure(SYNC.replace("scan time 1; debug", "learn; scan time 1; debug") + "protocol kernel k6 { ipv4 { export all; }; kernel table 88; scan time 1; }")
    n.ip("route", "add", *"10.55.0.0/16 via 10.0.0.2 proto static metric 9".split())
    kernel([r1, r2], "routes")
    kernel([r1, r2, "10.5.0.0/16 via 10.0.0.2 dev eth0 metric 32", "10.55.0.0/16 via 10.0.0.2 dev eth0 metric 32"], "copy of routes", "88")
    n.ip("route", "del", *"10.55.0.0/16 via 10.0.0.2 proto static metric 9".split())
    n.cli("disable k6")
    kernel([], "removal of the copy", "88")
    kernel([r1, r2], "routes stay")

    # A kernel table is passed to a waiting protocol.
    second = "ipv4 table t2; protocol static { ipv4 { table t2; }; route 10.9.0.0/16 blackhole; } protocol kernel k5 { ipv4 { table t2; export all; }; }"
    n.reconfigure(SYNC + second)
    kernel([r1, r2], "routes")
    log("k5: Kernel table 254 already registered by k4")
    n.cli("disable k5")
    n.cli("enable k5")
    check(n.proto_state("k5")[0] == "start", "the second protocol must wait")
    n.cli("disable k4")
    kernel(["blackhole 10.9.0.0/16 metric 32"], "take over of the table")
    n.cli("enable k4")
    check(n.proto_state("k4")[0] == "start", "now the first protocol must wait")
    n.stop()
    kernel([], "removal at exit")


def test_refused(lab, a, b):
    """BGP announces only what the kernel has accepted, RFC 4271 9.1.3."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    # The kernel refuses a route with a foreign source address.
    conf = lambda option="", kernel="scan time 1;": BASE + f"""
protocol kernel {{ {kernel} ipv4 {{ export filter {{ if net = 10.5.0.0/16 then krt_prefsrc = 10.9.9.9; accept; }}; }}; }}
protocol static {{ ipv4; route 10.5.0.0/16 via 10.0.0.2; route 10.6.0.0/16 via 10.0.0.2; }}
protocol bgp b1 {{ local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65002; connect delay time 1;
  ipv4 {{ import none; export all; next hop self; {option} }}; }}
"""
    n1.start(a, conf())
    n2.start(b, BASE + """
protocol bgp b1 { local 10.0.0.2 as 65002; neighbor 10.0.0.1 as 65001; connect delay time 1; ipv4 { import all; export none; }; }
""")
    heard = lambda: set(n2.routes("protocol b1"))
    good, both = {"10.6.0.0/16"}, {"10.5.0.0/16", "10.6.0.0/16"}
    lab.wait(lambda: heard() == good, 15, "the installed route")
    check(" ! " in n1.show("show route 10.5.0.0/16"), "the route should be refused")
    check(set(n1.routes("export b1")) == good, "the refused route should not be shown as exported")
    # It is installed by the next scan and lost with the address.
    n1.ip("addr", "add", "10.9.9.9/32", "dev", "lo")
    lab.wait(lambda: heard() == both, 10, "the route accepted later")
    n1.ip("addr", "del", "10.9.9.9/32", "dev", "lo")
    lab.wait(lambda: heard() == good, 10, "withdrawal of the lost route")
    # A new address may be what was missing, so there is no wait for the regular scan.
    n1.reconfigure(conf(kernel="scan time 600;"))
    n1.ip("addr", "add", "10.9.9.9/32", "dev", "lo")
    lab.wait(lambda: heard() == both, 10, "the route accepted after a new address")
    n1.reconfigure(conf())
    n1.ip("addr", "del", "10.9.9.9/32", "dev", "lo")
    lab.wait(lambda: heard() == good, 10, "withdrawal of the lost route")
    # A new session, and the old behaviour
    n1.cli("restart b1")
    lab.wait(lambda: n1.proto_state("b1")[1] == "Established" and heard() == good, 15, "a new session")
    n1.reconfigure(conf("allow uninstalled routes;"))
    lab.wait(lambda: heard() == both, 10, "the refused route with the option")
    n1.reconfigure(conf())
    lab.wait(lambda: heard() == good, 10, "withdrawal without the option")
    n1.reconfigure(conf(kernel="disabled;"))
    lab.wait(lambda: heard() == both, 10, "routes which are not for the kernel")


test_refused.new_only = True


def test_unresolved(lab, a, b):
    """A route is neither installed nor announced while its next hop is not resolvable, RFC 4271 9.1.2,
    also when it leads to its own next hop through a pipe."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    lab.link(n1, n3, ("10.0.1.1/24", "10.0.1.3/24"))
    n1.start(a, BASE + """
ipv4 table bgp4;
protocol kernel { scan time 1; ipv4 { export where source != RTS_DEVICE; }; }
protocol direct { ipv4; }
protocol static igp1 { ipv4; route 10.9.0.0/24 via 10.0.0.2; }
protocol pipe p1 { table master4; peer table bgp4; import all; export none; }
protocol bgp b2 { local 10.0.0.1 as 65001; neighbor 10.0.0.2 as 65001; connect delay time 1;
  ipv4 { table bgp4; igp table master4; import all; export none; }; }
protocol bgp b3 { local 10.0.1.1 as 65001; neighbor 10.0.1.3 as 65003; connect delay time 1;
  ipv4 { table bgp4; import none; export all; }; }
""")
    n2.start(b, BASE.replace("1.1.1.1", "2.2.2.2") + """
protocol static { ipv4; route 10.9.0.0/16 blackhole; route 10.5.0.0/16 blackhole; }
protocol bgp b1 { local 10.0.0.2 as 65001; neighbor 10.0.0.1 as 65001; connect delay time 1;
  ipv4 { import none; export filter { bgp_next_hop = 10.9.0.1; accept; }; }; }
""")
    n3.start(b, BASE.replace("1.1.1.1", "3.3.3.3") + """
protocol bgp b1 { local 10.0.1.3 as 65003; neighbor 10.0.1.1 as 65001; connect delay time 1; ipv4 { import all; export none; }; }
""")
    nets = {"10.5.0.0/16", "10.9.0.0/16"}
    is_used = lambda: (
        set(n3.routes("protocol b1")) == nets and all(f"{n} via 10.0.0.2 " in n1.kernel_routes() for n in nets)
    )
    is_unused = lambda: not n3.routes("protocol b1") and not any(n in n1.kernel_routes() for n in nets)
    lab.wait(is_used, 15, "resolved routes")
    for _ in range(2):
        n1.cli("disable igp1")
        lab.wait(is_unused, 10, "withdrawal of routes without a next hop")
        text = n1.show("show route table bgp4 10.5.0.0/16")
        check("not used: next hop 10.9.0.1 is not reachable" in text, text)
        n1.cli("enable igp1")
        lab.wait(is_used, 10, "routes resolved again")


test_unresolved.new_only = True


def test_learn_defects(lab, a, b):
    """Learned routes where the original is wrong."""
    n = lab.node("n1")
    devices(n)
    n.start(a, LEARN.replace("LEARN", "on"))
    lab.wait(lambda: "Started" in n.log(), 5, "start")
    route = lambda net: " ".join(" ".join(n.routes(net + " all").get(net, [])).split())

    def expect(net, *texts):
        lab.wait(lambda: all(t in route(net) for t in texts), 5, f"{texts} in {net}")

    # Several routes with one metric. The kernel uses the first one.
    n.ip("route", "add", *"10.5.0.0/16 via 10.0.0.2 proto static".split())
    n.ip("route", "append", *"10.5.0.0/16 via 10.0.0.3 proto static".split())
    expect("10.5.0.0/16", "via 10.0.0.2")
    n.ip("route", "prepend", *"10.5.0.0/16 via 10.0.0.4 proto static".split())
    expect("10.5.0.0/16", "via 10.0.0.4")
    n.ip("route", "del", *"10.5.0.0/16 via 10.0.0.4 proto static".split())
    expect("10.5.0.0/16", "via 10.0.0.2")
    n.ip("route", "del", *"10.5.0.0/16 via 10.0.0.2 proto static".split())
    expect("10.5.0.0/16", "via 10.0.0.3")

    # Next hops of IPv6 routes are added and removed one after another.
    v6 = "2001:db8:700::/48"
    for hop in ("2001:db8::2 dev eth0", "2001:db8:1::3 dev eth1", "2001:db8::4 dev eth0"):
        n.ip("-6", "route", "append", v6, "via", *hop.split())
    expect(v6, "via 2001:db8::2 on eth0", "via 2001:db8:1::3 on eth1", "via 2001:db8::4 on eth0")
    n.ip("-6", "route", "del", v6, "via", "2001:db8:1::3", "dev", "eth1")
    lab.wait(lambda: "2001:db8:1::3" not in route(v6), 5, "removal of a next hop")
    expect(v6, "via 2001:db8::2 on eth0", "via 2001:db8::4 on eth0")
    n.ip("-6", "route", "del", v6, "via", "2001:db8::2")
    lab.wait(lambda: "2001:db8::2" not in route(v6), 5, "removal of a next hop")
    expect(v6, "via 2001:db8::4 on eth0")
    n.ip("-6", "route", "del", v6)
    lab.wait(lambda: not route(v6), 5, "removal of the route")

    # The protocol of a route is that of its first next hop.
    n.ip("-6", "route", "add", *f"{v6} via 2001:db8::2 proto 77 metric 5".split())
    n.ip("-6", "route", "append", *f"{v6} via 2001:db8::3 proto 78 metric 5".split())
    expect(v6, "Kernel.source: 77", "via 2001:db8::3 on eth0")
    n.ip("-6", "route", "del", v6)

    # The kernel does not tell that routes are gone with the last address of an
    # interface, and that next hops are usable again. There is no scan before a minute.
    n.ip("route", "add", *"10.7.0.0/16 proto static nexthop via 10.0.0.7 nexthop via 10.0.1.7".split())
    n.ip("route", "add", *"10.8.0.0/16 via 10.0.1.8 proto static".split())
    n.ip("-6", "route", "add", *"2001:db8:800::/48 proto static nexthop via fe80::8 dev eth0 nexthop via fe80::8 dev eth1".split())
    both = ("on eth0", "on eth1")
    expect("10.7.0.0/16", *both)
    expect("10.8.0.0/16", "on eth1")
    n.ip("addr", "del", "10.0.1.1/24", "dev", "eth1")
    lab.wait(lambda: not route("10.8.0.0/16") and "eth1" not in route("10.7.0.0/16"), 5, "removal of next hops with an address")
    n.ip("link", "set", "eth1", "down")
    lab.wait(lambda: "eth1" not in route("2001:db8:800::/48"), 5, "removal of next hops of an interface")
    n.ip("link", "set", "eth1", "up")
    n.ip("addr", "add", "10.0.1.1/24", "dev", "eth1")
    expect("2001:db8:800::/48", *both)
    expect("10.7.0.0/16", *both)

    # Next hop objects and their changes
    for i in (1, 2):
        n.ip("nexthop", "add", "id", i, "via", f"10.0.{i - 1}.9", "dev", f"eth{i - 1}")
    n.ip("nexthop", "add", "id", 10, "group", "1,5/2,2")
    n.ip("route", "add", *"10.6.0.0/16 nhid 10".split())
    expect("10.6.0.0/16", "via 10.0.0.9 on eth0 weight 5", "via 10.0.1.9 on eth1 weight 2")
    n.ip("nexthop", "replace", "id", 2, "via", "10.0.1.77", "dev", "eth1")
    expect("10.6.0.0/16", "via 10.0.0.9 on eth0 weight 5", "via 10.0.1.77 on eth1 weight 2")


def test_overrun(lab, a, b):
    """Notifications lost by a busy daemon are replaced by a scan."""
    n = lab.node("n1")
    devices(n)
    # Periodic scans would hide the problem.
    n.start(a, LEARN.replace("LEARN", "on").replace("device { scan time 1;", "device { scan time 1000;"))
    n.ip("route", "add", *"10.5.0.0/16 via 10.0.0.2 proto static".split())
    lab.wait(lambda: "10.5.0.0/16" in n.routes(), 5, "a learned route")
    pid = int(sh("ip", "netns", "pids", n.ns).split()[0])
    os.kill(pid, signal.SIGSTOP)
    count = 6000
    routes = (f"10.{100 + i // 256}.{i % 256}.0/24" for i in range(count))
    n.ip("-batch", n.write("batch", "".join(f"route add {r} via 10.0.0.2 proto static\n" for r in routes)))
    n.ip("route", "del", "10.5.0.0/16")
    n.ip("link", "add", "late", "type", "dummy")
    os.kill(pid, signal.SIGCONT)
    lab.wait(lambda: len(n.routes()) == count, 10, "all routes")
    check("10.5.0.0/16" not in n.routes(), "removal of a route was missed")
    check("late" in n.show("show interfaces"), "an interface was missed")
    check("Kernel dropped some netlink messages" in n.log(), "nothing was lost, the test is useless")


def test_changed_by_others(lab, a, b):
    """Routes which somebody else removes or changes are repaired without a periodic scan."""
    n = lab.node("n1")
    devices(n)
    n.start(a, scan_time(EXPORT, 0))
    settled(lab, lambda: tables(n), "routes", lambda r: len(r) > 40)
    want = tables(n)
    for command in (
        "-4 route del 10.1.0.0/16 table main",
        "-4 route replace blackhole 10.1.5.0/24 metric 32 proto bird",
        "-4 route flush table 1000",
        "-6 route flush table main proto bird",
        "-6 route del 2001:db8:202::/48 via 2001:db8::2 table 1000",
    ):
        n.ip(*command.split())
        check(tables(n) != want, f"{command} has no effect")
        lab.wait(lambda: tables(n) == want, 8, f"repair after {command}")
    # A route with another origin stays until somebody removes it.
    for command in ("replace", "del"):
        n.ip("-4", "route", command, "blackhole", "10.1.6.0/24", "metric", "32")
    check(tables(n) != want, "the route was not replaced")
    lab.wait(lambda: tables(n) == want, 12, "return of a replaced route")


def monitor(n):
    """Start to record changes of routes made by routing daemons. Returns a function which gives those since its last call."""
    text = lambda f: open(n.path("monitor" + f)).read()
    size = dict.fromkeys(FAMILIES, 0)
    for f, mark in zip(FAMILIES, ("10.254.0.0/16", "2001:db8:254::/48")):
        n.popen("sh", "-c", f"exec ip {f} monitor route > {n.path('monitor' + f)}")
        change = lambda what: n.ip(f, "route", what, mark, "dev", "lo")
        n.lab.wait(lambda: change("add") or change("del") or mark in text(f), 5, "the monitor")

    def changes():
        out = []
        for f in FAMILIES:
            new = text(f)[size[f]:]
            size[f] += len(new)
            out += [" ".join(r.split()) for r in re.split(r"\n(?!\s)", new.strip()) if "proto bird" in r]
        return out

    changes()
    return changes


NEIGHBOR = """
protocol bgp { local 10.9.0.%d as 65001; neighbor 10.9.0.%d as 65001; direct; connect delay time 1;
  ipv4 { gateway direct; import all; export where source = RTS_STATIC; }; ipv6 { gateway direct; import all; export where source = RTS_STATIC; }; }
protocol ospf v3 { ipv6 { import all; }; area 0 { interface "to-*" { type ptp; hello 1; dead 5; }; STUBS }; }
"""


def test_same_for_the_kernel(lab, a, b):
    """Changes of routes which the kernel would not notice, such as metrics of routing protocols, are not sent to it."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.9.0.1/24", "10.9.0.2/24"), ("2001:db8:9::1/64", "2001:db8:9::2/64"))
    count = 50

    def origin(med, cost, host):
        """Routes of BGP with an attribute and a next hop, and routes of OSPF with a metric"""
        text = BASE.replace("1.1.1.1", "2.2.2.2") + NEIGHBOR % (2, 1)
        for v, net, hop in ((4, "10.5.{}.0/24", "10.9.0."), (6, "2001:db8:5{:02}::/48", "2001:db8:9::")):
            nets = "".join(f"route {net.format(i)} blackhole; " for i in range(count))
            attrs = f"bgp_med = {med}; bgp_community.add((1,{med})); bgp_next_hop = {hop}{host};"
            text += f"protocol static {{ ipv{v} {{ import filter {{ {attrs} accept; }}; }}; {nets}}}\n"
        return text.replace("STUBS", "".join(f"stubnet 2001:db8:6{i:02}::/48 {{ cost {cost}; }}; " for i in range(count)))

    kernels = "".join(f"protocol kernel k{v} {{ ipv{v} {{ export all; }}; scan time 1; debug {{ packets }}; }}\n" for v in (4, 6))
    n1.start(a, BASE + kernels + (NEIGHBOR % (1, 2)).replace("STUBS", ""))
    n2.start(b, origin(1, 10, 2))
    # The network of the link comes from OSPF.
    lab.wait(lambda: len(tables(n1)) == 3 * count + 1, 40, "routes in the kernel")
    first = tables(n1)
    check(sum("via 10.9.0.2 " in r or "via 2001:db8:9::2 " in r for r in first) == 2 * count, f"other next hops: {first}")
    seen = lambda: min(n1.log().count(f"{n}: seen") for n in ("10.5.0.0/24", "2001:db8:500::/48", "2001:db8:600::/48"))
    scans = seen() + 2
    lab.wait(lambda: seen() >= scans, 10, "scans")
    # The kernel tells about every request to replace an IPv6 route, even by the same one.
    changes = monitor(n1)
    size = len(n1.log())

    def change(med, cost, host):
        n2.reconfigure(origin(med, cost, host))
        known = lambda net, text: text in " ".join(n1.routes(net + " all")[net])
        last = [("10.5.49.0/24", f"BGP.med: {med}"), ("2001:db8:549::/48", f"BGP.med: {med}"), ("2001:db8:649::/48", f"metric1: {cost + 10}")]
        lab.wait(lambda: all(known(*x) for x in last), 20, "changed routes")
        return changes()

    for i in range(2, 5):
        got = change(i, 10 * i, 2)
        check(got == [], f"{len(got)} requests about the same routes, such as {got[:3]}")
    check(tables(n1) == first, "other routes are in the kernel")
    scans = seen() + 2
    lab.wait(lambda: seen() >= scans, 10, "scans")
    check(not re.search("updating|installing|deleting", n1.log()[size:]), "a scan has found differences")
    check(not any("!" in l for r in n1.routes().values() for l in r), "routes are marked as missing in the kernel")

    got = change(5, 50, 7)
    check(len(got) == 2 * count, f"{len(got)} routes were changed after a change of {2 * count} next hops")
    n1.ip("-6", "route", "flush", "proto", "bird")
    lab.wait(lambda: len(tables(n1)) == len(first), 5, "installation of routes removed by somebody else")


def test_renamed(lab, a, b):
    """Another name of the protocol, or another order of those without names, in a new configuration."""
    n = lab.node("n1")
    devices(n)
    routes = "protocol static { ipv4; route 10.1.0.0/16 via 10.0.0.2; route 10.2.0.0/16 blackhole; ROUTE }"
    routes += 'protocol static { ipv6; route 2001:db8:100::/48 via "eth0"; route 2001:db8:101::/48 blackhole; }'
    kernel = lambda name, v, opts: f"protocol kernel {name} {{ ipv{v} {{ export all; }}; {opts} }}\n"
    changes = monitor(n)
    for opts in ("persist;", ""):
        old, new = (BASE + routes.replace("ROUTE", f"route 10.{i}.0.0/16 blackhole;") for i in (3, 4))
        config = lambda names, base=old: base + kernel(names[0], 4, opts) + kernel(names[1], 6, opts)
        if not n.proc:
            n.start(a, config(["", ""]))
        n.reconfigure(config(["", ""]))
        lab.wait(lambda: len(tables(n)) == 5, 10, "routes")
        for step, text, net in (
            ("the order", old + kernel("", 6, opts) + kernel("", 4, opts), "10.3.0.0/16"),
            ("names", config(["k4", "k6"]), "10.3.0.0/16"),
            ("names and a route", config(["r4", "r6"], new), "10.4.0.0/16"),
        ):
            changes()
            size = len(n.log())
            n.reconfigure(text)
            lab.wait(lambda: n.log()[size:].count("Reconfigured") == 1, 10, "a new configuration")
            # Both protocols have scanned their tables.
            settled(lab, lambda: tables(n), "routes", lambda t: len(t) == 5 and any(net in r for r in t))
            time.sleep(1.5)
            got = changes()
            if a == "ref":
                # It removes everything first unless the routes are persistent. Then it installs all of them again,
                # and the kernel does not replace such IPv6 routes at once.
                lost = any(f"Deleted {r}" in " ".join(got) for r in ("10.1.0.0/16", "blackhole 10.2.0.0/16"))
                check(lost == (not opts), f"after a change of {step} with '{opts}': {got}")
            else:
                check(len(got) == (2 if net == "10.4.0.0/16" else 0), f"needless changes after a change of {step}: {got}")
        n.reconfigure(old)
        time.sleep(0.5)
        # The original forgets persistent routes.
        check(len(tables(n)) == (5 if a == "ref" and opts else 0), f"routes left without a protocol: {tables(n)}")


for f in (test_changed_by_others, test_defects, test_learn_defects, test_overrun, test_same_for_the_kernel):
    f.new_only = True


INTERFACES = [
    "link add red address 02:00:00:00:01:01 type vrf table 100",
    "link set red up",
    "link add v0 address 02:00:00:00:01:02 type veth peer name v1 address 02:00:00:00:01:03",
    "link set v0 up",
    "link set v1 mtu 1400",
    "link add d0 address 02:00:00:00:01:04 type dummy",
    "link set d0 master red up",
    "addr add 10.0.0.1/24 dev d0",
    "addr add 10.0.0.2/24 dev d0",
    "addr add 10.0.1.1/24 brd 10.0.1.0 dev d0",
    "addr add 10.0.2.1/30 dev v0",
    "addr add 10.0.3.1/31 dev v0",
    "addr add 10.0.4.1/32 dev v0",
    "addr add 10.0.5.1 peer 10.0.5.2 dev v0",
    "addr add 2001:db8::1/64 dev d0 nodad",
    "addr add 2001:db8:1::1/127 dev d0 nodad",
    "addr add 2001:db8:2::1/128 dev d0 nodad",
    "addr add 2001:db8:3::1 peer 2001:db8:3::2 dev d0 nodad",
    "link set lo up",
    "link add vx0 address 02:00:00:00:01:05 type vxlan id 7 dstport 4789 local 10.0.0.1",
    "link set vx0 up",
    "link add br0 address 02:00:00:00:01:06 type bridge",
    "link set vx0 master br0",
    "link set br0 up",
    "link set d0 name d1",
    "link set v1 up",
    "link set vx0 nomaster",
    "addr del 10.0.0.1/24 dev d1",
    "link set d1 nomaster",
    "link del v0",
]
DEVICE = """
router id 1.1.1.1;
protocol device { scan time SCAN; interface "eth*", "d*" { preferred 10.0.1.1; preferred 2001:db8:1::1; }; }
"""


def link_locals(n):
    """Do all running interfaces have a link-local address already?"""
    up = [l.split(": ")[1].split("@")[0] for l in n.ip("-o", "link").splitlines() if "LOWER_UP" in l]
    have = {l.split()[1] for l in n.ip("-6", "-o", "addr", "show", "scope", "link").splitlines() if "tentative" not in l}
    return set(up) - {"lo", "red"} <= have


def test_interfaces(lab, a, b):
    """The same state of interfaces from scans and from notifications."""
    results = []
    for name, impl in (("n1", a), ("n2", b)):
        n = lab.node(name)
        out = []
        n.start(impl, DEVICE.replace("SCAN", "1000"))
        for change in INTERFACES:
            n.ip(*change.split())
            # Link-local addresses are added by the kernel with a delay.
            lab.wait(lambda: link_locals(n), 10, f"link-local addresses after {change}")
            out.append(settled(lab, lambda: n.show("show interfaces"), "stable state"))
        out.append(n.show("show interfaces summary"))
        n.stop()
        # The same after a start
        n.start(impl, DEVICE.replace("SCAN", "1000"))
        out.append(n.show("show interfaces"))
        results.append(out)
    for change, x, y in zip(INTERFACES + ["summary", "scan"], *results):
        check(x == y, f"different after {change}:\n--- {a}\n{x}\n--- {b}\n{y}")


GRAMMAR = [
    "protocol kernel { ipv4; }",
    "protocol kernel {}",
    "protocol kernel { ipv4; ipv6; }",
    "protocol kernel { flow4; }",
    "protocol kernel { mpls; }",
    "protocol kernel { mpls { table mtab; export all; }; kernel table 5; }",
    "protocol kernel k1 { ipv4; } protocol kernel k2 { ipv4; }",
    "protocol kernel k1 { ipv4; } protocol kernel k2 { ipv6; kernel table 254; }",
    "ipv4 table t; protocol kernel k1 { ipv4; } protocol kernel k2 { ipv4 { table t; }; }",
    "protocol kernel { ipv4; merge paths; }",
    "protocol kernel { ipv4; merge paths on limit 0; }",
    "protocol kernel { ipv4; merge paths on limit 256; }",
    "protocol kernel { ipv4; merge paths off limit 5; }",
    "protocol kernel { ipv4; learn; }",
    "protocol kernel { ipv4; learn all; persist; graceful restart; scan time 5; metric 0; kernel table 0; netlink rx buffer 1000000; }",
    "protocol kernel { ipv4; learn 5; }",
    "protocol kernel { ipv4; learn some; }",
    "protocol kernel { ipv4; scan time; }",
    "protocol kernel { ipv4; kernel table main; }",
    "define main = 254; protocol kernel { ipv4; kernel table main; metric 5 + 6; }",
    "define main = 254; protocol kernel { ipv4; kernel table (main + 1); }",
    "template kernel t { merge paths; } protocol kernel from t { ipv4; }",
    "template kernel t { ipv4; } protocol kernel k1 from t {} protocol kernel k2 from t {}",
    "template kernel t { ipv4; ipv6; } protocol kernel k1 from t { ipv4 { import none; }; } protocol kernel k2 from t {}",
    "protocol kernel { ipv4 { ipv4 }; }",
    "protocol device {}",
    "protocol device {} protocol device {}",
    "protocol device { scan time 5; interface \"eth0\"; interface \"eth1\", -\"eth*\" { }; }",
    "protocol device { interface \"eth0\" { preferred 1.2.3.4; preferred ::1; preferred fe80::1; }; }",
    "protocol device { interface 10.0.0.0/8; }",
    "protocol device { interface \"eth0\" { preferred 1; }; }",
    "protocol device { interface \"eth0\" { cost 1; }; }",
    "protocol device { ipv4; }",
    "template device d {} protocol device from d {}",
    "template device d {}",
    "protocol device {} template device d {}",
    'filter f { if krt_sstresh = 5 then accept; unset(krt_sstresh); accept; }',
    'filter f { krt_sstresh = 5; krt_lock_sstresh = true; accept; }',
    'filter f { krt_mtu = "a"; accept; }',
    'filter f { krt_congctl = 5; accept; }',
    'filter f { krt_lock_mtu = 5; accept; }',
    'filter f { krt_prefsrc = 1.2.3.4; krt_feature_allfrag = true; if krt_source = 5 then unset(krt_lock_mtu); accept; }',
    'filter f { krt_lock_features = true; accept; }',
]


def parse(lab, impl, text):
    """Result of `bird -p` without names of files."""
    path = os.path.join(lab.dir, f"{impl}.conf")
    with open(path, "w") as f:
        f.write("router id 1.1.1.1; mpls domain mdom; mpls table mtab;\n" + text + "\n")
    env = dict(os.environ)
    if impl == "ref" and lab.ref_libs:
        env["LD_LIBRARY_PATH"] = lab.ref_libs
    r = subprocess.run([lab.binaries[impl], "-p", "-c", path], capture_output=True, text=True, env=env)
    text = f"{r.returncode}\n{r.stdout}{r.stderr}".replace(path, "CONFIG").replace("bird: ", "")
    # Details of syntax errors come from Bison.
    return re.sub(r"(syntax error, ).*", r"\1...", text)


def test_grammar(lab, a, b):
    """The same configurations are accepted, with the same messages."""
    bad = []
    for text in GRAMMAR:
        x, y = parse(lab, a, text), parse(lab, b, text)
        if x != y:
            bad.append(f"{text}\n--- {a}\n{x}\n--- {b}\n{y}")
    check(not bad, "different results for\n" + "\n".join(bad))


def test_nothing_is_left_at_the_end(lab, a, b):
    """Protocol `kernel` ends after all others, and removes what it finds in the tables then: routes of protocols which have ended before
    it, of a pipe, of two families and tables, and of a static route whose BFD session has ended."""
    n1, n2 = nodes = [lab.node("n1"), lab.node("n2")]
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    both = """
protocol device {{ scan time 1; }}
protocol bfd {{ interface "*" {{ interval 100 ms; }}; }}
protocol static s4 {{ ipv4; route 10.{i}1.0.0/16 via 10.0.0.{j} bfd; route 10.{i}2.0.0/16 recursive 10.{i}1.0.9; }}
protocol static s6 {{ ipv6; route 2001:db8:{i}1::/48 via 2001:db8::{j} bfd; route 2001:db8:{i}2::/48 blackhole; }}
protocol static x4 {{ ipv4 {{ table x; }}; route 10.{i}3.0.0/16 blackhole; route 10.{i}4.0.0/16 blackhole; route 10.{i}5.0.0/16 blackhole; route 10.{i}6.0.0/16 blackhole; }}
protocol ospf v2 o {{ ipv4 {{ import all; export filter {{ if net = 10.{i}3.0.0/16 then accept; reject; }}; }}; area 0 {{ interface "to-*" {{ type ptp; hello 1; dead 4; }}; }}; }}
protocol rip r {{ ipv4 {{ import all; export filter {{ if net = 10.{i}4.0.0/16 then accept; reject; }}; }}; interface "to-*" {{ update time 2; }}; }}
protocol babel b {{ ipv4 {{ import all; export filter {{ if net = 10.{i}5.0.0/16 then accept; reject; }}; }}; interface "to-*" {{ type wired; }}; }}
protocol bgp g {{ local 10.0.0.{i} as 65001; neighbor 10.0.0.{j} as 65001; connect delay time 1; bfd;
  ipv4 {{ import all; export filter {{ if net = 10.{i}6.0.0/16 then accept; reject; }}; next hop self; }}; }}
protocol pipe p {{ table master4; peer table x; import all; export where source != RTS_STATIC; }}
"""
    kernels = """
protocol kernel k4 { ipv4 { export all; }; }
protocol kernel k6 { ipv6 { export all; }; }
protocol kernel k100 { kernel table 100; ipv4 { table x; export all; }; }
"""
    head = "router id {i}.{i}.{i}.{i}; ipv4 table x;"
    for n, impl, i in ((n1, a, 1), (n2, b, 2)):
        parts = (kernels, both.format(i=i, j=3 - i))
        n.start(impl, head.format(i=i) + "".join(parts if i == 1 else reversed(parts)))

    def missing(n, nets, *args):
        words = n.ip(*args, "proto", "bird").split()
        return [net for net in nets if net not in words]

    for n, i, j in ((n1, 1, 2), (n2, 2, 1)):
        own = {f"10.{i}{k}.0.0/16" for k in range(1, 7)}
        of_others = {f"10.{j}{k}.0.0/16" for k in range(3, 7)}
        lab.wait(lambda: not missing(n, own | of_others, "route", "show"), 20, f"routes of {n.name}")
        lab.wait(lambda: not missing(n, of_others, "route", "show", "table", "100"), 10, "routes of the other table")
        lab.wait(lambda: not missing(n, {f"2001:db8:{i}{k}::/48" for k in (1, 2)}, "-6", "route", "show"), 10, "routes of IPv6")
    for n in nodes:
        n.stop()
        left = n.ip("route", "show", "table", "all", "proto", "bird") + n.ip("-6", "route", "show", "table", "all", "proto", "bird")
        check(not left, f"{n.name}: {left}")
