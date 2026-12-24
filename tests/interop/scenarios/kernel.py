"""Protocols device and kernel: interfaces, installed and learned routes."""

import re
import subprocess

from netlab import check, sh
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
    """Text of `show route`. Order of networks depends on hashing."""
    tables = re.split(r"(?m)^(?=Table )", normalise(n.show("show route " + args)))
    return "\n".join(t.split("\n", 1)[0] + "\n" + "\n".join(sorted(re.split(r"\n(?=[0-9a-f:])", "\n" + t.partition("\n")[2].strip()))) for t in tables if t)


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
        out.append(shown(n, "all"))
        n.reconfigure(LEARN.replace("LEARN", "all"))
        lab.wait(lambda: "10.0.0.0/24" in n.routes() and "2001:db8::/64" in n.routes(), 10, "routes of the kernel")
        lab.wait(lambda: "10.8.0.0/16" in n.routes(), 10, "routes of others")
        out.append(shown(n, "all"))
        n.reconfigure(LEARN.replace("LEARN", "off"))
        lab.wait(lambda: not n.routes(), 10, "removal of all routes")
        errors = sorted(re.sub(r"^.*?<", "<", l) for l in n.log().splitlines() if "<ERR>" in l or "<WARN>" in l)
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
    n.ip("route", "add", *"10.4.0.0/16 via 10.0.0.7 proto static metric 32".split())
    n.start(a, SYNC)
    want = lambda: [r.split(" table")[0] for r in tables(n)] == [
        "-4 blackhole 10.2.0.0/16",
        "-4 unicast 10.1.0.0/16 via 10.0.0.2 dev eth0",
    ]
    lab.wait(want, 10, "routes")
    log = n.log()
    for text in ("10.1.0.0/16: updating", "10.2.0.0/16: installing", "10.3.0.0/16: deleting", "10.4.0.0/16: [alien] ignored"):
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
    n.start(a, config(""))
    lab.wait(lambda: n.proto_state("k4")[0] == "up", 5, "start")
    lab.wait(lambda: "10.1.0.0/16: updating" in n.log(), 5, "a scan")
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
    'filter f { krt_sstresh = 5; krt_lock_sstresh = true; accept; }',
    'filter f { krt_mtu = "a"; accept; }',
    'filter f { krt_congctl = 5; accept; }',
    'filter f { krt_lock_mtu = 5; accept; }',
    'filter f { krt_prefsrc = 1.2.3.4; krt_feature_allfrag = true; if krt_source = 5 then unset(krt_lock_mtu); accept; }',
    'filter f { krt_lock_features = true; accept; }',
]


def parse(lab, impl, text):
    """Result of `bird -p` without names of files."""
    import os

    path = os.path.join(lab.dir, f"{impl}.conf")
    with open(path, "w") as f:
        f.write("router id 1.1.1.1; mpls domain mdom; mpls table mtab;\n" + text + "\n")
    env = dict(os.environ)
    if impl == "ref" and lab.ref_libs:
        env["LD_LIBRARY_PATH"] = lab.ref_libs
    r = subprocess.run([lab.binaries[impl], "-p", "-c", path], capture_output=True, text=True, env=env)
    return f"{r.returncode}\n{r.stdout}{r.stderr}".replace(path, "CONFIG").replace("bird: ", "")


def test_grammar(lab, a, b):
    """The same configurations are accepted, with the same messages."""
    for text in GRAMMAR:
        x, y = parse(lab, a, text), parse(lab, b, text)
        check(x == y, f"different result for\n{text}\n--- {a}\n{x}\n--- {b}\n{y}")
