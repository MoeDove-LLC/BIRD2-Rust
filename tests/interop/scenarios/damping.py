"""Route flap damping, which the original does not have (side `a` is new)."""

import os
import re
import signal

from netlab import check
from scenarios import bgp, monitoring

# Two withdrawals suppress a route. The penalty then falls below the reuse
# threshold within seconds, which keeps the tests short.
DAMP = "import damping { half life 4; reuse 750; suppress 1500; max suppress time 12; withdraw penalty 1000; change penalty 500; };"


def damped_pair(lab, a, b, damp=DAMP):
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    c1 = c1.replace("ipv4 { import all;", "ipv4 { import all; " + damp)
    c2 += "protocol static flappy { ipv4; route 10.77.0.0/16 blackhole; }\n"
    n1.start(a, c1)
    n2.start(b, c2)
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 10, "the flapping route")
    return n1, n2, c1, c2


def flap(lab, n1, n2, times):
    for _ in range(times):
        n2.cli("disable flappy")
        lab.wait(lambda: "10.77.0.0/16" not in n1.routes("all") and "10.77.0.0/16" not in n1.routes("damped"), 5, "withdraw")
        n2.cli("enable flappy")
        lab.wait(lambda: "10.77.0.0/16" in n1.routes() or "10.77.0.0/16" in n1.routes("damped"), 5, "return")


def test_suppress_and_reuse(lab, a, b):
    n1, n2, *_ = damped_pair(lab, a, b)
    flap(lab, n1, n2, 1)
    check("10.77.0.0/16" in n1.routes(), "suppressed after a single flap")
    flap(lab, n1, n2, 1)
    check("10.77.0.0/16" not in n1.routes(), "not suppressed after two flaps")
    check("10.77.0.0/16" in n1.routes("damped"), "not listed by `show route damped`")
    check("10.2.0.0/16" in n1.routes(), "a stable route of the same peer was suppressed")
    check(re.search(r"10\.77\.0\.0/16", n1.show("show damping b1")), "not listed by `show damping`")
    lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 14, "reuse of the route")


def test_clear(lab, a, b):
    n1, n2, *_ = damped_pair(lab, a, b)
    flap(lab, n1, n2, 2)
    check("10.77.0.0/16" not in n1.routes(), "not suppressed")
    n1.cli("clear damping b1")
    lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 2, "effect of `clear damping`")


def test_not_flaps(lab, a, b):
    """Session restarts, reloads and changes of filters are not flaps."""
    n1, n2, c1, _ = damped_pair(lab, a, b)
    for _ in range(3):
        n1.cli("restart b1")
        lab.wait_up(n1, "b1", "Established")
        lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 10, "route after a restart")
        n1.cli("reload in b1")
    for med in (1, 2, 3):
        n1.reconfigure(c1.replace("ipv4 { import all;", f"ipv4 {{ import filter {{ bgp_med = {med}; accept; }};"))
        lab.wait(lambda: f"BGP.med: {med}" in "\n".join(n1.routes("all").get("10.77.0.0/16", [])), 10, "effect of the filter")
    check(not n1.routes("damped"), "routes were suppressed without flaps")


def test_disable_and_exempt(lab, a, b):
    """Suppressed routes return when damping is switched off."""
    n1, n2, c1, _ = damped_pair(lab, a, b)
    flap(lab, n1, n2, 2)
    check("10.77.0.0/16" not in n1.routes(), "not suppressed")
    n1.reconfigure(c1.replace(DAMP, ""))
    lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 3, "return after damping was switched off")
    n1.reconfigure(c1.replace("ipv4 { import all;", "ipv4 { import filter { if net = 10.77.0.0/16 then damping = false; accept; };"))
    flap(lab, n1, n2, 4)
    check("10.77.0.0/16" in n1.routes(), "an exempted route was suppressed")


# Penalties hardly decay during a test.
SLOW = "import damping { half life 1000; reuse 750; suppress 1500; max suppress time 4000; };"
NET = "10.77.0.0/16"


def histories(n):
    """Penalty and flaps by network and source, from `show damping`."""
    rows = [t.split() for c, t in n.cli("show damping") if c == 1029]
    return {(r[0], int(r[1])): (int(r[3]), int(r[4]), " ".join(r[6:])) for r in rows}


def test_graceful_restart(lab, a, b):
    """A restart of the neighbor is not a flap of its routes, and does not release any."""
    n1, n2, c1, c2 = damped_pair(lab, a, b, SLOW)
    gr = ("hold time 9;", "hold time 9; graceful restart on;")
    n1.reconfigure(c1.replace(*gr))
    n2.reconfigure(c2.replace(*gr))
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    lab.wait(lambda: NET in n1.routes(), 10, "the flapping route")
    flap(lab, n1, n2, 2)
    before = histories(n1)
    check(list(before) == [(NET, 0)] and before[NET, 0][1] == 2, f"unexpected histories {before}")
    lab.wait(lambda: "10.2.0.0/16" in n1.routes(), 10, "a stable route")
    n2.stop(signal.SIGKILL)
    lab.wait(lambda: "Neighbor graceful restart active" in n1.show("show protocols all b1"), 15, "graceful restart")
    check("10.2.0.0/16" in n1.routes() and NET in n1.routes("damped") and NET not in n1.routes(), "routes during the restart")
    os.unlink(n2.path("ctl"))
    n2.start(b, c2.replace(*gr).replace("bgp_med = 50", "bgp_med = 60"), "-R")
    lab.wait(lambda: "BGP.med: 60" in "\n".join(n1.routes("damped all").get(NET, [])), 40, "the route after the restart")
    check(NET not in n1.routes() and "10.2.0.0/16" in n1.routes(), "routes after the restart")
    after = histories(n1)
    check(list(after) == [(NET, 0)] and after[NET, 0][1] == 2 and after[NET, 0][2] == "suppressed", f"{before}, then {after}")


def test_add_paths(lab, a, b):
    """Every path has a history of its own, and the others are used."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False, copts="add paths;")
    c1 = c1.replace("ipv4 { import all;", "ipv4 { import all; " + SLOW)
    c1 += 'ipv4 table merged; protocol pipe { table master4; peer table merged; export all; }\n'
    c1 += "protocol kernel { ipv4 { export all; }; merge paths; }\n"
    c2 += f"protocol static flappy {{ ipv4 {{ preference 200; }}; route {NET} blackhole; }}\n"
    c2 += f"protocol static steady {{ ipv4; route {NET} unreachable; }}\n"
    n1.start(a, c1)
    n2.start(b, c2)
    paths = lambda args="": len([t for t in n1.routes(f"{args}").get(NET, []) if "[b1" in t])
    lab.wait(lambda: paths() == 2, 30, "two paths")
    for _ in range(2):
        n2.cli("disable flappy")
        lab.wait(lambda: paths() + paths("damped") == 1, 5, "withdraw of a path")
        n2.cli("enable flappy")
        lab.wait(lambda: paths() + paths("damped") == 2, 5, "return of the path")
    check(paths() == 1 and paths("damped") == 1, f"{n1.show('show route all')}")
    check(paths("table merged") == 1, "a pipe got a suppressed path")
    h = histories(n1)
    check(len(h) == 1 and list(h.values())[0][1:] == (2, "suppressed"), f"unexpected histories {h}")
    lab.wait(lambda: NET in n1.kernel_routes(), 5, "a route in the kernel")
    n1.cli(f"clear damping b1.ipv4 {NET}")
    lab.wait(lambda: paths() == 2 and paths("table merged") == 2, 5, "both paths")


def test_refresh(lab, a, b):
    """A route refresh is not a flap, even when the neighbor has changed its policy. Neither is
    a reload from the import table."""
    n1, n2, c1, c2 = damped_pair(lab, a, b, SLOW + " import table;")
    med = lambda: re.findall(r"BGP.med: (\d+)", "\n".join(sum(n1.routes("protocol b1 all").values(), [])))
    for i in range(1, 5):
        r = n2.reconfigure(c2.replace("bgp_med = 50", f"bgp_med = {i}"))
        check(r[-1][0] in (3, 4), f"{r}")
        lab.wait(lambda: set(med()) == {str(i)}, 10, f"the new policy {i}")
        n1.cli("reload in b1")
    check(histories(n1) == {}, f"refresh is a flap: {histories(n1)}")
    # Withdraws are flaps also with an import table, and suppressed routes survive a reload.
    flap(lab, n1, n2, 2)
    n1.cli("reload in b1")
    n1.reconfigure(c1.replace("ipv4 { import all;", "ipv4 { import filter { bgp_local_pref = 7; accept; };"))
    lab.wait(lambda: "BGP.local_pref: 7" in "\n".join(n1.routes("damped all").get(NET, [])), 10, "the new filter")
    h = histories(n1)
    check(list(h) == [(NET, 0)] and h[NET, 0][1] == 2, f"unexpected histories {h}")
    check(NET in n1.routes("import table b1.ipv4"), "suppressed route is not in the import table")


def test_only_return_is_flap(lab, a, b):
    """Only the announcement after a withdraw has a penalty."""
    damp = SLOW.replace("{", "{ withdraw penalty 0; change penalty 0; readvertise penalty 1000;")
    n1, n2, *_ = damped_pair(lab, a, b, damp)
    flap(lab, n1, n2, 1)
    check(NET in n1.routes() and histories(n1)[NET, 0][1] == 1, f"{histories(n1)}")
    n2.cli("disable flappy")
    lab.wait(lambda: histories(n1)[NET, 0][1:] == (1, "history, withdrawn"), 5, "withdraw")
    n2.cli("enable flappy")
    lab.wait(lambda: NET in n1.routes("damped"), 5, "suppression")


FLOW = "{ dst 10.2.1.0/24; proto 6; }"


def test_flowspec(lab, a, b):
    """The result of validation is not announced by the neighbor, so its change is not a flap."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    rules = "import all; export none; validate; import table; " + SLOW
    n1.start(a, "ipv4 table master4 { trie; };\nflow4 table f4;\n" + c1.replace("  ipv6 { import all;", f"  flow4 {{ {rules} }};\n  ipv6 {{ import all;"))
    c2 = c2.replace("  ipv6 { import all;", "  flow4 { import none; export all; };\n  ipv6 { import all;")
    c2 = "flow4 table f4;\n" + c2 + f"protocol static rules {{ flow4; route flow4 {FLOW}; }}\n"
    c2 = c2.replace("route 10.2.0.0/16 blackhole;", "").replace("protocol bgp", "protocol static covering { ipv4; route 10.2.0.0/16 blackhole; }\nprotocol bgp")
    n2.start(b, c2)
    rule = lambda: n1.show("show route table f4 all")
    lab.wait(lambda: "10.2.1.0/24" in rule() and "unreachable" not in rule(), 30, "a valid rule")
    for _ in range(4):
        n2.cli("disable covering")
        lab.wait(lambda: "unreachable" in rule(), 10, "an invalid rule")
        n1.cli("reload in b1")
        n2.cli("enable covering")
        lab.wait(lambda: "10.2.1.0/24" in rule() and "unreachable" not in rule(), 10, "a valid rule")
        n1.cli("reload in b1")
        n1.cli("show status")
    check(histories(n1) == {}, f"validation is a flap: {histories(n1)}")


def test_limits(lab, a, b):
    """A released route is subject to `import limit`, a suppressed one is not counted there."""
    damp = SLOW + " import limit 2 action block;"
    n1, n2, c1, _ = damped_pair(lab, a, b, SLOW)
    flap(lab, n1, n2, 2)
    n1.reconfigure(c1.replace(SLOW, damp))
    lab.wait(lambda: "Import limit:   2" in n1.show("show protocols all b1"), 5, "the limit")
    check(NET in n1.routes("damped") and len(n1.routes("protocol b1")) == 3, n1.show("show route"))
    n1.cli("clear damping")
    lab.wait(lambda: NET not in n1.routes("damped"), 5, "release")
    check(NET not in n1.routes(), "the limit was exceeded")
    n1.reconfigure(c1.replace(SLOW, SLOW + " import limit 3 action block;"))
    lab.wait(lambda: NET in n1.routes(), 10, "the route after the limit was raised")


def test_monitoring(lab, a, b):
    """A suppressed route has been received (BMP before the filter, MRT), but it is not used
    (BMP after the filter)."""
    n1, n2, c1, _ = damped_pair(lab, a, b, SLOW + " import table;")
    station = monitoring.Collector(lab, n1)
    n1.reconfigure(c1 + monitoring.BMP % "" + "protocol mrt { filename \"/dev/null\"; period 9999; }\n")

    def last(view):
        """The last message about the route in a view."""
        found = [m for m in station.messages() if m.startswith("route") and f" {view} " in m and "100a4d" in m]
        return found[-1].split(f" {view} ")[1].split()[0] if found else None

    lab.wait(lambda: last("pre") == last("post") == "announce", 20, "the route at the station")
    flap(lab, n1, n2, 2)
    check(NET in n1.routes("damped"), "not suppressed")
    lab.wait(lambda: (last("pre"), last("post")) == ("announce", "withdraw"), 10, "suppression at the station")
    dump = n1.path("dump")
    r = n1.cli(f'mrt dump table master4 to "{dump}"')
    lab.wait(lambda: any("net 2 100a4d" in t for t in monitoring.table_dump(dump)), 5, f"the route in the dump, {r}")
    n1.cli("clear damping")
    lab.wait(lambda: last("post") == "announce", 10, "release at the station")


def test_long_lived_restart(lab, a, b):
    """A suppressed route which gets stale stays suppressed, and it may be released then."""
    n1, n2, c1, c2 = damped_pair(lab, a, b, SLOW)
    opts = "hold time 9; graceful restart on; graceful restart time 2; long lived graceful restart on; long lived stale time 60;"
    n1.reconfigure(c1.replace("hold time 9;", opts))
    n2.reconfigure(c2.replace("hold time 9;", opts))
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    lab.wait(lambda: NET in n1.routes(), 10, "the flapping route")
    flap(lab, n1, n2, 2)
    n2.stop(signal.SIGKILL)
    is_stale = lambda args: "(65535,6)" in "\n".join(n1.routes(f"{args}all").get(NET, []))
    lab.wait(lambda: is_stale("damped "), 25, "a stale suppressed route")
    check(NET not in n1.routes(), "a stale route is used in spite of damping")
    check(histories(n1)[NET, 0][1] == 2, f"a restart is a flap: {histories(n1)}")
    n1.cli("clear damping b1")
    lab.wait(lambda: is_stale(""), 5, "release of a stale route")
    os.unlink(n2.path("ctl"))
    n2.start(b, c2.replace("hold time 9;", opts), "-R")
    lab.wait(lambda: NET in n1.routes() and not is_stale(""), 40, "the route after the restart")
    check(histories(n1) == {}, f"a return is a flap: {histories(n1)}")


SPECIAL = """
router id 1.1.1.1;
mpls domain mdom; mpls table mtab;
vpn4 table vpntab; ipv4 table red; ipv4 table blue; ipv4 table sums;
protocol device { scan time 1; }
protocol static flappy { ipv4 { table red; }; route 10.77.0.0/16 blackhole; }
protocol static steady { ipv4 { table red; }; route 10.78.0.0/16 blackhole; }
protocol l3vpn vred { ipv4 { table red; }; vpn4 { table vpntab; }; mpls { label policy prefix; };
  rd 65000:1; export target [(rt, 65000, 1)]; import target none; }
protocol l3vpn vblue { ipv4 { table blue; DAMP }; vpn4 { table vpntab; }; mpls { label policy prefix; };
  rd 65000:2; import target [(rt, 65000, 1)]; export target none; }
protocol aggregator sum { table blue; peer table sums; export all; aggregate on net; merge by { accept; }; }
"""


def test_special_protocols(lab, a, b):
    """Damping in a VRF; an aggregator does not get suppressed routes."""
    n = lab.node("n1")
    n.start(a, SPECIAL.replace("DAMP", SLOW))
    has = lambda args: NET in n.routes(args)
    lab.wait(lambda: has("table blue") and has("table sums"), 10, "routes")
    for i in range(2):
        n.cli("disable flappy")
        lab.wait(lambda: not any(has(x) for x in ("table blue", "table blue damped", "table sums")), 5, "withdraw")
        n.cli("enable flappy")
        lab.wait(lambda: has("table blue") or has("table blue damped"), 5, "return")
    check(has("table blue damped") and not has("table blue") and not has("table sums"), n.show("show route table all"))
    check([h[1:] for h in histories(n).values()] == [(2, "suppressed")], f"{histories(n)}")
    n.cli("reload vblue")
    n.cli("reload vred")
    n.cli("show status")
    check([h[1:] for h in histories(n).values()] == [(2, "suppressed")], f"a reload is a flap: {histories(n)}")
    check("10.78.0.0/16" in n.routes("table sums"), "a stable route")
    n.cli("clear damping")
    lab.wait(lambda: has("table blue") and has("table sums"), 5, "release")


def test_deterministic_med(lab, a, b):
    """The best path of a group is selected from those which are not suppressed."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False, opts="deterministic med;", copts="add paths;")
    c1 = c1.replace("ipv4 { import all;", "ipv4 { import all; " + SLOW)
    c2 = c2.replace("bgp_med = 50;", 'if proto = "flappy" then bgp_med = 10; else bgp_med = 20;')
    c2 += f"protocol static flappy {{ ipv4; route {NET} blackhole; }}\n"
    c2 += f"protocol static steady {{ ipv4; route {NET} unreachable; }}\n"
    n1.start(a, c1)
    n2.start(b, c2)
    best = lambda: re.findall(r"BGP.med: (\d+)", "\n".join(n1.routes("primary all").get(NET, [])))
    lab.wait(lambda: best() == ["10"], 30, "the path with the lower metric")
    for _ in range(2):
        n2.cli("disable flappy")
        lab.wait(lambda: best() == ["20"], 5, "the other path")
        n2.cli("enable flappy")
        lab.wait(lambda: best() == ["10"] or NET in n1.routes("damped"), 5, "return of the path")
    check(best() == ["20"], n1.show("show route all"))
    n1.cli("clear damping")
    lab.wait(lambda: best() == ["10"], 5, "the released path")


for t in [v for k, v in list(globals().items()) if k.startswith("test_")]:
    t.new_only = True
