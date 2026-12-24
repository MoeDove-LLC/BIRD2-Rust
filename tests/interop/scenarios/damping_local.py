"""Route flap damping within one node: a pipe damps routes of a static protocol,
which flap by disabling it or by changing its configuration."""

import re

from netlab import check

CONFIG = """
router id 1.1.1.1;
timeformat protocol iso long ms;
ipv4 table raw;
attribute int my_med;
protocol device { scan time 1; }
protocol static flappy { ipv4 { table raw; }; route 10.77.0.0/16 blackhole { ATTRS }; }
protocol static stable { ipv4 { table raw; }; route 10.78.0.0/16 blackhole; }
protocol static backup { ipv4 { preference 10; }; route 10.77.0.0/16 unreachable; }
protocol pipe p1 { table master4; peer table raw; export none; import filter { FILTER accept; }; DAMPING }
protocol kernel k4 { ipv4 { export all; }; }
"""
# Penalties hardly decay during a test.
SLOW = "import damping { half life 1000; reuse 750; suppress 1500; max suppress time 4000; };"
FAST = "import damping { half life 2; reuse 750; suppress 1500; max suppress time 6; };"

NET = "10.77.0.0/16"


def config(damping=SLOW, attrs="", filter=""):
    return CONFIG.replace("DAMPING", damping).replace("ATTRS", attrs).replace("FILTER", filter)


def start(lab, impl, **options):
    n = lab.node("n1")
    n.start(impl, config(**options))
    lab.wait(lambda: is_used(n) and "10.78.0.0/16" in n.routes(), 10, "routes")
    return n


def is_used(n):
    """The route of the pipe is the best one, not that of `backup`."""
    return re.search(r"\[flappy .*\] \*", "\n".join(n.routes(NET).get(NET, []))) is not None


def is_damped(n):
    return NET in n.routes("damped")


def flap(lab, n, times):
    for _ in range(times):
        n.cli("disable flappy")
        lab.wait(lambda: NET not in n.routes("table raw") and not is_used(n) and not is_damped(n), 5, "withdraw")
        n.cli("enable flappy")
        lab.wait(lambda: is_used(n) or is_damped(n), 5, "return")


def history(n, args="p1"):
    """Rows of `show damping` by network: penalty, flaps, time to reuse, state."""
    rows = {}
    for code, text in n.cli(f"show damping {args}"):
        if code == 1029:
            net, src, name, penalty, flaps, reuse, state = text.split(None, 6)
            check(name.startswith("p1."), f"unexpected channel in {text}")
            rows[net] = (int(penalty), int(flaps), reuse, state)
    return rows


def test_suppression(lab, a, b):
    n = start(lab, a, damping=FAST)
    check(history(n) == {}, "history without flaps")
    flap(lab, n, 1)
    check(is_used(n), "suppressed after a single flap")
    flap(lab, n, 1)
    check(is_damped(n) and not is_used(n), "not suppressed after two flaps")
    # Another route takes over, also in the kernel.
    r = n.cli(f"show route {NET}")
    check(any("[backup" in t and "] *" in t for _, t in r), f"the other route is not used: {r}")
    lab.wait(lambda: f"unreachable {NET}" in n.kernel_routes(), 5, "the other route in the kernel")
    check(is_used(n) is False and "10.78.0.0/16" in n.routes(), "a stable route is missing")
    lab.wait(lambda: is_used(n), 8, "reuse")
    lab.wait(lambda: f"blackhole {NET}" in n.kernel_routes(), 5, "the original route in the kernel")
    check(not is_damped(n), "released route is still listed as suppressed")
    # One half life, removals are grouped within 5 s.
    lab.wait(lambda: history(n) == {}, 9, "removal of the history")


def test_commands(lab, a, b):
    n = start(lab, a)
    check(n.cli("show damping p1")[0][0] == 2029, "heading of `show damping`")
    flap(lab, n, 2)
    rows = history(n)
    check(list(rows) == [NET], f"unexpected histories {rows}")
    penalty, flaps, reuse, state = rows[NET]
    check(1900 <= penalty <= 2000 and flaps == 2 and state == "suppressed", f"unexpected {rows}")
    # 1000 s * log2(2000 / 750)
    check(1350 <= int(reuse) <= 1416, f"unexpected time to reuse {reuse}")
    check(history(n, "") == rows or abs(history(n, "")[NET][0] - penalty) < 5, "`show damping` of all channels")
    check(list(history(n, NET)) == [NET] and list(history(n, f"p1 {NET}")) == [NET], "selection by network")
    check(history(n, "p1 10.78.0.0/16") == {}, "selection by another network")
    for c in ("show damping flappy", "clear damping flappy"):
        r = n.cli(c)
        check(r == [(8003, "No channels with damping match")], f"{c}: {r}")

    r = n.show("show route damped all")
    check(re.search(r"\tdamping: suppressed, penalty (1\d\d\d|2000), 2 flaps, reuse in 1[34]\d\d s", r), f"no details in\n{r}")
    check("10.78.0.0/16" not in r and "[backup" not in r, f"routes not suppressed in\n{r}")
    check(n.cli("show route damped count")[0][1] == "1 of 1 routes for 1 networks in table master4", "count")
    r = n.show("show protocols all p1")
    check(re.search(r"Damping: +1 suppressed, 1 with history", r), f"no damping in\n{r}")
    check("damping" not in n.show("show protocols all flappy").lower(), "damping in a channel without it")
    for c in ("show route damped primary", "show route damped filtered", "show route damped export k4"):
        r = n.cli(c)
        check(r == [(9001, "Incompatible show route options")], f"{c}: {r}")

    n.cli("disable flappy")
    lab.wait(lambda: history(n)[NET][3] == "suppressed, withdrawn", 5, "withdrawn route in the list")
    n.cli("enable flappy")
    lab.wait(lambda: is_damped(n), 5, "return")
    r = n.cli("clear damping p1")
    check(r == [(30, "1 histories cleared, 1 routes released")], f"clear damping: {r}")
    lab.wait(lambda: is_used(n), 2, "release")
    check(history(n) == {}, "history after `clear damping`")


def test_changes_of_attributes(lab, a, b):
    n = start(lab, a, attrs="my_med = 0;")
    for i in range(1, 5):
        check(is_used(n), f"suppressed after {i - 1} changes")
        n.reconfigure(config(attrs=f"my_med = {i};"))
        lab.wait(lambda: history(n).get(NET, (0, 0))[1] == i, 5, f"change {i}")
    check(is_damped(n), f"not suppressed: {history(n)}")
    # The table has the latest version of the route.
    lab.wait(lambda: "my_med: 4" in n.show("show route damped all"), 5, "attributes")
    n.cli("clear damping")
    lab.wait(lambda: "my_med: 4" in "\n".join(n.routes(f"{NET} all")[NET]), 5, "attributes after release")


def test_not_flaps(lab, a, b):
    n = start(lab, a)
    for i in range(4):
        n.cli("reload in p1")
        n.cli("restart p1")
        lab.wait(lambda: is_used(n), 10, "return after a restart")
        n.reconfigure(config(filter=f"my_med = {i};"))
        lab.wait(lambda: f"my_med: {i}" in n.show(f"show route {NET} all"), 5, "effect of the filter")
    check(history(n) == {}, f"history without flaps: {history(n)}")
    # Suppression survives a restart.
    flap(lab, n, 2)
    n.cli("restart p1")
    lab.wait(lambda: is_damped(n), 5, "suppressed route after a restart")
    check(history(n)[NET][1] == 2, f"restart is a flap: {history(n)}")


def test_reconfiguration(lab, a, b):
    n = start(lab, a)
    since = n.show("show protocols p1").splitlines()[-1]
    flap(lab, n, 2)
    # Parameters change, history stays.
    n.reconfigure(config(damping=SLOW.replace("suppress 1500", "suppress 5000")))
    check(is_damped(n) and history(n)[NET][1] == 2, f"history after a change: {history(n)}")
    n.reconfigure(config(damping=SLOW.replace("reuse 750", "reuse 3000").replace("suppress 1500", "suppress 5000")))
    lab.wait(lambda: is_used(n), 2, "release by a higher reuse threshold")
    check(history(n)[NET][1] == 2, "history was lost")
    n.reconfigure(config())
    flap(lab, n, 1)
    check(is_damped(n), "not suppressed by the lower threshold")
    n.reconfigure(config(damping=""))
    lab.wait(lambda: is_used(n), 2, "release after damping was switched off")
    check(n.cli("show damping")[0][0] == 8003, "damping is still active")
    check(n.show("show protocols p1").splitlines()[-1] == since, "the protocol was restarted")


def test_exemption(lab, a, b):
    exempt = f"if net = {NET} then damping = false;"
    n = start(lab, a, filter=exempt)
    flap(lab, n, 3)
    check(is_used(n) and history(n) == {}, "exempt route was damped")
    n.reconfigure(config())
    flap(lab, n, 2)
    check(is_damped(n), "not suppressed without the exemption")
    n.reconfigure(config(filter=exempt))
    lab.wait(lambda: is_used(n), 5, "release of an exempted route")


def test_configuration(lab, a, b):
    """Errors in configuration are reported and the old one stays."""
    n = start(lab, a)
    for text, message in (
        ("import damping { reuse 6000; };", "Damping reuse threshold must be lower than suppress threshold"),
        ("import damping { suppress 20000; };", "Damping suppress threshold 20000 is above maximum penalty 12000"),
        ("import damping { half life 0; };", "half life"),
        ("import damping { withdraw penalty 0; change penalty 0; };", "Damping without any penalty"),
        ("import damping { color 5; };", "syntax error"),
    ):
        r = n.reconfigure(config(damping=text))
        check(r[-1][0] == 8002 and message in r[-1][1], f"{text}: {r}")
    for text in ("import damping;", "import damping on;", "import damping { };", "import damping { half life 15 s; };"):
        r = n.reconfigure(config(damping=text))
        check(r[-1][0] in (3, 4), f"{text}: {r}")
        r = n.show("show protocols all p1")
        check("suppress 6000, reuse 750, maximum" in r, f"{text}:\n{r}")
    n.reconfigure(config(damping="import damping off;"))
    check("Damping" not in n.show("show protocols all p1"), "damping was not switched off")
    # A symbol of the user hides the new attribute.
    r = n.reconfigure("define damping = 5;\n" + config(damping="", filter="if damping != 5 then reject;"))
    check(r[-1][0] in (3, 4), f"symbol `damping`: {r}")
    lab.wait(lambda: is_used(n), 5, "route")


for t in [v for k, v in list(globals().items()) if k.startswith("test_")]:
    t.new_only = True
