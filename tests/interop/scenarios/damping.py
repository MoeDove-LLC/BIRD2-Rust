"""Route flap damping, which the original does not have (side `a` is new)."""

import re

from netlab import check
from scenarios import bgp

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


for t in (test_suppress_and_reuse, test_clear, test_not_flaps, test_disable_and_exempt):
    t.new_only = True
