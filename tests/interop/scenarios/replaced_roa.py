"""A change of the option `sorted` of a ROA table. The original replaces the table by another one, which is empty until the
cache has sent its data again. Invalid routes must not be used because of that, neither for a moment nor for ever."""

import time

from netlab import check
from scenarios.monitoring import pair
from scenarios.rpki_state import DATA, cache

ROUTER = """router id 1.1.1.1;
protocol device {{ }}
roa4 table r4 {{ min settle time 100 ms; max settle time 200 ms; {option} }};
protocol rpki r {{ roa4 {{ table r4; }}; remote 192.0.2.2 port 3323; retry keep 1; refresh keep 100; expire keep 600; }}
protocol static ours {{ ipv4; route 10.1.5.0/24 blackhole; route 10.2.5.0/24 blackhole; }}
protocol bgp b1 {{ local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; passive; debug {{ routes }}; ipv4 {{ {channel} }}; }}
"""
NEIGHBOR = """router id 2.2.2.2;
protocol device { }
protocol bgp b1 { local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001; connect delay time 0; connect retry time 1;
  ipv4 { import all; export all; }; }
"""


def run(lab, a, b, channel, more, shown):
    """`shown` gives routes of the router and of its neighbor, from which the valid ones are wanted."""
    r, p = pair(lab)
    with open(p.path("data"), "w") as f:
        f.write(DATA)
    cache(p)
    r.start(a, ROUTER.format(option="", channel=channel))
    lab.wait(lambda: len(r.routes("table r4")) == 2, 10, "data of the cache")
    p.start(b, NEIGHBOR + more)
    lab.wait_up(p, "b1", "Established")
    lab.wait(lambda: shown(r, p), 10, "routes")
    before = list(shown(r, p))
    check(len(before) == 1, f"routes before: {before}")
    r.reconfigure(ROUTER.format(option="sorted;", channel=channel))
    lab.wait(lambda: r.cli("configure status")[0][0] == 3, 10, "the end of the reconfiguration")
    # Time for an export, and for the protocol `rpki` to start again
    for _ in range(2):
        time.sleep(1.5)
        lab.wait(lambda: len(r.routes("table r4")) == 2, 10, "data of the cache")
        check(list(shown(r, p)) == before, f"routes after the change: {list(shown(r, p))}, before: {before}")
    return r.log()


def test_exported_routes(lab, a, b):
    """The original does not follow changes of ROA here, and so it has nothing to do."""
    run(lab, a, b, "import none; export where roa_check(r4, net, 65001) != ROA_INVALID; next hop self;", "",
        lambda r, p: p.routes("protocol b1"))


RECEIVED = "%s import where roa_check(r4, net, 65002) != ROA_INVALID; export none;"
ROUTES = "protocol static s { ipv4; route 10.2.6.0/24 blackhole; route 10.9.6.0/24 blackhole; }"


def test_received_routes(lab, a, b):
    """The same for received routes."""
    run(lab, a, b, RECEIVED % "", ROUTES, lambda r, p: r.routes("protocol b1"))


def test_followed_changes(lab, a, b):
    """Here changes of ROA are followed, and the reconfiguration never ends in the original."""
    log = run(lab, a, b, RECEIVED % "import table;", ROUTES, lambda r, p: r.routes("protocol b1"))
    used = [l for l in log.splitlines() if "10.2.6.0/24" in l]
    check(not used, "an invalid route was used:\n" + "\n".join(used))


test_followed_changes.new_only = True
