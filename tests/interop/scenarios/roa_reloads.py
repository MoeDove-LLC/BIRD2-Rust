"""Changes of ROA and ASPA tables when the configuration changes too. Sooner or later, all routes have to be what the
filters make of them now."""

import time

from netlab import check

BASE = """router id 1.1.1.1;
roa4 table r {{ min settle time {settle}; max settle time {settle}; }};
aspa table a {{ min settle time {settle}; max settle time {settle}; }};
function bad_origin() -> bool {{ return roa_check(r, net, 1) = ROA_INVALID; }}
function bad_path() -> bool {{ return aspa_check(a, +empty+.prepend(6).prepend(5), true) = ASPA_INVALID; }}
protocol device {{ }}
protocol static roas {{ roa4 {{ table r; }}; {roas} }}
protocol static aspas {{ aspa {{ table a; }}; {aspas} }}
protocol static s {{ ipv4 {{ {options} import filter {{ if {check}() then preference = 7; {imports} accept; }}; }};
  route 10.1.0.0/16 blackhole; }}
protocol kernel k {{ kernel table 7; ipv4 {{ {options} export filter {{ if {check}() then reject; {exports} accept; }}; }}; }}
"""
CHECKS = {
    "bad_origin": {"roas": "route 10.1.0.0/16 max 24 as 2;"},
    "bad_path": {"aspas": "route aspa 6 providers 7;"},
}


def config(name, is_bad, **more):
    values = dict(roas="", aspas="", options="", imports="", exports="", settle="10 ms", check=name) | more
    return BASE.format(**values | (CHECKS[name] if is_bad else {}))


def state(n):
    """Whether the route is known as bad in both directions"""
    imported = n.show("show route 10.1.0.0/16 protocol s")
    exported = "10.1.0.0/16" in n.routes("exported k")
    check("10.1.0.0/16" in imported, "no route")
    return "(7)" in imported, not exported


def start(lab, impls, **options):
    """A daemon of each implementation for each kind of tables, which is given by the name of a check"""
    nodes = []
    for i, impl in enumerate(impls):
        for name in CHECKS:
            n = lab.node(f"{impl}-{name}-{i}")
            n.start(impl, config(name, False, **options))
            nodes.append((n, name))
    for n, _ in nodes:
        lab.wait(lambda: state(n) == (False, False), 10, f"{n.name}: routes")
    return nodes


def test_settling_changes(lab, a, b):
    """Changes which have not settled yet when the configuration changes"""
    nodes = start(lab, (a, b), settle="1 s")
    bad = False
    for more, cmd in [
        (dict(exports="krt_metric = 8;"), "configure"),
        (dict(imports="igp_metric = 8;"), "configure"),
        (dict(imports="igp_metric = 9;", exports="krt_metric = 9;"), "configure soft"),
        ({}, "configure soft"),
    ]:
        # Nothing is left from the last time.
        time.sleep(1.5)
        bad = not bad
        for n, name in nodes:
            n.reconfigure(config(name, bad, settle="1 s"))
            n.reconfigure(config(name, bad, settle="1 s", **more), cmd)
        for n, name in nodes:
            lab.wait(lambda: state(n) == (bad, bad), 10, f"{n.name}: routes after {cmd} with {more}")


def test_missed_changes(lab, a, b):
    """Changes while the option `rpki reload` is off. In the original, they have no effect before the next one."""
    nodes = start(lab, [a], options="rpki reload off;")
    for n, name in nodes:
        n.reconfigure(config(name, True, options="rpki reload off;"))
    time.sleep(1)
    for n, name in nodes:
        check(state(n) == (False, False), f"{n.name}: a reload although it is off")
        n.reconfigure(config(name, True))
        lab.wait(lambda: state(n) == (True, True), 5, f"{n.name}: routes as they should be")


def test_waiting_changes(lab, a, b):
    """Changes which wait for the end of `rpki reload interval`, while other things change"""
    limited = "rpki reload interval 1000;"
    nodes = start(lab, [a], options=limited)
    for bad in [True, False]:
        for n, name in nodes:
            n.reconfigure(config(name, bad, options=limited))
        time.sleep(1)
        for n, name in nodes:
            check(state(n) == (True, True), f"{n.name}: {state(n)}")
    for n, name in nodes:
        # One direction gets another filter, and the other one still waits.
        n.reconfigure(config(name, False, options=limited, exports="krt_metric = 8;"))
        lab.wait(lambda: state(n) == (True, False), 5, f"{n.name}: exported route")
        time.sleep(0.5)
        check(state(n) == (True, False), f"{n.name}: {state(n)}")
        n.reconfigure(config(name, False, exports="krt_metric = 8;"))
        lab.wait(lambda: state(n) == (False, False), 5, f"{n.name}: imported route")


test_missed_changes.new_only = True
test_waiting_changes.new_only = True
