"""Random histories of changes, after which both implementations have to have the
same content of tables, including the order of routes. And tables which are replaced by others
of the same name."""

import os
import random
import re

from netlab import check
from scenarios.basic import normalise
from scenarios.monitoring import BMP, NEIGHBOR, Collector, pair

BASE = """
router id 1.1.1.1;
ipv4 table t1 sorted;
ipv4 table t2;
protocol device {{ scan time 1; }}
protocol direct {{ ipv4 {{ table t2; }}; }}
protocol kernel k4 {{ ipv4 {{ export {k4}; }}; merge paths {merge}; }}
protocol pipe p1 {{ table t1; peer table t2; import {p1i}; export {p1e}; }}
protocol pipe p2 {{ table master4; peer table t1; import none; export {p2e}; }}
{statics}
"""
FILTERS = ["none", "where net ~ [10.0.0.0/13+]", "where net.len = 16", "filter { preference = 150; accept; }",
           "filter { if net ~ [10.2.0.0/16+, 10.9.0.0/16+] then reject; %s accept; }"] + ["all"] * 5
KEEPS_FILTERED = 3


def random_filter(rnd, attribute=""):
    return rnd.choice(FILTERS).replace("%s", attribute)


def random_route(rnd, net, recursive):
    gws = rnd.sample(["192.0.2.2", "192.0.2.3", "192.0.2.4"], 3)
    kind = rnd.randrange(8)
    if kind == 0:
        return f"route {net} {rnd.choice(['blackhole', 'unreachable', 'prohibit'])};"
    if kind < 3 and recursive:
        return f"route {net} recursive 10.{rnd.randrange(12)}.0.1;"
    if kind == 3:
        return f"route {net} via {gws[0]} weight {rnd.randrange(1, 4)} via {gws[1]};"
    return f"route {net} via {gws[0]};"


def channel_options(rnd, i):
    """Options of a static protocol. They are the same in the whole history, as the
    order of a reload caused by their change is different, see DIFFERENCES.md. One
    protocol keeps filtered routes."""
    table = rnd.choice(["master4", "master4", "t1", "t2"]) if i > 1 else "master4"
    pref, igp = rnd.choice([100, 100, 100, 150, 200]), "igp table master4;" if rnd.randrange(3) == 0 else ""
    if i == KEEPS_FILTERED:
        flt = "where net ~ [10.0.0.0/13+]; import keep filtered"
    elif table != "master4" and not igp:
        # Next hops are resolved through a table behind a pipe, which gets routes
        # later than in the original. That may change the order of equally good
        # routes, see DIFFERENCES.md, so there must not be any.
        pref, flt = 110 + i, "all"
    else:
        # Not in pipes: the original takes the same value set twice for a change.
        flt = random_filter(rnd, "igp_metric = 7;")
    return f"ipv4 {{ table {table}; preference {pref}; import {flt}; }}; {igp}"


def random_static(rnd, i, options):
    nets = rnd.sample([f"10.{n}.0.0/16" for n in range(12)] + ["10.0.0.0/8", "10.1.2.0/24"], rnd.randrange(3, 10))
    # In the original, a filtered recursive route prevents the use of other routes
    # to the same network for resolution, see DIFFERENCES.md.
    routes = "\n  ".join(random_route(rnd, n, i != KEEPS_FILTERED) for n in sorted(nets))
    return f"protocol static s{i} {{ {options}\n  {routes}\n}}"


class Config:
    """Every change is made to a part of the configuration."""

    def __init__(self, rnd):
        self.rnd = rnd
        self.parts = {"k4": "all", "merge": "yes", "p1i": "all", "p1e": "all", "p2e": "all"}
        self.options = [channel_options(rnd, i) for i in range(5)]
        self.statics = {i: random_static(rnd, i, self.options[i]) for i in range(4)}

    def change(self):
        if self.rnd.randrange(3) == 0:
            key = self.rnd.choice(["k4", "p1i", "p1e", "p2e"])
            self.parts[key] = random_filter(self.rnd)
        else:
            i = self.rnd.randrange(5)
            if i in self.statics and self.rnd.randrange(4) == 0:
                del self.statics[i]
            else:
                self.statics[i] = random_static(self.rnd, i, self.options[i])

    def text(self):
        return BASE.format(statics="\n".join(self.statics[i] for i in sorted(self.statics)), **self.parts)


def state(n):
    text = "\n".join(normalise(n.show(f"show route all {what}")) for what in ("table all", "filtered table all"))
    return text + "\n" + n.kernel_routes()


def counts(n):
    """Numbers of routes in statistics of all channels."""
    return re.findall(r"(?m)^(\S+).*\n|^ +Routes: +(.*)$", n.show("show protocols all"))


def run_history(lab, a, b, seed, steps):
    rnd = random.Random(seed)
    cf = Config(rnd)
    nodes = []
    for i, impl in enumerate((a, b)):
        n, p = lab.node(f"n{i}s{seed}"), lab.node(f"p{i}s{seed}")
        lab.link(n, p, ("192.0.2.1/24", "192.0.2.2/24"), names=("eth0", "eth0"))
        n.start(impl, cf.text())
        nodes.append(n)
    log = ["start"]

    def compare():
        # The kernel protocol works on its own schedule.
        def same():
            x, y = (state(n) for n in nodes)
            return x == y and state(nodes[0]) == x and [counts(n) for n in nodes][0] == counts(nodes[1])
        try:
            lab.wait(same, 6, "the same state")
        except Exception:
            x, y = (state(n) + "\n" + str(counts(n)) for n in nodes)
            check(x == y, f"seed {seed}, after {log}:\n--- {a}\n{x}\n--- {b}\n{y}\n--- configuration\n{cf.text()}")

    compare()
    for _ in range(steps):
        step = rnd.randrange(10)
        if step < 6:
            cf.change()
            for n in nodes:
                n.reconfigure(cf.text())
            log.append("reconfigure")
        elif step < 9:
            cmd = rnd.choice(["disable", "enable", "restart", "reload", "reload in", "reload out"])
            name = rnd.choice(["p1", "p2", "k4"] + [f"s{i}" for i in cf.statics])
            for n in nodes:
                n.cli(f"{cmd} {name}")
            log.append(f"{cmd} {name}")
        else:
            state_ = rnd.choice(["up", "down", "up"])
            for n in nodes:
                n.ip("link", "set", "eth0", state_)
            log.append(f"link {state_}")
        compare()


def test_random_history(lab, a, b):
    for seed in range(int(os.environ.get("SEEDS", 3))):
        run_history(lab, a, b, seed, 12)


USERS = """
router id 1.1.1.1;
roa4 table roas {roas};
aspa table aspas {aspas};
ipv4 table hops {hops};
ipv4 table prefixes {prefixes};
flow4 table rules {rules};
ipv4 table copies {copies};
ipv4 table groups {groups};
ipv4 table vrf1 {vrf1};
vpn4 table vpntab {vpntab};
mpls table labels {labels};
mpls domain d;
function is_valid() -> bool {{ return source != RTS_BGP || roa_check(roas) != ROA_INVALID; }}
filter checked {{ if is_valid() then accept; reject; }}
protocol device {{ }}
protocol static data1 {{ roa4 {{ table roas; }}; route 10.1.0.0/16 max 24 as {asn}; }}
protocol static data2 {{ aspa {{ table aspas; }}; route aspa 65002 transit; }}
protocol static hops1 {{ ipv4 {{ table hops; }}; route 192.0.2.0/24 via "to-p0"; route 10.99.0.0/16 via 192.0.2.2; }}
protocol static recursive1 {{ ipv4 {{ table copies; }}; igp table hops; route 10.50.0.0/16 recursive 10.99.0.1; }}
protocol pipe p1 {{ table prefixes; peer table copies; export filter checked; import none; }}
protocol aggregator {{ table prefixes; peer table groups; export where is_valid(); aggregate on net;
  merge by {{ for route r in routes do {{ if roa_check(roas, r.net, 1) != ROA_VALID then accept; }} accept; }}; }}
protocol static s1 {{ ipv4 {{ table vrf1; }}; route 10.60.0.0/16 via 192.0.2.2; }}
protocol l3vpn v1 {{ ipv4 {{ table vrf1; }}; vpn4 {{ table vpntab; }}; mpls {{ table labels; domain d; label policy prefix; }};
  rd 65001:1; route target (rt, 65001, 1); }}
protocol mrt dumps {{ table "*"; filter checked; period 1; filename "{dumps}"; }}
protocol bgp b1 {{
  local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; passive;
  error wait time 1, 1; hold time 240;
  ipv4 {{ table prefixes; igp table hops; gateway direct; import table; export table; export filter checked;
    import where is_valid() && aspa_check(aspas, bgp_path, true) != ASPA_INVALID; }};
  ipv6 {{ import none; export none; }};
  flow4 {{ table rules; base table prefixes; validate; import all; export none; }};
}}
"""
ANNOUNCER = "flow4 table rules;" + NEIGHBOR.replace("ipv6 { import all", "flow4 { table rules; import none; export all; }; ipv6 { import all") + """
protocol static f { flow4 { table rules; }; route flow4 { dst 10.1.0.0/16; }; }
"""


def test_replaced_tables(lab, a, b):
    """Some options of a table cannot be changed, so it is replaced. All who use it have to leave
    the old one, otherwise the reconfiguration never ends and the next ones only wait. The
    original does not leave tables used by `roa_check`."""
    replace_tables(lab, a, b, USERS)


def replace_tables(lab, a, b, users):
    r, p = pair(lab)
    Collector(lab, r)
    options = dict.fromkeys(re.findall(r"table \w+ \{(\w+)\}", users), "")
    if "prefixes" in options:
        # Validation of flow specifications needs the trie.
        options["prefixes"] = "trie;"
    config = lambda asn=65002: users.format(dumps=r.path("dump"), asn=asn, **{t: f"{{ {o} }}" for t, o in options.items()}) + BMP % "monitoring rib local;"
    # A label which was returned is not used again at once.
    networks = lambda t: len(r.routes(f"table {t}")) if t == "labels" else list(r.routes(f"table {t}"))
    shown = lambda: {t: networks(t) for t in options}
    p.start(b, ANNOUNCER % ("", ""))
    r.start(a, config())
    for name in ("b1", "m1"):
        lab.wait_up(r, name, "Established")
    lab.wait(lambda: all(shown().values()), 10, "routes in all tables")
    before = shown()

    def finished(what):
        lab.wait(lambda: r.cli("configure status")[0][0] == 3, 10, f"the end of the reconfiguration after {what}")
        lab.wait(lambda: shown() == before and r.proto_state("b1")[0] == r.proto_state("m1")[0] == "up", 15, f"routes after {what}")

    for t, old in list(options.items()):
        for command, option in (("configure", "sorted;"), ("configure undo", ""), ("configure soft", "sorted;"), ("configure", "")):
            options[t] = old + option
            reply = r.cli(command) if command == "configure undo" else r.reconfigure(config(), command)
            check(reply[-1][0] in (3, 4), f"reply to `{command}` of {t} with {options[t]}: {reply}")
            finished(f"`{command}` of {t} with {options[t]}")
    # Changes of the new table of ROA are followed.
    r.reconfigure(config(asn=7))
    lab.wait(lambda: all("10.1.0.0/16" not in r.routes(f"table {t}") for t in ("prefixes", "copies", "groups")), 10, "removal of an invalid route")


test_replaced_tables.new_only = True
test_replaced_tables.weight = 2
