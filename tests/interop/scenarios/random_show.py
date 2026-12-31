"""Random combinations of arguments of `show route`: both implementations have to give
the same replies, including errors. The seed is in BIRD_SEED."""

import os
import random
import re

from netlab import check
from scenarios.show import CONFIG

MORE = """
define mynet = 10.1.0.0/16; define myip = 10.1.2.3; define myint = 5; define mynet6 = 2001:db8:1::/48;
define myvpn = 65001:1 10.1.0.0/16;
ipv4 table acc4; ipv4 table any4;
filter flt { if net.len = 16 then accept; reject; }
filter setter { my_int = 9; preference = 5; accept; }
protocol pipe pacc { table master4; peer table acc4; import none; export filter { if gw = 10.0.0.3 then accept; reject; }; }
protocol static dis { disabled; ipv4 { table t3; }; route 10.77.0.0/16 blackhole; }
protocol static kept { ipv4 { table any4; import where net.len > 16; import keep filtered; }; route 10.77.0.0/16 blackhole; route 10.77.1.0/24 via 10.0.0.2 via 10.0.0.3 mpls 5; }
protocol bgp b1 { local 10.0.0.1 as 1; neighbor 10.0.0.2 as 2; ipv4 { import all; export all; import table; export table; }; ipv6 { import all; export where net.len = 48; add paths; }; }
protocol bgp b2 { disabled; local 10.0.0.1 as 1; neighbor 10.0.0.3 as 2; ipv4 mpls { import all; export all; }; vpn4 mpls { import all; export all; }; mpls {}; }
protocol rip r1 { ipv4 { export where preference > 100; }; interface "eth1"; }
"""
PROTOCOLS = "s4 backup equal bad filtered4 many s6 ssadr sv4 sr4 sas sf4 sm p1 k4 k4b d1 dis kept pacc b1 b2 r1 device1".split()
TABLES = "master4 master6 t2 t3 empty4 sorted4 sorted6 sadr6 v4 v6 r4 r6 as1 f4 f6 m1 acc4 any4 all".split()
CHANNELS = "ipv4 ipv4 ipv4 ipv6 ipv4_mpls mpls pri sec vpn4 vpn4_mpls ipv6_sadr roa4 flow4 aspa".split()
IP_NETS = """10.1.0.0/16; 10.0.0.0/8; 10.77.1.0/24; 10.6.0.0/16; 10.99.0.0/16; 0.0.0.0/0; 2001:db8:1::/48; 2001:db8::/32;
    ::/0; mynet; mynet6; myint; s4; 10.1.0.1/16""".split(";")
NETS = IP_NETS + """65001:1 10.1.0.0/16; 65001:1 2001:db8:1::/48; 2001:db8:1::/48 from 2001:db8:2::/48; mpls 700; myvpn;
    10.0.0.0/8 max 24 as 65001; aspa 65001; flow4 { dst 10.0.0.0/8# port 80 || 1000..2000# }""".replace("\n", " ").split(";")
ADDRESSES = "10.1.2.3 10.6.7.8 10.77.1.1 10.99.1.1 2001:db8:1::7 myip myint 0.0.0.0 ::".split()
CONDITIONS = """true; false; net.len = 16; net ~ [10.0.0.0/8+]; source = RTS_STATIC; preference > 120; proto = "s4"; ifname = "eth1";
    gw = 10.0.0.3; my_int = 77; defined(my_int); 1; igp_metric > 5; dest = RTD_UNICAST; my_path ~ [= * 65002 * =]; 5/0 = 1;
    roa_check(r4, net, 65001) = ROA_VALID""".replace("\n", " ").split(";")
FILTERS = "flt; setter; with_attrs; s4; { preference = 7# accept# }; { gw = 10.0.0.7# accept# }; { reject# }".split(";")


def argument(rnd):
    """One argument, which may be wrong."""
    channel = lambda: f"{rnd.choice(PROTOCOLS)}.{rnd.choice(CHANNELS)}"
    source = lambda: channel() if rnd.random() < 0.4 else rnd.choice(PROTOCOLS)
    kinds = {
        lambda: rnd.choice(NETS): 18,
        lambda: "for " + rnd.choice(ADDRESSES + IP_NETS): 9,
        lambda: "in " + rnd.choice(IP_NETS): 6,
        lambda: "table " + rnd.choice(TABLES): 15,
        lambda: rnd.choice(["import", "export"]) + " table " + rnd.choice([channel(), "b1.ipv4"]): 2,
        lambda: "where " + rnd.choice(CONDITIONS): 8,
        lambda: "filter " + rnd.choice(FILTERS): 3,
        lambda: rnd.choice(["all", "all", "primary", "filtered"]): 16,
        lambda: f"{rnd.choice(['preexport', 'export', 'noexport', 'exported'])} {source()}": 13,
        lambda: "protocol " + rnd.choice(PROTOCOLS): 4,
        lambda: rnd.choice(["stats", "count"]): 6,
    }
    text = rnd.choices(list(kinds), list(kinds.values()))[0]()
    return re.sub(r"\s+", " ", text.strip()).replace("#", ";")


def has_new_meaning(command):
    """Combinations with named tables of other types, which the original refuses."""
    return re.search(r"\b(in|for) ", command) and re.search(r" table (v|r|f|sadr)", command)


def plain(reply):
    """Reply without times and without documented differences."""
    out = []
    for code, text in reply:
        text = re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", text)
        text = re.sub(r"^(\tdev .*) weight \d+$", r"\1", text)
        text = re.sub(r"^syntax error,.*", "syntax error", text)
        # Printed by the original only when whole tables are listed
        if not re.match(r"\d+ of \d+ routes for|Total: |$", text):
            out.append((code, text))
    # Statistics of a single network have a heading here even when no route is shown.
    is_heading = lambda i: i < len(out) and out[i][1].startswith("Table ")
    return [r for i, r in enumerate(out) if not is_heading(i) or i + 1 < len(out) and not is_heading(i + 1)]


def test_arguments(lab, a, b):
    nodes = lab.node("n1"), lab.node("n2")
    for n, impl in zip(nodes, (a, b)):
        n.ip("link", "add", "eth1", "type", "veth", "peer", "name", "peer1")
        n.ip("link", "set", "eth1", "address", "02:00:00:00:00:01")
        n.ip("addr", "add", "10.0.0.1/24", "dev", "eth1")
        n.ip("addr", "add", "2001:db8::1/64", "dev", "eth1", "nodad")
        n.ip("link", "set", "peer1", "up")
        n.ip("link", "set", "eth1", "up")
        n.start(impl, CONFIG + MORE)
        lab.wait(lambda: "10.11.0.0" in n.ip("route", "show", "table", "100", check=False), 15, "routes in the kernel")
        lab.wait(lambda: "10.1.0.0" in n.ip("route", "show", "table", "101"), 15, "routes in the kernel")
        lab.wait(lambda: "2001:db8:1::/48" in n.routes("2001:db8:1::/48"), 15, "IPv6 routes")
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))
    lengths = [1, 1, 1, 2, 2, 2, 3, 3, 4]
    commands = ["show route " + " ".join(argument(rnd) for _ in range(rnd.choice(lengths))) for _ in range(2000)]
    commands = [c for c in commands if not has_new_meaning(c)]
    failed = []
    for i in range(0, len(commands), 100):
        part = commands[i : i + 100]
        for c, x, y in zip(part, *(n.session(part) for n in nodes)):
            x, y = plain(x), plain(y)
            if x != y:
                d = next((d for d, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
                failed.append(f"{c}\n  {a}: {x[d : d + 2]}\n  {b}: {y[d : d + 2]}")
    check(not failed, f"{len(failed)} of {len(commands)} replies differ:\n" + "\n".join(failed[:20]))
    return f"{len(commands)} commands"


test_arguments.differential = True
