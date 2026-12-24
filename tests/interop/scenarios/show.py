"""Output of `show route`: both implementations get the same configuration and
commands and have to give the same replies, including reply codes."""

import re

from netlab import check

CONFIG = """
router id 1.1.1.1;
debug protocols { states };
attribute int my_int;
attribute string my_text;
attribute bgppath my_path;
attribute clist my_community;
attribute eclist my_ext_community;
attribute lclist my_large_community;

ipv4 table t2;
ipv4 table t3;
ipv4 table empty4;
ipv4 table sorted4 { trie yes; };
ipv6 table sorted6 { trie yes; };
ipv6 sadr table sadr6;
vpn4 table v4;
vpn6 table v6;
roa4 table r4;
roa6 table r6;
aspa table as1;
flow4 table f4;
flow6 table f6;
mpls domain mdom;
mpls table m1;

protocol device { }
protocol direct d1 { ipv4; ipv6; interface "eth*"; }

filter with_attrs {
  my_int = 77;
  my_text = "some text";
  my_path = prepend(prepend(prepend(+empty+, 65003), 65002), 4200000001);
  my_community = add(add(-empty-, (65001, 10)), (65535, 666));
  my_ext_community = add(add(--empty--, (rt, 65001, 20)), (generic, 0x43000000, 0x1));
  my_large_community = add(---empty---, (4200000001, 10, 20));
  igp_metric = 30;
  krt_prefsrc = 10.0.0.1;
  krt_metric = 32;
  krt_mtu = 1400;
  accept;
}

filter long_lists {
  LONG
  accept;
}

protocol static s4 { ipv4 { preference 150; import filter with_attrs; };
  route 10.1.0.0/16 via 10.0.0.2;
  route 10.2.0.0/16 blackhole;
  route 10.3.0.0/16 unreachable;
  route 10.4.0.0/16 prohibit;
  route 10.5.0.0/16 via "eth1";
  route 10.6.0.0/16 via 10.0.0.2 weight 2 via 10.0.0.3 onlink via "eth1" weight 7;
  route 10.7.0.0/16 recursive 10.1.0.1;
  route 10.8.0.0/16 via 10.0.0.2 mpls 100/200;
  route 10.9.0.0/16 via 10.0.0.2 { preference = 170; };
}
protocol static backup { ipv4;
  route 10.1.0.0/16 via 10.0.0.3;
  route 10.2.0.0/16 via 10.0.0.3;
  route 10.9.0.0/16 via 10.0.0.3;
  route 10.11.0.0/16 via 10.0.0.3;
}
# Merged with those of `backup` for the kernel
protocol static equal { ipv4;
  route 10.11.0.0/16 via 10.0.0.2;
}
# Refused by the kernel, as it is not a local address
protocol static bad { ipv4;
  route 10.13.0.0/16 via 10.0.0.2 { krt_prefsrc = 10.99.99.99; };
}
protocol static filtered4 { ipv4 { import keep filtered; import where net.len = 24; };
  route 10.1.0.0/16 via 10.0.0.3;
  route 10.12.0.0/16 via 10.0.0.3;
  route 10.12.1.0/24 via 10.0.0.3;
}
protocol static long4 { ipv4 { table t3; import filter long_lists; };
  route 10.20.0.0/16 blackhole;
}
protocol static many { ipv4 { table sorted4; };
  MANY
}
protocol static s6 { ipv6;
  route 2001:db8:1::/48 via 2001:db8::2;
  route 2001:db8:2::/48 via fe80::1%eth1;
  route 2001:db8:1234:5678:9abc:def0::/96 blackhole;
}
protocol static many6 { ipv6 { table sorted6; };
  route 2001:db8:1::/48 blackhole;
  route 2001:db8:1:1::/64 blackhole;
  route 2001:db8:1::1/128 blackhole;
  route 2001:db8:2::/48 blackhole;
}
protocol static ssadr { ipv6 sadr { table sadr6; }; route 2001:db8:1::/48 from 2001:db8:2::/48 via 2001:db8::2; }
protocol static sv4 { vpn4 { table v4; }; route 65001:1 10.1.0.0/16 via 10.0.0.2 mpls 300; }
protocol static sv6 { vpn6 { table v6; }; route 65001:1 2001:db8:1::/48 via 2001:db8::2 mpls 300; }
protocol static sr4 { roa4 { table r4; }; route 10.0.0.0/8 max 24 as 65001; route 10.0.0.0/8 max 24 as 65002; }
protocol static sr6 { roa6 { table r6; }; route 2001:db8::/32 max 48 as 65001; }
protocol static sas { aspa { table as1; }; route aspa 65001 providers 65002, 65003; route aspa 65005 transit; }
protocol static sf4 { flow4 { table f4; }; route flow4 { dst 10.0.0.0/8; port 80 || 1000..2000; }; }
protocol static sf6 { flow6 { table f6; }; route flow6 { dst 2001:db8::/32; next header 6; }; }
protocol static sm { mpls { table m1; }; route mpls 700 via 10.0.0.2 mpls 800; route mpls 701 via 10.0.0.2; }

protocol pipe p1 { table master4; peer table t2; import none;
  export filter { if net ~ [ 10.1.0.0/16, 10.5.0.0/16, 10.9.0.0/16 ] then { my_int = 6; accept; } reject; };
}
protocol kernel k4 { kernel table 100; merge paths yes; ipv4 { export where net ~ [ 10.1.0.0/16, 10.11.0.0/16, 10.13.0.0/16 ]; }; }
protocol kernel k4b { kernel table 101; ipv4 { table t2; export where source = RTS_STATIC && net != 10.5.0.0/16; }; }
"""
LONG = "\n  ".join(
    f"my_community.add((65001, {i * 37 % 60000})); my_large_community.add((65001, {i}, {i * i}));"
    f" my_ext_community.add((rt, 65001, {i * 1000}));"
    for i in range(90)
)
MANY = "\n  ".join(f"route 10.{i % 7}.{i}.0/24 blackhole;" for i in range(200))
CONFIG = CONFIG.replace("LONG", LONG).replace("MANY", MANY)

COMMANDS = """
show route
show route all
show route primary
show route primary all
show route filtered
show route filtered all
show route stats
show route count
show route table t2
show route table t2 all
show route table t3 all
show route table empty4
show route table empty4 table t2
show route table empty4 count
show route table empty4 stats
show route table master4 table t2 stats
show route table master4 table t2 count
show route table all
show route table all all
show route table all count
show route table all stats
show route protocol s4
show route protocol s4 stats
show route protocol s4 all
show route protocol s6
show route protocol d1
show route where net.len > 16
show route where source = RTS_DEVICE
show route where preference > 160 primary
show route filter with_attrs
show route filter { igp_metric = 1000; accept; } all
show route where net ~ [ 10.1.0.0/16 ] stats
show route where false
show route 10.1.0.0/16
show route 10.1.0.0/16 all
show route 10.1.0.0/16 primary
show route 10.1.0.0/16 table t2
show route 10.1.0.0/16 table t2 table master4
show route 10.1.0.0/16 table all
show route 10.99.0.0/16
show route 2001:db8:1::/48
show route for 10.1.2.3
show route for 10.1.2.0/24
show route for 10.99.1.2
show route for 10.99.1.2 table master4
show route for 2001:db8:1::5
show route in 10.0.0.0/8
show route in 10.12.0.0/16
show route in 10.0.0.0/8 table sorted4
show route in 10.3.0.0/16 table sorted4
show route in 10.3.3.0/24 table sorted4
show route in 192.168.0.0/16 table sorted4
show route in 2001:db8:1::/48 table sorted6
show route in 2001:db8::/32
show route in 10.0.0.0/8 count
show route in 10.0.0.0/8 stats
show route table sorted4
show route export p1
show route export p1 all
show route export p1.ipv4
show route export p1 stats
show route export p1 count
show route export p1 primary
show route export p1 10.1.0.0/16
show route export p1 10.2.0.0/16
show route preexport p1
show route preexport p1 stats
show route noexport p1
show route noexport p1 count
show route exported p1
show route exported p1 all
show route export k4
show route export k4 all
show route noexport k4
show route preexport k4
show route exported k4
show route export k4 stats
show route export k4b
show route noexport k4b
show route preexport k4b
show route exported k4b
show route exported k4b protocol backup
show route export s4
show route export p1 table t3
show route primary filtered
show route filtered export p1
show route 10.1.0.0/16 table master6
show route 2001:db8::/32 table t2
show route table nonexistent
show route protocol nonexistent
show route export nonexistent
show route table r4 all
show route table v4 all
show route table v6 all
show route table as1 all
show route table f4 all
show route table f6 all
show route table m1 all
show route table sadr6 all
""".strip().splitlines()


PROTOCOL_ATTRS = """
router id 1.1.1.1;
protocol static s4 { ipv4 { import filter {
    bgp_path.prepend(65003);
    bgp_path.prepend(65002);
    bgp_path.prepend(4200000001);
    bgp_origin = ORIGIN_EGP;
    bgp_med = 5;
    bgp_local_pref = 150;
    bgp_community.add((65001, 10));
    bgp_community.add((65535, 65281));
    bgp_ext_community.add((rt, 65001, 20));
    bgp_ext_community.add((ro, 1.2.3.4, 20));
    bgp_large_community.add((4200000001, 10, 20));
    ospf_metric1 = 9;
    ospf_tag = 0x1234;
    rip_metric = 4;
    accept;
  }; };
  route 10.1.0.0/16 blackhole;
}
"""


def reply(node, command):
    """Reply without times. Networks are sorted, as their order depends on the
    hash function, except for ordered walks through a trie."""
    r = [(c, re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", t)) for c, t in node.cli(command)]
    # The original forgets the weight of device next hops, see DIFFERENCES.md.
    r = [(c, re.sub(r"^(\tdev .*) weight \d+$", r"\1", t)) for c, t in r]
    # Lists of expected tokens belong to the parser generator of the original.
    r = [(c, re.sub(r"^syntax error,.*", "syntax error", t)) for c, t in r]
    ordered = " in " in command and "sorted" in command
    tables, group = [[]], None
    for code, text in r:
        if code != 1007 and code != 1008 and code != 1012 or not text or re.match(r"Table |\d+ of ", text):
            tables.append([[(code, text)]])
            tables.append([])
            group = None
        elif re.match(r"\S", text) or group is None:
            group = [(code, text)]
            tables[-1].append(group)
        else:
            group.append((code, text))
    if not ordered:
        for t in tables:
            t.sort()
    return [f"{code} {text}" for t in tables for g in t for code, text in g]


def test_show_route(lab, a, b):
    n1, n2 = lab.node("n1"), lab.node("n2")
    for n, impl in ((n1, a), (n2, b)):
        n.ip("link", "add", "eth1", "type", "veth", "peer", "name", "peer1")
        n.ip("link", "set", "eth1", "address", "02:00:00:00:00:01")
        n.ip("addr", "add", "10.0.0.1/24", "dev", "eth1")
        n.ip("addr", "add", "2001:db8::1/64", "dev", "eth1", "nodad")
        n.ip("link", "set", "peer1", "up")
        n.ip("link", "set", "eth1", "up")
        n.start(impl, CONFIG)
        lab.wait(lambda: "10.11.0.0" in n.ip("route", "show", "table", "100", check=False), 15, "routes in the kernel")
        lab.wait(lambda: "10.1.0.0" in n.ip("route", "show", "table", "101"), 15, "routes in the kernel")
        lab.wait(lambda: "2001:db8:1::/48" in n.routes("2001:db8:1::/48"), 15, "IPv6 routes")
    check(" ! " in "\n".join(reply(n2, "show route")), "there is no route with an error of synchronisation")
    failed, replies = [], ([], [])
    for c in COMMANDS:
        x, y = reply(n1, c), reply(n2, c)
        replies[0].extend([f"> {c}", *x])
        replies[1].extend([f"> {c}", *y])
        if x != y:
            i = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
            failed.append(f"{c}\n  {a}: {x[i:i + 3]}\n  {b}: {y[i:i + 3]}")
    # For comparison by diff with the option --keep.
    n1.write("replies", "\n".join(replies[0]))
    n2.write("replies", "\n".join(replies[1]))
    check(not failed, f"{len(failed)} of {len(COMMANDS)} replies differ:\n" + "\n".join(failed))
    return f"{len(COMMANDS)} commands"


def test_attributes_of_protocols(lab, a, b):
    replies = []
    for name, impl in (("n1", a), ("n2", b)):
        n = lab.node(name)
        n.start(impl, PROTOCOL_ATTRS)
        lab.wait(lambda: "10.1.0.0/16" in n.routes(), 10, "the route")
        replies.append(reply(n, "show route all"))
    check(replies[0] == replies[1], f"different output:\n{a}: {replies[0]}\n{b}: {replies[1]}")
    check(len(replies[0]) >= 14, f"attributes are missing: {replies[0]}")
