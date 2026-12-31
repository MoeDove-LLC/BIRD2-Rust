"""A laboratory network with all the rarely used protocols at once: Babel, RIP, OSPF, L3VPN, an
aggregator, BMP and MRT. Two such networks with the same configuration differ in the
implementation of one router, all others are of the original."""

import os
import re
from collections import Counter

from netlab import Failure, check, sh
from scenarios._bgp_messages import as_original
from scenarios.services import tool

COMMON = """
router id 10.0.0.{i};
timeformat route iso long; timeformat protocol iso long;
protocol device { scan time 2; }
protocol direct { ipv4; ipv6; interface "lo0", "lan*"; }
"""

fill = lambda text, i: text.replace("{i}", str(i))

MAIN = COMMON + """
hostname "lab";
define SITE = 1;
ipv4 table rip4; ipv6 table rip6;
ipv4 table bab4; ipv6 sadr table bab6;
ipv4 table green4; ipv6 table green6; ipv4 table blue4;
ipv4 table sum4;
vpn4 table vpn_4; vpn6 table vpn_6;
mpls domain labels { label range static { start 500; length 100; }; label range vrfs { start 6000; length 200; }; };
mpls table mpls1;
include "part-*.conf";
"""

PARTS = {
    "igp": """
protocol rip ripv2 {
    ipv4 { table rip4; import filter { rip_tag = rip_tag + 1; accept; }; export where source ~ [ RTS_STATIC, RTS_RIP, RTS_DEVICE ] || proto = "exchange1"; };
    ecmp yes limit 2; infinity 20;
    interface "r2" { version 2; mode multicast; update time 3; timeout time 12; garbage time 6; metric 2; authentication cryptographic; password "rip" { id 1; algorithm hmac sha1; }; };
    interface "lan0" { passive; };
}
protocol rip ng ripng {
    ipv6 { table rip6; import all; export all; };
    interface "r2" { update time 3; timeout time 12; garbage time 6; split horizon yes; poison reverse; check zero no; };
}
protocol static srip { ipv4 { table rip4; }; route 10.10.0.0/16 blackhole { rip_metric = 3; rip_tag = 99; }; route 10.11.0.0/16 blackhole; }
protocol static srip6 { ipv6 { table rip6; }; route fd00:10::/32 blackhole { rip_metric = 4; }; }
protocol babel babel1 {
    randomize router id no;
    ipv4 { table bab4; import where babel_metric < 1000; export where source != RTS_BABEL || babel_metric < 500; };
    ipv6 sadr { table bab6; import all; export all; };
    interface "b3" { type wired; hello interval 1 s; update interval 3 s; rxcost 120; limit 8; next hop ipv6 fe80::ff:fe00:5; authentication mac; password "babel" { algorithm blake2s128; }; };
    interface "r2" { type wired; hello interval 2 s; update interval 4 s; extended next hop no; };
}
protocol static sbab { ipv4 { table bab4; }; route 10.20.0.0/16 unreachable; route 10.21.0.0/24 via "lan0" { babel_metric = 7; }; }
protocol static sbab6 { ipv6 sadr { table bab6; }; route fd00:20::/32 from fd00:99::/32 unreachable; route fd00:21::/32 from ::/0 unreachable; }
protocol ospf v2 ospf1 { ipv4 { import all; export where proto = "exchange2"; }; tick 1; area 0 { interface "r2", "b3" { type ptp; hello 1; dead 4; retransmit 2; }; interface "lo0" { stub; }; }; }
protocol ospf v3 ospf2 { ipv4 { table sum4; import all; export where net.len = 24; }; instance id 64; tick 1; area 0 { interface "r2" { type ptp; hello 1; dead 4; retransmit 2; authentication cryptographic; password "o3" { algorithm hmac sha512; }; }; }; }
""",
    "exchange": """
protocol pipe exchange1 { table rip4; peer table bab4; import where source = RTS_BABEL; export where source = RTS_RIP; }
protocol pipe exchange2 { table master4; peer table bab4; import where source = RTS_BABEL && net.len < 24; export none; }
protocol pipe exchange3 { table master4; peer table green4; import none; export where net ~ 10.60.0.0/16; }
protocol static details { ipv4; igp table bab4;
    route 10.60.1.0/24 blackhole; route 10.60.2.0/24 blackhole; route 10.60.3.0/25 blackhole; route 10.60.3.128/25 prohibit;
    route 10.61.0.0/16 recursive 10.33.1.1; route 10.62.0.0/16 via "lan0"; }
protocol aggregator sums {
    table green4; peer table sum4;
    export where source ~ [ RTS_STATIC, RTS_PIPE, RTS_L3VPN, RTS_BGP ];
    aggregate on net, preference;
    merge by { for route r in routes do { if defined(r.bgp_ext_community) then bgp_ext_community = r.bgp_ext_community; } bgp_community = -empty-; bgp_community.add((65000, 9)); accept; };
}
""",
    "monitor": """
protocol bmp bmp1 {
    station address ip 10.0.24.4 port 1790; system name "lab router"; system description "bmp";
    monitoring rib in post_policy; monitoring rib in pre_policy;
}
protocol mrt dumps { table "*4"; filter { if net.type = NET_IP4 && net.len > 24 then reject; accept; }; filename "%(dir)s/dump-%%N.mrt"; period 2; always add path on; }
protocol bgp rr {
    /* as original */
    local 10.0.0.1 as 65000; neighbor 10.0.0.2 as 65000; multihop; mrtdump { states, messages }; connect delay time 1; connect retry time 2; error wait time 1, 4;
    ipv4 { table bab4; import table; import filter { gw = 10.0.12.2; accept; }; export where source = RTS_STATIC; };
    vpn4 mpls { table vpn_4; import all; export all; next hop self; }; vpn6 mpls { table vpn_6; import all; export all; next hop self; extended next hop; };
    mpls { label policy aggregate; import all; export none; };
}
mrtdump protocols { states };
mrtdump "%(dir)s/messages.mrt";
""",
}

VPN = """
protocol l3vpn green {
    ipv4 { table green4; }; ipv6 { table green6; }; vpn4 { table vpn_4; }; vpn6 { table vpn_6; };
    mpls { label policy prefix; label range vrfs; };
    rd 65000:1{i}; import target [ (rt, 65000, 100), (rt, 65000, 200) ]; export target [ (rt, 65000, 100) ];
}
protocol l3vpn blue {
    ipv4 { table blue4; }; vpn4 { table vpn_4; };
    mpls { label policy aggregate; };
    rd 65000:2{i}; import target [ (rt, 65000, 200) ]; export target [ (rt, 65000, 200), (rt, 65000, 999) ];
}
protocol static sgreen { ipv4 { table green4; }; mpls { table mpls1; }; route 192.168.{i}.0/24 blackhole; route 192.168.1{i}.0/24 via "lan0"; }
protocol static sgreen6 { ipv6 { table green6; }; route fd00:a{i}::/32 blackhole; }
protocol static sblue { ipv4 { table blue4; }; route 192.168.{i}.0/24 blackhole; route 172.20.{i}.0/24 unreachable; }
protocol static slabels { mpls { table mpls1; }; route mpls 510 via "lan0"; route mpls 511 blackhole; }
"""

OTHER = COMMON + """
ipv4 table rip4; ipv6 table rip6; ipv4 table bab4; ipv6 sadr table bab6; ipv4 table green4; ipv6 table green6; ipv4 table blue4; ipv4 table sum4;
vpn4 table vpn_4; vpn6 table vpn_6;
mpls domain labels { label range static { start 500; length 100; }; label range vrfs { start 6000; length 200; }; };
mpls table mpls1;
"""
R2 = """
protocol rip { ipv4 { table rip4; import all; export all; }; infinity 20; interface "r1" { version 2; update time 3; timeout time 12; garbage time 6; authentication cryptographic; password "rip" { id 1; algorithm hmac sha1; }; }; }
protocol rip ng { ipv6 { table rip6; import all; export all; }; interface "r1" { update time 3; timeout time 12; garbage time 6; }; }
protocol static { ipv4 { table rip4; }; route 10.30.0.0/16 blackhole; route 10.31.0.0/16 blackhole { rip_metric = 2; rip_tag = 5; }; }
protocol static { ipv6 { table rip6; }; route fd00:30::/32 blackhole; }
protocol babel { randomize router id no; ipv4 { table bab4; export all; }; ipv6 sadr { table bab6; export all; }; interface "r1" { type wired; hello interval 2 s; update interval 4 s; }; }
protocol static { ipv4 { table bab4; }; route 10.32.0.0/16 blackhole; route 10.33.0.0/22 blackhole; }
protocol ospf v2 { ipv4 { export where source = RTS_STATIC; }; tick 1; area 0 { interface "r1" { type ptp; hello 1; dead 4; retransmit 2; }; interface "lo0" { stub; }; }; }
protocol ospf v3 { ipv4 { table sum4; import all; export where source = RTS_STATIC; }; instance id 64; tick 1; area 0 { interface "r1" { type ptp; hello 1; dead 4; retransmit 2; authentication cryptographic; password "o3" { algorithm hmac sha512; }; }; }; }
protocol static { ipv4 { table sum4; }; route 10.34.0.0/16 blackhole; }
protocol static { ipv4; route 10.35.0.0/16 blackhole; }
protocol bgp r1 { local 10.0.0.2 as 65000; neighbor 10.0.0.1 as 65000; multihop; rr client; connect delay time 1; connect retry time 2; error wait time 1, 4;
  ipv4 { table bab4; import all; export where source = RTS_STATIC; }; vpn4 mpls { table vpn_4; import all; export all; next hop self; }; vpn6 mpls { table vpn_6; import all; export all; next hop self; extended next hop; }; mpls { label policy aggregate; }; }
"""
B3 = """
protocol babel { randomize router id no; ipv4 { table bab4; export all; }; ipv6 sadr { table bab6; export all; }; interface "r1" { type wired; hello interval 1 s; update interval 3 s; authentication mac; password "babel" { algorithm blake2s128; }; }; }
protocol static { ipv4 { table bab4; }; route 10.40.0.0/16 blackhole; route 10.41.7.0/24 blackhole; }
protocol static { ipv6 sadr { table bab6; }; route fd00:40::/32 from fd00:99::/32 blackhole; route fd00:41::/32 from ::/0 blackhole; }
protocol ospf v2 { ipv4 { export none; }; tick 1; area 0 { interface "r1" { type ptp; hello 1; dead 4; retransmit 2; }; interface "lo0" { stub; }; }; }
"""

COMMANDS = """
show protocols all
show route table all all
show route table all count
show route table vpn_4 all
show route table mpls1
show route table bab6 all
show route table bab4 for 10.32.1.1
show route table bab4 where babel_metric > 100 all
show route table rip4 where rip_tag != 0 all
show route table sum4 all
show route export green.ipv4 table green4
show route export green.vpn4
show route export rr.vpn4 all
show route export babel1.ipv4
show route export ripv2
show route noexport exchange1
show route import table rr.ipv4 all
show route preexport sums
show rip interfaces ripv2
show rip neighbors ripv2
show rip interfaces ripng
show babel interfaces babel1
show babel neighbors babel1
show babel entries babel1
show babel routes babel1
show ospf topology ospf1
show ospf state all ospf2
show ospf neighbors ospf2
show static details
show static sbab6
show mpls ranges
show mpls ranges labels
show symbols
show interfaces
mrt dump table "rip4" to "MANUAL"
mrt dump table "vpn*" to "MANUAL2" where true
""".strip().splitlines()

VOLATILE = (
    (r"(\d{4}-\d\d-\d\d )?\d\d:\d\d:\d\d(\.\d+)?", "TIME"),
    (r"((timer|Hold|Keepalive|Send hold)( timer)? *):.*", r"\1"),
    (r"((Export|Import) (updates|withdraws)):.*", r"\1"),
    # Times to the next events, ages, sequence numbers and measured delays.
    (r"^(\S+ +(Up|Down) .*?)[\d. ]+$", r"\1"),
    (r" *(?<![\d.])\d+\.\d{3}(?![\d.]).*", " N"),
    # A busy computer loses hellos; labels are given to routes as they come.
    (r"^(\S+ +\S+ +\d+ +\d+) +\d+ N$", r"\1"),
    (r"mpls(_label:)? \d+\b", r"mpls\1 LABEL"),
    (r"((Session|Total) TX:).*", r"\1"),
)


def clean(command, reply):
    out, net = [], ""
    for code, t in reply:
        if code == 1007 and t[:1].strip():
            net = re.split(r"  | (?:mpls \d+ )?(?:unicast|blackhole|unreachable|prohibited) \[", t)[0]
        for patt, new in VOLATILE:
            t = re.sub(patt, new, t)
        if command.startswith("show babel e"):
            t = t[:60]
        # The original does not count the monitored sessions.
        if "Monitored peers" not in t:
            out.append(f"{net if code in (1007, 1008, 1012) else ''} {code} {t.rstrip()}")
    return sorted(out)


def network(lab, x, impl):
    r1, r2, b3, c4 = (lab.node(x + n) for n in ("r1", "r2", "b3", "bmp"))
    count = 0

    def link(a, b, names, *addrs):
        nonlocal count
        count += 2
        mac = lambda k: f"02:00:00:00:00:{count + k:02x}"
        sh("ip", "link", "add", names[0], "netns", a.ns, "address", mac(0), "type", "veth", "peer", "name", names[1], "netns", b.ns, "address", mac(1))
        for k, n in enumerate((a, b)):
            for p in addrs:
                n.ip("addr", "add", p[k], "dev", names[k])
            n.ip("link", "set", names[k], "up")

    for i, n in ((1, r1), (2, r2), (3, b3)):
        for name, net in (("lo0", 0), ("lan0", 50)):
            n.ip("link", "add", name, "address", f"02:00:00:0{net // 50 + 1}:00:0{i}", "type", "dummy")
            n.ip("addr", "add", f"10.{net}.0.{i}/{32 if name == 'lo0' else 24}" if name == "lo0" else f"10.5{i}.0.1/24", "dev", name)
            n.ip("link", "set", name, "up")
    link(r1, r2, ("r2", "r1"), ("10.0.12.1/24", "10.0.12.2/24"))
    link(r1, b3, ("b3", "r1"), ("10.0.13.1/24", "10.0.13.3/24"))
    link(r1, c4, ("mon", "r1"), ("10.0.24.1/24", "10.0.24.4/24"))
    # Routes of the loopbacks, as BGP must not wait for OSPF.
    r1.ip("route", "add", "10.0.0.2/32", "via", "10.0.12.2")
    r2.ip("route", "add", "10.0.0.1/32", "via", "10.0.12.1")
    c4.collector = tool(c4, "bmp_collector.py", c4.path("bmp"))
    r1.impl = impl
    for name, text in {**PARTS, "vpn": fill(VPN, 1)}.items():
        text = text % {"dir": r1.dir} if name == "monitor" else text
        r1.write(f"part-{name}.conf", as_original(impl, text))
    r1.start(impl, as_original(impl, fill(MAIN, 1)))
    r2.start("ref", fill(OTHER, 2) + R2 + fill(VPN, 2))
    b3.start("ref", fill(OTHER, 3) + B3)
    return r1, r2, b3, c4


def test_all_protocols(lab, a, b):
    nets = [network(lab, x, impl) for x, impl in (("a", a), ("b", b))]
    for net in nets:
        for p in ("rr", "bmp1"):
            lab.wait_up(net[0], p, "Established", 60)

    def state(net):
        out = {c: clean(c, r) for c, r in zip(COMMANDS, net[0].session([c.replace("MANUAL", net[0].path("manual")) for c in COMMANDS]))}
        for name, node in zip(("r2", "b3"), net[1:]):
            out[f"routes of {name}"] = clean("", node.cli("show route table all all"))
        return out

    def differences():
        x, y = map(state, nets)
        more = lambda p, q: list((Counter(p) - Counter(q)).elements())[:4]
        return [(c, more(x[c], y[c]), more(y[c], x[c])) for c in x if x[c] != y[c]]

    try:
        lab.wait(lambda: not differences(), 40, "the same replies")
    except Failure:
        found = differences()
        for net in nets:
            net[0].write("replies", "\n".join(f"> {c}\n" + "\n".join(r) for c, r in state(net).items()))
        check(not found, f"{len(found)} replies differ: {found}")
    dumps = [n[0].path(f) for n in nets for f in ("manual", "dump-rip4.mrt", "messages.mrt")]
    # Tables are dumped one after another.
    lab.wait(lambda: all(os.path.exists(f) and os.path.getsize(f) for f in dumps), 20, "dumps with content")
    return f"{len(COMMANDS)} commands, {len(nets[0][0].cli('show route table all all'))} lines of routes"
