"""A border router of a transit network: OSPF for IPv4 and IPv6, reflectors of routes, customers,
peers and a transit with long filters, BFD, kernel tables, static routes and router advertisements.
Two such routers with the same configuration stand in two equal networks, whose other routers are
of the original implementation. They have to show, install and send the same."""

import os
import re
from collections import Counter

from netlab import Failure, check, sh
from scenarios._ospf_original import as_original

OUR = 64510

LIB = """
define LOCAL_AS = 64510;
define LOCAL_NETS4 = [ 198.51.100.0/24+, 203.0.112.0/22{22,26} ];
define LOCAL_NETS6 = [ 2001:db8:100::/44+ ];
define NONROUTED4 = [ 10.0.0.0/8+, 100.64.0.0/10+, 172.16.0.0/12+, 192.168.0.0/16+, 224.0.0.0/3+ ];
define NONROUTED6 = [ fc00::/7+, fe80::/10+, 2001:db8:dead::/48+ ];
define SPECIAL_ASNS = [ 0, 23456, 65535, 4294967295 ];
/* Kinds of neighbors */
define FROM_CUSTOMER = (LOCAL_AS, 1000);
define FROM_PEER     = (LOCAL_AS, 2000);
define FROM_TRANSIT  = (LOCAL_AS, 3000);
define NO_EXPORT_COMM = (65535, 65281);
define ALL_CONTROL = [ (LOCAL_AS, 100..999), (LOCAL_AS, 5000..5999) ];

attribute int kind;
attribute string note;

function is_default() -> bool { return net = 0.0.0.0/0 || net = ::/0; }
function common_bad() -> bool {
    if is_default() then return true;
    case net.type {
        NET_IP4: if net.len > 24 || net.len < 8 || net ~ NONROUTED4 then return true;
        NET_IP6: if net.len > 48 || net.len < 16 || net ~ NONROUTED6 then return true;
        else: return true;
    }
    if bgp_path.len > 12 || bgp_path ~ SPECIAL_ASNS then return true;
    if bgp_path ~ [= * LOCAL_AS * =] then return true;
    return false;
}
function ours() -> bool {
    if net.type = NET_IP4 then return net ~ LOCAL_NETS4;
    return net ~ LOCAL_NETS6;
}
function set_kind(pair c; int pref) {
    bgp_community.delete([ (LOCAL_AS, 1000), (LOCAL_AS, 2000), (LOCAL_AS, 3000) ]);
    bgp_community.add(c);
    bgp_local_pref = pref;
    kind = c.data;
    bgp_large_community.add((LOCAL_AS, kind, bgp_path.first));
}
# A customer may change the preference and ask for prepending.
function customer_control()
int set levels;
{
    levels = [ 90, 100, 110 ];
    if (LOCAL_AS, 90) ~ bgp_community then bgp_local_pref = 190;
    if (LOCAL_AS, 110) ~ bgp_community then bgp_local_pref = 210;
    if bgp_community ~ [ (LOCAL_AS, 666), (65535, 666) ] then {
        dest = RTD_BLACKHOLE;
        bgp_community.add(NO_EXPORT_COMM);
        bgp_local_pref = 250;
        accept "blackhole";
    }
}
function prepend_for(int peer) {
    for pair c in bgp_community do {
        if c = (LOCAL_AS, 5000 + peer) then bgp_path.prepend(LOCAL_AS);
        if c = (LOCAL_AS, 5100 + peer) then { bgp_path.prepend(LOCAL_AS); bgp_path.prepend(LOCAL_AS); }
        if c = (LOCAL_AS, 5900 + peer) then reject;
    }
}
filter export_ebgp_full {
    if is_default() || (NO_EXPORT_COMM ~ bgp_community) then reject;
    if ours() then { if source != RTS_STATIC then reject; accept; }
    if source = RTS_BGP && net.len <= 48 then { bgp_community.delete(ALL_CONTROL); accept; }
    reject;
}
"""

EXPORTS = """
filter to_peer_%(name)s {
    if source !~ [ RTS_BGP, RTS_STATIC ] then reject;
    if is_default() then reject;
    if NO_EXPORT_COMM ~ bgp_community then reject;
    if ours() && proto = "nets%(v)d" then accept;
    if source = RTS_STATIC then reject;
    if ! (FROM_CUSTOMER ~ bgp_community) then reject;
    prepend_for(%(index)d);
    bgp_med = igp_metric;
    bgp_community.delete(ALL_CONTROL);
    bgp_community.delete([ (LOCAL_AS, *) ]);
    bgp_large_community = bgp_large_community.filter([ (LOCAL_AS, 1000, *) ]);
    accept;
}
"""

CORE = """
router id 198.51.100.1;
hostname "core1";
timeformat route iso long; timeformat protocol iso long;
include "lib.conf";
include "exports/*.conf";
ipv4 table edge4;
ipv4 table mgmt4;

protocol device { scan time 5; }
protocol direct direct1 { ipv4; ipv6; interface "lo0", -"wan*", "*"; check link; }
protocol kernel kernel4 {
    learn; persist; scan time 5; merge paths yes limit 8;
    ipv4 {
        import filter { if krt_source = 7 then reject; preference = 90; accept; };
        export filter {
            if source = RTS_DEVICE then reject;
            if source ~ [ RTS_BGP, RTS_STATIC, RTS_OSPF, RTS_OSPF_IA, RTS_OSPF_EXT1, RTS_OSPF_EXT2 ] then krt_prefsrc = 198.51.100.1;
            if source = RTS_BGP then krt_metric = 512;
            accept;
        };
    };
}
protocol kernel kernel6 { persist; ipv6 { export where source != RTS_DEVICE && ! is_default(); }; }
protocol kernel kmgmt { kernel table 100; ipv4 { table mgmt4; export all; }; }
protocol pipe leak { table master4; peer table mgmt4; import none; export where net ~ LOCAL_NETS4 || (LOCAL_AS, 777) ~ bgp_community; }

protocol static nets4 { ipv4;
    route 203.0.112.0/22 unreachable;
    route 198.51.100.0/24 unreachable { ospf_metric1 = 99; };
    route 203.0.113.0/26 via 198.51.100.129 bfd;
    route 203.0.113.64/26 via 198.51.100.129 weight 2 via 198.51.100.130;
    route 203.0.113.128/26 recursive 198.51.100.3;
    route 203.0.113.192/26 via "srv" { note = "servers"; };
}
protocol static nets6 { ipv6; route 2001:db8:100::/44 unreachable; route 2001:db8:10f::/48 via 2001:db8:101::129; route ::/0 blackhole; }
protocol static default4 { ipv4 { preference 1; }; route 0.0.0.0/0 blackhole; }

filter ospf_export {
    if proto = "nets4" && net.len > 24 then { ospf_metric1 = 20 + net.len; ospf_tag = 1; accept; }
    if is_default() then { ospf_metric2 = 1000; accept; }
    reject;
}
protocol ospf v2 ospf4 {
    rfc1583compat no; stub router no; ecmp yes limit 4; tick 1;
    ipv4 { import where net.type = NET_IP4 && net ~ LOCAL_NETS4; export filter ospf_export; };
    area 0.0.0.0 {
        networks { 198.51.100.0/26; 198.51.100.64/26 hidden; };
        interface "core*" { type ptp; cost 10; hello 1; dead count 5; retransmit 2; bfd yes; authentication cryptographic; password "abc" { id 3; algorithm hmac sha256; }; };
        interface "lo0" { stub yes; };
    };
    area 0.0.0.5 { nssa; summary yes; default nssa yes; default cost2 50; interface "srv" { type broadcast; priority 10; hello 1; dead 5; wait 2; ttl security tx only; }; };
}
protocol ospf v3 ospf6 {
    tick 1;
    ipv6 { import all; export where source = RTS_STATIC && ! is_default(); };
    area 0 { interface "core*" { type ptp; hello 1; dead count 5; retransmit 2; bfd; }; interface "lo0" { stub; }; interface "srv" { stub; cost 7; }; };
}
protocol bfd { interface "core*" { interval 150 ms; idle tx interval 1 s; multiplier 5; }; multihop { interval 300 ms; multiplier 5; }; neighbor 198.51.100.129 dev "srv"; }
protocol radv {
    interface "srv" { min ra interval 5; max ra interval 10; managed yes; other config yes; link mtu 1500; reachable time 30; current hop limit 64; default lifetime 60; default preference high;
        prefix 2001:db8:101::/64 { onlink yes; autonomous no; valid lifetime 3600; preferred lifetime 1800; }; prefix ::/0 { skip; };
        rdnss { ns 2001:db8:101::53; ns 2001:db8:101::54; lifetime mult 5; }; dnssl "example.net"; };
    prefix 2001:db8:1ff::/48 { skip; };
}

template bgp ibgp {
    /* as original */
    local 198.51.100.1 as LOCAL_AS;
    multihop; bfd; graceful restart; connect delay time 1; connect retry time 2; error wait time 1, 4;
    ipv4 { import all; export where source ~ [ RTS_BGP, RTS_STATIC ] && ! is_default(); next hop self ebgp; gateway recursive; igp table master4; };
}
template bgp ibgp6 {
    /* as original */
    local 2001:db8:100::1 as LOCAL_AS;
    multihop; connect delay time 1; connect retry time 2; error wait time 1, 4; hold time 60; keepalive time 20;
    ipv6 { import all; export where source ~ [ RTS_BGP, RTS_STATIC ] && ! is_default(); next hop self ebgp; };
}
protocol bgp rr1 from ibgp { neighbor 198.51.100.2 as LOCAL_AS; rr client; rr cluster id 9.9.9.9; password "ibgp"; }
protocol bgp rr2 from ibgp { neighbor 198.51.100.3 internal; ipv4 { add paths; }; }
protocol bgp rr1v6 from ibgp6 { neighbor 2001:db8:100::2 as LOCAL_AS; rr client; }
include "ebgp.conf";
"""

EBGP = """
protocol bgp %(name)s {
    /* as original */
    description "%(kind)s AS%(asn)d";
    local %(local)s as LOCAL_AS;
    neighbor %(remote)s as %(asn)d;
    %(options)s
    connect delay time 1; connect retry time 2; error wait time 1, 4;
    ipv%(v)d {
        import table %(table)s;
        import filter {
            if common_bad() && bgp_community !~ [ (LOCAL_AS, 666), (65535, 666) ] then reject;
            if ours() then reject "our own network ", net;
            %(accept)s
        };
        export filter %(export)s;
        import limit 500 action warn; import keep filtered;
        %(channel)s
    };
}
"""

COMMANDS = """
show protocols
show protocols all
show route all
show route table all count
show route filtered all
show route primary where source = RTS_BGP
show route export cust1 all
show route export peer1 all
show route export transit1 all
show route export rr1 all
show route export rr2 count
show route noexport peer1
show route preexport peer1
show route export ospf4 all
show route export kernel4
show route export direct1
show route table mgmt4 all
show route import table cust1.ipv4 all
show route where kind = 1000 all
show route where defined(note) all
show route for 198.51.100.200
show route in 203.0.112.0/22 all
show route where from = 198.51.100.2 && bgp_path.len > 0
show route where ifname = "srv"
show route filter { if net.len > 20 then { bgp_path.prepend(1); accept; } reject; } all
show ospf ospf4
show ospf interface ospf4
show ospf neighbors ospf4
show ospf neighbors ospf6
show ospf topology ospf4
show ospf state all ospf6
show bfd sessions
show static nets6
show interfaces
show interfaces summary
show status
show symbols
""".strip().splitlines()

# Names, kinds, AS, link, family, options of the protocol, action of the import filter.
PEERS = [
    ("cust1", "customer", 65201, 1, 4, "bfd graceful; ttl security; password \"cust\";", "set_kind(FROM_CUSTOMER, 200); customer_control(); accept;"),
    ("cust2", "customer", 4200000201, 2, 4, "passive; local role provider; default bgp_med 7;", "set_kind(FROM_CUSTOMER, 200); customer_control(); accept;"),
    ("peer1", "peer", 65301, 3, 4, "enforce first as; allow local as 1; med metric yes;", "set_kind(FROM_PEER, 120); if bgp_path.last = 65999 then bgp_local_pref = 80; accept;"),
    ("transit1", "transit", 65401, 4, 4, "multihop 2; enable extended messages; hold time 30; prefer older off; deterministic med;", "set_kind(FROM_TRANSIT, 80); accept;"),
    ("cust1v6", "customer", 65201, 1, 6, "bfd;", "set_kind(FROM_CUSTOMER, 200); accept;"),
    ("peer1v6", "peer", 65301, 3, 6, "", "set_kind(FROM_PEER, 120); accept;"),
]


def addresses(link, v):
    return (f"192.0.2.{link * 16 + 1}", f"192.0.2.{link * 16 + 2}") if v == 4 else (f"2001:db8:ffff:{link}::1", f"2001:db8:ffff:{link}::2")


def ebgp():
    out, exports = "", ""
    for index, (name, kind, asn, link, v, options, accept) in enumerate(PEERS, 1):
        local, remote = addresses(link, v)
        exports += EXPORTS % dict(name=name, v=v, index=index)
        export = "export_ebgp_full" if kind == "customer" else f"to_peer_{name}"
        channel = "export table;" if name == "peer1" else "next hop self;" if name == "transit1" else ""
        out += EBGP % dict(name=name, kind=kind.capitalize(), asn=asn, local=local, remote=remote, options=options, v=v, table="on", accept=accept, export=export, channel=channel)
    return out, exports


def outside():
    """All neighbors outside in one router with a table for each session."""
    out = "router id 192.0.2.99;\nprotocol device {}\nprotocol bfd { interface \"*\" { interval 200 ms; multiplier 5; }; }\n"
    add = lambda *c: " ".join(f"bgp_community.add(({x}));" for x in c)
    path = lambda *a: " ".join(f"bgp_path.prepend({x});" for x in reversed(a))
    sent = {
        "cust1": [("20.1.0.0/16", ""), ("20.1.1.0/24", add("64510, 110")), ("20.1.2.0/24", add("64510, 90", "64510, 5003", "64510, 777")), ("20.1.3.4/32", add("65535, 666")), ("20.1.5.128/25", ""),
                  ("20.1.6.0/24", add("64510, 5903")), ("198.51.100.0/25", ""), ("20.9.0.0/16", path(65201, 65202))],
        "cust2": [("20.2.0.0/16", ""), ("20.9.0.0/16", path(65202)), ("20.2.7.0/24", add("64510, 5104", "65535, 65281")), ("10.2.0.0/16", ""), ("20.2.8.0/24", path(64510))],
        "peer1": [("30.1.0.0/16", ""), ("30.2.0.0/16", path(65999)), ("30.3.0.0/16", path(64510, 65302)), ("20.1.0.0/16", path(65302, 65201)), ("0.0.0.0/0", ""), ("30.4.0.0/16", path(*range(65500, 65512)))],
        "transit1": [(f"{40 + k // 100}.{k % 100}.0.0/{16 + k % 9}", path(*[65410 + k % 7] * (1 + k % 4)) + f" bgp_med = {k % 13};") for k in range(150)] + [("20.1.0.0/16", path(65201)), ("30.1.0.0/16", path(65301)), ("203.0.113.0/24", "")],
        "cust1v6": [("2a00:1::/32", ""), ("2a00:1:1::/48", add("64510, 110")), ("2001:db8:101::/64", ""), ("fc00:1::/32", "")],
        "peer1v6": [("2a00:2::/32", ""), ("2a00:1::/32", path(65201)), ("::/0", "")],
    }
    for name, kind, asn, link, v, _, _ in PEERS:
        remote, local = addresses(link, v)
        options = {"cust1": "bfd graceful; ttl security; password \"cust\";", "transit1": "multihop 2; enable extended messages;", "cust1v6": "bfd;", "peer1": "enforce first as off;"}.get(name, "")
        routes = "\n".join(f"route {n} blackhole {{ {a} }};" for n, a in sent[name])
        out += f"""ipv{v} table t_{name};
protocol static s_{name} {{ ipv{v} {{ table t_{name}; }}; {routes} }}
protocol bgp {name} {{ local {local} as {asn}; neighbor {remote} as {OUR}; {options} allow local as 5; connect delay time 1; connect retry time 2; error wait time 1, 4;
  ipv{v} {{ table t_{name}; import all; export where source = RTS_STATIC; }}; }}
"""
    return out


def inner(i):
    """The other routers of the network; the last one is a server in the NSSA."""
    core = "".join(f'interface "core{j}" {{ type ptp; hello 1; dead count 5; retransmit 2; bfd; %s }};' for j in (1, 2, 3) if j != i)
    auth = 'authentication cryptographic; password "abc" { id 3; algorithm hmac sha256; };'
    bgp = f"""
protocol bgp core1 {{ local 198.51.100.{i} as {OUR}; neighbor 198.51.100.1 as {OUR}; multihop; bfd; graceful restart; connect delay time 1; connect retry time 2; error wait time 1, 4; {'password "ibgp";' if i == 2 else ''}
  ipv4 {{ import all; export where source = RTS_STATIC; {'add paths;' if i == 3 else ''} }}; }}
protocol static own {{ ipv4 {{ import filter {{ bgp_community.add((64510, 1000)); accept; }}; }}; route 50.{i}.0.0/16 blackhole; route 20.2.0.0/16 blackhole {{ bgp_path.prepend(65202); }}; route 203.0.114.0/{23 + i} blackhole; }}
"""
    if i == 2:
        bgp += f"protocol static own6 {{ ipv6; route 2a00:50::/32 blackhole; }}\nprotocol bgp core1v6 {{ local 2001:db8:100::2 as {OUR}; neighbor 2001:db8:100::1 as {OUR}; multihop; connect delay time 1; connect retry time 2; error wait time 1, 4; ipv6 {{ import all; export where source = RTS_STATIC; }}; }}\n"
    return f"""router id 198.51.100.{i};
protocol device {{ scan time 5; }}
protocol direct {{ ipv4; ipv6; interface "lo0"; }}
protocol kernel {{ ipv4 {{ export where source ~ [ RTS_OSPF, RTS_OSPF_IA ]; }}; }}
protocol kernel {{ ipv6 {{ export where source = RTS_OSPF; }}; }}
protocol ospf v2 {{ tick 1; ipv4 {{ export where source = RTS_STATIC && net ~ 203.0.112.0/22; }}; area 0 {{ {core.replace('%s', auth)} interface "lo0" {{ stub; }}; }}; }}
protocol ospf v3 {{ tick 1; ipv6 {{ export none; }}; area 0 {{ {core.replace('%s', '')} interface "lo0" {{ stub; }}; }}; }}
protocol bfd {{ interface "*" {{ interval 200 ms; multiplier 5; }}; multihop {{ interval 300 ms; multiplier 5; }}; }}
{bgp}"""


SERVER = """
router id 198.51.100.129;
protocol device {}
protocol static { ipv4; route 198.51.100.192/28 blackhole; route 198.51.100.208/28 blackhole; }
protocol ospf v2 { tick 1; ipv4 { export all; }; area 5 { nssa; interface "srv" { type broadcast; priority 1; hello 1; dead 5; wait 2; ttl security tx only; }; }; }
protocol bfd { accept direct; interface "srv" { interval 200 ms; multiplier 5; }; neighbor 198.51.100.131 dev "srv"; }
"""


def network(lab, x, impl):
    core, r2, r3, server, out = (lab.node(x + n) for n in ("core", "r2", "r3", "srv", "out"))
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

    for i, n in ((1, core), (2, r2), (3, r3)):
        n.ip("link", "add", "lo0", "address", f"02:00:00:01:00:0{i}", "type", "dummy")
        n.ip("addr", "add", f"198.51.100.{i}/32", "dev", "lo0")
        n.ip("addr", "add", f"2001:db8:100::{i}/128", "dev", "lo0")
        n.ip("link", "set", "lo0", "up")
    for i, (a, b, na, nb) in enumerate(((core, r2, "core2", "core1"), (core, r3, "core3", "core1"), (r2, r3, "core3", "core2"))):
        link(a, b, (na, nb), (f"198.51.100.{64 + 4 * i + 1}/30", f"198.51.100.{64 + 4 * i + 2}/30"))
    link(core, server, ("srv", "srv"), ("198.51.100.131/26", "198.51.100.129/26"), ("2001:db8:101::1/64", "2001:db8:101::129/64"))
    for k in range(1, 5):
        (a4, b4), (a6, b6) = addresses(k, 4), addresses(k, 6)
        link(core, out, (f"wan{k}", f"wan{k}"), (f"{a4}/28", f"{b4}/28"), (f"{a6}/64", f"{b6}/64"))
    # A route of somebody else, which is learned.
    core.ip("route", "add", "198.18.7.0/24", "dev", "srv", "proto", "static", "metric", "77")
    core.ip("route", "add", "198.18.8.0/24", "dev", "srv", "proto", "7")

    os.makedirs(core.path("exports"))
    text, exports = ebgp()
    core.impl = impl
    core.write("lib.conf", LIB)
    core.write("ebgp.conf", text)
    core.write("exports/all.conf", exports)
    r2.start("ref", inner(2))
    r3.start("ref", inner(3))
    server.start("ref", SERVER)
    out.start("ref", outside())
    core.start(impl, as_original(CORE) if impl == "new" else CORE)
    return core, r2, r3, server, out


VOLATILE = (
    (r"(\d{4}-\d\d-\d\d )?\d\d:\d\d:\d\d(\.\d+)?", "TIME"),
    (r"((timer|Hold|Keepalive|Send hold)( timer)? *):.*", r"\1"),
    (r"(BIRD) \d.*", r"\1"),
    (r"(Hostname is).*", r"\1"),
    # Dead time of neighbors, tables of times.
    (r"^(\S+\s+\d+\s+\S+/\S+\s+)[\d.]+", r"\1"),
    (r"((Export|Import) (updates|withdraws)):.*", r"\1"),
    (r"(age|sequence) .*", r"\1"),
)


def clean(reply):
    """Sorted lines without times, those about routes begin with their networks."""
    out, net = [], ""
    for code, t in reply:
        if code == 1007 and t[:1].strip():
            net = re.split(r"  | (?:mpls \d+ )?(?:unicast|blackhole|unreachable|prohibited) \[", t)[0]
        for patt, new in VOLATILE:
            t = re.sub(patt, new, t)
        out.append(f"{net if code in (1007, 1008, 1012) else ''} {code} {t}")
    return sorted(out)


def test_border_router(lab, a, b):
    nets = [network(lab, x, impl) for x, impl in (("a", a), ("b", b))]
    cores = [n[0] for n in nets]
    for net in nets:
        for p in [x[0] for x in PEERS] + ["rr1", "rr2", "rr1v6"]:
            lab.wait_up(net[0], p, "Established", 60)

    def state(net):
        out = {c: clean(r) for c, r in zip(COMMANDS, net[0].session(COMMANDS))}
        for family in ((), ("-6",)):
            out[f"kernel {family}"] = sorted(re.sub(r"nhid \d+ |expires \d+sec", "", net[0].ip(*family, "route", "show", "table", "all")).splitlines())
        for name, node in zip(("r2", "r3", "server", "outside"), net[1:]):
            out[f"routes of {name}"] = clean(node.cli("show route table all all"))
        return out

    def differences():
        x, y = map(state, nets)
        more = lambda p, q: list((Counter(p) - Counter(q)).elements())[:3]
        return [(c, more(x[c], y[c]), more(y[c], x[c])) for c in x if x[c] != y[c]]

    try:
        lab.wait(lambda: not differences(), 40, "the same replies")
    except Failure:
        found = differences()
        for net, impl in zip(nets, (a, b)):
            net[0].write("replies", "\n".join(f"> {c}\n" + "\n".join(r) for c, r in state(net).items()))
        check(not found, f"{len(found)} replies differ: {found}")
    return f"{len(cores[0].routes('table all'))} networks"
