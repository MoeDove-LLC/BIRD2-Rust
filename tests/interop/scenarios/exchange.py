"""A route server of an exchange with 30 members. The configuration consists of several
files as those made by usual generators: prefix sets of members, communities which control
the export, RPKI, blackholing, a table and a pipe for each member. Two route servers have
the same members, so they have to show the same and send the same to all of them."""

import os
import re

from netlab import check
from scenarios.services import tool

MEMBERS = 30
RS_AS = 64500
ASN = lambda i: 64600 + i if i % 7 else 4200000000 + i
# Who sends what is in the configuration of members below.
OWN4 = lambda i: f"100.{64 + i}.0.0/16"
OWN6 = lambda i: f"2001:db8:{i:x}00::/40"

MAIN = """
/*
 *  Route server of the exchange, generated
 */
router id 192.0.2.250;
hostname "rs.example.net";
timeformat base         iso long;
timeformat log          iso long;
timeformat protocol     iso long;
timeformat route        iso long;
debug protocols { states };
watchdog warning 5 s;
define RS_ASN     = 64500;
define RS_IP      = 192.0.2.250;
define RS_IP6     = 2001:db8:ffff::250;
define MIN_LEN4   = 8;
define MAX_LEN4   = 24;
define MIN_LEN6   = 19;
define MAX_LEN6   = 48;
include "conf.d/bogons.conf";
include "conf.d/rpki.conf";
include "conf.d/functions.conf";

protocol device { scan time 10; }
protocol direct { disabled; ipv4; ipv6; }

template bgp tpl_member {
    /* as original */
    local as RS_ASN;
    rs client;
    connect delay time 1;
    connect retry time 2;
    error wait time 1, 4;
    interpret communities off;
    enable route refresh yes;
    path metric on;
}
template bgp tpl_member4 from tpl_member {
    ipv4 {
        import keep filtered;
        import limit 100 action restart;
        # Not `block`: which routes come first depends on the neighbor.
        receive limit 150 action warn;
        next hop keep;
        add paths tx;
    };
}
include "conf.d/members/*.conf";
"""

BOGONS = """
define BOGON_ASNS = [
    0,                      # RFC 7607
    23456,                  # RFC 4893 AS_TRANS
    64496..64499,           # RFC 5398
    65535,
    4294967295 ];
define BOGONS4 = [ 0.0.0.0/8+, 10.0.0.0/8+, 127.0.0.0/8+, 169.254.0.0/16+,
    172.16.0.0/12+, 192.0.2.0/24+, 192.168.0.0/16+, 198.18.0.0/15+, 224.0.0.0/4+, 240.0.0.0/4+,
    0.0.0.0/32-, 0.0.0.0/0{25,32}, 0.0.0.0/0{0,7} ];
define BOGONS6 = [ ::/0, ::/96, ::/128, ::1/128, ::ffff:0.0.0.0/96+, 2002::/24+, 3ffe::/16+,
    fc00::/7+, fe80::/10+, fec0::/10+, ff00::/8+, ::/0{49,128}, ::/0{0,18} ];
define TRANSIT_ASNS = [ 174, 701, 1299, 2914, 3257, 3320, 3356, 5511, 6453, 6461, 6762, 6830, 7018, 12956 ];
"""

RPKI = """
roa4 table roas4;
roa6 table roas6;
aspa table aspas;
protocol rpki validator1 {
    debug all;
    roa4 { table roas4; };
    roa6 { table roas6; };
    aspa { table aspas; };
    remote 203.0.113.2 port 3323;
    transport tcp;
    retry keep 5;
    refresh keep 30;
    expire 600;
}
"""

FUNCTIONS = """
attribute lclist rejected_by;
define INFO_RPKI_VALID   = (RS_ASN, 1000, 1);
define INFO_RPKI_UNKNOWN = (RS_ASN, 1000, 2);
define INFO_RPKI_INVALID = (RS_ASN, 1000, 4);

function is_blackhole() -> bool {
    return (65535, 666) ~ bgp_community;
}
function if_wide(int asn) -> int {
    if asn > 65535 then return 23456;
    return asn;
}
function net_is_bogon() {
    case net.type {
        NET_IP4: return net ~ BOGONS4;
        NET_IP6: return net ~ BOGONS6;
    }
    return false;
}
function net_len_ok() -> bool {
    if net.type = NET_IP4 then return net.len >= MIN_LEN4 && net.len <= MAX_LEN4;
    return (net.len >= MIN_LEN6) && (net.len <= MAX_LEN6);
}
function reject_as(int code) {
    # Kept for looking glasses by `show route filtered`.
    bgp_large_community.add((RS_ASN, 1101, code));
    rejected_by = ---empty---;
    rejected_by.add((RS_ASN, 1101, code));
    reject;
}
function check_rpki() {
    case roa_check(roas4) {
        ROA_VALID:   bgp_large_community.add(INFO_RPKI_VALID);
        ROA_INVALID: {
            bgp_large_community.add(INFO_RPKI_INVALID);
            print "Invalid ", net, " from ", proto, " origin AS", bgp_path.last;
            reject_as(13);
        }
        else: bgp_large_community.add(INFO_RPKI_UNKNOWN);
    }
}
function check_rpki6() {
    if roa_check(roas6, net, bgp_path.last_nonaggregated) = ROA_INVALID then reject_as(13);
    if roa_check(roas6, net, bgp_path.last_nonaggregated) = ROA_VALID then bgp_large_community.add(INFO_RPKI_VALID);
    if roa_check(roas6, net, bgp_path.last_nonaggregated) = ROA_UNKNOWN then bgp_large_community.add(INFO_RPKI_UNKNOWN);
}
# Communities which only the server may use.
function scrub(int asn) {
    bgp_large_community.delete([(RS_ASN, 1000..1999, *)]);
    bgp_ext_community.delete([(generic, 0x43000000, *), (rt, 65500, *)]);
    bgp_community.delete([(65500, 1..100), (65501, *)]);
    if bgp_community.len > 30 then { bgp_community = bgp_community.filter([(64500..64700, *), (65535, *), (0, *)]); }
    bgp_community.add((65501, asn));
}
function import_common(int asn; int max_path) {
    scrub(if_wide(asn));
    if ! net_len_ok() && ! is_blackhole() then reject_as(1);
    if net_is_bogon() then reject_as(2);
    if bgp_path.first != asn then reject_as(4);
    if bgp_path.len > max_path then reject_as(6);
    if bgp_path ~ BOGON_ASNS then reject_as(5);
    if bgp_path ~ [= * RS_ASN * =] then reject_as(7);
    if bgp_path.len > 1 && bgp_path ~ TRANSIT_ASNS then reject_as(8);
    if defined(bgp_origin) && bgp_origin = ORIGIN_INCOMPLETE then bgp_med = 1000;
}
/* Control of the export:
 *   (0, RS)        to nobody           (0, peer)      not to the peer
 *   (RS, peer)     to the peer         (RS, 0, peer)  not to the peer
 *   (RS, 1, peer)  to the peer         (RS, 101..103, peer)  prepended
 */
function export_to(int peer; int peer16) -> bool
int copies; {
    if (RS_ASN, 1, peer) ~ bgp_large_community then return true;
    if (RS_ASN, 0, peer) ~ bgp_large_community || (RS_ASN, 0, 0) ~ bgp_large_community then return false;
    if (peer16 != 23456) then {
        if (RS_ASN, peer16) ~ bgp_community then return true;
        if (0, peer16) ~ bgp_community then return false;
        if (rt, RS_ASN, peer16) ~ bgp_ext_community then return false;
    }
    if (0, RS_ASN) ~ bgp_community then return false;
    copies = 0;
    for lc c in bgp_large_community do
        if c.asn = RS_ASN && c.data1 ~ [101..103] && c.data2 = peer then copies = c.data1 - 100;
    if copies > 0 then bgp_path.prepend(bgp_path.first);
    if copies > 1 then bgp_path.prepend(bgp_path.first);
    if copies > 2 then bgp_path.prepend(bgp_path.first);
    return true;
}
function clean_up() {
    bgp_community.delete([(0, *), (RS_ASN, *)]);
    bgp_large_community.delete([(RS_ASN, 0..1, *), (RS_ASN, 101..103, *)]);
    bgp_ext_community.delete([(rt, RS_ASN, *)]);
}
"""

MEMBER = """
# Member AS%(asn)d
ipv4 table t4_%(asn)d;
ipv6 table t6_%(asn)d;
define AS%(asn)d_NETS4 = [ %(own4)s{16,24}, 185.%(i)d.0.0/16{16,24} ];
define AS%(asn)d_NETS6 = [
    %(own6)s{40,48}
];
filter pipe_in_%(asn)d {
    if ! (net ~ AS%(asn)d_NETS4 || (is_blackhole() && net ~ %(own4)s)) then { rejected_by = ---empty---; reject; }
    accept;
}
protocol pipe pp4_%(asn)d {
    description "Pipe of AS%(asn)d";
    table master4; peer table t4_%(asn)d;
    import all;
    export where export_to(%(asn)d, %(asn16)d);
}
protocol pipe pp6_%(asn)d {
    table master6; peer table t6_%(asn)d;
    import all;
    export where export_to(%(asn)d, %(asn16)d);
}
protocol bgp pb4_%(asn)d from tpl_member4 {
    description "AS%(asn)d on IPv4";
    neighbor 192.0.2.%(i)d as %(asn)d;
    ipv4 {
        table t4_%(asn)d;
        import filter {
            import_common(%(asn)d, %(max_path)d);
            if is_blackhole() then {
                if net ~ [ 0.0.0.0/0{24,32} ] then { bgp_next_hop = 192.0.2.249; bgp_community.add((65535, 65281)); accept; }
                reject_as(20);
            }
            if ! (net ~ AS%(asn)d_NETS4) then reject_as(12);
            check_rpki();
            accept;
        };
        export filter { if source != RTS_BGP then reject; clean_up(); accept; };
    };
}
protocol bgp pb6_%(asn)d from tpl_member {
    description "AS%(asn)d on IPv6";
    neighbor 2001:db8:ffff::%(i)d as %(asn)d;
    ipv6 {
        table t6_%(asn)d;
        import filter {
            import_common(%(asn)d, %(max_path)d);
            if ! (net ~ AS%(asn)d_NETS6) then reject_as(12);
            check_rpki6();
            accept;
        };
        export filter { if source != RTS_BGP then reject; clean_up(); accept; };
        import limit 50 action disable;
        next hop keep;
    };
}
"""

COMMANDS = """
show protocols
show protocols all "pb*"
show protocols all "pp*"
show route count
show route table all count
show route all
show route table all
show route filtered
show route filtered all
show route table all filtered stats
show route table t4_64605 all
show route export pb4_64601 all
show route export pb6_64602
show route noexport pb4_64603
show route preexport pb4_64603 all
show route export pp4_64604 stats
show route protocol pb4_64605 all
show route protocol pp4_64606 count
show route for 100.70.1.1 all
show route in 100.80.0.0/12 primary
show route table master6 all
show route table master6 where bgp_path.len > 1
show route where bgp_path ~ [= 64603 * =]
show route where roa_check(roas4, net, bgp_path.last) = ROA_VALID count
show route where (64500, 1000, 1) ~ bgp_large_community
show route filter { if bgp_community ~ [(65535, *)] then { bgp_med = 5; accept; } reject; } all
show route table roas4
show route table roas6 all
show route table aspas all
show route stats
show interfaces summary
show symbols table
show symbols function
""".strip().splitlines()


def members(i):
    """Sessions of a member with both servers. They send good routes and all kinds of bad ones."""
    asn, wide = ASN(i), ASN(i) > 65535
    own4, own6 = OWN4(i), f"2001:db8:{i:x}00"
    base = f"100.{64 + i}"
    path = lambda *a: " ".join(f"bgp_path.prepend({x});" for x in reversed(a))
    add = lambda c, kind="": f"bgp_{kind}community.add({c});"
    lots = " ".join(add(f"({64000 + k}, {k})") for k in range(40))
    routes = [
        (own4, ""),
        (f"{base}.0.0/20", path(65101 + i % 5)),
        (f"{base}.16.0/20", path(65101, 65101, 65102) + add(f"(0, {RS_AS})") + add(f"({RS_AS}, 64603)")),
        (f"{base}.32.0/20", add(f"({RS_AS}, 0, 64605)", "large_") + add(f"({RS_AS}, 102, 64606)", "large_")),
        (f"{base}.48.0/20", add("(0, 64604)") + add(f"(rt, {RS_AS}, 64608)", "ext_") + add("(rt, 65500, 7)", "ext_") + add("(ro, 1, 2)", "ext_")),
        (f"{base}.64.0/25", ""),  # too long
        (f"{base}.65.7/32", add("(65535, 666)")),
        (f"{base}.80.0/20", path(65101, 3356)),  # transit
        (f"{base}.96.0/20", path(23456)),
        (f"{base}.112.0/20", lots),
        (f"{base}.128.0/20", path(*range(65101, 65101 + 3 + i))),  # some of them are too long
        (f"10.{i}.0.0/16", ""),  # bogon
        (f"185.{i}.0.0/16", path(65200) + add(f"({RS_AS}, 1000, 1)", "large_") + add("(65501, 1)")),
        (f"185.{(i + 1) % MEMBERS}.4.0/22", ""),  # of another one
    ]
    if i % 5 == 0:
        routes += [(f"{base}.{200 + k // 4}.{k % 4 * 64}/26", "") for k in range(6)]
    if i == 9:
        # Over the limit of received routes.
        routes += [(f"100.73.{k // 2}.{k % 2 * 128}/25", "") for k in range(160)]
    static = "".join(f"route {n} blackhole {{ {a} }};\n" for n, a in dict(routes).items())
    nets6 = [(f"{own6}::/40", ""), (f"{own6[:-2]}10::/44", path(65101)), (f"{own6}::/64", ""), ("2001:db8:ffff::/48", ""), (f"{own6[:-2]}20::/48", add(f"({RS_AS}, 1, 64602)", "large_") + add(f"({RS_AS}, 0, 0)", "large_"))]
    static6 = "".join(f"route {n} blackhole {{ {a} }};\n" for n, a in nets6)
    out = f"""ipv4 table s4_{i}; ipv6 table s6_{i};
protocol static o4_{i} {{ ipv4 {{ table s4_{i}; }}; {static} }}
protocol static o6_{i} {{ ipv6 {{ table s6_{i}; }}; {static6} }}
"""
    first = "" if i != 11 else "bgp_path.prepend(64999);"
    for s in (250, 251):
        for v, local, remote in ((4, f"192.0.2.{i}", f"192.0.2.{s}"), (6, f"2001:db8:ffff::{i}", f"2001:db8:ffff::{s}")):
            # Addresses of routers which do not exist, as own ones would be refused by the others.
            hop = local.removesuffix(str(i)) + str(100 + i)
            out += f"""ipv{v} table r{v}_{i}_{s};
protocol pipe q{v}_{i}_{s} {{ table s{v}_{i}; peer table r{v}_{i}_{s}; import none; export where source = RTS_STATIC; }}
protocol bgp m{v}_{i}_{s} {{ local {local} as {asn}; neighbor {remote} as {RS_AS}; enforce first as off; allow bgp_local_pref off;
  connect delay time 1; connect retry time 2; error wait time 1, 4; interface "ix";
  ipv{v} {{ table r{v}_{i}_{s}; import all; add paths rx; next hop address {hop};
    export filter {{ if source != RTS_STATIC then reject; bgp_origin = {('ORIGIN_IGP', 'ORIGIN_EGP', 'ORIGIN_INCOMPLETE')[i % 3]}; {first} accept; }}; }}; }}
"""
    return out


def server_files(node, me):
    """All files of a server; `me` is the last part of its address."""
    os.makedirs(node.path("conf.d/members"), exist_ok=True)
    files = {"bogons": BOGONS, "rpki": RPKI, "functions": FUNCTIONS}
    for i in range(1, MEMBERS + 1):
        asn = ASN(i)
        values = dict(i=i, asn=asn, asn16=asn if asn < 65536 else 23456, own4=OWN4(i), own6=OWN6(i), max_path=25)
        files[f"members/{i:03d}"] = MEMBER % values
    for name, text in files.items():
        node.write(f"conf.d/{name}.conf", text)
    return MAIN.replace("192.0.2.250", f"192.0.2.{me}")


def clean(reply):
    """A reply without times, and without what depends on the order in which sessions have started."""
    out = []
    for code, t in reply:
        for patt, new in (
            (r"(\d{4}-\d\d-\d\d )?\d\d:\d\d:\d\d(\.\d+)?", "TIME"),
            (r"(timer|Hold|Keepalive|Send hold|Uptime|Downtime)( timer)?:.*", r"\1"),
            (r"192\.0\.2\.25[01]", "SERVER"),
            (r"::25[01]\b|cache\d", "SERVER"),
            (r"(BGP Next hop: +\S+) fe80::\S+", r"\1"),
            # How often a route was announced depends on who came first. The original counts
            # filtered routes as withdraws, see DIFFERENCES.md.
            (r"(Export updates|Export withdraws|Import withdraws):.*", r"\1"),
            (r"BIRD version .*", ""),
        ):
            t = re.sub(patt, new, t)
        out.append(f"{code} {t}")
    return out


def test_route_server(lab, a, b):
    servers = lab.node("rs1"), lab.node("rs2")
    ix, peers = lab.node("ix"), lab.node("members")
    ix.ip("link", "add", "br0", "type", "bridge", "mcast_snooping", "0")
    ix.ip("link", "set", "br0", "up")
    for k, n in enumerate((*servers, peers)):
        n.ip("link", "add", "ix", "type", "veth", "peer", "name", f"p{k}", "netns", ix.ns)
        ix.ip("link", "set", f"p{k}", "master", "br0")
        ix.ip("link", "set", f"p{k}", "up")
        for host in (250 + k,) if n is not peers else range(1, MEMBERS + 1):
            n.ip("addr", "add", f"192.0.2.{host}/24", "dev", "ix")
            n.ip("addr", "add", f"2001:db8:ffff::{host}/64", "dev", "ix")
        n.ip("link", "set", "ix", "up")
        if n is not peers:
            # Caches have the same address for both.
            cache = lab.node(f"cache{k}")
            lab.link(n, cache, ("203.0.113.1/24", "203.0.113.2/24"))
            roas = "".join(f"4 {OWN4(i)} {20 if i % 3 else 19} {ASN(i)}\n6 {OWN6(i)} 44 {ASN(i) if i % 4 else 65101}\n" for i in range(1, MEMBERS + 1, 2))
            cache.write("data", roas + "".join(f"aspa {ASN(i)} 65101 65102\n" for i in range(1, 9)))
            tool(cache, "rtr_cache.py", cache.path("data"))
            # New links do not work at once on a busy computer.
            lab.wait(lambda: " 1 received" in n.run("ping", "-n", "-c", "1", "-W", "1", "203.0.113.2", check=False), 60, "the network")

    for n, impl, me in zip(servers, (a, b), (250, 251)):
        # The second server is the same with another address.
        n.start(impl, server_files(n, me))
        lab.wait_up(n, "validator1", "Established")
        lab.wait(lambda: len(n.routes("table roas4")) == MEMBERS // 2, 10, "ROA")
    peers.start("ref", "router id 192.0.2.1;\nprotocol device {}\n" + "".join(members(i) for i in range(1, MEMBERS + 1)))

    def established(n):
        up = [t.split()[0] for c, t in n.cli("show protocols") if "Established" in t]
        return len([p for p in up if p[0] in "mp"])

    lab.wait(lambda: established(peers) == 4 * MEMBERS, 40, "sessions of members")

    def replies(n):
        return {c: clean(r) for c, r in zip(COMMANDS, n.session(COMMANDS))}

    def differences():
        x, y = map(replies, servers)
        return [(c, [(p, q) for p, q in zip(sorted(x[c]), sorted(y[c])) if p != q][:2], len(x[c]), len(y[c])) for c in COMMANDS if sorted(x[c]) != sorted(y[c])]

    try:
        lab.wait(lambda: not differences(), 30, "the same replies")
    finally:
        found = differences()
        for n, impl in zip(servers, (a, b)):
            n.write("replies", "\n".join(f"> {c}\n" + "\n".join(r) for c, r in replies(n).items()))
        check(not found, f"{len(found)} of {len(COMMANDS)} replies differ: {found[:6]}")
    count = len(servers[0].routes())
    check(count > 8 * MEMBERS, f"only {count} networks")

    def received(me):
        out = {}
        for v in (4, 6):
            for i in range(1, MEMBERS + 1):
                r = peers.routes(f"table r{v}_{i}_{me} protocol m{v}_{i}_{me} all")
                out[v, i] = {n: sorted(clean([(0, t.replace(f"_{me}", "")) for t in r[n]])) for n in r}
        return out

    x, y = received(250), received(251)
    bad = [(k, n, x[k].get(n), y[k].get(n)) for k in x for n in {*x[k], *y[k]} if x[k].get(n) != y[k].get(n)]
    check(not bad, f"members got different routes: {bad[:3]}")
    return f"{count} networks, {sum(map(len, x.values()))} routes sent to members"
