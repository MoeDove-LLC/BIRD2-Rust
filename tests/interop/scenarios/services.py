"""BFD, RPKI, BMP, MRT and router advertisements."""

import glob
import os
import signal
import socket
import struct
import subprocess
import sys
import time

from netlab import check, sh
from scenarios import bgp

HERE = os.path.dirname(os.path.abspath(__file__))


def tool(node, name, *args):
    """Start a helper program of the directory `tools` on a node."""
    return node.popen(sys.executable, os.path.join(HERE, "../tools", name), *args, stderr=open(node.path(name + ".err"), "w"))


# --- BFD ------------------------------------------------------------------

BFD = """
protocol bfd bfd1 {
  accept direct;
  interface "to-*" { interval 100 ms; multiplier 3; %s };
}
"""


def bfd_pair(lab, a, b, opts=""):
    n1, n2, c1, c2 = bgp.pair(lab, a, b, opts="bfd on;", start=False)
    n1.start(a, c1 + BFD % opts)
    n2.start(b, c2 + BFD % opts)
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
        lab.wait(lambda: " Up " in n.show("show bfd sessions"), 15, "BFD session")
    return n1, n2


def test_bfd_failure(lab, a, b):
    """The BGP session goes down soon after the peer stops answering."""
    n1, n2 = bfd_pair(lab, a, b)
    # The hold time is 9 s, so only BFD explains a loss within 2 s.
    n2.ip("link", "set", "to-n1", "arp", "off")
    n2.run("ip", "link", "set", "to-n1", "address", "02:00:00:00:00:99")
    t = time.monotonic()
    lab.wait(lambda: n1.proto_state("b1")[1] != "Established", 5, "reaction to BFD")
    d = time.monotonic() - t
    check(d < 3, f"reaction took {d:.1f} s")
    check("BFD session down" in n1.log() + n1.show("show protocols b1"), "BFD is not given as the reason")


def test_bfd_auth(lab, a, b):
    bfd_pair(lab, a, b, 'authentication meticulous keyed sha1; password "secret" { id 7; };')


def test_bfd_shutdown(lab, a, b):
    """An orderly shutdown and return."""
    n1, n2 = bfd_pair(lab, a, b)
    n2.cli("disable b1")
    lab.wait(lambda: n1.proto_state("b1")[1] != "Established", 5, "end of the session")
    n2.cli("enable b1")
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
        lab.wait(lambda: " Up " in n.show("show bfd sessions"), 15, "BFD session")


# --- RPKI -----------------------------------------------------------------

RPKI = """
router id 1.1.1.1;
roa4 table r4;
roa6 table r6;
aspa table at;
protocol device {}
protocol rpki r {
  roa4 { table r4; }; roa6 { table r6; }; aspa { table at; };
  remote 192.0.2.2 port 3323;
  retry keep 2; refresh keep 5; expire keep 600;
}
protocol static s { ipv4 { import filter {
    if roa_check(r4, net, 65001) = ROA_VALID then bgp_community.add((1,1));
    if roa_check(r4, net, 65001) = ROA_INVALID then bgp_community.add((1,2));
    if roa_check(r4, net, 65001) = ROA_UNKNOWN then bgp_community.add((1,3));
    accept; }; };
  route 10.1.0.0/16 blackhole; route 10.2.0.0/16 blackhole; route 10.3.0.0/16 blackhole; }
"""


def test_rpki(lab, a, b):
    """Two nodes against the same cache must have the same tables."""
    out = []
    for i, impl in enumerate((a, b)):
        n, srv = lab.node(f"n{i}"), lab.node(f"s{i}")
        lab.link(n, srv, ("192.0.2.1/24", "192.0.2.2/24"))
        tool(srv, "rtr_cache.py", srv.path("data"))
        srv.write("data", "4 10.1.0.0/16 24 65001\n4 10.2.0.0/16 16 65009\n6 2001:db8::/32 48 65001\naspa 65001 65010 65020\n")
        n.start(impl, RPKI)
        lab.wait_up(n, "r", "Established")
        lab.wait(lambda: "10.2.0.0/16-16 AS65009" in n.show("show route table r4"), 10, "ROA")
        tables = [sorted(n.routes(f"table {t}")) for t in ("r4", "r6", "at")]
        def marks():
            return [next((c for c in ("(1,1)", "(1,2)", "(1,3)") if c in "\n".join(v)), None) for _, v in sorted(n.routes("protocol s all").items())]
        # Routes are filtered again when ROA change.
        lab.wait(lambda: marks() == ["(1,1)", "(1,2)", "(1,3)"], 10, "reload after a change of ROA")
        srv.write("data", "4 10.1.0.0/16 24 65001\n4 10.3.0.0/16 24 65001\n6 2001:db8::/32 48 65001\naspa 65001 65010\n")
        lab.wait(lambda: marks() == ["(1,1)", "(1,3)", "(1,1)"], 15, "effect of an incremental update")
        out.append(tables + [sorted(n.routes(f"table {t}")) for t in ("r4", "r6", "at")])
    check(out[0] == out[1], f"different tables: {out}")


# --- BMP ------------------------------------------------------------------


def test_bmp(lab, a, b):
    """The collector gets the same kinds of messages from both."""
    conf = "protocol bmp m1 { station address ip 198.51.100.2 port 1790; monitoring rib in pre_policy; monitoring rib in post_policy; }\n"
    n1, n2, c1, c2 = bgp.pair(lab, a, b, copts="import table;", start=False)
    results = []
    for n, impl, c in ((n1, a, c1), (n2, b, c2)):
        col = lab.node("c" + n.name)
        lab.link(n, col, ("198.51.100.1/24", "198.51.100.2/24"))
        tool(col, "bmp_collector.py", col.path("out"))
        # Another attempt to connect would come after 10 s only.
        lab.wait(lambda: ":1790" in col.run("ss", "-ltn"), 10, "monitoring station")
        n.start(impl, c.replace("protocol device", "protocol direct { ipv4; }\nprotocol device") + conf)
        results.append(col)
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    for col in results:
        # Three routes in both views. They cannot be withdrawn before that.
        lab.wait(lambda: open(col.path("out")).read().count("announce") >= 6, 15, f"routes at {col.name}")
    n1.cli("disable s4")
    n2.cli("disable s4")
    want = {"initiation", "peer-up", "route-monitoring pre", "route-monitoring post", "announce", "withdraw", "eor"}

    def kinds(col):
        return {l.strip() for l in open(col.path("out"))}

    for col in results:
        lab.wait(lambda: want <= kinds(col), 15, f"BMP messages at {col.name}, got {kinds(col) if os.path.exists(col.path('out')) else None}")
        check(not any("malformed" in x for x in kinds(col)), "malformed BMP message")
    n1.cli("disable b1")
    for col in results:
        lab.wait(lambda: "peer-down" in kinds(col), 15, "peer down message")


# --- MRT ------------------------------------------------------------------


def mrt_records(path):
    data, out = open(path, "rb").read(), []
    while data:
        _, typ, sub, length = struct.unpack("!IHHI", data[:12])
        check(len(data) >= 12 + length, "truncated MRT record")
        out.append((typ, sub, data[12 : 12 + length]))
        data = data[12 + length :]
    return out


def test_mrt(lab, a, b):
    """Dumps of the same table and the same session are compared by type."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    for n, impl, c in ((n1, a, c1), (n2, b, c2)):
        mrt = f'protocol mrt d1 {{ table "master*"; filename "{n.path("dump-%N")}"; period 2; }}\nmrtdump "{n.path("msgs")}"; mrtdump protocols {{ messages, states }};\n'
        n.start(impl, mrt + c)
    kinds = []
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
        bgp_wait = lambda: any(t == 13 and s == 2 for f in glob.glob(n.path("dump-master4")) for t, s, _ in mrt_records(f))
        lab.wait(bgp_wait, 15, "table dump with routes")
        dump = mrt_records(n.path("dump-master4"))
        check(dump[0][:2] == (13, 1), "a dump must start with the index of peers")
        kinds.append({(t, s) for t, s, _ in dump + mrt_records(n.path("dump-master6")) + mrt_records(n.path("msgs"))})
    check(kinds[0] == kinds[1], f"different records: {kinds}")


# --- Router advertisements ------------------------------------------------

RADV = """
router id 1.1.1.1;
protocol device {}
protocol direct { ipv6; }
protocol static { ipv6; route 2001:db8:77::/48 unreachable; }
protocol radv ra1 {
  ipv6 { export where net = 2001:db8:77::/48; };
  interface "to-*" {
    min ra interval 3; max ra interval 4; solicited ra unicast yes; managed no; other config yes; link mtu 1400; default lifetime 60;
    prefix 2001:db8:5::/64 { valid lifetime 600; preferred lifetime 300; };
    rdnss 2001:db8:5::53; dnssl "example.org";
  };
  propagate routes yes;
}
"""


def test_radv(lab, a, b):
    """The kernel of a host accepts the advertisements."""
    msgs = []
    for i, impl in enumerate((a, b)):
        r, h = lab.node(f"r{i}"), lab.node(f"h{i}")
        h.run("sh", "-c", "for i in all default; do echo 0 > /proc/sys/net/ipv6/conf/$i/forwarding; echo 1 > /proc/sys/net/ipv6/conf/$i/accept_ra; echo 64 > /proc/sys/net/ipv6/conf/$i/accept_ra_rt_info_max_plen; done")
        lab.link(r, h, ("2001:db8:5::1/64", "192.0.2.2/24"), names=("to-h", "eth0"))
        r.ip("link", "set", "to-h", "address", "02:00:00:00:00:01")
        tool(h, "ra_listener.py", "eth0", h.path("ra"))
        r.start(impl, RADV)
        lab.wait(lambda: "2001:db8:5:" in h.ip("-6", "addr", "show", "dev", "eth0"), 15, "address from the advertised prefix")
        lab.wait(lambda: "default" in h.ip("-6", "route"), 10, "default route")
        check("mtu 1400" in h.ip("-6", "route"), "MTU was not accepted")
        lab.wait(lambda: os.path.exists(h.path("ra")) and "2001:db8:77::/48" in open(h.path("ra")).read(), 15, "route information")
        msgs.append(open(h.path("ra")).read().splitlines()[-1])
    check(msgs[0] == msgs[1], f"different advertisements:\n{msgs[0]}\n{msgs[1]}")


# --- Useless configuration ------------------------------------------------

USELESS = """
router id 1.1.1.1;
roa4 table r4;
eth table et; evpn table ev;
protocol device {}
protocol static s { ipv4; route 10.0.0.0/8 blackhole; }
protocol bmp b { local address 2001:db8::1; station address ip 127.0.0.1 port 1790; monitoring rib in pre_policy; }
protocol rpki r { roa4 { table r4; }; local address 2001:db8::1; remote 127.0.0.1; }
protocol mrt m { table r4; filename "/run/useless-%N"; period 1; }
protocol evpn e1 { eth { table et; }; evpn { table ev; }; rd 1:1; route target (rt,1,1); encapsulation vxlan; }
protocol evpn e2 { eth { table et; }; evpn { table ev; }; rd 1:1; route target (rt,1,1); encapsulation vxlan { tunnel device "vx0"; }; vlan 5 { range 0; }; }
"""


def test_useless_options(lab, a, b):
    """What the original accepts although it cannot work must not stop anything else."""
    for i, impl in enumerate((a, b)):
        n = lab.node(f"n{i}")
        n.start(impl, USELESS)
        # The time for the first attempt to connect and for the first dump
        time.sleep(2.5)
        states = {p: n.proto_state(p)[0] for p in ("s", "b", "r", "m", "e1", "e2")}
        check(states == {"s": "up", "b": "start", "r": "start", "m": "up", "e1": "start", "e2": "start"}, f"states {states}")
        check(list(n.routes("table master4")) == ["10.0.0.0/8"], "routes")
        n.cli("down")
        lab.wait(lambda: n.proc.poll() == 0, 10, "the end")
        n.proc = None


def test_slow_names(lab, a, b):
    """Names of servers may be found later than the next attempt to connect would come."""
    r, srv = lab.node("r1"), lab.node("s1")
    lab.link(r, srv, ("192.0.2.1/24", "192.0.2.2/24"))
    names = r.write("resolv.conf", "nameserver 192.0.2.2\noptions timeout:10\n")
    used = os.path.realpath("/etc/resolv.conf")
    if not os.path.exists(used):
        # A link to a file in /run, which is empty here
        os.makedirs(os.path.dirname(used), exist_ok=True)
        open(used, "w").close()
    sh("mount", "--bind", names, used)
    srv.write("data", "4 10.1.0.0/16 24 65001\n")
    tool(srv, "dns_server.py", "2.5", "station.test=192.0.2.2", "cache.test=192.0.2.2")
    tool(srv, "rtr_cache.py", srv.path("data"))
    tool(srv, "bmp_collector.py", srv.path("out"))
    lab.wait(lambda: all(p in srv.run("ss", "-ltun") for p in (":53 ", ":3323 ", ":1790 ")), 10, "servers")
    r.start(a, """router id 1.1.1.1; roa4 table r4; protocol device {}
protocol rpki k { roa4 { table r4; }; remote "cache.test" port 3323; retry keep 1; }
protocol bmp m { station address "station.test" port 1790; connect retry time 1; }
""")
    for name in ("k", "m"):
        lab.wait_up(r, name, "Established", 8)


test_slow_names.new_only = True
