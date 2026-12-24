"""BGP sessions between two nodes."""

import re

from netlab import check

CONF = """
router id {rid};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route {net4} blackhole; route {net4b} blackhole {{ bgp_community.add((65000,{asn})); }}; }}
protocol static s6 {{ ipv6; route {net6} blackhole; }}
protocol bgp b1 {{
  local {loc} as {asn};
  neighbor {rem} as {rasn};
  hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2;
  {opts}
  ipv4 {{ import all; export filter {{ if source != RTS_STATIC then reject; bgp_med = 50; accept; }}; {copts} }};
  ipv6 {{ import all; export where source = RTS_STATIC; next hop self; {copts} }};
}}
"""


def pair(lab, a, b, asb=65002, opts="", copts="", start=True):
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    c1 = CONF.format(rid="1.1.1.1", asn=65001, rasn=asb, loc="192.0.2.1", rem="192.0.2.2", net4="10.1.0.0/16", net4b="10.11.0.0/16", net6="2001:db8:1::/48", opts=opts, copts=copts)
    c2 = CONF.format(rid="2.2.2.2", asn=asb, rasn=65001, loc="192.0.2.2", rem="192.0.2.1", net4="10.2.0.0/16", net4b="10.12.0.0/16", net6="2001:db8:2::/48", opts=opts, copts=copts)
    if start:
        n1.start(a, c1)
        n2.start(b, c2)
        for n in (n1, n2):
            lab.wait_up(n, "b1", "Established")
    return n1, n2, c1, c2


def exchange(lab, n1, n2):
    for n, nets in ((n1, ("10.2.0.0/16", "10.12.0.0/16", "2001:db8:2::/48")), (n2, ("10.1.0.0/16", "10.11.0.0/16", "2001:db8:1::/48"))):
        lab.wait(lambda: all(x in n.routes("protocol b1") for x in nets), 10, f"routes on {n.name}")


def test_ebgp(lab, a, b):
    n1, n2, *_ = pair(lab, a, b)
    exchange(lab, n1, n2)
    r = "\n".join(n1.routes("protocol b1 all")["10.12.0.0/16"])
    for x in ("BGP.origin: IGP", "BGP.as_path: 65002", "BGP.next_hop: 192.0.2.2", "BGP.med: 50", "BGP.community: (65000,65002)"):
        check(x in r, f"{x} not in:\n{r}")
    n2.cli("disable s4")
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes("protocol b1"), 10, "withdraw")
    n2.cli("enable s4")
    exchange(lab, n1, n2)
    n1.cli("restart b1")
    lab.wait_up(n2, "b1", "Established")
    exchange(lab, n1, n2)


def test_ibgp(lab, a, b):
    n1, n2, *_ = pair(lab, a, b, asb=65001, opts="direct;", copts="gateway direct;")
    exchange(lab, n1, n2)
    r = "\n".join(n1.routes("protocol b1 all")["10.12.0.0/16"])
    check("BGP.local_pref: 100" in r, r)


def test_add_path_extended(lab, a, b):
    n1, n2, *_ = pair(lab, a, b, opts="enable extended messages; advertise hostname;", copts="add paths; import table; export table;")
    exchange(lab, n1, n2)
    s = n1.show("show protocols all b1")
    for x in ("ADD-PATH", "RX: ipv4 ipv6", "TX: ipv4 ipv6", "Extended message", "Hostname:"):
        check(x in s, f"{x} not in:\n{s}")
    n1.cli("reload in b1")
    n1.cli("reload out b1")
    exchange(lab, n1, n2)


def test_md5(lab, a, b):
    n1, n2, *_ = pair(lab, a, b, opts='password "secret";')
    exchange(lab, n1, n2)


def test_graceful_restart(lab, a, b):
    n1, n2, c1, c2 = pair(lab, a, b, opts="graceful restart on; graceful restart time 20;")
    exchange(lab, n1, n2)
    import signal

    n2.stop(signal.SIGKILL)
    import os

    os.unlink(n2.path("ctl"))
    lab.wait(lambda: n1.proto_state("b1")[1] != "Established", 15, "loss of the session")
    check("10.2.0.0/16" in n1.routes("protocol b1"), "routes were not kept")
    n2.start(b, c2, "-R")
    lab.wait_up(n1, "b1", "Established")
    exchange(lab, n1, n2)


def test_reconfigure(lab, a, b):
    n1, n2, c1, c2 = pair(lab, a, b)
    exchange(lab, n1, n2)
    check(n1.reconfigure(c1.replace("import all", "import where net !~ [10.2.0.0/16]"))[-1][0] in (3, 4), "configure failed")
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes("protocol b1"), 10, "effect of the new filter")
    n1.reconfigure(c1)
    exchange(lab, n1, n2)
    check("Reconfigured" in n1.log(), "no message about reconfiguration")


DYNAMIC = """
router id 1.1.1.1;
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.1.0.0/16 blackhole; }}
protocol bgp dyn {{
  local 192.0.2.1 as 65001; neighbor range 192.0.2.0/24 external;
  dynamic name "peer"; {opts}
  ipv4 {{ import all; export all; }};
}}
"""


def test_dynamic(lab, a, b):
    """A session created for a peer from a range."""
    n1, n2, _, c2 = pair(lab, a, b, start=False)
    n1.start(a, DYNAMIC.format(opts=""))
    n2.start(b, c2)
    lab.wait_up(n2, "b1", "Established")
    lab.wait(lambda: "10.2.0.0/16" in n1.routes("protocol peer1"), 10, "routes from the dynamic peer")
    n2.stop()
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes(), 10, "withdraw after the peer has left")


def test_role_and_limits(lab, a, b):
    """Roles add the OTC attribute, a limit blocks routes."""
    n1, n2, c1, c2 = pair(lab, a, b, start=False)
    n1.start(a, c1.replace("hold time 9;", "hold time 9; local role provider; require roles yes;"))
    n2.start(b, c2.replace("hold time 9;", "hold time 9; local role customer; require roles yes;").replace("import all; export filter", "import all; import limit 1 action block; export filter"))
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    lab.wait(lambda: len(n2.routes("table master4 protocol b1")) == 1, 10, "a single route under the limit")
    r = "\n".join(next(iter(n2.routes("table master4 protocol b1 all").values())))
    check("BGP.otc: 65001" in r, r)
    lab.wait(lambda: "limit" in n2.log().lower(), 5, "message about the limit")


def test_llgr(lab, a, b):
    """Long-lived stale routes stay with a mark after the restart time."""
    import signal

    n1, n2, c1, c2 = pair(lab, a, b, opts="graceful restart on; graceful restart time 2; long lived graceful restart on; long lived stale time 30;")
    exchange(lab, n1, n2)
    n2.stop(signal.SIGKILL)

    def stale():
        r = n1.routes("protocol b1 all").get("10.2.0.0/16")
        return r and "(65535,6)" in "\n".join(r)

    lab.wait(stale, 25, "long-lived stale route")


def test_large_table(lab, a, b):
    """Ten thousand routes with different attributes, all of them arrive."""
    n1, n2, c1, c2 = pair(lab, a, b, start=False)
    big = "protocol static big { ipv4 { import filter { bgp_community.add((net.len, 7)); bgp_path.prepend(64000); accept; }; };\n"
    big += "".join(f"route 100.{64 + i // 256 // 4}.{i // 4 % 256}.{i % 4 * 64}/{26 + i % 7} blackhole;\n" for i in range(10000)) + "}\n"
    n1.start(a, c1 + big)
    n2.start(b, c2)
    lab.wait_up(n2, "b1", "Established")
    lab.wait(lambda: "10002 of" in n2.show("show route protocol b1 table master4 count"), 20, "all routes")
    n1.cli("disable big")
    lab.wait(lambda: re.search(r"^2 of", n2.show("show route protocol b1 table master4 count"), re.M), 20, "withdraw of all routes")
