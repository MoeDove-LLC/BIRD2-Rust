"""Router advertisements: contents, triggers, routes, solicitations, discovery."""

import json
import os
import re
import subprocess
import sys

from netlab import Failure, check

BASE = "router id %s;\nprotocol device { scan time 1; }\n"
# The kernel configures a host only when it is not a router.
ACCEPT_RA = "; ".join(f"echo {v} > /proc/sys/net/ipv6/conf/$i/{k}" for k, v in
                      (("forwarding", 0), ("accept_ra", 1), ("accept_ra_rt_info_max_plen", 64), ("router_solicitations", 0)))


def config(radv, rest="", rid="1.1.1.1", name="radv ra1"):
    return BASE % rid + rest + f"\nprotocol {name} {{\n{radv}\n}}\n"


def static(*routes):
    text = "\n".join(f"route {r};" if r.endswith("}") else f"route {r} unreachable;" for r in routes)
    return f"protocol static s {{ ipv6;\n{text}\n}}\n"


def link_local(node, iface, addr):
    """Replace the link-local address chosen by the kernel."""
    node.ip("link", "set", iface, "addrgenmode", "none")
    node.ip("addr", "flush", "dev", iface, "scope", "link")
    node.ip("addr", "add", addr + "/64", "dev", iface)


class Host:
    """A computer connected to a router, whose link-local address is fe80::1."""

    def __init__(self, lab, router, name="h", addrs=("2001:db8:1::1/64",)):
        self.lab, self.node = lab, lab.node(name)
        self.node.run("sh", "-c", f"for i in all default; do {ACCEPT_RA}; done")
        self.iface, _ = lab.link(router, self.node, names=("to-" + name, "eth0"))
        link_local(router, self.iface, "fe80::1")
        link_local(self.node, "eth0", "fe80::2")
        for a in addrs:
            router.ip("addr", "add", a, "dev", self.iface)
        self.log = self.node.path("ra")
        err = open(self.node.path("radv_host.err"), "w")
        path = os.path.join(os.path.dirname(__file__), "../tools/radv_host.py")
        self.proc = self.node.popen(sys.executable, path, "eth0", self.log, stdin=subprocess.PIPE, stderr=err, text=True)
        lab.wait(lambda: os.path.exists(self.log), 10, "start of the host")

    def send(self, message):
        self.proc.stdin.write(message + "\n")
        self.proc.stdin.flush()

    def received(self):
        with open(self.log) as f:
            return [json.loads(l) for l in f if l.endswith("\n")]

    def wait(self, cond, what, timeout=20, start=0):
        """The first advertisement with some property, from the given position."""
        def found():
            return next((r for r in self.received()[start:] if cond(r)), None)

        try:
            return self.lab.wait(found, timeout, what)
        except Failure as e:
            raise Failure(f"{e}, received {self.received()[start:]}"[:3000]) from e

    def wait_new(self, cond, what, timeout=20):
        return self.wait(cond, what, timeout, len(self.received()))

    def route(self, dest="default"):
        return [l for l in self.node.ip("-6", "route", "show", "proto", "ra").splitlines() if l.startswith(dest + " ")]


def options(ra, kind):
    return [o.split(" ", 1)[1] for o in ra["options"] if o.startswith(kind + " ")]


FULL = """
  propagate routes yes;
  ipv6 { export where source = RTS_STATIC; };
  interface "to-h*" {
    min ra interval 3; max ra interval 4; min delay 1; managed yes; other config; link mtu 1400;
    reachable time 30000; retrans timer 1000; current hop limit 61; default lifetime 4000; default preference high;
    route lifetime 700 sensitive; route preference low;
    prefix 2001:db8:1::/48 { onlink no; valid lifetime 1000; preferred lifetime 500; };
    prefix 2001:db8:2::/64 { skip; };
    rdnss { ns 2001:db8::53; ns 2001:db8::54; lifetime mult 5; }; rdnss { ns 2001:db8::55; lifetime 77; };
    dnssl "example.org"; dnssl { domain "a.b.c"; domain "example.net"; lifetime 66; };
    custom option type 250 value hex:01:02:03;
  };
  interface "to-local" {
    max ra interval 9; rdnss local; dnssl local yes; custom option local on; rdnss 2001:db8::1; dnssl "local"; custom option type 251 value hex:;
  };
  interface "to-g" { max ra interval 4; };
  prefix 2001:db8:3::/64 { autonomous off; preferred lifetime 0; pd preferred; };
  prefix 2001:db8:4::/64 { preferred lifetime 30 sensitive; valid lifetime 60 sensitive; };
  rdnss 2001:db8::99; dnssl "global.example"; dnssl { domain "x"; lifetime 0; }; custom option type 252 value hex:aa:bb:cc:dd:ee:ff;
"""


def test_options(lab, a, b):
    """Both implementations send the same advertisements."""
    routes = static("::/0", "2001:db8:77::/48", "2001:db8:88::1/128", "2001:db8:99::/64",
                    "2001:db8:66::/48 unreachable { ra_preference = RA_PREF_HIGH; ra_lifetime = 5; }",
                    "2001:db8:55::/48 unreachable { ra_preference = RA_PREF_MEDIUM; }")
    seen = []
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        addrs = ["10.9.0.1/24"] + [f"2001:db8:{n}::1/64" for n in range(1, 5)] + ["2001:db8:1::2/64", "2001:db8:1:5::1/64"]
        hosts = [Host(lab, r, f"{n}{i}", addrs) for n in ("h", "l", "g")]
        for h, name in zip(hosts, ("to-h", "to-local", "to-g")):
            r.ip("link", "set", h.iface, "down")
            r.ip("link", "set", h.iface, "name", name)
            r.ip("link", "set", name, "up")
            r.ip("addr", "replace", "fe80::1/64", "dev", name)
            for x in addrs:
                r.ip("addr", "replace", x, "dev", name)
        r.start(impl, config(FULL, routes))
        # The first one may be sent before routes are known.
        ras = [h.wait(lambda x: len(options(x, "route")) == 6 and len(options(x, "prefix")) >= 4, "complete advertisement") for h in hosts]
        # Neither prefixes nor routes have a defined order.
        seen.append([(x["to"], x["lifetime"], x["header"], [o for o in x["options"] if o.split()[0] not in ("prefix", "route")],
                      sorted(options(x, "prefix")), sorted(options(x, "route"))) for x in ras])
    for x, y in zip(*seen):
        check(x == y, f"different advertisements:\n{x}\n{y}")


def test_kernel(lab, a, b):
    """Hosts use everything they get, and stop when the router ends."""
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        h = Host(lab, r, f"h{i}")
        conf = "propagate routes; ipv6 { export all; }; interface \"to-h*\" { max ra interval 4; min delay 1; link mtu 1300; %s };"
        r.start(impl, config(conf % "", static("2001:db8:77::/48")))
        lab.wait(lambda: "2001:db8:1:" in h.node.ip("-6", "addr", "show", "dev", "eth0"), 15, "address from the prefix")
        lab.wait(lambda: h.route() and h.route("2001:db8:77::/48"), 15, "routes")
        # The kernel may apply the IPv6 MTU to the link without displaying
        # an additional per-route metric.
        lab.wait(lambda: int(h.node.run("cat", "/proc/sys/net/ipv6/conf/eth0/mtu")) == 1300, 5, "link MTU")
        r.reconfigure(config(conf % "managed; default preference high;", static("2001:db8:77::/48")))
        lab.wait(lambda: "pref high" in h.route()[0], 10, "preference of the router")
        r.cli("disable ra1")
        lab.wait(lambda: not h.route() and not h.route("2001:db8:77::/48"), 10, "end of the router")
        check("2001:db8:1::/64" in h.node.ip("-6", "route"), "the prefix was withdrawn")
        r.cli("enable ra1")
        lab.wait(lambda: h.route() and h.route("2001:db8:77::/48"), 15, "routes again")


def test_trigger(lab, a, b):
    """The router is a default one just when it has a route itself."""
    conf = """ipv6 { export all; }; trigger 2001:db8:99::/48; interface "to-h*" { max ra interval 4; min delay 1; default lifetime 600 %s; };
        prefix 2001:db8:1::/64 { preferred lifetime 40 sensitive; };"""
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        h = Host(lab, r, f"h{i}")
        away, present = static("2001:db8:98::/48"), static("2001:db8:98::/48", "2001:db8:99::/48")
        r.start(impl, config(conf % "", away))
        ra = h.wait(lambda x: x["options"], "advertisement")
        check((ra["lifetime"], options(ra, "prefix")) == (0, ["2001:db8:1::/64 0xc0 86400 0"]), f"suppressed router: {ra}")
        check(r.proto_state("ra1") == ("up", "Suppressed"), f"state {r.proto_state('ra1')}")
        r.reconfigure(config(conf % "", present))
        h.wait(lambda x: x["lifetime"] == 600 and options(x, "prefix") == ["2001:db8:1::/64 0xc0 86400 40"], "active router")
        lab.wait(h.route, 5, "route of the host")
        check(r.proto_state("ra1") == ("up", ""), f"state {r.proto_state('ra1')}")
        r.cli("disable s")
        h.wait_new(lambda x: x["lifetime"] == 0, "suppressed router")
        lab.wait(lambda: not h.route(), 5, "loss of the route")
        r.reconfigure(config(conf % "sensitive no", away))
        h.wait_new(lambda x: x["lifetime"] == 600, "router which is always active")


def test_routes(lab, a, b):
    """Changes of routes; withdrawn ones are advertised with zero lifetime for a
    while."""
    conf = """propagate routes %s; ipv6 { export all; };
        interface "to-h*" { max ra interval 4; min delay 1; route lifetime 100; route linger time 6; };"""
    first, second = "2001:db8:77::/48", "2001:db8:78::/48"
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        h = Host(lab, r, f"h{i}")
        r.start(impl, config(conf % "on", static(first)))
        h.wait(lambda x: options(x, "route") == [f"{first} 0x0 100"], "route")
        r.reconfigure(config(conf % "on", static(first, second + " unreachable { ra_lifetime = 200; }")))
        h.wait(lambda x: sorted(options(x, "route")) == [f"{first} 0x0 100", f"{second} 0x0 200"], "both routes")
        lab.wait(lambda: h.route(first) and h.route(second), 5, "routes of the host")
        r.reconfigure(config(conf % "on", static(first + " unreachable { ra_preference = RA_PREF_LOW; }")))
        h.wait(lambda x: sorted(options(x, "route")) == [f"{first} 0x18 100", f"{second} 0x0 0"], "withdrawn route")
        lab.wait(lambda: not h.route(second), 5, "loss of the route")
        h.wait_new(lambda x: options(x, "route") == [f"{first} 0x18 100"], "the remaining route")
        r.reconfigure(config(conf % "off", static(first)))
        h.wait_new(lambda x: not options(x, "route"), "no routes")


def test_withdrawn_routes(lab, a, b):
    """Options and routes which do not apply any more, in cases where the original
    leaves them to hosts."""
    conf = """propagate routes %s; ipv6 { export all; }; trigger %s;
        interface "to-h*" { max ra interval 4; min delay 1; route lifetime 100; route linger time 6; };"""
    r = lab.node("r")
    h = Host(lab, r)
    first, second = "2001:db8:77::/48", "2001:db8:78::/48"
    routes = static(first, second)
    r.start(a, config(conf % ("on", first), routes))
    h.wait(lambda x: options(x, "route") == [f"{second} 0x0 100"], "route")
    r.reconfigure(config(conf % ("on", second), routes))
    h.wait(lambda x: sorted(options(x, "route")) == [f"{first} 0x0 100", f"{second} 0x0 0"], "changed trigger")
    r.reconfigure(config(conf % ("off", second), routes))
    h.wait(lambda x: options(x, "route") == [f"{first} 0x0 0"] or options(x, "route") == [f"{first} 0x0 0", f"{second} 0x0 0"], "no routes")
    lab.wait(lambda: not h.route(first) and not h.route(second), 5, "loss of routes")
    lab.wait(h.route, 5, "default route")
    r.reconfigure(BASE % "1.1.1.1" + "protocol radv ra1 { interface \"none\"; }")
    lab.wait(lambda: not h.route(), 5, "end of the default route")


test_withdrawn_routes.new_only = True


def test_prefixes(lab, a, b):
    """Changes of addresses of the interface."""
    conf = """interface "to-h*" { max ra interval 4; min delay 1; prefix linger time 6; };
        prefix 2001:db8:2::/64 { onlink off; };"""
    one, two = "2001:db8:1::/64 0xc0 86400 14400", "2001:db8:2::/64 0x40 86400 14400"
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        h = Host(lab, r, f"h{i}")
        r.start(impl, config(conf))
        h.wait(lambda x: options(x, "prefix") == [one], "prefix")
        r.ip("addr", "add", "2001:db8:2::1/64", "dev", h.iface)
        h.wait(lambda x: sorted(options(x, "prefix")) == [one, two], "both prefixes")
        r.ip("addr", "del", "2001:db8:1::1/64", "dev", h.iface)
        h.wait(lambda x: sorted(options(x, "prefix")) == ["2001:db8:1::/64 0xc0 0 0", two], "withdrawn prefix")
        h.wait_new(lambda x: options(x, "prefix") == [two], "the remaining prefix")
        r.ip("link", "set", h.iface, "down")
        lab.wait(lambda: h.iface not in r.show("show radv interfaces"), 10, "loss of the interface")
        r.ip("link", "set", h.iface, "up")
        r.ip("addr", "add", "fe80::1/64", "dev", h.iface)
        r.ip("addr", "add", "2001:db8:1::1/64", "dev", h.iface)
        h.wait_new(lambda x: options(x, "prefix") == [one], "advertisement after a restart")


def test_solicitations(lab, a, b):
    """Answers to hosts which do not want to wait."""
    conf = """interface "to-h*" { min ra interval 1200; max ra interval 1600; min delay 1; solicited ra unicast %s; };"""
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        h = Host(lab, r, f"h{i}")
        r.start(impl, config(conf % "no"))
        first = h.wait(lambda x: x["options"], "advertisement")
        start = len(h.received())
        h.send("rs fe80::2")
        ra = h.wait(lambda x: x["options"], "answer", 10, start)
        # The next regular one would come after 16 seconds.
        check(ra["to"] == "ff02::1" and 0.9 < ra["time"] - first["time"] < 12, f"{first} {ra}")
        r.reconfigure(config(conf % "yes"))
        h.wait(lambda x: x["options"], "advertisement after a change", 10, start + 1)
        start = len(h.received())
        h.send("rs fe80::2")
        ra = h.wait(lambda x: x["to"] == "fe80::2", "unicast answer", 10, start)
        check(ra["options"] == first["options"], f"answer {ra}")


def test_discovery(lab, a, b):
    """Routers know each other. Their routes disappear when they end."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2)
    conf = "neighbors { table nbrs; }; interface \"to-*\" { router discovery %s; max ra interval 4; min delay 1; default lifetime %s; };"
    link_local(n1, "to-n2", "fe80::1")
    link_local(n2, "to-n1", "fe80::2")
    lifetime = {n1: 6, n2: 1200}
    for n, impl in ((n1, a), (n2, b)):
        n.start(impl, config(conf % ("yes", lifetime[n]), "neighbor table nbrs;"))

    def routers(n):
        return {r.split("%")[0].split()[0] for r in n.routes("table nbrs")}

    lab.wait(lambda: routers(n1) == {"fe80::2"}, 15, "router 2")
    lab.wait(lambda: routers(n2) == {"fe80::1"}, 15, "router 1")
    # A graceful end is announced.
    n2.cli("disable ra1")
    lab.wait(lambda: not routers(n1), 5, "end of the router 2")
    n2.cli("enable ra1")
    lab.wait(lambda: routers(n1) == {"fe80::2"}, 15, "router 2 again")
    # Crash of the router.
    n1.proc.kill()
    n1.proc = None
    lab.wait(lambda: not routers(n2), 15, "expiration of the router 1")


def test_discovery_changes(lab, a, b):
    """Discovered routers are lost with the interface or its link."""
    r = lab.node("r")
    h = Host(lab, r)
    conf = config("neighbors { table nbrs; }; interface \"to-*\" { router discovery %s; };", "neighbor table nbrs;")
    r.start(a, conf % "yes")

    def found():
        return any(n.startswith("fe80::2") for n in r.routes("table nbrs"))

    def advertise():
        lab.wait(lambda: h.send("ra 1000 fe80::2") or found(), 15, "discovered router")

    lab.wait_up(r, "ra1")
    advertise()
    check("RAdv.lifetime: 1000" in r.show("show route table nbrs all"), "lifetime of the router")
    h.node.ip("link", "set", "eth0", "down")
    lab.wait(lambda: not found(), 5, "loss after a failure of the link")
    h.node.ip("link", "set", "eth0", "up")
    h.node.ip("addr", "replace", "fe80::2/64", "dev", "eth0")
    advertise()
    r.reconfigure(conf % "no")
    lab.wait(lambda: not found(), 5, "loss after discovery was turned off")


test_discovery_changes.new_only = True


def test_many_routes(lab, a, b):
    """More routes than one packet may hold."""
    r = lab.node("r")
    h = Host(lab, r)
    # More DNS servers and routes than one option or packet can hold.
    # Let routes survive a complete rotation of independent advertisements.
    nets = {f"2001:db8:{i:x}::/48" for i in range(0x100, 0x180)}
    servers = [f"2001:db8::{i:x}" for i in range(1, 92)]
    dns = "".join(f"ns {s}; " for s in servers)
    conf = f"""propagate routes; ipv6 {{ export all; }};
        interface "to-h*" {{ max ra interval 4; route lifetime 60; }};
        rdnss {{ lifetime 60; {dns} }};"""
    r.start(a, config(conf, static(*sorted(nets))))

    def installed():
        routes = h.node.ip("-6", "route", "show", "proto", "ra").splitlines()
        return h.route() and nets <= {line.split()[0] for line in routes}

    lab.wait(installed, 20, "all routes")
    start = len(h.received())
    r.stop()
    h.wait(lambda ra: ra["lifetime"] == 0, "final advertisement", start=start)
    packets = h.received()
    check(all(p["size"] <= 1460 for p in packets), "oversize advertisement")
    check({s for p in packets for o in options(p, "rdnss") for s in o.split()[1:]} == set(servers), "DNS servers")
    final = [p for p in packets if p["lifetime"] == 0]
    check(1 <= len(final) <= 3, "number of final advertisements")
    check(all(p["lifetime"] == 12 for p in packets[:-len(final)]), "lifetime during the rotation")
    check(all(o.endswith(" 0") for p in final for o in options(p, "route")), "route in final advertisement")
    lab.wait(lambda: not h.route(), 5, "removal of the default route")


test_many_routes.new_only = True


def test_bgp_unnumbered(lab, a, b):
    """BGP sessions with discovered routers."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2)
    conf = """neighbor table peers;
        protocol static s { ipv4; route 10.%d.0.0/16 blackhole; }
        protocol kernel { ipv4 { export all; }; }
        protocol radv ra1 { neighbors { table peers; };
          interface "to-*" { router discovery yes; max ra interval 4; min delay 1; }; }
        protocol bgp dyn {
          neighbors { table peers; import none; export all; };
          local as %d; neighbor range fe80::/10 external; dynamic name "peer"; dynamic name digits 1; connect delay time 1;
          ipv4 { import all; export where source = RTS_STATIC; extended next hop yes; };
        }"""
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, BASE % f"{i}.{i}.{i}.{i}" + conf % (i, 65000 + i))
    for n, net in ((n1, "10.2.0.0/16"), (n2, "10.1.0.0/16")):
        lab.wait_up(n, "peer1", "Established")
        lab.wait(lambda: "via inet6 fe80:" in n.kernel_routes(net), 15, "route with a next hop of IPv6")
    n2.cli("disable ra1")
    lab.wait(lambda: not n1.routes("table peers"), 10, "loss of the router")


def test_vrf(lab, a, b):
    """A router for one VRF."""
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        r.ip("link", "add", "red", "type", "vrf", "table", "100")
        r.ip("link", "set", "red", "up")
        inside, outside = Host(lab, r, f"in{i}"), Host(lab, r, f"out{i}")
        r.ip("link", "set", inside.iface, "master", "red")
        link_local(r, inside.iface, "fe80::1")
        r.ip("addr", "replace", "2001:db8:1::1/64", "dev", inside.iface)
        r.start(impl, config('vrf "red"; interface "*" { max ra interval 4; min delay 1; solicited ra unicast; };'))
        inside.wait(lambda x: options(x, "prefix"), "advertisement")
        inside.send("rs fe80::2")
        inside.wait(lambda x: x["to"] == "fe80::2", "answer")
        check(not outside.received(), "advertisement outside of the VRF")


def test_show(lab, a, b):
    """Replies to commands have the same form."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("2001:db8:1::1/64", "2001:db8:1::2/64"))
    conf = config("""neighbors { table nbrs; }; trigger ::/0;
        interface "to-*" { router discovery; max ra interval 4; min delay 1; };""", "neighbor table nbrs;")
    n1.start(a, conf)
    n2.start(b, conf.replace("1.1.1.1", "2.2.2.2"))
    for n in (n1, n2):
        lab.wait(lambda: "---" not in n.show("show radv interfaces") and "to-n" in n.show("show radv interfaces"), 10, "advertisement")

    def shape(n, cmd):
        return [(c, re.sub(r"\d", "9", re.sub(r"to-n\d", "to-n", re.sub(r" +", " ", t)))) for c, t in n.cli(cmd)]

    for cmd in ("show radv interfaces", "show radv interfaces ra1", 'show radv interfaces ra1 "to-*"', 'show radv interfaces "x*"',
                "show radv interfaces nbrs", "show protocols all ra1"):
        r1, r2 = shape(n1, cmd), shape(n2, cmd)
        check(r1 == r2, f"{cmd}:\n{r1}\n{r2}")
    for n in (n1, n2):
        n.cli("disable ra1")
        lab.wait(lambda: n.proto_state("ra1")[0] == "down", 5, "end of the protocol")
    r1, r2 = (n.cli("show radv interfaces") for n in (n1, n2))
    check(r1 == r2, f"protocol which is down: {r1} {r2}")
