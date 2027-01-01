"""LDP, RSVP-TE, segment routing and `gateway indirect` in the same routers, with two VPNs which have the same addresses."""

import time

from netlab import check
from traffic import Stream, label_routes, refused, send

from cases.ldp import COUNT, VPN, Network, accepting, add_site
from cases.rsvp import tunnel
from cases.sr import LDP, config

GR = "graceful restart;"
MORE = """protocol indirect x {{ mpls {{ table mtab; }}; }}
protocol rsvp r {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface "to-*" {{ refresh 2; hello 1; }}; {tunnels} }}
"""


def vpns(i, j):
    """Two VPNs with one session of BGP"""
    red = VPN.format(i=i, j=j).replace("igp table lsp4;", "igp table lsp4; gateway indirect;")
    red = red.replace("kernel table 100;", f"kernel table 100; {GR}").replace("connect delay", f"{GR} connect delay")
    red = red.replace("rd 65000:", "rd 65001:")
    start, end = red.index("protocol direct"), red.index("protocol bgp")
    blue = red[start:end].replace("red", "blue").replace('"site"', '"blue-site"').replace("table 100", "table 200")
    blue = blue.replace("rd 65001:", "rd 65002:").replace("(rt, 65000, 1)", "(rt, 65000, 2)")
    return red + "ipv4 table blue4;\n" + blue


def everything(i, last, name="klabels"):
    far = {1: last, last: 1}.get(i)
    tunnels = tunnel("far", far) if far else ""
    text = config(i, restart=GR, more=LDP + MORE.format(tunnels=tunnels) + (vpns(i, far) if far else ""))
    return text.replace("protocol kernel klabels", f"protocol kernel {name}").replace("preference 165;", "")


def test_changes(lab):
    """Two VPNs between r1 and r4 over a tunnel of RSVP, with paths of LDP and of segment routing behind it. Protocols of the
    router in the middle, and then the daemons, end and come back. Nothing gets to the other VPN, and everything is there again
    after each step."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    r1, r2, r3, r4 = net.routers.values()
    for i, n in ((1, r1), (4, r4)):
        add_site(n, i)
        add_site(n, i, "blue", "blue-site", 200)
    net.start({i: everything(i, 4) for i in net.routers})
    best = lambda n, to: n.show(f"show route table lsp4 for 192.0.2.{to}").count("[r ") == 1
    lab.wait(lambda: net.has_paths() and best(r1, 4) and best(r4, 1), 40, "paths")
    usual = lambda: all(" dev lo" in n.ip("route", "show", "table", str(t), to) + n.ip("nexthop") and "nhid" in n.ip("route", "show", "table", str(t), to) for n, to in ((r1, "10.4.0.0/24"), (r4, "10.1.0.0/24")) for t in (100, 200))
    lab.wait(usual, 40, "routes of the VPNs")
    time.sleep(8)
    flows = [(a, b, s, t, vrf) for a, b, s, t in ((r1, r4, "10.1.0.1", "10.4.0.1"), (r4, r1, "10.4.0.1", "10.1.0.1")) for vrf in ("red", "blue")]
    entries = {n: len(label_routes(n)) for n in net.routers.values()}
    settings = {n: accepting(n) for n in net.routers.values()}
    results = []

    def step(what, act, n=r2, patience=30):
        stream = Stream(*flows)
        time.sleep(0.5)
        act(n)
        lab.wait(lambda: net.has_paths() and best(r1, 4) and best(r4, 1) and usual(), patience, f"paths after: {what}")
        time.sleep(3)
        sent, lost = stream.end()
        results.append(f"{what}: {lost} of {sent} lost, {stream.astray} astray")
        print(results[-1], flush=True)
        check(stream.astray == 0, results[-1])
        came = [len(send(*f[:4], COUNT, vrf=f[4])) for f in flows]
        check(came == [COUNT] * 4, f"after {what}: {came} packets came")
        check(accepting(n) == settings[n], f"{what}: settings of {n.name} are {accepting(n)} instead of {settings[n]}")

    def restart(how):
        def act(n):
            i = next(i for i, x in net.routers.items() if x is n)
            n.cli("graceful restart") if how == "graceful" else n.proc.kill()
            n.proc.wait(10)
            n.stop()
            n.start("new", everything(i, 4), "-R")
            lab.wait(lambda: "Graceful restart done" in n.log().rsplit("Graceful restart started", 1)[-1], 60, f"the recovery of {n.name}")
        return act

    for name in ("klabels", "x", "s", "l", "r"):
        for n in (r2, r1):
            step(f"restart {name} on {n.name}", lambda n: n.cli(f"restart {name}"), n)
    step("another name of protocol kernel", lambda n: n.reconfigure(everything(2, 4, "another")))
    step("the old name", lambda n: n.reconfigure(everything(2, 4)))
    step("another name on r1", lambda n: n.reconfigure(everything(1, 4, "another")), r1)
    step("the old name on r1", lambda n: n.reconfigure(everything(1, 4)), r1)
    step("graceful restart of r2", restart("graceful"), r2, 60)
    step("graceful restart of r1", restart("graceful"), r1, 60)
    step("crash of r2", restart("crash"), r2, 60)
    lab.wait(lambda: all(len(label_routes(n)) <= entries[n] + 2 for n in net.routers.values()), 90, "the end of old labels")
    for n in net.routers.values():
        check(not refused(n), f"{n.name}: {refused(n)}")
    return "; ".join(results)



def upgrade(lab, text, number, how="graceful"):
    """The daemon of a router between two VPNs, or at one end, ends by `graceful restart` or is killed, and starts with -R.
    Returns what was lost in each direction."""
    net = Network(lab, 4, [(1, 2), (2, 3), (3, 4)])
    r1, r4, n = net.routers[1], net.routers[4], net.routers[number]
    for i, end in ((1, r1), (4, r4)):
        add_site(end, i)
        add_site(end, i, "blue", "blue-site", 200)
    net.start({i: text(i) for i in net.routers})
    routed = lambda a, to, table: "encap mpls" in a.ip("route", "show", "table", table, to)
    usual = lambda: all(routed(a, to, t) for a, to in ((r1, "10.4.0.0/24"), (r4, "10.1.0.0/24")) for t in ("100", "200"))
    lab.wait(usual, 60, "routes of the VPNs")
    # OSPF helps nobody to restart who has not acknowledged the last changes yet (RFC 3623 3.1).
    time.sleep(8)
    ends = (r1, r4, "10.1.0.1", "10.4.0.1"), (r4, r1, "10.4.0.1", "10.1.0.1")
    stream = Stream(*[(*e, vrf) for e in ends for vrf in ("red", "blue")])
    time.sleep(0.5)
    began = time.monotonic()
    n.cli("graceful restart") if how == "graceful" else n.proc.kill()
    n.proc.wait(10)
    n.stop()
    n.start("new", text(number), "-R")
    lab.wait(lambda: "Graceful restart done" in n.log().rsplit("Graceful restart started", 1)[-1], 60, "the recovery")
    lab.wait(usual, 60, "routes of the VPNs after the restart")
    time.sleep(3)
    each = (time.monotonic() - began) / stream.sent
    lost = stream.finish()
    check(stream.astray == 0, f"{stream.astray} packets came to the other VPN")
    seconds = [round(len(x) * each, 1) for x in lost]
    return {"from r1": max(seconds[:2]), "from r4": max(seconds[2:])}


def segments_and_ldp(preference):
    def text(i):
        return config(i, restart=GR, more=LDP + (vpns(i, 5 - i) if i in (1, 4) else "")).replace("preference 165;", preference)

    return text


def test_upgrade_beside_ldp(lab):
    """Paths of segment routing survive the restart of a daemon in the middle. That is so beside LDP only when they are the
    better ones, as docs/MPLS.md should say."""
    lost = upgrade(lab, segments_and_ldp("preference 165;"), 2)
    check(lost == {"from r1": 0, "from r4": 0}, f"seconds without packets: {lost}")
    return "no packet is lost with paths of segment routing"


def test_upgrade_below_ldp(lab):
    """The same with the usual preference: the router behind the next one still has its path of LDP, which leads nowhere."""
    return f"seconds without packets: {upgrade(lab, segments_and_ldp(''), 2)}"


def test_upgrade_with_ldp_at_the_edge(lab):
    """The daemon of a router with customers is upgraded, with LDP alone. Its own packets go on by routes in the kernel until there are
    new paths, and others have none to it for some seconds."""
    lost = upgrade(lab, lambda i: config(i, restart=GR, has_sr=False, more=LDP + (vpns(i, 5 - i) if i in (1, 4) else "")), 1)
    check(lost["from r1"] == 0, f"seconds without packets: {lost}")
    return f"seconds without packets: {lost}"


def tunnels_only(i):
    far = {1: 4, 4: 1}.get(i)
    text = config(i, restart=GR, has_sr=False, more=MORE.format(tunnels=tunnel("far", far) if far else "") + (vpns(i, far) if far else ""))
    return text


def test_end_of_a_tunnel_graceful(lab):
    """The daemon where a tunnel begins is upgraded. Its kernel keeps the routes of the VPNs over the tunnel, so others must not hear
    that it ends. They notice the new daemon."""
    lost = upgrade(lab, tunnels_only, 1)
    check(max(lost.values()) < 4, f"seconds without packets: {lost}")
    return f"seconds without packets: {lost}"


def test_end_of_a_tunnel_crash(lab):
    """The same after a crash, for comparison"""
    return f"seconds without packets: {upgrade(lab, tunnels_only, 1, 'crash')}"
