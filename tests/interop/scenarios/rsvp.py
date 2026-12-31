"""RSVP-TE of this implementation against neighbors made by hand, which break rules on request, and between two daemons
where BFD is needed. The original has no RSVP."""

import math
import random
import signal
import struct
import time

from netlab import check

from . import _rsvp_speaker as rsvp

INGRESS, OURS, EGRESS = "192.0.2.1", "192.0.2.5", "192.0.2.9"
CONFIG = """
router id 192.0.2.5;
ipv4 table lsp4;
mpls domain labels;
mpls table mtab;
protocol device {{ }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol static {{ ipv4; route 192.0.2.1/32 via 10.0.1.1; route 192.0.2.9/32 via 10.0.2.2; {routes} }}
protocol rsvp r {{
  ipv4 {{ table lsp4; }};
  mpls {{ table mtab; }};
  interface "to-*" {{ {iface} }};
  {options}
}}
{more}
"""


def config(routes="", iface="", options="", more=""):
    return CONFIG.format(routes=routes, iface=iface, options=options, more=more)


class Line:
    """Speaker - our daemon - speaker"""

    def __init__(self, lab, a, theirs=None, **ours):
        i, r, e = (lab.node(n) for n in ("i", "r", "e"))
        lab.link(i, r, ("10.0.1.1/24", "10.0.1.2/24"))
        lab.link(r, e, ("10.0.2.1/24", "10.0.2.2/24"))
        for n, address in ((i, INGRESS), (r, OURS), (e, EGRESS)):
            n.ip("addr", "add", f"{address}/32", "dev", "lo")
        for n, iface in ((i, "to-r"), (e, "to-r"), (r, "to-i"), (r, "to-e")):
            lab.wait(lambda n=n, iface=iface: "state UP" in n.ip("link", "show", "dev", iface), 10, "the link")
        r.start(a, config(**ours))
        lab.wait_up(r, "r")
        self.lab, self.router = lab, r
        self.ingress = rsvp.Speaker(INGRESS, i, {"to-r": "10.0.1.1"}, **(theirs or {}))
        self.egress = rsvp.Speaker(EGRESS, e, {"to-r": "10.0.2.2"}, **(theirs or {}))

    def path(self, tunnel=1, endpoint=EGRESS, **options):
        return self.ingress.path(endpoint, "to-r", "10.0.1.2", tunnel=tunnel, **options)

    def sessions(self):
        """The LSPs of the daemon: the first line of each one, with the others."""
        found = {}
        for line in self.router.show("show rsvp sessions").splitlines()[1:]:
            if line.startswith("LSP "):
                lines = found[line] = []
            else:
                lines.append(line.strip())
        return found

    def end(self):
        """Nobody has done anything wrong."""
        for s in (self.ingress, self.egress):
            check(not s.problems, s.problems)
            s.stop()
        # Protocol bfd may send something on an interface which has just failed.
        log = self.router.log()
        check("<BUG>" not in log and "<ERR> r: " not in log, log[-2000:])


def test_transit(lab, a, b):
    """An LSP through the daemon: labels, the entry before the label, records, refreshes and tears."""
    line = Line(lab, a, {"refresh": 1}, iface="refresh 1 s;")
    r = line.router
    line.egress.labels = iter(range(500, 600))
    lsp = line.path(route=["10.0.1.2", "10.0.2.2"], record=True, name="a tunnel", flags=rsvp.SE_STYLE | rsvp.LABEL_RECORDING)
    line.ingress.wait(lambda: lsp.label is not None, "a label")
    entry = r.routes("table mtab")[str(lsp.label)]
    check(entry[1].strip() == "via 10.0.2.2 on to-e mpls 500", entry)
    check([x.address or x.label for x in lsp.route] == ["10.0.1.2", lsp.label, "10.0.2.2", 500], lsp.route)
    check(line.sessions() == {'LSP 1 of tunnel 1 from 192.0.2.1 to 192.0.2.9, "a tunnel"': [f"from 10.0.1.1 on to-i: label {lsp.label}", "to 10.0.2.2 on to-e: label 500"]}, line.sessions())
    # States live for 5.25 s without refreshes.
    time.sleep(7)
    check(lsp.label is not None and line.egress.reservations, "the LSP has ended")
    line.ingress.tear(lsp)
    line.egress.expect(rsvp.PATH_TEAR)
    lab.wait(lambda: not line.sessions() and not r.routes("table mtab"), 5, "the end")
    line.end()


def test_mistakes(lab, a, b):
    """Every mistake in the list gets its answer from the daemon as the last router and as one on the way."""
    line = Line(lab, a, {"refresh": 5})
    count = 0
    for endpoint in (OURS, EGRESS):
        for lsp, mistake in enumerate(rsvp.MISTAKES, 1):
            is_path = mistake.kind == rsvp.PATH
            # The protocol in an LSP matters at its end, and a label at its beginning.
            if endpoint == OURS and not is_path or endpoint == EGRESS and mistake.error == rsvp.UNSUPPORTED_L3PID:
                continue
            sender, to = (line.ingress, "10.0.1.2") if is_path else (line.egress, "10.0.2.1")
            with sender.lock:
                sender.edit = lambda kind, objects: mistake.change(objects, to) if kind == mistake.kind else objects
                sender.inbox.clear()
            x = line.path(endpoint=endpoint, lsp=lsp)
            if mistake.error:
                answer = sender.expect(rsvp.PATH_ERR if is_path else rsvp.RESV_ERR, mistake.name).message
                check(answer[rsvp.ERROR_SPEC] == (to, 0, *mistake.error), f"{mistake.name}: {answer[rsvp.ERROR_SPEC]}")
                # RFC 3209 4.3.6: the route from the unknown step on
                wanted = [(None, False, b"\x55\4\0\0"), (f"{to}/32", False, None)] if "unknown step" in mistake.name else None
                check(answer[rsvp.EXPLICIT_ROUTE] == wanted, f"{mistake.name}: {answer[rsvp.EXPLICIT_ROUTE]}")
            elif mistake.is_used:
                line.ingress.wait(lambda: x.label is not None, f"a label in spite of {mistake.name}")
            else:
                time.sleep(0.3)
                known = [name for name in line.sessions() if name.startswith(f"LSP {lsp} ")]
                check(is_path is not bool(known), f"{mistake.name}: {known}")
            check((x.label is not None) == mistake.is_used, f"{mistake.name}: label {x.label}")
            with sender.lock:
                sender.edit = lambda kind, objects: objects
            line.ingress.tear(x)
            lab.wait(lambda: not line.sessions(), 5, f"the end after {mistake.name}")
            count += 1
    check("Bad message from 192.0.2.1 on to-i: " in line.router.log(), "no message about a mistake")
    # Our own messages are in order.
    x = line.path(lsp=99)
    line.ingress.wait(lambda: x.label is not None, "a label")
    line.end()
    return f"{count} mistakes"


def test_unknown_objects(lab, a, b):
    """RFC 2205 3.10: unknown classes are refused, left out, or passed on by the first bits of their numbers, in both
    directions."""
    line = Line(lab, a)
    kinds = [(0xA0, 1), (0xE0, 1)]
    more = [rsvp.Object(k, rsvp.UNKNOWN) for k in kinds]
    x = line.path(more=more)
    m = line.egress.expect(rsvp.PATH).message
    check([bool(m.objects_of(k)) for k in kinds] == [False, True], [o.kind for o in m.objects])
    line.ingress.wait(lambda: x.label is not None, "a label")
    with line.egress.lock:
        line.egress.edit = lambda kind, objects: [*objects, *more] if kind == rsvp.RESV else objects
        line.ingress.inbox.clear()
    y = line.path(lsp=2)
    m = line.ingress.expect(rsvp.RESV, where=lambda m: any(o.value.lsp == 2 for o in m.objects_of(rsvp.FILTER_SPEC))).message
    check([bool(m.objects_of(k)) for k in kinds] == [False, True], [o.kind for o in m.objects])
    check(y.label is not None, "no label")
    line.end()


def test_tunnels(lab, a, b):
    """Our own tunnels, and LSPs of others which end here."""
    tunnels = """tunnel "nine" { to 192.0.2.9; path { 10.0.2.2; }; priority 6 4; switch delay 1; };
        tunnel "one" { to 192.0.2.1; };"""
    line = Line(lab, a, options=tunnels)
    r = line.router
    line.egress.labels = iter([700, 701])
    lab.wait(lambda: {"192.0.2.9/32", "192.0.2.1/32"} <= set(r.routes("table lsp4")), 10, "paths")
    m = line.egress.reservations[next(iter(line.egress.reservations))].message
    check(m[rsvp.EXPLICIT_ROUTE] == [("10.0.2.2/32", False, None)], m[rsvp.EXPLICIT_ROUTE])
    check(m[rsvp.SESSION_ATTRIBUTE][:2] == (6, 4) and m[rsvp.SESSION_ATTRIBUTE].name == "nine", m[rsvp.SESSION_ATTRIBUTE])
    check(m.objects_of(rsvp.ADSPEC), "no advertisement of the MTU")
    path = lambda: " ".join(line.strip() for line in r.routes("table lsp4").get("192.0.2.9/32", [])[1:])
    lab.wait(lambda: path() == "via 10.0.2.2 on to-e mpls 700", 5, "the first label")
    # The egress withdraws its label, and gives another one to the next LSP.
    for x in list(line.egress.reservations.values()):
        line.egress.release(x)
    lab.wait(lambda: path() == "via 10.0.2.2 on to-e mpls 701", 10, "the next label")
    # An LSP which ends here
    x = line.path(endpoint=OURS, flags=rsvp.SE_STYLE)
    line.ingress.wait(lambda: x.label == rsvp.IMPLICIT_NULL, "implicit null")
    check(x.style == rsvp.SE, f"style {x.style}")
    r.reconfigure(config(options="explicit null;"))
    # Other labels at the end need a restart of the protocol.
    lab.wait(lambda: "Restarting protocol r" in r.log() and "to-i" in r.show("show rsvp interfaces"), 10, "the restart")
    y = line.path(endpoint="10.0.2.1", tunnel=2)
    line.ingress.wait(lambda: y.label == 0, "explicit null at another address of the router")
    check(y.style == rsvp.FF, f"style {y.style}")
    line.egress.wait(lambda: not line.egress.reservations, "the tear of our tunnel")
    line.end()


def test_silent_neighbors(lab, a, b):
    """States which nobody refreshes end after some time, and others hear it. Lost messages are repeated."""
    line = Line(lab, a, {"refresh": 1}, iface="refresh 1 s; hello off;")
    x = line.path()
    line.ingress.wait(lambda: x.label is not None, "a label")
    with line.egress.lock:
        line.egress.refreshes = False
    # (3 + 0.5) * 1.5 * 1 s, with our delay
    began = time.monotonic()
    line.ingress.expect(rsvp.RESV_TEAR, timeout=10)
    took = time.monotonic() - began
    check(4 < took < 7 and x.label is None, f"the end after {took:.1f} s")
    with line.egress.lock:
        line.egress.refreshes = True
    line.path(lsp=2)
    with line.ingress.lock:
        line.ingress.refreshes = False
    line.egress.expect(rsvp.PATH_TEAR, timeout=10)
    lab.wait(lambda: not line.sessions(), 10, "the end of all states")
    # The first two messages about a new LSP get lost.
    lost = []
    with line.egress.lock:
        line.egress.edit = lambda kind, objects: objects if kind != rsvp.RESV or len(lost) > 1 else lost.append(kind)
        line.ingress.refreshes = line.egress.refreshes = True
    began = time.monotonic()
    x = line.path(lsp=3)
    line.ingress.wait(lambda: x.label is not None, "a label")
    check(time.monotonic() - began < 5, "a lost message was not repeated soon")
    line.end()
    return f"{took:.1f} s"


def test_pause(lab, a, b):
    """The daemon stands still for longer than a state lives and than neighbors may be silent. That was its own delay: the
    messages of its neighbors have waited, and it has asked nobody meanwhile."""
    line = Line(lab, a, {"refresh": 1, "expires": False}, iface="refresh 1 s; hello 1 s;")
    r, x = line.router, line.path()
    line.ingress.wait(lambda: x.label is not None, "a label")
    lab.wait(lambda: r.show("show rsvp neighbors").count(" yes") == 2, 10, "answers to Hellos")
    before = x.label, line.sessions()
    r.proc.send_signal(signal.SIGSTOP)
    time.sleep(8)
    r.proc.send_signal(signal.SIGCONT)
    time.sleep(3)
    check((x.label, line.sessions()) == before, f"{x.label} {line.sessions()} instead of {before}")
    check("is lost" not in r.log(), r.log()[-1000:])
    for s in (line.ingress, line.egress):
        s.problems = [p for p in s.problems if " between messages with the period " not in p]
    line.end()


def test_settings_of_linux(lab, a, b):
    """Linux drops messages for others silently, so commands and the log say what has to be changed."""
    line = Line(lab, a)
    r = line.router
    obstacles = {
        "ip_forward": (0, 1, "Kernel does not forward packets", "sysctl -w net.ipv4.ip_forward=1"),
        "conf/to-i/rp_filter": (1, 0, "Kernel drops packets whose way back is another one", "sysctl -w net.ipv4.conf.to-i.rp_filter=2"),
    }
    # The way back to the ingress is another one.
    r.ip("route", "add", "blackhole", "198.51.100.1/32")
    for i, (setting, (bad, good, why, command)) in enumerate(obstacles.items()):
        r.run("sh", "-c", f"echo {bad} > /proc/sys/net/ipv4/{setting}")
        r.cli("restart r")
        lab.wait(lambda: f"r: {why}, so LSPs of others may not get through this router, run: {command}" in r.log(), 10, "the message")
        check(f"{why}, run: {command}" in r.show("show rsvp interfaces"), r.show("show rsvp interfaces"))
        # Both interfaces need it, and other changes do not repeat it.
        r.ip("link", "add", f"other{i}", "type", "dummy")
        r.cli("configure")
        check(r.log().count(command) == 1, r.log())
        if setting == "ip_forward":
            x = line.path(lsp=i + 1)
            time.sleep(1.5)
            check(x.label is None and not line.sessions(), "Linux does not need this setting")
            line.ingress.tear(x)
        r.run("sh", "-c", f"echo {good} > /proc/sys/net/ipv4/{setting}")
        check("run: " not in r.show("show rsvp interfaces"), r.show("show rsvp interfaces"))
        x = line.path(lsp=i + 10)
        line.ingress.wait(lambda: x.label is not None, "a label")
    line.end()


def test_interfaces(lab, a, b):
    """Interfaces fail, get other addresses, disappear, and are in a VRF."""
    line = Line(lab, a, {"refresh": 1}, iface="refresh 1 s; hello 1 s;")
    r, up = line.router, lambda x: x.label is not None
    x = line.path(route=["10.0.1.2", "loose 192.0.2.9"])
    line.ingress.wait(lambda: up(x), "a label")
    # The ingress hears about a failure at once.
    began = time.monotonic()
    r.ip("link", "set", "to-e", "down")
    error = line.ingress.expect(rsvp.PATH_ERR, timeout=5).message[rsvp.ERROR_SPEC]
    check((error.code, error.value) == rsvp.NO_ROUTE and time.monotonic() - began < 1, error)
    line.ingress.wait(lambda: not up(x), "the end of the label")
    r.ip("link", "set", "to-e", "up")
    line.ingress.wait(lambda: up(x), "a label again", 15)
    # Another address of ours on the link to the ingress
    r.ip("addr", "add", "10.0.1.7/24", "dev", "to-i")
    r.ip("addr", "del", "10.0.1.2/24", "dev", "to-i")
    line.ingress.tear(x)
    x = line.ingress.path(EGRESS, "to-r", "10.0.1.7", lsp=2, route=["10.0.1.7"])
    line.ingress.wait(lambda: up(x), "a label from the new address", 15)
    check("10.0.1.7" in r.show("show rsvp interfaces"), r.show("show rsvp interfaces"))
    # In a VRF, it does not belong to the network of the provider.
    r.ip("link", "add", "red", "type", "vrf", "table", "100")
    r.ip("link", "set", "red", "up")
    r.ip("link", "set", "to-i", "master", "red")
    lab.wait(lambda: "to-i" not in r.show("show rsvp interfaces") and not line.sessions(), 10, "the end of the interface")
    r.ip("link", "set", "to-i", "nomaster")
    lab.wait(lambda: len(line.sessions()) == 1, 15, "the LSP again")
    line.ingress.wait(lambda: up(x), "a label again", 15)
    r.ip("link", "del", "to-e")
    lab.wait(lambda: "to-e" not in r.show("show rsvp interfaces"), 5, "the end of the interface")
    line.ingress.wait(lambda: not up(x), "the end of the label")
    log = r.log()
    check("<BUG>" not in log and "<ERR>" not in log, log[-2000:])
    line.ingress.stop()


def test_other_interfaces(lab, a, b):
    """Messages of customers for RSVP routers behind us go through, when their interface is none of RSVP."""
    line = Line(lab, a)
    r = line.router
    r.reconfigure(config().replace('"to-*"', '"to-e"'))
    lab.wait(lambda: "to-i" not in r.show("show rsvp interfaces"), 5, "the end of the interface")
    line.path()
    came = line.egress.expect(rsvp.PATH)
    check(came.ttl == 254 and came.has_alert and came.message[rsvp.HOP].address == "10.0.1.1", came)
    check(not line.sessions(), line.sessions())


def test_restarts(lab, a, b):
    """The daemon loses its power and starts again before a state expires. Hellos tell the neighbors, and LSPs get other
    labels."""
    text = config(iface="refresh 60 s; hello 1 s;")
    line = Line(lab, a, {"refresh": 60}, iface="refresh 60 s; hello 1 s;")
    r = line.router
    x = line.path()
    line.ingress.wait(lambda: x.label is not None, "a label")
    line.ingress.wait(lambda: "10.0.1.2" in line.ingress.neighbors, "a Hello")
    before = line.ingress.neighbors["10.0.1.2"].source
    r.stop(9)
    r.start(a, text)
    # Its next refresh would come in a minute.
    lab.wait(lambda: line.ingress.send_path(x) or line.sessions(), 10, "the LSP")
    line.ingress.wait(lambda: line.ingress.neighbors["10.0.1.2"].source != before, "another number in Hellos", 15)
    # The egress made by hand does not know what a new number means.
    for reservation in line.egress.reservations.values():
        line.egress.send_resv(reservation)
    lab.wait(lambda: str(x.label) in r.routes("table mtab"), 5, "the label")
    # The neighbor begins a new life.
    with line.ingress.lock:
        line.ingress.instance += 1
    line.ingress.say_hello("to-r", "10.0.1.2")
    lab.wait(lambda: not line.sessions() and "Neighbor 10.0.1.1 on to-i is lost" in r.log(), 5, "the end of what the neighbor has forgotten")
    line.egress.expect(rsvp.PATH_TEAR)
    # Until the protocol runs again, Linux forwards Path as any other packet.
    line.egress.problems = [p for p in line.egress.problems if "Send_TTL 255 in a packet with the TTL 254" not in p]
    line.end()


def test_bfd(lab, a, b):
    """BFD finds a failure long before Hellos and refreshes do. It watches routers with common LSPs only."""
    r, s = lab.node("r"), lab.node("s")
    lab.link(r, s, ("10.0.2.1/24", "10.0.2.2/24"))
    bfd = 'protocol bfd { interface "to-*" { interval 50 ms; multiplier 3; }; }'
    text = {
        r: config(iface="bfd;", options='tunnel "t" { to 192.0.2.9; };', more=bfd),
        s: config(iface="bfd;", more=bfd).replace("192.0.2.5;", "192.0.2.9;", 1).replace("route 192.0.2.9/32 via 10.0.2.2;", "route 192.0.2.5/32 via 10.0.2.1;"),
    }
    for n, address in ((r, OURS), (s, EGRESS)):
        n.ip("addr", "add", f"{address}/32", "dev", "lo")
        n.start(a, text[n])
    lab.wait(lambda: r.show("show rsvp neighbors").rstrip().endswith("Up"), 20, "the BFD session")
    check("192.0.2.9/32" in r.routes("table lsp4"), "no path")
    time.sleep(1)
    s.proc.send_signal(signal.SIGSTOP)
    began = time.monotonic()
    lab.wait(lambda: "192.0.2.9/32" not in r.routes("table lsp4"), 5, "the end of the path")
    took = time.monotonic() - began
    check(took < 2 and "Neighbor 10.0.2.2 on to-s is lost" in r.log(), f"{took:.1f} s: {r.log()[-500:]}")
    # It gets no new LSPs until BFD says something else.
    time.sleep(3)
    check("No route to the destination (from 192.0.2.5: router 10.0.2.2 on to-s is down)" in r.show("show rsvp tunnels"), r.show("show rsvp tunnels"))
    s.proc.send_signal(signal.SIGCONT)
    lab.wait(lambda: "192.0.2.9/32" in r.routes("table lsp4"), 20, "the path again")
    # Without the option, there is no BFD session, and nothing happens to the path.
    without = text[r].replace("{ bfd; }", "{ }")
    r.reconfigure(without)
    lab.wait(lambda: "10.0.2.2" not in r.show("show bfd sessions"), 5, "the end of BFD")
    time.sleep(1)
    check("192.0.2.9/32" in r.routes("table lsp4") and r.log().count("is lost") == 1, "the path was lost together with BFD")
    # The neighbor comes back without BFD. It is not used until we do not ask for BFD any more.
    r.reconfigure(text[r])
    lab.wait(lambda: r.show("show rsvp neighbors").rstrip().endswith("Up"), 20, "the BFD session")
    s.stop(9)
    lab.wait(lambda: "192.0.2.9/32" not in r.routes("table lsp4"), 5, "the end of the path")
    s.start(a, text[s].replace("{ bfd; }", "{ }"))
    lab.wait_up(s, "r")
    time.sleep(3)
    check("192.0.2.9/32" not in r.routes("table lsp4"), "BFD does not matter")
    r.reconfigure(without)
    lab.wait(lambda: "192.0.2.9/32" in r.routes("table lsp4"), 5, "the path without BFD")
    for n in (r, s):
        check("<BUG>" not in n.log() and "<ERR>" not in n.log(), n.log()[-2000:])
    return f"noticed after {took:.1f} s"


def memory(node):
    """Resident memory in kB"""
    with open(f"/proc/{node.proc.pid}/status") as f:
        return next(int(line.split()[1]) for line in f if line.startswith("VmRSS"))


def test_hostile_neighbor(lab, a, b):
    """Floods from one link: new LSPs, other hops, damaged messages, and Hellos of routers which do not exist. Memory has
    a limit, the log too, and an LSP of others does not suffer."""
    ours = {"iface": "refresh 5 s; hello 1 s; bfd;", "options": "limit 2000;", "more": 'protocol bfd { interface "to-*"; }'}
    line = Line(lab, a, {"refresh": 5}, **ours)
    r, evil = line.router, lab.node("evil")
    lab.link(evil, r, ("10.0.3.1/16", "10.0.3.2/16"))
    lab.link(r, lab.node("late"), ("10.1.0.1/30", "10.1.0.2/30"))
    lab.wait(lambda: "to-evil" in r.show("show rsvp interfaces"), 10, "the interface")
    x = line.path()
    line.ingress.wait(lambda: x.label is not None, "a label")
    label, before = x.label, memory(r)
    stranger = rsvp.Speaker("10.0.3.1", evil, {"to-r": "10.0.3.1"}, refreshes=False, expires=False)
    rnd = random.Random(1)
    address = lambda: f"10.0.{rnd.randrange(4, 250)}.{rnd.randrange(1, 250)}"
    long_route = rsvp.explicit_route("10.0.3.2", *(address() for _ in range(150)))

    def flood(count):
        for i in range(count):
            sender = address()
            objects = [
                *(rsvp.session(EGRESS if i % 3 else OURS, rnd.randrange(65536), sender), rsvp.hop(address(), i), rsvp.time_values(1e6)),
                *([long_route] if i % 5 == 0 else []),
                *(rsvp.label_request(), rsvp.sender_template(sender, i % 65536), rsvp.traffic(rsvp.SENDER_TSPEC, rsvp.Traffic(1e9, 1e9, math.inf, 20, 1500))),
                rsvp.Object((0xE0, 1), rnd.randbytes(4 * rnd.randrange(200))),
            ]
            data = bytearray(rsvp.Message(rsvp.PATH, objects, 255).encode())
            if i % 7 == 0:
                data = data[: rnd.randrange(len(data))]
            stranger.send_raw(bytes(data), "to-r", EGRESS, sender, "10.0.3.2")
            hello = rsvp.Message(rsvp.HELLO, [rsvp.hello(rsvp.HELLO_REQUEST, rnd.randrange(1, 1 << 32), 0)], 1).encode()
            stranger.send_raw(hello, "to-r", "10.0.3.2", sender, ttl=1)
            if i % 50 == 49:
                # The socket of the daemon has space for some hundreds.
                time.sleep(0.01)

    grown = []
    for _ in range(3):
        flood(6000)
        lab.wait(lambda: r.show("show rsvp sessions"), 20, "an answer to a command")
        grown.append(memory(r) - before)
    count = int(r.show("show rsvp sessions").split()[1])
    check(1500 < count <= 2001, f"{count} LSPs")
    check(grown[0] < 40_000 and grown[2] < grown[0] * 1.3 + 2000, f"memory has grown by {grown} kB")
    watched = lambda iface: r.show("show bfd sessions").count(f" to-{iface} ")
    check(watched("evil") == 32, f"{watched('evil')} BFD sessions with strangers")
    # Neighbors on other links are still watched.
    r.reconfigure(config(**ours | {"options": 'limit 2000; tunnel "late" { to 192.0.2.77; };', "routes": "route 192.0.2.77/32 via 10.1.0.2;"}))
    lab.wait(lambda: watched("late") == 1, 10, "a BFD session on another link")
    lines = [text for text in r.log().splitlines() if " r: " in text]
    check(len(lines) < 200, f"{len(lines)} messages in the log")
    check(x.label == label, f"the label of an innocent LSP is {x.label} instead of {label}")
    # Everything goes away with the link.
    r.ip("link", "set", "to-evil", "down")
    lab.wait(lambda: len(line.sessions()) == 2 and not watched("evil"), 10, "the end of the strangers")
    y = line.path(lsp=2)
    line.ingress.wait(lambda: y.label is not None, "a label")
    stranger.stop()
    line.end()
    return f"{count} LSPs, {grown[2]} kB"


def in_parts(packet, mtu):
    """Fragments of an IP packet whose option router alert is in all of them (RFC 791 3.2)"""
    size = (packet[0] & 15) * 4
    head, data, step = packet[:size], packet[size:], (mtu - size) & ~7
    for at in range(0, len(data), step):
        place = at // 8 | (0x2000 if at + step < len(data) else 0)
        yield head[:4] + struct.pack("!HH", 77, place) + head[8:] + data[at : at + step]


def test_long_messages(lab, a, b):
    """A message which does not fit into a packet comes and goes in parts."""
    line = Line(lab, a)
    big = rsvp.Object((0xE0, 1), bytes(i % 251 for i in range(4000)))
    # The neighbor made by hand does not divide packets.
    whole = line.ingress.out.sendmsg
    line.ingress.out = type("Sender", (), {"sendmsg": lambda self, packets, *rest: [whole([p], *rest) for p in in_parts(packets[0], 1500)], "close": lambda self: None})()
    x = line.path(more=[big])
    m = line.egress.expect(rsvp.PATH).message
    check(m.objects_of(big.kind) == [big], "the object has changed on its way")
    line.ingress.wait(lambda: x.label is not None, "a label")
    line.ingress.tear(x)
    # A recorded route which has no space is left out, and the ingress hears that (RFC 3209 4.4.3).
    records = [f"10.9.{i // 250}.{i % 250 + 1}" for i in range(180)]
    x = line.path(lsp=2, more=[rsvp.record_route(*records)])
    m = line.egress.expect(rsvp.PATH).message
    check(not m.objects_of(rsvp.RECORD_ROUTE), "the route was sent")
    line.ingress.wait(lambda: x.errors and x.label is not None, "an error and a label")
    check((x.errors[0].code, x.errors[0].value) == (25, 1), x.errors)
    line.end()


for t in [v for k, v in list(globals().items()) if k.startswith("test_")]:
    t.new_only = True
