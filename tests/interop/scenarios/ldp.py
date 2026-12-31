"""LDP of this implementation against a neighbor made by hand, which breaks rules on request, and between
two daemons where BFD or more instances are needed. The original has no LDP."""

import os
import random
import socket
import struct
import time

from netlab import check

from . import _ldp_speaker as ldp
from ._raw import inside

OURS, THEIRS = "192.0.2.5", ("192.0.2.9", "192.0.2.1")
CONFIG = """
router id {own};
ipv4 table lsp4;
mpls domain labels;
mpls table mtab;
protocol device {{ }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol static {{ ipv4; route {other}/32 via {gateway}; {routes} }}
protocol ldp l {{
  ipv4 {{ table lsp4; {channel} }};
  mpls {{ table mtab; }};
  interface "to-*" {{ hello 1; hold 3; {iface} }};
  {options}
}}
{more}
"""


def config(other, own=OURS, gateway="10.0.0.2", routes="", channel="", iface="", options="", more=""):
    return CONFIG.format(own=own, other=other, gateway=gateway, routes=routes, channel=channel, iface=iface, options=options, more=more)


def nodes(lab, other, own=OURS):
    """Two connected nodes. The second one is that of the speaker."""
    n, s = lab.node("n"), lab.node("s")
    lab.link(n, s, ("10.0.0.1/24", "10.0.0.2/24"))
    n.ip("addr", "add", f"{own}/32", "dev", "lo")
    s.ip("addr", "add", f"{other}/32", "dev", "lo")
    s.ip("route", "add", f"{own}/32", "via", "10.0.0.1", "src", other)
    for x, i in ((n, "to-s"), (s, "to-n")):
        lab.wait(lambda x=x, i=i: "state UP" in x.ip("link", "show", "dev", i), 10, "the link")
    return n, s


def speaker(node, router, **options):
    return ldp.Speaker(router, node, ["to-n"], **{"addresses": ["10.0.0.2"], "hold": 3, "pause": 0.2, "retry": 0.2, **options})


def pair(lab, a, theirs=None, **ours):
    """Our daemon and a speaker with other options, which has the higher address and connects."""
    n, s = nodes(lab, THEIRS[0])
    n.start(a, config(THEIRS[0], **ours))
    return n, speaker(s, THEIRS[0], **(theirs or {}))


def path(n, network):
    """The route in the table of paths, without its time."""
    return " ".join(line.strip() for line in n.routes("table lsp4").get(network, [])[1:])


def end(n, sp):
    """Nobody has done anything wrong."""
    check(not sp.problems, sp.problems)
    check("<BUG>" not in n.log() and "<ERR>" not in n.log(), n.log()[-2000:])
    sp.stop()


def test_labels(lab, a, b):
    """Labels come, change and go, with addresses before and after them."""
    far = "route 198.51.100.1/32 via 10.0.0.2; route 198.51.100.2/32 via 10.0.0.2;"
    n, sp = pair(lab, a, {"sends_addresses": False}, routes=far)
    s = sp.session(OURS)
    s.send(ldp.mapping("198.51.100.1/32", 100), ldp.mapping("192.0.2.9/32", ldp.IMPLICIT_NULL))
    sp.wait(lambda: s.labels.get(f"{OURS}/32") == ldp.IMPLICIT_NULL and "198.51.100.2/32" in s.labels, "our labels")
    check(set(s.addresses) == {"10.0.0.1", OURS}, f"addresses {s.addresses}")
    # Without its addresses, nobody knows that the neighbor is the next hop.
    time.sleep(0.5)
    check(path(n, "198.51.100.1/32") == "", "a path to an unknown neighbor")
    s.send(ldp.address("10.0.0.2"))
    lab.wait(lambda: path(n, "198.51.100.1/32") == "via 10.0.0.2 on to-s mpls 100", 5, "the path")
    check(path(n, "192.0.2.9/32") == "via 10.0.0.2 on to-s", "the path without a label")
    own = s.labels["198.51.100.1/32"]
    lab.wait(lambda: n.routes("table mtab").get(str(own), ["", ""])[1].strip() == "via 10.0.0.2 on to-s mpls 100", 5, "the entry")
    # Another label
    s.send(ldp.mapping("198.51.100.1/32", 101))
    check(s.expect(ldp.RELEASE)[ldp.LABEL] == 100, "another label was released")
    lab.wait(lambda: path(n, "198.51.100.1/32").endswith("mpls 101"), 5, "the new label")
    # None: packets are dropped, as they could be meant for somebody behind the neighbor.
    s.send(ldp.withdraw("198.51.100.1/32", 101))
    s.expect(ldp.RELEASE)
    lab.wait(lambda: path(n, "198.51.100.1/32") == "" and str(own) not in n.routes("table mtab"), 5, "the end of the path")
    # The route goes: our label is withdrawn, and it is used again after its release only.
    sp.releases = False
    n.reconfigure(config(THEIRS[0]))
    m = s.expect(ldp.WITHDRAW, where=lambda m: m[ldp.FEC] == ["198.51.100.1/32"])
    check(m[ldp.LABEL] == own, f"label {m[ldp.LABEL]} is withdrawn instead of {own}")
    n.reconfigure(config(THEIRS[0], routes="route 198.51.100.3/32 via 10.0.0.2;"))
    sp.wait(lambda: "198.51.100.3/32" in s.labels, "a label for another network")
    check(f"{own} " in n.show("show mpls labels"), "our label was returned before the neighbor released it")
    s.send(ldp.release("198.51.100.1/32", own))
    lab.wait(lambda: f"{own} " not in n.show("show mpls labels"), 5, "the return of our label")
    n.stop()
    s.wait_closed(ldp.SHUTDOWN)
    end(n, sp)


def test_mistakes(lab, a, b):
    """Every mistake in the list gets its answer, and only fatal ones end the session, in both roles."""
    n, s1 = nodes(lab, THEIRS[0])
    n.start(a, config(THEIRS[0], routes=f"route {THEIRS[1]}/32 via 10.0.0.2;"))
    for i, router in enumerate(THEIRS):
        s1.ip("addr", "replace", f"{router}/32", "dev", "lo")
        s1.ip("route", "replace", f"{OURS}/32", "via", "10.0.0.1", "src", router)
        # A new configuration of the neighbor ends our pause after a refused session (RFC 5036 3.5.2.1).
        sp = speaker(s1, router, configuration=1)

        def session():
            sp.configuration += 1
            sp.next_hello = 0
            return sp.session(OURS, timeout=20)

        for mistake in ldp.MISTAKES:
            s = session()
            check(s.is_active == (i == 0), "the wrong side has connected")
            answer = ldp.check_mistake(s, mistake)
            if mistake.status == ldp.UNKNOWN_TLV:
                check(answer[ldp.RETURNED_TLVS] == [ldp.Tlv(0x0BAD, b"x")], f"returned TLVs {answer[ldp.RETURNED_TLVS]}")
            if not mistake.survives:
                sp.wait(lambda: s not in sp.operational(), "the end")
        session().close(ldp.SHUTDOWN, tells=True)
        for name, options, status in ldp.REFUSED:
            with sp.lock:
                before = {k: getattr(sp, k) for k in options}
                sp.__dict__.update(options)
                old = list(sp.sessions)
                sp.configuration += 1
                sp.next_hello = 0
            says = lambda x: any(m.kind == ldp.NOTIFICATION and m[ldp.STATUS].code == status for m in x.inbox)
            refused = lambda: any(x not in old and x.state == ldp.CLOSED and says(x) for x in sp.sessions)
            sp.wait(refused, f"a refusal of {name} with {status:#x}", 20)
            with sp.lock:
                sp.__dict__.update(before)
                for x in sp.sessions:
                    x.close(ldp.SHUTDOWN, tells=True)
        session()
        end(n, sp)
        lab.wait(lambda: router not in n.show("show ldp neighbors"), 10, "the end of the neighbor")


def test_transport(lab, a, b):
    """The neighbor is waited for, and it is not connected to before there is a route."""
    n, s = nodes(lab, THEIRS[1])
    n.start(a, config("198.51.100.1"))
    sp = speaker(s, THEIRS[1])
    lab.wait(lambda: f"no route to {THEIRS[1]}" in n.show("show ldp neighbors"), 10, "the reason why there is no session")
    time.sleep(2.5)
    check(not sp.sessions, "a connection without a route")
    check(n.log().count("no route to") == 1, "the same message again and again")
    n.reconfigure(config(THEIRS[1]))
    check(not sp.session(OURS, timeout=5).is_active, "the wrong side has connected")
    # Hellos are sent from the address of the interface, and all have the same transport address.
    s1 = sp.sessions[-1]
    n.ip("addr", "add", "10.0.0.7/24", "dev", "to-s")
    sp.wait(lambda: "10.0.0.7" in s1.addresses, "the new address")
    n.ip("addr", "del", "10.0.0.7/24", "dev", "to-s")
    sp.wait(lambda: "10.0.0.7" not in s1.addresses, "its end")
    # Without its own end, there is no protocol.
    n.ip("addr", "del", f"{OURS}/32", "dev", "lo")
    lab.wait(lambda: n.proto_state("l") == ("start", f"Waiting for address {OURS}"), 10, "the protocol to wait")
    s1.wait_closed()
    n.ip("addr", "add", f"{OURS}/32", "dev", "lo")
    sp.session(OURS, timeout=10)
    end(n, sp)


def test_password(lab, a, b):
    """TCP-MD5: the right one, a wrong one, another one, and one which is required."""
    neighbor = lambda text: f'neighbor {THEIRS[0]} {{ password "{text}"; }};'
    n, sp = pair(lab, a, {"password": "secret"}, options=neighbor("secret"))
    s = sp.session(OURS)
    n.reconfigure(config(THEIRS[0], options=neighbor("other")))
    s.wait_closed(ldp.SHUTDOWN)
    time.sleep(2)
    check(not sp.operational(), "a session with a wrong password")
    n.reconfigure(config(THEIRS[0], options=neighbor("secret")))
    sp.session(OURS)
    # A neighbor without one is ignored when it is required.
    n.reconfigure(config(THEIRS[0], options="password required;"))
    lab.wait(lambda: THEIRS[0] not in n.show("show ldp neighbors"), 10, "the end of the neighbor")
    n.reconfigure(config(THEIRS[0], options="password required; " + neighbor("secret")))
    sp.session(OURS)
    end(n, sp)


def test_connection_before_the_key(lab, a, b):
    """Somebody with the address of a neighbor connects before the first Hello, thus before its key is known."""
    n, s = nodes(lab, THEIRS[0])
    n.start(a, config(THEIRS[0], options=f'neighbor {THEIRS[0]} {{ password "secret"; }};'))
    with inside(s):
        c = socket.create_connection((OURS, ldp.PORT), 5, (THEIRS[0], 0))
    c.sendall(ldp.pdu(THEIRS[0], ldp.Message(ldp.INITIALIZATION, [ldp.Tlv(ldp.SESSION_PARAMETERS, struct.pack("!HHBBH4sH", 1, 180, 0, 0, 4096, ldp.packed(OURS), 0))], 1)))
    time.sleep(0.5)
    sp = speaker(s, THEIRS[0], password="secret")
    c.settimeout(5)
    while data := c.recv(4096):
        check(struct.pack("!H", ldp.INITIALIZATION) not in data, "the session of a stranger was accepted")
    sp.session(OURS)
    end(n, sp)


def test_ttl_security(lab, a, b):
    """RFC 6720: segments from farther away are ignored when both sides want that, and only then."""
    n, sp = pair(lab, a)
    ttl = lambda s, value: s.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, value)
    s = sp.session(OURS)
    ttl(s, 253)
    s.send(ldp.mapping("198.51.100.1/32", 100))
    time.sleep(1)
    check(f"from {THEIRS[0]}: label 100" not in n.show("show ldp bindings"), "a segment from another network was accepted")
    ttl(s, 255)
    lab.wait(lambda: f"from {THEIRS[0]}: label 100" in n.show("show ldp bindings"), 10, "the same segment with the right TTL")
    for ours, theirs in ((f"neighbor {THEIRS[0]} {{ ttl security off; }};", True), ("", False)):
        sp.gtsm = theirs
        with sp.lock:
            for x in sp.sessions:
                x.close(ldp.SHUTDOWN, tells=True)
        time.sleep(1.5)
        n.reconfigure(config(THEIRS[0], options=ours))
        time.sleep(1.5)
        s = sp.session(OURS)
        ttl(s, 64)
        s.send(ldp.mapping("198.51.100.3/32", 103), ldp.request("198.51.100.0/24"))
        s.expect(ldp.NOTIFICATION, "an answer to a segment with a low TTL", lambda m: m[ldp.STATUS].code == ldp.NO_ROUTE)
    end(n, sp)


def test_targeted(lab, a, b):
    """Hellos to an address, asked for by one side: ours, or that of the neighbor when it is allowed."""
    n, s = nodes(lab, THEIRS[0])
    text = lambda options="": config(THEIRS[0], options=options).replace('interface "to-*"', 'interface "none"')
    n.start(a, text())
    sp = ldp.Speaker(THEIRS[0], s, [], targets=[OURS], hold=3, pause=0.2, retry=0.2)
    time.sleep(2)
    check(THEIRS[0] not in n.show("show ldp neighbors") and not sp.adjacencies, "an answer to somebody who is not allowed")
    n.reconfigure(text("accept targeted 192.0.2.8/30;"))
    sp.session(OURS)
    check("Others which have sent targeted Hellos" in n.show("show ldp interfaces"), n.show("show ldp interfaces"))
    n.reconfigure(text(f'targeted {THEIRS[0]} {{ hello 1; hold 3; password "x"; }};'))
    sp.password = "x"
    with sp.lock:
        sp.set_password(sp.listener, OURS)
    lab.wait(lambda: any(x.state == ldp.OPERATIONAL and x.began > time.monotonic() - 3 for x in sp.sessions), 15, "a session with a password")
    n.reconfigure(text())
    lab.wait(lambda: "Up" not in n.show("show ldp neighbors") and not sp.operational(), 10, "the end of the session")
    end(n, sp)


for t in [t for name, t in list(globals().items()) if name.startswith("test_")]:
    t.new_only = True
