"""LDP of this implementation against a neighbor made by hand, which breaks rules on request, and between
two daemons where BFD or more instances are needed. The original has no LDP."""

import contextlib
import os
import random
import signal
import socket
import struct
import threading
import time

from netlab import check

from . import _ldp_speaker as ldp
from ._raw import inside
from .tables import USERS, replace_tables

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
                # The next session may be there already, with the options before.
                for x in old:
                    x.close(ldp.SHUTDOWN, tells=True)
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
    why = "it has no password in the configuration, and 'password required' is set"
    lab.wait(lambda: f"from 10.0.0.2: {why}" in n.show("show ldp interfaces"), 5, "the reason")
    time.sleep(1.5)
    check(n.log().count(f"Hellos from 10.0.0.2 are ignored: {why}") == 1, n.log()[-2000:])
    n.reconfigure(config(THEIRS[0], options="password required; " + neighbor("secret")))
    sp.session(OURS)
    check("gnored" not in n.show("show ldp interfaces"), n.show("show ldp interfaces"))
    end(n, sp)


def test_no_answer(lab, a, b):
    """The neighbor drops our segments, as with a wrong password or a firewall. Everybody can see that, also when there
    was another reason before."""
    n, s = nodes(lab, THEIRS[1])
    n.start(a, config("198.51.100.1"))
    sp = speaker(s, THEIRS[1], password="secret")
    details = lambda: next((line for line in n.show("show ldp neighbors").splitlines() if line.startswith(THEIRS[1])), "")
    lab.wait(lambda: f"no route to {THEIRS[1]}" in details(), 10, "the first reason")
    n.reconfigure(config(THEIRS[1]))
    silence = "no answer from TCP port 646"
    lab.wait(lambda: silence in details(), 2, "the second reason")
    # The log should not have what is usual while routers start.
    check(silence not in n.log(), "a message at once")
    lab.wait(lambda: f"Session with {THEIRS[1]} was not established: {silence}" in n.log(), 15, "a message")
    time.sleep(5)
    check(n.log().count(silence) == 1, "the same message again and again")
    n.reconfigure(config(THEIRS[1], options=f'neighbor {THEIRS[1]} {{ password "secret"; }};'))
    sp.session(OURS)
    check(silence not in details(), details())
    end(n, sp)


def test_short_failure(lab, a, b):
    """The link has no carrier or no address for a moment, and the neighbor does not know that. The session goes on, as its
    end could not be told to the neighbor, which would wait for us until TCP finds a way again."""
    n, sp = pair(lab, a, {"hold": 15}, iface="hold 15;", routes="route 198.51.100.7/32 via 10.0.0.2;")
    s = sp.session(OURS)
    for down, up in (("down", "up"), ("del", "add")):
        interrupt(lab, n, s, down, up, THEIRS[0])
    s.send(ldp.mapping("198.51.100.8/32", 800))
    lab.wait(lambda: "label 800" in n.show("show ldp bindings"), 5, "another label")
    check((n.log().count("is up"), len(sp.sessions)) == (1, 1), f"another session: {n.log()[-1000:]}")
    # Another configuration is no failure.
    n.reconfigure(config(THEIRS[0]).replace('interface "to-*"', 'interface "none"'))
    s.wait_closed(ldp.SHUTDOWN)
    lab.wait(lambda: "its interface is down or not used any more" in n.log(), 5, "the reason")
    end(n, sp)


def test_short_failure_when_active(lab, a, b):
    """The same where we connect. The neighbor may have noticed the lost carrier and ended the session, as ldpd does, and
    then it waits for us. So there is a new one. It cannot have noticed a lost address."""
    n, s = nodes(lab, THEIRS[1])
    n.start(a, config(THEIRS[1], iface="hold 15;", routes="route 198.51.100.7/32 via 10.0.0.2;"))
    sp = speaker(s, THEIRS[1], hold=15)
    first = sp.session(OURS)
    interrupt(lab, n, first, "del", "add", THEIRS[1])
    check(len(sp.sessions) == 1, "another session after the address was gone")
    n.ip("link", "set", "to-s", "down")
    time.sleep(1)
    n.ip("link", "set", "to-s", "up")
    s.ip("route", "replace", f"{OURS}/32", "via", "10.0.0.1", "src", THEIRS[1])
    new = lambda: [x for x in sp.sessions if x is not first and x.state == ldp.OPERATIONAL]
    lab.wait(new, 5, "a new session")
    new()[0].send(ldp.mapping("198.51.100.7/32", 701))
    lab.wait(lambda: "mpls 701" in path(n, "198.51.100.7/32"), 5, "the path again")
    n.stop()
    sp.stop()


def interrupt(lab, n, session, down, up, router):
    """The interface goes down and up, or its address is deleted and added. The path is gone just as long."""
    session.send(ldp.mapping("198.51.100.7/32", 700))
    has_path = lambda: "mpls 700" in path(n, "198.51.100.7/32")
    lab.wait(has_path, 5, "a path")
    change = lambda x: n.ip("link", "set", "to-s", x) if x in ("up", "down") else n.ip("addr", x, "10.0.0.1/24", "dev", "to-s")
    change(down)
    lab.wait(lambda: not has_path(), 5, "the end of the path")
    time.sleep(1)
    change(up)
    # The kernel removes routes of others with the interface.
    session.speaker.node.ip("route", "replace", f"{OURS}/32", "via", "10.0.0.1", "src", router)
    lab.wait(has_path, 5, "the path again")


def test_late_route(lab, a, b):
    """When both have a route to each other, they connect at once: packets of VPNs are lost until then."""
    n, s = nodes(lab, THEIRS[1])
    s.ip("route", "del", f"{OURS}/32")
    n.start(a, config(THEIRS[1]))
    s.start(a, config(OURS, own=THEIRS[1], gateway="10.0.0.1"))
    is_up = lambda: all(" Up " in x.show("show ldp neighbors") for x in (n, s))
    lab.wait(is_up, 10, "a session")
    for late in (n, s):
        times = []
        for i in range(7):
            for command in "disable l", "disable static1", "enable l":
                late.show(command)
            # Not in step with anything that is repeated each second
            time.sleep(2 + 0.13 * i)
            check(not is_up(), "a session without a route")
            began = time.monotonic()
            late.show("enable static1")
            lab.wait(is_up, 5, "a session")
            times.append(time.monotonic() - began)
        # The usual one, as others use this computer, too. Without help, it takes half a second.
        check(sorted(times)[3] < 0.3, f"{late.name}: sessions after {[round(t, 2) for t in times]} s")


def hello_socket(node, source="10.0.0.2"):
    """Socket for Hellos of anybody on the link."""
    with inside(node):
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(source))
    return udp


def say_hello(udp, router, transport=None, hold=0, flags=0):
    parameters = [ldp.Tlv(ldp.HELLO_PARAMETERS, struct.pack("!HH", hold, flags)), ldp.Tlv(ldp.TRANSPORT, ldp.packed(transport or router))]
    udp.sendto(ldp.pdu(router, ldp.Message(ldp.HELLO, parameters, 1)), (ldp.ALL_ROUTERS, ldp.PORT))


def connect(node):
    with inside(node):
        return socket.create_connection((OURS, ldp.PORT), 5, (THEIRS[0], 0))


def initialize(conn):
    parameters = struct.pack("!HHBBH4sH", 1, 180, 0, 0, 4096, ldp.packed(OURS), 0)
    conn.sendall(ldp.pdu(THEIRS[0], ldp.Message(ldp.INITIALIZATION, [ldp.Tlv(ldp.SESSION_PARAMETERS, parameters)], 1)))


def check_refused(conn):
    """The other side closes a connection without a session."""
    conn.settimeout(5)
    with contextlib.suppress(ConnectionError):
        while data := conn.recv(4096):
            check(struct.pack("!H", ldp.INITIALIZATION) not in data, "the session of a stranger was accepted")


def test_connection_before_the_key(lab, a, b):
    """Somebody with the address of a neighbor connects before the first Hello, thus before its key is known."""
    n, s = nodes(lab, THEIRS[0])
    n.start(a, config(THEIRS[0], options=f'neighbor {THEIRS[0]} {{ password "secret"; }};'))
    c = connect(s)
    initialize(c)
    time.sleep(0.5)
    sp = speaker(s, THEIRS[0], password="secret")
    check_refused(c)
    sp.session(OURS)
    end(n, sp)


def test_connection_before_the_password(lab, a, b):
    """The same before the neighbor gets a password in the configuration."""
    n, s = nodes(lab, THEIRS[0])
    n.start(a, config(THEIRS[0]))
    udp = hello_socket(s)
    say_hello(udp, THEIRS[0], hold=60)
    lab.wait(lambda: THEIRS[0] in n.show("show ldp neighbors"), 5, "the neighbor")
    c = connect(s)
    time.sleep(0.5)
    n.reconfigure(config(THEIRS[0], options=f'neighbor {THEIRS[0]} {{ password "secret"; }};'))
    with contextlib.suppress(ConnectionError):
        initialize(c)
    check_refused(c)
    sp = speaker(s, THEIRS[0], password="secret")
    sp.session(OURS)
    end(n, sp)


def test_key_of_an_address(lab, a, b):
    """Another router pretends to have the address of a neighbor and goes away again, as when a neighbor has got another
    router ID. The key of this address stays."""
    n, sp = pair(lab, a, {"password": "secret"}, options=f'targeted {THEIRS[0]} {{ hello 1; hold 3; password "secret"; }};')
    s = sp.session(OURS)
    stranger = "203.0.113.9"
    say_hello(hello_socket(sp.node), stranger, THEIRS[0], hold=1)
    lab.wait(lambda: stranger in n.show("show ldp neighbors"), 5, "the other router")
    s.close(ldp.SHUTDOWN, tells=True)
    s = sp.session(OURS)
    lab.wait(lambda: stranger not in n.show("show ldp neighbors"), 5, "its end")
    s.close(ldp.SHUTDOWN, tells=True)
    sp.session(OURS)
    # The address is a neighbor without a password again.
    n.reconfigure(config(THEIRS[0]))
    s.wait_closed()
    time.sleep(1)
    check(not sp.operational(), "a session with a password which only one side has")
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


def test_no_route_for_a_while(lab, a, b):
    """The IGP loses the way to a neighbor for longer than it takes TCP to become slow. The session goes on at once when
    the route is back. When the neighbor was restarted meanwhile and could not tell us, it ends long before the KeepAlive
    timer: the system of the neighbor refuses our data, but we do not hear that because of TTL security."""
    routes = lambda way, more="": config("198.51.100.9" if way is None else THEIRS[1], gateway=way or "10.0.0.2", routes=more)
    n, s = nodes(lab, THEIRS[1])
    s.ip("route", "del", f"{OURS}/32")
    n.start(a, routes("10.0.0.2"))
    s.start(a, config(OURS, own=THEIRS[1], gateway="10.0.0.1"))
    is_up = lambda: all(" Up " in x.show("show ldp neighbors") for x in (n, s))
    lab.wait(is_up, 10, "a session")

    # Labels which are new meanwhile come without a delay, and those which are gone and back again are no news.
    ours = lambda: s.show("show ldp bindings 198.51.100.7")
    n.reconfigure(routes(None, "route 198.51.100.6/32 via 10.0.0.2;"))
    time.sleep(1)
    n.reconfigure(routes(None, "route 198.51.100.7/32 via 10.0.0.2;"))
    # TCP would send again after 3 and 6 s.
    time.sleep(2.6)
    check("label" not in ours() and is_up(), f"something came without a route: {ours()}")
    n.reconfigure(routes("10.0.0.2", "route 198.51.100.7/32 via 10.0.0.2;"))
    lab.wait(lambda: f"from {OURS}: label" in ours(), 1, "the new label")
    check(n.log().count("is up") == 1, "another session")

    # The neighbor dies, and its system cannot tell it to us either.
    s.reconfigure(config("198.51.100.9", own=THEIRS[1]))
    n.reconfigure(routes(None))
    s.stop(signal.SIGKILL)
    os.unlink(s.path("ctl"))
    s.start(a, config("198.51.100.9", own=THEIRS[1]))
    time.sleep(5)
    check(" Up " in n.show("show ldp neighbors"), "we have noticed the end")
    s.reconfigure(config(OURS, own=THEIRS[1], gateway="10.0.0.1"))
    n.reconfigure(routes("10.0.0.2"))
    lab.wait(lambda: n.log().count("is up") == 2 and is_up(), 20, "a new session")
    check("no answer to what we have sent" in n.log(), n.log()[-1000:])


def test_silent_link(lab, a, b):
    """One of two links to a neighbor fails, but keeps its carrier, and the IGP needs 40 s to notice that. The session, whose
    packets go there in one direction, waits for the IGP, as the labels of the neighbor are in use on the other link."""
    n, s = nodes(lab, THEIRS[1])
    sw = lab.node("sw")
    sw.ip("link", "add", "br0", "type", "bridge", "mcast_snooping", "0")
    sw.ip("link", "set", "br0", "up")
    for x, name, port, address in ((n, "to-s2", "p1", "10.0.1.1/24"), (s, "to-n2", "p2", "10.0.1.2/24")):
        lab.link(x, sw, names=(name, port))
        x.ip("addr", "add", address, "dev", name)
        sw.ip("link", "set", port, "master", "br0")
    text = lambda link, *nets: config(THEIRS[1], gateway=f"10.0.{link}.2", routes=" ".join(f"route {x}/32 via 10.0.0.2;" for x in ("198.51.100.7", *nets)))
    way_back = lambda link: s.ip("route", "replace", f"{OURS}/32", "via", f"10.0.{link}.1", "src", THEIRS[1])
    n.start(a, text(1))
    sp = ldp.Speaker(THEIRS[1], s, ["to-n", "to-n2"], addresses=["10.0.0.2", "10.0.1.2"], hold=3, pause=0.2, retry=0.2)
    session = sp.session(OURS)
    check(not session.is_active, "the neighbor has connected")
    session.send(ldp.mapping("198.51.100.7/32", 700))
    has_path = lambda: "mpls 700" in path(n, "198.51.100.7/32")
    lab.wait(has_path, 5, "a path")
    lab.wait(lambda: len(sp.adjacencies) == 2, 5, "Hellos on both links")

    for net, ours, theirs in (("198.51.100.8", 1, 0), ("198.51.100.9", 0, 1)):
        n.reconfigure(text(ours))
        way_back(theirs)
        sw.ip("link", "set", "p1", "down")
        time.sleep(0.5)
        n.reconfigure(text(ours, net))
        for _ in range(20):
            time.sleep(1)
            check(has_path() and session.state == ldp.OPERATIONAL, f"the session has ended: {n.log()[-500:]}")
        # The IGP uses the other link. TCP notices that when it repeats what it has sent the next time.
        n.reconfigure(text(0, net))
        way_back(0)
        sp.wait(lambda: f"{net}/32" in session.labels, "the new label", 30)
        session.send(ldp.keepalive())
        sw.ip("link", "set", "p1", "up")
        lab.wait(lambda: len(sp.adjacencies) == 2, 5, "Hellos on both links")
        time.sleep(1)
    check(n.log().count("is up") == 1, f"another session: {n.log()[-500:]}")
    end(n, sp)


def test_end_without_a_route(lab, a, b):
    """The failure which ends a session takes the route, too, so the neighbor does not hear about the end at first. It does when
    the route is back, although it has sent something meanwhile. Until then it would not begin another session."""
    n, sp = pair(lab, a)
    s = sp.session(OURS)
    n.show("disable static1")
    sp.sends_hellos = False
    lab.wait(lambda: "Hold timer expired" in n.log(), 5, "the end")
    s.send(ldp.keepalive())
    time.sleep(2)
    check(s.state == ldp.OPERATIONAL, f"the neighbor has heard something: {s.reason}")
    n.show("enable static1")
    # TCP would try again after another second.
    s.wait_closed(ldp.HOLD_EXPIRED, 0.5)
    sp.sends_hellos = True
    lab.wait(lambda: " Up " in n.show("show ldp neighbors"), 5, "a new session")
    end(n, sp)


def test_restart(lab, a, b):
    """The session is back at once after a restart, whoever connects, as all paths through this router are gone."""
    n, s = nodes(lab, THEIRS[1])
    n.start(a, config(THEIRS[1]))
    s.start(a, config(OURS, own=THEIRS[1], gateway="10.0.0.1"))
    count = lambda: [x.log().count("is up") for x in (n, s)]
    lab.wait(lambda: count() == [1, 1], 10, "a session")
    for node in n, s:
        times = []
        for _ in range(5):
            # The number of the configuration in Hellos, which shows that it is another instance, is a time in seconds.
            time.sleep(1.5)
            before, began = count(), time.monotonic()
            node.show("restart l")
            lab.wait(lambda: count() == [c + 1 for c in before], 5, "a session")
            times.append(time.monotonic() - began)
        check(sorted(times)[2] < 0.3, f"{node.name}: sessions after {[round(t, 2) for t in times]} s")


def test_long_way(lab, a, b):
    """A new link in a ring: until the IGP uses it, packets to the neighbor make a detour of two routers, which TTL
    security does not allow. The session comes up as soon as both sides use the link, whoever is first."""
    n, s = nodes(lab, THEIRS[1])
    s.ip("route", "del", f"{OURS}/32")
    x, y = lab.node("x"), lab.node("y")
    for i, (p, q) in enumerate(((n, x), (x, y), (y, s)), 1):
        lab.link(p, q, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"), names=(f"r{i}", f"l{i}"))
    for via, to in (((x, "10.0.2.2"), (y, "10.0.3.2")), THEIRS[1]), (((x, "10.0.1.1"), (y, "10.0.2.1")), OURS):
        for router, gateway in via:
            router.ip("route", "add", f"{to}/32", "via", gateway)
    ways = {n: ("10.0.0.2", "10.0.1.2"), s: ("10.0.0.1", "10.0.3.1")}
    text = {n: lambda way: config(THEIRS[1], gateway=ways[n][way]), s: lambda way: config(OURS, own=THEIRS[1], gateway=ways[s][way])}
    for node in (n, s):
        node.start(a, text[node](1))
    is_up = lambda: all(" Up " in node.show("show ldp neighbors") for node in (n, s))
    for order in (n, s), (s, n):
        times = []
        for i in range(5):
            for node in order:
                node.reconfigure(text[node](1))
            n.show("restart l")
            time.sleep(1.5 + 0.13 * i)
            order[0].reconfigure(text[order[0]](0))
            time.sleep(0.7)
            check(not is_up(), "a session over a detour")
            began = time.monotonic()
            order[1].reconfigure(text[order[1]](0))
            lab.wait(is_up, 10, "a session")
            times.append(time.monotonic() - began)
        check(sorted(times)[2] < 0.3, f"{order[1].name} is last: sessions after {[round(t, 2) for t in times]} s")


def test_targeted(lab, a, b):
    """Hellos to an address, asked for by one side: ours, or that of the neighbor when it is allowed."""
    n, s = nodes(lab, THEIRS[0])
    text = lambda options="": config(THEIRS[0], options=options).replace('interface "to-*"', 'interface "none"')
    n.start(a, text())
    sp = ldp.Speaker(THEIRS[0], s, [], targets=[OURS], hold=3, pause=0.2, retry=0.2)
    time.sleep(2)
    check(THEIRS[0] not in n.show("show ldp neighbors") and not sp.adjacencies, "an answer to somebody who is not allowed")
    # Another one is allowed, so Hellos are received.
    n.reconfigure(text("accept targeted 192.0.2.77/32;"))
    why = f"from {THEIRS[0]}: no 'accept targeted' or 'targeted' is for it"
    lab.wait(lambda: why in n.show("show ldp interfaces"), 5, "the reason why it is ignored")
    n.reconfigure(text("accept targeted 192.0.2.8/30;"))
    sp.session(OURS)
    check("Others which have sent targeted Hellos" in n.show("show ldp interfaces"), n.show("show ldp interfaces"))
    # Hellos to a router without a route to it do not fill the log.
    n.reconfigure(text(f'targeted {THEIRS[0]} {{ hello 1; hold 3; password "x"; }}; targeted 198.51.100.9 {{ hello 1; hold 3; }};'))
    check("no route to 198.51.100.9" in n.show("show ldp interfaces"), n.show("show ldp interfaces"))
    sp.password = "x"
    with sp.lock:
        sp.set_password(sp.listener, OURS)
    lab.wait(lambda: any(x.state == ldp.OPERATIONAL and x.began > time.monotonic() - 3 for x in sp.sessions), 15, "a session with a password")
    n.reconfigure(text())
    lab.wait(lambda: "Up" not in n.show("show ldp neighbors") and not sp.operational(), 10, "the end of the session")
    end(n, sp)


def test_crash(lab, a, b):
    """The daemon dies and is started with `-R`. The neighbor hears nothing of the end, and gets a new session as soon as
    it connects again."""
    n, sp = pair(lab, a, routes="route 198.51.100.1/32 via 10.0.0.2;")
    sp.advertise("198.51.100.1/32", 100)
    sp.session(OURS)
    lab.wait(lambda: path(n, "198.51.100.1/32") == "via 10.0.0.2 on to-s mpls 100", 10, "the path")
    n.stop(signal.SIGKILL)
    os.unlink(n.path("ctl"))
    n.start(a, config(THEIRS[0], routes="route 198.51.100.1/32 via 10.0.0.2;"), "-R")
    lab.wait(lambda: path(n, "198.51.100.1/32") == "via 10.0.0.2 on to-s mpls 100", 15, "the path again")
    s = sp.session(OURS)
    sp.wait(lambda: s.labels.get("198.51.100.1/32", 0) >= 16, "our label")
    end(n, sp)


def memory(n):
    """Resident memory of the daemon in MB."""
    with open(f"/proc/{n.pid}/statm") as f:
        return int(f.read().split()[1]) * os.sysconf("SC_PAGESIZE") / 1e6


def test_floods(lab, a, b):
    """A neighbor invents routers, opens connections and announces labels without an end. The daemon needs little
    memory, and another neighbor with short times does not lose its session."""
    n, s = nodes(lab, THEIRS[0])
    good = lab.node("good")
    lab.link(n, good, ("10.0.1.1/24", "10.0.1.2/24"))
    good.ip("addr", "add", "192.0.2.3/32", "dev", "lo")
    n.start(a, config(THEIRS[0], routes="route 192.0.2.3/32 via 10.0.1.2;", options="keepalive time 3;"))
    good.start(a, config(OURS, own="192.0.2.3", gateway="10.0.1.1", options="keepalive time 3;"))
    n.pid = n.proc.pid  # `ip netns exec` replaces itself by the daemon
    lab.wait(lambda: "192.0.2.3/32" in n.routes("table lsp4"), 20, "the good neighbor")
    before, chance = memory(n), random.Random(1)

    # Hellos of routers which do not exist
    udp = hello_socket(s)
    end_of_flood, count = time.monotonic() + 5, 0
    while time.monotonic() < end_of_flood:
        say_hello(udp, f"203.0.{chance.randrange(256)}.{chance.randrange(1, 255)}", None, chance.choice((0, 5, 0xFFFF)), chance.choice((0, ldp.GTSM)))
        count += 1
    known = n.show("show ldp neighbors").count("\n203.0.")
    check(200 < known <= 256, f"{known} neighbors after {count} Hellos")

    # Connections without a word, and with half of one
    conns = []
    for i in range(2000):
        with inside(s):
            c = socket.socket()
            c.setblocking(False)
            c.connect_ex((OURS, ldp.PORT))
            conns.append(c)
        if i % 100 == 99:
            time.sleep(0.05)
    time.sleep(1)
    files = len(os.listdir(f"/proc/{n.pid}/fd"))
    check(files < 400, f"{files} open files")
    for c in conns:
        c.close()

    # Connections which are refused, but never closed by the other side. The last words wait for that.
    conns = []
    for _ in range(600):
        conns.append(connect(s))
        conns[-1].sendall(b"\xff" * 20)
    time.sleep(1)
    waiting = len(os.listdir(f"/proc/{n.pid}/fd"))
    check(waiting < 300, f"{waiting} open files")
    for c in conns:
        c.close()

    # Labels: far more than there may be networks, and addresses
    sp = speaker(s, THEIRS[0], keepalive=30)
    session = sp.session(OURS)
    for first in range(0, 600_000, 1000):
        addresses = [socket.inet_ntoa(struct.pack("!I", 0x64000000 + first + i)) for i in range(1000)]
        messages = [ldp.mapping([f"{x}/32" for x in addresses[i : i + 100]], 1000 + (first + i) % 1_000_000) for i in range(0, 1000, 100)]
        with sp.lock:
            check(session.state == ldp.OPERATIONAL, f"the session ended with {session.reason}")
            session.send(*messages, *([ldp.address(*addresses[:900])] if first < 100_000 else []))
    networks = lambda: int(n.show("show ldp bindings 192.0.2.3").split()[1])
    lab.wait(lambda: networks() >= 262_144, 30, "the limit of networks")
    used = memory(n)
    check(used - before < 100, f"{used - before:.0f} MB more than at the beginning")
    lab.wait(lambda: "Too many labels or addresses" in n.log(), 10, "a message about that")
    check(n.log().count("\n") < 300, f"{n.log().count(chr(10))} lines in the log")
    sp.stop()
    lab.wait(lambda: "192.0.2.3/32" in n.routes("table lsp4") and "3 networks" in n.show("show ldp bindings 192.0.2.3"), 20, "the end of all this")
    log = good.log()
    check(log.count("is up") == 1 and "is down" not in log, f"the other neighbor has lost its session: {log[-1000:]}")
    return f"{count} Hellos, {known} neighbors, {files} and {waiting} files, {used - before:.0f} MB for 262144 networks"


def test_bfd(lab, a, b):
    """BFD finds a failure long before the hold time. A session needs LDP first."""
    n, s = nodes(lab, THEIRS[0])
    bfd = 'protocol bfd { interface "to-*" { interval 50 ms; multiplier 3; }; }'
    slow = lambda text: text.replace("hello 1; hold 3", "hello 5; hold 60")
    n.start(a, slow(config(THEIRS[0], iface="bfd;", more=bfd)))
    s.start(a, slow(config(OURS, own=THEIRS[0], gateway="10.0.0.1", iface="bfd;", more=bfd)))
    lab.wait(lambda: "BFD Up" in n.show("show ldp interfaces"), 20, "the BFD session")
    # Everybody can send Hellos, but BFD is for neighbors with a session.
    s.ip("addr", "add", "10.0.0.9/24", "dev", "to-n")
    say_hello(hello_socket(s, "10.0.0.9"), "203.0.113.9", hold=60)
    lab.wait(lambda: "from 10.0.0.9" in n.show("show ldp interfaces"), 5, "the other router")
    sessions = lambda: n.show("show bfd sessions").count("10.0.0.")
    check(sessions() == 1, n.show("show bfd sessions"))
    time.sleep(1)
    s.proc.send_signal(signal.SIGSTOP)
    began = time.monotonic()
    lab.wait(lambda: "192.0.2.9/32" not in n.routes("table lsp4"), 5, "the end of the path")
    took = time.monotonic() - began
    check(took < 2 and "Hold timer expired" in n.log(), f"{took:.1f} s: {n.log()[-500:]}")
    s.proc.send_signal(signal.SIGCONT)
    lab.wait(lambda: "192.0.2.9/32" in n.routes("table lsp4"), 20, "the path again")
    # Without the option, there is no BFD session.
    n.reconfigure(slow(config(THEIRS[0], more=bfd)))
    lab.wait(lambda: "BFD" not in n.show("show ldp interfaces").replace("  BFD", "") and not sessions(), 5, "the end of BFD")
    time.sleep(1)
    check("192.0.2.9/32" in n.routes("table lsp4"), "the path was lost together with BFD")
    return f"noticed after {took:.1f} s"


def test_vrf(lab, a, b):
    """Customers in a VRF have nothing to do with LDP, whatever the names of their interfaces are."""
    n, sp = pair(lab, a)
    x = lab.node("x")
    n.ip("link", "add", "red", "type", "vrf", "table", "100")
    n.ip("link", "set", "red", "up")
    lab.link(n, x, ("10.0.7.1/24", "10.0.7.2/24"))
    n.ip("link", "set", "to-x", "master", "red")
    s = sp.session(OURS)
    time.sleep(1)
    check("to-x" not in n.show("show ldp interfaces"), "LDP uses an interface of a VRF")
    sp.wait(lambda: s.addresses == {"10.0.0.1", OURS}, f"only our own addresses, not {s.addresses}")
    n.ip("link", "set", "to-x", "nomaster")
    sp.wait(lambda: "10.0.7.1" in s.addresses, "the address outside of the VRF")
    check("to-x" in n.show("show ldp interfaces"), "the interface is still left out")
    n.ip("link", "set", "to-x", "master", "red")
    sp.wait(lambda: "10.0.7.1" not in s.addresses, "its end")
    lab.wait(lambda: "to-x" not in n.show("show ldp interfaces"), 5, "the end of the interface")
    end(n, sp)


def test_two_instances(lab, a, b):
    """Two instances have neighbors of their own, but one address and one port. Hellos to this address come to the
    interface of the other instance."""
    n, x, y = lab.node("n"), lab.node("x"), lab.node("y")
    n.ip("addr", "add", f"{OURS}/32", "dev", "lo")
    lab.link(n, x, ("10.0.0.1/24", "10.0.0.2/24"))
    lab.link(x, y, ("10.0.1.1/24", "10.0.1.2/24"))
    # One neighbor connects to us, and we connect to the other one.
    for node, router, gateway, routes in ((x, THEIRS[0], "10.0.0.1", f"route {THEIRS[1]}/32 via 10.0.1.2;"), (y, THEIRS[1], "10.0.1.1", "")):
        node.ip("addr", "add", f"{router}/32", "dev", "lo")
        text = config(OURS, own=router, gateway=gateway, routes=routes, options="accept targeted 192.0.2.0/24;")
        node.start(a, text.replace("to-*", "to-n"))
    second = f'''ipv4 table lsp5;
        protocol ldp l2 {{ ipv4 {{ table lsp5; }}; mpls {{ table mtab; }}; targeted {THEIRS[1]} {{ hello 1; hold 3; }}; }}'''
    n.start(a, config(THEIRS[0], routes=f"route {THEIRS[1]}/32 via 10.0.0.2;", more=second))
    up = lambda: n.show("show ldp neighbors").count(" Up ")
    lab.wait(lambda: up() == 2, 20, "both sessions")
    lines = [line.split()[0] for line in n.show("show ldp neighbors").splitlines() if line.strip()]
    check(lines == ["l:", "Router", THEIRS[0], "l2:", "Router", THEIRS[1]], lines)
    # The end of one instance does not concern the other one.
    for first, other in (("l2", x), ("l", y)):
        n.cli(f"disable {first}")
        lab.wait(lambda: up() == 1, 10, "the end of one")
        other.cli("restart l")
        lab.wait(lambda: up() == 0, 10, "the end of the session of the other one")
        lab.wait(lambda: up() == 1, 20, "a new session of the other one")
        n.cli(f"enable {first}")
        lab.wait(lambda: up() == 2, 20, "both sessions again")
    for node in (n, x, y):
        check("<BUG>" not in node.log() and "<ERR>" not in node.log(), node.log()[-2000:])


def test_port_in_use(lab, a, b):
    """Another program has the port at the beginning."""
    n, s = nodes(lab, THEIRS[0])
    with inside(n):
        other = socket.create_server((OURS, ldp.PORT))
    n.start(a, config(THEIRS[0]))
    sp = speaker(s, THEIRS[0])
    lab.wait(lambda: "Cannot open socket for connections" in n.log(), 5, "a message")
    other.close()
    sp.session(OURS, timeout=20)
    sp.stop()


def test_pause(lab, a, b):
    """The daemon does nothing for longer than the hold time. Hellos which have come meanwhile count."""
    n, sp = pair(lab, a)
    s = sp.session(OURS)
    n.proc.send_signal(signal.SIGSTOP)
    with sp.lock:
        for x in sp.adjacencies.values():
            x.expires = float("inf")
    time.sleep(4.5)
    n.proc.send_signal(signal.SIGCONT)
    time.sleep(2)
    check(s.state == ldp.OPERATIONAL, f"the neighbor was blamed for our delay: {n.log()[-500:]}")
    check(len(sp.problems) == 1 and "between Hellos" in sp.problems[0], sp.problems)
    sp.stop()


def test_congestion(lab, a, b):
    """A neighbor sends requests, but does not read our answers for a while. It gets all of them later."""
    n, sp = pair(lab, a)
    s = sp.session(OURS)
    s.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    s.is_reading = False
    together, times = 150, 2000
    pdu = ldp.pdu(THEIRS[0], *(ldp.Message(ldp.REQUEST, [ldp.fec("198.51.100.0/24")], i + 1) for i in range(together)))

    def send():
        for _ in range(times):
            s.sock.settimeout(30)
            s.sock.sendall(pdu)

    sender = threading.Thread(target=send)
    sender.start()
    lab.wait(lambda: is_idle(n), 20, "the daemon to wait")
    s.is_reading = True
    sender.join(30)
    answers = lambda: sum(m.kind == ldp.NOTIFICATION and m[ldp.STATUS].code == ldp.NO_ROUTE for m in list(s.inbox))
    lab.wait(lambda: len(s.inbox) >= together * times, 60, "all answers")
    check(answers() == together * times and s.state == ldp.OPERATIONAL, f"{answers()} answers")
    end(n, sp)


def test_last_words(lab, a, b):
    """The end of the protocol is told to a neighbor which has not read everything yet."""
    n, s = nodes(lab, THEIRS[0])
    networks = "".join(f"route 11.{i >> 16}.{i >> 8 & 255}.{i & 255}/32 via 10.0.0.2;" for i in range(100_000))
    text = config(THEIRS[0], routes=networks).replace("mpls domain labels;", "mpls domain labels { label range dynamic { start 1000; length 200000; }; };")
    # This computer may have a lot to do besides.
    n.start(a, text.replace("hold 3;", "hold 60;"))
    sp = speaker(s, THEIRS[0], hold=60)
    x = sp.session(OURS)
    x.is_reading = False
    lab.wait(lambda: is_idle(n), 20, "the daemon to wait")
    n.cli("disable l")
    time.sleep(1)
    x.is_reading = True
    x.wait_closed(ldp.SHUTDOWN)
    check(0 < len(x.labels) < 100_000, f"{len(x.labels)} labels")
    end(n, sp)


def is_idle(n):
    """The daemon has done nothing for a while."""
    cpu_time = lambda: time.clock_gettime((~n.proc.pid << 3) | 2)
    before = cpu_time()
    time.sleep(0.5)
    return cpu_time() - before < 0.001


# Protocols which the original does not have, and others with their paths
PATH_TABLES = """
ipv4 table lsp4 {lsp4};
ipv4 table seg4 {seg4};
"""
PATHS = """
protocol static paths1 {{ ipv4 {{ table lsp4; }}; route 192.0.2.7/32 via "to-p0"; }}
protocol static segments1 {{ ipv4 {{ table seg4; }}; route 192.0.2.8/32 via "to-p0"; }}
protocol ospf v2 igp1 {{ ipv4 {{ table hops; }}; area 0 {{ interface "to-p0"; }}; }}
protocol ldp l1 {{ ipv4 {{ table lsp4; igp table hops; import where roa_check(roas, 10.1.0.0/16, 65002) = ROA_VALID; }};
  mpls {{ table labels; }}; interface "to-p0"; transport address 192.0.2.1; }}
protocol rsvp t1 {{ ipv4 {{ table lsp4; igp table hops; }}; mpls {{ table labels; }}; interface "to-p0"; router address 192.0.2.1; }}
protocol sr g1 {{ ipv4 {{ table seg4; igp table hops; }}; mpls {{ table labels; }}; prefix sid 192.0.2.1/32 index 1; }}
protocol indirect i1 {{ mpls {{ table labels; }}; }}
protocol static recursive2 {{ ipv4 {{ table copies; }}; gateway indirect; igp table lsp4, seg4, hops; route 10.51.0.0/16 recursive 10.99.0.1; }}
"""


def test_replaced_tables(lab, a, b):
    """The scenario of the same name in `tables`, with users of tables which only this implementation has."""
    users = USERS.replace("igp table hops; gateway direct;", "igp table lsp4, seg4, hops; gateway indirect;")
    check("gateway indirect; import table" in users, "the channel of BGP")
    # Without the option which replaces others: recursive next hops are not for sorted tables.
    users = users.replace("{prefixes}", "{{ trie; }}").replace("{copies}", "{{ }}")
    replace_tables(lab, a, b, PATH_TABLES + users + PATHS)


test_replaced_tables.weight = 2

for t in [t for name, t in list(globals().items()) if name.startswith("test_")]:
    t.new_only = True
