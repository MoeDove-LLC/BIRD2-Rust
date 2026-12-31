"""BFD: sessions of static routes and of configured neighbors."""

import os
import re
import resource
import signal
import time

from netlab import check

BASE = "router id %s;\nprotocol device { scan time 10; }\n"
FAST = "interval 100 ms; idle tx interval 200 ms; multiplier 4;"


def config(rid, bfd, rest=""):
    return BASE % rid + "protocol bfd bfd1 {\n" + bfd + "\n}\n" + rest


def sessions(node, args=""):
    """States of sessions by addresses."""
    rows = [t.split() for c, t in node.cli("show bfd sessions " + args) if c == 1020]
    return {w[0]: w[2] for w in rows if len(w) >= 6 and re.match(r"[\da-f]*[.:]", w[0])}


def details(node, args=""):
    """Values from `show bfd sessions all` of a single session; those of the
    neighbor begin with `Remote`."""
    out, prefix = {}, ""
    for c, t in node.cli("show bfd sessions all " + args):
        m = re.match(r"( +)([\w ]+):\s*(.*)", t)
        if c == 1020 and m:
            if not m[3]:
                prefix = "Remote " if m[2].startswith("Remote") else ""
                continue
            out[(prefix if len(m[1]) == 4 else "") + m[2]] = m[3]
    return out


def wait_state(lab, node, addr, state="Up", timeout=15):
    lab.wait(lambda: sessions(node).get(addr) == state, timeout, f"BFD session of {node.name} with {addr} in state {state}")


class Watch:
    """Changes of states of sessions since its creation. The time of the last change
    is no proof, as it is shown with an error of a millisecond."""

    def __init__(self, *nodes):
        self.nodes = [(n, len(n.log())) for n in nodes]
        for n in nodes:
            n.cli("debug bfd1 { events }")

    def check(self):
        for n, start in self.nodes:
            changes = [l for l in n.log()[start:].splitlines() if "changed state" in l]
            check(not changes, f"session of {n.name} was lost: {changes}")


def pair(lab, a, b, opts=FAST, opts2=None, rest=("", ""), addrs=("10.0.0.1/24", "10.0.0.2/24")):
    """Two routers which are BFD neighbors on a link."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, addrs)
    ip1, ip2 = (x.split("/")[0] for x in addrs)
    block = 'interface "to-*" {{ {} }}; neighbor {};'
    n1.start(a, config("1.1.1.1", block.format(opts, ip2), rest[0]))
    n2.start(b, config("2.2.2.2", block.format(opts if opts2 is None else opts2, ip1), rest[1]))
    wait_state(lab, n1, ip2)
    wait_state(lab, n2, ip1)
    return n1, n2


def cut(node, dev, is_cut):
    """Make a node deaf without any change of the state of links."""
    node.ip("link", "set", dev, "address", "02:00:00:00:00:99" if is_cut else "02:00:00:00:00:02")
    node.ip("link", "set", dev, "arp", "off" if is_cut else "on")


def test_static_route(lab, a, b):
    """A route exists only while the path to its next hop works."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    n2.ip("link", "set", "to-n1", "address", "02:00:00:00:00:02")
    route = "protocol static s { ipv4; route 10.%d.0.0/16 via 10.0.0.%d bfd; route 10.9.0.0/16 blackhole; }\n"
    iface = f'interface "to-*" {{ {FAST} }};'
    n1.start(a, config("1.1.1.1", iface, route % (1, 2)))
    lab.wait_up(n1, "s")
    check("10.1.0.0/16" not in n1.routes(), "route without a session")
    n2.start(b, config("2.2.2.2", iface, route % (2, 1)))
    for n, net in ((n1, "10.1.0.0/16"), (n2, "10.2.0.0/16")):
        lab.wait(lambda: net in n.routes(), 15, f"route of {n.name}")
    cut(n2, "to-n1", True)
    t = time.monotonic()
    lab.wait(lambda: "10.1.0.0/16" not in n1.routes(), 5, "reaction to the failure")
    check(time.monotonic() - t < 3, "slow reaction to the failure")
    check(list(n1.routes()) == ["10.9.0.0/16"], "other routes are affected")
    cut(n2, "to-n1", False)
    lab.wait(lambda: "10.1.0.0/16" in n1.routes(), 15, "route after the repair")
    # The end of the session on the other side.
    n2.cli("disable s")
    lab.wait(lambda: "10.1.0.0/16" not in n1.routes(), 5, "reaction to the end of the session")
    n2.cli("enable s")
    lab.wait(lambda: "10.1.0.0/16" in n1.routes(), 15, "route after the return")


def test_authentication(lab, a, b):
    """All methods, each on its own link, with keys shorter and longer than fields."""
    long = "a password longer than all of the fields"
    methods = [
        ("simple", "short", "short"),
        ("keyed md5", "secret", "secret"),
        ("meticulous keyed md5", "sixteen octets..", "sixteen octets.."),
        ("keyed sha1", "twenty octets of key", "twenty octets of key"),
        ("meticulous keyed sha1", "secret", "secret"),
        ("keyed md5", "secret", "other"),
        ("none", None, None),
    ]
    if "ref" not in (a, b):
        methods.append(("simple", long, long))
    n1, n2 = lab.node("n1"), lab.node("n2")
    blocks = ["", ""]
    for i, (method, *keys) in enumerate(methods):
        lab.link(n1, n2, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"), names=(f"e{i}", f"e{i}"))
        for j, k in enumerate(keys):
            password = f'password "{k}" {{ id {i + 1}; }};' if k else ""
            blocks[j] += f'interface "e{i}" {{ {FAST} authentication {method}; {password} }}; neighbor 10.0.{i}.{2 - j};\n'
    n1.start(a, config("1.1.1.1", blocks[0]))
    n2.start(b, config("2.2.2.2", blocks[1]))
    for n, last in ((n1, 2), (n2, 1)):
        for i, (method, k1, k2) in enumerate(methods):
            if k1 == k2:
                wait_state(lab, n, f"10.0.{i}.{last}")
    lab.wait(lambda: "wrong authentication code" in n1.log(), 10, "message about a wrong key")
    check(sessions(n1)["10.0.5.2"] == "Down", "session with a wrong key")
    # Sequence numbers continue to be right.
    d1 = details(n1, "address 10.0.4.2")
    lab.wait(lambda: int(details(n2, "address 10.0.4.1")["RX CSN"]) != int(d1["TX CSN"]), 5, "new sequence numbers")
    check(all(s == "Up" for x, s in sessions(n2).items() if x != "10.0.5.1"), f"lost sessions: {sessions(n2)}")


def test_ipv6(lab, a, b):
    """Link-local addresses, which need an interface, and global ones."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("2001:db8::1/64", "2001:db8::2/64"))
    n1.ip("addr", "add", "fe80::1/64", "dev", "to-n2")
    n2.ip("addr", "add", "fe80::2/64", "dev", "to-n1")
    iface = f'interface "to-*" {{ {FAST} }};'
    n1.start(a, config("1.1.1.1", iface + 'neighbor 2001:db8::2; neighbor fe80::2%\'to-n2\' local fe80::1;'))
    n2.start(b, config("2.2.2.2", iface + 'neighbor 2001:db8::1; neighbor fe80::1 dev "to-n1" local fe80::2;'))
    for n, i in ((n1, 2), (n2, 1)):
        wait_state(lab, n, f"2001:db8::{i}")
        wait_state(lab, n, f"fe80::{i}")
    check(sessions(n1, "ipv4") == {}, "IPv4 sessions")
    check(len(sessions(n1, "ipv6")) == 2, "IPv6 sessions")


def test_multihop(lab, a, b):
    """Two sessions through a router which knows nothing about BFD, and one over a
    link next to them."""
    n1, r, n2 = lab.node("n1"), lab.node("r"), lab.node("n2")
    lab.link(n1, r, ("10.0.1.1/24", "10.0.1.9/24"))
    lab.link(r, n2, ("10.0.2.9/24", "10.0.2.2/24"))
    n1.ip("route", "add", "default", "via", "10.0.1.9")
    n2.ip("route", "add", "default", "via", "10.0.2.9")
    lab.link(n1, n2, ("10.0.3.1/24", "10.0.3.2/24"), names=("near", "near"))
    opts = f'multihop {{ {FAST} }}; interface "near" {{ {FAST} }};'
    n1.start(a, config("1.1.1.1", opts + "neighbor 10.0.2.2 local 10.0.1.1 multihop; neighbor 10.0.3.2;"))
    n2.start(b, config("2.2.2.2", opts + "neighbor 10.0.1.1 local 10.0.2.2 multihop yes; neighbor 10.0.3.1;"))
    for n, far, near in ((n1, "10.0.2.2", "10.0.3.2"), (n2, "10.0.1.1", "10.0.3.1")):
        wait_state(lab, n, far)
        wait_state(lab, n, near)
        check(list(sessions(n, "multihop")) == [far], "option multihop")
        check(list(sessions(n, "direct")) == [near], "option direct")
        check(list(sessions(n, 'dev "near"')) == [near], "option dev")
        check(details(n, f"address {far}")["Session type"] == "Multihop", "type of the session")
    r.ip("route", "add", "blackhole", "10.0.2.2/32")
    wait_state(lab, n1, "10.0.2.2", "Down", 5)
    wait_state(lab, n2, "10.0.1.1", "Down", 5)
    check(sessions(n1)["10.0.3.2"] == "Up", "a failure of another path")
    r.ip("route", "del", "blackhole", "10.0.2.2/32")
    wait_state(lab, n1, "10.0.2.2")


def test_intervals(lab, a, b):
    """Both sides agree on intervals; new ones do not break the session."""
    slow = "min rx interval 150 ms; min tx interval 50 ms; idle tx interval 300 ms; multiplier 6;"
    n1, n2 = pair(lab, a, b, FAST, slow)

    def negotiated(n, tx, timeout):
        d = details(n)
        return d["Transmit timer"].split(" / ")[1] == tx and d["Detect timer"].split(" / ")[1] == timeout

    # Packets are sent in the slower of the interval of the sender and that wanted
    # by the receiver, and the multiplier is that of the sender.
    lab.wait(lambda: negotiated(n1, "0.150", "0.600"), 5, "intervals of n1")
    lab.wait(lambda: negotiated(n2, "0.100", "0.600"), 5, "intervals of n2")
    watch = Watch(n1, n2)
    block = 'interface "to-*" {{ {} }}; neighbor {};'
    n1.reconfigure(config("1.1.1.1", block.format("min rx interval 300 ms; min tx interval 250 ms; multiplier 7;", "10.0.0.2")))
    lab.wait(lambda: negotiated(n1, "0.250", "1.800"), 5, "new intervals of n1")
    lab.wait(lambda: negotiated(n2, "0.300", "1.750"), 5, "new intervals of n2")
    n1.reconfigure(config("1.1.1.1", block.format(FAST, "10.0.0.2")))
    lab.wait(lambda: negotiated(n1, "0.150", "0.600"), 5, "old intervals of n1")
    lab.wait(lambda: negotiated(n2, "0.100", "0.600"), 5, "old intervals of n2")
    watch.check()


def test_passive(lab, a, b):
    """A passive side waits for the other one."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    iface = f'interface "to-*" {{ {FAST} passive; }}; neighbor 10.0.0.%d;'
    n1.start(a, config("1.1.1.1", iface % 2))
    n2.start(b, config("2.2.2.2", iface % 1))
    for n, addr in ((n1, "10.0.0.2"), (n2, "10.0.0.1")):
        lab.wait(lambda: addr in sessions(n), 5, "session")
        # It is not sent any packet, so there is no time of the next one.
        check("Transmit timer" not in details(n), "a passive side sends packets")
    n2.reconfigure(config("2.2.2.2", iface.replace("passive;", "") % 1))
    wait_state(lab, n1, "10.0.0.2")
    wait_state(lab, n2, "10.0.0.1")


def test_restart(lab, a, b):
    """The other side is restarted, and reconfigured so that the session ends."""
    n1, n2 = pair(lab, a, b)
    conf = open(n2.path("bird.conf")).read()
    n2.stop()
    wait_state(lab, n1, "10.0.0.2", "Down", 5)
    n2.start(b, conf.split("\n", 1)[1])
    wait_state(lab, n1, "10.0.0.2")
    n2.reconfigure(config("2.2.2.2", f'interface "to-*" {{ {FAST} }};'))
    wait_state(lab, n1, "10.0.0.2", "Down", 5)
    check(sessions(n2) == {}, "session which is not wanted")
    n2.reconfigure(conf.split("\n", 1)[1])
    wait_state(lab, n1, "10.0.0.2")
    n1.cli("restart bfd1")
    wait_state(lab, n1, "10.0.0.2")
    wait_state(lab, n2, "10.0.0.1")


def test_crash(lab, a, b):
    """A neighbor which has started again without a farewell sends packets with another
    discriminator. They end the old session long before its detection time (RFC 5881 3)."""
    n1, n2 = pair(lab, a, b, FAST, FAST.replace("multiplier 4", "multiplier 200"))
    check(details(n1)["Detect timer"].endswith("/ 20.000"), "detection time")
    conf = open(n2.path("bird.conf")).read()
    n2.stop(signal.SIGKILL)
    check(sessions(n1)["10.0.0.2"] == "Up", "nobody knows about the crash")
    n2.start(b, conf.split("\n", 1)[1])
    wait_state(lab, n2, "10.0.0.1", timeout=8)
    wait_state(lab, n1, "10.0.0.2", timeout=8)
    check("Packet from" not in n1.log() and "Bad packet" not in n1.log(), "refused packets")


test_crash.new_only = True


def test_two_addresses(lab, a, b):
    """Two addresses of a router are two neighbors for the other side, which has two sessions with
    them. Here is just one, and it stays up with one of these, as clients would see a failure."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    n1.ip("addr", "add", "10.0.0.11/24", "dev", "to-n2")
    iface = f'interface "to-*" {{ {FAST} }};'
    n1.start(a, config("1.1.1.1", iface + " neighbor 10.0.0.2;"))
    n2.start(b, config("2.2.2.2", iface + " neighbor 10.0.0.1; neighbor 10.0.0.11;"))
    wait_state(lab, n1, "10.0.0.2")
    time.sleep(0.5)
    before = sessions(n2)
    watch = Watch(n1, n2)
    time.sleep(3)
    check("Up" in before.values() and sessions(n2) == before, f"sessions {before}, {sessions(n2)}")
    watch.check()


def test_tunnel(lab, a, b):
    """The neighbor at the other end of a tunnel uses an address which nobody expects. It is
    accepted, as there can be nobody else (RFC 5881 6)."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    for n, i in ((n1, 1), (n2, 2)):
        n.ip("link", "add", "tun1", "type", "gre", "local", f"10.0.0.{i}", "remote", f"10.0.0.{3 - i}", "ttl", "64")
        n.ip("addr", "add", f"10.1.0.{i}", "peer", f"10.1.0.{3 - i}", "dev", "tun1")
        n.ip("link", "set", "tun1", "up")
    n2.ip("addr", "add", "10.9.9.2/32", "dev", "tun1")
    n1.start(a, config("1.1.1.1", f'interface "tun1" {{ {FAST} passive; }}; neighbor 10.1.0.2;'))
    n2.start(b, config("2.2.2.2", f'interface "tun1" {{ {FAST} }}; neighbor 10.1.0.1 local 10.9.9.2;'))
    wait_state(lab, n1, "10.1.0.2")
    wait_state(lab, n2, "10.1.0.1")


test_tunnel.new_only = True


def test_admin_down(lab, a, b):
    """The neighbor is told that a session ends by a decision, not by a failure."""
    n1, n2 = pair(lab, a, b)
    n1.reconfigure(config("1.1.1.1", f'interface "to-*" {{ {FAST} }};'))
    wait_state(lab, n2, "10.0.0.1", "Down", 5)
    # It would be `Time expired` otherwise.
    d = details(n2)
    check(d["Local diagnostic"] == "Neighbor down", f"reason: {d['Local diagnostic']}")


test_admin_down.new_only = True


FIB = """
function fib(int n) -> int { if n < 2 then return n; return fib(n - 1) + fib(n - 2); }
"""


def test_busy(lab, a, b):
    """A long computation in the main thread does not break sessions."""
    n1, n2 = pair(lab, a, b, rest=(FIB, FIB))
    watch = Watch(n1, n2)
    for n in (n1, n2):
        for i in range(20, 45):
            t = time.monotonic()
            n.cli(f"eval fib({i})")
            took = time.monotonic() - t
            if took > 1.2:
                break
        check(took > 1.2, "the computation was too short")
    watch.check()
    # While the detection time is a fraction of it.
    check(float(details(n1)["Detect timer"].split(" / ")[1]) < 0.5, "detection time")


def test_stopped(lab, a, b):
    """A daemon which gets no processor for longer than the detection time looks at packets
    which came meanwhile before it reports a failure."""
    n1, n2 = pair(lab, a, b, FAST.replace("multiplier 4", "multiplier 200"), FAST)
    check(details(n1)["Detect timer"].endswith("/ 0.400"), "detection time")
    watch = Watch(n1, n2)
    for _ in range(3):
        n1.proc.send_signal(signal.SIGSTOP)
        time.sleep(1.2)
        n1.proc.send_signal(signal.SIGCONT)
        time.sleep(0.5)
    watch.check()


def test_moved_session(lab, a, b):
    """A session moves to another instance of BFD, for which the neighbor has to begin again.
    Only the original makes a failure of that."""

    def conf(i, name="bfd1"):
        ospf = 'protocol ospf v2 o { ipv4; area 0 { interface "to-*" { type ptp; bfd; hello 1; dead 60; }; }; debug { events }; }'
        return config(f"1.1.1.{i}", f'interface "to-*" {{ {FAST} }};', ospf).replace("bfd1", name)

    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    n1.start(a, conf(1))
    n2.start(b, conf(2))
    works = lambda: all("Full" in n.show("show ospf neighbors") and "Up" in sessions(n).values() for n in (n1, n2))
    lab.wait(works, 30, "adjacency with BFD")
    for name in ("bfd2", "bfd3", "bfd1"):
        n1.reconfigure(conf(1, name))
        time.sleep(1)
        lab.wait(works, 30, f"session of {name}")
    if a == "new":
        for n in (n1, n2):
            check("BFD session down" not in n.log(), f"failure seen by {n.name}")


def test_few_descriptors(lab, a, b):
    """A daemon whose sessions need more sockets than it may open can still be controlled.
    The original cannot open its configuration any more."""
    n1, n2 = pair(lab, a, b)
    pid, count = n1.proc.pid, 60
    n1.ip("-batch", n1.write("addrs", "".join(f"addr add 10.1.{i}.1/24 dev to-n2\n" for i in range(count))))

    def conf(number):
        others = "".join(f"neighbor 10.1.{i}.2;" for i in range(number))
        return config("1.1.1.1", f'interface "to-*" {{ {FAST} }}; neighbor 10.0.0.2; {others}')

    def missing():
        return sum("Socket error" in t for c, t in n1.cli("show bfd sessions all"))

    limit = len(os.listdir(f"/proc/{pid}/fd")) + 40
    resource.prlimit(pid, resource.RLIMIT_NOFILE, (limit, limit))
    n1.reconfigure(conf(count))
    # Failed sockets are tried again after 1, 2 and 4 seconds, which must not take the rest.
    time.sleep(4)
    check(0 < missing() < count, f"{missing()} sessions without a socket")
    n1.reconfigure(conf(5))
    lab.wait(lambda: len(sessions(n1)) == 6, 10, "configuration with fewer sessions")
    check(missing() == 0, "sockets are free again")
    wait_state(lab, n1, "10.0.0.2")


test_few_descriptors.new_only = True


def test_many_users(lab, a, b):
    """Protocols and thousands of static routes share one session. All of them react to a
    failure, but not to the end of BFD on this side."""
    count = 5000

    def conf(i):
        far, routes = f"10.0.0.{3 - i}", count if i == 1 else 0
        return config(f"1.1.1.{i}", f'interface "to-*" {{ {FAST} }};', f"""
protocol static s {{ ipv4; route 10.{i}.0.0/16 blackhole;
{"".join(f"route 10.{100 + (k >> 8)}.{k & 255}.0/24 via {far} bfd;" for k in range(routes))} }}
protocol ospf v2 o {{ ipv4 {{ export none; }}; area 0 {{ interface "to-*" {{ type ptp; bfd; hello 1; dead 60; }}; }}; }}
protocol rip r {{ ipv4 {{ export where dest = RTD_BLACKHOLE; }}; interface "to-*" {{ bfd; update time 1; timeout time 200; }}; }}
protocol bgp g {{ local 10.0.0.{i} as 1; neighbor {far} as 1; direct; bfd {{ multiplier 5; }}; hold time 240;
  error wait time 1, 2; connect delay time 1; ipv4 {{ import all; export where dest = RTD_BLACKHOLE; }}; }}
""")

    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    n2.ip("link", "set", "to-n1", "address", "02:00:00:00:00:02")
    n1.start(a, conf(1))
    n2.start(b, conf(2))

    def static_routes():
        return int(re.search(r"(\d+) of", n1.show("show route protocol s count"))[1])

    def works():
        return (static_routes() == count + 1 and "10.2.0.0/16" in n1.routes("protocol r") and "Full" in n1.show("show ospf neighbors")
                and n1.proto_state("g")[1] == "Established")

    lab.wait(works, 40, "all protocols")
    check(sessions(n1) == {"10.0.0.2": "Up"} and not sessions(n1, "multihop"), "one session for all")
    if a == "new":
        n1.cli("disable bfd1")
        lab.wait(lambda: static_routes() == 1, 5, "routes which need the session")
        time.sleep(1)
        check(n1.proto_state("g")[1] == "Established" and "Full" in n1.show("show ospf neighbors"), "end of BFD is no failure")
        n1.cli("enable bfd1")
        lab.wait(works, 20, "return of BFD")
    for n in (n1, n2):
        n.cli("debug all { events }")
    start = len(n1.log())
    cut(n2, "to-n1", True)
    lab.wait(lambda: static_routes() == 1, 5, "reaction of static routes")
    log = n1.log()[start:]
    for text in ("g: BFD session down", "o: BFD session down for nbr 1.1.1.2", "r: BFD session down for nbr 10.0.0.2"):
        check(log.count(text) == 1, f"{text}: {log.count(text)} times")
    cut(n2, "to-n1", False)
    lab.wait(works, 40, "all protocols after the repair")


def test_strict_bind(lab, a, b):
    """Sockets are bound to addresses, some of which exist only later."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"))
    conf = f'strict bind; accept ipv4 direct; interface "to-*" {{ {FAST} }}; neighbor 10.0.0.%d; neighbor 10.0.1.%d;'
    n1.start(a, config("1.1.1.1", conf % (2, 2)))
    n2.start(b, config("2.2.2.2", conf % (1, 1)))
    wait_state(lab, n1, "10.0.0.2")
    wait_state(lab, n2, "10.0.0.1")
    originals = {n: len(n.log()) for n, impl in ((n1, a), (n2, b)) if impl == "ref"}
    restarts = 0
    n1.ip("addr", "add", "10.0.1.1/24", "dev", "to-n2")
    n2.ip("addr", "add", "10.0.1.2/24", "dev", "to-n1")

    def are_up():
        # The original tries to bind just once, and the address may not be usable yet.
        nonlocal restarts
        for n, start in originals.items():
            log = n.log()
            if "bind: Cannot assign requested address" in log[start:]:
                originals[n] = len(log)
                restarts += 1
                n.cli("restart bfd1")
        return sessions(n1).get("10.0.1.2") == sessions(n2).get("10.0.1.1") == "Up"

    lab.wait(are_up, 15, "BFD sessions of the new addresses")
    if restarts:
        return f"{restarts} restarts of the original"


def test_vrf(lab, a, b):
    """Protocols in a VRF, with the same addresses as outside of it."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"), names=("red0", "red0"))
    lab.link(n1, n2, ("10.0.0.1/24", "10.0.0.2/24"), names=("blue0", "blue0"))
    for n, impl, peer in ((n1, a, 2), (n2, b, 1)):
        n.ip("link", "add", "red", "type", "vrf", "table", "10")
        n.ip("link", "set", "red", "up")
        n.ip("link", "set", "red0", "master", "red")
        inst = f'interface "*" {{ {FAST} }}; neighbor 10.0.0.{peer};'
        route = f"protocol static s {{ vrf \"red\"; ipv4; route 10.1.0.0/16 via 10.0.0.{peer} bfd; }}\n"
        n.start(impl, config(f"{peer}.0.0.0", f'vrf "red"; {inst}', route + f"protocol bfd bfd2 {{ vrf default; {inst} }}\n"))
    for n, peer in ((n1, 2), (n2, 1)):
        for proto, dev in (("bfd1", "red0"), ("bfd2", "blue0")):
            lab.wait(lambda: sessions(n, f"{proto} dev \"{dev}\"") == {f"10.0.0.{peer}": "Up"}, 15, f"session of {proto} at {n.name}")
        lab.wait(lambda: "10.1.0.0/16" in n.routes(), 5, "route in the VRF")
    # Only one of the paths fails.
    n2.ip("link", "set", "blue0", "down")
    lab.wait(lambda: sessions(n1, "bfd2").get("10.0.0.2") != "Up", 5, "failure outside of the VRF")
    check(sessions(n1, "bfd1") == {"10.0.0.2": "Up"}, "failure in the VRF")


def test_show(lab, a, b):
    """Both implementations print the same lines."""
    auth = 'authentication keyed sha1; password "secret";'
    n1, n2 = pair(lab, a, b, FAST + auth)
    for n in (n1, n2):
        lab.wait(lambda: details(n)["Remote Min TX interval"] == "0.100", 5, "end of the exchange")

    def shape(n, cmd):
        """Reply with digits replaced, as times and identifiers differ."""
        lines = []
        for c, t in n.cli(cmd):
            t = re.sub(r"10\.0\.0\.\d ?", "ADDR ", t)
            t = re.sub(r"to-n\d", "IFACE", t)
            t = re.sub(r"(discriminator: *|CSN: *)\d+", r"\1ID", t)
            lines.append((c, re.sub(r"\d", "9", t)))
        return lines

    for cmd in ("show bfd sessions", "show bfd sessions all", "show bfd sessions bfd1 address 10.0.0.0/24 dev \"to-*\"",
                "show bfd sessions address 10.0.1.0/24", "show bfd sessions ipv4 ipv6"):
        r1, r2 = shape(n1, cmd), shape(n2, cmd)
        check(r1 == r2, f"{cmd}:\n{r1}\n{r2}")
    d = details(n1)
    check((d["Min TX interval"], d["Min RX interval"], d["Multiplier"]) == ("0.100", "0.100", "4"), f"parameters: {d}")
    for n in (n1, n2):
        n.cli("disable bfd1")
        lab.wait(lambda: n.proto_state("bfd1")[0] == "down", 5, "end of the protocol")
    r1, r2 = (n.cli("show bfd sessions bfd1") for n in (n1, n2))
    check(r1 == r2, f"protocol which is down: {r1} {r2}")


def test_demand(lab, a, b):
    """Demand mode of one side: the other one is silent, but failures are found."""
    n1, n2 = pair(lab, a, b, FAST + "demand;", FAST)
    lab.wait(lambda: details(n1)["Demand mode"] == "Yes" and details(n2)["Remote Demand mode"] == "Yes", 5, "demand mode")
    lab.wait(lambda: "Transmit timer" not in details(n2), 5, "silence of the neighbor")
    watch = Watch(n1, n2)
    n1.cli("debug bfd1 { events, packets }")
    lab.wait(lambda: len(re.findall(r"Sending CTL to 10.0.0.2 \[Up P", n1.log())) > 4, 10, "verifications of the path")
    watch.check()
    cut(n2, "to-n1", True)
    wait_state(lab, n1, "10.0.0.2", "Down", 5)
    cut(n2, "to-n1", False)
    wait_state(lab, n1, "10.0.0.2")


test_demand.new_only = True


def test_ttl_security(lab, a, b):
    """Neighbors which are too far."""
    n1, r, n2 = lab.node("n1"), lab.node("r"), lab.node("n2")
    lab.link(n1, r, ("10.0.1.1/24", "10.0.1.9/24"))
    lab.link(r, n2, ("10.0.2.9/24", "10.0.2.2/24"))
    n1.ip("route", "add", "default", "via", "10.0.1.9")
    n2.ip("route", "add", "default", "via", "10.0.2.9")
    conf = f"multihop {{ {FAST} %s }}; neighbor %s multihop;"
    if b == "ref":
        n2.run("sh", "-c", "echo 255 > /proc/sys/net/ipv4/ip_default_ttl")
    tx = "" if b == "ref" else "ttl security tx only;"
    peer1, peer2 = "10.0.2.2 local 10.0.1.1", "10.0.1.1 local 10.0.2.2"
    n1.start(a, config("1.1.1.1", conf % ("ttl security hops 1;", peer1)))
    n2.start(b, config("2.2.2.2", conf % (tx, peer2)))
    lab.wait(lambda: "wrong TTL (254)" in n1.log(), 10, "refused packets")
    check(sessions(n1)["10.0.2.2"] == "Down", "session with a neighbor which is too far")
    n1.reconfigure(config("1.1.1.1", conf % ("ttl security hops 2;", peer1)))
    wait_state(lab, n1, "10.0.2.2")
    wait_state(lab, n2, "10.0.1.1")


test_ttl_security.new_only = True
