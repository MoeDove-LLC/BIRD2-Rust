"""Babel: defects of the original which are corrected here, shown by packets of a hand-made
neighbor. Run with `--baseline`, the messages tell which of them the original has."""

import hashlib
import hmac
import ipaddress
import re
import signal
import struct
import time

from netlab import Failure, check

from ._raw import Udp, no_generated_address, wait_ready
from .babel import GROUP, SLOW, alone, config, exchanged, hello, ihu, is_lost, next_hop, packet, parse, request, router_id, tlv, to_all_links, update
from .rip import has, pair

OWN_ID = bytes.fromhex("0000000001010101")
QUIET = SLOW + "send timestamps off;"


class Checks:
    """All checks are made even if some of them fail."""

    def __init__(self, lab):
        self.lab, self.failed = lab, []

    def __call__(self, cond, what):
        if not cond:
            self.failed.append(what)

    def wait(self, cond, timeout, what):
        try:
            self.lab.wait(cond, timeout, what)
        except Failure as e:
            self.failed.append(str(e))

    def expect(self, u, cond, what, timeout=3):
        """A TLV of the next packets."""
        try:
            return u.expect(lambda d, _: next((t for t in parse(d) if cond(t)), None), what, timeout)
        except Failure as e:
            self.failed.append(str(e))
            return None

    def finish(self):
        check(not self.failed, "\n".join(self.failed))


def route(net, metric=10, rid=None, **kw):
    """An update of an IPv4 network with everything before it."""
    return (router_id(rid) if rid else router_id()) + next_hop("192.0.2.2") + update(net, metric, **kw)


def started(lab, impl, i=1, **kw):
    n, u = alone(lab, impl, i, **kw)
    u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
    u.send(packet(hello(1, 6000), ihu(96, 18000)), GROUP)
    return n, u


def test_updates(lab, a, b):
    """Retractions, router IDs and host bits."""
    c = Checks(lab)
    n, u = started(lab, a, iface=QUIET + to_all_links(a))
    nets = [f"10.7.{k}.0/24" for k in range(6)]
    u.send(packet(*(route(x) for x in nets)), GROUP)
    c.wait(lambda: has(n, nets[5], "via"), 3, "routes")
    # The last router ID in the packet does not matter for a retraction.
    u.send(packet(route("10.8.0.0/16", rid=OWN_ID), update(nets[0], 65535)), GROUP)
    c.wait(lambda: is_lost(n, nets[0]), 2, "1: retraction behind our own router ID")
    # The ID is taken from the prefix.
    u.send(packet(next_hop("192.0.2.2"), update("10.7.7.7/32", 10, flags=0x40)), GROUP)
    c.wait(lambda: has(n, "10.7.7.7/32", "router_id: 00:00:00:00:0a:07:07:07"), 2, "18: router ID from an IPv4 prefix")
    u.send(packet(router_id(), next_hop("192.0.2.2"), tlv(8, struct.pack("!BBBBHHH", 1, 0, 12, 0, 6000, 1, 10) + bytes([172, 31]))), GROUP)
    c.wait(lambda: has(n, "172.16.0.0/12", "via"), 2, "19: prefix with host bits")
    c("bogus" not in n.log(), "19: message about a bogus prefix")
    # An update which cannot be used replaces the previous one.
    u.send(packet(route(nets[1], rid=OWN_ID)), GROUP)
    c.wait(lambda: is_lost(n, nets[1]), 2, "the neighbor uses our route now")
    # The whole table is asked for.
    u.drain()
    u.send(packet(request(None)), GROUP)
    c.expect(u, lambda t: t[0] == "update" and t[2] == nets[2] and t[5] == 106, "5: answer to a request for all routes")
    # Known, but it has no usable route.
    u.send(packet(route("10.9.0.0/16", 65500)), GROUP)
    c.wait(lambda: "10.9.0.0/16" in n.show("show babel entries"), 2, "the entry")
    u.send(packet(request("10.9.0.0/16")), GROUP)
    c.expect(u, lambda t: t[0] == "update" and t[2] == "10.9.0.0/16" and t[5] == 65535, "10: answer about an unusable route")
    # A much worse metric is announced soon.
    u.send(packet(route(nets[3], 1000, seqno=2)), GROUP)
    c.expect(u, lambda t: t[0] == "update" and t[2] == nets[3] and t[5] == 1096, "24: update with a much worse metric")
    c.finish()


def test_ip4_only(lab, a, b):
    """An instance without IPv6 and without extended next hops."""
    c = Checks(lab)
    conf = re.sub(r"ipv6 \{ import.*?\n", "\n", config(1, iface=QUIET + "extended next hop off;"))
    n, u = started(lab, a, conf=conf)
    u.send(packet(request("10.99.0.0/16")), GROUP)
    t = c.expect(u, lambda t: t[0] == "update" and t[2] == "10.99.0.0/16", "a retraction")
    c(t and t[1] == 1, f"9: encoding of a retraction: {t}")
    u.send(packet(route("10.7.0.0/16"), route("10.8.0.0/16")), GROUP)
    c.wait(lambda: has(n, "10.8.0.0/16", "via"), 3, "routes")
    u.send(packet(update(None, 65535)), GROUP)
    c.wait(lambda: is_lost(n, "10.7.0.0/16") and is_lost(n, "10.8.0.0/16"), 2, "2: retraction of all routes")
    c.finish()


def test_source_prefix(lab, a, b):
    """Retraction of an unknown source-specific network has its source prefix."""
    c = Checks(lab)
    conf = config(1, iface=QUIET).replace("ipv6 { import all;", "ipv6 sadr { table specific; import all;").replace("protocol babel", "ipv6 sadr table specific;\nprotocol babel")
    n, u = started(lab, a, conf=conf)
    prefix, source = (ipaddress.ip_address(x).packed[:6] for x in ("2001:db8:7::", "2001:db8:8::"))
    u.send(packet(tlv(9, bytes([2, 48]) + prefix + tlv(128, bytes([48]) + source))), GROUP)
    try:
        u.expect(lambda d, _: prefix + tlv(128, bytes([48]) + source) in d, "8: retraction with a source prefix", 3)
    except Failure as e:
        c(False, str(e))
    c.finish()


def test_lengths(lab, a, b):
    """Messages which do not fit into a packet."""
    c = Checks(lab)
    keys = "".join(f'password "abcd{k}" {{ algorithm hmac sha512; }};' for k in range(9))
    n, u = alone(lab, a, 1, iface=f"hello interval 1 s; tx length 560; authentication mac; {keys}")
    try:
        u.expect(lambda d, _: any(t[0] == "hello" for t in parse(d)), "a hello", 4)
    except Failure as e:
        c(False, f"12: {e}")
    try:
        c("babel" in n.show("show protocols bb").lower(), "12: the daemon does not answer")
    except Exception as e:
        c(False, f"12: the daemon does not answer: {type(e).__name__}")
    # Timestamps count too. The length is chosen so that the last IHU fits just without them.
    n, u = alone(lab, a, 2, iface="hello interval 1 s; update interval 60 s; tx length 604; send timestamps on;")
    for k in range(3, 123):
        lab.nodes["p2"].ip("addr", "add", f"fe80::{k:x}/64", "dev", "to-n", "nodad")
    stamped = tlv(4, struct.pack("!HHH", 0, 1, 6000) + tlv(3, struct.pack("!I", 5)))
    sizes = []
    for k in range(3, 123):
        u.sock.sendmsg([packet(stamped)], [(41, 50, ipaddress.ip_address(f"fe80::{k:x}").packed + struct.pack("@I", u.index))], 0, (GROUP, 6696, 0, u.index))
    end = time.monotonic() + 5
    while time.monotonic() < end:
        r = u.receive(end - time.monotonic())
        if r:
            sizes.append(len(r[0]) + 48)
    c(sizes and max(sizes) <= 604, f"11: length {max(sizes, default=0)} of 604")
    c(sizes and max(sizes) > 540, f"packets of at most {max(sizes, default=0)}")
    c.finish()


def test_round_trip_time(lab, a, b):
    """Large costs and limits."""
    c = Checks(lab)
    n, u = started(lab, a, iface=SLOW + "type tunnel; rtt cost 60000; rtt min 1 s; rtt max 101 s; rtt decay 256;")
    # Our hello is answered as if it had been sent 51 seconds before that.
    d, _ = u.expect(lambda d, s: (d, s) if d[4] == 4 and d[5] == 12 else None, "a hello with a timestamp", 70)
    sent = struct.unpack("!I", d[14:18])[0]
    then = time.monotonic()
    waited = lambda: int((time.monotonic() - then) * 1e6)
    stamp = lambda *v: tlv(3, struct.pack("!" + "I" * len(v), *(x & 0xFFFFFFFF for x in v)))
    now = waited()
    messages = tlv(4, struct.pack("!HHH", 0, 2, 6000) + stamp(now)) + tlv(5, struct.pack("!BBHH", 0, 0, 96, 18000) + stamp(sent - 51_000_000, 0))
    u.send(packet(messages, route("10.7.0.0/16", 0)), GROUP)
    # 96 and a half of 60000
    c.wait(lambda: has(n, "10.7.0.0/16", "via"), 3, "the route")
    metric = re.search(r"metric: (\d+)", str(n.routes("10.7.0.0/16 all")))
    c(metric and 30000 <= int(metric[1]) <= 30300, f"13: metric {metric and metric[1]}")
    c.finish()


def test_waiting_instance(lab, a, b):
    """An instance waits for an interface used by another one, and it needs to ask for a new
    route meanwhile."""
    c = Checks(lab)
    n, p1, p2 = lab.node("n1"), lab.node("p1"), lab.node("p2")
    for x in (n, p1, p2):
        no_generated_address(x)
    lab.link(n, p1, ("192.0.2.1/24", "192.0.2.2/24"), ("fe80::1/64", "fe80::2/64"), names=("to-peer", "to-n"))
    lab.link(n, p2, ("192.0.3.1/24", "192.0.3.2/24"), ("fe80::1/64", "fe80::2/64"), names=("to-other", "to-n"))
    wait_ready(lab, n, "to-peer")
    wait_ready(lab, n, "to-other")
    wait_ready(lab, p1, "to-n")
    first = """ipv4 table t4; protocol babel first { ipv4 { table t4; }; interface "to-other" { }; }"""
    n.start(a, "log stderr all; router id 1.1.1.1; protocol device { scan time 1; }\n" + first)
    lab.wait(lambda: "to-other" in n.show("show babel interfaces first"), 5, "the first instance")
    u = Udp(p1, "to-n", 6696, GROUP)
    n.reconfigure(config(1, iface=QUIET, extra=first))
    u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
    u.send(packet(hello(1, 6000), ihu(96, 18000), route("10.7.0.0/16")), GROUP)
    lab.wait(lambda: has(n, "10.7.0.0/16", "via"), 3, "the route")
    time.sleep(1.5)
    u.send(packet(update("10.7.0.0/16", 65535)), GROUP)
    c.expect(u, lambda t: t[0] == "seqno request", "3: request for a new route")
    time.sleep(0.5)
    c(n.proc.poll() is None, f"3: the daemon has crashed: {n.proc.poll()}")
    c.finish()


def test_late_interface(lab, a, b):
    """A change while no interface is up does not block later triggered updates."""
    c = Checks(lab)
    n, u = started(lab, a, iface=QUIET)
    n.reconfigure(config(1, iface=QUIET, ifs="none"))
    more = "route 10.1.1.0/24 blackhole;"
    n.reconfigure(config(1, more4=more, iface=QUIET, ifs="none"))
    time.sleep(0.5)
    n.reconfigure(config(1, more4=more, iface=QUIET))
    c.expect(u, lambda t: t[0] == "update" and t[2] == "10.1.1.0/24", "the table")
    time.sleep(1.2)
    n.reconfigure(config(1, more4=more + "route 10.1.2.0/24 blackhole;", iface=QUIET))
    c.expect(u, lambda t: t[0] == "update" and t[2] == "10.1.2.0/24", "4: a triggered update", 4)
    c.finish()


def test_slow_link(lab, a, b):
    """The kernel takes packets of a large table slowly. No packet is lost, not even when others
    have to be sent meanwhile."""
    c = Checks(lab)
    count = 20000
    more = "".join(f"route 2001:db8:{k >> 8:x}:{k & 255:x}::/64 blackhole;" for k in range(256, 256 + count))
    n, u = started(lab, a, iface=QUIET, more6=more)

    def lost():
        """On a busy computer, the kernel of the neighbor may lose something."""
        return int(re.search(r"Udp6RcvbufErrors\s+(\d+)", lab.nodes["p1"].run("cat", "/proc/net/snmp6"))[1])

    # Everything sent at the start has come.
    time.sleep(3)
    u.drain()
    lost_before = lost()
    n.run("env", "PATH=/usr/sbin:/sbin:/usr/bin:/bin", "tc", "qdisc", "replace", "dev", "to-peer", "root", "tbf", "rate", "2mbit", "burst", "20000", "limit", "10000000")
    u.send(packet(request(None)), GROUP)
    seen, answers, asked, start = set(), 0, 0, time.monotonic()
    while time.monotonic() < start + 15 and (len(seen) < count or answers < asked):
        if asked < 20 and time.monotonic() > start + 0.2 + asked * 0.1:
            asked += 1
            u.send(packet(tlv(2, struct.pack("!HHH", 0, asked, 20))), GROUP)
        r = u.receive(0.05)
        for t in parse(r[0]) if r else ():
            answers += t[0] == "ack"
            if t[0] == "update" and t[2] and t[5] == 0:
                seen.add(t[2])
    spent = time.monotonic() - start
    if lost() > lost_before:
        return
    c(len(seen) >= count, f"21: {len(seen)} networks of {count} in {spent:.1f} s")
    c(answers == asked, f"21: {answers} acknowledgements of {asked}")
    c(spent > 1, f"the link is not slow: {spent:.1f} s")
    c.finish()


class Signed:
    """Neighbor with authentication (RFC 8967)."""

    def __init__(self, u, key, addr="fe80::2"):
        self.u, self.key, self.addr = u, key, addr
        self.index, self.pc = b"first", 0

    def sign(self, to, *tlvs):
        self.pc += 1
        data = packet(*tlvs, tlv(17, struct.pack("!I", self.pc) + self.index))
        packed = [ipaddress.ip_address(x).packed + struct.pack("!H", 6696) for x in (self.addr, to)]
        return data + tlv(16, hmac.new(self.key, b"".join(packed) + data, hashlib.sha256).digest())

    def send(self, to, *tlvs):
        data = self.sign(to, *tlvs)
        self.u.send(data, to)
        return data

    def answer(self):
        """Wait for a challenge and answer it."""
        nonce = self.u.expect(lambda d, _: next((t[1] for t in parse(d) if t[0] == 18), None), "a challenge", 5)
        return self.send("fe80::1", tlv(19, nonce))


def test_replay(lab, a, b):
    """Recorded packets are refused, also the answer to a challenge. A new start of a neighbor
    is recognized by its index."""
    c = Checks(lab)
    n, u = alone(lab, a, iface=QUIET + 'authentication mac; password "abcd";')
    u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
    s = Signed(u, b"abcd")
    s.send(GROUP, hello(1, 6000))
    answer = s.answer()
    c.expect(u, lambda t: t[0] == "hello", "a hello after authentication")
    old = s.send(GROUP, hello(2, 6000), ihu(96, 18000), route("10.7.0.0/16"))
    lab.wait(lambda: has(n, "10.7.0.0/16", "via"), 3, "the route")
    c(" Yes " in n.show("show babel neighbors"), n.show("show babel neighbors"))
    s.send(GROUP, update("10.7.0.0/16", 65535))
    lab.wait(lambda: is_lost(n, "10.7.0.0/16"), 3, "the retraction")
    u.send(answer, "fe80::1")
    u.send(old, GROUP)
    time.sleep(0.5)
    c(not has(n, "10.7.0.0/16", "via"), "17: replayed packets are accepted")
    c(" No " in n.show("show babel neighbors"), "16: a refused packet is not shown")
    s.pc += 100
    s.send(GROUP, hello(3, 6000), route("10.7.0.0/16", seqno=2))
    lab.wait(lambda: has(n, "10.7.0.0/16", "via"), 3, "the route again")
    u.drain()
    # It has forgotten everything and its first packet was refused.
    s.index, s.pc = b"second", 0
    s.send(GROUP, hello(1, 6000), update(None, 65535))
    s.answer()
    c.wait(lambda: is_lost(n, "10.7.0.0/16"), 3, "routes from the time before a new start")
    c.finish()


def test_new_start(lab, a, b):
    """The numbers of hellos of a neighbor which was started again are not related to previous
    ones (RFC 8966, A.1). It does not remember its old routes, and may have lost its first packets."""
    c = Checks(lab)
    n, u = started(lab, a, iface=QUIET)
    u.send(packet(route("10.7.0.0/16")), GROUP)
    c.wait(lambda: has(n, "10.7.0.0/16", "via"), 3, "a route")
    u.send(packet(hello(2, 6000), hello(3, 6000), hello(5, 6000)), GROUP)
    lab.wait(lambda: "hello seqno 5 " in n.log(), 3, "hellos")
    c(has(n, "10.7.0.0/16", "via"), "the route after a lost hello")
    u.drain()
    u.send(packet(hello(500, 6000)), GROUP)
    c.expect(u, lambda t: t == ("request", None), "a request for routes after a new start")
    c.wait(lambda: is_lost(n, "10.7.0.0/16"), 2, "the route from the time before a new start")
    u.send(packet(ihu(96, 18000), route("10.7.0.0/16", seqno=2)), GROUP)
    c.wait(lambda: has(n, "10.7.0.0/16", "via"), 3, "the route which is sent again")
    c.finish()


def test_quick_authentication(lab, a, b):
    """Two routers with authentication know each other without waiting for regular hellos, also
    after a new start of one of them."""
    iface = 'hello interval 20 s; update interval 20 s; authentication mac; password "abcd";'
    n1, n2 = pair(lab, a, b, config(1, iface=iface), config(2, iface=iface))
    limit = 8 if a == b else 45
    lab.wait(lambda: exchanged(n1, n2), limit, "routes")
    n2.stop(signal.SIGKILL)
    time.sleep(0.5)
    n2.start(b, config(2, more4="route 10.2.1.0/24 blackhole;", iface=iface, opts="randomize router id;"))
    lab.wait(lambda: has(n1, "10.2.1.0/24", "via") and exchanged(n1, n2), limit, "routes after a new start")


for f in list(globals().values()):
    if getattr(f, "__name__", "").startswith("test_"):
        f.new_only = True
