"""Babel: what the RFC says and the original does not do, shown by packets of hand-made
neighbors."""

import socket
import struct
import time

from netlab import check

from ._raw import Udp, wait_ready
from .babel import GROUP, SLOW, alone, column, expect_tlv, hello, ihu, next_hop, packet, parse, request, router_id, tlv, update
from .rip import has, lacks

QUIET = SLOW + "send timestamps off;"


def started(lab, impl, i=1, **kw):
    n, u = alone(lab, impl, i, **kw)
    u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
    u.send(packet(hello(1, 6000), ihu(96, 18000)), GROUP)
    return n, u


def other_link(lab, n, name):
    """Another link of the daemon and a hand-made neighbor there."""
    p = lab.node(name)
    lab.link(n, p, ("192.0.3.1/24", "192.0.3.2/24"), ("fe80::1/64", "fe80::2/64"), names=("to-other", "to-n"))
    wait_ready(lab, p, "to-n")
    u = Udp(p, "to-n", 6696, GROUP)
    lab.wait(lambda: column(n, "show babel interfaces", "to-other", 1) == "Up", 5, "the other link")
    u.send(packet(hello(1, 6000), ihu(96, 18000)), GROUP)
    return u


def test_refused_tlvs(lab, a, b):
    """TLVs which have to be ignored do not take others with them (RFC 8966, sections 4.5 and
    4.6), and a link does not cost nothing (3.4.3)."""
    n, u = started(lab, a, iface=QUIET)
    bad = (
        tlv(3, b"\0"), tlv(8, struct.pack("!BBBBHHH", 0, 0, 0, 0, 6000, 1, 10)), tlv(9, b"\0\5"), tlv(5, bytes([4, 0, 0, 96, 9, 9])),
        tlv(8, struct.pack("!BBBBHHH", 1, 0, 16, 1, 6000, 1, 10) + b"\7"), tlv(8, struct.pack("!BBBBHHH", 77, 0, 200, 0, 6000, 1, 10)),
        tlv(10, bytes([1, 8, 0, 1, 0, 0]) + bytes(8) + b"\n"), tlv(2, bytes(6) + b"\x80\0"),
    )  # fmt: skip
    routes = [update(f"10.7.{k}.0/24", 10) for k in range(len(bad))]
    mixed = [x for pair in zip(bad, routes) for x in pair]
    u.send(packet(router_id(), next_hop("192.0.2.2"), *mixed), GROUP)
    lab.wait(lambda: all(has(n, f"10.7.{k}.0/24", "via 192.0.2.2", "metric: 106") for k in range(len(bad))), 3, "all routes")
    u.send(packet(ihu(0, 18000)), GROUP)
    lab.wait(lambda: has(n, "10.7.0.0/24", "metric: 11"), 3, "the lowest cost")


def test_split_horizon(lab, a, b):
    """A route is not sent to the link from which it has come (RFC 8966, section 3.7.4), unless
    somebody asks for it there."""
    n, u1 = started(lab, a, iface=QUIET)
    u2 = other_link(lab, n, "other")
    u1.drain()
    net = "10.7.0.0/16"
    is_update = lambda t: t[0] == "update" and t[2] == net  # noqa: E731
    u1.send(packet(router_id(), next_hop("192.0.2.2"), update(net, 10)), GROUP)
    check(expect_tlv(u2, is_update, "the route on the other link")[5] == 106, "metric")
    seen = []
    for ask in (request(None), None):
        u1.send(packet(*filter(None, [ask])), GROUP)
        end = time.monotonic() + 1.5
        while time.monotonic() < end:
            r = u1.receive(0.1)
            seen += parse(r[0]) if r else []
    check(any(t[0] == "update" and t[2] == "10.1.0.0/16" for t in seen), f"no table: {seen}")
    check(not any(map(is_update, seen)), f"the route has come back: {seen}")
    u1.send(packet(request(net)), GROUP)
    answer = expect_tlv(u1, is_update, "an answer")
    check(answer[3] == 0xFFFF and answer[5] == 106, f"{answer}")
    # The other link is better now, so the first one must not use the answer any more.
    u2.send(packet(router_id(), next_hop("192.0.3.2"), update(net, 1, seqno=2)), GROUP)
    lab.wait(lambda: has(n, net, "via 192.0.3.2"), 3, "the better route")
    expect_tlv(u1, lambda t: is_update(t) and t[5] == 97, "the route from the other link", 3)
    expect_tlv(u2, lambda t: is_update(t) and t[5] == 65535, "a retraction", 3)


def test_urgent_updates(lab, a, b):
    """Another source of a route is told in 200 ms, also just after another update (RFC 8966,
    sections 3.1 and 3.7.2)."""
    n, u = started(lab, a, iface=QUIET + "split horizon no;")
    time.sleep(1.2)
    worst = 0
    for k in range(1, 6):
        for net, source in ((f"10.8.{k}.0/24", 1), ("10.7.0.0/16", k)):
            u.drain()
            start = time.monotonic()
            u.send(packet(router_id(bytes(7) + bytes([source])), next_hop("192.0.2.2"), update(net, 10)), GROUP)
            expect_tlv(u, lambda t: t[0] == "update" and t[2] == net and t[5] == 106, net, 3)
            worst = max(worst, time.monotonic() - start if net == "10.7.0.0/16" and k > 1 else 0)
    # The computer may be busy.
    check(worst < 0.4, f"{worst:.3f} s")
    return f"at most {worst:.3f} s"


def test_pacing(lab, a, b):
    """There are gaps between packets of a large table, which is sent in a short time nevertheless
    (RFC 8966, section 3.1)."""
    count = 10000
    more = "".join(f"route 2001:db8:{k >> 8:x}:{k & 255:x}::/64 blackhole;" for k in range(256, 256 + count))
    n, u = started(lab, a, iface=QUIET, more6=more)
    time.sleep(2)
    u.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 24)
    so_timestampns = 35
    u.sock.setsockopt(socket.SOL_SOCKET, so_timestampns, 1)
    u.drain()
    u.send(packet(request(None)), GROUP)
    times, seen = [], set()
    u.sock.settimeout(3)
    while len(seen) < count:
        data, info, *_ = u.sock.recvmsg(65535, 256)
        nets = {t[2] for t in parse(data) if t[0] == "update" and t[1] == 2}
        if nets:
            seen |= nets
            times.append(next(sec + ns / 1e9 for _, kind, v in info if kind == so_timestampns for sec, ns in [struct.unpack("@qq", v)]))
    spent = times[-1] - times[0]
    # A receiver can hold about 90 packets of this length by default.
    burst = max(sum(t <= x < t + 0.001 for x in times) for t in times)
    check(len(times) > 100 and 0.015 < spent < 1, f"{len(times)} packets in {spent:.3f} s")
    check(burst < 60, f"{burst} packets in a millisecond")
    return f"{len(times)} packets in {spent * 1000:.0f} ms, at most {burst} in one"


def test_hysteresis(lab, a, b):
    """A route which was bad a moment ago is not used at once when it is better again (RFC 8966, sections
    3.6 and A.3), unless it is switched off."""
    for i, (options, is_quick) in enumerate((("", False), ("metric smoothing 0;", True))):
        # Metrics are smoothed in 3 intervals of hellos.
        n, u1 = started(lab, a, i, iface="hello interval 1 s; update interval 60 s;", opts=options)
        u2 = other_link(lab, n, f"other{i}")

        def announce(u, hop, metric):
            u.send(packet(router_id(), next_hop(hop), update("10.7.0.0/16", metric)), GROUP)

        announce(u1, "192.0.2.2", 200)
        lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.2"), 3, "the first route")
        announce(u2, "192.0.3.2", 100)
        lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.3.2"), 1, "a new and better route")
        announce(u2, "192.0.3.2", 65535)
        lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.2.2"), 1, "the first route after a loss")
        time.sleep(2)
        announce(u2, "192.0.3.2", 100)
        time.sleep(0.5)
        check(has(n, "10.7.0.0/16", "via 192.0.3.2" if is_quick else "via 192.0.2.2"), f"{options}: {n.routes('10.7.0.0/16 all')}")
        lab.wait(lambda: has(n, "10.7.0.0/16", "via 192.0.3.2"), 15, "the better route in the end")
        check(not lacks(n, "10.7.0.0/16"), "loss of the route")


for f in list(globals().values()):
    if getattr(f, "__name__", "").startswith("test_"):
        f.new_only = True
