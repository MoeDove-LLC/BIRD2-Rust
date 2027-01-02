"""RIP as RFCs want it, where the original does something else (branch `bird5`)."""

import hashlib
import hmac
import ipaddress
import signal
import struct
import time

from netlab import check

from .rip import FAST_DEMAND, Udp, alone, block4, config, has, header, lacks, pair, routes4, routes6, update


def test_demand_dead(lab, a, b):
    """A neighbor on a demand circuit which is gone is noticed when it does not acknowledge a
    change (RFC 2091 6.3). Its routes are removed after the timeout, and it is asked again."""
    n1, n2 = pair(lab, a, b, config(1, iface=FAST_DEMAND), config(2, iface=FAST_DEMAND))
    nets = ("10.2.0.0/16", "2001:db8:2::/48")
    lab.wait(lambda: all(has(n1, net) for net in nets) and has(n2, "10.1.0.0/16") and has(n2, "2001:db8:1::/48"), 15, "routes")
    # The last triggered update may be sent 5 s after the previous one.
    time.sleep(6)
    n2.stop(signal.SIGKILL)
    # Nobody has to say anything.
    end = time.monotonic() + 8
    while time.monotonic() < end:
        check(all(has(n1, net) for net in nets), "lost routes of a silent neighbor")
        time.sleep(0.3)
    n1.reconfigure(config(1, "route 10.1.1.0/24 blackhole;", "route 2001:db8:1:1::/64 blackhole;", iface=FAST_DEMAND))
    lab.wait(lambda: all(lacks(n1, net) for net in nets), 12, "removal of routes")
    n2.start(b, config(2, iface=FAST_DEMAND))
    lab.wait(lambda: all(has(n1, net) for net in nets) and has(n2, "10.1.1.0/24") and has(n2, "2001:db8:1:1::/64"), 15, "return of routes")


def test_demand_passive(lab, a, b):
    """An interface becomes passive while an update waits for its acknowledgement. Nothing is sent
    there any more, so a missing answer does not mean that the neighbor is gone."""
    n, u, _ = alone(lab, a, iface=FAST_DEMAND)
    lab.wait(lambda: n.show("show rip interfaces").count(" Up ") == 2, 5, "interfaces")
    u.send(update(10, 7, 1) + block4("10.7.0.0/16", 1), "192.0.2.1")
    u.expect(lambda d, _: d[0] == 11, "an acknowledgement")
    d = u.expect(lambda d, _: d[0] == 10 and d, "an update")
    n.reconfigure(config(1, iface=FAST_DEMAND + "passive;"))
    u.expect(lambda x, _: x[0] == 10 and len(x) == 8 and x[4:] != d[4:], "the farewell")
    end = time.monotonic() + 7
    while time.monotonic() < end:
        check(has(n, "10.7.0.0/16"), "lost routes")
        time.sleep(0.3)


def test_demand_next_hop(lab, a, b):
    """Routes on a demand circuit are always via this router (RFC 2091 5.3)."""
    third = "protocol static far { ipv4; route 10.99.0.0/16 via 192.0.2.3; } protocol static far6 { ipv6; route 2001:db8:99::/48 via fe80::3%'to-peer'; }"
    n, u4, u6 = alone(lab, a, iface="update time 60; garbage time 4;", extra=third)
    for iface, via4, via6 in (("", "192.0.2.3", "fe80::3"), ("demand circuit;", "0.0.0.0", "::")):
        n.reconfigure(config(1, iface=iface, extra=third))
        start = 8 if iface else 4
        for u, parse, net, via in ((u4, routes4, "10.99.0.0/16", via4), (u6, routes6, "2001:db8:99::/48", via6)):
            route = u.expect(lambda d, _: d[0] in (2, 10) and len(d) % 20 == start and parse(d, start).get(net), "the route")
            check(route == (1, 0, via), str(route))


def test_missing_masks(lab, a, b):
    """A mask of zero is a missing one (RFC 2453 4.3). Within our own network, whose mask is known, such an address may be
    that of a subnet (3.7), in routes and in requests of diagnostic programs."""
    nets = {"10.1.3.0": "10.1.3.0/24", "10.1.3.7": "10.1.3.7/32", "172.17.1.0": "172.17.1.0/32", "172.17.0.0": "172.17.0.0/16"}
    routes = "".join(f"route {n} blackhole;" for n in nets.values())
    n, u, _ = alone(lab, a, v4=("10.1.1.1/24", "10.1.1.2/24"), iface="update time 60;", more4=routes + "route 0.0.0.0/0 blackhole;")
    query = Udp(lab.nodes["p1"], "to-n", 520, "224.0.0.9", bind_port=0)

    def entries(addresses, metric):
        return b"".join(struct.pack("!HH", 2, 0) + ipaddress.ip_address(x).packed + struct.pack("!8xI", metric) for x in addresses)

    def ask():
        query.send(header(1) + entries([*nets, "10.1.4.0"], 0), "10.1.1.1")
        return query.expect(lambda d, _: d[0] == 2 and {net: r[0] for net, r in routes4(d).items()}, "an answer", 1)

    expected = {**{f"{x}/0": 1 for x in nets}, "10.1.4.0/0": 16}
    lab.wait(lambda: ask() == expected, 5, "an answer with all routes")
    n.reconfigure(config(1, iface="update time 60;"))
    lab.wait(lambda: all(lacks(n, net) for net in nets.values()), 5, "the end of static routes")
    u.send(header(2) + entries(nets, 1), "10.1.1.1")
    lab.wait(lambda: all(has(n, net, "via 10.1.1.2") for net in nets.values()), 5, "routes")
    check(lacks(n, "0.0.0.0/0"), "a default route")


def test_auth_4822(lab, a, b):
    """The length of authentication data, and long keys of HMAC (RFC 4822 2.1 and 2.5)."""
    n, u4, _ = alone(lab, a)
    key = b"0123456789abcdef" * 3  # longer than all codes which are used, but not than a block
    pad = b"\x87\x8f\xe1\xf3"

    def code(alg, form, data):
        if alg == "keyed md5":
            return hashlib.md5(data + key[:16]).digest()
        h = getattr(hashlib, alg.split()[1])
        ko = h(key).digest() if form == "hashed" else key
        return hmac.digest(ko, data + pad * (h().digest_size // 4), alg.split()[1])

    def packet(alg, form, seq, route):
        size = len(code(alg, form, b""))
        p = header(2) + struct.pack("!HHHBBIII", 0xFFFF, 3, 44, 1, size, seq, 0, 0) + block4(route, 1) + b"\xff\xff\0\1"
        return p + code(alg, form, p)

    for k, (alg, form, options) in enumerate((("keyed md5", "", ""), ("hmac sha1", "hashed", ""), ("hmac sha256", "hashed", ""), ("hmac sha256", "whole", "authentication long keys whole;"))):
        auth = f'authentication cryptographic; {options} password "{key.decode()}" {{ algorithm {alg}; }};'
        n.reconfigure(config(1, iface="update time 1;", iface4=auth))
        size = len(code(alg, form, b""))

        def is_right(d, _):
            return d[0] == 2 and len(d) > 48 and d[4:8] == b"\xff\xff\0\3" and d[11] == size and code(alg, form, d[:-size]) == d[-size:]

        u4.expect(is_right, f"a packet with {alg} {form}")
        # Both forms are accepted.
        for i, form in enumerate(("hashed", "whole")):
            route = f"10.{70 + k}.{i}.0/24"
            u4.send(packet(alg, form, 10 + k, route), "192.0.2.1")
            lab.wait(lambda: has(n, route), 5, f"a route from a packet with {alg} {form}")


def test_auth_change(lab, a, b):
    """Routers of a network which uses long keys are changed one after another."""
    auth = 'authentication cryptographic; password "0123456789abcdef0123456789abcdef0123" { algorithm hmac sha256; };'
    n1, n2 = pair(lab, a, "ref", config(1, iface4=auth), config(2, iface4=auth))
    lab.wait(lambda: has(n1, "10.2.0.0/16"), 15, "a route from the old form")
    lab.wait(lambda: "Authentication failed for 192.0.2.1 on to-n1 - wrong authentication code" in n2.log(), 15, "a message")
    text = "<WARN> r4: 192.0.2.2 on to-n2 uses long keys in another way than `authentication long keys` says, it may refuse our packets"
    check(n1.log().count(text) == 1, "a warning")
    n1.reconfigure(config(1, iface4="authentication long keys whole;" + auth))
    lab.wait(lambda: has(n2, "10.1.0.0/16"), 15, "a route to the original")


def test_last_key(lab, a, b):
    """The last key is used after its end, which is logged (RFC 4822 5.1). It is a decision of the
    administrator when routing stops instead."""
    end = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() + 6))
    keys = f'authentication cryptographic; password "abc" {{ id 7; to "{end}"; }};'
    fast = "update time 1; timeout time 3;"
    n1, n2 = pair(lab, a, a, config(1, iface=fast, iface4=keys), config(2, iface=fast, iface4=keys))
    lab.wait(lambda: has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16"), 5, "routes")
    text = "<AUTH> r4: No valid key for authentication on to-n2, the expired key 7 is used until there is another one"
    lab.wait(lambda: text in n1.log(), 10, "a message")
    check("<AUTH> r4: Authentication key 7 on to-n2 has expired" in n1.log(), "a message about the key")
    finish = time.monotonic() + 5
    while time.monotonic() < finish:
        check(has(n1, "10.2.0.0/16") and has(n2, "10.1.0.0/16"), "lost routes")
        time.sleep(0.3)
    n1.reconfigure(config(1, iface=fast, iface4="authentication fail secure;" + keys))
    lab.wait(lambda: lacks(n1, "10.2.0.0/16") and lacks(n2, "10.1.0.0/16"), 10, "the end of routing")


for t in (test_demand_dead, test_demand_passive, test_demand_next_hop, test_missing_masks, test_auth_4822, test_auth_change, test_last_key):
    t.new_only = True
