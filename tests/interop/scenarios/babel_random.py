"""Babel: random packets, valid and damaged ones, are understood in the same way by both
implementations."""

import ipaddress
import os
import random
import re
import struct

from netlab import check

from . import rounds
from .babel import GROUP, SLOW, alone, common_part, config, hello, ihu, next_hop, packet, parse, router_id, tlv

NETS = ("10.7.0.0/16", "10.7.1.0/24", "10.0.0.0/8", "0.0.0.0/0", "10.7.1.1/32", "2001:db8:7::/48", "2001:db8:7:1::/64", "2001:db8::/32", "::/0", "2001:db8:7:1::5/128")
IDS = tuple(bytes(7) + bytes([k]) for k in (5, 6, 7))


class Tlvs:
    """Generator of TLVs. What is different on purpose is left out: the flag with a router
    ID of an IPv4 network, unicast hellos and bits behind the length of a prefix. The original
    does not read behind a TLV which it refuses."""

    def __init__(self, seed):
        self.r = random.Random(seed)
        self.seqno = 1
        # The last number of a hello which was received for sure.
        self.received = 1

    def regular(self):
        """What keeps the link in use, until too many other hellos are lost behind damaged TLVs."""
        self.seqno += 4
        self.received = self.seqno
        return packet(*(hello(s, 65000) for s in range(self.seqno - 3, self.seqno + 1)), ihu(96, 65000))

    def net(self):
        """Encoding, length and octets."""
        n = ipaddress.ip_network(self.r.choice(NETS))
        ae = 2 if n.version == 6 else self.r.choice((1, 1, 1, 4))
        return ae, n.prefixlen, n.network_address.packed

    def update(self):
        r = self.r
        ae, length, octets = self.net()
        size = (length + 7) // 8
        omitted = r.choice((0, 0, 0, 1, 2, 4))
        flags = r.choice((0, 0x80)) | (0x40 if ae == 2 and r.random() < 0.1 else 0)
        metric = r.choice((0, 5, 96, 97, 200, 300, 1000, 65000, 65534, 65535, 65535))
        if omitted > size and r.random() < 0.9:
            omitted = 0
        body = struct.pack("!BBBBHHH", ae, flags, length, omitted, r.choice((6000, 6000, 65535)), r.choice((1, 1, 2, 3, 65535)), metric)
        return tlv(8, body + octets[omitted:size] + self.subtlvs())

    def subtlvs(self):
        r = self.r
        if r.random() < 0.85:
            return b""
        return r.choice((b"\0", b"\1\2\0\0", b"\x7f\1\0", b"\x80\3\x10\x20\1", b"\x80\1\0", b"\xff\0", b"\2\1\5", b"\0\0\1\0", b"\3\4\0\0\0\1", b"\1\5\0"))

    def one(self):
        r = self.r
        k = r.random()
        if k < 0.5:
            return self.update()
        if k < 0.6:
            return router_id(r.choice(IDS))
        if k < 0.68:
            return r.choice((next_hop("192.0.2.2"), next_hop("192.0.2.3"), next_hop("fe80::2"), next_hop("2001:db8:f::9"), tlv(7, b"\3\0" + bytes(7) + b"\7")))
        if k < 0.73:
            return ihu(r.choice((96, 96, 96, 50, 65535)), 65000)
        if k < 0.76:
            # A larger difference from the last received one means a new start of the neighbor. Its
            # old routes are retracted then, but the original keeps them.
            step = r.choice((1, 1, 1, 2, 5))
            if self.seqno + step > self.received + 16:
                return tlv(1, b"")
            self.seqno += step
            return tlv(4, struct.pack("!HHH", 0, self.seqno, 65000) + self.subtlvs())
        if k < 0.8:
            ae, length, octets = self.net()
            return tlv(9, bytes([ae, length]) + octets[: (length + 7) // 8] + self.subtlvs())
        if k < 0.84:
            ae, length, octets = self.net()
            head = struct.pack("!BBHBB", ae, length, r.choice((1, 2, 3, 4)), r.choice((0, 1, 2, 64)), 0)
            return tlv(10, head + r.choice(IDS) + octets[: (length + 7) // 8] + self.subtlvs())
        if k < 0.86:
            return tlv(8, struct.pack("!BBBBHHH", 0, 0, 0, 0, 6000, 1, 65535))
        if k < 0.93:
            return r.choice((b"\0", tlv(1, bytes(3)), tlv(99, b"abc"), tlv(16, bytes(16)), tlv(17, bytes(8)), tlv(3, b"\0\1"), tlv(2, bytes(6))))
        if k < 0.97:
            # Damaged at the end, so other TLVs of the packet stay as they are.
            t = bytearray(self.update())
            cut = r.randrange(1, len(t) - 2)
            t[1] = len(t) - 2 - cut
            return bytes(t[: len(t) - cut])
        return tlv(r.choice((2, 5, 6, 7, 9, 10)), bytes(r.randrange(20)))

    def packet(self):
        n = self.r.randrange(1, 14)
        start = [router_id(self.r.choice(IDS)), next_hop("192.0.2.2")] if self.r.random() < 0.8 else []
        return common_part(packet(*start, *(self.one() for _ in range(n))))


def test_packets(lab, a, b):
    """Nothing is exported, otherwise the results would depend on times of updates, which
    change feasibility. The number of necessary hellos is the default one of the original."""
    count = rounds("COUNT", 100)
    options = SLOW + "send timestamps off; limit 12;"
    ends = [alone(lab, impl, i, iface=options) for i, impl in enumerate((a, b), 1)]
    for n, _ in ends:
        n.reconfigure(re.sub("export where .*?;", "export none;", config(1, iface=options)))
    for _, u in ends:
        u.expect(lambda d, _: ("request", None) in parse(d), "the first packet")
        u.send(packet(hello(1, 65000), ihu(96, 65000)), GROUP)

    def view(n):
        text = n.show("show babel entries") + n.show("show babel neighbors")
        text += re.sub(r" +\S+$", "", n.show("show babel routes"), flags=re.M)
        text += n.show("show route table master4") + n.show("show route table master6")
        text = re.sub(r"[\d:]{8}\.\d+", "T", re.sub(r" +", " ", text))
        text = re.sub(r"\d+\.\d{3} (No|Yes)", "T", text)
        return sorted(text.splitlines())

    seed = int(os.environ.get("SEED", 1))
    generator, usable = Tlvs(seed), 0
    for k in range(count):
        packets = [generator.regular(), *(generator.packet() for _ in range(generator.r.randrange(1, 9)))]
        for p in packets:
            for _, u in ends:
                u.send(p, GROUP)
        def same():
            views = [view(n) for n, _ in ends]
            check(views[0] == views[1], "\n".join([f"seed {seed}, step {k}:", *(p.hex() for p in packets), *(f"{n}: {x}" for n, v, w in ((1, *views), (2, *views[::-1])) for x in v if x not in w)]))
            return True

        lab.wait(same, 2, "the same state")
        usable += "unicast [bb" in ends[0][0].show("show route all")
    # All routes have the same metric when the link is down, so less is compared then.
    check(usable * 4 > count, f"routes were usable only after {usable} steps of {count}")
    return f"usable routes after {usable} steps of {count}"


test_packets.differential = True
