"""Independent UPDATE samples for the load receiver's final-state comparison."""

import unittest

from bgp_replay import apply_updates, decode
from netlab import Failure
from tools.bgp_wire import messages


def packet(body):
    return b"\xff" * 16 + (19 + len(body)).to_bytes(2, "big") + b"\x02" + body


def route(attributes, *, ipv6=False):
    attrs = bytes.fromhex(attributes)
    key = bytes.fromhex("2020010db8" if ipv6 else "18c00002")
    body = b"\0\0" + len(attrs).to_bytes(2, "big") + attrs + (b"" if ipv6 else key)
    data = packet(body)
    family = b"\0\2\1" if ipv6 else b"\0\1\1"
    return decode([data[:17], data[17:]], family)[0][key]


class Replay(unittest.TestCase):
    def test_partial_changes_the_result_even_where_illegal(self):
        for flags, value in [
            (0x40, "01 01 00"),                # ORIGIN
            (0x80, "04 04 00000001"),          # MED
            (0xc0, "08 04 fde80001"),          # rewritten community
            (0xc0, "10 08 0002fde800000001"),  # route target
            (0xc0, "11 06 020100011170"),      # AS4_PATH
            (0xc0, "12 08 00011170c0000201"),  # AS4_AGGREGATOR
        ]:
            with self.subTest(value=value):
                self.assertNotEqual(route(f"{flags:x} {value}"), route(f"{flags | 0x20:x} {value}"))
        self.assertEqual(route("e00804 fde80001"), route("f0080004 fde80001"))

    def test_mp_next_hop_changes_the_result(self):
        def path(hop):
            return route(f"800e1a 00020110 20010db80000000000000000000000{hop} 00 2020010db8", ipv6=True)

        self.assertNotEqual(path("01"), path("02"))

    def test_only_the_expected_prefix_can_be_announced_or_withdrawn(self):
        family = b"\0\1\1"
        known, other = bytes.fromhex("18c00002"), bytes.fromhex("18cb0071")
        attrs = bytes.fromhex("000e 40010100 400200 400304c0000201")
        initial = packet(b"\0\0" + attrs + known)

        def after(body):
            state = decode([initial], family)
            return apply_updates(messages(packet(body)), family, state, allowed={known})[0]

        self.assertEqual(after(b"\0\4" + known + b"\0\0"), {})
        with self.assertRaises(Failure):
            after(b"\0\4" + other + b"\0\0")
        with self.assertRaises(Failure):
            after(b"\0\4" + known + attrs + other)  # Same route count, wrong prefix.

    def test_incomplete_stream_is_not_an_empty_table(self):
        for data in (b"\xff", packet(bytes(4))[:-1], packet(b"\0"), packet(bytes.fromhex("00000003 c00804")),
                     packet(bytes.fromhex("00000000 180a")), packet(bytes.fromhex("00000007 800e04 00020110"))):
            with self.subTest(data=data), self.assertRaises(Failure):
                decode([data], b"\0\1\1")


if __name__ == "__main__":
    unittest.main()
