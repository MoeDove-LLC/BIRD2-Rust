#!/usr/bin/env python3
"""Tests of the neighbors for LDP and RSVP made by hand: their encoding against the figures of the
RFCs, and one speaker against another in namespaces, where one of them breaks a rule."""

import os
import random
import socket
import sys
import time
import unittest

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import netlab  # noqa: E402
from scenarios import _ldp_speaker as ldp  # noqa: E402


def octets(text):
    return bytes.fromhex(text)


class Pair(unittest.TestCase):
    """Two nodes with one link and one speaker each. The first one has the higher address."""

    ADDRESSES = ("192.0.2.2", "192.0.2.1")
    LINK = ("10.0.0.2", "10.0.0.1")

    def setUp(self):
        self.lab = netlab.Lab({})
        self.addCleanup(self.lab.close)
        self.nodes = [self.lab.node(n) for n in ("a", "b")]
        self.lab.link(*self.nodes, tuple(f"{a}/24" for a in self.LINK), names=("eth0", "eth0"))
        for n, own, other, via in zip(self.nodes, self.ADDRESSES, self.ADDRESSES[::-1], self.LINK[::-1]):
            n.ip("addr", "add", f"{own}/32", "dev", "lo")
            n.ip("route", "add", f"{other}/32", "via", via, "src", own)
            self.lab.wait(lambda n=n: "state UP" in n.ip("link", "show", "dev", "eth0"), 10, "the link")


class LdpEncoding(unittest.TestCase):
    """Octets are written from the figures of RFC 5036."""

    def check(self, message, text):
        message.id = message.id or 0x01020304
        data = octets(text)
        self.assertEqual(message.encode().hex(), data.hex())
        [(decoded, wrong)] = ldp.decode_messages(data)
        self.assertIsNone(wrong)
        self.assertEqual(decoded, message)
        self.assertTrue(decoded.validate())
        return decoded

    def test_header(self):
        # 3.1: version, length without the first four octets, identifier of six octets
        data = ldp.pdu("192.0.2.1", ldp.Message(ldp.KEEPALIVE, id=7))
        self.assertEqual(data, octets("0001 000e c0000201 0000  0201 0004 00000007"))

    def test_hello(self):
        # 3.5.2: hold time, T, R and reserved bits; 0401 transport address, 0402 configuration number
        text = "0100 001c 01020304  0400 0004 000f c000  0401 0004 c0000201  0402 0004 00000009"
        tlvs = [ldp.Tlv(0x0400, octets("000fc000")), ldp.Tlv(0x0401, octets("c0000201")), ldp.Tlv(0x0402, octets("00000009"))]
        m = self.check(ldp.Message(ldp.HELLO, tlvs), text)
        self.assertEqual(m[ldp.HELLO_PARAMETERS], (15, ldp.TARGETED | ldp.WANTS_TARGETED))
        self.assertEqual((m[ldp.TRANSPORT], m[ldp.CONFIGURATION]), ("192.0.2.1", 9))

    def test_initialization(self):
        # 3.5.3: version, KeepAlive time, A and D, limit of the path vector, PDU length, receiver
        text = "0200 0016 01020304  0500 000e 0001 00b4 c0 20 1000 c0000202 0000"
        m = self.check(ldp.Message(ldp.INITIALIZATION, [ldp.Tlv(0x0500, octets("0001 00b4 c0 20 1000 c0000202 0000"))]), text)
        self.assertEqual(m[ldp.SESSION_PARAMETERS], (1, 180, ldp.ON_DEMAND | ldp.LOOP_DETECTION, 32, 4096, "192.0.2.2", 0))

    def test_addresses(self):
        # 3.4.3, 3.5.5, 3.5.6: address family 1 or 2, then addresses
        self.check(ldp.address("10.0.0.1", "10.0.1.1"), "0300 0012 01020304  0101 000a 0001 0a000001 0a000101")
        self.check(ldp.address_withdraw("2001:db8::1"), "0301 001a 01020304  0101 0012 0002 20010db8 00000000 00000000 00000001")

    def test_labels(self):
        # 3.4.1 and 3.5.7: element 2, address family, length, only used octets of the prefix; 3.4.2.1
        m = self.check(ldp.mapping("10.1.2.0/23", 100), "0400 0017 01020304  0100 0007 02 0001 17 0a0102  0200 0004 00000064")
        self.assertEqual((m[ldp.FEC], m[ldp.LABEL]), (["10.1.2.0/23"], 100))
        # Length zero has no octets.
        self.check(ldp.mapping(["0.0.0.0/0", "2001:db8::/29"], 3), "0400 001c 01020304  0100 000c 02000100 0200021d20010db8  0200 0004 00000003")
        # 3.5.7: identifier of the request 0600, 3.4.4 hops, 3.4.5 path vector
        more = [ldp.request_id(9), ldp.hop_count(2), ldp.path_vector("192.0.2.1", "192.0.2.2")]
        self.check(
            ldp.mapping("10.0.0.0/8", 16, *more),
            "0400 002e 01020304  0100 0005 02 0001 08 0a  0200 0004 00000010  0600 0004 00000009  0103 0001 02  0104 0008 c0000201 c0000202",
        )

    def test_other_label_messages(self):
        # 3.5.8 to 3.5.11; the wildcard is element 1 without a value
        self.check(ldp.request("10.0.0.0/8"), "0401 000d 01020304  0100 0005 02 0001 08 0a")
        self.check(ldp.withdraw("10.0.0.0/8", 16), "0402 0015 01020304  0100 0005 02 0001 08 0a  0200 0004 00000010")
        self.check(ldp.withdraw("*"), "0402 0009 01020304  0100 0001 01")
        self.check(ldp.release("*", 16), "0403 0011 01020304  0100 0001 01  0200 0004 00000010")
        self.check(ldp.abort("10.0.0.0/8", 9), "0404 0015 01020304  0100 0005 02 0001 08 0a  0600 0004 00000009")

    def test_notifications(self):
        # 3.4.6: E-bit and number, message and its type; U-bit only in other messages
        about = ldp.Message(ldp.MAPPING, id=5)
        self.check(ldp.notification(ldp.MALFORMED_VALUE, about), "0001 0012 01020304  0300 000a 80000008 00000005 0400")
        loop = ldp.release("10.0.0.0/8", 16, ldp.status(ldp.LOOP_DETECTED, 5, ldp.MAPPING, u=True))
        self.check(loop, "0403 0023 01020304  0100 0005 02 0001 08 0a  0200 0004 00000010  8300 000a 0000000b 00000005 0400")
        # RFC 5919 4 with the element of RFC 5918 6, whose length has one octet (erratum 2474)
        self.check(ldp.end_of_lib(), "0001 001b 01020304  0300 000a 0000002f 00000000 0000  0100 0005 05 02 02 0001")
        # RFC 5561 3: the first bit is the state
        self.assertEqual(ldp.capability(ldp.TYPED_WILDCARD).encode(), octets("850b 0001 80"))

    def test_refused_values(self):
        for data, code in (
            ("02 0001 21 0a00000000", ldp.MALFORMED_VALUE),
            ("02 0001 18 0a00", ldp.MALFORMED_VALUE),
            ("02 0002 81" + "00" * 17, ldp.MALFORMED_VALUE),
            ("02 0003 08 0a", ldp.UNSUPPORTED_FAMILY),
            ("01 02 0001 08 0a", ldp.MALFORMED_VALUE),
            ("", ldp.MALFORMED_VALUE),
            ("80", ldp.UNKNOWN_FEC),
        ):
            with self.assertRaises(ldp.Refused) as e:
                ldp.decode_fec(octets(data))
            self.assertEqual(e.exception.status, code, data)
        self.assertEqual(ldp.decode_fec(octets("02 0001 08 0a  05 02 02 0001")), ["* ipv4"])

    def test_damaged_messages(self):
        """Any octets give messages or `Refused`."""
        chance = random.Random(1)
        originals = [ldp.mapping("10.1.2.0/23", 100, ldp.hop_count(3)), ldp.end_of_lib(), ldp.address("10.0.0.1"), ldp.abort("10.0.0.0/8", 9)]
        for _ in range(3000):
            data = bytearray(b"".join(m.encode() for m in chance.sample(originals, 2)))
            for _ in range(chance.randint(1, 4)):
                data[chance.randrange(len(data))] = chance.randrange(256)
            try:
                for m, _ in ldp.decode_messages(bytes(data[: chance.randint(1, len(data))])):
                    m.validate()
            except ldp.Refused:
                pass


class Ldp(Pair):
    def speaker(self, i, **options):
        sp = ldp.Speaker(self.ADDRESSES[i], self.nodes[i], ["eth0"], **{"addresses": [self.LINK[i]], **options})
        self.addCleanup(sp.stop)
        return sp

    def pair(self, one=None, both=None):
        """Two speakers, the first one with special options, and their sessions."""
        a = self.speaker(0, **(both or {}), **(one or {}))
        b = self.speaker(1, **(both or {}))
        return a, b, a.session(b.id), b.session(a.id)

    def test_session(self):
        labels = {"192.0.2.2/32": 3, "10.7.0.0/16": 700}
        a, b, at_a, at_b = self.pair({"labels": labels}, {"hold": 3, "keepalive": 3})
        self.assertEqual((at_a.is_active, at_b.is_active), (True, False), "the higher address connects")
        b.wait(lambda: at_b.labels == labels and at_b.addresses == {self.LINK[0]}, "labels and addresses")
        at_b.expect(ldp.NOTIFICATION, "End-of-LIB", lambda m: m[ldp.STATUS].code == ldp.END_OF_LIB)
        # The hold and KeepAlive times pass several times without any news.
        time.sleep(7)
        self.assertEqual((a.sessions, b.sessions), ([at_a], [at_b]))
        self.assertEqual((at_a.state, at_b.state), (ldp.OPERATIONAL, ldp.OPERATIONAL))
        a.stop()
        at_b.wait_closed(ldp.SHUTDOWN)
        self.assertEqual((a.problems, b.problems), ([], []))

    def test_labels(self):
        a, b, at_a, at_b = self.pair({"labels": {"10.1.0.0/16": 100}})
        b.wait(lambda: at_b.labels, "a label")
        # Another label replaces the old one, which is released.
        a.advertise("10.1.0.0/16", 101)
        m = at_a.expect(ldp.RELEASE)
        self.assertEqual((m[ldp.FEC], m[ldp.LABEL]), (["10.1.0.0/16"], 100))
        # Requests are answered by a label with the identifier of the request, or by a reason.
        at_b.send(ldp.request("10.1.0.0/16"), ldp.request("10.9.0.0/16"))
        asked = b.last_id
        self.assertEqual(at_b.expect(ldp.MAPPING, where=lambda m: m.tlv(ldp.REQUEST_ID))[ldp.REQUEST_ID], asked - 1)
        no_route = at_b.expect(ldp.NOTIFICATION, where=lambda m: m[ldp.STATUS].code == ldp.NO_ROUTE)
        self.assertEqual((no_route[ldp.STATUS].message_id, no_route[ldp.REQUEST_ID]), (asked, asked))
        # All of them, by a typed wildcard, which ends with End-of-LIB
        at_b.send(ldp.request("* ipv4"))
        self.assertEqual(at_b.expect(ldp.MAPPING)[ldp.FEC], ["10.1.0.0/16"])
        at_b.expect(ldp.NOTIFICATION, where=lambda m: m[ldp.STATUS].code == ldp.END_OF_LIB)
        # An abort of a request which nobody has answered
        a.answers = False
        at_b.send(ldp.request("10.1.0.0/16"), ldp.abort("10.1.0.0/16", b.last_id + 1))
        aborted = at_b.expect(ldp.NOTIFICATION, where=lambda m: m[ldp.STATUS].code == ldp.REQUEST_ABORTED)
        self.assertEqual(aborted[ldp.REQUEST_ID], b.last_id - 1)
        # Ways to withdraw: one network, all of a family, everything
        a.withdraw("10.1.0.0/16")
        self.assertEqual(at_a.expect(ldp.RELEASE)[ldp.LABEL], 101)
        self.assertEqual((at_a.known, at_b.labels), ({}, {}))
        for element in ("* ipv4", "*"):
            a.advertise("10.2.0.0/16", 102)
            b.wait(lambda: at_b.labels, "a label")
            at_a.send(ldp.withdraw(element))
            self.assertEqual(at_a.expect(ldp.RELEASE)[ldp.FEC], [element])
            self.assertEqual((at_a.known, at_b.labels), ({}, {}))
        # A label which came in a circle is refused by its release.
        for more in (ldp.hop_count(255), ldp.path_vector("192.0.2.77", b.id)):
            at_a.send(ldp.mapping("10.3.0.0/16", 103, more))
            self.assertEqual(at_a.expect(ldp.RELEASE)[ldp.STATUS].code, ldp.LOOP_DETECTED)
        self.assertEqual((at_b.labels, a.problems, b.problems), ({}, [], []))

    def test_mistakes(self):
        """Every mistake has its answer, and only fatal ones end the session."""
        a, b, *_ = self.pair(both={"pause": 0.1, "retry": 0.1})
        for mistake in ldp.MISTAKES:
            with self.subTest(mistake.name):
                at_a, at_b = a.session(b.id), b.session(a.id)
                at_a.inbox.clear()
                at_a.send_raw(mistake.data(at_a))
                if mistake.status is not None:
                    answer = at_a.expect(ldp.NOTIFICATION, mistake.name, lambda m: m[ldp.STATUS].code != ldp.END_OF_LIB)
                    self.assertEqual(hex(answer[ldp.STATUS].code), hex(mistake.status))
                if mistake.survives:
                    at_a.send(ldp.request("* ipv4"))
                    at_a.expect(ldp.NOTIFICATION, "End-of-LIB", lambda m: m[ldp.STATUS].code == ldp.END_OF_LIB)
                else:
                    at_b.wait_closed(mistake.status)

    def test_refused_sessions(self):
        for name, options, code in ldp.REFUSED:
            with self.subTest(name):
                a, b = self.speaker(0, pause=0.4, **options), self.speaker(1)
                # The pause between attempts grows.
                a.wait(lambda: len([s for s in a.sessions if s.state == ldp.CLOSED]) >= 3, "three attempts", 20)
                starts = [s.began for s in a.sessions[:3]]
                self.assertGreater(starts[1] - starts[0], 0.35)
                self.assertGreater(starts[2] - starts[1], 0.75)
                answers = [m[ldp.STATUS].code for s in a.sessions[:3] for _, m in s.inbox if m.kind == ldp.NOTIFICATION]
                self.assertEqual(answers, [code] * 3)
                a.stop()
                b.stop()

    def test_beginning_of_sessions(self):
        # A message which is not allowed there, also when it might be ignored later
        a, b = self.speaker(0, connects=False, pause=0.1), self.speaker(1, accepts=False, patience=2)
        b.wait(lambda: b.adjacencies, "a neighbor")
        a.connects = True
        at_a = a.session(b.id, ldp.OPENREC)
        at_a.send(ldp.Message(0x0BAD, u=True))
        at_a.wait_closed(ldp.SHUTDOWN)
        # Nobody waits for ever.
        b.session(a.id, ldp.OPENREC).wait_closed(ldp.SHUTDOWN)
        # A router which has not sent any Hello
        b.accepts, a.sends_hellos = True, False
        b.adjacencies.clear()
        b.hello_patience = 0.5
        a.session(b.id, ldp.CLOSED)
        a.wait(lambda: any(s.reason == ldp.NO_HELLO for s in a.sessions), "No Hello")

    def test_silence(self):
        a, b, at_a, at_b = self.pair({"sends_keepalives": False}, {"keepalive": 1})
        at_a.wait_closed(ldp.KEEPALIVE_EXPIRED)
        a.stop(), b.stop()
        a, b, at_a, at_b = self.pair(both={"hold": 1})
        a.sends_hellos = False
        at_a.wait_closed(ldp.HOLD_EXPIRED)

    def test_noticed_problems(self):
        """What the RFC forbids without an answer to it"""
        for options, act, text in (
            ({"sends_addresses": False, "labels": {"10.0.0.0/8": 16}}, None, "labels before addresses"),
            ({"hello_ttl": 2}, None, "TTL 2"),
            ({"init": {"flags": 1}}, None, "reserved bits"),
            ({"init": {"loop_limit": 5}}, None, "path vector limit"),
            ({}, lambda a, b: (setattr(a, "transport", "10.0.0.2"), setattr(a, "next_hello", 0)), "different transport"),
            ({"hold": 3}, lambda a, b: setattr(a, "next_hello", a.next_hello + 1.5), "between Hellos"),
        ):
            with self.subTest(text):
                a, b, at_a, at_b = self.pair(options)
                act and act(a, b)
                b.wait(lambda: any(text in p for p in b.problems), text)
                self.assertEqual(a.problems, [])
                a.stop()
                b.stop()

    def test_label_used_too_early(self):
        a, b, at_a, at_b = self.pair({"labels": {"10.1.0.0/16": 100}})
        b.wait(lambda: at_b.labels, "a label")
        b.releases = False
        a.withdraw("10.1.0.0/16")
        a.advertise("10.1.0.0/16", 100)
        b.wait(lambda: at_b.labels, "the same label for the same network")
        self.assertEqual(b.problems, [])
        a.advertise("10.2.0.0/16", 100)
        b.wait(lambda: any("before its release" in p for p in b.problems), "the problem")

    def test_unwanted_end_of_lib(self):
        a, b, at_a, at_b = self.pair({"capabilities": ()})
        self.assertFalse(at_b.gets_end_of_lib)
        at_b.send(ldp.end_of_lib())
        a.wait(lambda: a.problems, "the problem")
        self.assertIn("End-of-LIB", a.problems[0])

    def test_targeted(self):
        """Hellos to an address instead of a link, which only configured routers accept"""
        a = ldp.Speaker(self.ADDRESSES[0], self.nodes[0], targets=[self.ADDRESSES[1]])
        b = ldp.Speaker(self.ADDRESSES[1], self.nodes[1])
        self.addCleanup(a.stop)
        self.addCleanup(b.stop)
        time.sleep(0.5)
        self.assertEqual(b.adjacencies, {})
        b.targets.append(self.ADDRESSES[0])
        a.next_hello = 0
        a.session(b.id)
        self.assertEqual(list(a.adjacencies), [(b.id, self.ADDRESSES[1])])

    def test_ttl_security(self):
        """RFC 6720: packets with a lower TTL are not received when both have the flag."""
        a, b, at_a, at_b = self.pair(both={"keepalive": 1})
        at_a.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 254)
        at_a.wait_closed()
        a.stop(), b.stop()
        a, b, at_a, at_b = self.pair({"gtsm": False}, {"keepalive": 1})
        at_a.sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 254)
        time.sleep(2.5)
        self.assertEqual(at_b.state, ldp.OPERATIONAL)

    def test_password(self):
        a, b, *_ = self.pair(both={"password": "secret"})
        a.stop(), b.stop()
        a, b = self.speaker(0, password="secret"), self.speaker(1, password="another")
        with self.assertRaises(netlab.Failure):
            a.session(b.id, timeout=3)

    def test_slow_reader(self):
        """A neighbor which stops reading gets everything later."""
        a, b, at_a, at_b = self.pair()
        at_b.is_reading = False
        labels = {f"10.{i >> 8}.{i & 255}.0/24": 1000 + i for i in range(5000)}
        at_a.send(*(ldp.mapping(*x) for x in labels.items()))
        self.assertEqual(at_b.labels, {})
        at_b.is_reading = True
        b.wait(lambda: at_b.labels == labels, "all labels")

    def test_options(self):
        with self.assertRaises(TypeError):
            ldp.Speaker("192.0.2.9", no_such_option=True)


if __name__ == "__main__":
    netlab.enter_namespace()
    unittest.main()
