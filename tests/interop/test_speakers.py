#!/usr/bin/env python3
"""Independent wire samples for the BGP, LDP and RSVP peers and live exchanges in namespaces."""

import io
import itertools
import math
import os
import random
import socket
import sys
import time
import unittest
from unittest.mock import Mock, patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "tools")]
import bgp_live  # noqa: E402
import bgp_speaker  # noqa: E402
import netlab  # noqa: E402
from scenarios import _ldp_speaker as ldp  # noqa: E402
from scenarios import _rsvp_speaker as rsvp  # noqa: E402


def octets(text):
    return bytes.fromhex(text)


class BgpEncoding(unittest.TestCase):
    """Feed the two observers hand-written UPDATE bodies, without the peer's encoder."""

    @staticmethod
    def frame(kind, text):
        data = octets(text)
        return b"\xff" * 16 + (19 + len(data)).to_bytes(2, "big") + bytes([kind]) + data

    @staticmethod
    def routes(family, *updates, add_path=False):
        args = ("192.0.2.1", "192.0.2.2", 65001, [family], ["add_path"] if add_path else [])
        peer, live = bgp_speaker.Session(*args), bgp_live.Session("peer", *args)
        found = {}
        for update in updates:
            peer.collect(found, octets(update))
            live.update(octets(update))
        return found, live.state()["routes"]

    def test_mp_attributes(self):
        def observe(head, hop="01"):
            return self.routes("2/1", f"0000 {head} 00020110 20010db80000000000000000000000{hop} 00 2020010db8")

        ordinary = observe("001d 800e1a")
        self.assertEqual(ordinary, observe("001e 900e001a"))
        for different in (observe("001d a00e1a"), observe("001d 800e1a", "02")):
            for before, after in zip(ordinary, different):
                self.assertNotEqual(before, after)

    def test_withdrawals(self):
        for family, announce, withdraw in [
            ("1/1", "0000 0007 400304 c0000201 18c00002", "0004 18c00002 0000"),
            ("2/1", "0000 001d 800e1a 00020110 20010db8000000000000000000000001 00 2020010db8",
             "0000 000b 800f08 000201 2020010db8"),
        ]:
            with self.subTest(family=family):
                self.assertTrue(all(self.routes(family, announce)))
                self.assertEqual(self.routes(family, announce, withdraw), ({}, {}))

        # A VPN withdrawal uses a different label and matches just one RD.
        reach = "0000 0023 800e20 0001800c 0000000000000000c0000201 00 70000641 "
        withdraw = "0000 0015 800f12 000180 70800000 0000fde800000001 c00002"
        peer, live = self.routes("1/128", reach + "0000fde800000001 c00002", reach + "0000fde800000002 c00002", withdraw)
        self.assertEqual([raw for raw, _ in peer.values()], ["1/128 700006410000fde800000002c00002"])
        self.assertEqual(list(live), ["1/128 0000fde800000002c00002/24"])

    def test_withdraw_only_one_path(self):
        first = "0000 0007 400304 c0000201 00000001 18c00002"
        second = "0000 0007 400304 c0000202 00000002 18c00002"
        remove = "0008 00000001 18c00002 0000"
        survivor = self.routes("1/1", second, add_path=True)
        self.assertTrue(all(survivor))
        self.assertEqual(self.routes("1/1", first, second, remove, add_path=True), survivor)

    def test_refresh_window(self):
        # The first UPDATE precedes BoRR. A different family is interleaved.
        records = (
            self.frame(2, "0000 0007 400304 c0000201 18c00001")
            + self.frame(5, "0001 01 01")
            + self.frame(2, "0000 001d 800e1a 00020110 20010db8000000000000000000000001 00 2020010db8")
            + self.frame(2, "0000 0007 400304 c0000201 18c00002")
            + self.frame(5, "0001 02 01")
        )
        peer = bgp_speaker.Session("192.0.2.1", "192.0.2.2", 65001, ["1/1", "2/1"], [])
        peer.sock = Mock(spec=socket.socket)
        peer.sock.recv.side_effect = io.BytesIO(records).read
        self.assertEqual(peer.routes([(1, 1)]), {"1/1 18c00002": ["40 3 c0000201"]})

    def test_reannounce_preserves_the_next_hop_attribute(self):
        # A long length field is legal on NEXT_HOP. Replay must not repair
        # deliberately invalid Partial flags in a test stimulus either.
        for family, body in [
            ("1/1", "0000 0008 50030004 c0000201 18c00002"),
            ("2/1", "0000 001d a00e1a 00020110 20010db8000000000000000000000001 00 2020010db8"),
        ]:
            live = bgp_live.Session("peer", "192.0.2.1", "192.0.2.2", 65001, [family], [])
            update = self.frame(2, body)
            live.remember(update)
            live.announce(family)
            self.assertEqual(live.out, update)

    def test_replay_after_failed_restart(self):
        live = bgp_live.Session("peer", "192.0.2.1", "192.0.2.2", 65001, ["1/1"], ["restarts"])
        keepalive = self.frame(4, "")
        attrs = "0000 0007 400304 c0000201 "
        live.inp = keepalive
        live.parse()
        live.write(self.frame(2, attrs + "18c00001 18c00002 18c00003"))
        sel = Mock(get_map=lambda: {})
        live.drop(sel)
        with patch("bgp_live.socket.socket") as sock:
            sock.return_value.connect.side_effect = [ConnectionRefusedError, None, None]
            live.connect(sel)
            live.connect(sel)
            live.drop(sel)  # TCP connected, but the BGP session never came up.
            live.connect(sel)
        self.assertEqual(live.out, live.open())
        live.inp = keepalive * 2
        live.parse()
        replay = self.frame(2, attrs + "18c00002") + self.frame(2, attrs + "18c00003")
        self.assertEqual(live.out, live.open() + replay + self.frame(2, "0000 0000"))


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
            ("02 0001 18 0a00", ldp.BAD_TLV_LENGTH),
            ("02 0002 81" + "00" * 17, ldp.MALFORMED_VALUE),
            ("02 0003 08 0a", ldp.UNSUPPORTED_FAMILY),
            ("01 02 0001 08 0a", ldp.MALFORMED_VALUE),
            ("", ldp.BAD_TLV_LENGTH),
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
        self.assertEqual((a.problems, b.problems), ([], []))

    def test_loops(self):
        """Labels which came in a circle are refused by a release for each network."""
        a, b, at_a, at_b = self.pair({"labels": {"10.3.0.0/16": 103}})
        b.wait(lambda: at_b.labels, "a label")
        b.loop_limit = 2
        networks = ["10.3.0.0/16", "10.4.0.0/16"]
        for more in (ldp.hop_count(255), ldp.path_vector("192.0.2.77", b.id), ldp.path_vector(*["192.0.2.77"] * 3)):
            at_a.send(ldp.mapping(networks, 103, more))
            for n in networks:
                m = at_a.expect(ldp.RELEASE)
                self.assertEqual((m[ldp.FEC], m[ldp.LABEL], m[ldp.STATUS].code), ([n], 103, ldp.LOOP_DETECTED))
        self.assertEqual((at_b.labels, a.problems, b.problems), ({}, [], []))

    def test_mistakes(self):
        """Every mistake has its answer, and only fatal ones end the session."""
        a, b, *_ = self.pair(both={"pause": 0.1, "retry": 0.1})
        for mistake in ldp.MISTAKES:
            with self.subTest(mistake.name):
                at_a, at_b = a.session(b.id), b.session(a.id)
                answer = ldp.check_mistake(at_a, mistake)
                # RFC 5561 8
                returned = [ldp.Tlv(0x0BAD, b"x")] if mistake.status == ldp.UNKNOWN_TLV else None
                self.assertEqual(answer and answer[ldp.RETURNED_TLVS], returned)
                if not mistake.survives:
                    at_b.wait_closed(mistake.status)

    def test_unexpected_answers(self):
        """The check of an answer finds what is wrong with it."""
        a, b, at_a, _ = self.pair()
        advisory, fatal = (next(m for m in ldp.MISTAKES if m.name == n) for n in ("an unknown TLV", "another version"))
        for mistake, reports, text in (
            (advisory._replace(status=ldp.UNKNOWN_FEC), True, "status 0x6 instead of 0xc"),
            (advisory._replace(survives=False), True, "the end of the session"),
            (advisory, False, "the answer to an unknown TLV"),
            (fatal._replace(survives=True), True, "an answer after another version"),
        ):
            b.reports = reports
            with self.assertRaisesRegex(netlab.Failure, text):
                ldp.check_mistake(at_a, mistake, timeout=0.5)

    def test_refused_sessions(self):
        for name, options, code in ldp.REFUSED:
            with self.subTest(name):
                a, b = self.speaker(0, pause=0.4, **options), self.speaker(1)
                # The pause between attempts grows.
                a.wait(lambda: len([s for s in a.sessions if s.state == ldp.CLOSED]) >= 3, "three attempts", 20)
                starts = [s.began for s in a.sessions[:3]]
                self.assertGreater(starts[1] - starts[0], 0.35)
                self.assertGreater(starts[2] - starts[1], 0.75)
                answers = [m for s in a.sessions[:3] for m in s.inbox if m.kind == ldp.NOTIFICATION]
                self.assertEqual([m[ldp.STATUS].code for m in answers], [code] * 3)
                returned = list(options["capabilities"][-1:]) if "capabilities" in options else None
                self.assertEqual(answers[0][ldp.RETURNED_TLVS], returned)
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
            ({}, lambda a, b: a.sessions[0].send(ldp.Message(ldp.WITHDRAW, [ldp.fec("10.0.0.0/8", "11.0.0.0/8")])), "several networks"),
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
        b.wait(lambda: b.problems, "the problem")
        # The same with a label which was replaced
        a.advertise("10.2.0.0/16", 101)
        a.advertise("10.3.0.0/16", 100)
        b.wait(lambda: len(b.problems) > 1, "the second problem")
        self.assertTrue(all("before its release" in p for p in b.problems), b.problems)

    def test_roles(self):
        """The side with the lower address connects against the rule."""
        b, a = self.speaker(1, waits=False), self.speaker(0, connects=False)
        at_a = a.session(b.id)
        self.assertEqual((at_a.is_active, b.session(a.id).is_active), (False, True))
        self.assertIn("has to wait", a.problems[0])
        self.assertEqual(b.problems, [])

    def test_wildcards(self):
        """RFC 5036 3.4.1 and RFC 5918 4 allow them in some messages only."""
        a, b, *_ = self.pair(both={"pause": 0.1, "retry": 0.1})
        for m in (ldp.mapping("*", 100), ldp.mapping("* ipv4", 100), ldp.request("*"), ldp.abort("* ipv4", 9)):
            at_a, at_b = a.session(b.id), b.session(a.id)
            at_a.send(m)
            at_b.wait_closed(ldp.MALFORMED_VALUE)
            at_a.wait_closed(ldp.MALFORMED_VALUE)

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
        a.stop(), b.stop()
        # The flag has no meaning in targeted Hellos, whose neighbor may be far away.
        a, b = (ldp.Speaker(own, n, targets=[other]) for own, n, other in zip(self.ADDRESSES, self.nodes, self.ADDRESSES[::-1]))
        self.addCleanup(a.stop)
        self.addCleanup(b.stop)
        plain = a.hello
        a.hello = lambda flags: plain(flags | ldp.GTSM)
        a.next_hello = 0
        b.session(a.id)
        self.assertEqual([x.gtsm for x in b.adjacencies.values()], [False])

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


class RsvpEncoding(unittest.TestCase):
    """Octets are written from the figures of RFC 2205, 2210 and 3209."""

    def check(self, made, value, octets_of_object):
        data = octets(octets_of_object)
        self.assertEqual(made.encode().hex(), data.hex())
        self.assertEqual(rsvp.Object(tuple(data[2:4]), data[4:]).value, value)

    def test_objects(self):
        self.check(rsvp.session("192.0.2.9", 7, "192.0.2.1"), ("192.0.2.9", 7, "192.0.2.1"), "0010 01 07 c0000209 0000 0007 c0000201")
        self.check(rsvp.hop("10.0.1.1", 5), ("10.0.1.1", 5), "000c 03 01 0a000101 00000005")
        self.check(rsvp.time_values(30), 30, "0008 05 01 00007530")
        self.check(rsvp.error_spec("10.0.1.1", *rsvp.LOOP, 1), ("10.0.1.1", 1, 24, 7), "000c 06 01 0a000101 01 18 0007")
        self.check(rsvp.style(rsvp.SE), rsvp.SE, "0008 08 01 00 000012")
        self.check(rsvp.sender_template("192.0.2.1", 3), ("192.0.2.1", 3), "000c 0b 07 c0000201 0000 0003")
        self.check(rsvp.filter_spec("192.0.2.1", 3), ("192.0.2.1", 3), "000c 0a 07 c0000201 0000 0003")
        self.check(rsvp.label(0x12345), 0x12345, "0008 10 01 00012345")
        self.check(rsvp.label_request(), 0x0800, "0008 13 01 0000 0800")
        self.check(rsvp.hello(rsvp.HELLO_ACK, 1, 2), (1, 2), "000c 16 02 00000001 00000002")

    def test_traffic(self):
        # RFC 2210 3.1 and 3.2.2: rate, burst and peak as floating numbers, then the two sizes of packets
        t = rsvp.Traffic(1000.0, 1000.0, math.inf, 20, 1500)
        numbers = "447a0000 447a0000 7f800000 00000014 000005dc"
        self.check(rsvp.traffic(rsvp.SENDER_TSPEC, t), t, "0024 0c 02 0000 0007 01 00 0006 7f 00 0005" + numbers)
        self.check(rsvp.traffic(rsvp.FLOWSPEC, t), t, "0024 09 02 0000 0007 05 00 0006 7f 00 0005" + numbers)

    def test_session_attribute(self):
        # RFC 3209 4.7: setup and hold priority, flags, length of the name, which is filled up to four octets
        self.check(rsvp.session_attribute("pe9-a", 5, 3, 4), (5, 3, 4, "pe9-a"), "0010 cf 07 05 03 04 05 7065392d 61000000")
        self.check(rsvp.session_attribute(groups=(1, 2, 4)), (7, 7, 0, ""), "0014 cf 01 00000001 00000002 00000004 07 07 00 00")

    def test_routes(self):
        # RFC 3209 4.3.3 and 4.4.1: type with the bit for loose steps, length, address, length of the prefix
        steps = [("10.0.1.2/32", False, None), ("192.0.2.0/24", True, None)]
        self.check(rsvp.explicit_route("10.0.1.2", "loose 192.0.2.0/24"), steps, "0014 14 01 01 08 0a000102 20 00 81 08 c0000200 18 00")
        records = [("10.0.1.2", None, 0), (None, 100, 1)]
        self.check(rsvp.record_route("10.0.1.2", 100), records, "0014 15 01 01 08 0a000102 20 00 03 08 01 01 00000064")

    def test_message(self):
        # RFC 2205 3.1.1: version and flags, type, checksum, TTL, reserved, length
        data = rsvp.Message(rsvp.HELLO, [rsvp.hello(rsvp.HELLO_REQUEST, 1, 0)], 1).encode()
        self.assertEqual(data[:2] + data[4:], octets("10 14 01 00 0014  000c 16 01 00000001 00000000"))
        self.assertEqual(rsvp.checksum(data), 0)
        self.assertEqual(rsvp.decode(data)[rsvp.HELLO_REQUEST], (1, 0))

    def test_damaged_messages(self):
        """Any octets give a message, an answer or nothing."""
        chance = random.Random(1)
        objects = [rsvp.session("192.0.2.9", 7, "192.0.2.1"), rsvp.hop("10.0.1.1", 5), rsvp.explicit_route("10.0.1.2", "loose 192.0.2.0/24")]
        objects += [rsvp.record_route("10.0.1.2", 100), rsvp.session_attribute("name"), rsvp.traffic(rsvp.SENDER_TSPEC, (1, 1, 1, 1, 1))]
        for _ in range(3000):
            data = bytearray(rsvp.Message(rsvp.PATH, chance.sample(objects, 4)).encode())
            data[2:4] = b"\0\0"
            for _ in range(chance.randint(1, 4)):
                data[chance.randrange(8, len(data))] = chance.randrange(256)
            try:
                m = rsvp.decode(bytes(data))
                rsvp.check_classes(m)
                _ = [o.value for o in m.objects]
            except (rsvp.Dropped, rsvp.Refused):
                pass


class Rsvp(Pair):
    def pair(self, **both):
        made = []
        for own, node, link in zip(self.ADDRESSES, self.nodes, self.LINK):
            made.append(rsvp.Speaker(own, node, {"eth0": link}, **both))
            self.addCleanup(made[-1].stop)
        return made

    def path(self, a, **options):
        return a.path(self.ADDRESSES[1], "eth0", self.LINK[1], **options)

    def test_lsp(self):
        """From its beginning over many refreshes to its end"""
        a, b = self.pair(refresh=0.5)
        b.labels = itertools.count(100)
        route = [self.LINK[1], f"loose {self.ADDRESSES[1]}"]
        one = self.path(a, route=route, record=True, flags=rsvp.LABEL_RECORDING | rsvp.SE_STYLE, name="one", rate=1000)
        two = self.path(a, tunnel=2)
        a.wait(lambda: one.label and two.label, "labels")
        self.assertEqual((one.label, one.style, two.label, two.style), (100, rsvp.SE, 101, rsvp.FF))
        self.assertEqual((one.route, two.route), ([(self.LINK[1], None, 0), (None, 100, 1)], []))
        [at_b, _] = b.reservations.values()
        self.assertEqual(at_b.message[rsvp.SESSION_ATTRIBUTE], (7, 7, 6, "one"))
        self.assertEqual(at_b.message[rsvp.SENDER_TSPEC], (1000, 1000, math.inf, 20, 1500))
        # The state would end after 2.6 seconds.
        time.sleep(4)
        self.assertEqual((one.label, two.label, len(b.reservations)), (100, 101, 2))
        # A reservation ends, then an LSP, then everything.
        b.release(at_b)
        a.wait(lambda: one.label is None, "ResvTear")
        self.assertEqual(two.label, 101)
        a.tear(one)
        b.wait(lambda: len(b.reservations) == 1, "PathTear")
        a.stop()
        b.wait(lambda: not b.reservations, "PathTear")
        self.assertEqual((a.problems, b.problems, a.dropped, b.dropped), ([], [], [], []))

    def test_wrong_tear(self):
        """ResvTear has to match the reservation."""
        r = rsvp
        a, b = self.pair()
        lsp = self.path(a)
        a.wait(lambda: lsp.label, "a label")
        [at_b] = b.reservations.values()
        for i, wrong in enumerate((r.style(r.SE), r.hop(self.LINK[1], 77)), 1):
            b.edit = lambda kind, objects: r.instead(objects, wrong) if kind == r.RESV_TEAR else objects
            b.release(at_b)
            a.wait(lambda: len(a.problems) == i, "the problem")
            self.assertIsNotNone(lsp.label)
            b.send_resv(at_b)

    def test_forgotten_state(self):
        a, b = self.pair(refresh=0.4)
        lsp = self.path(a)
        a.wait(lambda: lsp.label, "a label")
        b.refreshes = False
        a.wait(lambda: lsp.label is None, "the end of the reservation")
        self.assertEqual(len(b.reservations), 1)
        a.refreshes = False
        b.wait(lambda: not b.reservations, "the end of the path")

    def test_mistakes(self):
        a, b = self.pair()
        for i, mistake in enumerate(rsvp.MISTAKES, 1):
            with self.subTest(mistake.name):
                sender, receiver, to = (a, b, self.LINK[1]) if mistake.kind == rsvp.PATH else (b, a, self.LINK[0])
                sender.edit = lambda kind, objects: mistake.change(objects, to) if kind == mistake.kind else objects
                receiver.dropped.clear()
                sender.inbox.clear()
                lsp = self.path(a, lsp=i)
                is_used = lambda: lsp.label is not None
                if mistake.error:
                    answer = sender.expect(rsvp.PATH_ERR if sender is a else rsvp.RESV_ERR, mistake.name).message
                    self.assertEqual(answer[rsvp.ERROR_SPEC], (to, 0, *mistake.error))
                    # RFC 3209 4.3.6: the route from the unknown step on
                    returned = [(None, False, b"\x55\4\0\0"), (f"{to}/32", False, None)] if "unknown step" in mistake.name else None
                    self.assertEqual(answer[rsvp.EXPLICIT_ROUTE], returned)
                elif mistake.is_used:
                    a.wait(is_used, "a label")
                else:
                    receiver.wait(lambda: receiver.dropped, "nothing")
                self.assertEqual(is_used(), mistake.is_used)
                sender.edit = lambda kind, objects: objects
                # Both ends know the errors of LSPs which exist.
                if mistake.error in (rsvp.BAD_LABEL, rsvp.UNKNOWN_STYLE):
                    self.assertTrue(any(r.errors for r in b.reservations.values() if r.key.lsp == i))
                elif mistake.error and mistake.kind == rsvp.PATH:
                    self.assertEqual(len(lsp.errors), 1)
        self.assertEqual((a.problems, set(b.problems)), ([], {"objects of the message 1 are in another order (RFC 3209 3.1 and 3.2)"}))

    def test_hello(self):
        r = rsvp
        a, b = self.pair()
        a.say_hello("eth0", self.LINK[1])
        a.wait(lambda: a.neighbors, "an answer")
        self.assertEqual(a.neighbors[self.LINK[1]], (b.instance, a.instance))
        a.neighbors.clear()
        b.acknowledges = False
        a.say_hello("eth0", self.LINK[1])
        b.wait(lambda: b.neighbors[self.LINK[0]] == (a.instance, 0), "the request")
        self.assertEqual((a.neighbors, a.problems), ({}, []))
        # An answer to somebody else
        b.acknowledges = True
        b.edit = lambda kind, objects: [r.hello(r.HELLO_ACK, b.instance, 77)]
        a.say_hello("eth0", self.LINK[1])
        a.wait(lambda: a.problems, "the problem")
        self.assertIn("for the instance 77", a.problems[0])

    def test_noticed_problems(self):
        """What the RFC forbids without an answer to it"""
        r = rsvp
        low_ttl = lambda o: r.Message(r.PATH, o, 9).encode()
        for kind, change, text in (
            (r.PATH, low_ttl, "Send_TTL"),
            (r.PATH, lambda o: o[::-1], "another order"),
            (r.PATH, lambda o: r.instead(o, r.sender_template("192.0.2.77", 1)), "for the sender"),
            (r.RESV, lambda o: r.instead(o, r.hop("10.0.0.77", 1)), "with the hop"),
            (r.RESV, lambda o: r.instead(o, r.hop(self.LINK[1], 77)), "is not ours"),
            (r.RESV, lambda o: r.without(o, r.LABEL), "no label"),
            (r.RESV, lambda o: [*o, r.record_route(self.LINK[1])], "nobody wanted"),
            (None, None, "without router alert"),
            (None, "late", "between messages"),
        ):
            with self.subTest(text):
                a, b = self.pair(refresh=0.5)
                a.alerts = kind is not None or change is not None
                sender, receiver = (b, a) if kind == r.RESV else (a, b)
                if kind:
                    sender.edit = lambda k, objects: change(objects) if k == kind else objects
                lsp = self.path(a)
                if change == "late":
                    a.wait(lambda: lsp.label, "a label")
                    lsp.next_refresh = time.monotonic() + 1.8
                receiver.wait(lambda: any(text in p for p in receiver.problems), text)
                self.assertEqual(sender.problems, [])
                a.stop()
                b.stop()

    def test_silence(self):
        """Nothing is sent when it is not wanted."""
        a, b = self.pair()
        b.reserves = False
        lsp = self.path(a)
        m = b.expect(rsvp.PATH)
        self.assertEqual((m.source, m.target, m.ttl, m.has_alert), (self.ADDRESSES[0], self.ADDRESSES[1], 255, True))
        a.edit = lambda kind, objects: None
        a.send_path(lsp)
        b.reports = False
        a.edit = lambda kind, objects: [*objects, rsvp.explicit_route()]
        a.send_path(lsp)
        b.expect(rsvp.PATH)
        time.sleep(0.3)
        self.assertEqual((lsp.label, lsp.errors, b.inbox), (None, [], []))


if __name__ == "__main__":
    netlab.enter_namespace()
    unittest.main()
