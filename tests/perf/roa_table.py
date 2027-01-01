#!/usr/bin/env python3
"""Load tests of the protocol RPKI and of filters which use its tables.

    roa_table.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--records 500000] [--routes 1000000] [--changes 1000]

The cache of validated records is a thread of this program.
"""

import ipaddress
import random
import struct
import threading

from benchmark import count
from bgp_table import networks
from phases import check, listen_in, parse_arguments, plan, run_loads, start_measured

SESSION = 77


def pdu(kind, field, body=b""):
    return struct.pack("!BBHI", 1, kind, field, 8 + len(body)) + body


def prefix(record, announce):
    address, length, limit, asn = record
    return pdu(4, 0, struct.pack("!BBBBII", announce, length, limit, 0, address, asn))


class Cache(threading.Thread):
    """RTR server (RFC 8210) with one client. Answers are prepared before they are needed."""

    def __init__(self, node, records):
        super().__init__(daemon=True)
        self.serial, self.changes, self.connection = 1, {}, None
        self.set_records(records)
        self.socket = listen_in(node, 3323)
        self.start()

    def end(self):
        return pdu(7, SESSION, struct.pack("!IIII", self.serial, 86400, 600, 172800))

    def set_records(self, records):
        self.all = pdu(3, SESSION) + b"".join(prefix(r, 1) for r in records)

    def change(self, records, removed, added):
        old = self.serial
        changes = pdu(3, SESSION) + b"".join([prefix(r, 0) for r in removed] + [prefix(r, 1) for r in added])
        self.set_records(records)
        self.serial += 1
        self.changes = {old: changes}
        self.connection.sendall(pdu(0, SESSION, struct.pack("!I", self.serial)))

    def run(self):
        while True:
            self.connection = self.socket.accept()[0]
            stream = self.connection.makefile("rb")
            while head := stream.read(8):
                _, kind, _, length = struct.unpack("!BBHI", head)
                body = stream.read(length - 8)
                if kind == 1 and struct.unpack("!I", body)[0] == self.serial:
                    self.connection.sendall(pdu(3, SESSION) + self.end())
                elif kind == 1 and struct.unpack("!I", body)[0] in self.changes:
                    self.connection.sendall(self.changes[struct.unpack("!I", body)[0]] + self.end())
                elif kind in (1, 2):
                    self.connection.sendall(self.all + self.end())


def make_records(nets, count):
    """Most networks have one or more records, some of them do not match."""
    rnd, records = random.Random(7), set()
    parsed = [(int(ipaddress.ip_address(n.split("/")[0])), int(n.split("/")[1])) for n in nets]
    while len(records) < count:
        address, length = rnd.choice(parsed)
        length = min(length, rnd.randrange(12, 25))
        asn = 65000 if rnd.random() < 0.8 else rnd.randrange(1, 400_000)
        records.add((address >> (32 - length) << (32 - length), length, rnd.choice([length, 24]), asn))
    return sorted(records)


def rpki(args, node, impl):
    """Records from a cache, checked by an import filter"""
    nets = networks(args.routes)
    records = make_records(nets, args.records)
    cache = Cache(node, records)
    config = (
        "router id 192.0.2.1; protocol device { scan time 3600; } roa4 table r4;\n"
        "protocol rpki cache { disabled; roa4 { table r4; }; remote 127.0.0.1 port 3323; }\n"
        "protocol static routes { disabled; ipv4 { import filter { if roa_check(r4, net, 65000) = ROA_INVALID then"
        " bgp_community.add((65000, 1)); accept; }; };\n" + "\n".join(f"route {n} blackhole;" for n in nets) + "}\n"
    )
    meter = start_measured(node, impl, config)
    meter.wait_idle()
    meter.restart()
    node.cli("enable cache")
    meter.wait_idle(1)
    check(count(node, table="r4") == len(records), "not all records")
    meter.report("records are loaded")
    node.cli("restart cache")
    meter.wait_idle(3)
    check(count(node, table="r4") == len(records), "not all records")
    meter.report("restart of the session")
    node.cli("enable routes")
    meter.wait_idle(1)
    invalid = count(node, "where bgp_community ~ [(65000, 1)]")
    meter.report("routes are checked")
    node.cli("reload in routes")
    meter.wait_idle(1)
    meter.report("reload of all routes")
    rnd = random.Random(8)
    removed = rnd.sample(records, args.changes)
    rest = sorted(set(records) - set(removed))
    cache.change(rest, removed, [])
    # Routes are checked again a moment after the change.
    meter.wait_idle(3)
    check(count(node, table="r4") == len(rest), "changes were not received")
    meter.report("some records removed")
    cache.change(records, [], removed)
    meter.wait_idle(3)
    check(count(node, table="r4") == len(records), "changes were not received")
    check(count(node, "where bgp_community ~ [(65000, 1)]") == invalid, "routes were not checked again")
    meter.report("they are added again")
    node.cli("disable cache")
    meter.wait_idle(3)
    check(count(node, table="r4") == 0, "records were not removed")
    meter.report("the session is closed")
    return [meter]


LOADS = {rpki: plan(
    "records are loaded", "restart of the session", "routes are checked", "reload of all routes",
    "some records removed", "they are added again", "the session is closed",
)}

if __name__ == "__main__":
    run_loads(parse_arguments(__doc__, LOADS, records=500_000, routes=1_000_000, changes=1000), LOADS)
