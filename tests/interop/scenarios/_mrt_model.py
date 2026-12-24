"""Strict decoder of MRT files written from RFC 6396 and RFC 8050."""

import ipaddress
import struct

from netlab import check
from scenarios._bmp_model import key_of
from bgp_speaker import networks

FAMILIES = {2: (1, 1), 3: (1, 2), 4: (2, 1), 5: (2, 2)}


class Reader:
    def __init__(self, data):
        self.data = data

    def take(self, n):
        check(len(self.data) >= n, f"{n} octets expected, {len(self.data)} are there")
        x, self.data = self.data[:n], self.data[n:]
        return x

    def num(self, n):
        return int.from_bytes(self.take(n), "big")


def records(path):
    r = Reader(open(path, "rb").read())
    while r.data:
        time, typ, sub, length = r.num(4), r.num(2), r.num(2), r.num(4)
        yield time, typ, sub, Reader(r.take(length))


def attributes(data, family, is_generic):
    """Attributes with the next hop in one form."""
    out, codes = [], []
    r = Reader(data)
    while r.data:
        flags, code = r.num(1), r.num(1)
        value = r.take(r.num(2 if flags & 0x10 else 1))
        codes.append(code)
        if code == 14:
            # Only the next hop with its length
            check(value and value[0] == len(value) - 1, f"MP_REACH_NLRI {value.hex()}")
            out.append(f"next hop {value[1:].hex()}")
        elif code == 3:
            check(len(value) == 4 and family[0] in (1, 25), "NEXT_HOP")
            out.append(f"next hop {value.hex()}")
        else:
            out.append(f"{flags & 0xEF:02x} {code} {value.hex()}")
        check(code != 15 and code != 17, f"attribute {code}")
    # The next hop in MP_REACH_NLRI is added after others.
    order = [c for c in codes if c != 14]
    check(len(set(codes)) == len(codes) and order == sorted(order), f"order of attributes {codes}")
    return sorted(out)


def table_dump(path):
    """Views in the file: pairs of the name and routes by family, network and path."""
    views, peers, sequence = [], None, 0
    for time, typ, sub, r in records(path):
        check(typ == 13, f"type {typ}")
        if sub == 1:
            r.num(4)
            name = r.take(r.num(2)).decode()
            peers = []
            for _ in range(r.num(2)):
                kind, _id = r.num(1), r.take(4)
                ip = ipaddress.ip_address(r.take(16 if kind & 1 else 4))
                peers.append((str(ip), r.num(4 if kind & 2 else 2)))
            check(not r.data, "data after the index of peers")
            if not views or views[-1][0] != name:
                views.append((name, {}))
            continue
        check(peers is not None, "records before the index of peers")
        number = r.num(4)
        check(number == sequence, f"sequence number {number} instead of {sequence}")
        sequence += 1
        add_path = sub >= 8
        kind = sub - 6 if add_path else sub
        if kind == 6:
            family = (r.num(2), r.num(1))
            n = next(networks(r.data, *family, False))
            r.take(len(n) // 2)
        else:
            check(kind in FAMILIES, f"subtype {sub}")
            family = FAMILIES[kind]
            size = r.num(1)
            n = f"{size:02x}" + r.take((size + 7) // 8).hex()
        net, labels = key_of(n, family)
        count = r.num(2)
        check(count > 0, "record without entries")
        for _ in range(count):
            peer, when = r.num(2), r.num(4)
            check(peer < len(peers) and time - 1000 < when <= time, f"peer {peer}, time {when} of a record made at {time}")
            path = r.num(4) if add_path else None
            attrs = attributes(r.take(r.num(2)), family, kind == 6)
            key = f"{net} from {peers[peer][0]} path {path}"
            check(key not in views[-1][1], f"{key} twice")
            views[-1][1][key] = [*attrs, f"labels {labels}"]
        check(not r.data, "data after the last entry")
    return views
