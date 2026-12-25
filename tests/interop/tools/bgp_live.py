"""BGP neighbors which receive all the time and remember what was announced to them.

Unlike `bgp_speaker.py`, nothing waits for an answer of the daemon: messages are
written in bursts of any size while others are being received, and a neighbor may stop
reading. Everything received is decoded strictly, by code independent of the daemon.
Commands are JSON lists, one per line of the input, each answered by one line:

    ["open", name, local, remote, asn, families, options]  keep a session open from now
    ["write", name, hex]   send octets, which may be any number of messages; they are
        lost when the session is not established
    ["close", name]        break the connection; it is opened again soon
    ["pause", name, bool]  stop or go on with receiving
    ["state"]              for each session, the present routes and what was wrong

Options are "add_path", "no_as4", "ext_messages", "role=<n>", "small" (small socket
buffers), "ext_next_hop" and "restarts" (graceful restart: after the end of a session,
the neighbor announces two of three routes again and then sends End-of-RIB) and "stale" (with
that, routes are stale at once as after a long time, RFC 9494). Requests for routes are
answered with those sent before.
"""

import json
import selectors
import socket
import struct
import sys
import time

OPEN, UPDATE, NOTIFICATION, KEEPALIVE, REFRESH = 1, 2, 3, 4, 5
# Lengths of addresses in bits
FAMILIES = {f"{afi}/{safi}": bits for afi, bits in ((1, 32), (2, 128)) for safi in (1, 2, 4, 128, 129)}


def message(kind, body):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def capability(code, value=b""):
    return bytes([code, len(value)]) + value


class Wrong(Exception):
    """The daemon has sent something invalid."""


def need(cond, what):
    if not cond:
        raise Wrong(what)


def networks(data, fam, add_path, withdrawn):
    """Path identifiers, networks, their labels, and all of it as it was received."""
    afi, safi = fam.split("/")
    while data:
        path, start = 0, data
        if add_path:
            need(len(data) > 4, "short path identifier")
            path, data = int.from_bytes(data[:4], "big"), data[4:]
        if safi == "133":
            head = 2 if data[0] >= 0xF0 else 1
            size = head + (int.from_bytes(data[:2], "big") & 0xFFF if head == 2 else data[0])
            need(len(data) >= size, "short rule")
            net, data = data[:size].hex(), data[size:]
            yield path, net, "", start[: len(start) - len(data)]
            continue
        if afi == "25":
            size = 2 + data[1]
            need(len(data) >= size, "short EVPN route")
            net, data = data[:size], data[size:]
            # The segment and labels are properties of the route, withdrawals have others.
            segment, end = (net[10:20], 32 + net[31] // 8) if net[0] == 2 else (b"", size)
            key = net[:10] + net[10 + len(segment) : end]
            yield path, key.hex(), (segment + net[end:]).hex(), start[: len(start) - len(data)]
            continue
        bits, size = data[0], 1 + (data[0] + 7) // 8
        need(len(data) >= size, "short network")
        net, data = data[1:size], data[size:]
        labels = ""
        if safi in ("4", "128"):
            if withdrawn:
                net, bits = net[3:], bits - 24
            else:
                end = False
                while not end:
                    need(bits >= 24, "no bottom of the label stack")
                    end, labels = net[2] & 1, labels + net[:3].hex()
                    net, bits = net[3:], bits - 24
        plain = bits - (64 if safi in ("128", "129") else 0)
        need(0 <= plain <= FAMILIES[fam], f"length {bits}")
        if plain % 8:
            need(net[-1] & (0xFF >> plain % 8) == 0, "bits behind the prefix")
        yield path, f"{net.hex()}/{plain}", labels, start[: len(start) - len(data)]


def attributes(data):
    """Flags, code, value and all octets of each attribute."""
    while data:
        flags, code = data[:2]
        head = 4 if flags & 0x10 else 3
        end = head + int.from_bytes(data[2:head], "big")
        need(len(data) >= end, f"attribute {code} is too long")
        yield flags, code, data[head:end], data[:end]
        data = data[end:]


def parts(body):
    """Withdrawn networks, attributes and announced networks of an UPDATE."""
    size = struct.unpack("!H", body[:2])[0]
    withdrawn, body = body[2 : 2 + size], body[2 + size :]
    size = struct.unpack("!H", body[:2])[0]
    need(2 + size <= len(body), "length of attributes")
    return withdrawn, body[2 : 2 + size], body[2 + size :]


class Session:
    def __init__(self, name, local, remote, asn, families, options):
        self.name, self.local, self.remote, self.asn = name, local, remote, asn
        self.families, self.options = families, options
        self.sock, self.next_try, self.is_paused = None, 0, False
        self.wrong, self.notes, self.count, self.sessions, self.sent = [], [], 0, 0, {}
        self.reset()

    def reset(self):
        self.inp, self.out = b"", b""
        self.is_up, self.rib, self.stale, self.marks = False, {}, {}, {}
        # Announced by us, with everything needed to do it again, now and in the last session
        self.sent, self.lost = {}, self.sent

    # Connection

    def open(self):
        caps = b"".join(capability(1, struct.pack("!HBB", *self.family(f, True))) for f in self.families)
        caps += capability(2) + capability(70)
        kept = b"".join(struct.pack("!HB", *self.family(f)) + b"\x80" for f in self.families)
        restart_time = b"\0\0" if "stale" in self.options else b"\0\x14"
        caps += capability(64, restart_time + kept if "restarts" in self.options else b"\0\0")
        if "stale" in self.options:
            caps += capability(71, b"".join(struct.pack("!HBBBH", *self.family(f), 0x80, 0, 60) for f in self.families))
        if "no_as4" not in self.options:
            caps += capability(65, struct.pack("!I", self.asn))
        if "add_path" in self.options:
            caps += capability(69, b"".join(struct.pack("!HB", *self.family(f)) + b"\3" for f in self.families))
        if "ext_messages" in self.options:
            caps += capability(6)
        if "ext_next_hop" in self.options:
            caps += capability(5, struct.pack("!HHH", 1, 1, 2))
        for o in self.options:
            if o.startswith("role="):
                caps += capability(9, bytes([int(o[5:])]))
        body = struct.pack("!BHH4s", 4, self.asn, 0, socket.inet_aton(self.local))
        return message(OPEN, body + bytes([len(caps) + 2, 2, len(caps)]) + caps)

    @staticmethod
    def family(text, for_mp=False):
        afi, safi = map(int, text.split("/"))
        return (afi, 0, safi) if for_mp else (afi, safi)

    def connect(self, sel):
        self.reset()
        self.sock = s = socket.socket()
        if "small" in self.options:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        s.settimeout(3)
        try:
            s.bind((self.local, 0))
            s.connect((self.remote, 179))
        except OSError as e:
            self.notes.append(repr(e))
            return self.drop(sel, 0.2)
        s.setblocking(False)
        self.out = self.open()
        self.interest(sel)

    def drop(self, sel, delay=0.3):
        if self.sock:
            if self.sock in sel.get_map():
                sel.unregister(self.sock)
            self.sock.close()
        self.reset()
        self.sock, self.next_try = None, time.monotonic() + delay

    def interest(self, sel):
        """Register the socket for what is wanted from it now."""
        if self.sock:
            wanted = (0 if self.is_paused else selectors.EVENT_READ) | (selectors.EVENT_WRITE if self.out else 0)
            if self.sock in sel.get_map():
                sel.unregister(self.sock)
            if wanted:
                sel.register(self.sock, wanted, self)

    def work(self, sel, events):
        try:
            if events & selectors.EVENT_WRITE and self.out:
                n = self.sock.send(self.out[:65536])
                self.out = self.out[n:]
            if events & selectors.EVENT_READ and not self.is_paused:
                data = self.sock.recv(65536)
                if not data:
                    return self.drop(sel)
                self.inp += data
                self.parse()
        except BlockingIOError:
            pass
        except OSError:
            return self.drop(sel)
        self.interest(sel)

    # Messages

    def parse(self):
        pos = 0
        while len(self.inp) - pos >= 19:
            head = self.inp[pos : pos + 19]
            size, kind = struct.unpack("!HB", head[16:])
            if len(self.inp) - pos < size:
                break
            body = self.inp[pos + 19 : pos + size]
            pos += size
            try:
                need(head[:16] == b"\xff" * 16, "marker")
                need(size <= (65535 if "ext_messages" in self.options else 4096), f"length {size}")
                self.message(kind, body)
            except (Wrong, IndexError, struct.error) as e:
                self.wrong.append(f"{e!r} in {kind} {body.hex()}"[:3000])
        self.inp = self.inp[pos:]

    def message(self, kind, body):
        if kind == OPEN:
            self.out += message(KEEPALIVE, b"")
        elif kind == KEEPALIVE:
            if not self.is_up:
                self.sessions += 1
                self.is_up = True
                if "restarts" in self.options:
                    self.come_back()
        elif kind == NOTIFICATION:
            self.notes.append(body.hex())
        elif kind == REFRESH:
            afi, what, safi = struct.unpack("!HBB", body)
            fam = f"{afi}/{safi}"
            if what == 1:
                self.stale[fam] = {k for k in self.rib if k[0] == fam}
            elif what == 2:
                need(fam in self.stale, "end of a refresh without its beginning")
                left = self.stale.pop(fam)
                need(not left, f"{len(left)} routes were not refreshed, {sorted(left)[:3]}")
                self.count += 1
            else:
                self.send_again(fam)
        elif kind == UPDATE:
            self.update(body)

    def update(self, body):
        withdrawn, attrs, nets = parts(body)
        if not withdrawn and not attrs and not nets:
            return self.mark("1/1")
        base, last, reach, unreach, has_hop = [], 0, None, None, False
        for flags, code, value, _ in attributes(attrs):
            if code == 14:
                need(reach is None, "MP_REACH_NLRI twice")
                reach = value
            elif code == 15:
                need(unreach is None, "MP_UNREACH_NLRI twice")
                unreach = value
            else:
                need(code > last, f"attribute {code} after {last}")
                last, has_hop = code, has_hop or code == 3
                # The length of the length is not important.
                base.append(f"{flags & 0xEF:02x} {code} {value.hex()}")
        add_path, seen = "add_path" in self.options, set()

        def change(fam, data, attrs):
            for path, net, labels, _ in networks(data, fam, add_path, attrs is None):
                key = (fam, path, net)
                need(key not in seen, f"{key} twice")
                seen.add(key)
                self.stale.get(fam, set()).discard(key)
                if attrs is None:
                    self.rib.pop(key, None)
                else:
                    self.rib[key] = [labels, *attrs] if labels else attrs

        change("1/1", withdrawn, None)
        if unreach is not None:
            fam = "{}/{}".format(*struct.unpack("!HB", unreach[:3]))
            need(fam in self.families, f"family {fam}")
            if len(unreach) == 3:
                need(not base and not reach and not nets, "end mark with something else")
                return self.mark(fam)
            change(fam, unreach[3:], None)
        if reach is not None:
            afi, safi, size = struct.unpack("!HBB", reach[:4])
            fam = f"{afi}/{safi}"
            need(fam in self.families, f"family {fam}")
            need(reach[4 + size] == 0, "reserved octet")
            need(len(reach) > 5 + size, "nothing is announced")
            need(not has_hop, "two next hops")
            change(fam, reach[5 + size :], [f"next hop {reach[4 : 4 + size].hex()}", *base])
        elif nets:
            need(has_hop, "no next hop")
            change("1/1", nets, base)
        else:
            need(not base, "attributes without networks")

    # Own routes

    def write(self, data):
        """Send messages and remember routes which are in them, up to the first wrong one."""
        self.out += data
        try:
            self.remember(data)
        except (Wrong, IndexError, struct.error):
            pass

    def remember(self, data):
        add_path = "add_path" in self.options
        while data[:16] == b"\xff" * 16:
            size, body = int.from_bytes(data[16:18], "big"), data[19:]
            body, data, kind = body[: size - 19], data[size:], data[18]
            if kind != UPDATE:
                continue
            withdrawn, attrs, nets = parts(body)
            attrs = list(attributes(attrs))
            others = b"".join(a[3] for a in attrs if a[1] not in (3, 14, 15))
            hop = b"".join(a[3] for a in attrs if a[1] == 3)
            withdrawn, announced = [("1/1", withdrawn)], [("1/1", hop, nets)]
            for _, code, value, _ in attrs:
                fam = "{}/{}".format(*struct.unpack("!HB", value[:3])) if code in (14, 15) else None
                if code == 15:
                    withdrawn.append((fam, value[3:]))
                elif code == 14:
                    size = 5 + value[3]
                    announced.append((fam, value[:size], value[size:]))
            for fam, nets in withdrawn:
                for path, net, *_ in networks(nets, fam, add_path, True):
                    self.sent.pop((fam, path, net), None)
            for fam, hop, nets in announced:
                for path, net, _, raw in networks(nets, fam, add_path, False):
                    self.sent[fam, path, net] = (others, hop, raw)

    def send_again(self, fam):
        """Answer a request for routes."""
        self.out += self.refresh_mark(fam, 1)
        self.announce(fam)
        self.out += self.refresh_mark(fam, 2)

    def come_back(self):
        """Finish a graceful restart."""
        self.sent = {k: v for i, (k, v) in enumerate(self.lost.items()) if i % 3}
        for fam in self.families:
            self.announce(fam)
            attrs = struct.pack("!BBB", 0x80, 15, 3) + struct.pack("!HB", *self.family(fam))
            self.out += message(UPDATE, b"\0" * 4 if fam == "1/1" else struct.pack("!HH", 0, len(attrs)) + attrs)

    def announce(self, fam):
        for (f, *_), (attrs, hop, net) in self.sent.items():
            if f != fam:
                continue
            nets = b""
            if hop[:2] == b"\x40\x03":
                attrs, nets = attrs + hop, net
            else:
                attrs += struct.pack("!BBH", 0x90, 14, len(hop + net)) + hop + net
            self.out += message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs + nets)

    def refresh_mark(self, fam, what):
        afi, safi = self.family(fam)
        return message(REFRESH, struct.pack("!HBB", afi, what, safi))

    def mark(self, fam):
        self.marks[fam] = self.marks.get(fam, 0) + 1

    def state(self):
        rib = {}
        for (fam, _, net), attrs in self.rib.items():
            rib.setdefault(f"{fam} {net}", []).append(attrs)
        return {
            "up": self.is_up and not self.out and not self.stale,
            "routes": {n: sorted(p) for n, p in rib.items()},
            "marks": self.marks,
            "wrong": self.wrong,
            "notes": self.notes,
            "sessions": self.sessions,
            "refreshes": self.count,
        }


def execute(sessions, sel, what, name=None, *args):
    if what == "state":
        return {n: s.state() for n, s in sessions.items()}
    if what == "open":
        sessions[name] = Session(name, *args)
        return None
    s = sessions[name]
    if what == "write" and s.is_up:
        s.write(bytes.fromhex(args[0]))
        s.interest(sel)
    elif what == "close" and s.sock:
        s.drop(sel)
    elif what == "pause":
        s.is_paused = args[0]
        s.interest(sel)
    return None


def main():
    sessions, sel, inp = {}, selectors.DefaultSelector(), b""
    sel.register(sys.stdin.buffer, selectors.EVENT_READ, None)
    while True:
        for key, events in sel.select(0.05):
            if key.data:
                if key.data.sock:
                    key.data.work(sel, events)
                continue
            data = sys.stdin.buffer.raw.read(1 << 20)
            if not data:
                return
            inp += data
            *lines, inp = inp.split(b"\n")
            for line in lines:
                answer = [execute(sessions, sel, *c) for c in json.loads(line)]
                print(json.dumps(answer), flush=True)
        for s in sessions.values():
            if not s.sock and time.monotonic() >= s.next_try:
                s.connect(sel)


if __name__ == "__main__":
    main()
