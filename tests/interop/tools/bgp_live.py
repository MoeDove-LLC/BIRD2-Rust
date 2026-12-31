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

from bgp_wire import KEEPALIVE, NOTIFICATION, OPEN, REFRESH, UPDATE, Wrong
from bgp_wire import attributes, capability, changes, family, header, message, messages, need, networks, open_message, parts


class Session:
    def __init__(self, name, local, remote, asn, families, options):
        self.name, self.local, self.remote, self.asn = name, local, remote, asn
        self.families, self.options = families, options
        self.sock, self.next_try, self.is_paused = None, 0, False
        self.wrong, self.notes, self.count, self.sessions = [], [], 0, 0
        self.lost = {}
        self.reset()

    def reset(self):
        self.inp, self.out = b"", b""
        self.is_up, self.rib, self.stale, self.marks = False, {}, {}, {}
        self.sent = {}

    # Connection

    def open(self):
        families = [family(f) for f in self.families]
        restart = b"\0\0"
        if "restarts" in self.options:
            if "stale" not in self.options:
                restart = b"\0\x14"
            restart += b"".join(struct.pack("!HBB", afi, safi, 0x80) for afi, safi in families)
        caps = capability(64, restart)
        if "stale" in self.options:
            caps += capability(71, b"".join(struct.pack("!HBBBH", afi, safi, 0x80, 0, 60) for afi, safi in families))
        extensions = capability(6) if "ext_messages" in self.options else b""
        if "ext_next_hop" in self.options:
            extensions += capability(5, struct.pack("!HHH", 1, 1, 2))
        return open_message(self.local, self.asn, families, self.options, caps, extensions)

    def connect(self, sel):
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
        # Failed connection attempts must not replace the last established session.
        if self.is_up and "restarts" in self.options:
            self.lost = self.sent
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
            try:
                size, kind = header(head, extended="ext_messages" in self.options)
            except Wrong as e:
                self.wrong.append(f"{e} in {head.hex()}")
                self.inp = b""
                return
            if len(self.inp) - pos < size:
                break
            body = self.inp[pos + 19 : pos + size]
            pos += size
            try:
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
        add_path, seen = "add_path" in self.options, set()
        for fam, data, attrs in changes(body, strict=True):
            need(fam in self.families, f"family {fam}")
            if not data:
                return self.mark(fam)
            for path, net, labels, _ in networks(data, fam, add_path, attrs is None):
                key = (fam, path, net)
                need(key not in seen, f"{key} twice")
                seen.add(key)
                self.stale.get(fam, set()).discard(key)
                if attrs is None:
                    self.rib.pop(key, None)
                else:
                    self.rib[key] = [labels, *attrs] if labels else attrs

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
        for kind, body in messages(data, extended="ext_messages" in self.options):
            if kind != UPDATE:
                continue
            withdrawn, attrs, nets = parts(body)
            attrs = list(attributes(attrs))
            others = b"".join(a[3] for a in attrs if a[1] not in (3, 14, 15))
            hop = b"".join(a[3] for a in attrs if a[1] == 3)
            withdrawn, announced = [("1/1", withdrawn)], [("1/1", None, hop, nets)]
            for flags, code, value, _ in attrs:
                fam = "{}/{}".format(*struct.unpack("!HB", value[:3])) if code in (14, 15) else None
                if code == 15:
                    withdrawn.append((fam, value[3:]))
                elif code == 14:
                    size = 5 + value[3]
                    announced.append((fam, flags, value[:size], value[size:]))
            for fam, nets in withdrawn:
                for path, net, *_ in networks(nets, fam, add_path, True):
                    self.sent.pop((fam, path, net), None)
            for fam, flags, hop, nets in announced:
                for path, net, _, raw in networks(nets, fam, add_path, False):
                    self.sent[fam, path, net] = (others, flags, hop, raw)

    def send_again(self, fam):
        """Answer a request for routes."""
        self.out += self.refresh_mark(fam, 1)
        self.announce(fam)
        self.out += self.refresh_mark(fam, 2)

    def come_back(self):
        """Finish a graceful restart."""
        self.sent = {k: v for i, (k, v) in enumerate(self.lost.items()) if i % 3}
        self.lost.clear()
        for fam in self.families:
            self.announce(fam)
            attrs = struct.pack("!BBB", 0x80, 15, 3) + struct.pack("!HB", *family(fam))
            self.out += message(UPDATE, b"\0" * 4 if fam == "1/1" else struct.pack("!HH", 0, len(attrs)) + attrs)

    def announce(self, fam):
        for (f, *_), (attrs, flags, hop, net) in self.sent.items():
            if f != fam:
                continue
            nets = b""
            if flags is None:
                attrs, nets = attrs + hop, net
            else:
                # Splitting one NLRI out never increases the original length.
                head = "!BBH" if flags & 0x10 else "!BBB"
                attrs += struct.pack(head, flags, 14, len(hop) + len(net)) + hop + net
            self.out += message(UPDATE, struct.pack("!HH", 0, len(attrs)) + attrs + nets)

    def refresh_mark(self, fam, what):
        afi, safi = family(fam)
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
