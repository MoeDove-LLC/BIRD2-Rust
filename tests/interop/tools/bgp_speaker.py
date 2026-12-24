"""BGP neighbor made of raw messages, for tests of UPDATE messages.

It is a process in the namespace of a node which obeys commands, one JSON list per
line of its input, and answers each of them with one line:

    ["open", name, local, remote, asn, families, options]   open a session
    ["send", name, [message, ...]]  send UPDATEs (bodies in hexadecimal digits),
        then wait until they are processed; the answer is null or the NOTIFICATION
    ["routes", name, [family, ...]] ask for all routes; the answer has the attributes
        of each network
    ["clean", name, [family, ...]]  withdraw everything sent before
    ["together", [command, ...]]    commands for different sessions at the same time
    ["sequence", [command, ...]]    commands one after another, within "together"

A family is "<afi>/<safi>". Options are "add_path", "no_as4", "role=<n>".
"""

import json
import socket
import struct
import sys
import time
from concurrent.futures import ThreadPoolExecutor

OPEN, UPDATE, NOTIFICATION, KEEPALIVE, REFRESH = 1, 2, 3, 4, 5
BEGIN, END = 1, 2


def message(kind, body):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), kind) + body


def capability(code, value=b""):
    return bytes([code, len(value)]) + value


def family(text):
    afi, safi = text.split("/")
    return int(afi), int(safi)


class Closed(Exception):
    pass


class Session:
    def __init__(self, local, remote, asn, families, options):
        self.local, self.remote, self.asn = local, remote, asn
        self.families, self.options = [family(f) for f in families], options
        self.sock = None
        self.closed = None

    def capabilities(self):
        caps = b"".join(capability(1, struct.pack("!HBB", a, 0, s)) for a, s in self.families)
        caps += capability(2) + capability(70) + capability(6)
        if "no_as4" not in self.options:
            caps += capability(65, struct.pack("!I", self.asn))
        if "add_path" in self.options:
            caps += capability(69, b"".join(struct.pack("!HBB", a, s, 3) for a, s in self.families))
        for o in self.options:
            if o.startswith("role="):
                caps += capability(9, bytes([int(o[5:])]))
        return caps

    def connect(self, patience=30):
        """The daemon refuses connections for a while after an error."""
        end = time.monotonic() + patience
        while True:
            try:
                self.try_connect()
                return
            except (OSError, Closed) as e:
                self.close()
                if time.monotonic() > end:
                    raise SystemExit(f"cannot connect from {self.local}: {e} {self.closed}")
                time.sleep(0.1)

    def try_connect(self):
        self.closed = None
        self.sock = socket.create_connection((self.remote, 179), 5, (self.local, 0))
        self.sock.settimeout(8)
        caps = self.capabilities()
        asn = min(self.asn, 23456) if self.asn > 65535 else self.asn
        params = bytes([2, len(caps)]) + caps
        # The hold time of zero means that there are no keepalives.
        body = struct.pack("!BHH4sB", 4, asn, 0, socket.inet_aton(self.local), len(params)) + params
        self.sock.sendall(message(OPEN, body))
        while self.receive()[0] != KEEPALIVE:
            pass
        self.sock.sendall(message(KEEPALIVE, b""))

    def close(self):
        if self.sock:
            self.sock.close()
        self.sock = None

    def read(self, n):
        data = b""
        while len(data) < n:
            x = self.sock.recv(n - len(data))
            if not x:
                raise Closed
            data += x
        return data

    def receive(self):
        """The next message except for keepalives of an open session."""
        size, kind = struct.unpack("!HB", self.read(19)[16:])
        body = self.read(size - 19)
        if kind == NOTIFICATION:
            self.closed = body.hex()
            raise Closed
        return kind, body

    def refresh(self, fam, collect=None):
        """Ask for routes of a family and wait for the end of them."""
        afi, safi = fam
        request = message(REFRESH, struct.pack("!HBB", afi, 0, safi))
        self.sock.sendall(request)
        attempts = 3
        while True:
            try:
                kind, body = self.receive()
            except TimeoutError:
                # A request which comes before the initial routes are sent has no other
                # answer than these routes.
                attempts -= 1
                if not attempts:
                    raise
                self.sock.sendall(request)
                continue
            if kind == UPDATE and collect is not None:
                collect(body)
            elif kind == REFRESH and struct.unpack("!HBB", body) == (afi, END, safi):
                return

    def send(self, bodies):
        try:
            for b in bodies:
                self.sock.sendall(message(UPDATE, bytes.fromhex(b)))
            self.refresh(self.families[0])
        except (Closed, ConnectionError):
            result = self.closed or "closed"
            self.close()
            self.connect()
            return result

    def clean(self, fams):
        for afi, safi in fams:
            for mark in (BEGIN, END):
                self.sock.sendall(message(REFRESH, struct.pack("!HBB", afi, mark, safi)))
        self.refresh(self.families[0])

    def routes(self, fams):
        found = {}
        for f in fams:
            # Updates sent before the request may wait in the socket.
            self.refresh(f)
            self.refresh(f, lambda body: self.collect(found, body))
        return found

    def collect(self, found, body):
        size = struct.unpack("!H", body[:2])[0]
        body = body[2 + size:]
        size = struct.unpack("!H", body[:2])[0]
        attrs, nets = body[2 : 2 + size], body[2 + size :]
        base, reach = [], None
        while attrs:
            flags, code = attrs[:2]
            head = 4 if flags & 0x10 else 3
            size = int.from_bytes(attrs[2:head], "big")
            value, attrs = attrs[head : head + size], attrs[head + size :]
            if code == 14:
                reach = value
            elif code != 15:
                # The length of the length is not important.
                base.append(f"{flags & 0xEF:02x} {code} {value.hex()}")
        add_path = "add_path" in self.options
        if reach:
            afi, safi, size = struct.unpack("!HBB", reach[:4])
            hop = reach[4 : 4 + size].hex()
            for n in networks(reach[5 + size :], afi, safi, add_path):
                found[f"{afi}/{safi} {n}"] = [f"next hop {hop}", *base]
        for n in networks(nets, 1, 1, add_path):
            found[f"1/1 {n}"] = base


def networks(data, afi, safi, add_path):
    while data:
        path = ""
        if add_path:
            path, data = data[:4].hex() + " ", data[4:]
        if safi == 133 or safi == 134:
            head = 2 if data[0] >= 0xF0 else 1
            size = head + (int.from_bytes(data[:head], "big") & 0xFFF if head == 2 else data[0])
        elif afi == 25:
            size = 2 + data[1]
        else:
            size = 1 + (data[0] + 7) // 8
        yield path + data[:size].hex()
        data = data[size:]


def execute(sessions, what, name, *args):
    if what == "sequence":
        return [execute(sessions, *c) for c in name]
    if what == "open":
        if name in sessions:
            sessions[name].close()
        s = sessions[name] = Session(*args)
        return s.connect()
    if what == "send":
        return sessions[name].send(*args)
    if what == "clean":
        return sessions[name].clean([family(f) for f in args[0]])
    if what == "routes":
        return sessions[name].routes([family(f) for f in args[0]])
    raise SystemExit(f"unknown command {what}")


def main():
    sessions, pool = {}, ThreadPoolExecutor(32)
    for line in sys.stdin:
        command = json.loads(line)
        if command[0] == "together":
            answer = list(pool.map(lambda c: execute(sessions, *c), command[1]))
        else:
            answer = execute(sessions, *command)
        print(json.dumps(answer), flush=True)


if __name__ == "__main__":
    main()
