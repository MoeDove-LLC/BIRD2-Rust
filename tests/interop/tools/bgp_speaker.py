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

from bgp_wire import BEGIN, END, KEEPALIVE, NOTIFICATION, REFRESH, UPDATE
from bgp_wire import capability, changes, family, header, message, need, nlris, open_message
from bgp_wire import networks as decoded_networks


class Closed(Exception):
    pass


class Session:
    def __init__(self, local, remote, asn, families, options):
        self.local, self.remote, self.asn = local, remote, asn
        self.families, self.options = [family(f) for f in families], options
        self.sock = None
        self.closed = None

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
        self.sock.sendall(open_message(self.local, self.asn, self.families, self.options, capability(6)))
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
        size, kind = header(self.read(19), extended=True)
        body = self.read(size - 19)
        if kind == NOTIFICATION:
            self.closed = body.hex()
            raise Closed
        return kind, body

    def refresh(self, fam, found=None):
        """Ask for routes of a family and wait for the end of them."""
        afi, safi = fam
        request = message(REFRESH, struct.pack("!HBB", afi, 0, safi))
        self.sock.sendall(request)
        attempts = 3
        active = False
        while True:
            try:
                kind, body = self.receive()
            except TimeoutError:
                # A request which comes before the initial routes are sent has no other
                # answer than these routes.
                attempts -= 1
                if active or not attempts:
                    raise
                self.sock.sendall(request)
                continue
            if kind == UPDATE and active and found is not None:
                self.collect(found, body, f"{afi}/{safi}")
            elif kind == REFRESH:
                a, mark, s = struct.unpack("!HBB", body)
                if (a, s) != fam:
                    continue
                if mark == BEGIN:
                    need(not active, "duplicate beginning of refresh")
                    active = True
                elif mark == END:
                    need(active, "end of a refresh without its beginning")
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
            self.refresh(f, found)
        return dict(found.values())

    def collect(self, found, body, only=None):
        add_path = "add_path" in self.options
        for fam, data, attrs in changes(body):
            if only is not None and only != fam:
                continue
            for path, net, _, raw in decoded_networks(data, fam, add_path, attrs is None):
                # Labels may change and are absent from the route key. Keep
                # the exact announced NLRI for the comparison across daemons.
                key = fam, path, net
                if attrs is None:
                    found.pop(key, None)
                else:
                    name = f"{raw[:4].hex()} {raw[4:].hex()}" if add_path else raw.hex()
                    found[key] = (f"{fam} {name}", attrs)


def networks(data, afi, safi, add_path):
    for path, net in nlris(data, afi, safi, add_path):
        yield f"{path.hex()} {net.hex()}" if path else net.hex()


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
