#!/usr/bin/env python3
"""Messages of the neighbor made by hand in tests/interop/scenarios/_rsvp_speaker.py, with its answers, for the test in
neighbor.rs. It was written by somebody else from the same RFCs. Without sockets, each line has a case, the message for us
and what the neighbor would have answered in our place. When it changes:

    python3 crates/proto/rsvp/src/tests/neighbor.py > crates/proto/rsvp/src/tests/neighbor.txt
"""

import itertools
import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[5] / "tests/interop"))

from scenarios import _rsvp_speaker as r  # noqa: E402

INGRESS, EGRESS, LINK = "192.0.2.1", "192.0.2.9", ("10.0.1.1", "10.0.1.2")
# LSP ID of the first tunnel of our speaker with the seed of the test
LSP = int(sys.argv[1]) if len(sys.argv) > 1 else 23746


class Neighbor(r.Speaker):
    """It keeps what it sends."""

    def __init__(self, router, address):
        self.id, self.node, self.problems, self.lock = router, None, [], threading.RLock()
        self.ifaces, self.indexes = {"eth0": address}, {1: "eth0"}
        self.lsps, self.reservations, self.inbox, self.dropped = {}, {}, [], []
        self.instance, self.neighbors, self.sent = 1000, {}, []
        self.labels = itertools.count(100)

    def send_raw(self, data, iface, to, source=None, next_hop=None, ttl=255):
        self.sent.append(data)

    def take(self):
        sent, self.sent = self.sent, []
        return sent

    def hear(self, data, source, ttl=255):
        """Receive a message as `receive` does and return the answers."""
        try:
            m = r.Received(r.decode(data), "eth0", source, self.ifaces["eth0"], ttl, True)
            self.check_message(m)
            self.handle(m)
        except r.Dropped:
            pass
        return self.take()


def pair():
    return Neighbor(INGRESS, LINK[0]), Neighbor(EGRESS, LINK[1])


def begin(a, **options):
    """The LSP which our speaker begins, too."""
    route, flags = [LINK[1], f"loose {EGRESS}"], r.SE_STYLE | r.LABEL_RECORDING
    options = {"route": route, "record": True, "rate": 1000, "name": "one", "flags": flags, **options}
    a.path(EGRESS, "eth0", LINK[1], lsp=LSP, **options)
    [path] = a.take()
    return path


def show(case, message, answers):
    print(" | ".join([case, message.hex(), *(x.hex() for x in answers)]))


def main():
    print("# Made by neighbor.py")
    for name, options in (
        ("Path", {}),
        ("Path without a route", {"route": None}),
        ("Path without records", {"record": False}),
        ("Path without flags and a name", {"flags": 0, "name": ""}),
    ):
        a, b = pair()
        path = begin(a, **options)
        show(name, path, b.hear(path, LINK[0]))
    for mistake in r.MISTAKES:
        a, b = pair()
        sender, to = (a, LINK[1]) if mistake.kind == r.PATH else (b, LINK[0])
        sender.edit = lambda kind, objects: mistake.change(objects, to) if kind == mistake.kind else objects
        # Its own route is in the way of those of mistakes.
        options = {"route": None, "record": False} if mistake.kind == r.PATH else {}
        path = begin(a, **options)
        answers = b.hear(path, LINK[0])
        if mistake.kind == r.PATH:
            show(f"Path with {mistake.name}", path, answers)
        else:
            show(f"Resv with {mistake.name}", answers[0], a.hear(answers[0], LINK[1]))
    a, b = pair()
    path = begin(a)
    [resv] = b.hear(path, LINK[0])
    show("Resv", resv, a.hear(resv, LINK[1]))
    [at_b] = b.reservations.values()
    b.release(at_b)
    [tear] = b.take()
    show("ResvTear", tear, a.hear(tear, LINK[1]))
    a.tear(next(iter(a.lsps.values())))
    [tear] = a.take()
    show("PathTear", tear, b.hear(tear, LINK[0]))
    a.say_hello("eth0", LINK[1])
    [hello] = a.take()
    show("Hello", hello, b.hear(hello, LINK[0], 1))


main()
