"""What neighbors made by hand have in common: a thread which serves sockets in the namespace of a
node, options which a test may change at any time, and waiting for what comes."""

import contextlib
import select
import threading
import time
import traceback

from netlab import Failure
from scenarios._raw import enter, inside

# Options of sockets in Linux; not every version of Python has them.
IP_ROUTER_ALERT, IP_PKTINFO, IP_RECVTTL, IP_MINTTL, TCP_MD5SIG = 5, 8, 12, 21, 14


class BaseSpeaker:
    """Attributes of a class are its options, which can be given to the constructor."""

    def __init__(self, router, node, options):
        for name, value in options.items():
            if name.startswith("_") or not hasattr(type(self), name) or callable(getattr(type(self), name)):
                raise TypeError(f"unknown option {name}")
            setattr(self, name, value)
        self.id, self.node = router, node
        # What others have done wrong, when the RFC has no answer to it
        self.problems = []
        # Held by the thread while it works and by functions for tests
        self.lock = threading.RLock()
        self.changed = threading.Condition(self.lock)
        self.is_running = True
        self.thread = threading.Thread(target=self.run, daemon=True)

    def namespace(self):
        return inside(self.node) if self.node else contextlib.nullcontext()

    def run(self):
        try:
            if self.node:
                # Sockets are made here later, and the namespace is one of the thread.
                with open(f"/run/netns/{self.node.ns}") as f:
                    enter(f)
            while self.is_running:
                with self.lock:
                    readers = self.readers()
                try:
                    ready = select.select(list(readers), [], [], 0.05)[0]
                except (OSError, ValueError):
                    continue  # the test has closed one of them just now
                with self.lock:
                    if not self.is_running:
                        return
                    for sock in ready:
                        readers[sock]()
                    self.check_time(time.monotonic())
                    self.changed.notify_all()
        except Exception:
            self.complain(f"mistake in the speaker: {traceback.format_exc()}")

    def readers(self):
        """Sockets to wait for, with functions which read them."""
        raise NotImplementedError

    def check_time(self, now):
        """Called often."""

    def state(self):
        """Text for messages about failures."""
        return ""

    def stop_thread(self):
        with self.lock:
            self.is_running = False
        self.thread.join(5)

    def complain(self, text):
        self.problems.append(text)

    def wait(self, cond, what, timeout=10):
        """Wait until a condition holds and return its value."""
        with self.lock:
            value = self.changed.wait_for(cond, timeout)
            if not value:
                raise Failure(f"{self.id}: timeout waiting for {what}; {self.state()}; problems: {self.problems}")
            return value

    def expect_in(self, inbox, where, what, timeout):
        """Wait for a message, which is returned. It and earlier ones are forgotten."""

        def find():
            for i, m in enumerate(inbox):
                if where(m):
                    del inbox[: i + 1]
                    return m

        return self.wait(find, what, timeout)
