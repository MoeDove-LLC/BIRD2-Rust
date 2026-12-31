"""Loads made of phases, which are created by neighbors simulated in the test itself.

A load is a function `run(args, impl, lab)`. It creates nodes, loads the tested one in
several phases and lets a `Meter` watch it. `main` runs it for all given programs in
turns.
"""

import os
import resource
import sys
import time
from collections import deque

from bgp_table import Meter as BaseMeter
from bgp_table import compare
from benchmark import Lab, common_arguments, enter_namespace
from netlab import Failure, check

__all__ = ["Meter", "check", "common_arguments", "main"]


def wait_quiet(m, start, quiet, share, deadline, condition=None):
    """Track last activity and the CPU consumed in the most recent quiet window."""
    samples = deque([start])
    busy = start[0]
    ready = time.monotonic() if condition is None else None
    while time.monotonic() < deadline:
        time.sleep(0.02)
        now, cpu = time.monotonic(), m.cpu_time()
        check(m.node.proc.poll() is None, f"the daemon has died: {m.node.proc.returncode}")
        if ready is None and condition():
            ready = time.monotonic()
        if time.monotonic() >= deadline:
            break
        before, old_cpu = samples[-1]
        if cpu - old_cpu > 0.2 * (now - before):
            busy = now
        samples.append((now, cpu))
        while len(samples) > 1 and samples[1][0] <= now - quiet:
            samples.popleft()
        if ready is not None and now >= ready + quiet and cpu - samples[0][1] < share * quiet:
            return busy
    raise Failure("timeout waiting for the daemon to settle")


class Meter(BaseMeter):
    """Watches one daemon. All its threads are included."""

    def begin(self):
        self.restart()

    def wait_for_reader(self, limit=100_000):
        """Flow control for packets which would be lost: wait until the daemon has read
        most of what is in its sockets. Must be called at least once in 100 kB."""
        while True:
            queued = 0
            for name in ["udp", "udp6", "raw", "raw6"]:
                with open(f"/proc/{self.pid}/net/{name}") as f:
                    next(f)
                    queued += sum(int(line.split()[4].split(":")[1], 16) for line in f)
            if queued < limit:
                return
            time.sleep(0.0005)

    def settle(self, condition=None, quiet=1.5, share=0.05, timeout=600):
        """Wait for a condition and then until the daemon uses little time of the
        processor for `quiet` seconds. Returns when it did something for the last
        time. It should not be asked about its state, because that would be a part of
        the load."""
        end = self.lab.phase_deadline = min(self.t + timeout, self.lab.phase_deadline)
        return wait_quiet(self, (self.t, self.cpu), quiet, share, end, condition)

    def report(self, what, until=None, busy=None, **more):
        """End of a phase, whose complete result was seen by neighbors at the time `until`,
        and other measured values. The daemon was `busy` up to that time, which says
        nothing about results: periodic work is included."""
        if busy is not None:
            more["busy_until_s"] = busy - self.t
        return super().report(what, delivered=until, **more)

    def measure(self, what, action, condition=None, quiet=1.5):
        """A whole phase: an action and its consequences."""
        self.begin()
        action()
        self.report(what, busy=self.settle(condition, quiet))


def main(parser, run):
    """Main program of a load test."""
    parser.add_argument("--only", choices=["ref", "new"], help="run just one of the programs")
    args = parser.parse_args()
    if args.only == "new" and not args.new:
        parser.error("--only new requires --new")
    enter_namespace()
    # The original needs space on its stack for every changed route of OSPF. With the
    # usual limit, it crashes when there are about 85 000 of them.
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    resource.setrlimit(resource.RLIMIT_STACK, (hard, hard))

    name = os.path.splitext(os.path.basename(sys.argv[0]))[0]

    def run_one(impl):
        print(f"{name}, {impl}:", flush=True)
        lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
        try:
            run(args, impl, lab)
        finally:
            lab.close()

    compare(args, run_one)
