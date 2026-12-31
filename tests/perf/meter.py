"""Loads made of phases, which are created by neighbors simulated in the test itself.

A load is a function `run(args, impl, lab)`. It creates nodes, loads the tested one in
several phases and lets a `Meter` watch it. `main` runs it for all given programs in
turns.
"""

import os
import resource
import sys
import time

from bgp_table import Meter as BaseMeter
from bgp_table import compare
from benchmark import Lab, common_arguments, enter_namespace
from netlab import Failure, check

__all__ = ["Meter", "check", "common_arguments", "main"]


class Meter(BaseMeter):
    """Watches one daemon. All its threads are included."""

    def __init__(self, lab, node):
        super().__init__(lab, node)
        self.node = node
        self.begin()

    def cpu_time(self):
        # CPUCLOCK_SCHED of the kernel includes threads which have ended.
        return time.clock_gettime((~self.pid << 3) | 2)

    def begin(self):
        """Start of a phase. The daemon should have nothing to do."""
        self.restart()
        self.samples = [(self.t, self.cpu)]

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
        end, start = time.monotonic() + timeout, None
        while True:
            time.sleep(0.02)
            now, cpu = time.monotonic(), self.cpu_time()
            self.samples.append((now, cpu))
            check(self.node.proc.poll() is None, f"the daemon has died: {self.node.proc.returncode}")
            if not start and (not condition or condition()):
                start = now
            old = next((s for s in reversed(self.samples) if s[0] <= now - quiet), None)
            if start and now >= start + quiet and old and cpu - old[1] < share * quiet:
                break
            if now > end:
                raise Failure("timeout waiting for a result")
        pairs = zip(self.samples, self.samples[1:])
        busy = [b[0] for a, b in pairs if b[1] - a[1] > 0.2 * (b[0] - a[0])]
        return busy[-1] if busy else self.t

    def report(self, what, until=None, busy=None, **more):
        """End of a phase, whose complete result was seen by neighbors at the time `until`,
        and other measured values. The daemon was `busy` up to that time, which says
        nothing about results: periodic work is included."""
        super().report(what)
        if until:
            seconds = self.results[what]["s"][self.impl][-1] = until - self.samples[0][0]
            print(f"    result after {seconds:.2f} s", flush=True)
        if busy:
            more["busy_until_s"] = busy - self.samples[0][0]
        for name, value in more.items():
            unit = name.replace("_", " ")
            print(f"    {unit}: {value:.2f}", flush=True)
            self.results[what].setdefault(unit, {}).setdefault(self.impl, []).append(value)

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
            for n in lab.nodes.values():
                check(not n.proc or n.proc.poll() is None, f"{n.name} has died")
        finally:
            lab.close()

    compare(args, run_one)
