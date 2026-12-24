"""Measuring of running daemons and comparison of implementations.

A load test is a function `run(args, impl, lab, results)`. It creates nodes, loads the
tested one in several phases and lets a `Meter` watch it. `compare` runs it for all
given programs in turns, as the computer may be used for other things too, and
prints the lowest values of every phase.
"""

import os
import resource
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../interop"))
from netlab import Failure, Lab, check, enter_namespace  # noqa: E402

COUNTERS = ["instructions:u", "cycles:u"]


class Results:
    """Values of phases in the order of the first run: `values[phase][impl][unit]`."""

    def __init__(self):
        self.values = {}

    def add(self, phase, impl, values):
        for unit, v in values.items():
            self.values.setdefault(phase, {}).setdefault(impl, {}).setdefault(unit, []).append(v)

    def print(self):
        print(f"\n{'phase':36} {'':12} {'ref':>9} {'new':>9}  new/ref")
        for phase, impls in self.values.items():
            for unit, ref in impls.get("ref", {}).items():
                a, b = min(ref), min(impls.get("new", {}).get(unit, [float("nan")]))
                ratio = f"{b / a:8.2f}" if a else "       -"
                print(f"{phase:36} {unit:12} {a:9.3f} {b:9.3f} {ratio}")
                phase = ""


class Meter:
    """Watches one daemon. All its threads are included."""

    def __init__(self, node, results, args):
        self.node, self.results, self.args = node, results, args
        # `ip netns exec` replaces itself by the program.
        self.pid = node.proc.pid
        self.phases = 0
        self.stat = self.record = None
        self.start_clock()

    def start_clock(self):
        self.t, self.cpu = time.monotonic(), self.cpu_time()
        self.samples = [(self.t, self.cpu)]

    def cpu_time(self):
        """Seconds used by all threads, including those which have ended."""
        # See CPUCLOCK_SCHED in the kernel; `stat` in /proc has a resolution of 10 ms.
        return time.clock_gettime((~self.pid << 3) | 2)

    def memory(self, key="VmRSS"):
        """Megabytes."""
        with open(f"/proc/{self.pid}/status") as f:
            return next(int(line.split()[1]) / 1024 for line in f if line.startswith(key))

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

    def begin(self):
        """Start of a phase. The daemon should have nothing to do."""
        self.phases += 1
        perf = self.args.perf
        if perf:
            cmd = [perf, "stat", "-x,", "-e", ",".join(COUNTERS), "-p", str(self.pid)]
            self.stat = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True)
            if self.args.profile and self.args.profile_phase == self.phases:
                out = f"{self.args.profile}.{self.node.impl}"
                cmd = [perf, "record", "-o", out, "-e", self.args.profile_event, "-c", "100000", "-p", str(self.pid)]
                self.record = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            time.sleep(0.4)
        self.start_clock()

    def sample(self):
        self.samples.append((time.monotonic(), self.cpu_time()))

    def settle(self, condition=None, quiet=1.5, share=0.05, timeout=600):
        """Wait for a condition and then until the daemon uses little time of the
        processor for `quiet` seconds. Returns when it did something for the last
        time. It should not be asked about its state, because that would be a part of
        the load."""
        end = time.monotonic() + timeout
        while condition and not condition():
            check(self.node.proc.poll() is None, f"the daemon has died: {self.node.proc.returncode}")
            if time.monotonic() > end:
                raise Failure("timeout waiting for a result")
            time.sleep(0.02)
            self.sample()
        start = time.monotonic()
        while True:
            time.sleep(0.02)
            self.sample()
            now, cpu = self.samples[-1]
            old = next((s for s in reversed(self.samples) if s[0] <= now - quiet), None)
            if old and now > start + quiet and cpu - old[1] < share * quiet:
                break
            if now > end:
                raise Failure("the daemon does not finish its work")
        pairs = list(zip(self.samples, self.samples[1:]))
        busy = [b[0] for a, b in pairs if b[1] - a[1] > 0.2 * (b[0] - a[0])]
        return busy[-1] if busy else self.t

    def report(self, phase, until=None, **more):
        """End of a phase, which has reached its result at the time `until`."""
        values = {"time s": (until or time.monotonic()) - self.t, "cpu s": self.cpu_time() - self.cpu}
        if self.record:
            self.record.send_signal(signal.SIGINT)
            self.record.wait()
            self.record = None
        if self.stat:
            self.stat.send_signal(signal.SIGINT)
            lines = self.stat.communicate()[1].splitlines()
            counts = [int(x.split(",")[0]) / 1e6 for x in lines if x[:1].isdigit()]
            values.update(zip(["Minstr", "Mcycles"], counts))
        values["MB"] = self.memory()
        values.update(more)
        self.results.add(phase, self.node.impl, values)
        text = "  ".join(f"{unit.split()[0]} {v:.3f}" for unit, v in values.items())
        print(f"  {phase:36} {text}", flush=True)

    def phase(self, name, action, condition=None, quiet=1.5):
        """A whole phase: an action and its consequences."""
        self.begin()
        action()
        self.report(name, self.settle(condition, quiet))


def compare(parser, run):
    """Main program of a load test."""
    p = parser
    p.add_argument("--ref", required=True, help="the original bird")
    p.add_argument("--ref-libs", help="directory with its libraries")
    p.add_argument("--new", help="bird to be compared with it")
    p.add_argument("--only", choices=["ref", "new"], help="run just one of them")
    p.add_argument("--rounds", type=int, default=1, help="how many times to run each of them")
    p.add_argument("--perf", default=shutil.which("perf"), help="the program perf; it counts instructions and cycles")
    p.add_argument("--profile", help="prefix of files for a profile of the phase given by --profile-phase")
    p.add_argument("--profile-phase", type=int, default=1)
    p.add_argument("--profile-event", default="cycles:u")
    args = p.parse_args()
    enter_namespace()
    # The original needs space on its stack for every changed route of OSPF. With the
    # usual limit, it crashes when there are about 85 000 of them.
    hard = resource.getrlimit(resource.RLIMIT_STACK)[1]
    resource.setrlimit(resource.RLIMIT_STACK, (hard, hard))
    impls = [args.only] if args.only else ["ref"] + (["new"] if args.new else [])
    results = Results()
    for _ in range(args.rounds):
        for impl in impls:
            print(f"{impl}:", flush=True)
            lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
            try:
                run(args, impl, lab, results)
                for n in lab.nodes.values():
                    check(not n.proc or n.proc.poll() is None, f"{n.name} has died")
            finally:
                lab.close()
    results.print()
