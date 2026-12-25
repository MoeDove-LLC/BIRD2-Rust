"""Exact measurement of a daemon in phases, and comparison of implementations.

Times depend on what else the computer does, so instructions and cycles in user space
are counted as well, if the computer and its settings allow it. The CPU time includes
the kernel. All threads of the daemon are counted.

PERF_RECORD="NUMBER perf record ..." runs a profiler with `-p PID` during the phase with that
number. PERF_WAIT is the time in seconds which it needs to start.
"""

import argparse
import ctypes
import os
import shlex
import signal
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../interop"))
from netlab import Failure, Lab, check, enter_namespace  # noqa: E402, F401

LIBC = ctypes.CDLL(None, use_errno=True)
PERF_EVENT_OPEN = {"x86_64": 298, "aarch64": 241}.get(os.uname().machine)
CYCLES, INSTRUCTIONS = 0, 1


def counter(pid, event, on_exec):
    """Open a counter of a process and its future threads. None when it is not possible."""
    if PERF_EVENT_OPEN is None:
        return None
    inherit, no_kernel, no_hypervisor, disabled, enable_on_exec = 1 << 1, 1 << 5, 1 << 6, 1, 1 << 12
    flags = inherit | no_kernel | no_hypervisor | (disabled | enable_on_exec if on_exec else 0)
    # With times, as the kernel may share the hardware between more counters.
    attr = struct.pack("=IIQQQQQIIQ", 0, 64, event, 0, 0, 3, flags, 0, 0, 0)
    fd = LIBC.syscall(PERF_EVENT_OPEN, attr, pid, -1, -1, 0)
    return fd if fd >= 0 else None


def read_counter(fd):
    value, enabled, running = struct.unpack("=QQQ", os.read(fd, 24))
    return value * enabled / running if running else 0


def memory_of(pid, field):
    """Megabytes of a process, including those which are in swap now."""
    with open(f"/proc/{pid}/status") as f:
        sizes = {line.split(":")[0]: int(line.split()[1]) / 1024 for line in f if line.startswith("Vm")}
    now = sizes["VmRSS"] + sizes["VmSwap"]
    return max(now, sizes[field]) if field == "VmHWM" else now


class Meter:
    """Counts what the daemon of a node needs from one report to another."""

    is_profiled = False

    def __init__(self, node, on_exec=False):
        self.pid = node.proc.pid
        tasks = os.listdir(f"/proc/{self.pid}/task")
        self.counters = [[counter(int(t), e, on_exec) for t in tasks] for e in (INSTRUCTIONS, CYCLES)]
        if None in sum(self.counters, []):
            self.counters = None
        self.results = []
        self.profiler = None
        self.restart()

    def cpu_time(self):
        """Seconds of CPU time in user space and the kernel."""
        total = 0
        for t in os.listdir(f"/proc/{self.pid}/task"):
            try:
                with open(f"/proc/{self.pid}/task/{t}/schedstat") as f:
                    total += int(f.read().split()[0])
            except FileNotFoundError:
                pass
        return total / 1e9

    def is_blocked(self):
        """Does the main thread wait inside the kernel, for a lock for example? Changes of
        routes and links in all namespaces of the computer share one, which other programs
        may keep for seconds."""
        with open(f"/proc/{self.pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] == "D"

    def memory(self, field="VmRSS"):
        return memory_of(self.pid, field)

    def profile(self):
        """Run the profiler from now on if it is wanted for this phase."""
        number, *command = shlex.split(os.environ.get("PERF_RECORD", "0"))
        if int(number) == len(self.results) + 1 and not Meter.is_profiled:
            Meter.is_profiled = True
            self.profiler = subprocess.Popen([*command, "-p", str(self.pid)], stderr=subprocess.DEVNULL)
            time.sleep(float(os.environ.get("PERF_WAIT", 0.5)))

    def restart(self):
        self.profile()
        with open(f"/proc/{self.pid}/clear_refs", "w") as f:
            f.write("5")  # The peak of memory starts again.
        self.end = None
        self.cpu, self.counts = self.cpu_time(), self.read()
        self.t = self.last_activity = time.monotonic()

    def read(self):
        return [sum(map(read_counter, c)) for c in self.counters] if self.counters else None

    def wait_idle(self, quiet=0.5, timeout=900):
        """Wait until the daemon does nothing. Its last activity is the end of the phase, and
        what is asked afterwards to check the result does not count."""
        end = time.monotonic() + timeout
        cpu = self.cpu_time()
        self.last_activity = now = time.monotonic()
        while now - self.last_activity < quiet:
            check(now < end, "the daemon is still busy")
            time.sleep(0.02)
            new, now = self.cpu_time(), time.monotonic()
            # Timers and the like need less.
            if new - cpu > 0.0005 or self.is_blocked():
                self.last_activity = now
            cpu = new
        self.end = self.cpu_time(), self.read()

    def wait_activity(self, timeout=900, restart=True):
        """Wait until the daemon starts to do something, a scan for example. The phase begins
        at that time unless `restart` is false."""
        end = time.monotonic() + timeout
        cpu, begin = self.cpu_time(), time.monotonic()
        if restart:
            self.restart()
        while self.cpu_time() - cpu < 0.003:
            check(time.monotonic() < end, "the daemon does nothing")
            time.sleep(0.002)
            if self.cpu_time() - cpu < 0.003 and time.monotonic() - begin > 0.1:
                cpu, begin = self.cpu_time(), time.monotonic()
                if restart:
                    self.restart()

    def report(self, what):
        """End of a phase: the time until the last activity seen by `wait_idle`, or until
        now. Times are in milliseconds."""
        if self.profiler:
            self.profiler.send_signal(signal.SIGINT)
            self.profiler.wait()
            self.profiler = None
        wall = max(self.last_activity, self.t) - self.t or time.monotonic() - self.t
        cpu, counts = self.end or (self.cpu_time(), self.read())
        values = {"time": wall * 1000, "cpu": (cpu - self.cpu) * 1000}
        if self.counters:
            instructions, cycles = (new - old for new, old in zip(counts, self.counts))
            values |= {"Minstr": instructions / 1e6, "Mcycles": cycles / 1e6}
        values |= {"MB": self.memory(), "peak": self.memory("VmHWM")}
        self.results.append((what, values))
        show(what, values)
        self.restart()


def start_measured(node, impl, config, *opts):
    """Start the daemon and count from its first instruction."""
    node.impl = impl
    conf = node.write("bird.conf", f'log "{node.path("bird.log")}" {{ warning, error, fatal, bug }};\n' + config)
    env = dict(os.environ)
    if impl == "ref" and node.lab.ref_libs:
        env["DAEMON_LIBS"] = node.lab.ref_libs
    # The shell waits, so that counters can be prepared.
    script = 'echo ready; read x; [ -z "$DAEMON_LIBS" ] || export LD_LIBRARY_PATH="$DAEMON_LIBS"; exec "$@"'
    command = [node.lab.binaries[impl], "-f", "-c", conf, "-s", node.path("ctl"), *opts]
    with open(node.path("stderr"), "w") as err:
        node.proc = node.popen("sh", "-c", script, "sh", *command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, env=env)
    node.proc.stdout.readline()
    meter = Meter(node, on_exec=True)
    meter.restart()
    node.proc.stdin.write(b"\n")
    node.proc.stdin.close()
    while not os.path.exists(node.path("ctl")):
        if node.proc.poll() is not None:
            raise Failure(f"{node.name} ({impl}) exited at start:\n" + open(node.path("stderr")).read()[-2000:])
        time.sleep(0.005)
    return meter


class Finished:
    """Results of a program which has ended, in the form of a `Meter`."""

    def __init__(self, what, values):
        self.results = [(what, values)]
        show(what, values)


def measure_program(node, impl, what, *command):
    """Run a program to its end and throw its output away."""
    env = dict(os.environ)
    if impl == "ref" and node.lab.ref_libs:
        env["LD_LIBRARY_PATH"] = node.lab.ref_libs
    start = "import os, sys; sys.stdin.read(1); os.execv(sys.argv[1], sys.argv[1:])"
    p = subprocess.Popen([sys.executable, "-c", start, *command], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=env)
    counters = [counter(p.pid, e, True) for e in (INSTRUCTIONS, CYCLES)]
    p.stdin.write(b"\n")
    p.stdin.close()
    begin = time.monotonic()
    memory, pid = 0, 0
    while not pid:
        # The maximum reported at the end would include that of this program.
        try:
            memory = memory_of(p.pid, "VmHWM")
        except (OSError, KeyError):
            pass
        time.sleep(0.001)
        pid, status, usage = os.wait4(p.pid, os.WNOHANG)
    p.returncode = os.waitstatus_to_exitcode(status)
    check(p.returncode == 0, f"{what} has failed")
    values = {"time": (time.monotonic() - begin) * 1000, "cpu": (usage.ru_utime + usage.ru_stime) * 1000}
    if None not in counters:
        values |= dict(zip(("Minstr", "Mcycles"), (read_counter(c) / 1e6 for c in counters)))
    return Finished(what, values | {"MB": memory, "peak": memory})


def show(what, values):
    print(f"  {what:44}" + "".join(f" {k} {v:9.2f}" for k, v in values.items()), flush=True)


def listen_in(node, port):
    """A listening socket in the namespace of a node. A socket stays where it was made."""
    result = []

    def listen():
        with open(f"/run/netns/{node.ns}") as f:
            check(LIBC.setns(f.fileno(), 0x40000000) == 0, "no access to a namespace")
        result.append(socket.create_server(("127.0.0.1", port)))

    opener = threading.Thread(target=listen)
    opener.start()
    opener.join()
    return result[0]


class Sink(threading.Thread):
    """Accepts one connection after another and throws away what it receives."""

    def __init__(self, node, port):
        super().__init__(daemon=True)
        self.socket, self.received = listen_in(node, port), 0
        self.start()

    def run(self):
        while True:
            connection = self.socket.accept()[0]
            while data := connection.recv(1 << 20):
                self.received += len(data)


def drain(node, *commands):
    """Send commands and throw replies away quickly. Returns their size and the last line."""
    size, tail = 0, b""
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(300)
        s.connect(node.path("ctl"))
        s.recv(1000)
        for c in commands:
            s.sendall(c.encode() + b"\n")
            tail = b"\n"
            while True:
                data = s.recv(1 << 18)
                check(data, "control connection closed")
                size += len(data)
                tail = (tail + data)[-400:]
                last = tail[:-1].rsplit(b"\n", 1)[-1]
                if tail.endswith(b"\n") and last[:4].isdigit() and last[4:5] == b" ":
                    break
    return size, last.decode()


def parse_arguments(description, loads, **numbers):
    """Options common for all load tests. `loads` are the functions which may be chosen."""
    p = argparse.ArgumentParser(description=description, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ref", help="the original daemon")
    p.add_argument("--ref-libs", help="directory with libraries for it")
    p.add_argument("--new", help="the daemon of this repository")
    p.add_argument("--repeat", type=int, default=1, help="how many times to measure, by turns; the median is compared")
    for name, default in numbers.items():
        p.add_argument("--" + name.replace("_", "-"), type=int, default=default)
    p.add_argument("loads", nargs="*", metavar="load", help=", ".join(f.__name__ for f in loads))
    args = p.parse_args()
    check(args.ref or args.new, "--ref or --new is needed")
    unknown = set(args.loads) - {f.__name__ for f in loads}
    check(not unknown, f"unknown loads: {', '.join(unknown)}")
    return args


def run_loads(args, loads):
    """Run every load with every implementation. A load is a function (args, node, impl)
    which returns its meters."""
    enter_namespace()
    impls = [i for i in ("ref", "new") if getattr(args, i)]
    for load in loads:
        if args.loads and load.__name__ not in args.loads:
            continue
        results = {}
        for _ in range(args.repeat):
            for impl in impls:
                print(f"{load.__name__}, {impl}:", flush=True)
                lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
                try:
                    node = lab.node("dut")
                    for meter in load(args, node, impl):
                        for phase, values in meter.results:
                            results.setdefault(phase, {}).setdefault(impl, []).append(values)
                    check(node.proc is None or node.proc.poll() is None, "the daemon has died")
                finally:
                    lab.close()
        if len(impls) == 2:
            compare(load.__name__, results)


def compare(name, results):
    print(f"\n{name + ': new / ref':46}{'instr':>7}{'cycles':>8}{'cpu':>7}{'time':>7}{'MB':>7}{'peak':>7}")
    for phase, by_impl in results.items():
        if len(by_impl) == 2:
            line = f"  {phase:44}"
            for key, width in (("Minstr", 7), ("Mcycles", 8), ("cpu", 7), ("time", 7), ("MB", 7), ("peak", 7)):
                ref, new = (statistics.median(v.get(key, 0) for v in by_impl[i]) for i in ("ref", "new"))
                line += f"{new / ref:{width}.2f}" if ref else " " * (width - 1) + "-"
            print(line)
    print(flush=True)
