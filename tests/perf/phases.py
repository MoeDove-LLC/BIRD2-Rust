"""Exact measurement of a daemon in phases, and comparison of implementations.

Times depend on what else the computer does, so instructions and cycles in user space
are counted as well, if the computer and its settings allow it. The CPU time includes
the kernel. All threads of the daemon are counted.

PERF_RECORD="NUMBER perf record ..." runs a profiler with `-p PID` during the phase with that
number. PERF_WAIT is the time in seconds which it needs to start.
"""

import ctypes
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager

from benchmark import Lab, common_arguments, drain, enter_namespace, implementations, parse_loads, positive
from netlab import Failure, check, check_deadline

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


def counters(lab, pid, on_exec):
    """Include every existing thread or omit the hardware metrics altogether."""
    tasks = os.listdir(f"/proc/{pid}/task")
    fds = [[counter(int(t), e, on_exec) for t in tasks] for e in (INSTRUCTIONS, CYCLES)]
    lab.perf_fds.extend(fd for group in fds for fd in group if fd is not None)
    return [] if any(None in group for group in fds) else fds


def counter_snapshot(groups):
    return [[struct.unpack("=QQQ", os.read(fd, 24)) for fd in group] for group in groups]


def counter_delta(before, after):
    """Scale each thread by its running fraction in this window only."""
    if before is None:  # Armed for exec, so no events or running time at the start.
        before = [[(0, 0, 0)] * len(group) for group in after]
    if not before or not after:
        return []
    totals = []
    for start, stop in zip(before, after, strict=True):
        if not start or not stop:
            return []
        total = 0
        for old, new in zip(start, stop, strict=True):
            value, enabled, running = (b - a for a, b in zip(old, new))
            if value < 0 or not 0 < running <= enabled:
                return []  # Even a single unscheduled thread invalidates the sample.
            total += value * enabled / running
        totals.append(total)
    return totals


def read_counters(groups):
    """Totals for a program measured from exec to exit."""
    return counter_delta(None, counter_snapshot(groups))


def process_cpu(pid):
    # Linux CPUCLOCK_SCHED also includes work done by threads that have exited.
    return time.clock_gettime((~pid << 3) | 2)


def memory_sample(pid):
    """Current RSS plus swap and the observed peak in MB."""
    with open(f"/proc/{pid}/status") as f:
        sizes = {line.split(":")[0]: int(line.split()[1]) / 1024 for line in f if line.startswith("Vm")}
    now = sizes["VmRSS"] + sizes["VmSwap"]
    return now, max(now, sizes["VmHWM"])


class Process:
    """Shared process observations. Each load decides when a phase is over."""

    def __init__(self, node, on_exec=False):
        self.node = node
        self.pid = node.proc.pid
        self.counters = counters(node.lab, self.pid, on_exec)

    def read(self):
        return counter_snapshot(self.counters)

    def cpu_time(self):
        return process_cpu(self.pid)

    def memory(self):
        return memory_sample(self.pid)

    def reset_memory_peak(self):
        with open(f"/proc/{self.pid}/clear_refs", "w") as f:
            f.write("5")

    def wait_for_reader(self, limit=100_000):
        """Wait for the daemon to drain its queues. Call at least once per 100 kB."""
        end, timeout = self.node.lab.phase_deadline, "timeout waiting for the reader"
        while True:
            check_deadline(end, timeout)
            queued = 0
            for name in ["udp", "udp6", "raw", "raw6"]:
                with open(f"/proc/{self.pid}/net/{name}") as f:
                    next(f)
                    queued += sum(int(line.split()[4].split(":")[1], 16) for line in f)
            left = check_deadline(end, timeout)
            if queued < limit:
                return
            time.sleep(min(0.0005, left))


def phase_sample(meter):
    """Read CPU, counters and memory together before checking the phase's result."""
    return meter.cpu_time() - meter.cpu, meter.read(), meter.memory()


class Meter(Process):
    """Counts what the daemon of a node needs from one report to another."""

    is_profiled = False

    def __init__(self, node, on_exec=False):
        super().__init__(node, on_exec)
        self.results = []
        self.restart(on_exec=on_exec)

    def is_blocked(self):
        """Does the main thread wait inside the kernel, for a lock for example? Changes of
        routes and links in all namespaces of the computer share one, which other programs
        may keep for seconds."""
        with open(f"/proc/{self.pid}/stat") as f:
            return f.read().rsplit(")", 1)[1].split()[0] == "D"

    def restart(self, *, on_exec=False, deadline=None):
        if not Meter.is_profiled:
            Meter.is_profiled = self.node.lab.profile(self.pid, len(self.results) + 1)
        self.reset_memory_peak()
        self.end = None
        self.cpu = self.cpu_time()
        # Counters armed for exec are still disabled while the shell waits.
        self.counts = None if on_exec else self.read()
        self.t = self.last_activity = time.monotonic()
        self.node.lab.phase_deadline = self.t + 900 if deadline is None else deadline

    def wait_idle(self, quiet=0.5, timeout=900):
        """Wait until the daemon does nothing. Its last activity is the end of the phase, and
        what is asked afterwards to check the result does not count."""
        end = self.node.lab.phase_deadline = min(self.t + timeout, self.node.lab.phase_deadline)
        cpu = self.cpu_time()
        self.last_activity = now = time.monotonic()
        while now - self.last_activity < quiet:
            time.sleep(min(0.02, check_deadline(end, "the daemon is still busy")))
            new, now = self.cpu_time(), time.monotonic()
            # Timers and the like need less.
            if new - cpu > 0.0005 or self.is_blocked():
                self.last_activity = now
            cpu = new
        self.end = phase_sample(self)
        check_deadline(end, "the daemon is still busy")

    @contextmanager
    def command_window(self, quiet, until_reply):
        """Wall time includes the reader's streaming checks. Sample CPU after quiet."""
        self.restart()
        yield
        received = time.monotonic()
        self.wait_idle(quiet)
        if until_reply:
            self.last_activity = received

    def commands(self, what, *commands, quiet=0.5, until_reply=False, **expected):
        drain(self.node, *commands, window=self.command_window(quiet, until_reply), **expected)
        self.report(what)

    def wait_activity(self, timeout=900, restart=True):
        """Wait until the daemon starts to do something, a scan for example. The phase begins
        at that time unless `restart` is false."""
        end = self.node.lab.phase_deadline = min(self.t + timeout, self.node.lab.phase_deadline)
        cpu, begin = self.cpu_time(), time.monotonic()
        if restart:
            self.restart(deadline=end)
        while self.cpu_time() - cpu < 0.003:
            time.sleep(min(0.002, check_deadline(end, "the daemon does nothing")))
            if self.cpu_time() - cpu < 0.003 and time.monotonic() - begin > 0.1:
                check_deadline(end, "the daemon does nothing")
                cpu, begin = self.cpu_time(), time.monotonic()
                if restart:
                    self.restart(deadline=end)
        check_deadline(end, "the daemon does nothing")

    def report(self, what, *, delivered=None):
        """End of a phase: the time until the last activity seen by `wait_idle`, or until
        now. Times are in milliseconds."""
        wall = (self.last_activity if self.end is not None else time.monotonic()) - self.t
        cpu, counts, memory = self.end or phase_sample(self)
        values = {"time": wall * 1000, "cpu": cpu * 1000}
        if delivered is not None and delivered >= self.t:
            values["delivery ms"] = (delivered - self.t) * 1000
        events = counter_delta(self.counts, counts)
        if events:
            values |= {"Minstr": events[0] / 1e6, "Mcycles": events[1] / 1e6}
        values["MB"], values["peak"] = memory
        if self.end is not None:  # Idle loads can request an arbitrary sleep without polling.
            check(time.monotonic() < self.node.lab.phase_deadline, f"timeout measuring {what}")
        self.node.lab.stop_profiler()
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
    node.proc.stdin.write(b"\n")
    node.proc.stdin.close()
    while not os.path.exists(node.path("ctl")):
        if node.proc.poll() is not None:
            raise Failure(f"{node.name} ({impl}) exited at start:\n" + open(node.path("stderr")).read()[-2000:])
        time.sleep(min(0.005, check_deadline(node.lab.phase_deadline, f"timeout starting {node.name}")))
    check_deadline(node.lab.phase_deadline, f"timeout starting {node.name}")
    node.note_started(impl)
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
    end, timeout = node.lab.phase_deadline, f"timeout measuring {what}"
    check_deadline(end, timeout)
    p = subprocess.Popen([sys.executable, "-c", start, *command], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, env=env)
    started, pid, memory, peak = False, 0, None, 0
    try:
        fds = counters(node.lab, p.pid, True)
        check_deadline(end, timeout)
        begin = time.monotonic()
        p.stdin.write(b"\n")
        p.stdin.close()
        while not pid:
            # Ignore the Python launcher. wait4's high water mark includes it.
            try:
                started = started or os.path.samefile(f"/proc/{p.pid}/exe", command[0])
                if started:
                    memory, high = memory_sample(p.pid)
                    peak = max(peak, high)
            except (OSError, KeyError):
                pass
            time.sleep(min(0.001, check_deadline(end, timeout)))
            pid, status, usage = os.wait4(p.pid, os.WNOHANG)
            check_deadline(end, timeout)
    finally:
        if pid:
            p.returncode = os.waitstatus_to_exitcode(status)
        else:
            p.kill()
            p.wait()
            p.stdin.close()
    check(p.returncode == 0, f"{what} has failed")
    values = {"time": (time.monotonic() - begin) * 1000, "cpu": (usage.ru_utime + usage.ru_stime) * 1000}
    if fds:
        values |= dict(zip(("Minstr", "Mcycles"), (v / 1e6 for v in read_counters(fds))))
    if memory is not None:
        values |= {"MB": memory, "peak": peak}
    check_deadline(end, timeout)
    return Finished(what, values)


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


def parse_arguments(description, loads, **numbers):
    """Options common for all load tests. `loads` are the functions which may be chosen."""
    p = common_arguments(description, require_ref=False)
    for name, default in numbers.items():
        p.add_argument("--" + name.replace("_", "-"), type=positive if default > 0 else int, default=default)
    return parse_loads(p, (f.__name__ for f in loads), dest="loads")


def run_loads(args, loads):
    """Each load maps a function (args, node, impl) returning meters to its plan."""
    enter_namespace()
    selected = {f.__name__: f for f in loads if not args.loads or f.__name__ in args.loads}

    def measure(name, impl):
        print(f"{name}, {impl}:", flush=True)
        with Lab.for_run(args) as lab:
            meters = selected[name](args, lab.node("dut"), impl)
            if any(m.node.impl != impl for m in meters if not isinstance(m, Finished)):
                raise ValueError(f"{name}: measured the wrong program for {impl}")
            return [
                ("client" if isinstance(m, Finished) else m.node.name, phase, values)
                for m in meters for phase, values in m.results
            ]

    run_series(args, {name: loads[f] for name, f in selected.items()}, measure)


def plan(*phases, node="dut", delivery=False):
    """Required rows, marked when a delivery time must also be measured."""
    return [(node, p, delivery) for p in phases]


def run_series(args, loads, measure):
    """Keep the plan and each program's unrounded results separate from the display."""
    path = os.environ.get("BIRD_PERF_RESULTS")
    script = os.path.basename(sys.argv[0])
    profiling = os.environ.get("PERF_RECORD", "0") != "0"

    def record(mode, **data):
        if path:
            with open(path, mode) as out:
                print(json.dumps(dict(script=script, options=vars(args), **data), allow_nan=False), file=out)

    if not loads or not all(loads.values()):
        raise ValueError("empty load plan")
    programs = implementations(args)
    record("x", loads=loads, profiling=profiling)
    for name, phases in loads.items():
        expected = {(node, phase) for node, phase, _ in phases}
        if len(expected) != len(phases):
            raise ValueError(f"{name}: duplicate phase in load plan")
        for number in range(1, args.repeat + 1):
            if args.repeat > 1:
                print(f"{name}, round {number}:", flush=True)
            results = {}
            for impl in programs:
                rows = measure(name, impl)
                record("a", load=name, round=number, impl=impl, rows=rows)
                samples = {(node, phase): values for node, phase, values in rows}
                if samples.keys() != expected or len(samples) != len(rows):
                    raise ValueError(f"{name}, round {number}, {impl}: duplicate or unmatched phases {expected ^ samples.keys()}")
                for node, phase, delivery in phases:
                    if not delivery:
                        continue
                    values = samples[node, phase]
                    field = "delivery ms" if "time" in values else "delivery s"
                    delay = values.get(field)
                    if type(delay) not in (int, float) or not 0 <= delay < float("inf"):
                        raise ValueError(f"{name}, round {number}, {impl}, {node}, {phase}: missing or invalid {field}")
                results[impl] = samples
            if profiling:
                print(f"{name}: profiling requested, no comparison")
            elif len(results) == 2:
                compare(name, results["ref"], results["new"])


def compare(name, ref, new):
    units = dict.fromkeys(k for values in (*ref.values(), *new.values()) for k in values)
    print(f"\n{name + ': new / ref':46}" + "".join(f" {unit:>8}" for unit in units))
    for (node, phase), values in ref.items():
        line = f"  {node + ' ' + phase:44}"
        for unit in units:
            before, after = values.get(unit), new[node, phase].get(unit)
            ratio = f"{after / before:.3g}" if before and after is not None else "-"
            line += f" {ratio:>{max(8, len(unit))}}"
        print(line)
    print(flush=True)
