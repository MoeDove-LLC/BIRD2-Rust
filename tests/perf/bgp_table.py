#!/usr/bin/env python3
"""Time and memory needed for large BGP tables.

    bgp_table.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--routes 200000] [--senders 2] [--ipv6] [--tables import,export] [--repeat 1]

    sender 1 ... sender N  ->  tested daemon  ->  receiver

All sessions are EBGP. Senders and the receiver are always the original
implementation; every program given is tested in the middle, one after another.
Every sender announces the same networks with its own attributes. Measured is
the time until the receiver has processed the final state, and the CPU time and memory
of the tested daemon. The reconnect phase includes waiting for the receiver
to discard the old table before the session reopens. For non-winning paths and
reloads the input counter must also advance. Where the kernel allows it, executed
instructions and cycles are counted too. They depend less on other load than times do.

With `--repeat`, programs take turns and the lowest values are compared at the end.
The peak of memory in a phase is shown when it is higher than the memory at its end.
PERF_RECORD="NUMBER perf record ..." runs a profiler with `-p PID` during the phase with
that number.
"""

import ctypes
import os
import random
import re
import shlex
import signal
import struct
import subprocess
import time

from benchmark import Lab, common_arguments, count, enter_namespace, implementations, positive
from netlab import check  # noqa: E402


def networks(count, ipv6=False):
    """Networks with lengths similar to those of the Internet."""
    rnd, nets = random.Random(1), set()
    if ipv6:
        while len(nets) < count:
            length = rnd.choices([48, 44, 40, 36, 32, 29], [50, 10, 11, 6, 20, 3])[0]
            nets.add((0x2000 << 112 | rnd.getrandbits(125) >> (128 - length) << (128 - length), length))
        parts = lambda a: ":".join(f"{a >> s & 0xffff:x}" for s in (112, 96, 80))
        return [f"{parts(a)}::/{n}" for a, n in sorted(nets)]
    while len(nets) < count:
        length = rnd.choices([24, 23, 22, 21, 20, 19, 18, 16], [60, 9, 11, 5, 5, 4, 3, 3])[0]
        a = rnd.randrange(0x01000000, 0xDF000000) >> (32 - length) << (32 - length)
        if a >> 24 not in (10, 127):
            nets.add((a, length))
    return [f"{a >> 24}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}/{n}" for a, n in sorted(nets)]


def attributes(rnd, more=""):
    # Without the numbers of the tested daemon and its neighbors
    path = " ".join(f"bgp_path.prepend({rnd.randrange(70000, 400000)});" for _ in range(rnd.randrange(1, 5)))
    communities = " ".join(
        f"bgp_community.add(({rnd.randrange(1, 65000)}, {rnd.randrange(65000)}));" for _ in range(rnd.randrange(6))
    )
    return "{ " + path + " " + communities + more + " }"


def static_routes(rnd, nets, more=""):
    """Seven routes in a row share attributes on average."""
    attrs = attributes(rnd, more)
    for n in nets:
        if rnd.random() < 1 / 7:
            attrs = attributes(rnd, more)
        yield f"route {n} blackhole {attrs};"


def address(link, side, ipv6=False):
    return f"fd00:{link}::{side}" if ipv6 else f"10.0.{link}.{side}"


def link(lab, a, b, number, ipv6=False):
    lab.link(a, b, tuple(f"{address(number, side, ipv6)}/{64 if ipv6 else 24}" for side in (1, 2)))


CHANGES = 10


def changed_routes(total):
    """A twentieth of a sender's table, at least one route."""
    return max(1, total // 20)


def channels(reply):
    """BGP sessions in a single-family load, with counters scoped to each peer."""
    if not reply or reply[-1] != (0, ""):
        raise ValueError("incomplete protocol list")
    peers, rows = {}, None
    for code, line in reply[:-1]:
        if not 0 < code < 8000:
            raise ValueError(f"protocol list error: {line}")
        if code == 1002:
            fields = line.split()
            if len(fields) < 4:
                raise ValueError(f"bad protocol row: {line}")
            rows = None
            if fields[1] == "BGP":
                name = fields[0]
                if name in peers:
                    raise ValueError(f"duplicate session {name}")
                rows = {}
                peers[name] = (fields[3] == "up" and fields[-1] == "Established", rows)
        elif rows is not None:
            label, _, value = line.lstrip().partition(":")
            if label in ("Routes", "Import updates", "Import withdraws"):
                if code != 1006 or label in rows:
                    raise ValueError(f"bad counters for {name}: {line}")
                rows[label] = value
    return peers


def check_channels(reply, expected):
    """Each peer has one channel. A down channel has no statistics row."""
    actual = {}
    for name, (up, rows) in channels(reply).items():
        if not up:
            if "Routes" in rows:
                raise ValueError(f"counters for inactive peer {name}")
            actual[name] = None
            continue
        row = re.fullmatch(r" +(\d+) imported, (\d+) exported, (\d+) preferred", rows.get("Routes", ""))
        if not row:
            raise ValueError(f"bad counters for {name}: {rows}")
        actual[name] = (int(row[1]), int(row[2]))
    if actual != expected:
        raise ValueError(f"channel counts {actual}, expected {expected}")


def import_updates(node, peer):
    """Count updates processed, including unchanged routes on a refresh."""
    peers = channels(node.cli(f"show protocols all {peer}"))
    if peers.keys() != {peer} or not peers[peer][0]:
        raise ValueError(f"expected established {peer}, got {peers}")
    row = peers[peer][1].get("Import updates", "")
    match = re.fullmatch(r" +(\d+) +0 +0 +(\d+) +(\d+)", row)
    if not match or int(match[1]) != int(match[2]) + int(match[3]):
        raise ValueError(f"{peer}: invalid or rejected input: {row}")
    return int(match[1])


def sender(i, nets, ipv6=False):
    rnd = random.Random(100 + i)
    family = "ipv6" if ipv6 else "ipv4"
    return "\n".join(
        [
            f"router id 192.0.2.{i};",
            "protocol device {}",
            f"protocol static s {{ disabled; {family};",
            *static_routes(rnd, nets),
            "}",
            # Other attributes for a part of networks
            f"protocol static changes {{ disabled; {family} {{ preference 250; }};",
            *static_routes(rnd, sorted(rnd.sample(nets, changed_routes(len(nets)))), " bgp_community.add((65000, 7));"),
            "}",
            f"protocol bgp b {{ local {address(i, 1, ipv6)} as {65000 + i}; neighbor {address(i, 2, ipv6)} as 65100;",
            f"{family} {{ import none; export all; next hop self; }}; }}",
        ]
    )


def tested(senders, ipv6=False, tables=""):
    family, longest = ("ipv6", 48) if ipv6 else ("ipv4", 24)
    kept = "".join(f" {t} table;" for t in tables.split(",") if t)
    sessions = "".join(
        f"protocol bgp s{i} {{ local {address(i, 2, ipv6)} as 65100; neighbor {address(i, 1, ipv6)} as {65000 + i};"
        f" {family} {{ import filter {{ if net.len > {longest} then reject; bgp_local_pref = {100 + i};"
        f" bgp_community.add((65100, {i})); accept; }}; export none;{kept} }}; }}\n"
        for i in range(1, senders + 1)
    )
    return (
        "router id 192.0.2.100; protocol device {}\n"
        + sessions
        + f"protocol bgp r {{ local {address(0, 1, ipv6)} as 65100; neighbor {address(0, 2, ipv6)} as 65200;"
        + f" {family} {{ import none; export all;{kept} }}; }}\n"
    )


def receiver_config(ipv6=False):
    return f"""
router id 192.0.2.200; protocol device {{}}
protocol bgp b {{ local {address(0, 2, ipv6)} as 65200; neighbor {address(0, 1, ipv6)} as 65100;
  {"ipv6" if ipv6 else "ipv4"} {{ import all; export none; }}; }}
"""


class Counters:
    """Instructions and cycles of a process in user mode (`perf_event_open`)."""

    HARDWARE = {"instructions": 1, "cycles": 0}
    # inherit, exclude_kernel, exclude_hv
    FLAGS = 1 << 1 | 1 << 5 | 1 << 6
    SYSCALL = {"x86_64": 298, "aarch64": 241}

    def __init__(self, pid):
        self.fds = {name: [] for name in self.HARDWARE}
        number = self.SYSCALL.get(os.uname().machine)
        libc = ctypes.CDLL(None, use_errno=True)
        for task in map(int, os.listdir(f"/proc/{pid}/task")):
            for name, config in self.HARDWARE.items():
                attr = struct.pack("IIQQQQQ", 0, 64, config, 0, 0, 0, self.FLAGS).ljust(64, b"\0")
                fd = libc.syscall(number, attr, task, -1, -1, 0) if number else -1
                if fd >= 0:
                    self.fds[name].append(fd)

    def read(self):
        """Millions of events since the beginning, nothing when they cannot be counted."""
        return {
            name: sum(struct.unpack("Q", os.read(fd, 8))[0] for fd in fds) / 1e6
            for name, fds in self.fds.items()
            if fds
        }

    def close(self):
        for fd in sum(self.fds.values(), []):
            os.close(fd)


class Meter:
    # Values of all runs: by phase, quantity and program
    results = {}

    def __init__(self, lab, node):
        self.lab, self.impl = lab, node.impl
        # `ip netns exec` replaces itself by the program.
        self.pid = node.proc.pid
        self.counters = Counters(self.pid)
        self.phase, self.profiler = 1, None
        self.restart()

    def cpu_time(self):
        ns = 0
        for task in os.listdir(f"/proc/{self.pid}/task"):
            with open(f"/proc/{self.pid}/task/{task}/schedstat") as f:
                ns += int(f.read().split()[0])
        return ns / 1e9

    def memory(self, peak=False):
        """Megabytes, including those which are in swap now"""
        with open(f"/proc/{self.pid}/status") as f:
            sizes = {line.split(":")[0]: int(line.split()[1]) / 1024 for line in f if line.startswith("Vm")}
        now = sizes["VmRSS"] + sizes["VmSwap"]
        return max(now, sizes["VmHWM"]) if peak else now

    def report(self, what, until=None, *, verify=None):
        """Sample before validation. Publish only after it confirms delivery."""
        end = until or time.monotonic()
        cpu, events = self.cpu_time() - self.cpu, self.counters.read()
        now, peak = self.memory(), self.memory(peak=True)
        if self.profiler:
            self.profiler.send_signal(signal.SIGINT)
            self.profiler.wait()
            self.profiler = None
        if verify:
            end = verify()
        t = end - self.t
        text = f"  {what:34} {t:7.1f} s   cpu {cpu:7.2f} s   {now:5.0f} MB"
        values = {"s": t, "s of CPU": cpu, "MB": now, "MB at most": peak}
        for name in events:
            values["M" + name] = events[name] - self.events[name]
            text += f"   {values['M' + name]:7.0f} M{name}"
        if peak > now * 1.02 + 1:
            text += f"   peak {peak:.0f} MB"
        print(text, flush=True)
        for unit, value in values.items():
            self.results.setdefault(what, {}).setdefault(unit, {}).setdefault(self.impl, []).append(value)
        self.phase += 1
        self.restart()

    def note_later_memory(self, what, seconds=1.5):
        """Memory some time after the end of a phase, when unused one has been returned"""
        time.sleep(seconds)
        now = self.memory()
        print(f"    {now:.0f} MB after {seconds} s", flush=True)
        self.results[what].setdefault("MB later", {}).setdefault(self.impl, []).append(now)
        self.restart()

    def is_idle(self):
        before = self.cpu_time()
        time.sleep(1)
        return self.cpu_time() - before < 0.05

    def restart(self):
        """The phase begins now."""
        number, *profiler = shlex.split(os.environ.get("PERF_RECORD", "0"))
        if self.phase == int(number) and not self.profiler:
            self.profiler = subprocess.Popen([*profiler, "-p", str(self.pid)], stderr=subprocess.DEVNULL)
            time.sleep(0.5)
        with open(f"/proc/{self.pid}/clear_refs", "w") as f:
            # Forget the peak of memory.
            f.write("5")
        self.events = self.counters.read()
        self.t, self.cpu = time.monotonic(), self.cpu_time()


def compare(args, run):
    """Run a load with all programs in turns. When it is repeated, compare the lowest
    values."""
    impls = implementations(args)
    Meter.results = {}
    for _ in range(args.repeat):
        for impl in impls:
            run(impl)
    if args.repeat == 1 or len(impls) == 1:
        return
    units = ["Minstructions", "Mcycles", "s of CPU", "s", "MB", "MB at most"]
    if any("MB later" in values for values in Meter.results.values()):
        units.append("MB later")
    print(f"{'lowest values, the original and new':36}" + "".join(f"{u:>24}" for u in units))
    for phase, values in Meter.results.items():
        text = ""
        for unit in units:
            ref, new = (min(values.get(unit, {}).get(impl, [0])) for impl in impls)
            digits = 2 if unit == "s of CPU" else 1 if unit == "s" else 0
            text += f"{ref:10.{digits}f}{new:8.{digits}f}{new / ref if ref else 0:6.2f}"
        print(f"= {phase:34}{text}")


def finish(nodes, quiet=0.4):
    """Wait until daemons have nothing to do. Returns when they did something for the last
    time."""
    def cpu_time(node):
        check(node.proc.poll() is None, f"{node.name} exited during measurement")
        with open(f"/proc/{node.proc.pid}/schedstat") as f:
            return int(f.read().split()[0])

    now = time.monotonic()
    seen = {n: (cpu_time(n), now) for n in nodes}
    while now - max(t for _, t in seen.values()) < quiet:
        time.sleep(0.01)
        now = time.monotonic()
        for n in nodes:
            cpu = cpu_time(n)
            if cpu - seen[n][0] > 2_000_000:
                seen[n] = (cpu, now)
    return max(t for _, t in seen.values())


def run(args, impl, nets):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    try:
        dut, receiver = lab.node("dut"), lab.node("receiver")
        link(lab, dut, receiver, 0, args.ipv6)
        senders = []
        for i in range(1, args.senders + 1):
            s = lab.node(f"s{i}")
            link(lab, s, dut, i, args.ipv6)
            s.start("ref", sender(i, nets, args.ipv6))
            senders.append(s)
        receiver.start("ref", receiver_config(args.ipv6))
        dut.start(impl, tested(args.senders, args.ipv6, args.tables))
        for p in ["r", *(f"s{i}" for i in range(1, args.senders + 1))]:
            lab.wait_up(dut, p, "Established")
        table = "master6" if args.ipv6 else "master4"

        def received(what=""):
            return count(receiver, what, table=table)

        for s in senders:
            s.cli("enable s")
            lab.wait(lambda: count(s, table=table) == len(nets), 120, "routes of a sender")
            s.cli("disable b")
        time.sleep(1)
        family = "IPv6 " if args.ipv6 else ""
        tables = f", tables: {args.tables}" if args.tables else ""
        print(f"{impl}: {len(nets)} {family}networks, {args.senders} senders{tables}", flush=True)
        m = Meter(lab, dut)

        def report(what, is_done, wanted):
            """Wait for the end of all work, which should give the wanted result."""
            end = time.monotonic() + 600
            until = finish([dut, receiver, *senders])
            while not is_done():
                check(time.monotonic() < end, f"timeout waiting for {wanted}")
                time.sleep(0.1)
                until = finish([dut, receiver, *senders])
            m.report(what, until)

        last = lambda i: f"where bgp_community ~ [(65100, {i})]"
        for i, s in enumerate(senders, 1):
            s.cli("enable b")
            lab.wait_up(dut, f"s{i}", "Established")
            m.restart()
            # The latest sender has the highest preference.
            report(f"table {i} received and sent", lambda: received(last(i)) == len(nets), f"routes of sender {i}")

        batch = changed_routes(len(nets))
        changed = lambda: received("where bgp_community ~ [(65000, 7)]")
        for _ in range(CHANGES // 2):
            for command, expected in (("enable", batch), ("disable", 0)):
                senders[-1].cli(f"{command} changes")
                lab.wait(lambda: changed() == expected, 600, "changed routes")
        check(received(last(args.senders)) == len(nets), "best routes missing after changes")
        m.report(f"{CHANGES} best-path changes ({batch} each)")

        # These routes cannot win. Wait for the input, not a change at the receiver.
        updates = import_updates(dut, "s1")
        m.restart()

        def processed():
            current = import_updates(dut, "s1")
            return current if current >= updates + batch else None

        for _ in range(CHANGES // 2):
            for command in ("enable", "disable"):
                senders[0].cli(f"{command} changes")
                updates = lab.wait(processed, 600, f"{command} other paths")
        check(received(last(args.senders)) == len(nets) and changed() == 0, "changed non-best paths leaked")
        m.report(f"{CHANGES} other-path changes ({batch} each)")

        def delivered():
            return received(last(args.senders - 1)) == len(nets)

        senders[-1].cli("disable b")
        report("best session lost", delivered, "another best route")
        # The final routes are identical. Hold the session down so the
        # receiver's old table cannot be mistaken for a fresh export.
        dut.cli("disable r")
        lab.wait(lambda: dut.proto_state("r")[0] == "down" and received() == 0, 600, "session down and receiver empty")
        dut.cli("enable r")
        lab.wait_up(dut, "r", "Established")
        report("session cycled and table resent", delivered, "the table after reconnection")
        # With an import table the same command replays local inputs.
        updates = import_updates(dut, "s1") + len(nets)
        m.restart()
        dut.cli("reload in s1")
        report("reload of a session", lambda: import_updates(dut, "s1") >= updates and delivered(), "all reloaded paths")
        for s in senders[:-1]:
            s.cli("disable b")
        report("all sessions lost", lambda: received() == 0, "removal of all routes")
        time.sleep(5)
        m.report("5 s later")
        check(dut.proc.poll() is None, "the tested daemon has died")
        m.counters.close()
    finally:
        lab.close()


def add_tables(parser):
    parser.add_argument("--tables", default="", choices=["import", "export", "import,export", "export,import"])


def main():
    p = common_arguments(__doc__)
    p.add_argument("--routes", type=positive, default=200_000)
    p.add_argument("--senders", type=positive, default=2)
    p.add_argument("--ipv6", action="store_true")
    add_tables(p)
    args = p.parse_args()
    check(args.senders >= 2, "at least two senders are needed")
    enter_namespace()
    nets = networks(args.routes, args.ipv6)
    compare(args, lambda impl: run(args, impl, nets))


if __name__ == "__main__":
    main()
