#!/usr/bin/env python3
"""Time and memory needed for large BGP tables.

    bgp_table.py --ref /path/to/original/bird [--ref-libs DIR] [--new target/release/bird]
                 [--routes 200000] [--senders 2] [--updates 1000]

    sender 1 ... sender N  ->  tested daemon  ->  receiver

All sessions are EBGP. Senders and the receiver are always the original
implementation; every program given is tested in the middle, one after another.
Every sender announces the same networks with its own attributes. Measured is
the time until the receiver has got the final state, and the CPU time and memory
of the tested daemon.
"""

import argparse
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "../interop"))
from netlab import Lab, check, enter_namespace  # noqa: E402

TICK = os.sysconf("SC_CLK_TCK")


def networks(count):
    """Networks with lengths similar to those of the Internet."""
    rnd, nets = random.Random(1), set()
    while len(nets) < count:
        length = rnd.choices([24, 23, 22, 21, 20, 19, 18, 16], [60, 9, 11, 5, 5, 4, 3, 3])[0]
        a = rnd.randrange(0x01000000, 0xDF000000) >> (32 - length) << (32 - length)
        if a >> 24 not in (10, 127):
            nets.add((a, length))
    return [f"{a >> 24}.{a >> 16 & 255}.{a >> 8 & 255}.{a & 255}/{n}" for a, n in sorted(nets)]


def attributes(rnd):
    # Without the numbers of the tested daemon and its neighbors
    path = " ".join(f"bgp_path.prepend({rnd.randrange(70000, 400000)});" for _ in range(rnd.randrange(1, 5)))
    communities = " ".join(
        f"bgp_community.add(({rnd.randrange(1, 65000)}, {rnd.randrange(65000)}));" for _ in range(rnd.randrange(6))
    )
    return "{ " + path + " " + communities + " }"


def sender(i, nets):
    """Seven routes in a row share attributes on average."""
    rnd = random.Random(100 + i)
    routes, attrs = [], attributes(rnd)
    for n in nets:
        if rnd.random() < 1 / 7:
            attrs = attributes(rnd)
        routes.append(f"route {n} blackhole {attrs};")
    return "\n".join(
        [
            f"router id 192.0.2.{i};",
            "protocol device {}",
            "protocol static s { disabled; ipv4;",
            *routes,
            "}",
            f"protocol bgp b {{ local 10.0.{i}.1 as {65000 + i}; neighbor 10.0.{i}.2 as 65100;",
            "ipv4 { import none; export all; next hop self; }; }",
        ]
    )


def tested(senders):
    sessions = "".join(
        f"protocol bgp s{i} {{ local 10.0.{i}.2 as 65100; neighbor 10.0.{i}.1 as {65000 + i};"
        f" ipv4 {{ import filter {{ if net.len > 24 then reject; bgp_local_pref = {100 + i};"
        f" bgp_community.add((65100, {i})); accept; }}; export none; }}; }}\n"
        for i in range(1, senders + 1)
    )
    return (
        "router id 192.0.2.100; protocol device {}\n"
        + sessions
        + "protocol bgp r { local 10.0.0.1 as 65100; neighbor 10.0.0.2 as 65200; ipv4 { import none; export all; }; }\n"
    )


RECEIVER = """
router id 192.0.2.200; protocol device {}
protocol bgp b { local 10.0.0.2 as 65200; neighbor 10.0.0.1 as 65100; ipv4 { import all; export none; }; }
"""


class Meter:
    def __init__(self, lab, node):
        self.lab = lab
        # `ip netns exec` replaces itself by the program.
        self.pid = node.proc.pid
        self.t, self.cpu = time.monotonic(), self.cpu_time()

    def cpu_time(self):
        with open(f"/proc/{self.pid}/stat") as f:
            return sum(map(int, f.read().rsplit(")", 1)[1].split()[11:13])) / TICK

    def memory(self):
        with open(f"/proc/{self.pid}/status") as f:
            return next(int(line.split()[1]) // 1024 for line in f if line.startswith("VmRSS"))

    def report(self, what):
        t, cpu = time.monotonic(), self.cpu_time()
        print(f"  {what:34} {t - self.t:7.1f} s   cpu {cpu - self.cpu:7.2f} s   {self.memory():5} MB", flush=True)
        self.t, self.cpu = time.monotonic(), self.cpu_time()

    def is_idle(self):
        before = self.cpu_time()
        time.sleep(1)
        return self.cpu_time() - before < 0.05

    def restart(self):
        self.t, self.cpu = time.monotonic(), self.cpu_time()


def count(node, what=""):
    text = node.show(f"show route count {what}")
    return int(text.split()[0])


def run(args, impl, nets):
    lab = Lab({"ref": args.ref, "new": args.new}, args.ref_libs)
    try:
        dut, receiver = lab.node("dut"), lab.node("receiver")
        lab.link(dut, receiver, ("10.0.0.1/24", "10.0.0.2/24"))
        senders = []
        for i in range(1, args.senders + 1):
            s = lab.node(f"s{i}")
            lab.link(s, dut, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"))
            s.start("ref", sender(i, nets))
            senders.append(s)
        receiver.start("ref", RECEIVER)
        dut.start(impl, tested(args.senders))
        for p in ["r", *(f"s{i}" for i in range(1, args.senders + 1))]:
            lab.wait_up(dut, p, "Established")
        for s in senders:
            s.cli("enable s")
            lab.wait(lambda: count(s) == len(nets), 120, "routes of a sender")
            s.cli("disable b")
        time.sleep(1)
        print(f"{impl}: {len(nets)} networks, {args.senders} senders", flush=True)
        m = Meter(lab, dut)
        last = lambda i: f"where bgp_community ~ [(65100, {i})]"
        for i, s in enumerate(senders, 1):
            s.cli("enable b")
            lab.wait_up(dut, f"s{i}", "Established")
            m.restart()
            # The latest sender has the highest preference.
            lab.wait(lambda: count(receiver, last(i)) == len(nets), 600, f"routes of sender {i}")
            m.report(f"table {i} received and sent")
        senders[-1].cli("disable b")
        lab.wait(lambda: count(receiver, last(args.senders - 1)) == len(nets), 600, "another best route")
        m.report("best session lost")
        dut.cli("restart r")
        lab.wait_up(dut, "r", "Established")
        lab.wait(lambda: count(receiver) == len(nets), 600, "the table after a restart")
        m.report("table sent to a restarted neighbor")
        dut.cli("reload in s1")
        time.sleep(1)
        lab.wait(m.is_idle, 600, "the end of the refresh")
        m.report("route refresh of a session")
        for s in senders[:-1]:
            s.cli("disable b")
        lab.wait(lambda: count(receiver) == 0, 600, "removal of all routes")
        m.report("all sessions lost")
        check(dut.proc.poll() is None, "the tested daemon has died")
    finally:
        lab.close()


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--ref", required=True)
    p.add_argument("--ref-libs")
    p.add_argument("--new")
    p.add_argument("--routes", type=int, default=200_000)
    p.add_argument("--senders", type=int, default=2)
    args = p.parse_args()
    check(args.senders >= 2, "at least two senders are needed")
    enter_namespace()
    nets = networks(args.routes)
    for impl in ["ref"] + (["new"] if args.new else []):
        run(args, impl, nets)


if __name__ == "__main__":
    main()
