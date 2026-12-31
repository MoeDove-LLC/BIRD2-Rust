"""Daemons with controlled time for randomized tests, and running of many seeds."""

import argparse
import mmap
import os
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time

import netlab

HERE = os.path.dirname(os.path.abspath(__file__))

# The kernel has one table of neighbors for all namespaces. When other programs have filled
# it, packets to addresses without a permanent entry are lost silently, even multicast ones.
OSPF_GROUPS = [
    ("224.0.0.5", "01:00:5e:00:00:05"),
    ("224.0.0.6", "01:00:5e:00:00:06"),
    ("ff02::5", "33:33:00:00:00:05"),
    ("ff02::6", "33:33:00:00:00:06"),
]


class Clock:
    """The time which daemons started by `Daemon` have."""

    def __init__(self, lab):
        self.path = os.path.join(lab.dir, "clock")
        with open(self.path, "wb") as f:
            f.write(bytes(16))
        self.file = open(self.path, "r+b")
        self.map = mmap.mmap(self.file.fileno(), 16)
        self.mono, self.real = 1000 * 10**9, 1_700_000_000 * 10**9
        self.advance(0)

    def advance(self, seconds, jump=0):
        """Let time pass; the real time may also jump."""
        self.mono += int(seconds * 10**9)
        self.real += int((seconds + jump) * 10**9)
        self.map[:16] = struct.pack("qq", self.mono, self.real)


class Daemon:
    """A daemon in a node with a permanent control connection."""

    def __init__(self, lab, clock, node, impl):
        self.lab, self.clock, self.node, self.impl = lab, clock, node, impl
        self.ctl = None

    def start(self, config, *opts):
        n = self.node
        n.impl = self.impl
        conf = n.write("bird.conf", config)
        env = dict(os.environ, LD_PRELOAD=os.environ["FROZEN_LIB"], FROZEN_CLOCK=self.clock.path)
        if self.impl == "ref" and self.lab.ref_libs:
            env["LD_LIBRARY_PATH"] = self.lab.ref_libs
        if os.path.exists(n.path("ctl")):
            os.unlink(n.path("ctl"))
        out = open(n.path("stderr"), "a")
        n.proc = n.popen(self.lab.binaries[self.impl], "-f", "-c", conf, "-s", n.path("ctl"), *opts, stderr=out, stdout=out, env=env)
        self.lab.wait(self._connect, 60, f"{n.name} to start")
        n.note_started(self.impl)

    def _connect(self):
        if self.node.proc.poll() is not None:
            raise RuntimeError(f"{self.node.name} ({self.impl}) exited: {self.errors()}")
        s = socket.socket(socket.AF_UNIX)
        s.settimeout(60)
        s.connect(self.node.path("ctl"))
        self.ctl = s.makefile("rw", newline="\n")
        greeting = self.node._reply(self.ctl)
        netlab.check(len(greeting) == 1 and greeting[0][0] == 1, f"unexpected greeting: {greeting}")
        return True

    def errors(self):
        with open(self.node.path("stderr")) as f:
            return f.read()[-1500:]

    def command(self, text):
        """Lines of the reply."""
        self.ctl.write(text + "\n")
        self.ctl.flush()
        reply = self.node._reply(self.ctl)
        for code, line in reply:
            netlab.check(code < 8000, f"{self.node.name}: {text}: {code} {line}")
        return [t for _, t in reply]

    def sync(self, times=2):
        """Let the daemon see the time and process everything it has received."""
        try:
            for _ in range(times):
                self.command("show status")
        except (netlab.Failure, OSError):
            raise netlab.Failure(f"{self.node.name} ({self.impl}) died: {self.errors()}") from None

    def configure(self, config):
        self.node.write("bird.conf", config)
        reply = self.command("configure")
        if not any(t.startswith("Reconfig") for t in reply):
            raise RuntimeError("\n".join(reply))

    def stop(self, sig):
        self.ctl = None
        self.node.proc.send_signal(sig)
        if sig == signal.SIGKILL:
            status = self.node.proc.wait(10)
            netlab.check(status == -sig, f"{self.node.name} exited with {status} before kill")
            self.node.proc = None


def packet_socket(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((dev, 0))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 << 20)
    s.setblocking(False)
    return s


def frames(sock):
    """Received frames."""
    while True:
        try:
            f, addr = sock.recvfrom(70000)
        except BlockingIOError:
            return
        except OSError:
            # The interface went down
            continue
        if addr[2] != socket.PACKET_OUTGOING:
            yield f


def wait_link(lab, node, dev, is_up, outer=None):
    """The kernel finishes changes of links later, in particular when it is busy. Until then,
    packets are lost."""
    states = ("state UP",) if is_up else ("state DOWN", "state LOWERLAYERDOWN")
    lab.wait(lambda: any(s in node.ip("link", "show", dev) for s in states), 60, f"link {dev} of {node.name}")
    if outer:
        lab.wait(lambda: any(s in netlab.sh("ip", "link", "show", outer) for s in states), 60, f"link {outer}")


def main(description, run, steps):
    """Command line of a randomized test. `run(lab, seed, steps, verbose)` checks one seed; a
    failure is `netlab.Failure`, and a returned string is a remark."""
    ap = argparse.ArgumentParser(description=description, allow_abbrev=False)
    ap.add_argument("--new", required=True)
    ap.add_argument("--ref", required=True, help="the original program")
    ap.add_argument("--ref-libs", help="LD_LIBRARY_PATH of the original program")
    ap.add_argument("--seeds", default="1-20", help="one seed or a range")
    ap.add_argument("--steps", type=int, default=steps)
    ap.add_argument("--keep", help="directory for logs of failed seeds")
    ap.add_argument("-j", type=int, default=4, help="seeds running at once")
    ap.add_argument("-v", action="store_true", help="show steps")
    ap.add_argument("--single", type=int, help=argparse.SUPPRESS)
    args = ap.parse_args()
    if min(args.steps, args.j) < 1:
        ap.error("--steps and -j must be positive")
    seeds = re.fullmatch(r"(\d+)(?:-(\d+))?", args.seeds)
    if not seeds or int(seeds[1]) > int(seeds[2] or seeds[1]):
        ap.error("--seeds requires a seed or an ascending range")
    if netlab.same_binary(args.new, args.ref):
        ap.error("--new and --ref must be distinct binaries")

    if args.single is not None:
        netlab.enter_namespace(timeout=3600)
        return run_seed(run, args)

    with tempfile.TemporaryDirectory() as tmp:
        lib = os.path.join(tmp, "frozen_clock.so")
        subprocess.run(["cc", "-shared", "-fPIC", "-O2", "-o", lib, os.path.join(HERE, "frozen_clock.c")], check=True)
        os.environ["FROZEN_LIB"] = lib
        todo = list(range(int(seeds[1]), int(seeds[2] or seeds[1]) + 1))
        running, failed = [], 0
        while todo or running:
            while todo and len(running) < args.j:
                running.append(subprocess.Popen([sys.executable, *sys.argv, "--single", str(todo.pop(0))]))
            for p in running[:]:
                if p.poll() is not None:
                    failed += p.returncode != 0
                    running.remove(p)
            time.sleep(0.05)
    return 1 if failed else 0


def run_seed(run, args):
    seed = args.single
    lab = netlab.Lab({"new": args.new, "ref": args.ref}, args.ref_libs)
    keep = None
    try:
        remark = run(lab, seed, args.steps, args.v)
        netlab.check(lab.started == {"ref", "new"}, f"expected both implementations, ran {sorted(lab.started)}")
        for n in lab.nodes.values():
            if n.proc and n.proc.poll() is not None:
                raise netlab.Failure(f"{n.name} exited with {n.proc.returncode}")
        print(f"ok   {seed}: {remark}", flush=True)
        return 0
    except netlab.Failure as e:
        print(f"FAIL {seed}: {e}", flush=True)
        if args.keep:
            keep = os.path.join(args.keep, str(seed))
            os.makedirs(keep, exist_ok=True)
        return 1
    finally:
        lab.close(keep)
