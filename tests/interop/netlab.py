"""Small virtual networks for tests of routing daemons.

Everything runs in unprivileged user, network and mount namespaces, so the
network configuration of the host is never touched.
"""

import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

SYSCTLS = {
    "net.ipv4.ip_forward": 1,
    "net.ipv4.conf.all.rp_filter": 0,
    "net.ipv4.conf.default.rp_filter": 0,
    "net.ipv6.conf.all.forwarding": 1,
    "net.ipv6.conf.all.accept_dad": 0,
    "net.ipv6.conf.default.accept_dad": 0,
    "net.ipv6.conf.default.accept_ra": 0,
}

# This mark in a session of BGP is replaced by options for the behaviour of the original, but only for
# the new implementation, which follows the RFC by default. For scenarios which compare other things.
AS_ORIGINAL = "/* as original */"
BGP_AS_ORIGINAL = """long lived graceful restart aware; graceful restart stale time 0; send hold time double;
  refusal damping off; allow missing keepalive; hold timer graceful;"""


class Failure(Exception):
    """A check of a scenario did not hold."""


def enter_namespace():
    """Re-execute the script as root of new namespaces unless already there."""
    if os.environ.get("NETLAB_INSIDE"):
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
        return
    env = dict(os.environ, NETLAB_INSIDE="1")
    # The variable is that of tests in Rust. In a test kernel, we are root without a namespace for users.
    cmd = ["unshare", os.environ.get("BIRD_TEST_UNSHARE", "-Urnm") + "pf", "--mount-proc", "--kill-child", sys.executable, *sys.argv]
    sys.exit(subprocess.run(cmd, env=env).returncode)


def sh(*args, check=True):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


class Node:
    """A network namespace which may run one daemon."""

    def __init__(self, lab, name):
        self.lab, self.name = lab, name
        self.ns = name
        self.dir = os.path.join(lab.dir, name)
        os.makedirs(self.dir)
        self.proc = None
        self.impl = None
        self.wrap = []  # A command before that of the daemon, which executes it
        sh("ip", "netns", "add", self.ns)
        self.ip("link", "set", "lo", "up")
        # Written directly, the sysctl command is not installed everywhere.
        self.run("sh", "-c", "; ".join(f"echo {v} > /proc/sys/{k.replace('.', '/')}" for k, v in SYSCTLS.items()))

    def run(self, *args, check=True):
        return sh("ip", "netns", "exec", self.ns, *args, check=check)

    def popen(self, *args, **kw):
        p = subprocess.Popen(["ip", "netns", "exec", self.ns, *map(str, args)], **kw)
        self.lab.procs.append(p)
        return p

    def ip(self, *args, check=True):
        return sh("ip", "-n", self.ns, *args, check=check)

    def path(self, name):
        return os.path.join(self.dir, name)

    def write(self, name, text):
        """In configurations, `/*new text*/` is only for our implementation. The original ignores it
        as a comment."""
        if self.impl == "new":
            text = text.replace(AS_ORIGINAL, BGP_AS_ORIGINAL)
        if self.impl == "new" and name.endswith(".conf"):
            text = re.sub(r"/\*new (.*?)\*/", r"\1", text, flags=re.DOTALL)
        with open(self.path(name), "w") as f:
            f.write(text)
        return self.path(name)

    def start(self, impl, config, *opts):
        """Start the daemon `impl` ("ref" or "new") with a configuration."""
        self.impl = impl
        conf = self.write("bird.conf", f'log "{self.path("bird.log")}" all;\n' + config)
        binary = self.lab.binaries[impl]
        if not self.proc and os.path.exists(self.path("ctl")):
            # Left by a daemon which was killed
            os.unlink(self.path("ctl"))
        out = open(self.path("stderr"), "w")
        env = dict(os.environ)
        if impl == "ref" and self.lab.ref_libs:
            env["LD_LIBRARY_PATH"] = self.lab.ref_libs
        self.proc = self.popen(*self.wrap, binary, "-f", "-c", conf, "-s", self.path("ctl"), *opts, stderr=out, stdout=out, env=env)
        self.lab.wait(lambda: self.proc.poll() is not None or self.is_listening(), 10, f"{self.name} to start")
        if self.proc.poll() is not None:
            raise Failure(f"{self.name} ({impl}) exited at start:\n" + open(self.path("stderr")).read()[-2000:])

    def is_listening(self):
        """Clients can connect. The file of the socket is there a moment before that."""
        with open(f"/proc/{self.proc.pid}/net/unix") as f:
            sockets = [line.split() for line in f]
        return any(s[3] == "00010000" and s[-1] == self.path("ctl") for s in sockets)

    def stop(self, sig=signal.SIGTERM, timeout=15):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(sig)
            self.proc.wait(timeout)
        self.proc = None

    def reconfigure(self, config, cmd="configure"):
        self.write("bird.conf", f'log "{self.path("bird.log")}" all;\n' + config)
        return self.cli(cmd)

    def cli(self, cmd):
        """Raw reply of the daemon as a list of (code, text)."""
        return self.session([cmd])[0]

    def session(self, cmds):
        """Raw replies to commands sent through one connection."""
        import socket

        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(20)
            s.connect(self.path("ctl"))
            f = s.makefile("rw", newline="\n")
            self._reply(f)
            replies = []
            for c in cmds:
                f.write(c + "\n")
                f.flush()
                replies.append(self._reply(f))
            return replies

    @staticmethod
    def _reply(f):
        out, code = [], 0
        while True:
            line = f.readline()
            if not line:
                raise Failure("control connection closed")
            line = line.rstrip("\n")
            m = re.match(r"(\d{4})([- ])(.*)", line)
            if m:
                code = int(m[1])
                out.append((code, m[3]))
                if m[2] == " ":
                    return out
            else:
                out.append((code, line[1:]))

    def show(self, cmd):
        """Text of a reply without codes and the final status line."""
        r = self.cli(cmd)
        return "\n".join(t for c, t in r if c != 0)

    def proto_state(self, name):
        for line in self.show(f"show protocols {name}").splitlines():
            w = line.split()
            if w and w[0] == name:
                return w[3], " ".join(w[5:]) if len(w) > 5 else ""
        return None, None

    def changed_at(self, name):
        """When the state of a protocol has changed, in seconds of the day."""
        hours, minutes, seconds = re.findall(r" (\d+):(\d+):(\d+\.\d+)", self.show(f"show protocols {name}"))[-1]
        return int(hours) * 3600 + int(minutes) * 60 + float(seconds)

    def is_unchanged(self, name, since):
        """Is `changed_at` the same as before? It is made from two clocks for each command, so the last digit varies."""
        return abs(self.changed_at(name) - since) < 0.01

    def routes(self, args=""):
        """Networks shown by `show route`, with the text of each of them."""
        nets, cur = {}, None
        for c, t in self.cli(f"show route {args}"):
            if c == 1007 and t and not t[0].isspace() and not t.startswith("Table "):
                cur = re.split(r"  | (?:mpls \d+ )?(?:unicast|blackhole|unreachable|prohibited|multicast|none) \[", t)[0].strip()
                nets[cur] = [t]
            elif cur and c in (1007, 1008, 1012):
                nets[cur].append(t)
        return nets

    def kernel_routes(self, *args):
        return self.ip("route", "show", "proto", "bird", *args)

    def log(self):
        try:
            return open(self.path("bird.log")).read()
        except FileNotFoundError:
            return ""


class Lab:
    def __init__(self, binaries, ref_libs=None):
        self.binaries, self.ref_libs = binaries, ref_libs
        self.dir = tempfile.mkdtemp(prefix="netlab-", dir="/run")
        self.nodes, self.procs = {}, []

    def node(self, name):
        n = self.nodes[name] = Node(self, name)
        return n

    def link(self, a, b, *addrs, names=None):
        """Connect two nodes by veth. Addresses are pairs of strings."""
        ia, ib = names or (f"to-{b.name}", f"to-{a.name}")
        sh("ip", "link", "add", ia, "netns", a.ns, "type", "veth", "peer", "name", ib, "netns", b.ns)
        for x, y in addrs:
            a.ip("addr", "add", x, "dev", ia)
            b.ip("addr", "add", y, "dev", ib)
        a.ip("link", "set", ia, "up")
        b.ip("link", "set", ib, "up")
        return ia, ib

    def wait(self, cond, timeout, what):
        """Wait until a condition holds; exceptions count as not yet."""
        end = time.monotonic() + timeout
        err = None
        while True:
            try:
                r = cond()
                err = None
                if r:
                    return r
            except (Failure, OSError) as e:
                err = e
            if time.monotonic() > end:
                raise Failure(f"timeout waiting for {what}" + (f" ({err})" if err else ""))
            time.sleep(0.1)

    def wait_up(self, node, proto, info="", timeout=30):
        def up():
            state, text = node.proto_state(proto)
            return state == "up" and info in (text or "")

        self.wait(up, timeout, f"{node.name}: {proto} up {info}")

    def ended(self):
        """Processes which ended although nobody has stopped them or waited for their end."""
        # The code is set when a scenario asks for it.
        new = [p for p in self.procs if p.returncode is None and p.poll() is not None]
        stopped = (-signal.SIGTERM, -signal.SIGKILL)
        return [f"{' '.join(p.args[4:])[:200]} ended with {p.returncode}" for p in new if p.returncode not in stopped]

    def close(self, keep=None):
        for n in self.nodes.values():
            crashed = n.proc and n.proc.poll() not in (None, 0)
            if crashed:
                n.crash = n.proc.returncode
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
        for p in self.procs:
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        if keep:
            for n in self.nodes.values():
                shutil.copytree(n.dir, os.path.join(keep, n.name), dirs_exist_ok=True, ignore=shutil.ignore_patterns("ctl"))
        for n in self.nodes.values():
            sh("ip", "netns", "del", n.ns, check=False)


def check(cond, msg):
    if not cond:
        raise Failure(msg)
