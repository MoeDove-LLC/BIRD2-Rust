"""Small virtual networks for tests of routing daemons.

Everything runs in unprivileged user, network and mount namespaces, so the
network configuration of the host is never touched.
"""

import filecmp
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

PROTOCOL_CODES = {"disable": 9, "enable": 11, "restart": 12, "reload": 15, "reload in": 15, "reload out": 15}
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


class DeadlineExceeded(Failure):
    """An expired observation cannot be retried as a startup delay."""


def check_deadline(deadline, message):
    left = deadline - time.monotonic()
    if left <= 0:
        raise DeadlineExceeded(message)
    return left


def protocol_action(cmd):
    """One named protocol, excluding patterns and commands for all protocols."""
    action, _, name = cmd.rpartition(" ")
    if action in PROTOCOL_CODES and name != "all" and name.isidentifier():
        return PROTOCOL_CODES[action], name


def protocol_acknowledged(action, reply):
    code, target = action
    if len(reply) != 2 or reply[0][0] != code or reply[1] != (0, ""):
        return False
    name, _, message = reply[0][1].partition(":")
    return name == target and bool(message.strip())


def same_binary(new, ref):
    """A second path or a copy of the candidate is not an independent reference."""
    a, b = shutil.which(new), shutil.which(ref)
    return bool(a and b and filecmp.cmp(a, b, shallow=False))


def enter_namespace(*, timeout=3600):
    """Re-execute the script as root of new namespaces unless already there."""
    if os.environ.get("NETLAB_INSIDE"):
        subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
        return
    env = dict(os.environ, NETLAB_INSIDE="1")
    # The variable is that of tests in Rust. In a test kernel, we are root without a namespace for users.
    cmd = ["unshare", os.environ.get("BIRD_TEST_UNSHARE", "-Urnm") + "pf", "--mount-proc", "--kill-child", sys.executable, *sys.argv]
    # On timeout subprocess kills unshare, whose --kill-child ends the PID namespace.
    sys.exit(subprocess.run(cmd, env=env, timeout=timeout).returncode)


def sh(*args, check=True):
    r = subprocess.run([str(a) for a in args], capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(map(str, args))}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout


class ControlSocket(socket.socket):
    """Bound the whole reply even if the server keeps sending partial lines."""

    def recv_into(self, *args):
        self.settimeout(min(20, check_deadline(self.deadline, "control reply timed out")))
        return super().recv_into(*args)


class Node:
    """A network namespace which may run one daemon."""

    def __init__(self, lab, name):
        self.lab, self.name = lab, name
        self.ns = name
        self.dir = os.path.join(lab.dir, name)
        os.makedirs(self.dir)
        self.proc = None
        self.impl = None
        sh("ip", "netns", "add", self.ns)
        self.ip("link", "set", "lo", "up")
        # Written directly, the sysctl command is not installed everywhere.
        self.run("sh", "-c", "; ".join(f"echo {v} > /proc/sys/{k.replace('.', '/')}" for k, v in SYSCTLS.items()))

    def run(self, *args, check=True):
        return sh("ip", "netns", "exec", self.ns, *args, check=check)

    def popen_once(self, *args, **kw):
        """The caller waits for the command and checks its exit status."""
        return subprocess.Popen(["ip", "netns", "exec", self.ns, *map(str, args)], **kw)

    def popen(self, *args, **kw):
        """Start a process that must stay alive until explicitly stopped or lab cleanup."""
        p = self.popen_once(*args, **kw)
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

    def start(self, impl, config, *opts, before=()):
        """Start the daemon `impl` ("ref" or "new") with a configuration."""
        self.impl = impl
        conf = self.write("bird.conf", f'log "{self.path("bird.log")}" all;\n' + config)
        binary = self.lab.binaries[impl]
        out = open(self.path("stderr"), "w")
        env = dict(os.environ)
        if impl == "ref" and self.lab.ref_libs:
            env["LD_LIBRARY_PATH"] = self.lab.ref_libs
        self.proc = self.popen(*before, binary, "-f", "-c", conf, "-s", self.path("ctl"), *opts, stderr=out, stdout=out, env=env)

        def ready():
            # SIGKILL leaves the previous socket in place. Wait for a valid greeting.
            if self.proc.poll() is None:
                self.session(())
            return True

        self.lab.wait(ready, 10, f"{self.name} to start")
        if self.proc.poll() is not None:
            raise Failure(f"{self.name} ({impl}) exited at start:\n" + open(self.path("stderr")).read()[-2000:])

        self.note_started(impl)

    def note_started(self, impl):
        binary = self.lab.binaries[impl]
        check(os.path.samefile(f"/proc/{self.proc.pid}/exe", shutil.which(binary)),
              f"{self.name} did not start {binary}")
        self.lab.started.add(impl)

    def stop(self, sig=signal.SIGTERM, timeout=15):
        if self.proc is None:
            return
        check(self.proc.poll() is None, f"{self.name} exited before stop: {self.proc.returncode}")
        self.proc.send_signal(sig)
        self.expect_exit(-sig if sig == signal.SIGKILL else 0, timeout)

    def expect_exit(self, expected=0, timeout=15):
        """Reap the daemon after a shutdown command or a deliberate signal."""
        status = self.proc.wait(timeout)
        check(status == expected, f"{self.name} exited with {status}, expected {expected}")
        self.lab.procs.remove(self.proc)
        self.proc = None

    def reconfigure(self, config, cmd="configure"):
        self.write("bird.conf", f'log "{self.path("bird.log")}" all;\n' + config)
        return self.cli(cmd)

    def cli(self, cmd):
        """Raw reply of the daemon as a list of (code, text)."""
        return self.session([cmd])[0]

    def protocol_command(self, cmd):
        """Require an accepted change to a single protocol."""
        action = protocol_action(cmd)
        check(action, f"expected a named protocol action: {cmd}")
        reply = self.cli(cmd)
        check(protocol_acknowledged(action, reply), f"{cmd}: {reply}")

    def session(self, cmds):
        """Raw replies to commands sent through one connection."""
        return self.commands(cmds, lambda cmd, f: self._reply(f))

    def commands(self, cmds, read):
        """Consume each reply before sending the next command."""
        with ControlSocket(socket.AF_UNIX) as s:
            def arm(seconds):
                s.deadline = min(time.monotonic() + seconds, self.lab.phase_deadline)
                s.settimeout(min(20, check_deadline(s.deadline, "control command timed out")))

            arm(20)
            s.connect(self.path("ctl"))
            with s.makefile("r", newline="\n") as f:
                greeting = self._reply(f)
                check_deadline(s.deadline, "control greeting timed out")
                check(len(greeting) == 1 and greeting[0][0] == 1, f"unexpected control greeting: {greeting!r}")
                replies = []
                for c in cmds:
                    arm(20 if c.startswith("show route count") else 300)
                    s.sendall((c + "\n").encode())
                    reply = read(c, f)
                    if reply is not None:
                        replies.append(reply)
                    check_deadline(s.deadline, f"{c}: control reply timed out")
                return replies

    @staticmethod
    def _rows(f, *, discard=False):
        """Yield the rows of a single reply, including the final status."""
        code = 0
        while True:
            line = f.readline()
            if not line:
                raise Failure("control connection closed")
            if not line.endswith("\n"):
                raise Failure("incomplete control reply")
            if code and line[0] == " ":
                start, final = 1, False
            elif m := re.match(r"(\d{4})([- ])", line):
                code, start, final = int(m[1]), 5, m[2] == " "
            else:
                raise Failure(f"malformed control reply: {line!r}")
            if final or not discard or not 0 < code < 8000:
                yield code, line[start:-1], final
            if final:
                return

    @staticmethod
    def _reply(f, *, discard=False):
        return [(code, text) for code, text, _ in Node._rows(f, discard=discard)]

    def show(self, cmd):
        """Text of a reply without codes and the final status line."""
        r = self.cli(cmd)
        return "\n".join(t for c, t in r if c != 0)

    def protocol_rows(self):
        reply = self.cli("show protocols")
        check(reply and reply[0][0] == 2002 and reply[-1] == (0, ""), f"invalid protocol list: {reply[-2:]}")
        rows = []
        for code, line in reply[1:-1]:
            fields = line.split()
            check(code == 1002 and len(fields) >= 4, f"invalid protocol row: {code} {line}")
            rows.append(fields)
        return rows

    def proto_state(self, name):
        # A lookup by a missing name produces a syntax error on both daemons.
        # Only the complete list can establish absence.
        for fields in self.protocol_rows():
            if fields[0] == name:
                return fields[3], " ".join(fields[5:])
        return None, None

    def route_reply(self, args):
        reply = self.cli(f"show route {args}")
        if reply[-1] != (0, "") or any(not 0 < code < 8000 for code, _ in reply[:-1]):
            raise Failure(f"show route {args}: {reply[-2:]}")
        return reply[:-1]

    def routes(self, args=""):
        """Networks shown by `show route`, with the text of each of them."""
        nets, cur = {}, None
        for c, t in self.route_reply(args):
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
    node_type = Node
    phase_deadline = float("inf")

    def __init__(self, binaries, ref_libs=None):
        self.binaries, self.ref_libs = binaries, ref_libs
        self.dir = tempfile.mkdtemp(prefix="netlab-", dir="/run")
        self.nodes, self.procs = {}, []
        self.started = set()

    def config_parser(self, impl):
        """Check both outcomes before handing a parser to the worker threads."""
        env = dict(os.environ, LD_LIBRARY_PATH=self.ref_libs) if impl == "ref" and self.ref_libs else None
        program = self.binaries[impl]
        if os.path.dirname(program):
            program = os.path.abspath(program)

        def parse(config):
            result = subprocess.run(
                [program, "-p", "-c", "/dev/stdin"], input=config.encode("latin1", "replace"),
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60, cwd=self.dir,
            )
            message = result.stdout.decode(errors="replace")
            rejected = re.search(r"^bird: /dev/stdin:\d+:\d+ .+", message, re.M)
            check(result.returncode == int(bool(rejected)), f"{impl} exited {result.returncode}: {message[-1000:]}\n{config}")
            return result.returncode, message

        check(parse("router id 192.0.2.1; protocol device {}\n")[0] == 0, f"{impl} rejected the control input")
        check(parse("protocol device {\n")[0] == 1, f"{impl} accepted an incomplete configuration")

        def run(config):
            result = parse(config)
            self.started.add(impl)
            return result

        return run

    def node(self, name):
        n = self.nodes[name] = self.node_type(self, name)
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
        """Allow transient startup failures and bound commands inside the condition."""
        phase = self.phase_deadline
        end = min(time.monotonic() + timeout, phase)
        err = None
        while time.monotonic() < end:
            try:
                self.phase_deadline = end
                r, err = cond(), None
            except (DeadlineExceeded, TimeoutError):
                raise
            except (Failure, OSError) as e:
                r, err = None, e
            finally:
                self.phase_deadline = phase
            left = end - time.monotonic()
            if left <= 0:
                break
            if r:
                return r
            time.sleep(min(0.1, left))
        raise DeadlineExceeded(f"timeout waiting for {what}" + (f" ({err})" if err else ""))

    def wait_up(self, node, proto, info="", timeout=30):
        def up():
            state, text = node.proto_state(proto)
            return state == "up" and info in (text or "")

        self.wait(up, timeout, f"{node.name}: {proto} up {info}")

    def stop_helper(self, proc, timeout=5):
        """Stop a helper, allowing it to handle SIGTERM or to die from it."""
        check(proc.poll() is None, f"helper {proc.pid} exited before stop: {proc.returncode}")
        proc.terminate()
        status = proc.wait(timeout)
        check(status in (0, -signal.SIGTERM), f"helper {proc.pid} exited with {status}")
        self.procs.remove(proc)

    def close(self, keep=None):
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
