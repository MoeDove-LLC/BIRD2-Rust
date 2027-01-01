"""Process and control contracts for the load tests."""

import argparse
import os
import re
import shlex
import signal
import subprocess
import sys
import time
from contextlib import closing, nullcontext
from itertools import repeat
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop"))
import netlab  # noqa: E402


def positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("expected a positive integer")
    return number


def scale(value):
    number = float(value)
    if not 0 < number < float("inf"):
        raise argparse.ArgumentTypeError("expected a finite positive number")
    return number


def common_arguments(description, *, require_ref=True):
    def program(path):
        if not path:
            raise argparse.ArgumentTypeError("expected a daemon path")
        return path

    parser = argparse.ArgumentParser(description=description, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    parser.add_argument("--ref", type=program, required=require_ref, help="the original daemon")
    parser.add_argument("--ref-libs", help="directory with libraries for it")
    parser.add_argument("--new", type=program, help="the daemon of this repository")
    parser.add_argument("--repeat", type=positive, default=1, help="how many times to run each program, in turns")
    return parser


def parse_loads(parser, names, *, dest="names"):
    """Validate every requested load before creating a namespace or starting a daemon."""
    names = list(names)
    parser.add_argument(dest, nargs="*", metavar="load", help=", ".join(names))
    args = parser.parse_args()
    if not (args.ref or args.new):
        parser.error("--ref or --new is needed")
    unknown = [name for name in getattr(args, dest) if name not in names]
    if unknown:
        parser.error("unknown loads: " + ", ".join(unknown))
    return args


def implementations(args):
    only = getattr(args, "only", None)
    selected = [name for name in ("ref", "new") if getattr(args, name) and only in (None, name)]
    if len(selected) == 2 and netlab.same_binary(args.new, args.ref):
        raise ValueError("comparison requires distinct candidate and reference binaries")
    return selected


def enter_namespace():
    timeout = int(os.environ.get("BIRD_PERF_TIMEOUT", "3600"))
    if timeout <= 0:
        raise ValueError("BIRD_PERF_TIMEOUT must be a positive number of seconds")
    netlab.enter_namespace(timeout=timeout)


class MeasuredNode(netlab.Node):
    """A failed command invalidates a measurement, even while polling for convergence."""

    def read(self, cmd, f, *, discard=False, count_reply=False, networks=None, hops=0):
        try:
            if networks is None:
                action = netlab.protocol_action(cmd)
                reply = self._reply(f, discard=discard and not action)
            else:
                check_listing(self._rows(f), cmd, networks, hops)
        except (OSError, netlab.Failure) as e:
            raise RuntimeError(f"{self.name} {cmd}: {e}") from e
        if not self.proc or self.proc.poll() is not None:
            raise RuntimeError(f"{self.name} stopped during {cmd}")
        if networks is not None:
            return
        if action:
            valid = netlab.protocol_acknowledged(action, reply)
        else:
            success = {
                "configure": (3, 4),
                "configure undo": (3, 4),
                "configure check": (20,),
                "show status": (13,),
            }.get(cmd, (0, 14) if count_reply else (0,))
            valid = reply[-1][0] in success and all(0 < code < 8000 for code, _ in reply[:-1])
        if not valid:
            raise ValueError(f"{cmd}: invalid reply: {reply[-2:]!r}")
        return reply

    def session(self, cmds):
        return self.commands(cmds, self.read)


def drain(node, *commands, tables=None, networks=None, lookups=None, hops=0, window=nullcontext()):
    """Index expected keys before timing. Stream listings and keep only count replies."""
    if not commands:
        raise ValueError("no commands to measure")

    def index(keys):
        return dict.fromkeys([keys] if isinstance(keys, str) else keys)

    if lookups is not None:
        if len(lookups) != len(commands) or not all(lookups):
            raise ValueError("expected one key per lookup")
        listings = iter([{"master4": {key: None}} for key in lookups])
    elif isinstance(networks, dict):
        listings = repeat({name: index(keys) for name, keys in networks.items()})
    elif networks is not None:
        keys = index(networks)
        default = {"master4": keys} if keys else {}
        listings = iter([{cmd.split()[3]: keys} if cmd.startswith("show route table ") else default for cmd in commands])
    else:
        listings = repeat(None)

    def read(cmd, stream):
        if tables is not None:
            return node.read(cmd, stream, count_reply=True)
        node.read(cmd, stream, discard=True, networks=next(listings), hops=hops)

    with window:
        replies = node.commands(commands, read)
    if tables is not None:
        for cmd, reply in zip(commands, replies, strict=True):
            counts(reply, tables, filtered="export" in cmd)


ROUTE = re.compile(r"(?:(\S+) +(blackhole|unicast)|(\S+-\d+ AS\d+) *) \[[^]]+\] \* \(\d+\)")
HOP = re.compile(r"\tvia (\S+) on \S+(?: weight \d+)?")


def check_listing(rows, cmd, expected, hops):
    """Mark keys with a fresh token per command, reusing the index across replies."""
    tables = expected.copy() or {"master4": {}}
    token, remaining = object(), 0
    verbose = cmd.endswith(" all") and not cmd.endswith(" table all")
    keys, attributes, gateways = None, False, set()
    for code, row, final in rows:
        if final:
            # A filter matching nothing may omit its heading.
            if code or row or remaining or (tables and expected):
                raise ValueError(f"{cmd}: incomplete listing or bad status: {code} {row}")
            return
        if code == 1012 and attributes and (row.startswith("\t\t") or row.startswith("\t") and ":" in row):
            continue
        if code != 1007:
            raise ValueError(f"unexpected route data: {code} {row}")
        if not row and keys is not None and not remaining and tables:
            keys, attributes = None, False
        elif row.startswith("Table ") and row.endswith(":"):
            name = row[6:-1]
            if remaining or name not in tables:
                raise ValueError(f"missing routes or unexpected table {name}")
            keys = tables.pop(name)
            remaining = len(keys)
            attributes = False
        else:
            match = ROUTE.fullmatch(row)
            key = match and (match[1] or match[3])
            if not match or not remaining or keys.get(key, token) is token or (match[2] == "unicast") != bool(hops):
                raise ValueError(f"duplicate or unexpected route: {row}")
            keys[key] = token
            remaining -= 1
            gateways.clear()
            for _ in range(hops):
                code, row, final = next(rows)
                hop = HOP.fullmatch(row)
                if final or code != 1007 or not hop or hop[1] in gateways:
                    raise ValueError(f"expected a distinct next hop, got {code} {row}")
                gateways.add(hop[1])
            if verbose:
                code, row, final = next(rows)
                if final or code != 1008 or not row.startswith("\tType: "):
                    raise ValueError(f"expected route type, got {code} {row}")
                attributes = True


class Lab(netlab.Lab):
    node_type = MeasuredNode

    @classmethod
    def for_run(cls, args):
        return closing(cls({"ref": args.ref, "new": args.new}, args.ref_libs))

    def __init__(self, binaries, ref_libs=None):
        super().__init__(binaries, ref_libs)
        self.perf_fds = []
        self.profiler = None

    def profile(self, pid, phase):
        """Only one profiler may be attached through repeated starts of a phase."""
        number, *command = shlex.split(os.environ.get("PERF_RECORD", "0"))
        if phase != int(number) or self.profiler:
            return False
        self.profiler = subprocess.Popen([*command, "-p", str(pid)], stderr=subprocess.DEVNULL)
        time.sleep(float(os.environ.get("PERF_WAIT", 0.5)))
        return True

    def stop_profiler(self):
        if self.profiler:
            p, self.profiler = self.profiler, None
            netlab.check(p.poll() is None, f"profiler exited early with {p.returncode}")
            p.send_signal(signal.SIGINT)
            status = p.wait()
            netlab.check(status in (0, -signal.SIGINT), f"profiler exited with {status}")

    def close(self, keep=None):
        self.phase_deadline = float("inf")
        while self.perf_fds:
            os.close(self.perf_fds.pop())
        # Include cache and monitoring processes. Expected stops are reaped by Node.expect_exit.
        exited = [(p.pid, p.returncode) for p in self.procs if p.poll() is not None]
        try:
            # Client measurements have no report for the daemon.
            self.stop_profiler()
        finally:
            super().close(keep)
        if exited:
            raise RuntimeError(f"processes stopped before the end of the run (pid, status): {exited}")


def counts(reply, tables, *, filtered=False, population=None):
    """A mapping also specifies (shown, total, networks) for each table."""
    rows = {}
    for code, text in reply[:-1]:
        row = re.fullmatch(r"(\d+) of (\d+) routes for (\d+) networks in table (\S+)", text)
        if code != 1007 or not row or row[4] in rows:
            raise ValueError(f"unexpected count row: {code} {text}")
        shown, total, nets = map(int, row.groups()[:3])
        if shown > total or nets > total or (total and not nets) or (not filtered and shown != total):
            raise ValueError(f"inconsistent count: {text}")
        if population is not None and (total, nets) != (population, population):
            raise ValueError(f"expected {population} single-route networks, got {text}")
        rows[row[4]] = (shown, total, nets)
    if rows.keys() != set(tables):
        raise ValueError(f"expected counts for {tables}, got {rows}")
    if isinstance(tables, dict) and rows != tables:
        raise ValueError(f"expected (shown, total, networks) {tables}, got {rows}")
    end = (0, "")
    if len(rows) > 1:
        shown, total, nets = map(sum, zip(*rows.values()))
        end = (14, f"Total: {shown} of {total} routes for {nets} networks in {len(rows)} tables")
    if reply[-1] != end:
        raise ValueError(f"expected {end}, got {reply[-1]}")
    return {name: values[0] for name, values in rows.items()}


def count(node, what="", *, table="master4", population=None):
    reply = node.cli(f"show route count table {table} {what}".rstrip())
    return counts(reply, [table], filtered=bool(what), population=population)[table]
