"""Process and control contracts for the load tests."""

import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop"))
import netlab  # noqa: E402


def enter_namespace():
    timeout = int(os.environ.get("BIRD_PERF_TIMEOUT", "3600"))
    if timeout <= 0:
        raise ValueError("BIRD_PERF_TIMEOUT must be a positive number of seconds")
    netlab.enter_namespace(timeout=timeout)


class MeasuredNode(netlab.Node):
    """A failed command invalidates a measurement, even while polling for convergence."""

    def read(self, cmd, f, *, discard=False, tables=None):
        try:
            reply = self._reply(f, discard=discard and not tables)
        except (OSError, netlab.Failure) as e:
            raise RuntimeError(f"{self.name} {cmd}: {e}") from e
        if not self.proc or self.proc.poll() is not None:
            raise RuntimeError(f"{self.name} stopped during {cmd}")
        if tables:
            counts(reply, tables, filtered="export" in cmd)
            return
        success = {
            "configure": (3, 4),
            "configure undo": (3, 4),
            "configure check": (20,),
            "show status": (13,),
        }.get(cmd, (0,))
        if reply[-1][0] not in success or any(not 0 < code < 8000 for code, _ in reply[:-1]):
            raise ValueError(f"{cmd}: invalid reply: {reply[-2:]!r}")
        return reply

    def session(self, cmds):
        return self.commands(cmds, self.read)


def drain(node, *commands, tables=None):
    """Validate each command while discarding bulk output."""
    if not commands:
        raise ValueError("no commands to measure")
    node.commands(commands, lambda c, f: node.read(c, f, discard=True, tables=tables))


class Lab(netlab.Lab):
    node_type = MeasuredNode

    def close(self, keep=None):
        exited = [n.name for n in self.nodes.values() if n.proc and n.proc.poll() is not None]
        super().close(keep)
        if exited:
            raise RuntimeError(f"daemons stopped before the end of the run: {exited}")


def counts(reply, tables, *, filtered=False):
    """Every requested table must have one count, even when it is empty."""
    rows = {}
    for code, text in reply[:-1]:
        row = re.fullmatch(r"(\d+) of (\d+) routes for (\d+) networks in table (\S+)", text)
        if code != 1007 or not row or row[4] in rows:
            raise ValueError(f"unexpected count row: {code} {text}")
        shown, total, nets = map(int, row.groups()[:3])
        if shown > total or nets > total or (not filtered and shown != total):
            raise ValueError(f"inconsistent count: {text}")
        rows[row[4]] = (shown, total, nets)
    if rows.keys() != set(tables):
        raise ValueError(f"expected counts for {tables}, got {rows}")
    end = (0, "")
    if len(rows) > 1:
        shown, total, nets = map(sum, zip(*rows.values()))
        end = (14, f"Total: {shown} of {total} routes for {nets} networks in {len(rows)} tables")
    if reply[-1] != end:
        raise ValueError(f"expected {end}, got {reply[-1]}")
    return {name: values[0] for name, values in rows.items()}


def count(node, what="", *, table="master4"):
    reply = node.cli(f"show route count table {table} {what}".rstrip())
    return counts(reply, [table], filtered=bool(what))[table]
