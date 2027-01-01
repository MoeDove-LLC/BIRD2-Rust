"""Prerequisites and packet capture for scenarios using optional Linux features."""

from contextlib import contextmanager
from functools import wraps
import os
import shutil
import subprocess
from unittest import SkipTest

from netlab import check


class Unavailable(Exception):
    pass


def requires(probe, *tools):
    def decorate(fn):
        @wraps(fn)
        def run(lab, *peers):
            try:
                probe()
                for tool in tools:
                    if not shutil.which(tool):
                        raise Unavailable(f"missing program: {tool}")
                return fn(lab, *peers)
            except Unavailable as e:
                raise SkipTest(str(e)) from e

        return run
    return decorate


@contextmanager
def capture(lab, node, dev, *expression):
    name = node.path("capture.pcap")
    err = node.path("tcpdump.log")
    with open(err, "w") as log:
        p = node.popen_once("tcpdump", "-Z", "root", "--immediate-mode", "-U", "-s0", "-i", dev,
                            "-w", name, *expression, stderr=log)
        try:
            lab.wait(lambda: p.poll() is not None or os.path.exists(name) and os.path.getsize(name) >= 24,
                     5, "tcpdump to start")
            check(p.poll() is None, f"tcpdump exited at start (see {err})")
            yield name
            check(p.poll() is None, f"tcpdump exited during capture (see {err})")
        finally:
            if p.poll() is None:
                p.terminate()
            try:
                p.wait(5)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        check(p.returncode == 0, f"tcpdump exited with {p.returncode} (see {err})")
