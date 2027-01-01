#!/usr/bin/env python3
"""Tests of forwarding of labelled packets in the test kernels of tools/testkernel.

    run.py [--new target/debug/bird] [--kernel linux-stock] [case ...]

Every case is a function `test_*(lab)` in `cases/` and runs in each kernel which has been built,
alone in it, as root of networks made by `tests/interop/netlab.py`. The kernel of this computer
needs no MPLS.
"""

import argparse
import importlib
import os
import subprocess
import sys
import tempfile
import time
import traceback
from unittest import SkipTest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
KERNEL = os.path.join(ROOT, "tools/testkernel/run.sh")
# The second one has neighbors made by hand, as `scenarios._raw`.
sys.path[:0] = [HERE, os.path.join(ROOT, "tests/interop")]
import netlab  # noqa: E402

# Printed by a case as the last one, since messages of the kernel go to the same output
SKIPPED = 77


def discover(patterns):
    cases = {}
    for f in sorted(os.listdir(os.path.join(HERE, "cases"))):
        if f.endswith(".py") and not f.startswith("_"):
            module = importlib.import_module("cases." + f[:-3])
            for name, function in vars(module).items():
                if name.startswith("test_") and callable(function):
                    cases[f"{f[:-3]}.{name[5:]}"] = function
    return {n: c for n, c in cases.items() if not patterns or any(p in n for p in patterns)}


def run_inside(name, case, args):
    """Run a case in this process, which is in a test kernel."""
    # Nobody else is in this kernel, so it needs no other namespace.
    os.environ["NETLAB_INSIDE"] = "1"
    netlab.enter_namespace()
    lab = netlab.Lab({"new": args.new})
    lab.kernel = args.kernel
    try:
        text = case(lab) or ""
        netlab.check("new" in lab.started, "the test daemon was not started")
        status = 0
    except SkipTest as e:
        status, text = SKIPPED, str(e)
    except netlab.Failure as e:
        status, text = 1, str(e)
    except Exception:
        status, text = 1, traceback.format_exc(limit=-3)
    dead = [n.name for n in lab.nodes.values() if n.proc and n.proc.poll() is not None]
    if dead:
        status, text = 1, f"daemons ended: {', '.join(dead)}. {text}"
    if status == 1:
        for n in lab.nodes.values():
            print(f"-- log of {n.name}\n{n.log()[-3000:]}")
    lab.close()
    print(f"== {name} [{args.kernel}] {status} {text}", flush=True)
    return status


def start(name, kernel, args):
    # The kernel does not get the environment. FRR and freeRtr for some cases are where `scenarios/others.py` and
    # `scenarios/freertr.py` have them.
    others = [f"{name}={os.environ.get(name, '')}" for name in ("OTHERS", "OTHERS_JAVA")]
    command = ["env", *others, sys.executable, __file__, "--inside", "--new", args.new, "--kernel", kernel, name]
    output = tempfile.TemporaryFile("w+", errors="replace")
    return subprocess.Popen([KERNEL, kernel, *command], stdout=output, stderr=subprocess.STDOUT), output


def report(name, kernel, output, status):
    """Require both the in-kernel result and successful completion of its wrapper."""
    prefix = f"== {name} [{kernel}] "
    lines = [line[len(prefix):] for line in output.splitlines() if line.startswith(prefix)]
    if status in (0, SKIPPED) and len(lines) == 1 and lines[0].partition(" ")[0] == str(status):
        note = lines[0].partition(" ")[2]
        label = "SKIP" if status == SKIPPED else "ok"
        print(f"{label:4} {name} [{kernel}] {note}".rstrip(), flush=True)
        return status
    print(f"FAIL {name} [{kernel}] exit {status}\n{output.rstrip()}", flush=True)
    return 1


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new", default=os.path.join(ROOT, "target/debug/bird"), help="the tested daemon")
    ap.add_argument("--kernel", help="just this kernel")
    ap.add_argument("-j", type=int, default=4, help="kernels running at once")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--strict", action="store_true", help="fail on any skipped case")
    ap.add_argument("names", nargs="*", help="parts of names of cases")
    args = ap.parse_args()
    args.new = os.path.abspath(args.new)
    if args.j < 1:
        ap.error("-j must be positive")
    cases = discover(args.names)
    missing = [s for s in args.names if not s or not any(s in name for name in cases)]
    if missing or not cases:
        ap.error(f"no matching case for {missing or args.names}")
    if args.inside:
        if not args.kernel or len(args.names) != 1 or args.names[0] not in cases:
            ap.error("--inside requires one kernel and one exact case name")
        return run_inside(args.names[0], cases[args.names[0]], args)

    # Some cases wait until labels of a previous daemon are gone, a minute after its restart.
    os.environ.setdefault("LIMIT", "200")
    kernels = subprocess.run([KERNEL], check=True, stdout=subprocess.PIPE, text=True).stdout.split()
    if args.kernel:
        kernels = [k for k in kernels if k == args.kernel]
    if not kernels:
        print(f"There is no test kernel {args.kernel or ''}, tools/testkernel/build.sh makes them", file=sys.stderr)
        return 1
    todo = [(n, k) for n in cases for k in kernels]
    running, passed = [], set()
    failed = False
    while todo or running:
        while todo and len(running) < args.j:
            running.append((*todo[0], *start(*todo.pop(0), args)))
        for r in [r for r in running if r[2].poll() is not None]:
            running.remove(r)
            name, kernel, process, output = r
            with output:
                output.seek(0)
                status = report(name, kernel, output.read(), process.returncode)
                if status == 0:
                    passed.add(name)
                elif status != SKIPPED or args.strict:
                    failed = True
        time.sleep(0.05)
    missing = [s for s in args.names if not any(s in name for name in passed)]
    if missing:
        print(f"no passing execution for {missing}", file=sys.stderr)
    return int(bool(failed or not passed or missing))


if __name__ == "__main__":
    sys.exit(main())
