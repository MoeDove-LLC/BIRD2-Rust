#!/usr/bin/env python3
"""Tests of forwarding of labelled packets in the test kernels of tools/testkernel.

    run.py [--new target/debug/bird] [--kernel linux-stock] [case ...]

Every case is a function `test_*(lab)` in `cases/` and runs in each kernel which has been built,
alone in it, as root of networks made by `tests/interop/netlab.py`. The kernel of this computer
needs no MPLS. A case may take 200 s and 512 MB, or what its attributes `limit` and `memory` say; the
variables LIMIT and MEM are for all.
"""

import argparse
import importlib
import os
import subprocess
import sys
import tempfile
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
KERNEL = os.path.join(ROOT, "tools/testkernel/run.sh")
# The second one has neighbors made by hand, as `scenarios._raw`.
sys.path[:0] = [HERE, os.path.join(ROOT, "tests/interop")]
import netlab  # noqa: E402

# Printed by a case as the last one, since messages of the kernel go to the same output
PASSED, FAILED = "== passed", "== failed"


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
        text = case(lab)
        dead = [n.name for n in lab.nodes.values() if n.proc and n.proc.poll() is not None]
        result = f"{FAILED} daemons ended: {', '.join(dead)}" if dead else f"{PASSED} {text or ''}"
    except netlab.Failure as e:
        result = f"{FAILED} {e}"
    except Exception:
        result = f"{FAILED} {traceback.format_exc(limit=-3)}"
    if result.startswith(FAILED):
        for n in lab.nodes.values():
            print(f"-- log of {n.name}\n{n.log()[-3000:]}")
    lab.close()
    print(result.rstrip(), flush=True)


def start(name, case, kernel, args):
    # The kernel does not get the environment. FRR and freeRtr for some cases are where `scenarios/others.py` and
    # `scenarios/freertr.py` have them.
    others = [f"{name}={os.environ.get(name, '')}" for name in ("OTHERS", "OTHERS_JAVA")]
    command = ["env", *others, sys.executable, __file__, "--inside", "--new", args.new, "--kernel", kernel, name]
    output = tempfile.TemporaryFile("w+", errors="replace")
    # Some cases wait until labels of a previous daemon are gone, a minute after its restart.
    needs = {"LIMIT": str(getattr(case, "limit", 200)), "MEM": getattr(case, "memory", "512M")}
    return subprocess.Popen([KERNEL, kernel, *command], stdout=output, stderr=subprocess.STDOUT, env={**needs, **os.environ}), output


def report(name, kernel, output, status):
    """Print the result of a case and return whether it passed."""
    at = max(output.rfind(PASSED), output.rfind(FAILED))
    result = output[at:] if at >= 0 else ""
    ok = result.startswith(PASSED)
    text = result[len(PASSED) :].splitlines()[0].strip() if ok else ""
    print(f"{'ok  ' if ok else 'FAIL'} {name} [{kernel}]" + (f": {text}" if text else ""), flush=True)
    if not ok:
        reason = "" if result else f"\n(ended with the status {status})"
        print("    " + (output.rstrip() + reason).replace("\n", "\n    "), flush=True)
    return ok


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new", default=os.path.join(ROOT, "target/debug/bird"), help="the tested daemon")
    ap.add_argument("--kernel", help="just this kernel")
    ap.add_argument("-j", type=int, default=4, help="kernels running at once")
    ap.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("names", nargs="*", help="parts of names of cases")
    args = ap.parse_args()
    args.new = os.path.abspath(args.new)
    if args.inside:
        return run_inside(args.names[0], discover(args.names)[args.names[0]], args)

    kernels = subprocess.run([KERNEL], check=True, stdout=subprocess.PIPE, text=True).stdout.split()
    if args.kernel:
        kernels = [k for k in kernels if k == args.kernel]
    if not kernels:
        print(f"There is no test kernel {args.kernel or ''}, tools/testkernel/build.sh makes them", file=sys.stderr)
        return 1
    cases = discover(args.names)
    todo = [(n, k) for n in cases for k in kernels]
    running, failed, total, began = [], 0, len(todo), time.monotonic()
    while todo or running:
        while todo and len(running) < args.j:
            name, kernel = todo.pop(0)
            running.append((name, kernel, *start(name, cases[name], kernel, args)))
        for r in [r for r in running if r[2].poll() is not None]:
            running.remove(r)
            name, kernel, process, output = r
            with output:
                output.seek(0)
                failed += not report(name, kernel, output.read(), process.returncode)
        time.sleep(0.05)
    print(f"{total - failed} of {total} passed in {time.monotonic() - began:.0f} s")
    return 1 if failed or not total else 0


if __name__ == "__main__":
    sys.exit(main())
