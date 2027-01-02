#!/usr/bin/env python3
"""Interoperability tests of this implementation with the original BIRD.

    run.py --new target/release/bird --ref /path/to/original/bird [scenario ...]

Every scenario is a function `test_*(lab, a, b)` in `scenarios/`, where `a` and
`b` say which implementation runs on which side. It is run for the pairs
new-ref, ref-new and new-new. With `--baseline`, it runs ref-ref, which checks
the scenario itself. Scenarios of features which the original does not have are
marked by `new_only`; they always have the new implementation on the side `a`,
unless they are named together with `--baseline`. `--baseline --marked` runs just
them, to find those which a new version of the original passes.

A scenario which needs something that is not there returns a text beginning with "skipped". Its
result is SKIP, and it does not count as passed. With `--strict`, it is a failure.
"""

import argparse
import fcntl
import importlib
import os
import subprocess
import sys
import time
import traceback

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE]
import netlab  # noqa: E402

# Status of a process which has skipped its scenario
SKIPPED = 77


def discover(patterns):
    tests = []
    for f in sorted(os.listdir(os.path.join(HERE, "scenarios"))):
        if f.endswith(".py") and not f.startswith("_"):
            m = importlib.import_module("scenarios." + f[:-3])
            for n, fn in vars(m).items():
                if n.startswith("test_") and callable(fn):
                    tests.append((f"{f[:-3]}.{n[5:]}", fn))
    if unknown := [p for p in patterns if not any(p in t[0] for t in tests)]:
        sys.exit(f"no scenarios {', '.join(unknown)}")
    return [t for t in tests if not patterns or any(p in t[0] for p in patterns)]


def take_place(count):
    """One of the places for running scenarios, or None. It is free again when the file is closed.

    All runs on a computer share the places, because namespaces share memory and the
    neighbor table of the kernel (`net.ipv4.neigh.default.gc_thresh3`), and scenarios have
    time limits.
    """
    places = f"/tmp/bird-interop-{os.getuid()}"
    os.makedirs(places, mode=0o700, exist_ok=True)
    for i in range(count):
        f = open(os.path.join(places, str(i)), "w")
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return f
        except BlockingIOError:
            f.close()
    return None


def run_one(name, fn, pair, args):
    """Run a scenario in this process, which has namespaces of its own."""
    netlab.enter_namespace()
    lab = netlab.Lab({"new": args.new, "ref": args.ref}, args.ref_libs)
    ok, msg = True, ""
    try:
        r = fn(lab, *pair)
        msg = r if isinstance(r, str) else ""
        for n in lab.nodes.values():
            if n.proc and n.proc.poll() is not None:
                raise netlab.Failure(f"{n.name} ({n.impl}) died with {n.proc.returncode}")
    except netlab.Failure as e:
        ok, msg = False, str(e)
    except Exception:
        ok, msg = False, traceback.format_exc(limit=-3)
    if ended := lab.ended():
        ok, msg = False, "; ".join([*([msg] if msg else []), *ended])
    result = "FAIL" if not ok else "SKIP" if msg.startswith("skipped") else "ok"
    keep = None
    if args.keep and (not ok or args.keep_all):
        keep = os.path.join(args.keep, f"{name}-{pair[0]}-{pair[1]}")
        os.makedirs(keep, exist_ok=True)
    lab.close(keep)
    print(f"{result:4} {name} [{pair[0]}-{pair[1]}]" + (f": {msg}" if msg else ""), flush=True)
    return {"ok": 0, "FAIL": 1, "SKIP": SKIPPED}[result]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new", default=os.path.join(HERE, "../../target/release/bird"))
    ap.add_argument("--ref", default="bird")
    ap.add_argument("--ref-libs", help="LD_LIBRARY_PATH for the original")
    ap.add_argument("--baseline", action="store_true", help="run ref-ref only")
    ap.add_argument("--marked", action="store_true", help="only scenarios marked by `new_only`")
    ap.add_argument("--pair", help="run a single pair, such as new-ref")
    ap.add_argument("--strict", action="store_true", help="fail when a scenario is skipped")
    ap.add_argument("--keep", help="directory for logs of failed scenarios")
    ap.add_argument("--keep-all", action="store_true", help="keep logs of successful ones too")
    ap.add_argument("-j", type=int, default=8, help="scenarios running at once (they mostly wait)")
    ap.add_argument("--places", type=int, default=max(4, os.cpu_count() * 3 // 4), help="scenarios running at once in all runs on this computer")
    ap.add_argument("--single", help=argparse.SUPPRESS)
    ap.add_argument("names", nargs="*", help="parts of scenario names")
    args = ap.parse_args()
    args.new = os.path.abspath(args.new)
    pairs = [("ref", "ref")] if args.baseline else [("new", "ref"), ("ref", "new"), ("new", "new")]
    if args.pair:
        pairs = [tuple(args.pair.split("-"))]

    if args.single:
        name, fn = next(t for t in discover([args.single]) if t[0] == args.single)
        return run_one(name, fn, pairs[0], args)

    has_all = args.baseline and (args.names or args.marked)
    tests = [(n, fn, getattr(fn, "new_only", False)) for n, fn in discover(args.names)]
    todo = [(n, p, getattr(fn, "weight", 1)) for n, fn, marked in tests for p in pairs if (marked or not args.marked) and (p[0] == "new" or has_all or not marked)]
    # Long scenarios first, so that they do not run alone at the end.
    todo.sort(key=lambda t: -t[2])
    running, results, total, start = [], [], len(todo), time.monotonic()
    while todo or running:
        while todo and len(running) < args.j and (place := take_place(args.places)):
            n, p, _ = todo.pop(0)
            cmd = [sys.executable, __file__, "--new", args.new, "--ref", args.ref, "--pair", "-".join(p), "--single", n]
            cmd += ["--ref-libs", args.ref_libs] if args.ref_libs else []
            cmd += ["--keep", os.path.abspath(args.keep)] if args.keep else []
            cmd += ["--keep-all"] if args.keep_all else []
            running.append(subprocess.Popen(cmd, pass_fds=[place.fileno()]))
            place.close()
        for r in running[:]:
            if r.poll() is not None:
                results.append(r.returncode)
                running.remove(r)
        time.sleep(0.1)
    passed, skipped = results.count(0), results.count(SKIPPED)
    print(f"{passed} of {total} passed in {time.monotonic() - start:.0f} s" + (f", not run: {skipped}" if skipped else ""))
    # Nothing is proved when nothing ran.
    is_good = passed > 0 and passed + (0 if args.strict else skipped) == total
    return 0 if is_good else 1


if __name__ == "__main__":
    sys.exit(main())
