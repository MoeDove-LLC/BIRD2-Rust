#!/usr/bin/env python3
"""Interoperability tests of this implementation with the original BIRD.

    run.py --new target/release/bird --ref /path/to/original/bird [scenario ...]

Scenarios in `scenarios/` take a lab and one or two implementation names.
Single-sided scenarios run once per selected implementation. Pairs run as
new-ref, ref-new and new-new. With `--baseline`, it runs ref-ref, which checks
the scenario itself. Scenarios of features which the original does not have are
marked by `new_only`; they always have the new implementation on the side `a`,
unless they are named together with `--baseline`. `--baseline --marked` runs just
them, to find those which a new version of the original passes.
"""

import argparse
import fcntl
import importlib
from inspect import signature
import os
import subprocess
import sys
import time
import traceback
from unittest import SkipTest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE]
import netlab  # noqa: E402


SKIPPED = 77


def peer_count(fn):
    """Optional scenario settings are not implementation names."""
    return sum(p.default is p.empty for p in signature(fn).parameters.values()) - 1


def discover(patterns):
    tests = []
    for f in sorted(os.listdir(os.path.join(HERE, "scenarios"))):
        if f.endswith(".py") and not f.startswith("_"):
            m = importlib.import_module("scenarios." + f[:-3])
            for n, fn in vars(m).items():
                if n.startswith("test_") and callable(fn):
                    tests.append((f"{f[:-3]}.{n[5:]}", fn))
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
    netlab.enter_namespace(timeout=3600)
    lab = netlab.Lab({"new": args.new, "ref": args.ref}, args.ref_libs)
    status, msg = 0, ""
    try:
        r = fn(lab, *pair)
        msg = r if isinstance(r, str) else ""
        netlab.check(set(pair) == lab.started, f"expected {pair}, ran {sorted(lab.started)}")
    except SkipTest as e:
        status, msg = SKIPPED, str(e)
    except netlab.Failure as e:
        status, msg = 1, str(e)
    except (Exception, SystemExit):
        status, msg = 1, traceback.format_exc(limit=-3)
    daemons = {n.proc: f"{n.name} ({n.impl})" for n in lab.nodes.values() if n.proc}
    for proc in lab.procs:
        if proc.poll() is not None:
            who = daemons.get(proc, f"helper {proc.pid}")
            status, msg = 1, f"{who} exited early with {proc.returncode}: {msg}"
    label = "-".join(pair)
    keep = None
    if args.keep and (status == 1 or args.keep_all):
        keep = os.path.join(args.keep, f"{name}-{label}")
        os.makedirs(keep, exist_ok=True)
    lab.close(keep)
    outcome = {0: "ok", SKIPPED: "SKIP", 1: "FAIL"}[status]
    print(f"{outcome:4} {name} [{label}]" + (f": {msg}" if msg else ""), flush=True)
    return status


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, allow_abbrev=False)
    ap.add_argument("--new", default=os.path.join(HERE, "../../target/release/bird"))
    ap.add_argument("--ref", default="bird")
    ap.add_argument("--ref-libs", help="LD_LIBRARY_PATH for the original")
    ap.add_argument("--baseline", action="store_true", help="run ref-ref only")
    ap.add_argument("--marked", action="store_true", help="only scenarios marked by `new_only`")
    ap.add_argument("--pair", choices=("new-ref", "ref-new", "new-new", "ref-ref"))
    ap.add_argument("--strict", action="store_true", help="fail on any skipped scenario")
    ap.add_argument("--check-repaired", action="store_true", help="check explicit expectations on each implementation")
    ap.add_argument("--list", action="store_true", help="list runnable cases without executing")
    ap.add_argument("--keep", help="directory for logs of failed scenarios")
    ap.add_argument("--keep-all", action="store_true", help="keep logs of successful ones too")
    ap.add_argument("-j", type=int, default=8, help="scenarios running at once (they mostly wait)")
    ap.add_argument("--places", type=int, default=max(4, os.cpu_count() * 3 // 4), help="scenarios running at once in all runs on this computer")
    ap.add_argument("--single", nargs="+", help=argparse.SUPPRESS)
    ap.add_argument("names", nargs="*", help="parts of scenario names")
    args = ap.parse_args()
    if min(args.j, args.places) < 1:
        ap.error("-j and --places must be positive")
    args.new = os.path.abspath(args.new)

    def check_peers(roles):
        if {"new", "ref"} <= set(roles) and netlab.same_binary(args.new, args.ref):
            ap.error("comparison requires distinct --new and --ref executables")

    if args.single:
        name, *pair = args.single
        fn = dict(discover([name])).get(name)
        if not fn or len(pair) != peer_count(fn):
            ap.error("invalid scenario or peers")
        if example := getattr(fn, "example", None):
            if pair != [example] or (args.pair and not args.pair.startswith("new-")):
                ap.error("invalid example program")
        elif not set(pair) <= {"new", "ref"} or (args.pair and args.pair.split("-")[:len(pair)] != pair):
            ap.error("invalid implementation pair")
        if getattr(fn, "differential", False) and len(set(pair)) != 2:
            ap.error("differential scenarios require both implementations")
        check_peers(pair)
        return run_one(name, fn, pair, args)
    if sum(map(bool, (args.baseline, args.pair, args.check_repaired))) > 1:
        ap.error("choose only one of --baseline, --pair and --check-repaired")
    pairs = [("ref", "ref")] if args.baseline else [("new", "ref"), ("ref", "new"), ("new", "new")]
    if args.pair:
        pairs = [tuple(args.pair.split("-"))]
    if args.check_repaired:
        pairs = [("new",), ("ref",)]

    todo = []
    for name, fn in discover(args.names):
        marked = getattr(fn, "new_only", False)
        if args.marked and not marked or args.check_repaired != name.startswith("repairs."):
            continue
        jobs = dict.fromkeys(p[:1] for p in pairs) if peer_count(fn) == 1 else pairs
        if getattr(fn, "differential", False):
            jobs = [p for p in pairs if p[0] != p[1]][:1]
        for pair in jobs:
            if marked and pair[0] != "new" and not (args.baseline and (args.names or args.marked)):
                continue
            if example := getattr(fn, "example", None):
                if pair[0] != "new":
                    continue
                pair = (example,)
            todo.append((name, pair, getattr(fn, "weight", 1)))
    missing = [s for s in args.names if not s or not any(s in name for name, _, _ in todo)]
    if missing or not todo:
        ap.error(f"no runnable scenario for {missing or args.names}")
    if args.list:
        for name, pair, _ in todo:
            print(name, "-".join(pair))
        return 0
    check_peers(side for _, pair, _ in todo for side in pair)

    # Long scenarios first, so that they do not run alone at the end.
    todo.sort(key=lambda t: -t[2])
    running, passed = {}, set()
    failed = skipped = 0
    while todo or running:
        while todo and len(running) < args.j and (place := take_place(args.places)):
            n, p, _ = todo.pop(0)
            cmd = [sys.executable, __file__, "--new", args.new, "--ref", args.ref, "--single", n, *p]
            cmd += ["--pair", args.pair] if args.pair else []
            cmd += ["--ref-libs", args.ref_libs] if args.ref_libs else []
            cmd += ["--keep", os.path.abspath(args.keep)] if args.keep else []
            cmd += ["--keep-all"] if args.keep_all else []
            with place:
                running[subprocess.Popen(cmd, pass_fds=[place.fileno()])] = (n, p)
        for child in list(running):
            if child.poll() is None:
                continue
            name, pair = running.pop(child)
            if child.returncode == SKIPPED:
                skipped += 1
            elif child.returncode:
                failed += 1
                print(f"{name} [{'-'.join(pair)}] exited {child.returncode}", file=sys.stderr)
            else:
                passed.add(name)
        time.sleep(0.1)
    missing = [s for s in args.names if not any(s in name for name in passed)]
    if missing:
        print(f"no passing execution for {missing}", file=sys.stderr)
    return int(bool(failed or not passed or missing or skipped and (args.strict or args.check_repaired)))


if __name__ == "__main__":
    sys.exit(main())
