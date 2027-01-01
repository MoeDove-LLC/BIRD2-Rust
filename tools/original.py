#!/usr/bin/env python3
"""The original as the source of expected results.

    original.py build VERSION          build it from the clone of tools/upstream.py
    original.py record BIRD            write its behaviour to the data of our tests
    original.py verify BIRD [STEP...]  run everything which compares us with it

BIRD is a program or a version, which is built when it was not yet. Building
needs autoconf, m4, flex, bison, make, a C compiler and headers of libssh,
readline and ncurses.

`record` changes files in the repository and shows the changes. A changed answer
of the original removes our recorded difference from it, so that the tests fail
until the case is reviewed. Steps of `verify` are "tests", "recorded",
"interop", "random", "repaired" and "load". "random" is a randomized comparison of
OSPF. "repaired" requires each daemon to satisfy its own expected results on
the same inputs. It fails if a previously recorded difference disappears.

"load" checks wall time and CPU for each paired phase in each round, plus
current and peak memory for daemons. Only phases marked for delivery also
have a delivery time budget. Run indirect.py separately in a test kernel.
For a standalone paired load test, set BIRD_PERF_RESULTS to a new file to
keep the plan and unrounded samples.
"""

import argparse
import difflib
import glob
import io
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
from contextlib import contextmanager
from decimal import Decimal

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path[:0] = [HERE, os.path.join(ROOT, "tests/interop")]
import netlab  # noqa: E402
import upstream  # noqa: E402

BUILDS = os.path.join(upstream.TARGET, "upstream")
FILTERS = "crates/bird/tests/filters/"
EVAL = "crates/core/src/filter/testdata/eval"
# At most five errors of filters are logged at once.
LOGGED_AT_ONCE = 5


def run(*args, **kw):
    print("+", shlex.join(map(str, args)), flush=True)
    return subprocess.run(args, **kw)


def build(git, version):
    """Build a version unless it is there. Returns its directory."""
    commit = git.commit(version)
    path = os.path.join(BUILDS, version.replace("/", "-"))
    mark = os.path.join(path, ".built")
    if os.path.exists(mark) and open(mark).read() == commit:
        return path
    data = git("archive", "--format=tar", commit, binary=True)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        tar.extractall(path, filter="data")
    for cmd in (
        ["autoreconf"],
        ["./configure", "--prefix=/usr", "--sysconfdir=/etc", "--localstatedir=/var"],
        ["make", f"-j{min(4, os.cpu_count())}"],
    ):
        run(*cmd, cwd=path, check=True, stdout=subprocess.DEVNULL)
    with open(mark, "w") as f:
        f.write(commit)
    return path


class Original:
    """A program of the original and the version of its sources."""

    def __init__(self, bird, libs):
        self.git, self.libs = upstream.clone(), libs
        if os.path.isfile(bird):
            self.bird = os.path.abspath(bird)
        else:
            self.bird = os.path.join(build(self.git, bird), "bird")
        env = dict(os.environ, **({"LD_LIBRARY_PATH": libs} if libs else {}))
        out = subprocess.run([self.bird, "--version"], env=env, capture_output=True, text=True, check=True)
        name = re.search(r"\d+\.\d+(\.\d+)?", out.stdout + out.stderr)[0]
        self.version = f"v{name}" if os.path.isfile(bird) else bird
        print(f"original: {self.version} in {self.bird}")

    @contextmanager
    def environment(self, *, record=False):
        """Give the config tests a private reference command and an explicit mode."""
        env = {k: v for k, v in os.environ.items() if k not in ("BIRD_BLESS", "BIRD_RECORD")}
        if record:
            env["BIRD_RECORD"] = "1"
        with tempfile.TemporaryDirectory() as directory:
            command = self.bird
            if self.libs:
                command = os.path.join(directory, "bird")
                with open(command, "w") as f:
                    f.write(f'#!/bin/sh\nLD_LIBRARY_PATH={shlex.quote(self.libs)} exec {shlex.quote(self.bird)} "$@"\n')
                os.chmod(command, 0o755)
            yield dict(env, BIRD_REFERENCE=command)

    def source(self, path):
        return self.git("show", f"{self.git.commit(self.version)}:{path}")


# What is recorded, as contents of files


def from_sources(original):
    """Files taken from its own tests."""
    files = {}
    names = original.git("ls-tree", "--name-only", original.git.commit(original.version), "filter/")
    for path in names.split():
        if re.fullmatch(r"filter/test(\.conf.*|-reconf-.*\.conf)", path):
            files[FILTERS + os.path.basename(path)] = original.source(path)
    vectors = original.source("lib/blake2-kat.h")
    for name, text in re.findall(r"uint8_t (blake2[sb])_keyed_kat\b[^=]*=(.*?);", vectors, re.S):
        lines = ["".join(re.findall(r"0x(\w\w)", one)) for one in re.findall(r"\{([^{}]*)\}", text)]
        files[f"crates/lib/src/testdata/{name}_kat.txt"] = "".join(f"{one.lower()}\n" for one in lines)
    return files


def result_directory():
    # netlab mounts a private /run over e.g. TMPDIR=/run/user/1000.
    root = os.path.realpath(tempfile.gettempdir())
    if os.path.commonpath((root, "/run")) == "/run":
        root = "/tmp"
    return tempfile.TemporaryDirectory(dir=root)


def from_daemons(original):
    """Files made by running it, which needs namespaces."""
    with result_directory() as d:
        out = os.path.join(d, "files")
        cmd = [sys.executable, __file__, "daemons", original.bird, "--out", out]
        subprocess.run(cmd + (["--libs", original.libs] if original.libs else []), check=True)
        with open(out) as f:
            return json.load(f)


def daemons(args):
    netlab.enter_namespace(timeout=600)
    lab = netlab.Lab({"ref": args.bird}, args.libs)
    node = lab.node("ref")
    node.ip("link", "add", "dum0", "type", "dummy")
    for addr in ("10.9.0.1/24", "2001:db8:9::1/64"):
        node.ip("addr", "add", addr, "dev", "dum0", *(["nodad"] if ":" in addr else []))
    node.ip("link", "set", "dum0", "up")
    try:
        files = {f"{FILTERS}{n}.log": filter_log(node, n) for n in ("errors", "routes")}
        files[EVAL + ".txt"] = answers(node)
    finally:
        lab.close()
    with open(args.out, "w") as f:
        json.dump(files, f)


def start(node, conf, more=""):
    if os.path.exists(node.path("bird.log")):
        os.remove(node.path("bird.log"))
    node.start("ref", f'include "{os.path.join(ROOT, conf)}";\n{more}')


def messages(node):
    """Logged lines without times."""
    lines = re.findall(r"^[-\d]+ [:.\d]+ (<\w+> .*)$", node.log(), re.M)
    return [line for line in lines if not re.match(r"<INFO> (Started|Chosen router ID|Initializing)", line)]


def filter_log(node, name):
    start(node, f"{FILTERS}{name}.conf")
    log = None
    while log != (log := messages(node)) or not log:
        time.sleep(0.5)
    node.stop()
    text = "".join(f"{line}\n" for line in log)
    if name == "routes":
        # The offline lab assigns index 6. A kernel tunnel may already own it here.
        index = node.run("cat", "/sys/class/net/dum0/ifindex").strip()
        seen = set(re.findall(r"ifname dum0 ifindex (\d+) ", text))
        netlab.check(seen == {index}, f"dum0 has index {index}, logged {seen}")
        text = text.replace(f"ifname dum0 ifindex {index} ", "ifname dum0 ifindex 6 ")
    return text


def answers(node):
    """Answers of the command `eval` in the format of the file."""
    text = upstream.read(EVAL + ".txt")
    head, *cases = text.split("\n? ")
    out, errors = [head], LOGGED_AT_ONCE
    for case in cases:
        expr, *old = case.rstrip("\n").split("\n")
        if errors >= LOGGED_AT_ONCE - 1:
            node.stop()
            start(node, EVAL + ".conf", "protocol device {}\n")
            errors = 0
        known = len(messages(node))
        answer = "\n".join(t for _, t in node.cli(f"eval {expr}"))
        log = messages(node)[known:]
        errors += len(log)
        new = [f"= {answer}".rstrip(), *(f"# {line}" for line in log)]
        ours = [line for line in old if line.startswith("+ ")]
        same = [line.rstrip() for line in old if line not in ours] == new
        out.append("\n".join([expr, *new, *(ours if same else [])]))
    return "\n? ".join(out) + "\n"


# Commands


def write(files):
    for path, text in files.items():
        with open(os.path.join(ROOT, path), "w", encoding="utf-8") as f:
            f.write(text)


def differences(files):
    """Unified differences of recorded files."""
    out = []
    for path, text in files.items():
        old = upstream.read(path) if os.path.exists(os.path.join(ROOT, path)) else ""
        out += difflib.unified_diff(old.splitlines(), text.splitlines(), f"recorded/{path}", f"original/{path}", lineterm="", n=1)
    return out


def record(args):
    original = Original(args.bird, args.libs)
    write(from_sources(original))
    write(from_daemons(original))
    with original.environment(record=True) as env:
        run("cargo", "test", "-q", "-p", "bird", "--test", "config", cwd=ROOT, env=env, check=True)
    paths = [FILTERS, "crates/bird/tests/config", os.path.dirname(EVAL), "crates/lib/src/testdata"]
    run("git", "--no-pager", "diff", "--stat", "-p", "--", *paths, cwd=ROOT, check=True)


# Both sets use the same paired runner. The meters report times in different units.
SECONDS = {
    "bfd_sessions", "bgp_replay", "bgp_sessions", "bgp_shapes", "bgp_table", "distance_vector",
    "filter_shapes", "filters", "monitoring", "ospf_area", "radv_ifaces",
}
MILLISECONDS = {
    "config_load", "idle", "igp_shapes", "kernel_table", "monitoring_load", "roa_table",
    "show_routes", "unusual", "vpn_table",
}
# These run without comparable ref/new phase measurements.
DIAGNOSTICS = {"ldp_labels", "rsvp_lsps", "sr_area"}
# These assume that the caller has already isolated the kernel.
TEST_KERNEL = {"indirect"}
NOISE = {
    "s": Decimal("0.5"), "delivery s": Decimal("0.5"), "s of CPU": Decimal("0.2"),
    "MB": 5, "peak MB": 5,
}


def load_scripts():
    scripts = {}
    for path in sorted(glob.glob(os.path.join(ROOT, "tests/perf/*.py"))):
        with open(path) as source:
            if source.readline().startswith("#!"):
                scripts[os.path.basename(path)[:-3]] = path
    if mismatch := scripts.keys() ^ (SECONDS | MILLISECONDS | DIAGNOSTICS | TEST_KERNEL):
        sys.exit(f"missing or unclassified load scripts: {sorted(mismatch)}")
    return scripts


def measurements(script, run, planned, rows):
    """Require every planned observation, even if both programs omitted it."""
    ms = script in MILLISECONDS
    client = (script, run[0]) == ("show_routes", "client")
    role = "client" if client else "server" if script == "bgp_sessions" else "dut"
    for group in (planned, rows):
        if not isinstance(group, list) or not group or any(not isinstance(row, list) or len(row) != 3 for row in group):
            raise ValueError(f"{run}: missing or invalid measurement rows")
    required = {}
    for node, phase, delivery in planned:
        if node != role or not isinstance(phase, str) or not phase or phase in required or type(delivery) is not bool:
            raise ValueError(f"{run}: invalid planned measurement: {node}, {phase}")
        required[phase] = delivery
    # A CLI can exit before the first post-exec sample. Only server
    # memory is reliable enough to require in each pair.
    fields = {"s": "time", "s of CPU": "cpu"} if ms else {"s": "s", "s of CPU": "s of CPU"}
    if not client:
        fields.update({"peak MB": "peak" if ms else "MB at most", "MB": "MB"})
    fields["delivery s"] = "delivery ms" if ms else "delivery s"
    cells = {}
    for node, phase, values in rows:
        if node != role or not isinstance(phase, str) or phase not in required or not isinstance(values, dict):
            raise ValueError(f"{run}: duplicate or unexpected measurement: {node}, {phase}")
        delivery = required.pop(phase)
        for unit, field in fields.items():
            if unit == "delivery s" and not delivery:
                continue
            value = values.get(field)
            if type(value) not in (int, Decimal) or not Decimal(value).is_finite() or value < 0:
                raise ValueError(f"{run}: missing or invalid measurement: {node}, {phase}, {unit}")
            cells[node, phase, unit] = Decimal(value) / 1000 if ms and field in ("time", "cpu", "delivery ms") else value
    if required:
        raise ValueError(f"{run}: missing phases: {list(required)}")
    return cells


def worse_results(script, output):
    """Check one script's complete plan before applying thresholds to each pair."""
    def unique(items):
        result = dict(items)
        if len(items) != len(result):
            raise ValueError("duplicate field in load results")
        return result

    def decode(line):
        data = json.loads(line, parse_float=Decimal, object_pairs_hook=unique)
        if not isinstance(data, dict) or not isinstance(data.get("options"), dict):
            raise ValueError("missing load arguments")
        return data

    records = map(decode, output)
    plan = next(records, {})
    loads, options = plan.get("loads"), plan.get("options", {})
    repeat = options.get("repeat")
    if (
        script not in SECONDS | MILLISECONDS or plan.get("script") != script + ".py"
        or not isinstance(loads, dict) or not loads or not all(loads)
        or type(repeat) is not int or repeat < 1
        or not all(isinstance(options.get(side), str) and options[side] for side in ("ref", "new"))
        or options["ref"] == options["new"] or options.get("only") or plan.get("profiling") is not False
    ):
        raise ValueError("missing or invalid load plan")
    series, worse = {}, []
    for record in records:
        key = record.get("load"), record.get("round"), record.get("impl")
        if record.get("script") != plan["script"] or record.get("options") != options:
            raise ValueError(f"different script or arguments for {key}")
        if (not isinstance(key[0], str) or key[0] not in loads or key[2] not in ("ref", "new")
                or type(key[1]) is not int or key in series):
            raise ValueError(f"duplicate or invalid round: {key}")
        series[key] = measurements(script, key, loads[key[0]], record.get("rows"))
    expected = {(n, i, p) for n in loads for i in range(1, repeat + 1) for p in ("ref", "new")}
    if missing := expected ^ series.keys():
        raise ValueError(f"missing or unexpected runs: {missing}")
    for name in loads:
        label = script if name == script else f"{script}, {name}"
        for number in range(1, repeat + 1):
            ref, new = (series[name, number, impl] for impl in ("ref", "new"))
            for key, before in ref.items():
                node, phase, unit = key
                after = new[key]
                if 10 * after > 11 * before and after - before > NOISE[unit]:
                    worse.append(f"{label}, round {number}, {node}, {phase}, {unit}: {after:g}, the original {before:g}")
    return worse


def verify(args):
    reserved = {"--help", "--list", "--single", "--new", "--ref", "--ref-libs", "--check-repaired"}
    # argparse also accepts -h at the start of a group of short options.
    if any(arg.startswith("-h") or arg.partition("=")[0] in reserved for arg in args.interop):
        sys.exit("verification selects both binaries and must execute the requested scenarios")
    original = Original(args.bird, args.libs)
    new = os.path.join(upstream.TARGET, "release/bird")
    both = ["--ref", original.bird, "--new", new, *(["--ref-libs", original.libs] if original.libs else [])]
    python = [sys.executable, "-u"]

    def tests():
        with original.environment() as env:
            return run("cargo", "test", "-q", "--workspace", "--no-fail-fast", cwd=ROOT, env=env).returncode

    def recorded():
        # The workspace test already checks every configuration against the running
        # reference. CI also uses "recorded" without the workspace step.
        if "tests" not in chosen:
            with original.environment() as env:
                status = run("cargo", "test", "-q", "-p", "bird", "--test", "config", cwd=ROOT, env=env).returncode
            if status:
                return status
        out = differences({**from_sources(original), **from_daemons(original)})
        print("\n".join(out))
        return len(out)

    def interop(*mode):
        env = os.environ.copy()
        env.pop("NETLAB_BLESS", None)
        return run(*python, os.path.join(ROOT, "tests/interop/run.py"), *mode, *both, *args.interop, env=env).returncode

    def random():
        scripts = {"ospf_fuzz.py": "1-60", "ospf_net.py": "1-30", "ospf_paths.py": "1-40"}
        cmds = [[*python, os.path.join(ROOT, "tests/interop", s), *both, "--seeds", seeds] for s, seeds in scripts.items()]
        return sum(run(*cmd).returncode != 0 for cmd in cmds)

    def repaired():
        return interop("--check-repaired")

    def load():
        if os.environ.get("PERF_RECORD", "0") != "0":
            sys.exit("run profiled loads separately from verification")
        failed, worse = False, []
        with result_directory() as directory:
            for script, path in load_scripts().items():
                if script in TEST_KERNEL:
                    print(f"{script}: skipped, run separately in a test kernel")
                    continue
                if script in DIAGNOSTICS:
                    print(f"{script}: separate diagnostic, no paired measurements")
                    failed |= run(*python, path, *both).returncode != 0
                    continue
                results = os.path.join(directory, script + ".jsonl")
                env = dict(os.environ, BIRD_PERF_RESULTS=results)
                if run(*python, path, *both, env=env).returncode:
                    failed = True
                    continue
                try:
                    with open(results) as output:
                        worse.extend(worse_results(script, output))
                except (OSError, ValueError) as e:
                    print(f"Cannot compare {script}: {e}", file=sys.stderr)
                    failed = True
        if worse:
            print("\n".join(["", "Worse than the original:", *worse]))
        elif not failed:
            print("\nNo regression above the thresholds in planned paired measurements.")
        return failed or bool(worse)

    steps = {f.__name__: f for f in (tests, recorded, interop, random, repaired, load)}
    if unknown := set(args.step) - set(steps):
        sys.exit(f"no steps {', '.join(sorted(unknown))}")
    chosen = list(dict.fromkeys(args.step or steps))
    if {"interop", "random", "load", "repaired"} & set(chosen):
        run("cargo", "build", "-q", "--release", "--workspace", cwd=ROOT, check=True)
        if netlab.same_binary(new, original.bird):
            sys.exit("comparison requires distinct candidate and reference binaries")
    failed = [n for n in chosen if steps[n]()]
    print(f"\ncompared with the original {original.version}:")
    for n in chosen:
        print(f"  {n:10}{'FAILED' if n in failed else 'ok'}")
    return bool(failed)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("version")
    b.set_defaults(run=lambda args: print(build(upstream.clone(), args.version)))
    for f in (record, verify, daemons):
        p = sub.add_parser(f.__name__)
        p.add_argument("bird")
        p.add_argument("--libs", help="LD_LIBRARY_PATH for the original")
        p.set_defaults(run=f)
        if f == verify:
            p.add_argument("step", nargs="*")
            p.add_argument("--interop", type=shlex.split, default=[], help="more arguments of tests/interop/run.py")
        if f == daemons:
            p.add_argument("--out")
    args = ap.parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
