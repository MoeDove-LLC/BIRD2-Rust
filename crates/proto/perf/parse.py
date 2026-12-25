#!/usr/bin/env python3
"""Tables and graphs from messages of the protocol perf.

    parse.py [-o DIR] [LOG ...]

Reads log files, or the standard input. For every finished measurement of import, it
writes a CSV file with times per route in nanoseconds: exp, gen, update, withdraw.
With gnuplot installed, there is an SVG file too. Measurements of export are
printed as a table.
"""

import argparse
import fileinput
import os
import re
import shutil
import subprocess
import sys

START = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d).*?Perf (\S+ \S+) starting$")
TIMES = re.compile(r"Perf (\S+ \S+) exp=(\d+) times: gen=(\d+) update=(\d+) withdraw=(\d+)$")
DONE = re.compile(r"Perf (\S+ \S+) done with exp=\d+$")
FEED = re.compile(r"Perf (\S+ \S+) feed n=(\d+) time=(\d+)$")


def save(directory, name, date, rows):
    stub = os.path.join(directory, re.sub(r"[^\w-]", "@", f"{date}-{name}-reduced"))
    with open(stub + ".csv", "w") as f:
        for exp, *times in rows:
            f.write(",".join([str(exp), *(f"{t / (1 << exp % 32):.3f}" for t in times)]) + "\n")
    print(stub + ".csv")
    if shutil.which("gnuplot"):
        plots = ", ".join(f"'{stub}.csv' using 1:{i} title '{t}'" for i, t in enumerate(("gen", "update", "withdraw"), 2))
        script = f"set terminal svg; set output '{stub}.svg'; set title '{name}' noenhanced; set datafile separator ','; set jitter over 0.3 spread 0.3; plot {plots}\n"
        subprocess.run(["gnuplot"], input=script, text=True, check=True)
        print(stub + ".svg")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-o", default=".", metavar="DIR", help="directory for results")
    ap.add_argument("logs", nargs="*")
    args = ap.parse_args()
    running = {}
    for line in fileinput.input(args.logs):
        line = line.rstrip()
        if m := START.search(line):
            # A restart of the protocol begins again.
            running[m[2]] = (m[1], [])
        elif m := TIMES.search(line):
            if m[1] in running:
                running[m[1]][1].append(tuple(map(int, m.groups()[1:])))
        elif m := DONE.search(line):
            if m[1] in running:
                date, rows = running.pop(m[1])
                save(args.o, m[1], date, rows)
        elif m := FEED.search(line):
            n, time = int(m[2]), int(m[3])
            print(f"{m[1]}: {n} routes exported in {time / 1e6:.3f} ms, {time / max(n, 1):.0f} ns each")
    for name in running:
        print(f"{name}: not finished", file=sys.stderr)


if __name__ == "__main__":
    main()
