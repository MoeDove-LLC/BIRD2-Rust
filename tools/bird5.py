#!/usr/bin/env python3
"""What the branch bird5 does in another way than main, and what is new in main.

    bird5.py news [REF]    commits of REF (origin/main) which are not merged yet, with the
                           changes of bird5 which they could break
    bird5.py check         every change in upstream/bird5.toml has its files and tests, and
                           docs/RFC.md and the table in docs/MIGRATION.md are written from it
    bird5.py doc           write both

docs/MAINTAINING.md describes how to merge.
"""

import argparse
import os
import re
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA, DOC, MIGRATION = "upstream/bird5.toml", "docs/RFC.md", "docs/MIGRATION.md"
BEGIN, END = "<!-- Written by `tools/bird5.py doc`: -->\n", "<!-- End of the table -->\n"
NEEDED = {"title", "rfc", "before", "now", "files", "tests"}
KNOWN = NEEDED | {"option", "example", "channel_example", "area"}
HEAD = """# Differences of bird5 from main

The branch `main` behaves as BIRD 2.20 does, also where BIRD does not follow an RFC. The
branch `bird5` follows the RFC. This is the list of changes to know before a configuration
is moved from `main`; "Old behaviour" is the way back, when there is one. Differences which
both branches have from BIRD are in [DIFFERENCES.md](DIFFERENCES.md). Where it or
[OPTIONS.md](OPTIONS.md) says something else about a default value or a behaviour, this
document is right for `bird5`.

Written by `tools/bird5.py doc` from `upstream/bird5.toml`.
"""


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True).stdout


def read(path):
    with open(os.path.join(ROOT, path), encoding="utf-8") as f:
        return f.read()


def changes():
    """List of changes, each with its `area`."""
    found = []
    for area, entries in tomllib.loads(read(DATA)).items():
        found += [{**e, "area": area} for e in entries]
    return found


def document(entries):
    out, area = [HEAD], None
    for e in entries:
        if e["area"] != area:
            area = e["area"]
            out.append(f"\n## {area}\n")
        rfc = f" ({e['rfc']})" if e["rfc"] else ""
        text = f"- **{e['title']}**{rfc}\n  - Before: {e['before']}\n  - Now: {e['now']}"
        if e.get("option"):
            text += f"\n  - Old behaviour: {e['option']}"
        for key, kind in (("example", "bird"), ("channel_example", "bird channel")):
            if key in e:
                text += f"\n\n```{kind}\n{e[key].strip(chr(10))}\n```\n"
        out.append(text)
    return "\n".join(out) + "\n"


def table(entries):
    """One line for each change, with links to the sections of docs/RFC.md. Of an option, just the first words
    in backticks: its meaning is there."""
    count = sum("option" in e for e in entries)
    out = [f"{len(entries)} changes, {count} of them with an option.\n", "| Change | RFC | Option |", "|---|---|---|"]
    for area in dict.fromkeys(e["area"] for e in entries):
        found = [e for e in entries if e["area"] == area]
        anchor = re.sub(r"[^a-z0-9 -]", "", area.lower()).replace(" ", "-")
        out.append(f"| **[{area}]({os.path.basename(DOC)}#{anchor})**, {len(found)} | | |")
        for e in found:
            option = re.search("`[^`]+`", e.get("option", ""))
            out.append(f"| {e['title']} | {e['rfc'].replace('RFC ', '')} | {option[0] if option else e.get('option', '')} |")
    return "\n".join(out) + "\n"


def with_table(text, entries):
    """The document about the migration with a new table."""
    before, rest = text.split(BEGIN)
    return before + BEGIN + "\n" + table(entries) + "\n" + END + rest.split(END)[1]


def test_names(sources):
    """Cases of the configuration tests, and functions in Rust and Python, those of scenarios without `test_`."""
    names = set()
    for text in sources.values():
        names.update(re.findall(r"^== (.+)$", text, re.M))
        functions = re.findall(r"\b(?:fn|def) (\w+)", text)
        names.update(functions, (f.removeprefix("test_") for f in functions))
    return names


def has_test(name, sources, names):
    """Is there a scenario `file.name`, or one of these names?"""
    module, dot, function = name.rpartition(".")
    places = ("tests/interop/scenarios", "tests/mpls/cases")
    scenarios = "\n".join(sources.get(f"{place}/{module}.py", "") for place in places) if dot else ""
    if scenarios.strip():
        return re.search(rf"^def test_{re.escape(function)}\b", scenarios, re.M)
    return name in names


def problems(entries, doc, sources):
    """Mistakes in the data. `sources` are the texts of all files with tests by their paths."""
    names = test_names(sources)
    for e in entries:
        name = f"{DATA}: {e.get('title', '(no title)')}"
        if missing := NEEDED - e.keys():
            yield f"{name}: no {', '.join(sorted(missing))}"
            continue
        if unknown := e.keys() - KNOWN:
            yield f"{name}: unknown {', '.join(sorted(unknown))}"
        if not e["tests"]:
            yield f"{name}: no test"
        yield from (f"{name}: no file {f}" for f in e["files"] if not os.path.exists(os.path.join(ROOT, f)))
        yield from (f"{name}: no test {t}" for t in e["tests"] if not has_test(t, sources, names))
        if sum(o.get("title") == e["title"] for o in entries) > 1:
            yield f"{name}: the title is used several times"
    if doc != document([e for e in entries if NEEDED <= e.keys()]):
        yield f"{DOC} is not up to date, run tools/bird5.py doc"


def test_sources():
    files = git("ls-files", "--cached", "--others", "--exclude-standard", "crates", "tests").splitlines()
    return {f: read(f) for f in files if f.endswith((".rs", ".py", ".txt")) and os.path.exists(os.path.join(ROOT, f))}


def check(_args):
    found = list(problems(changes(), read(DOC), test_sources()))
    if not found and read(MIGRATION) != with_table(read(MIGRATION), changes()):
        found = [f"{MIGRATION} is not up to date, run tools/bird5.py doc"]
    print("\n".join(found) or f"{len(changes())} changes, all with files and tests")
    return bool(found)


def news(args):
    entries = changes()
    commits = git("log", "--reverse", "--no-merges", "--format=%h %as %s", f"HEAD..{args.ref}").splitlines()
    if not commits:
        print(f"Everything in {args.ref} is merged.")
        return 0
    concerned = {}
    for line in commits:
        files = set(git("show", "--format=", "--name-only", line.split()[0]).splitlines())
        print(line)
        for e in entries:
            if both := sorted(files.intersection(e["files"])):
                concerned[e["title"]] = e
                print(f"    {e['title']} ({e['rfc']}): {', '.join(both)}")
    print(f"\n{len(commits)} commits to merge, {len(concerned)} changes of bird5 to review")
    if concerned:
        print("Tests of these: " + " ".join(sorted({t for e in concerned.values() for t in e["tests"]})))
    return 0


def doc(_args):
    for path, text in ((DOC, document(changes())), (MIGRATION, with_table(read(MIGRATION), changes()))):
        with open(os.path.join(ROOT, path), "w", encoding="utf-8") as f:
            f.write(text)
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(required=True)
    p = sub.add_parser("news")
    p.add_argument("ref", nargs="?", default="origin/main")
    p.set_defaults(run=news)
    for name, run in (("check", check), ("doc", doc)):
        sub.add_parser(name).set_defaults(run=run)
    args = ap.parse_args()
    return args.run(args)


if __name__ == "__main__":
    sys.exit(main())
