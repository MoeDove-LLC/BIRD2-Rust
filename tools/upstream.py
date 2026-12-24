#!/usr/bin/env python3
"""Follows the development of the original BIRD.

    upstream.py fetch                 clone the original or update the clone
    upstream.py check [SUBSYSTEM ...] is everything of the original ported or explained?
    upstream.py where NAME ...        what corresponds to a function, option, command ...
    upstream.py diff OLD NEW          work list for an upgrade, in Markdown
    upstream.py fixes RANGE           fixes in another branch, such as v3.4.0..stable-v3.4
    upstream.py ledger [REV]          list commits after the base version, up to REV
    upstream.py ledger --check        is the ledger complete and consistent?
    upstream.py ledger --finish       REV is ported, make it the base version
    upstream.py news                  work list for the newest release, if there is a new one

The clone is in target/upstream/bird.git, or where BIRD_GIT says. The procedure
is described in docs/MAINTAINING.md.
"""

import argparse
import fnmatch
import glob
import os
import re
import subprocess
import sys
import tomllib
from collections import Counter, defaultdict, namedtuple
from dataclasses import dataclass
from functools import cached_property, lru_cache

sys.dont_write_bytecode = True
from bird_source import CODE_DIRS, TEST_FILE, TRACKED, File, Git, Item, Source, is_code_file, tokens  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAP, LEDGER = "upstream/map.toml", "upstream/ledger.txt"
DIFFERENCES = "docs/DIFFERENCES.md"
TARGET = os.environ.get("CARGO_TARGET_DIR", os.path.join(ROOT, "target"))
URL = "https://gitlab.nic.cz/labs/bird.git"


def read(path, root=ROOT):
    with open(os.path.join(root, path)) as f:
        return f.read()


# Our sources

RUST = re.compile(
    r"""(?P<comment>//[^\n]*|/\*.*?\*/)
    |(?P<string>b?r(?P<hash>\#*)".*?"(?P=hash)|b?"(?:\\.|[^"\\])*")
    |'(?:\\[^']+|[^'\\])'
    |(?P<word>[A-Za-z_]\w*)
    |(?P<number>\d+)""",
    re.S | re.X,
)
# Names in comments: `rte_update3`, `rte_update3()`, `struct rte`
REFERENCE = re.compile(r"`(?:struct |enum |union )?([A-Za-z_]\w*)(?:\(\))?`")
FILE_REFERENCE = re.compile(r"`(?:%s)[\w/.-]*\.[chYl]`" % "|".join(CODE_DIRS))
OUR_TESTS = re.compile(r"/tests/|/tests?\.rs$|_test\.rs$|/testutil\.rs$|^crates/testkit/")
DEFINED_BY = {"fn", "struct", "enum", "trait", "const", "static", "mod", "type"}


@dataclass(frozen=True, order=True)
class Place:
    file: str
    line: int

    def __str__(self):
        return f"{self.file}:{self.line}"


class Ours:
    """Index of our sources: references in comments, definitions and texts."""

    def __init__(self, root=ROOT):
        self.root = root
        self.references = defaultdict(list)
        self.functions = defaultdict(list)
        self.texts = defaultdict(list)
        self.codes = defaultdict(list)
        self.definitions = defaultdict(dict)
        # Files of the original which are named in our files, tests included
        self.origins = defaultdict(set)
        self.words = set()
        self.messages = defaultdict(list)
        self.files = sorted(glob.glob("crates/**/*.rs", root_dir=root, recursive=True))
        for path in self.files:
            text = read(path, root)
            for f in FILE_REFERENCE.findall(text):
                self.origins[f[1:-1]].add(path)
            self.words.update(re.findall(r"\w+", re.sub("//.*", "", text)))
            if not OUR_TESTS.search(path):
                self.scan(path, text)

    def scan(self, path, code):
        code = re.split(r"^#\[cfg\(test\)\]\nmod tests \{", code, flags=re.M)[0]
        line, pos, last, before = 1, 0, "", ""
        for m in RUST.finditer(code):
            line, pos = line + code.count("\n", pos, m.start()), m.start()
            place = Place(path, line)
            if m["comment"]:
                for r in REFERENCE.finditer(m[0]):
                    self.references[r[1]].append(Place(path, line + m[0].count("\n", 0, r.start())))
                continue
            if m["string"]:
                text = re.sub(r'^b?r?#*"|"#*$', "", m[0])
                self.texts[text].append(place)
                for f in fragments(text, "Rust"):
                    self.messages[f].append(place)
            elif m["number"] and "msg" in last + before:
                self.codes[int(m[0])].append(place)
            elif m["word"] and last in DEFINED_BY:
                self.definitions[path].setdefault(m[0], place)
                if last == "fn":
                    self.functions[m[0]].append(place)
            last, before = m[0], last

    def place(self, target):
        """Place of `file.rs:name` or `file.rs`, None when there is no such one."""
        path, _, name = target.partition(":")
        if name:
            return self.definitions[path].get(name)
        return Place(path, 1) if path in self.files or os.path.isfile(os.path.join(self.root, path)) else None


# Correspondence


class Pattern:
    """`[KIND ]FILE[:NAME]` with wildcards of the shell."""

    def __init__(self, text):
        self.text, self.used = text, False
        kind, self.file, name = re.fullmatch(r"(?:(\w+) )?([^: ]+)(?::(.+))?", text).groups()
        self.kind, self.name = kind or "*", name or "*"
        parts = [(self.kind, "kind"), (self.file, "file"), (self.name, "name")]
        self.tests = [(p, re.compile(fnmatch.translate(p)).match, a) for p, a in parts if p != "*"]

    @classmethod
    def several(cls, text):
        """`{a,b}` stands for alternatives; each of them has to match something."""
        if m := re.search(r"\{(\w+(?:,\w+)+)\}", text):
            return [p for x in m[1].split(",") for p in cls.several(text[: m.start()] + x + text[m.end() :])]
        return [cls(text)]

    def matches(self, item):
        # Names of rules of the lexer consist of the characters of wildcards.
        return all(p == getattr(item, a) or test(getattr(item, a)) for p, test, a in self.tests)

    def matches_file(self, path):
        return (self.kind, self.name) == ("*", "*") and fnmatch.fnmatchcase(path, self.file)


# How an item was found
Found = namedtuple("Found", "state places why")
STATES = {
    "named": "named in a comment or by a text of the grammar",
    "by name": "function of the same name",
    "by text": "has the same message",
    "inside": "listed in the data file with our place",
    "without": "listed in the data file with the reason why there is nothing",
    "missing": "neither found nor explained",
}


class Subsystem:
    def __init__(self, name, c, rust, tests=(), unfinished=False, differences=()):
        self.name, self.c, self.rust = name, tuple(c), tuple(rust)
        self.unfinished, self.differences = unfinished, tuple(differences)
        paths = [p for t in tests for p in glob.glob(t, root_dir=ROOT, recursive=True)]
        self.tests = [(p, re.sub(r"\s+", " ", read(p))) for p in sorted(set(paths))]

    @lru_cache(None)
    def tested(self, phrase):
        """Place in tests where words of the grammar are used."""
        words = re.compile(rf"(?<![\w-]){re.escape(phrase)}(?![\w-])")
        return next((p for p, text in self.tests if words.search(text)), None)

    def has(self, places):
        return [p for p in places if p.file.startswith(self.rust)]


class Map:
    """Counterparts of items of the original."""

    def __init__(self, items, data=None, ours=None):
        data = data or tomllib.loads(read(MAP))
        self.items = items
        self.by_kind_and_name = {(i.kind, i.name): i for i in reversed(items)}
        # Words of the grammar by their rule
        self.options = defaultdict(list)
        for i in items:
            if i.kind == "option":
                self.options[i.file, i.name.partition(": ")[0]].append(i)
        self.ours = ours or Ours()
        common = data.get("tests", [])
        self.subsystems = {
            n: Subsystem(n, **{**s, "tests": [*common, *s.get("tests", [])]}) for n, s in data["subsystem"].items()
        }
        self.inside = [(p, t) for t, ps in data.get("inside", {}).items() for x in ps for p in Pattern.several(x)]
        self.without = [
            (p, why) for why, ps in data.get("without", {}).items() for x in ps for p in Pattern.several(x)
        ]
        self.foreign = set(data.get("foreign_names", []))

    @lru_cache(None)
    def subsystem(self, path):
        """The subsystem with the longest matching path."""
        fits = [(len(c), s) for s in self.subsystems.values() for c in s.c if path.startswith(c)]
        return max(fits, key=lambda f: f[0])[1] if fits else None

    def ignored_file(self, path):
        return next((why for p, why in self.without if p.matches_file(path)), None)

    @lru_cache(None)
    def find(self, item):
        s = self.subsystem(item.file)
        inside = [p for p, _ in self.inside if p.matches(item)]
        without = [(p, why) for p, why in self.without if p.matches(item)]
        for p in inside + [p for p, _ in without]:
            p.used = True
        named = self.named(item, s)
        if inside:
            places = [self.ours.place(t) for p, t in self.inside if p in inside]
            return Found("inside", named + [p for p in places if p and p not in named], None)
        # Files for other systems have functions with the same names.
        if without and (not named or any(p.name == "*" for p, _ in without)):
            return Found("without", [], without[0][1])
        if named:
            return Found("named", named, None)
        if s and (places := self.by_name(item, s)):
            return Found("by name", places, None)
        if item.kind == "rule":
            if trivial(item):
                return Found("without", [], "only connects other rules")
            options = [self.find(o) for o in self.options[item.file, item.name]]
            if places := [p for o in options for p in o.places]:
                return Found("named", sorted(set(places)), None)
        if s and (places := self.by_text(item, s)):
            return Found("by text", places, None)
        return Found("missing", [], None)

    def named(self, item, s):
        """Places which name the item."""
        name, texts = item.name, self.ours.texts
        if item.kind in ("function", "rule", "instruction"):
            if places := self.ours.references.get(name):
                return places
        if s is None:
            return []
        if item.kind == "rule" and name.startswith("command "):
            return texts.get(name[8:], [])
        if item.kind == "instruction":
            return s.has(texts.get(name[3:], []))
        if item.kind == "method":
            return s.has(texts.get(name.partition(".")[2], []))
        if item.kind in ("enum", "attribute"):
            return texts.get(name, [])
        if item.kind == "keyword":
            return [p for p in texts.get(name, []) if p.file.endswith("conf/keywords.rs")]
        if item.kind == "command":
            places = texts.get(name, [])
            in_daemon = [p for p in places if not p.file.startswith("crates/client/")]
            # An executable command is needed in the daemon, others are for the client.
            return places if in_daemon or not item.text.startswith("CF_CLI (") else []
        if item.kind == "reply":
            return self.ours.codes.get(int(name), [])
        if item.kind == "option":
            phrase = name.partition(": ")[2]
            if test := s.tested(phrase):
                literals = [t for t in (phrase, phrase.split()[0], phrase.split()[-1]) if s.has(texts.get(t, []))]
                return s.has(texts[literals[0]]) if literals else [Place(test, 1)]
        return []

    def by_name(self, item, s):
        """Functions keep their names, often without the prefix of the subsystem."""
        if item.kind != "function":
            return []
        functions = self.ours.functions
        if found := s.has(functions.get(item.name, [])):
            return found
        # `same` or `new` of a crate with many types says nothing.
        short = item.name.partition("_")[2]
        is_clear = "_" in short or all(p.startswith("crates/proto/") for p in s.rust)
        return s.has(functions.get(short, [])) if is_clear else []

    def by_text(self, item, s):
        """Messages are the same as in the original."""
        if item.kind not in ("function", "rule"):
            return []
        texts = [f for t in re.findall(r'"((?:\\.|[^"\\])*)"', item.text) for f in fragments(t, "C")]
        return sorted({p for t in texts for p in s.has(self.ours.messages.get(t, []))})

    @lru_cache(None)
    def neighbors(self, path):
        """Our files with most counterparts of a file of the original."""
        count = Counter(f for i in self.items if i.file == path for f in {p.file for p in self.find(i).places})
        return [f for f, _ in count.most_common(2)] or sorted(self.ours.origins[path])

    def stale(self, source):
        """Entries of the data file and references which lead nowhere."""
        for i in self.items:
            self.find(i)
        for p, _ in self.inside + self.without:
            if not p.used and not any(p.matches_file(f) for f in source.files):
                yield f"{MAP}: nothing in the original is {p.text}"
        for t in {t for _, t in self.inside}:
            if self.ours.place(t) is None:
                yield f"{MAP}: we have no {t}"
        words = set(self.foreign)
        for f in source.files.values():
            words.update(re.findall(r"[A-Za-z_]\w*", f))
        words.update(i.name for i in self.items)
        for title, line in sections():
            if not any(title.startswith(tuple(s.differences)) for s in self.subsystems.values()):
                yield f"{DIFFERENCES}:{line}: no subsystem in {MAP} has the section {title}"
        for path, ours in sorted(self.ours.origins.items()):
            if path not in source.files:
                yield f"{min(ours)}: `{path}` is not a file of the original"
        for name, places in sorted(self.ours.references.items()):
            if "_" in name and name not in words and name not in self.ours.words:
                yield f"{places[0]}: `{name}` is neither in the original nor in our code"


def sections():
    """Titles in the list of intended differences with their lines."""
    lines = read(DIFFERENCES).splitlines()
    return [(l[3:], n) for n, l in enumerate(lines, 1) if l.startswith("## ")]


def trivial(rule):
    """A rule without words, checks and defaults of its own only connects others."""
    body = rule.text.split(" : ", 1)[-1]
    outside = re.sub(r"\{.*?\}", "", body)
    # `->hold_time = 240`, but not `->list = $1`
    default = re.search(r"- > \w+ = (?!= )(?![\w ]+ = )(?!0 ;|NULL ;|1 ;|(\w+ \( )*(& \( ?)*\$)", body)
    return not (re.search(r"\b[A-Z][A-Z]", outside) or default or " if ( " in body or '"' in body)


def fragments(text, language):
    """Parts of a message between its variables, when they are long enough."""
    variable = r"%[-+ 0#]*[\d*]*(?:\.[\d*]+)?[lz]*[a-zA-Z]" if language == "C" else r"\{[^{}]*\}"
    parts = re.split(variable, re.sub(r"\\[nt]", " ", text))
    return [p.strip() for p in parts if len(p.strip()) >= 12 and " " in p.strip()]


def check(args):
    git = clone()
    source = Source(git, git.commit(args.version) if args.version else Ledger.read().base.commit)
    items = [i for same in source.items().values() for i in same[:1] if i.kind in TRACKED]
    m = Map(items)
    names = args.subsystem or list(m.subsystems)
    count, missing = defaultdict(Counter), defaultdict(list)
    for i in items:
        s = m.subsystem(i.file)
        if s is None:
            sys.exit(f"{MAP}: no subsystem has {i.file}")
        f = m.find(i)
        count[s.name][f.state] += 1
        if f.state == "missing" and s.name in names:
            missing[s.name].append(i)
    print(f"{'':16}" + "".join(f"{state:>9}" for state in STATES))
    for n in names:
        mark = "  unfinished" if m.subsystems[n].unfinished else ""
        print(f"{n:16}" + "".join(f"{count[n][state] or '-':>9}" for state in STATES) + mark)
    failed = False
    for n, lost in missing.items():
        unfinished = m.subsystems[n].unfinished and not args.strict
        failed |= not unfinished
        if not unfinished or args.subsystem:
            print(f"\n{n}: not found in our sources and not explained in {MAP}:")
            for i in lost:
                print(f"  {i.file}:{i.line}: {i.kind} {i.name}")
    if not args.subsystem:
        stale = list(m.stale(source))
        failed |= bool(stale)
        print("\n" + "\n".join(stale) if stale else "\nEvery reference and explanation is valid.")
        for n, s in m.subsystems.items():
            if s.unfinished and not missing[n]:
                print(f"Nothing is missing in {n}: remove the mark `unfinished` in {MAP}.")
    return failed


# History

Hunk = namedtuple("Hunk", "old_start old_count start count")


@dataclass
class Change:
    """Change of a file."""

    path: str
    old_blob: str
    blob: str
    hunks: list
    lines: list


@dataclass
class Commit:
    hash: str
    author: str
    date: str
    subject: str
    changes: list

    @property
    def short(self):
        return self.hash[:9]

    @cached_property
    def same_as(self):
        """Backports keep the title and the author."""
        return title_of(self.subject), self.author

    @cached_property
    def patch(self):
        """Equal for the same change of another version."""
        return tuple((c.path, "".join("".join(c.lines).split())) for c in self.changes)

    def differs_from(self, git, other):
        shown = parse_patch(git("show", "--format=", "--full-index", "-U0", other))
        return self.patch != Commit(other, "", "", "", shown).patch


def parse_patch(text):
    changes = []
    for part in re.split(r"^diff --git ", text, flags=re.M)[1:]:
        path = re.match(r"a/(.*?) b/(.*)", part)[2]
        blobs = re.search(r"^index (\w+)\.\.(\w+)", part, re.M)
        hunks = [
            Hunk(int(h[0]), int(h[1] or 1), int(h[2]), int(h[3] or 1))
            for h in re.findall(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", part, re.M)
        ]
        body = part[part.find("\n@@") + 1 :] if hunks else ""
        lines = [l for l in body.split("\n") if l[:1] in "+-" and l]
        old, new = blobs.groups() if blobs else ("0", "0")
        changes.append(Change(path, old, new, hunks, lines))
    return changes


class History:
    """Commits and the parts of files which they change."""

    def __init__(self, git, macros):
        self.git, self.macros = git, macros

    def commits(self, *revs):
        """Commits without merges, the oldest first."""
        form = "--format=%x00%H%x01%an%x01%cs%x01%s%x01"
        log = self.git("log", "--no-merges", "--reverse", "--full-index", "-p", "-U0", form, *revs, "--")
        for part in log.split("\0")[1:]:
            *fields, patch = part.split("\1", 4)
            yield Commit(*fields, parse_patch(patch))

    @lru_cache(None)
    def file(self, blob, path):
        if not blob.strip("0"):
            return None
        return File(path, self.git("cat-file", "blob", blob), self.macros)

    def touched(self, change):
        """Items which a change touches, and lines outside of them."""
        found, rest = {}, []
        for blob, side in ((change.old_blob, 0), (change.blob, 2)):
            f = self.file(blob, change.path)
            if f is None:
                continue
            whole = [i for i in f.items if i.kind in CONTAINERS]
            for h in change.hunks:
                start, count = h[side], h[side + 1]
                inside = [i for i in whole if count and i.line < start + count and i.end >= start]
                for i in inside:
                    found.setdefault((i.kind, i.name), i)
                if count and not inside and (code := f.code_lines.intersection(range(start, start + count))):
                    lines = f.text.split("\n")
                    text = "\n".join(lines[n - 1] for n in sorted(code))
                    # Keywords are listed by their names.
                    if not (change.path.endswith(".Y") and re.fullmatch(r"(CF_KEYWORDS\w*\(|[A-Z\d_]+|[,)\s])+", text)):
                        rest.append((min(code), text))
        return list(found.values()), rest


# Kinds which consist of whole lines
CONTAINERS = ("function", "rule", "instruction", "command", "type", "data", "macro", "constant", "declaration")


def fetch(args):
    clone(update=True)


def where(args):
    source = Source(clone(), Ledger.read().base.commit)
    items = [i for same in source.items().values() for i in same if i.kind in TRACKED]
    m = Map(items)
    shown = [i for i in items if set(args.name) & {i.name, i.name.partition(": ")[2], i.name.partition(".")[2]}]
    for i in shown:
        f = m.find(i)
        print(f"{i.file}:{i.line}: {i.kind} {i.name}: {f.why or STATES[f.state]}")
        for p in f.places:
            print(f"    {p}")
    return not shown


def clone(update=False):
    path = os.environ.get("BIRD_GIT") or os.path.join(TARGET, "upstream/bird.git")
    if not os.path.isdir(path):
        if not update:
            sys.exit(f"There is no clone of the original in {path}. Run `tools/upstream.py fetch` or set BIRD_GIT.")
        subprocess.run(["git", "clone", "-q", "--mirror", URL, path], check=True)
    elif update:
        subprocess.run(["git", "-C", path, "fetch", "-q", "--tags", "--prune", "origin"], check=True)
    return Git(path)


def tag(git, rev):
    return git("describe", "--tags", "--always", rev).strip()


def compare(old, new):
    """Pairs of items (before, after) which differ, `None` for a missing one."""
    a, b = old.items(tests=True), new.items(tests=True)
    pairs = []
    for key in dict.fromkeys([*a, *b]):
        x, y = a.get(key, []), b.get(key, [])
        if [i.text for i in x] != [i.text for i in y]:
            pairs.append((x[0] if x else None, y[0] if y else None))
    # Items moved to another file
    gone = {(x.kind, x.name): x for x, y in pairs if y is None}
    moved = [y for x, y in pairs if x is None and (y.kind, y.name) in gone]
    pairs = [p for p in pairs if p[0] is not None or p[1] not in moved]
    for y in moved:
        x = gone[y.kind, y.name]
        pairs.remove((x, None))
        if x.text != y.text:
            pairs.append((x, y))
    return pairs


def literals(item):
    return [t for t in re.findall(r'"((?:\\.|[^"\\])*)"', item.text) if re.search(r"[a-z]{2}", t)]


def defaults(item):
    """Values set by rules and functions which create a configuration."""
    if not re.search(r"_start$|_init$|config_new$|init_config$|new_options$", item.name):
        return {}
    return {k: v.replace(" ", "") for k, v in re.findall(r"- > (\w+) = ([^;=]+?) ;", item.text)}


class WorkList:
    """Markdown with a check box for everything to look at."""

    def __init__(self, git, old, new):
        self.git = git
        self.old, self.new = Source(git, old), Source(git, new)
        self.history = History(git, self.new.macros)
        olds = [i for same in self.old.items().values() for i in same[:1] if i.kind in TRACKED]
        self.map = Map(olds)
        self.out = []
        self.ignored = defaultdict(list)

    def places(self, item):
        """Our places for an item of the original."""
        f = self.map.find(item)
        if f.places:
            more = f" and {len(f.places) - 4} more" if len(f.places) > 4 else ""
            return ", ".join(map(str, f.places[:4])) + more
        near = self.map.neighbors(item.file)
        return "not in our sources" + (f", its file is in {', '.join(near)}" if near else "")

    def reason(self, item):
        """Why a change needs no attention."""
        found = self.map.find(item)
        return found.why if found.state == "without" else self.map.ignored_file(item.file)

    def box(self, text, *details):
        self.out.append(f"- [ ] {text}")
        self.out += [f"  - {d}" for d in details]

    def commits(self, revs, known):
        """Commits by subsystems; `known` are those of the old version."""
        groups, there = defaultdict(list), []
        by_title = {c.same_as: c for c in known}
        for c in self.history.commits(*revs):
            files = [ch.path for ch in c.changes]
            reasons = {self.map.ignored_file(f) for f in files}
            if same := by_title.get(c.same_as):
                box, note = ("", "") if same.patch == c.patch else ("[ ] ", ", but the change differs")
                there.append(f"{box}{c.short} {c.subject} (as {same.short}{note})")
            elif None not in reasons and files:
                self.ignored["; ".join(sorted(reasons))].append(f"commit {c.short} {c.subject}")
            else:
                groups[self.group(files)].append(c)
        for g in sorted(groups):
            self.out.append(f"\n### {g}\n")
            for c in groups[g]:
                self.box(f"{c.short} {c.subject}", *self.touched(c))
        if there:
            self.out.append("\n### Already in the old version as another commit\n")
            self.out += [f"- {t}" for t in there]

    def group(self, files):
        names = Counter(self.group_of_file(f) for f in files)
        code = Counter({n: c for n, c in names.items() if n in self.map.subsystems})
        return (code or names or Counter(["other"])).most_common(1)[0][0]

    def group_of_file(self, path):
        if path.startswith("doc/") or path == "NEWS":
            return "documentation"
        s = self.map.subsystem(path) if path.startswith(CODE_DIRS) else None
        return s.name if s else "other"

    def touched(self, commit):
        for c in commit.changes:
            if not is_code_file(c.path):
                if c.path != "NEWS":
                    yield c.path
                continue
            items, rest = self.history.touched(c)
            names = [i.name for i in items] + [f"line {n}" for n, _ in rest]
            yield f"{c.path}: {', '.join(names) or 'comments or white space'}"
    # Differences between the trees

    KINDS = {
        "function": "Functions",
        "instruction": "Instructions of filters",
        "rule": "Grammar",
        "command": "Commands",
        "names": "Keywords, methods, constants of filters and attributes",
        "reply": "Codes of replies",
        "constant": "Constants",
        "macro": "Macros",
        "type": "Types",
        "data": "Data",
    }

    def differences(self):
        groups = defaultdict(list)
        pairs = compare(self.old, self.new)
        options = defaultdict(list)
        for x, y in pairs:
            i = y or x
            if i.kind == "option":
                options[i.file, i.name.partition(": ")[0]].append((x, y))
        for x, y in pairs:
            i = y or x
            if i.kind in ("option", "declaration") or TEST_FILE.search(i.file):
                continue
            what = "new" if x is None else "removed" if y is None else "changed"
            reasons = [self.reason(side) for side in (x, y) if side]
            if all(reasons):
                self.ignored[reasons[0]].append(f"{what} {i.kind} {i.name} ({i.file})")
                continue
            kind = i.kind if i.kind in self.KINDS else "names"
            details = [self.texts(x, y), self.defaults(x, y)]
            if i.kind == "rule":
                details += [self.option(*o) for o in options[i.file, i.name]]
            if i.kind == "constant" and x and y:
                details.append(f"{x.text or 'empty'} -> {y.text or 'empty'}")
            name = f"{what} {i.kind if kind == 'names' else ''} `{i.name}`".replace("  ", " ")
            text = f"{name} ({i.file}:{i.line}): {self.places(x or y)}"
            groups[self.group_of_file(i.file), kind].append((text, [d for d in details if d]))
        for name in sorted({g for g, _ in groups}):
            self.out.append(f"\n### {name}")
            if s := self.map.subsystems.get(name):
                keep = [f"{DIFFERENCES}:{n} ({t})" for t, n in sections() if t.startswith(tuple(s.differences))]
                self.out += [f"\nIntended differences: {', '.join(keep)}"] if keep else []
            for kind, title in self.KINDS.items():
                if groups[name, kind]:
                    self.out.append(f"\n{title}:\n")
                    for text, details in groups[name, kind]:
                        self.box(text, *details)

    def option(self, x, y):
        words = (y or x).name.partition(": ")[2]
        return f"{'new words' if x is None else 'removed words' if y is None else 'changed'} `{words}`"

    def texts(self, x, y):
        """Changed messages with places where we have the old ones."""
        before, after = (literals(i) if i else [] for i in (x, y))
        gone = [t for t in before if t not in after]
        come = [t for t in after if t not in before]
        if not gone and not come or x is None:
            return ""
        places = [str(p) for t in gone for f in fragments(t, "C") for p in self.map.ours.messages.get(f, [])[:2]]
        text = " ".join([f"-`{t}`" for t in gone] + [f"+`{t}`" for t in come])
        return f"texts: {text}" + (f", ours in {', '.join(places)}" if places else "")

    def defaults(self, x, y):
        before, after = (defaults(i) if i else {} for i in (x, y))
        names = [n for n in dict.fromkeys([*before, *after]) if before.get(n) != after.get(n)]
        text = [f"{n}: {before.get(n, 'none')} -> {after.get(n, 'none')}" for n in names]
        return "defaults: " + ", ".join(text) if x and text else ""

    def other_files(self):
        """Changes outside of the code: documentation, tests, building."""
        docs, tests, rest, loose = [], [], [], []
        for c in parse_patch(self.git("diff", "-U0", "--full-index", self.old.rev, self.new.rev)):
            why = self.map.ignored_file(c.path)
            if why:
                if not is_code_file(c.path):
                    self.ignored[why].append(c.path)
            elif c.path.startswith("doc/") or c.path == "NEWS":
                docs.append(c)
            elif TEST_FILE.search(c.path):
                tests.append(c)
            elif not is_code_file(c.path):
                rest.append(c)
            else:
                loose += [(c.path, n, text) for n, text in self.history.touched(c)[1]]
        self.section("Tests of the original")
        for c in tests:
            ours = sorted(self.map.ours.origins[c.path])
            items = [i.name for i in self.history.touched(c)[0]] if is_code_file(c.path) else []
            text = f"{c.path}: {', '.join(items) or f'{len(c.lines)} lines'}"
            self.box(text + (f"; ours in {', '.join(ours)}" if ours else ""))
        self.section("Documentation")
        for c in docs:
            self.document(c)
        if loose or rest:
            self.section("Other changes")
        for path, line, text in loose:
            self.box(f"{path}:{line}: `{text.strip().splitlines()[0]}`")
        for c in rest:
            self.box(c.path)

    def section(self, title):
        self.out.append(f"\n## {title}\n")

    def document(self, change):
        added = [l[1:].strip() for l in change.lines if l[0] == "+" and l[1:].strip()]
        if change.path == "NEWS":
            self.box("NEWS", *[a.removeprefix("o ") for a in added])
            return
        # Options and sections have labels: <label id="bgp-local">
        labels = Counter()
        lines = self.new.files.get(change.path, "").split("\n")
        for h in change.hunks:
            before = "\n".join(lines[: h.start])
            label = re.findall(r'<label id="([^"]*)"', before)
            inside = re.findall(r'<label id="([^"]*)"', "\n".join(lines[h.start - 1 : h.start - 1 + h.count]))
            labels.update(inside or label[-1:])
        self.box(change.path + (f": {', '.join(labels)}" if labels else ""))

    def text(self):
        old, new = self.old.rev, self.new.rev
        ends = [f"{r} ({self.git.commit(r)[:12]})" for r in (old, new)]
        self.out = [f"# Work list: BIRD {ends[0]} to {ends[1]}\n"]
        self.out.append(f"Changes in the original: `git diff {old} {new} -- FILE` or `git show COMMIT` in the clone.")
        self.section("Commits")
        known = list(self.history.commits(f"{new}..{old}"))
        self.commits([f"{old}..{new}"], known)
        self.section("Changes of the code")
        self.differences()
        self.other_files()
        if self.ignored:
            self.section(f"Can be ignored according to {MAP}")
            for why, what in self.ignored.items():
                self.out.append(f"- {why}: " + "; ".join(what))
        return "\n".join(self.out) + "\n"


def diff(args):
    print(WorkList(clone(), args.old, args.new).text(), end="")


def fixes(args):
    """Changes of a branch which concern code we have, without those we know about."""
    git = clone()
    ledger = Ledger.read()
    old, _, new = args.range.partition("..")
    w = WorkList(git, ledger.base.commit, new)
    known = {c.same_as for c in w.history.commits(old, "--not", new)}
    title = re.compile(args.grep, re.I)
    states = {e.same_as(git): f"{e.state} in the ledger" for e in ledger.entries}
    titles = titles_before(git, ledger.base.commit)
    print(f"# Commits of {args.range} which change functions known in {ledger.base.name}\n")
    for c in w.history.commits(args.range):
        if c.same_as in known or not title.search(c.subject):
            continue
        names = defaultdict(list)
        for change in c.changes:
            if is_code_file(change.path) and not w.map.ignored_file(change.path):
                for i in w.history.touched(change)[0]:
                    same = w.map.by_kind_and_name.get((i.kind, i.name))
                    if same and w.map.find(same).places:
                        names[i.name] = w.map.find(same).places[:2]
        if names:
            state = states.get(c.same_as) or ("already in the base version" if c.same_as in titles else None)
            if state:
                print(f"- {c.short} {c.subject}: {state}")
            else:
                print(f"- [ ] {c.short} {c.subject}")
                for n, places in names.items():
                    print(f"  - `{n}`: {', '.join(map(str, places))}")


# Ledger

Base = namedtuple("Base", "name commit")

HEAD = """\
# Version of the original which we correspond to, and what became of its later
# commits. Written by `tools/upstream.py ledger`; states and notes are for editing.
#
#   pending   not finished
#   ported    our code has it, or never had the problem
#   n/a       does not concern us; the note says why
#   base      the base version has it as another commit
#
# state   commit    date       title | note
"""


def title_of(subject):
    return re.sub(r"\W+", " ", subject).lower().strip()


def titles_before(git, rev):
    """Commits of a version by their titles and authors, to recognize backports."""
    lines = git("log", "--no-merges", "--format=%h%x01%an%x01%s", "--abbrev=9", rev).splitlines()
    return {(title_of(s), a): h for h, a, s in (l.split("\1", 2) for l in lines)}


@dataclass
class LedgerEntry:
    state: str
    commit: str
    date: str
    subject: str
    note: str = ""

    @classmethod
    def parse(cls, line):
        fields, _, note = line.partition(" | ")
        return cls(*fields.split(None, 3), note)

    def __str__(self):
        return f"{self.state:9} {self.commit} {self.date} {self.subject}" + (f" | {self.note}" if self.note else "")

    def same_as(self, git):
        return title_of(self.subject), git("log", "-1", "--format=%an", self.commit).strip()


@dataclass
class Ledger:
    base: Base
    follow: list
    entries: list

    @classmethod
    def read(cls, text=None):
        base, follow, entries = None, [], []
        for line in (read(LEDGER) if text is None else text).splitlines():
            word = line.partition(" ")[0]
            if word == "base" and base is None:
                base = Base(*line.split()[1:])
            elif word == "follow":
                follow.append(Base(*line.split()[1:]))
            elif line and word != "#":
                entries.append(LedgerEntry.parse(line))
        return cls(base, follow, entries)

    def __str__(self):
        head = [HEAD, f"base {self.base.name} {self.base.commit}"]
        head += [f"follow {f.name} {f.commit}" for f in self.follow]
        return "\n".join(head) + "\n\n" + "".join(f"{e}\n" for e in self.entries)

    def write(self):
        with open(os.path.join(ROOT, LEDGER), "w") as f:
            f.write(str(self))

    def pending(self):
        return [e for e in self.entries if e.state == "pending"]

    def update(self, git, m, revs):
        """Add commits which appeared in followed branches. A program may know more
        about pending ones than the last time."""
        names = dict.fromkeys([f.name for f in self.follow] + revs)
        self.follow = [Base(n, git.commit(n)) for n in names]
        listed = {e.commit: e for e in self.entries}
        titles = titles_before(git, self.base.commit)
        for name, tip in self.follow:
            for c in History(git, {}).commits(f"{self.base.commit}..{tip}"):
                e = listed.get(c.short)
                if e is None:
                    listed[c.short] = e = LedgerEntry("pending", c.short, c.date, c.subject)
                    self.entries.append(e)
                # A backport follows the state of the same commit in another branch.
                if e.state == "pending" and (not e.note or e.note.startswith("as ")):
                    e.state, e.note = self.judge(git, m, c, titles)

    def judge(self, git, m, commit, titles):
        """State of a new commit, as far as a program can tell."""
        if there := titles.get(commit.same_as):
            return "base", f"the change differs from {there}" if commit.differs_from(git, there) else ""
        same = [e for e in self.entries if e.commit != commit.short and title_of(e.subject) == commit.same_as[0]]
        if same and same[0].same_as(git) == commit.same_as:
            return same[0].state, same[0].note or f"as {same[0].commit}"
        files = [c.path for c in commit.changes if c.path != "NEWS"]
        reasons = {m.ignored_file(f) for f in files}
        return ("pending", "") if None in reasons else ("n/a", "; ".join(sorted(reasons)) or "release notes")

    def problems(self, git):
        if git.commit(self.base.name) != self.base.commit:
            yield f"{self.base.name} is not {self.base.commit}"
        expected = {}
        for f in self.follow:
            for line in git("log", "--no-merges", "--format=%h %s", "--abbrev=9", f"{self.base.commit}..{f.commit}").splitlines():
                expected[line[:9]] = line
        listed = Counter(e.commit for e in self.entries)
        yield from (f"not listed: {line}" for c, line in expected.items() if c not in listed)
        yield from (f"not in a followed branch: {e}" for e in self.entries if e.commit not in expected)
        yield from (f"listed twice: {c}" for c, n in listed.items() if n > 1)
        for e in self.entries:
            if e.state not in ("pending", "ported", "n/a", "base"):
                yield f"unknown state: {e}"
            elif e.state == "n/a" and not e.note:
                yield f"without a reason: {e}"
        version = tomllib.loads(read("Cargo.toml"))["workspace"]["package"]["version"]
        if re.split(r"[-+]", version)[0] != self.base.name.lstrip("v"):
            yield f"Cargo.toml has the version {version}, but the base version is {self.base.name}"

    def finish(self, git, rev):
        """Everything up to `rev` is done, so it becomes the base version."""
        done = set(git("log", "--no-merges", "--format=%h", "--abbrev=9", f"{self.base.commit}..{rev}").split())
        lost = done - {e.commit for e in self.entries}
        open_ = [e for e in self.pending() if e.commit in done]
        if lost or open_:
            sys.exit("\n".join([f"{rev} is not finished:", *lost, *map(str, open_)]))
        self.base = Base(rev, git.commit(rev))
        self.follow = [f for f in self.follow if f.name != rev]
        self.entries = [e for e in self.entries if e.commit not in done]
        titles = titles_before(git, rev)
        for e in self.entries:
            if e.same_as(git) in titles:
                e.state, e.note = "base", ""


def ledger(args):
    git = clone()
    book = Ledger.read()
    if args.finish:
        if len(args.rev) != 1:
            sys.exit("Which version is finished?")
        book.finish(git, args.rev[0])
        book.write()
        print(f"The base version is {book.base.name} now. Change the version in Cargo.toml.")
    elif not args.check:
        source = Source(git, book.base.commit)
        book.update(git, Map([i for same in source.items().values() for i in same[:1]]), args.rev)
        book.write()
    for e in book.pending():
        print(e)
    states = Counter(e.state for e in book.entries)
    print(f"{book.base.name} and later commits: " + (", ".join(f"{n} {s}" for s, n in states.items()) or "none"))
    problems = list(book.problems(git))
    print("".join(f"{LEDGER}: {p}\n" for p in problems), end="")
    return bool(problems) and args.check


def news(args):
    """Releases of our major version after the base, and commits after the last
    look at the followed branches."""
    git = clone(update=not args.offline)
    book = Ledger.read()
    base, listed = book.base, {e.commit for e in book.entries}
    for f in book.follow:
        log = git("log", "--no-merges", "--reverse", "--format=%h %cs %s", "--abbrev=9", f"{base.commit}..{f.name}")
        if new := [line for line in log.splitlines() if line[:9] not in listed]:
            print(f"Commits in {f.name} which are not in the ledger:\n\n" + "\n".join(f"- [ ] {line}" for line in new) + "\n")
    number = lambda t: [int(n) for n in re.findall(r"\d+", t)]  # noqa: E731
    tags = [t for t in git("tag").split() if re.fullmatch(r"v\d+(\.\d+)+", t)]
    newer = sorted((t for t in tags if number(t)[0] == number(base.name)[0] and number(t) > number(base.name)), key=number)
    if not newer:
        print(f"There is no release after {base.name}.")
        return
    print(f"Releases after {base.name}: {', '.join(newer)}\n")
    print(WorkList(git, base.name, newer[-1]).text(), end="")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("check")
    p.add_argument("--strict", action="store_true", help="fail for unfinished subsystems too")
    p.add_argument("--version", help="of the original, when it is not the base version")
    p.add_argument("subsystem", nargs="*")
    p = sub.add_parser("where")
    p.add_argument("name", nargs="+")
    p = sub.add_parser("diff")
    p.add_argument("old")
    p.add_argument("new")
    p = sub.add_parser("fixes")
    p.add_argument("range")
    p.add_argument("--grep", default=r"\bfix|crash|leak|overflow|bug|race|wrong|invalid|missing", help="titles to show")
    p = sub.add_parser("ledger")
    p.add_argument("--check", action="store_true")
    p.add_argument("--finish", action="store_true")
    p.add_argument("rev", nargs="*")
    p = sub.add_parser("news")
    p.add_argument("--offline", action="store_true", help="do not update the clone")
    p = sub.add_parser("fetch")
    args = ap.parse_args()
    return globals()[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
