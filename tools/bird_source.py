"""Reads the C sources of BIRD and lists what is in them.

This is not a compiler. Tokens and brackets are enough to find definitions in the
style of BIRD, and the completeness of that is tested against the debugging
information of a compiled program (`test_upstream.py`).
"""

import io
import re
import subprocess
import tarfile
from dataclasses import dataclass, field
from functools import cached_property, lru_cache

CODE_DIRS = ("client/", "conf/", "filter/", "lib/", "nest/", "proto/", "sysdep/")
# Tests are compared in work lists, but nothing has to correspond to their functions.
TEST_FILE = re.compile(r"^test/|_test\.c$|^filter/test|/test\.conf$|blake2-kat")

# Kinds of items which must have a counterpart.
TRACKED = ("function", "instruction", "method", "rule", "option", "keyword", "command", "enum", "attribute", "reply")


@dataclass(frozen=True)
class Item:
    kind: str
    name: str
    file: str
    line: int
    end: int
    # Tokens without comments and white space, equal when nothing has changed
    text: str = field(repr=False)

    @property
    def key(self):
        return self.kind, self.file, self.name


TOKEN = re.compile(
    r"""(?P<skip>/\*.*?\*/|//[^\n]*|\s+)
    |(?P<directive>^[ \t]*\#(?:\\\n|/\*.*?\*/|[^\n])*)
    |(?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])+')
    |(?P<word>[A-Za-z_]\w*(?:\s*\#\#\s*\w+)*|\d\w*)
    |(?P<sign>->|\#\#|.)""",
    re.S | re.M | re.X,
)
# The same in the body of a macro
MACRO = re.compile(r"\s*#\s*define\s+(\w+)(\(([^)]*)\))?(.*)", re.S)
OPEN, CLOSE = {"(": ")", "{": "}", "[": "]"}, set(")}]")


class Token(str):
    """Text of a token with its kind and position."""

    __slots__ = ("kind", "pos", "stop")

    def __new__(cls, text, kind, pos, stop):
        t = super().__new__(cls, text)
        t.kind, t.pos, t.stop = kind, pos, stop
        return t


def tokens(text):
    return [
        Token(m.group(), m.lastgroup, m.start(), m.end())
        for m in TOKEN.finditer(text)
        if m.lastgroup != "skip"
    ]


def split(toks, sep=","):
    """Split tokens at separators which are not in brackets."""
    parts, depth = [[]], 0
    for t in toks:
        depth += (t in OPEN) - (t in CLOSE)
        if t == sep and depth == 0:
            parts.append([])
        else:
            parts[-1].append(t)
    return parts


def closing(toks, i):
    """Index of the bracket which closes the one at `i`."""
    depth = 0
    for j in range(i, len(toks)):
        depth += (toks[j] in OPEN) - (toks[j] in CLOSE)
        if depth == 0:
            return j
    return len(toks) - 1


class File:
    """Items of one file."""

    def __init__(self, path, text, macros=None):
        self.path, self.text, self.macros = path, text, macros or {}
        self.items = []
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]
        # Functions with names given by a macro: `#define PEER_REHASH bmp_peer_rehash`
        self.names = dict(re.findall(r"^#define\s+([A-Z]\w*)\s+([a-z]\w*)$", text, re.M))
        toks = tokens(text)
        if path.endswith(".Y"):
            self.parse_grammar_file(toks)
        elif path.endswith(".l"):
            self.parse_lexer(text)
        elif path.endswith(".m4"):
            self.parse_m4()
        elif path == "filter/f-inst.c":
            self.parse_instructions(toks)
        else:
            self.parse_c(toks)
        self.parse_replies(toks)

    def line(self, pos):
        """Number of the line with a character."""
        lo, hi = 0, len(self.starts)
        while hi - lo > 1:
            mid = (lo + hi) // 2
            lo, hi = (mid, hi) if self.starts[mid] <= pos else (lo, mid)
        return lo + 1

    @cached_property
    def code_lines(self):
        """Lines with more than comments, white space and includes."""
        toks = [t for t in tokens(self.text) if not re.match(r"\s*#\s*(include|endif|else)", t)]
        return {n for t in toks for n in range(self.line(t.pos), self.line(t.stop - 1) + 1)}

    def add(self, kind, name, toks, text=None):
        if text is None:
            text = " ".join(toks)
        self.items.append(
            Item(kind, name, self.path, self.line(toks[0].pos), self.line(toks[-1].stop - 1), text)
        )

    # C

    def parse_c(self, toks):
        """Definitions at the top level."""
        pending, i, branches = [], 0, []
        while i < len(toks):
            t = toks[i]
            if t.kind == "directive":
                self.parse_directive(t)
                # Alternatives of conditional compilation may both open a block.
                word = re.match(r"\s*#\s*(\w+)", t)
                word = word and word[1]
                if word in ("if", "ifdef", "ifndef"):
                    branches.append(list(pending))
                elif word in ("else", "elif") and branches:
                    pending = list(branches[-1])
                elif word == "endif" and branches:
                    branches.pop()
            elif t in OPEN:
                j = self.block_end(toks, i) if t == "{" else closing(toks, i)
                pending += toks[i : j + 1]
                i = j
                if t == "{" and self.function(pending):
                    pending = []
                elif t == "(" and self.macro_call(pending, toks[i + 1 : i + 2]):
                    pending = []
            elif t == ";":
                self.declaration(pending + [t])
                pending = []
            else:
                pending.append(t)
            i += 1

    def block_end(self, toks, i):
        """End of a block, where conditional compilation may repeat brackets."""
        depth, stack = 0, []
        for j in range(i, len(toks)):
            t = toks[j]
            if t.kind == "directive":
                self.parse_directive(t)
                word = re.match(r"\s*#\s*(\w+)", t)
                word = word and word[1]
                if word in ("if", "ifdef", "ifndef"):
                    stack.append(depth)
                elif word in ("else", "elif"):
                    # Without a condition here, it is one from before the block,
                    # and the alternative opens the block again.
                    depth = stack[-1] if stack else 0
                elif word == "endif" and stack:
                    stack.pop()
            elif t == "{":
                depth += 1
            elif t == "}":
                depth -= 1
                if depth == 0:
                    return j
        return len(toks) - 1

    def parse_directive(self, t):
        m = MACRO.match(t)
        if not m:
            return
        body = " ".join(tokens(m[4]))
        if m[2] is None and not body:
            return
        kind = "constant" if m[2] is None else "macro"
        self.add(kind, m[1], [t], body)

    def function_name(self, toks):
        """Name of a function defined by tokens up to its body, or None."""
        if not toks or toks[0] == "typedef":
            return None
        i = 0
        while i < len(toks):
            t = toks[i]
            if t == "=":
                return None
            if t == "(" and i:
                name, end = toks[i - 1], closing(toks, i)
                if name in ("__attribute__", "ACCESS_READ", "ACCESS_WRITE", "NONNULL", "ALLOC_SIZE"):
                    i = end + 1
                    continue
                if name.kind != "word":
                    return None
                if end + 1 < len(toks) and toks[end + 1] == "(":
                    # TLIST_NAME(add_tail)(arguments)
                    return f"{name}({' '.join(toks[i + 1 : end])})"
                name = re.sub(r"\s*##\s*", "##", name)
                return self.names.get(name, name)
            i += 1
        return None

    def function(self, toks):
        body = next(i for i, t in enumerate(toks) if t == "{")
        name = self.function_name(toks[:body])
        if name is None:
            return False
        self.add("function", name, toks)
        return True

    def macro_call(self, toks, following):
        """A call of a macro which defines functions."""
        args = ["".join(a) for a in split(toks[2:-1])]
        calls = [(str(toks[0]), args)]
        if toks[0] == "MACRO_FOREACH":
            calls = [(args[0], [a]) for a in args[1:]]
        if calls[0][0] not in self.macros or following[:1] == ["{"]:
            return False
        for name, args in calls:
            params, names = self.macros[name]
            for n in names:
                for p, a in zip(params, args):
                    n = re.sub(rf"\b{p}\b", a, n)
                n = n.replace("##", "")
                self.add("function", self.names.get(n, n), toks)
        return True

    def declaration(self, toks):
        """Types and data, which are only compared between versions."""
        if len(toks) < 3 or toks[0] == "extern":
            return
        head = split(toks[:-1], "=")[0]
        if toks[0] == "typedef":
            names = [t for t in split(head, "{")[0] if t.kind == "word"]
            if names:
                self.add("type", names[-1], toks)
            return
        body = next((i for i, t in enumerate(head) if t == "{"), None)
        if body is not None and head[0] in ("struct", "union", "enum"):
            name = head[1] if body > 1 else "(unnamed)"
            self.add("type", f"{head[0]} {name}" if body > 1 else f"{head[0]} {head[body + 1]}", toks)
            if head[0] == "enum":
                self.enum_members(head[body + 1 : closing(head, body)])
        elif len(head) < len(toks) - 1 or "[" in head or toks[0] == "static":
            words = [t for t in head if t.kind == "word"]
            before = split(head, "[")[0] if "[" not in OPEN else head
            before = head[: head.index("[")] if "[" in head else before
            before = [t for t in before if t.kind == "word"]
            if "(" not in head and before and words:
                self.add("data", before[-1], toks)
                return
        if "(" in head:
            self.add("declaration", head[head.index("(") - 1], toks)

    def enum_members(self, toks):
        value = -1
        for m in split(toks):
            m = [t for t in m if t.kind != "directive"]
            if not m:
                continue
            if len(m) > 2 and m[1] == "=":
                value = " ".join(m[2:])
            else:
                value = value + 1 if isinstance(value, int) else f"{value} + 1"
            if isinstance(value, str) and re.fullmatch(r"\d+|0x[0-9a-fA-F]+", value):
                value = int(value, 0)
            self.add("constant", m[0], m, str(value))

    def parse_instructions(self, toks):
        """Instructions of filters and methods, which m4 turns into C."""
        text = [i for i, t in enumerate(toks) if t == "INST" and toks[i + 1] == "("]
        for i in text:
            end = closing(toks, i + 1)
            args = split(toks[i + 2 : end])
            if len(args) < 3 or not args[0][0].startswith("FI_") or toks[end + 1] != "{":
                continue
            block = toks[i : closing(toks, end + 1) + 1]
            self.add("instruction", args[0][0], block)
            for j, t in enumerate(block):
                if t == "METHOD_CONSTRUCTOR" and not block[j + 2].startswith('"!'):
                    types = [block[k + 4] for k, x in enumerate(block) if x == "ARG" and block[k + 2] == "1"]
                    self.add("method", f"{(types or ['any'])[0]}.{block[j + 2][1:-1]}", block)
        for i, t in enumerate(toks):
            if t in ("METHOD", "METHOD_R") and toks[i + 1] == "(" and toks[i + 2].startswith("T_"):
                end = closing(toks, i + 1)
                args = split(toks[i + 2 : end])
                self.add("method", f"{args[0][0]}.{args[1][0]}", toks[i : end + 1])

    def parse_m4(self):
        """Functions between macros."""
        for m in re.finditer(r"^(?:[\w ]+[ *]+)?([a-z]\w*)\([^;{}]*\)\s*\n\{.*?^\}", self.text, re.M | re.S):
            span = Token(" ".join(tokens(m[0])), "m4", m.start(), m.end())
            if not m[1].startswith("m4_"):
                self.add("function", m[1], [span])

    def parse_replies(self, toks):
        """Codes of replies in the control protocol."""
        for i, t in enumerate(toks):
            if t in ("cli_msg", "cli_printf", "cli_write_msg") and toks[i + 1] == "(":
                args = split(toks[i + 2 : closing(toks, i + 1)])
                code = "".join(args[1 if t == "cli_printf" else 0]).lstrip("-") if len(args) > 1 else ""
                for c in re.findall(r"\b\d{1,4}\b", code):
                    self.add("reply", f"{int(c):04}", toks[i : closing(toks, i + 1) + 1], c)

    # Grammar

    def parse_lexer(self, text):
        """Declarations, rules and code are separated by `%%`."""
        ends = [m.start() for m in re.finditer("^%%$", text, re.M)] + [len(text)]
        head = re.sub(r"^%[{}]?", lambda m: " " * len(m[0]), text[: ends[0]], flags=re.M)
        self.parse_c(tokens(head))
        code = tokens(text[ends[1] + 2 :])
        for t in code:
            t.pos, t.stop = t.pos + ends[1] + 2, t.stop + ends[1] + 2
        self.parse_c(code)
        # A rule begins in the first column: a pattern and an action
        rules = text[ends[0] + 2 : ends[1]]
        starts = [m.start() for m in re.finditer(r"^(?![\s}]|/\*)", rules, re.M)] + [len(rules)]
        for a, b in zip(starts, starts[1:]):
            name = re.match(r'(?:"[^"\n]*"|\[[^]\n]*\]|\S)+', rules[a:b])
            if name:
                span = Token(" ".join(rules[a:b].split()), "rule", ends[0] + 2 + a, ends[0] + 2 + len(rules[:b].rstrip()))
                self.add("rule", f"lexer {name[0]}", [span])

    def parse_grammar_file(self, toks):
        """Sections of a grammar module are marked by macros of m4."""
        marks = [i for i, t in enumerate(toks) if re.fullmatch("CF_(HDR|DEFINES|DECLS|GRAMMAR|CODE|END)", t)]
        # A file may consist of commands only.
        self.parse_macros(toks[: marks[0]] if marks else toks)
        for a, b in zip(marks, marks[1:]):
            part = toks[a + 1 : b]
            if toks[a] in ("CF_DEFINES", "CF_CODE"):
                self.parse_c(part)
            elif toks[a] in ("CF_DECLS", "CF_GRAMMAR"):
                part = self.parse_macros(part)
                if toks[a] == "CF_DECLS":
                    self.parse_c([t for t in part if t != "%"])
                else:
                    self.parse_rules(part)

    def parse_macros(self, toks):
        """Take keywords, enumerations and commands out of a section."""
        rest, i = [], 0
        while i < len(toks):
            t = toks[i]
            if not t.startswith("CF_") or toks[i + 1 : i + 2] != ["("]:
                rest.append(t)
                i += 1
                continue
            end = closing(toks, i + 1)
            call, args = toks[i : end + 1], split(toks[i + 2 : end])
            words = "".join(self.text[a[0].pos : a[-1].stop] if a else "" for a in args[:1])
            words = " ".join(words.split()).lower()
            i = end + 1
            if t in ("CF_KEYWORDS", "CF_KEYWORDS_EXCLUSIVE"):
                for a in filter(None, args):
                    self.add("keyword", "".join(a).lower(), a)
            elif t in ("CF_ENUM", "CF_ENUM_PX"):
                self.add("keyword", args[0][0][7:].lower(), args[0])
                for a in filter(None, args[2 if t == "CF_ENUM" else 3 :]):
                    self.add("enum", f"{args[1][0]}{a[0]}", a)
            elif t.startswith("CF_CLI"):
                self.add("command", words, call)
                if t == "CF_CLI":
                    if toks[i : i + 1] == ["{"]:
                        end = closing(toks, i)
                        self.add("rule", f"command {words}", toks[i : end + 1])
                        i = end + 1
        return rest

    def parse_rules(self, toks):
        starts = []
        depth = 0
        for i, t in enumerate(toks):
            depth += (t in OPEN) - (t in CLOSE)
            if depth == 0 and t == ":" and i and toks[i - 1].kind == "word":
                starts.append(i - 1)
        for a, b in zip(starts, starts[1:] + [len(toks)]):
            rule = [t for t in toks[a:b] if t.kind != "directive"]
            while rule[-1] == ";" and rule[-2:-1] == [";"]:
                rule.pop()
            self.add("rule", str(rule[0]), rule)
            self.options(rule)

    def options(self, rule):
        """Words of alternatives of a rule: `min rx interval`."""
        for alt in split([t for t in rule[2:] if t != ";"], "|"):
            symbols, depth = [], 0
            for t in alt:
                if t in "{}":
                    depth += 1 if t == "{" else -1
                elif depth == 0:
                    symbols.append(t)
            phrase = []
            for t in symbols + [Token(";", "sign", 0, 0)]:
                if t.kind == "word" and re.fullmatch("[A-Z][A-Z0-9_]*", t) and not NOT_WORDS.fullmatch(t):
                    phrase.append(t)
                    continue
                if phrase:
                    name = f"{rule[0]}: {' '.join(phrase).lower()}"
                    self.add("option", name, phrase, " ".join(alt))
                    if rule[0] in ("static_attr", "dynamic_attr"):
                        self.add("attribute", phrase[0].lower(), phrase, " ".join(alt))
                phrase = []


# Terminals which are not keywords
NOT_WORDS = re.compile(
    r"END|CLI_MARKER|INVALID_TOKEN|ELSECOL|DDOT|NUM|ENUM_TOKEN|IP[46]|VPN_RD|CF_SYM_\w+|CF_\w+|TEXT|BYTETEXT|GEQ|LEQ|NEQ|NMA|PO|PC|AND|OR|IMP|PREFIX_DUMMY|ERROR|MAC_|[A-Z]"
)


def macros_with_functions(files):
    """Macros defining functions: their parameters and names of the functions."""
    found = {}
    for path, text in files.items():
        if not path.endswith((".c", ".h", ".Y")) or "define" not in text:
            continue
        for d in re.finditer(r"^[ \t]*#(?:\\\n|/\*.*?\*/|[^\n])*", text, re.S | re.M):
            m = MACRO.match(d.group())
            if not m or m[2] is None or "{" not in m[4]:
                continue
            body = m[4].replace("\\\n", "\n")
            if not re.match(r"\s*(static\b|[a-z]\w*(\s*##|\s+\w+))", body):
                continue
            names = [i.name for i in File("macro", body).items if i.kind == "function"]
            if names:
                found[m[1]] = ([p.strip() for p in m[3].split(",")], names)
    return found


NOT_CODE = re.compile(r'("(?:\\.|[^"\\\n])*")|/\*.*?\*/|//[^\n]*', re.S)


def is_code_file(path):
    return path.startswith(CODE_DIRS) and (path.endswith((".c", ".h", ".Y", ".l")) or path == "filter/decl.m4")


class Git:
    """A clone of the original, bare or not. Only read."""

    def __init__(self, path):
        self.path = path

    def __call__(self, *args, check=True, binary=False):
        r = subprocess.run(["git", "-C", self.path, *args], capture_output=True)
        if check and r.returncode:
            raise SystemExit(f"git {' '.join(args)}: {r.stderr.decode(errors='replace').strip()}")
        return r.stdout if binary else r.stdout.decode(errors="replace")

    def commit(self, rev):
        return self("rev-parse", "--verify", f"{rev}^{{commit}}").strip()


class Source:
    """All files of one version."""

    def __init__(self, git, rev, files=None):
        self.git, self.rev = git, rev
        if files is None:
            archive = tarfile.open(fileobj=io.BytesIO(git("archive", rev, binary=True)))
            files = {m.name: archive.extractfile(m).read().decode(errors="replace") for m in archive if m.isfile()}
        self.files = files
        self.macros = macros_with_functions(self.files)

    @lru_cache(None)
    def file(self, path):
        return File(path, self.files.get(path, ""), self.macros)

    @property
    def code(self):
        return [p for p in self.files if is_code_file(p)]

    def first_items(self):
        """Items which must have a counterpart, one for every key."""
        return [same[0] for same in self.items().values() if same[0].kind in TRACKED]

    @cached_property
    def words(self):
        """Names in the code. Those only in comments or NEWS may be gone."""
        words = set()
        for path in self.code:
            code = NOT_CODE.sub(lambda m: m[1] or " ", self.files[path])
            words.update(re.findall(r"[A-Za-z_]\w*", code))
        return words

    @lru_cache(None)
    def items(self, tests=False):
        """All items by their keys. The first one wins, several are joined."""
        found = {}
        for path in sorted(self.code):
            if bool(TEST_FILE.search(path)) > tests:
                continue
            for i in self.file(path).items:
                found.setdefault(i.key, []).append(i)
        return found
