#!/usr/bin/env python3
"""Tests of the tools which follow the original.

Those of the reader and of work lists on real versions need the clone. To compare
the reader with a compiled original, set BIRD_BUILD to its directory
(`tools/original.py build`), or build the base version there.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import original  # noqa: E402
import upstream  # noqa: E402
from bird_source import TEST_FILE, File, Git, Source, is_code_file, macros_with_functions  # noqa: E402


def names(path, text, kind=None):
    return [i.name if kind else (i.kind, i.name) for i in File(path, text).items if kind in (None, i.kind)]


class Reader(unittest.TestCase):
    def test_functions(self):
        code = """
/* not_this(void) { } */
static inline int
one(int a, struct x *b)
{ if (a) { return 1; } }
enum state two(void) { return "}{"[0]; }
int declared(int);
struct data { int x; };
#ifdef A
int three(void) {
#else
int three(int y) {
#endif
  return 0;
}
void four(void) { }
"""
        self.assertEqual(names("nest/a.c", code, "function"), ["one", "two", "three", "four"])
        self.assertEqual([(i.line, i.end) for i in File("nest/a.c", code).items if i.name == "one"], [(3, 5)])

    def test_comments_do_not_change_items(self):
        a, b = (File("a.c", t).items[0].text for t in ("int f(void) { return 1; }", "int f(void)\n{ /* x */ return 1; // y\n}"))
        self.assertEqual(a, b)

    def test_functions_from_macros(self):
        files = {"lib/hash.h": "#define DEFINE_REHASH(id) \\\nstatic void id##_rehash(void) { x(); }\n"}
        items = File("nest/a.c", "DEFINE_REHASH(peer)\nint g(void) { }", macros_with_functions(files)).items
        self.assertEqual([i.name for i in items if i.kind == "function"], ["peer_rehash", "g"])

    def test_constants(self):
        items = File("proto/bgp/bgp.h", "#define BGP_PORT 179\nenum t { AA = 3, BB, CC = 1 << 2 };").items
        values = {i.name: i.text for i in items if i.kind == "constant"}
        self.assertEqual(values, {"BGP_PORT": "179", "AA": "3", "BB": "4", "CC": "1 < < 2"})

    def test_grammar(self):
        text = """
CF_HDR
CF_DEFINES
static int helper(void) { return 0; }
CF_DECLS
CF_KEYWORDS(HELLO, INTERVAL)
CF_ENUM(T_ENUM_X, XX_, ONE, TWO)
CF_GRAMMAR
proto_item:
   HELLO INTERVAL expr { P->hello = $3; }
 | HELLO bool { cf_error("No"); }
 ;
CF_CLI(SHOW THING, thing_arg, [\\"<name>\\"] [time [<sec>]], [[Show it]])
{ cli_msg(-1021, "x"); show($3); } ;
CF_CLI(DOWN,,, [[Stop]])
{ stop(); } ;
CF_CODE
CF_END
"""
        found = names("proto/x/config.Y", text)
        for item in [
            ("function", "helper"),
            ("keyword", "hello"),
            ("keyword", "interval"),
            ("rule", "proto_item"),
            ("option", "proto_item: hello interval"),
            ("command", "show thing"),
            ("command", "down"),
            ("reply", "1021"),
        ]:
            self.assertIn(item, found)

    def test_instructions(self):
        text = """
  INST(FI_ADD, 2, 1) { ARG(1,T_INT); RESULT(T_INT, i, 1); }
  METHOD_R(T_PATH, first, 0, T_INT, i, x);
"""
        self.assertEqual(names("filter/f-inst.c", text), [("instruction", "FI_ADD"), ("method", "T_PATH.first")])

    def test_lexer(self):
        text = "%{\nstatic int depth;\n%}\n%%\n{DIGIT}+ {\n  return NUM;\n}\n\\#  BEGIN(COMMENT);\n%%\nint after(void) { }\n"
        found = names("conf/cf-lex.l", text)
        for item in [("rule", "lexer {DIGIT}+"), ("rule", "lexer \\#"), ("function", "after")]:
            self.assertIn(item, found)


    def test_default_values(self):
        text = """
CF_GRAMMAR
x_iface_start: { X_IFACE->port = 5; X_IFACE->time = TIME_D; } ;
x_iface: x_iface_start '{' x_opts '}' { $$ = $1; } ;
x_item: iface { this_x = cfg_allocz(sizeof(struct x)); add_tail(&X->list, NODE this_x); X->iface = $1; } ;
x_mask: bool { $$ = $1 ? ~1 : 0; } ;
x_mode: { this_x->mode = 0660; } ;
x_check: expr { check($1); } ;
CF_END
"""
        rules = {i.name: i for i in File("proto/x/config.Y", text).items}
        self.assertEqual(upstream.defaults(rules["x_iface_start"]), {"port": "5", "time": "TIME_D"})
        # Rules with values and checks of their own have to be explained.
        self.assertEqual({n for n, i in rules.items() if upstream.trivial(i)}, {"x_iface", "x_item"})


class Correspondence(unittest.TestCase):
    """A small original and our sources in a temporary directory."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def map(self, theirs, ours, **data):
        for path, text in ours.items():
            path = os.path.join(self.dir.name, path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        items = [i for path, text in theirs.items() for i in File(path, text).items]
        data = {"subsystem": {"nest": {"c": ["nest/"], "rust": ["crates/core/"]}}, **data}
        return upstream.Map(items, data, upstream.Ours(self.dir.name))

    def states(self, m):
        return {i.name: m.find(i).state for i in m.items if i.kind == "function"}

    def test_states(self):
        code = "int rt_a(void) { } int rt_make_b(void) { } int rt_new(void) { } int rt_c(void) { } int rt_d(void) { } int rt_e(void) { }"
        code += ' int rt_f(void) { log(L_ERR "%s: Something went wrong with %d", x); }'
        m = self.map(
            {"nest/rt.c": code},
            {"crates/core/src/t.rs": '/// Does it (`rt_a`).\nfn x() {}\nfn new() {}\nfn make_b() { warn!("{name}: Something went wrong with {n}") }\nstruct S;'},
            inside={"crates/core/src/t.rs:S": ["nest/rt.c:rt_c"]},
            without={"not needed": ["nest/rt.c:rt_d"]},
        )
        # `new` would be found everywhere.
        want = {"rt_a": "named", "rt_make_b": "by name", "rt_new": "missing", "rt_c": "inside", "rt_d": "without", "rt_e": "missing", "rt_f": "by text"}
        self.assertEqual(self.states(m), want)
        self.assertEqual(str(m.find(m.items[0]).places[0]), "crates/core/src/t.rs:1")

    def test_separate_test_modules(self):
        tests = "crates/core/src/log/switch_tests.rs"
        m = self.map(
            {"nest/log.c": 'int publish(void) { } int emit(void) { log("Failed to switch logs"); } int contest(void) { }'},
            {
                tests: '// See `nest/log.c`\nfn publish() { log("Failed to switch logs") }',
                "crates/core/src/contests.rs": "fn contest() {}",
            },
        )
        self.assertEqual(self.states(m), {"publish": "missing", "emit": "missing", "contest": "by name"})
        self.assertEqual(m.ours.origins["nest/log.c"], {tests})

    def test_weak_evidence(self):
        """What several functions have in common does not hide a new one."""
        text = lambda name, message: f'int {name}(void) {{ log("{message}"); }} '  # noqa: E731
        theirs = text("x_one", "Message of just one") + text("x_two", "Message of two") + text("x_three", "Message of two")
        theirs += "int x_start(void) { } int x_new(void) { } int y_stop(void) { } int x_in_head(void) { }"
        ours = """//! Protocol (`x_in_head`)
fn a() { log("Message of just one") }
fn b() { log("Message of two") }
fn start() {}
fn new() {}
fn stop() {}
impl X { fn new() {} }
fn in_head() {}"""
        subsystem = {"x": {"c": ["proto/x/"], "rust": ["crates/proto/x/"]}}
        m = self.map({"proto/x/x.c": theirs}, {"crates/proto/x/src/lib.rs": ours}, subsystem=subsystem)
        missing = {n for n, state in self.states(m).items() if state == "missing"}
        self.assertEqual(missing, {"x_two", "x_three", "x_new", "y_stop"})
        # The head of a file is not the place of a function.
        self.assertEqual([p.line for p in m.find(m.items[-1]).places], [8, 1])

    def test_values(self):
        theirs = "#define X_PORT 5\n#define X_TIME 1\nstruct x_iface { int a; };\nint x_start(void) { }"
        ours = {"crates/proto/x/src/lib.rs": "const PORT: u16 = 5;\nstruct Iface;\nfn start() {}"}
        m = self.map({"proto/x/x.h": theirs}, ours, subsystem={"x": {"c": ["proto/x/"], "rust": ["crates/proto/x/"]}})
        port, time, iface, _ = m.items
        self.assertEqual([p.line for i in (port, iface) for p in m.by_value(i)], [1, 2])
        self.assertEqual(m.by_value(time), [])
        source = Source(None, "", {"proto/x/x.h": theirs})
        self.assertEqual(m.near(time, source), "no place known, next to `X_PORT` in crates/proto/x/src/lib.rs:1")

    def test_stale(self):
        theirs = {"nest/rt.c": "/* rt_gone() was here */ int rt_a(void) { }", "NEWS": "rt_gone"}
        m = self.map(
            theirs,
            {"crates/core/src/t.rs": "/// See `rt_gone` and `nest/no.c`\nfn x() {}"},
            inside={"crates/core/src/t.rs:missing": ["nest/rt.c:rt_a"]},
            without={"old": ["nest/rt.c:rt_old"], "whole files": ["doc/*"]},
        )
        found = "\n".join(m.stale(Source(None, "", {**theirs, "doc/x": ""})))
        for text in ("rt_gone", "nest/no.c", "rt.c:rt_old", "we have no crates/core/src/t.rs:missing"):
            self.assertIn(text, found)
        self.assertNotIn("doc/*", found)

    def test_patterns(self):
        several = upstream.Pattern.several
        self.assertEqual([p.name for p in several("a.c:{x,y}_{1,2}")], ["x_1", "x_2", "y_1", "y_2"])
        self.assertEqual(len(several("rule a.l:lexer {X}{10,}")), 1)
        item = File("conf/cf-lex.l", "%%\n[*]+ { x; }\n%%\n").items[0]
        self.assertTrue(several("rule conf/cf-lex.l:lexer [*]+")[0].matches(item))
        self.assertFalse(several("function conf/cf-lex.l")[0].matches(item))


class Repository(unittest.TestCase):
    """Work lists and the ledger with a small repository."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.run_git("init", "-q", "-b", "master")
        self.commit("First", {"nest/rt.c": "int a(void)\n{\n  return 1;\n}\n", "lib/slab.c": "int s(void) { }\n", "NEWS": "1\n"})
        self.run_git("branch", "old")
        self.git = Git(self.dir.name)
        self.base = self.git.commit("old")

    def run_git(self, *args):
        config = ["-c", "user.name=T", "-c", "user.email=t@localhost", "-c", "commit.gpgSign=false", "-c", "core.hooksPath=/dev/null"]
        subprocess.run(["git", "-C", self.dir.name, *config, *args], check=True, capture_output=True)

    def commit(self, title, files):
        for path, text in files.items():
            path = os.path.join(self.dir.name, path)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "w") as f:
                f.write(text)
        self.run_git("add", "-A")
        self.run_git("commit", "-q", "-m", title)

    def map(self):
        data = {"subsystem": {"nest": {"c": ["nest/", "lib/"], "rust": []}}, "without": {"ownership": ["lib/slab.c"]}}
        return upstream.Map([], data, upstream.Ours(self.dir.name))

    def book(self):
        base = upstream.Base("old", self.base)
        return upstream.Ledger(base, [upstream.Base("master", self.base)], [])

    def test_work_list(self):
        self.commit("Nest: Fix a", {"nest/rt.c": 'int a(void)\n{\n  log("other text");\n}\nint b(void) { }\n', "NEWS": "1\n  o New b\n"})
        self.commit("Lib: Faster slabs", {"lib/slab.c": "int s(void) { return 2; }\n"})
        self.commit("Tests", {"nest/rt_test.c": "int t_a(void) { }\n", "doc/bird.sgml": '<label id="a">text\n'})
        w = upstream.WorkList(self.git, "old", "master")
        w.map = self.map()
        text = w.text()
        for line in ("Nest: Fix a", "changed `a`", "new `b`", "New b", "nest/rt_test.c: t_a", "doc/bird.sgml: a"):
            self.assertRegex(text, rf"- (\[ \] )?.*{re.escape(line)}")
        self.assertRegex(text, r"### nest\n\n- \[ \] \w+ Nest: Fix a")
        listed, _, ignored = text.partition("## Can be ignored")
        self.assertNotIn("Faster slabs", listed)
        self.assertIn("ownership", ignored)
        self.assertIn("Faster slabs", ignored)

    def test_parts_of_a_commit(self):
        """What can be ignored does not hide the rest."""
        self.commit("Netlink: Better", {"sysdep/bsd/a.h": "#define A 1\n", "sysdep/unix/z.h": "#define B 1\n", "nest/c.c": "#ifdef C\nint c(void) { }\n#endif\n"})
        self.commit("News", {"NEWS": "1\n2\n"})
        w = upstream.WorkList(self.git, "old", "master")
        data = {
            "subsystem": {"bsd": {"c": ["sysdep/bsd/"], "rust": []}, "sysdep": {"c": ["sysdep/", "nest/"], "rust": []}},
            "without": {"other system": ["sysdep/bsd/*"], "not needed": ["nest/c.c:c"]},
        }
        w.map = upstream.Map([], data, upstream.Ours(self.dir.name))
        listed, _, ignored = w.text().partition("## Can be ignored")
        self.assertRegex(listed, r"### sysdep\n\n- \[ \] \w+ Netlink: Better")
        self.assertIn("sysdep/bsd/a.h: ignorable, other system", listed)
        self.assertIn("nest/c.c: c (ignorable), line 1\n", listed)
        self.assertRegex(ignored, r"release notes: commit \w+ News")

    def test_middle_of_an_upgrade(self):
        """`check` accepts what is already right for a followed branch."""
        self.commit("Rename", {"nest/rt.c": "int rt_new_name(void) { }\n"})
        with tempfile.TemporaryDirectory() as ours:
            os.makedirs(os.path.join(ours, "crates/core/src"))
            with open(os.path.join(ours, "crates/core/src/t.rs"), "w") as f:
                f.write("/// `rt_new_name`, `rt_nowhere`\nfn x() {}\n")
            source = Source(self.git, "old")
            data = {"subsystem": {"nest": {"c": ["nest/", "lib/"], "rust": ["crates/core/"]}}}
            m = upstream.Map(source.first_items(), data, upstream.Ours(ours))
        missing = [i for i in m.items if i.name == "a"]
        stale = [s for s in m.stale(source) if ".rs" in s]
        self.assertEqual((len(missing), len(stale)), (1, 2))
        followed = upstream.Ledger(None, [upstream.Base("master", self.git.commit("master"))], [])
        with mock.patch.object(upstream.Ledger, "read", return_value=followed):
            missing, stale = upstream.without_later_changes(self.git, m, missing, stale)
        self.assertEqual(missing, [])
        self.assertRegex("\n".join(stale), r"^[^\n]*rt_nowhere[^\n]*$")

    def test_settled_commits(self):
        """Items changed only by commits which have a state are not listed again."""
        self.commit("One", {"nest/rt.c": "int a(void) { return 2; }\nint b(void) { return 1; }\n"})
        self.commit("Two", {"nest/rt.c": "int a(void) { return 2; }\nint b(void) { return 2; }\n"})
        one, two = (self.git.commit(r)[:9] for r in ("master~1", "master"))
        entry = lambda state, commit: upstream.LedgerEntry(state, commit, "2026-12-01", "x")  # noqa: E731
        book = upstream.Ledger(None, [], [entry("ported", one), entry("pending", two)])
        w = upstream.WorkList(self.git, "old", "master", book)
        w.map = self.map()
        listed, _, ignored = w.text().partition("## Can be ignored")
        self.assertRegex(listed, rf"new `b` .* \({one}, {two}\)")
        self.assertIn(f"- {one} One: ported", listed)
        self.assertIn(f"- [ ] {two} Two", listed)
        self.assertNotIn("changed `a`", listed)
        self.assertIn(f"ledger: a ({one})", ignored)

    def test_moved(self):
        """A function may go to several files, change on the way, or have a namesake."""
        b = lambda n: f"int b(void) {{ return {n}; }}\n"  # noqa: E731
        a = lambda n: f"int a(void) {{ return {n}; }}\n"  # noqa: E731
        self.commit("Split", {"nest/rt.c": b(1), "nest/x.c": a(1), "nest/y.c": a(1), "nest/z.c": "#ifdef Z\n" + a(3) + "#else\n" + a(4) + "#endif\n"})
        old = self.git.commit("master")
        self.commit("Change", {"nest/z.c": "#ifdef Z\n" + a(3) + "#else\n" + a(5) + "#endif\n", "nest/w.c": b(2), "nest/rt.c": ""})
        pairs, moved = upstream.compare(Source(self.git, "old"), Source(self.git, old))
        new = [y.file for x, y in pairs if x is None and y.name == "a"]
        self.assertEqual((len(moved), len(new)), (1, 3))
        pairs, moved = upstream.compare(Source(self.git, old), Source(self.git, "master"))
        self.assertEqual([(x.line, y.line, x.file, y.file) for x, y in pairs], [(4, 4, "nest/z.c", "nest/z.c"), (1, 1, "nest/rt.c", "nest/w.c")])
        self.assertEqual(moved, [])

    def test_judged_commit_of_another_branch(self):
        """It is remembered by `fixes`, but it has to exist."""
        self.run_git("checkout", "-q", "-b", "v3", "old")
        self.commit("Nest: Fix in v3", {"nest/rt.c": "int a(void) { }\n"})
        book = self.book()
        commit = self.git.commit("v3")[:9]
        book.entries.append(upstream.LedgerEntry("n/a", commit, "2026-12-01", "Nest: Fix in v3", "another core"))
        problems = lambda: [p for p in book.problems(self.git) if "Cargo.toml" not in p]  # noqa: E731
        self.assertEqual(problems(), [])
        book.entries[0].commit = "123456789"
        self.assertIn("no such commit", problems()[0])

    def test_ledger(self):
        # A backport, that is the same title in the base version
        self.run_git("checkout", "-q", "old")
        self.commit("Nest: Fix c", {"nest/c.c": "int c(void) { }\n"})
        self.base = self.git.commit("old")
        self.run_git("checkout", "-q", "master")
        self.commit("Nest: Fix c", {"nest/c.c": "int c(int x) { }\n"})
        self.commit("Lib: Slabs", {"lib/slab.c": "int s(void) { return 2; }\n"})
        self.commit("Nest: New", {"nest/rt.c": "int a(void) { }\n"})
        book = self.book()
        book.update(self.git, self.map(), [])
        self.assertEqual([e.state for e in book.entries], ["base", "n/a", "pending"])
        self.assertIn("differs", book.entries[0].note)
        self.assertEqual(book.entries[1].note, "ownership")
        self.assertEqual(str(upstream.Ledger.read(str(book))), str(book))
        problems = lambda: [p for p in book.problems(self.git) if "Cargo.toml" not in p]  # noqa: E731
        self.assertEqual(problems(), [])
        with self.assertRaisesRegex(SystemExit, "Nest: New"):
            book.finish(self.git, "master")
        book.entries[2].state = "n/a"
        self.assertIn("without a reason", problems()[0])
        lost = book.entries.pop()
        self.assertIn(f"not listed: {lost.commit}", problems()[0])
        book.entries.append(lost)
        lost.state = "ported"
        book.finish(self.git, "master")
        self.assertEqual((book.base.commit, book.entries), (self.git.commit("master"), []))

    def test_new_stable_branch(self):
        """The branch of the new version is followed instead of an older one."""
        self.run_git("checkout", "-q", "-b", "stable-v1.0", "old")
        self.commit("Only for 1.0", {"nest/a.c": "int a(void) { }\n"})
        self.run_git("checkout", "-q", "master")
        self.commit("New", {"nest/rt.c": "int a(void) { }\n"})
        self.run_git("update-ref", "refs/tags/v1.1.0", "master")
        self.run_git("branch", "stable-v1.1")
        book = self.book()
        book.update(self.git, self.map(), ["stable-v1.0", "v1.1.0"])
        for e in book.entries:
            e.state = "ported"
        book.finish(self.git, "v1.1.0")
        self.assertEqual([f.name for f in book.follow], ["master", "stable-v1.1"])
        self.assertEqual(book.entries, [])

    def test_partial_upgrade(self):
        """States of older entries are kept when more commits come."""
        self.commit("One", {"nest/rt.c": "int a(void) { }\n"})
        book = self.book()
        book.update(self.git, self.map(), [])
        book.entries[0].state, book.entries[0].note = "ported", "with a test"
        self.commit("Two", {"nest/rt.c": "int a(int x) { }\n"})
        book.update(self.git, self.map(), [])
        self.assertEqual([(e.subject, e.state) for e in book.entries], [("One", "ported"), ("Two", "pending")])
        self.assertEqual(book.entries[0].note, "with a test")

    def test_backport_follows(self):
        change = {"nest/rt.c": "int a(void) { return 2; }\n"}
        self.commit("Nest: Fix a", change)
        self.run_git("checkout", "-q", "-b", "stable", "old")
        self.commit("Nest: Fix a", {**change, "nest/other.c": "int o(void) { }\n"})
        book = self.book()
        book.update(self.git, self.map(), ["stable"])
        self.assertEqual([e.state for e in book.entries], ["pending", "pending"])
        book.entries[0].state, book.entries[0].note = "ported", "with a test"
        book.update(self.git, self.map(), [])
        self.assertEqual([(e.state, e.note) for e in book.entries], [("ported", "with a test")] * 2)


class Recording(unittest.TestCase):
    def test_changed_answers(self):
        """Our difference is kept only when the original answers as before."""

        class Node:
            lines, commands = "", []

            def cli(self, command):
                self.commands.append(command)
                if "log" in command:
                    self.lines += "2026-12-01 10:00:00.000 <INFO> side\n"
                return [(23, {"eval a": "1", "eval b": "new", "eval log": "2 "}[command])]

            def log(self):
                return self.lines

            def stop(self):
                pass

        old = "Head\n\n? a\n= 1\n+ = one\n? b\n= old\n+ = ours\n? log\n= 2\n# <INFO> side\n"
        with mock.patch.object(upstream, "read", lambda path: old), mock.patch.object(original, "start"):
            new = original.answers(Node())
        self.assertEqual(new, old.replace("= old\n+ = ours", "= new"))


class Verification(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.object(original, "Original", return_value=mock.Mock(bird="ref", libs=None)))
        self.enterContext(mock.patch.object(original.netlab, "same_binary", return_value=False))
        self.run_step = self.enterContext(mock.patch.object(original, "run", return_value=mock.Mock(returncode=0)))
        self.enterContext(mock.patch("builtins.print"))

    def verify(self, *args):
        with mock.patch.object(sys, "argv", ["original.py", "verify", "ref", *args]):
            return original.main()

    def test_interop_must_execute_the_selected_cases(self):
        for option in ("--help", "-h", "-hh", "-hj1", "-j 2 --help", "--list", "--single=x", "--new=other"):
            with self.subTest(option=option), self.assertRaisesRegex(SystemExit, "must execute"):
                self.verify("interop", "repaired", "--interop=" + option)
        self.run_step.assert_not_called()

    def test_verification_does_not_record_interop_results(self):
        with mock.patch.dict(os.environ, NETLAB_BLESS="1"):
            self.assertFalse(self.verify("interop", "--interop=--baseline"))
            self.assertFalse(self.verify("interop", "repaired", "--interop=-j 2"))
            self.assertEqual(os.environ["NETLAB_BLESS"], "1")
        calls = [c for c in self.run_step.call_args_list if c.args[0] == sys.executable]
        self.assertEqual(len(calls), 3)
        self.assertIn("--baseline", calls[0].args)
        self.assertIn("--check-repaired", calls[-1].args)
        for call in calls:
            self.assertNotIn("NETLAB_BLESS", call.kwargs["env"])

    def test_load_keeps_the_test_kernel_separate(self):
        diagnostics = ["ldp_labels.py", "rsvp_lsps.py", "sr_area.py"]
        scripts = {name[:-3]: name for name in ["indirect.py", *diagnostics]}
        self.enterContext(mock.patch.object(original, "load_scripts", return_value=scripts))
        self.enterContext(mock.patch.dict(os.environ, PERF_RECORD="0"))
        for failed in (None, "rsvp_lsps.py"):
            with self.subTest(failed=failed):
                self.run_step.reset_mock()
                self.run_step.side_effect = lambda *cmd, **kw: SimpleNamespace(returncode=int(cmd[2] == failed))
                self.assertEqual(self.verify("load"), bool(failed))
                calls = [c.args[2] for c in self.run_step.call_args_list if c.args[0] == sys.executable]
                self.assertCountEqual(calls, diagnostics)

    def test_load_selects_a_shared_result_directory(self):
        def run(*cmd, env=None, **kw):
            if cmd[0] == sys.executable:
                with open(env["BIRD_PERF_RESULTS"], "x") as out:
                    out.write("sample")
            return SimpleNamespace(returncode=0)

        def compare(script, output):
            self.assertEqual((script, output.read()), ("bgp_table", "sample"))
            return []

        self.run_step.side_effect = run
        self.enterContext(mock.patch.dict(os.environ, PERF_RECORD="0"))
        self.enterContext(mock.patch.object(original, "load_scripts", return_value={"bgp_table": "bgp_table.py"}))
        compared = self.enterContext(mock.patch.object(original, "worse_results", side_effect=compare))
        for root, shared in (("/run", "/tmp"), ("/run/user/1000", "/tmp"), ("/runtime", "/runtime")):
            with self.subTest(root=root), mock.patch.object(original, "tempfile") as temp:
                temp.gettempdir.return_value = root
                temp.TemporaryDirectory.side_effect = lambda **_: tempfile.TemporaryDirectory()
                compared.reset_mock()
                self.assertFalse(self.verify("load"))
                compared.assert_called_once()
                temp.TemporaryDirectory.assert_called_once_with(dir=shared)


class LoadTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(mock.patch.dict(os.environ, PATH=os.devnull))
        with mock.patch.object(sys, "path", [os.path.join(original.ROOT, "tests/perf"), *sys.path]):
            from phases import plan, run_series
        self.plan, self.run_series = plan, run_series

    def records(self, script="bgp_sessions", repeat=1, **loads):
        """Use the actual writer with fixed readings. No load or daemon is started."""
        loads = loads or {script: self.plan("sent", node="server", delivery=True)}
        sample = {"s": 4.96, "s of CPU": 1.996, "MB": 20, "MB at most": 25, "delivery s": 1}
        if script in original.MILLISECONDS:
            sample = {"time": 5000, "cpu": 2000, "MB": 10, "peak": 20, "delivery ms": 4000}
        args = SimpleNamespace(ref="old", new="new", repeat=repeat, routes=19, ipv6=False)
        path = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "raw")
        with mock.patch.object(sys, "argv", [script + ".py"]), mock.patch("sys.stdout"), \
                mock.patch.dict(os.environ, BIRD_PERF_RESULTS=path, PERF_RECORD="0"):
            self.run_series(args, loads, lambda name, _: [(node, phase, sample) for node, phase, _ in loads[name]])
        with open(path) as source:
            return [json.loads(line) for line in source]

    def compare(self, records, script="bgp_sessions"):
        return original.worse_results(script, map(json.dumps, records))

    def test_unrounded_results_by_round_and_window(self):
        plan, ref, new, ref2, new2 = self.records(repeat=2)
        new["rows"][0][2].update({"s": 5.54, "s of CPU": 2.204, "MB at most": 200})
        ref2["rows"][0][2]["s"] = 6.049
        new2["rows"][0][2].update({"s": 6.651, "delivery s": 3, "MB": 26})
        expected = [
            f"bgp_sessions, round {i}, server, sent, {unit}"
            for i, unit in [(1, "s"), (1, "s of CPU"), (1, "peak MB"), (2, "MB"), (2, "delivery s")]
        ]
        for runs in ([ref, new, ref2, new2], [new2, ref2, new, ref]):
            warnings = self.compare([plan, *runs])
            self.assertCountEqual([line.partition(":")[0] for line in warnings], expected)

    def test_strict_boundaries_and_units(self):
        records = self.records("igp_shapes", ospf_ids=self.plan("sent", delivery=True))
        values = records[-1]["rows"][0][2]
        values.update({"time": 5500, "cpu": 2200, "MB": 15, "peak": 25, "delivery ms": 4500})
        self.assertEqual(self.compare(records, "igp_shapes"), [])
        values.update({"time": 5500.1, "cpu": 2200.1, "peak": 25.1, "delivery ms": 4500.1})
        units = ("s", "s of CPU", "peak MB", "delivery s")
        expected = [f"igp_shapes, ospf_ids, round 1, dut, sent, {unit}" for unit in units]
        warnings = self.compare(records, "igp_shapes")
        self.assertCountEqual([line.partition(":")[0] for line in warnings], expected)

    def test_short_lived_client_may_escape_memory_sampling(self):
        records = self.records("show_routes", client=self.plan("sent", node="client"))
        values = records[-1]["rows"][0][2]
        del values["peak"], values["MB"]
        self.assertEqual(self.compare(records, "show_routes"), [])
        del values["cpu"]
        with self.assertRaisesRegex(ValueError, "missing or invalid measurement"):
            self.compare(records, "show_routes")

    def test_symmetric_omissions_and_substitutions(self):
        with mock.patch.dict(os.environ, BIRD_PERF_RESULTS=""), self.assertRaisesRegex(ValueError, "unmatched phases"):
            self.run_series(SimpleNamespace(ref="ref", new="new", repeat=1), {"load": self.plan("start", "sent")},
                            lambda *_: [("dut", "start", {})])
        plan, ref, new = self.records("igp_shapes", load=self.plan("start") + self.plan("sent", delivery=True))
        first, last = ref["rows"]
        del first[2]["delivery ms"]  # No delivery observation required here.
        self.assertEqual(self.compare([plan, ref, new], "igp_shapes"), [])
        for rows in ([first], [first, ["other", *last[1:]]], [first, ["dut", "changed", last[2]]], [first, first]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.compare([plan, dict(ref, rows=rows), dict(new, rows=rows)], "igp_shapes")
        del last[2]["delivery ms"]
        with self.assertRaisesRegex(ValueError, "delivery s"):
            self.compare([plan, ref, dict(new, rows=ref["rows"])], "igp_shapes")

    def test_only_declared_windows_count_per_load(self):
        records = self.records("monitoring", mrt=self.plan("sent"), bmp=self.plan("sent"))
        records[-1]["rows"][0][2].update({"MB at most": 200, "delivery s": 50})
        self.assertEqual(self.compare(records, "monitoring"), ["monitoring, bmp, round 1, dut, sent, peak MB: 200, the original 25"])

    def test_incomplete_or_mismatched_results(self):
        plan, ref, new = self.records()
        rows = new["rows"]
        for broken in (
            [], [plan], [plan, ref], [plan, ref, new, new], [dict(plan, loads=["bgp_sessions"]), ref, new],
            [dict(plan, loads={"bgp_sessions": plan["loads"]["bgp_sessions"] * 2}), ref, new],
            [plan, ref, dict(new, script="bgp_replay.py")], [plan, ref, dict(new, round=2)],
            [plan, ref, dict(new, options=dict(new["options"], ipv6=True))],
            [plan, ref, dict(new, options=dict(new["options"], routes=1))],
            [plan, ref, dict(new, rows=rows * 2)], [plan, ref, dict(new, rows=[])],
            [plan, ref, dict(new, rows=[*rows, ["other", *rows[0][1:]]])], [dict(plan, profiling=True), ref, new],
        ):
            with self.subTest(broken=broken), self.assertRaises(ValueError):
                self.compare(broken)
        for value in (-1, False, None, float("nan"), float("inf")):
            rows[0][2]["s"] = value
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.compare([plan, ref, new])
        with self.assertRaises(ValueError):
            original.worse_results("bgp_table", ["ref: 1 network", "  sent 5.0 s   cpu 0.20 s   30 MB"])

    def test_load_plan_requires_two_distinct_program_names(self):
        records = self.records()
        for ref, new in (("same", "same"), (1, 2), ("", "new"), ("old", None)):
            with self.subTest(ref=ref, new=new), self.assertRaisesRegex(ValueError, "load plan"):
                self.compare([dict(r, options=dict(r["options"], ref=ref, new=new)) for r in records])

    def test_all_scripts_are_classified(self):
        scripts = original.load_scripts()
        self.assertCountEqual(scripts, [*original.SECONDS, *original.MILLISECONDS, *original.DIAGNOSTICS, *original.TEST_KERNEL])
        for script in original.DIAGNOSTICS | original.TEST_KERNEL:
            with self.subTest(script=script), self.assertRaisesRegex(ValueError, "load plan"):
                self.compare(self.records(script, trial=self.plan("sent")), script)
        with mock.patch.object(original.glob, "glob", return_value=list(scripts.values())[1:]):
            with self.assertRaisesRegex(SystemExit, "missing or unclassified"):
                original.load_scripts()


CLONE = os.environ.get("BIRD_GIT") or os.path.join(upstream.TARGET, "upstream/bird.git")


@unittest.skipUnless(os.path.isdir(CLONE), "no clone of the original")
class RealVersions(unittest.TestCase):
    def test_work_list_is_complete(self):
        """Compared with what git itself says about two versions."""
        git, old, new = Git(CLONE), "v2.20.0", "v2.20.1"
        text = upstream.WorkList(git, old, new).text()
        for line in git("log", "--no-merges", "--format=%h %s", "--abbrev=9", f"{old}..{new}").splitlines():
            self.assertIn(line, text)
        for path in git("diff", "--name-only", old, new).split():
            self.assertIn(path, text)
        # Names of functions from headers of hunks, found by git in its own way
        for part in git("diff", "-U0", old, new, "--", "*.c").split("diff --git ")[1:]:
            path = re.match(r"a/(\S+)", part)[1]
            if TEST_FILE.search(path) or not is_code_file(path):
                continue
            for hunk in re.split(r"^@@ .*? @@ ?", part, flags=re.M)[1:]:
                # The header names the function before the first line.
                there = re.findall(r"^(?:[^\n]*?(\w+)\([^\n]*\n|[-+](\w+)\()", hunk, re.M)
                self.assertTrue(not there or any(re.search(rf"\b{a or b}\b", text) for a, b in there), hunk)


    def test_changes_are_noticed(self):
        """`check` finds everything which a new version might add."""
        source = Source(Git(CLONE), upstream.Ledger.read().base.commit)
        files = dict(source.files)
        added = [
            ("nest/rt-table.c", None, "\nstatic int\nrt_zork_table(rtable *t)\n{\n  return 1;\n}\n", "function rt_zork_table"),
            # Names and messages which are there already
            ("proto/bgp/packets.c", None, "\nstatic void\nbgp_encode(void)\n{\n  x();\n}\n", "function bgp_encode"),
            ("proto/ospf/zork.c", None, "void\nospf_new(void)\n{\n  x();\n}\n", "function ospf_new"),
            ("proto/bgp/bgp.c", None, '\nvoid\nbgp_zork(void)\n{\n  cf_error("Keepalive time should be at most 1/2 of hold time");\n}\n', "function bgp_zork"),
            ("proto/bgp/config.Y", "CF_KEYWORDS(", "ZORK, ", "keyword zork"),
            ("nest/config.Y", None, None, "command show zorks"),
            ("proto/bgp/config.Y", "bgp_channel_item:\n", "   IGNORE AIGP bool { BGP_CC->cost = $3; }\n | ", "option bgp_channel_item: ignore aigp"),
            ("proto/rip/config.Y", "rip_iface_item:\n", "   RXCOST expr { RIP_IFACE->metric = $2; }\n | ", "option rip_iface_item: rxcost"),
            ("proto/rip/config.Y", None, None, "rule rip_zork_start"),
            ("filter/f-inst.c", None, "\n  METHOD_R(T_PATH, reset, 0, T_INT, i, 1);\n", "method T_PATH.reset"),
            ("filter/f-inst.c", None, "\n  INST(FI_ZORK, 1, 1) {\n    ARG(1, T_INT);\n  }\n", "instruction FI_ZORK"),
            ("nest/config.Y", "CF_ENUM(T_ENUM_RTD, RTD_, ", "ZORK, ", "enum RTD_ZORK"),
            ("nest/config.Y", None, None, "attribute zork_attr"),
            ("nest/cmds.c", None, "\nvoid\ncmd_zork(void)\n{\n  cli_msg(-1077, \"x\");\n}\n", "reply 1077"),
        ]
        grammar = {
            "command show zorks": "CF_CLI(SHOW ZORKS,,, [[Show zorks]])\n{ zork(); } ;\n",
            "rule rip_zork_start": "rip_zork_start: { RIP_IFACE->metric = 5; } ;\n",
            "attribute zork_attr": "dynamic_attr: ZORK_ATTR { $$ = f_new_dynamic_attr(EAF_TYPE_INT, T_INT, 7); } ;\n",
        }
        for path, before, text, name in added:
            old = files.get(path, "")
            if name in grammar:
                before, text = "\nCF_CODE\n", "\n" + grammar[name]
                at = old.index(before)
            else:
                at = old.index(before) + len(before) if before else len(old)
            files[path] = old[:at] + text + old[at:]
        # A function is gone, but comments still mention it.
        for path in filter(is_code_file, files):
            files[path] = files[path].replace("bgp_rx_open", "bgp_rx_zork") + "/* no bgp_rx_open() */"
        changed = Source(None, "", files)
        m = upstream.Map(changed.first_items())
        missing = {f"{i.kind} {i.name}" for i in m.items if m.find(i).state == "missing"}
        self.assertEqual({name for *_, name in added} - missing, set())
        self.assertRegex("\n".join(m.stale(changed)), "`bgp_rx_open` is neither")


def build_directory():
    path = os.environ.get("BIRD_BUILD") or os.path.join(original.BUILDS, upstream.Ledger.read().base.name)
    return path if os.path.exists(os.path.join(path, "bird")) else None


@unittest.skipUnless(os.path.isdir(CLONE) and build_directory(), "no build of the original")
class Completeness(unittest.TestCase):
    """The reader finds everything which the compiler has found."""

    # Generated by m4, flex and bison, by headers used as macros, or from libc
    GENERATED = re.compile(
        r"f_new_(inst|method)_FI_\w+|f_dump_line_item_FI_\w+|yy\w*|cf_(parse|error|\w*buffer\w*|_\w+|lex\w*|get_\w+|set_\w+|free|alloc|realloc|restart)"
        r"|(cli_config|cli_listener|sl_head)_\w+|bird_x(m|re)alloc|protos_build_gen|_\w+|pthread_\w+|putchar|getchar|main"
    )

    @classmethod
    def setUpClass(cls):
        cls.build = build_directory()
        items = Source(Git(CLONE), upstream.Ledger.read().base.commit).items()
        cls.names = {kind: {k[2] for k in items if k[0] == kind} for kind in ("function", "keyword", "command", "enum")}

    def read(self, path):
        with open(os.path.join(self.build, path)) as f:
            return f.read()

    def test_functions(self):
        found = set()
        for program in ("bird", "birdc", "birdcl"):
            cmd = ["readelf", "--debug-dump=info", os.path.join(self.build, program)]
            info = subprocess.run(cmd, capture_output=True, text=True, errors="replace").stdout
            for entry in re.split(r"\n <\d+><", info):
                if "(DW_TAG_subprogram)" in entry.split("\n", 1)[0] and "DW_AT_declaration" not in entry:
                    if m := re.search(r"DW_AT_name\s*:\s*(?:\(.*?\):\s*)?(\S+)", entry):
                        found.add(m[1])
        self.assertGreater(len(found), 1000, "the program has no debugging information")
        lost = {n for n in found - self.names["function"] if not self.GENERATED.fullmatch(n)}
        self.assertEqual(lost, set())

    def test_keywords(self):
        found = set(re.findall(r'^\{ "(\w+)"', self.read("obj/conf/keywords.h"), re.M))
        self.assertGreater(len(found), 300)
        # Words of commands and constants are there too.
        words = {w for c in self.names["command"] for w in c.split()}
        self.assertEqual(found - self.names["keyword"] - self.names["enum"] - words, set())

    def test_commands(self):
        found = set(re.findall(r'^\{ "([^"]*)"', self.read("obj/conf/commands.h"), re.M))
        self.assertGreater(len(found), 50)
        self.assertEqual(found - self.names["command"], set())


if __name__ == "__main__":
    unittest.main()
