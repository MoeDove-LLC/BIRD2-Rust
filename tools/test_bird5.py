#!/usr/bin/env python3
"""Tests of tools/bird5.py."""

import os
import sys
import unittest

sys.path[:0] = [os.path.dirname(os.path.abspath(__file__))]
import bird5  # noqa: E402

ENTRY = {"area": "BGP", "title": "AS 0", "rfc": "RFC 7607 2", "before": "Accepted.", "now": "Withdrawn.", "files": ["Cargo.toml"], "tests": ["as_zero"]}
SOURCES = {"a.rs": "    fn as_zero() {\n", "b.txt": "== no table\n", "tests/interop/scenarios/rip.py": "def test_other(lab):\n"}


def problems(*entries, sources=SOURCES):
    return list(bird5.problems(entries, bird5.document(entries), sources))


class Changes(unittest.TestCase):
    def test_complete_entries(self):
        self.assertEqual(problems(ENTRY), [])
        self.assertEqual(problems({**ENTRY, "tests": ["no table", "other", "rip.other"]}), [])

    def test_mistakes(self):
        for change, message in (
            ({"tests": ["as_zer"]}, "no test as_zer"),
            ({"tests": ["rip.as_zero"]}, "no test rip.as_zero"),
            ({"tests": []}, "no test"),
            ({"files": ["missing.rs"]}, "no file missing.rs"),
            ({"optoin": "x"}, "unknown optoin"),
        ):
            self.assertEqual(problems({**ENTRY, **change}), [f"upstream/bird5.toml: AS 0: {message}"])
        without = {k: v for k, v in ENTRY.items() if k != "rfc"}
        self.assertEqual(list(bird5.problems([without], bird5.document([]), SOURCES)), ["upstream/bird5.toml: AS 0: no rfc"])
        self.assertEqual(len(problems(ENTRY, ENTRY)), 2)

    def test_old_document(self):
        self.assertIn("not up to date", list(bird5.problems([ENTRY], "", SOURCES))[0])

    def test_document(self):
        text = bird5.document([{**ENTRY, "option": "`x on`", "channel_example": "x on;\n"}])
        self.assertIn("## BGP\n", text)
        self.assertIn("  - Old behaviour: `x on`\n\n```bird channel\nx on;\n```\n", text)

    def test_table(self):
        entries = [ENTRY, {**ENTRY, "area": "OSPF: routes, areas", "title": "NSSA", "rfc": "", "option": "`summary no` of the `area`"}]
        old = f"before\n{bird5.BEGIN}old\n{bird5.END}after\n"
        text = bird5.with_table(old, entries)
        self.assertTrue(text.startswith("before\n") and text.endswith(f"\n{bird5.END}after\n"), text)
        self.assertNotIn("old", text)
        self.assertIn("2 changes, 1 of them with an option.", text)
        self.assertIn("| **[BGP](RFC.md#bgp)**, 1 | | |\n| AS 0 | 7607 2 |  |\n", text)
        self.assertIn("| **[OSPF: routes, areas](RFC.md#ospf-routes-areas)**, 1 | | |\n| NSSA |  | `summary no` |\n", text)
        self.assertEqual(bird5.with_table(text, entries), text)


if __name__ == "__main__":
    unittest.main()
