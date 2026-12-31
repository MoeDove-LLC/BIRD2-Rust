"""Execution contracts that can be checked without namespaces or a kernel."""

from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent


class Selection(unittest.TestCase):
    def invoke(self, *args, runner=HERE / "run.py"):
        return subprocess.run([sys.executable, runner, *args], capture_output=True, text=True, timeout=15)

    def test_each_selector_must_match_a_runnable_case(self):
        for args in [
            ("random_config", "typo"), ("",), ("--pair", "new-new", "random_config"),
            ("--baseline", "random_filters"), ("-j", "0"), ("--places", "0"),
        ]:
            with self.subTest(args=args):
                self.assertNotEqual(self.invoke("--list", *args).returncode, 0)

    def test_differential_case_runs_once_with_distinct_sides(self):
        result = self.invoke("--list", "--pair", "ref-new", "random_config.damaged")
        self.assertEqual(result.stdout.splitlines(), ["random_config.damaged ref-new"])
        same = self.invoke("--new", sys.executable, "--ref", sys.executable, "random_config.damaged")
        self.assertNotEqual(same.returncode, 0)
        self.assertIn("distinct", same.stderr)

    def test_both_sides_of_each_repair_are_required(self):
        result = self.invoke("--list", "--check-repaired")
        self.assertEqual(result.returncode, 0, result.stderr)
        entries = [line.split() for line in result.stdout.splitlines()]
        self.assertTrue(entries)
        for name, _ in entries:
            self.assertCountEqual([side for case, side in entries if case == name], ["new", "ref"])

    def test_mpls_checks_selectors_before_launch(self):
        result = self.invoke("ldp.vpn", "typo", runner=HERE.parent / "mpls/run.py")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("typo", result.stderr)


if __name__ == "__main__":
    unittest.main()
