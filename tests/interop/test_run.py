"""Execution contracts that can be checked without namespaces or a kernel."""

from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))


class Selection(unittest.TestCase):
    def invoke(self, *args, runner=HERE / "run.py"):
        return subprocess.run([sys.executable, runner, *args], capture_output=True, text=True, timeout=15)

    def test_each_selector_must_match_a_runnable_case(self):
        for args in [
            ("random_config", "typo"), ("",), ("--pair", "new-new", "random_config"),
            ("--baseline", "random_filters"), ("-j", "0"), ("--places", "0"),
        ]:
            with self.subTest(args=args):
                self.assertEqual(self.invoke("--list", *args).returncode, 2)

    def test_single_sided_scenarios_do_not_invent_a_second_peer(self):
        result = self.invoke("--list", "commands.down", "ldp.last_words")
        self.assertCountEqual(result.stdout.splitlines(), ["commands.down new", "commands.down ref", "ldp.last_words new"])

    def test_differential_case_runs_once_with_distinct_sides(self):
        result = self.invoke("--list", "--pair", "ref-new", "random_config.damaged")
        self.assertEqual(result.stdout.splitlines(), ["random_config.damaged ref-new"])
        for case in ("random_config.damaged", "commands.down"):
            with self.subTest(case=case):
                same = self.invoke("--new", sys.executable, "--ref", sys.executable, case)
                self.assertEqual(same.returncode, 2)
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
        self.assertEqual(result.returncode, 2)
        self.assertIn("typo", result.stderr)


class OspfComparison(unittest.TestCase):
    def test_a_virtual_link_cannot_hide_a_wrong_or_missing_gateway(self):
        from scenarios import ospf_database, ospf_random

        route = "10.0.0.0/24 unicast [o2] * IA (150/10) [10.255.0.2]\n"
        a, b = "\tvia 10.1.1.2 on l1", "\tvia 10.1.2.3 on l2"
        for suite, key, state in [
            (ospf_random, (2, "o2", "show route protocol {} all"), (1, "o2", "show ospf state {}")),
            (ospf_database, "show route all", "show ospf state"),
        ]:
            original = {key: route + a + "\n" + b, state: ""}
            reordered = {key: route + b + " weight 1\n" + a, state: ""}
            self.assertFalse(suite.differences(original, reordered))
            for hops in ("", a + "\n" + b.replace("2.3", "2.9")):
                other = {key: route + hops, state: "\t\tvlink 10.255.0.4 metric 10"}
                self.assertTrue(any("show route" in d for d in suite.differences(original, other)))


if __name__ == "__main__":
    unittest.main()
