"""Execution contracts that can be checked without namespaces or a kernel."""

from pathlib import Path
import signal
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import netlab  # noqa: E402
import run  # noqa: E402


class Processes(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(netlab, "enter_namespace"))
        self.enterContext(patch.object(netlab, "sh"))
        self.enterContext(patch("tempfile.mkdtemp", return_value="/unused"))
        self.enterContext(patch("os.makedirs"))
        self.popen = self.enterContext(patch.object(subprocess, "Popen"))
        self.enterContext(patch("builtins.print"))

    def test_all_background_processes_must_survive_until_cleanup(self):
        def scenario(lab, impl):
            n = lab.node("dut")
            n.impl, n.proc = impl, n.popen("bird")
            lab.started.add(impl)
            n.popen("peer")
            if skip:
                raise unittest.SkipTest("optional tool missing")

        args = SimpleNamespace(new="new", ref="ref", ref_libs=None, keep=None)
        for daemon, helper, skip, expected in (
            (None, None, False, 0), (-15, None, False, 1),
            (None, 0, False, 1), (None, 1, False, 1), (None, -15, False, 1),
            (None, None, True, run.SKIPPED), (None, 1, True, 1),
        ):
            with self.subTest(daemon=daemon, helper=helper, skip=skip):
                children = [Mock(pid=i, returncode=rc, poll=Mock(return_value=rc))
                            for i, rc in enumerate((daemon, helper), 1)]
                self.popen.side_effect = children
                self.assertEqual(run.run_one("case", scenario, ("new",), args), expected)
                for child in children:
                    child.wait.assert_called_once_with(5)

    def test_short_lived_commands_are_left_to_the_caller(self):
        lab = netlab.Lab({})
        command = lab.node("probe").popen_once("test", "-e", "path")
        self.assertIs(command, self.popen.return_value)
        command.wait.assert_not_called()
        self.assertFalse(lab.procs)

    def test_only_expected_stops_are_removed(self):
        for before, after, allowed in (
            (None, 0, True), (None, -signal.SIGTERM, True),
            (None, 1, False), (None, -signal.SIGKILL, False), (-15, -15, False),
        ):
            with self.subTest(before=before, after=after):
                lab = netlab.Lab({})
                self.popen.return_value = Mock(pid=1, returncode=before)
                proc = lab.node("peer").popen("server")
                proc.poll.return_value, proc.wait.return_value = before, after
                if allowed:
                    lab.stop_helper(proc)
                    self.assertFalse(lab.procs)
                    proc.terminate.assert_called_once()
                    proc.wait.assert_called_once_with(5)
                else:
                    with self.assertRaises(netlab.Failure):
                        lab.stop_helper(proc)
                    self.assertIn(proc, lab.procs)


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
