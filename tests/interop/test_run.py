"""Execution contracts that can be checked without namespaces or a kernel."""

from io import StringIO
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
from scenarios import _damping, damping_local  # noqa: E402


class DampingReplies(unittest.TestCase):
    header = "2029-Network Source Protocol Penalty Flaps Reuse State\n"
    row = "1029-10.77.0.0/16  0  p1.pri  2000  2  1415  suppressed\n"
    end = "0000 \n"

    @staticmethod
    def node(text):
        def reply(_):
            return netlab.Node._reply(StringIO(text))

        return SimpleNamespace(cli=reply, reconfigure=reply)

    def test_only_complete_listings_can_be_empty(self):
        first = self.header + self.row
        for read in (damping_local.history, _damping.histories):
            self.assertEqual(read(self.node(self.header + self.end)), {})
            for text in (
                "8003 No channels with damping match\n", self.end, self.row + self.end, "2029-bad header\n" + self.end,
                self.header + "1029-short row\n" + self.end,
                first + "8000-error\n" + self.end, first + "8004 interrupted\n", first, first + self.row + self.end,
            ):
                with self.subTest(read=read, text=text), self.assertRaises(netlab.Failure):
                    read(self.node(text))

    def test_no_history_is_overwritten(self):
        first = self.header + self.row
        local = damping_local.history(self.node(first + self.end))
        self.assertEqual(local, {"10.77.0.0/16": (2000, 2, "1415", "suppressed")})
        paths = self.node(first + " 10.77.0.0/16 1 p1.pri 200 1 --- history, withdrawn\n" + self.end)
        self.assertEqual(_damping.histories(paths), {
            ("10.77.0.0/16", 0): (2000, 2, "suppressed"),
            ("10.77.0.0/16", 1): (200, 1, "history, withdrawn"),
        })
        with self.assertRaises(netlab.Failure):
            damping_local.history(paths)
        channels = self.node(first + self.row.replace("p1.pri", "p1.sec") + self.end)
        self.assertEqual([row[2] for row in _damping.damping_rows(channels)], ["p1.pri", "p1.sec"])
        self.assertEqual(len(_damping.damping_rows(self.node(first + self.row + self.end))), 2)
        for read in (damping_local.history, _damping.histories):
            with self.assertRaises(netlab.Failure):
                read(channels)
        with self.assertRaises(netlab.Failure):
            _damping.histories(paths, channel="b1.ipv4")

    def test_absence_requires_details_for_the_selected_protocol(self):
        prefix = "2002-Name Proto Table State Since Info\n1002-p1 Pipe --- up 12:00:00\n"
        channel = "1006-  Channel main\n"
        self.assertIn("Channel main", damping_local.channel_info(self.node(prefix + channel + self.end), "p1"))
        for text in ("8003 no match\n", prefix + self.end, prefix.replace("p1", "p2") + channel + self.end,
                     prefix + channel + "8000-error\n" + self.end):
            with self.subTest(text=text), self.assertRaises(netlab.Failure):
                damping_local.channel_info(self.node(text), "p1")

    def test_refresh_checks_each_route_against_its_own_penalty(self):
        a, b = "10.2.0.0/16", "10.12.0.0/16"
        limits = {a: 900, b: 880}
        rows = {(a, 0): (890, 1, "history"), (b, 0): (880, 1, "history")}
        self.assertEqual(_damping.check_penalties(rows, limits, {a, b}), {a: 890, b: 880})
        for sample, routes in (
            ({**rows, (b, 0): (881, 1, "history")}, {a, b}),
            ({**rows, (b, 0): (0, 1, "history")}, {a, b}),
            ({(a, 0): rows[a, 0]}, {a, b}),
            (rows, {a}),
        ):
            with self.subTest(sample=sample, routes=routes), self.assertRaises(netlab.Failure):
                _damping.check_penalties(sample, limits, routes)

    def test_reload_requires_the_exact_imported_prefix(self):
        net = _damping.NET
        _damping.check_suppressed(set(), {net}, {net})
        for active, damped in (({net}, {net}), (set(), set())):
            with self.assertRaises(netlab.Failure):
                _damping.check_suppressed(active, damped)
        with self.assertRaisesRegex(netlab.Failure, "import table"):
            _damping.check_suppressed(set(), {net}, {"1" + net})

    def test_protocol_commands_require_the_named_protocol(self):
        for action, code in (("disable", 9), ("enable", 11), ("restart", 12), ("reload", 15),
                             ("reload in", 15), ("reload out", 15)):
            ack = f"{code:04}-b1: accepted\n"
            netlab.Node.protocol_command(self.node(ack + self.end), f"{action} b1")
        ack = "0015-b1: reloading\n"
        for text in (
            self.end, "0008-b1: is not UP\n" + self.end, "0015-b2: reloading\n" + self.end,
            "0015-reloading\n" + self.end, "0015-b1:  \n" + self.end,
            ack + "8006-error\n" + self.end, ack + ack + self.end, ack + "0000 unexpected\n",
        ):
            with self.subTest(text=text), self.assertRaises(netlab.Failure):
                netlab.Node.protocol_command(self.node(text), "reload in b1")

    def test_clear_and_reconfigure_require_their_own_acknowledgements(self):
        _damping.clear_suppressed(self.node("0030 1 histories cleared, 1 routes released\n"))
        _damping.clear_suppressed(self.node("0030 2 histories cleared, 2 routes released\n"), count=2)
        for text in (self.end, "8003 no match\n", "0030 0 histories cleared, 0 routes released\n",
                     "0030 1 histories cleared, 0 routes released\n"):
            with self.assertRaises(netlab.Failure):
                _damping.clear_suppressed(self.node(text))
        for end in ("0003 done\n", "0004 in progress\n"):
            _damping.reconfigure(self.node("0002-reading\n" + end), "")
        for end in ("8002 rejected\n", "8000-error\n0003 done\n", "0005 queued\n"):
            with self.assertRaises(netlab.Failure):
                _damping.reconfigure(self.node("0002-reading\n" + end), "")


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
                    child.wait.assert_called()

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
                    proc.wait.assert_called()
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
