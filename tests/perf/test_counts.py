"""Observations used as evidence by the load tests."""

import io
import struct
import subprocess
import unittest
from unittest.mock import Mock, patch

from benchmark import Lab, MeasuredNode, counts
from bgp_table import check_channels, import_updates
from netlab import Failure, Node
from phases import read_counters


class Observations(unittest.TestCase):
    def test_receiver_died_before_cleanup(self):
        with patch("tempfile.mkdtemp"):
            lab = Lab({})
        with subprocess.Popen(["false"]) as receiver:
            lab.procs.append(receiver)
            receiver.wait(timeout=5)
            with self.assertRaises(RuntimeError):
                lab.close()

    def test_profiler_exited_before_client_measurement_ended(self):
        with patch("tempfile.mkdtemp"), patch.dict("os.environ", PERF_RECORD="1 false", PERF_WAIT="0"):
            lab = Lab({})
            lab.profile(1, 1)
            lab.profiler.wait(timeout=5)
            with self.assertRaisesRegex(Failure, "profiler exited early"):
                lab.close()

    def test_unscheduled_counter_invalidates_both_metrics(self):
        sample = lambda ticks: struct.pack("=QQQ", 0, 5, ticks)
        with patch("os.read", side_effect=map(sample, (5, 5, 5, 0))):
            self.assertEqual(read_counters([[1], [2]]), [0, 0])
            self.assertEqual(read_counters([[1], [2]]), [])


class RouteCount(unittest.TestCase):
    def test_each_table_needs_an_explicit_count(self):
        zero = "1007-0 of 0 routes for 0 networks in table master4\n"
        other = "1007-1 of 2 routes for 1 networks in table t2\n"
        end = "0000 \n"
        total = "0014 Total: 1 of 2 routes for 1 networks in 2 tables\n"

        def read(reply, tables=("master4",)):
            return counts(Node._reply(io.StringIO(reply)), tables, filtered=len(tables) > 1)

        self.assertEqual(read(zero + end), {"master4": 0})
        both = ("master4", "t2")
        self.assertEqual(read(other + zero + total, both), {"master4": 0, "t2": 1})
        for reply in (
            "", zero, end, zero + end[:-1], zero + "8001 Not found\n", zero + zero + end,
            "9001 syntax error\n", zero.replace("master4", "master6") + end,
            zero.replace("0 of 0", "0 of 1") + end, zero.replace("1007", "1006") + end,
            zero.replace("0 networks", "1 networks") + end, zero + total,
            zero.replace("0 of 0", "1 of 1") + end,
        ):
            with self.subTest(reply=reply), self.assertRaises((ValueError, Failure)):
                read(reply)
        for reply in (other + total, other + zero + end, other + zero + total.replace("1 of", "0 of")):
            with self.subTest(reply=reply), self.assertRaises(ValueError):
                read(reply, both)

    def test_bulk_replies_are_checked_per_command(self):
        node = MeasuredNode.__new__(MeasuredNode)
        node.name, node.proc = "dut", Mock()
        node.proc.poll.return_value = None
        for cmd, reply in [
            ("show protocols", "8001-error\n0000 \n"),
            ("show route", "0003 Reconfigured\n"),
            ("configure", "0020 Configuration OK\n"),
            ("configure check", "0003 Reconfigured\n"),
        ]:
            with self.subTest(cmd=cmd), self.assertRaises(ValueError):
                node.read(cmd, io.StringIO(reply), discard=True)
        node.proc.poll.return_value = 1
        with self.assertRaises(RuntimeError):
            node.read("show route", io.StringIO("0000 \n"))

    def test_counter_presence_depends_on_session(self):
        up = (1002, "n1 BGP master4 up 18:00 Established")
        down = (1002, "n2 BGP --- start 18:00 Active")
        zero = (1006, "    Routes:  0 imported, 0 exported, 0 preferred")
        expected = {"n1": (0, 0), "n2": None}
        check_channels([up, zero, down, (0, "")], expected)
        for rows in [[up, down], [up, zero], [up, zero, zero, down], [up, zero, down, zero],
                     [up, zero, down, down], [up, zero, down, (8001, "error")]]:
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                check_channels([*rows, (0, "")], expected)

    def test_reload_includes_unchanged_inputs(self):
        node = Mock()
        peer = (1002, "s1 BGP master4 up 18:00 Established")
        row = (1006, "    Import updates: 42 0 0 20 22")
        node.cli.return_value = [peer, row, (0, "")]
        self.assertEqual(import_updates(node, "s1"), 42)
        for rows in [[], [row, row], [(1006, "    Import updates: 42 0 0 20 21")]]:
            node.cli.return_value = [peer, *rows, (0, "")]
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                import_updates(node, "s1")


if __name__ == "__main__":
    unittest.main()
