"""Observations used as evidence by the load tests."""

import io
import struct
import subprocess
import unittest
from ipaddress import ip_network
from unittest.mock import MagicMock, Mock, patch

from benchmark import Lab, MeasuredNode, counts, drain
from bgp_table import check_channels, import_updates
from filters import expected_counts, run as run_filters
from netlab import Failure, Node
from phases import Meter, read_counters
from show_routes import commands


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
    def setUp(self):
        self.node = MeasuredNode.__new__(MeasuredNode)
        self.node.name, self.node.proc = "dut", Mock()
        self.node.proc.poll.return_value = None
        self.meter = Meter.__new__(Meter)
        self.meter.node = self.node
        self.meter.restart, self.meter.wait_idle, self.meter.report = Mock(), Mock(), Mock()

    def replies(self, *bodies, end="0000 \n"):
        replies = iter(bodies)
        self.node.commands = lambda cmds, read: [read(cmd, io.StringIO(next(replies) + end)) for cmd in cmds]

    def batch(self, cmd, good, invalid, *, end="0000 \n", **expected):
        def run(second):
            self.replies(good, second, end=end)
            self.meter.commands(cmd, cmd, cmd, **expected)

        run(good)
        self.meter.report.reset_mock()
        for bad in invalid:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                run(bad)
            self.meter.report.assert_not_called()

    @patch("show_routes.start")
    def test_each_listing_needs_its_own_keys(self, start):
        nets = ["32.0.0.0/20", "32.0.0.0/24"]
        heading = "1007-Table master4:\n"
        a, b = (f" {net} blackhole [s] * (200)\n" for net in nets)
        good = heading + a + b
        start.return_value = nets, set(), self.meter
        self.replies(good, heading + b + "1008-\tType: static univ\n")
        with self.assertRaises(ValueError):
            commands(Mock(), self.node, "ref")
        self.meter.report.assert_called_once_with("show route")
        self.batch("show route", good, [
            "", heading, heading + a, good.replace("master4", "other"), heading + a * 2,
            good.replace(nets[0], "192.0.2.0/24"), good + b, good + "8003-error\n",
            good + " \tvia 10.0.0.2 on eth0\n", good.replace(" * (200)", "", 1)
        ], networks=set(nets))
        self.batch("show route where false", "", [good], networks=set())
        self.replies(heading + a, heading + b)
        drain(self.node, "show route for a", "show route for b", lookups=nets)
        self.replies(heading + a, heading + a)
        drain(self.node, "show route for a", "show route for a", lookups=[nets[0]] * 2)
        self.replies(heading + a, heading + a)
        with self.assertRaises(ValueError):
            drain(self.node, "show route for a", "show route for b", lookups=nets)

    def test_listing_index_and_count_checks_are_outside_the_window(self):
        def keys():
            self.meter.restart.assert_not_called()
            yield "10.0.0.0/24"

        row = "1007-Table t1:\n 10.0.0.0/24 blackhole [s] * (200)\n"
        commands = ("show route table t1", "show route table t2")
        self.replies(row, row.replace("t1", "t2"))
        self.meter.commands("list", *commands, networks=keys())
        self.replies(row, row)
        with self.assertRaises(ValueError):
            self.meter.commands("list", *commands, networks=["10.0.0.0/24"])
        self.meter.restart.reset_mock()
        lookups = MagicMock()
        lookups.__len__.return_value = 1
        lookups.__iter__.side_effect = keys
        self.replies(row.replace("t1", "master4"))
        self.meter.commands("lookup", "show route for 10.0.0.0", lookups=lookups)
        self.meter.wait_idle.reset_mock()
        self.meter.report.reset_mock()
        self.replies("1007-0 of 0 routes for 0 networks in table master4\n",
                     "1007-1 of 1 routes for 1 networks in table master4\n")
        with self.assertRaises(ValueError):
            self.meter.commands("count", "show route count", "show route count", tables={"master4": (1, 1, 1)})
        self.meter.wait_idle.assert_called_once()
        self.meter.report.assert_not_called()

    def test_single_route_needs_its_own_next_hops_and_type(self):
        route = "1007-Table master4:\n 10.0.0.0/24 unicast [s 12:00:00] * (200)\n"
        hops = " \tvia 10.0.0.2 on eth0 weight 1\n \tvia 10.0.0.3 on eth0 weight 1\n"
        attrs = "1008-\tType: static univ\n1012-\tBGP.med: 100\n \tBGP.community: (1,2)\n \t\t(3,4)\n"
        good = route + hops + attrs
        self.batch("show route all", good, [
            "1007-Table master4:\n" + hops, attrs, route, route + hops, route + attrs, good + hops, good + attrs,
            good.replace(" on eth0", "", 1), good.replace("10.0.0.3", "10.0.0.2"),
        ], networks="10.0.0.0/24", hops=2)

    def test_explicit_tables_and_roa_keys(self):
        keys = {"master4": set(), "t1": "10.0.0.0/24", "t2": "10.0.0.0/24"}
        route = " 10.0.0.0/24 unicast [s] * (200)\n \tvia 10.0.0.2 on eth0\n"
        good = "1007-Table t2:\n" + route + " \n Table master4:\n \n Table t1:\n" + route
        self.batch("show route table all", good, [
            good.replace(" Table master4:\n \n", ""), good.replace("t2", "t1"),
            good.replace(route, "", 1), good.replace(route, route * 2, 1), good + " \n",
        ], networks=keys, hops=1)
        roas = {"2001:db8::/32-48 AS65000", "2001:db8::/32-48 AS65001"}
        data = "1007-Table r6:\n" + "".join(f" {key}  [records] * (200)\n" for key in roas)
        self.batch("show route table r6", data, [data.replace("-48", "-64")], networks={"r6": roas})

    def test_filter_results_from_inputs(self):
        nets = ["192.0.2.0/24", "1.2.0.0/16", "1.2.3.0/24", "100.65.0.0/16", "22.0.4.0/24", "23.0.0.0/24"]
        prepends = [[70001], [300046], [200000, 100000], [70002, 123456, 70001], [100050, 100001], [150001]]
        pairs = [set()] * 4 + [{(1, 77), (12345, 87)}, {(900, 42), (400, 11)}]
        result, observe = expected_counts({nets[1]}, {ip_network(nets[1])}, {123456}, {100050})
        for net, path, communities in zip(nets, prepends, pairs, strict=True):
            observe(net, path, communities)
        self.assertEqual(result, {"true": 6, "prefix sets": 4, "AS sets": 2, "path masks": 3, "communities": 1,
                                  "modification": 1, "functions, loops": 1, "case": 2, "filter of a pipe": 2})

    @patch("filters.Lab.for_run")
    @patch("filters.Meter")
    @patch("builtins.print")
    def test_filter_rounds(self, _, meter, for_run):
        node = for_run.return_value.__enter__.return_value.node.return_value
        meter.return_value.report.side_effect = lambda name, verify=None: verify() if verify else None

        def run(name, rows, expected, impl="ref"):
            results = iter(rows)

            def reply(cmd):
                if cmd.startswith("show route count"):
                    shown, total, nets = next(results)
                    return [(1007, f"{shown} of {total} routes for {nets} networks in table {cmd.split()[4]}"), (0, "")]

            node.cli.side_effect = reply
            args = Mock(names=[name], routes=100, rounds=2)
            run_filters(args, impl, "", {} if name == "filter of a pipe" else {name: name}, expected, workload="test")

        zero, one = (0, 100, 100), (1, 100, 100)
        pipe = "filter of a pipe"
        for name, row in [("true", zero), ("false", one), ("other", (0, 0, 0)), ("other", (0, 100, 99)),
                          (pipe, (99, 99, 99)), (pipe, (51, 51, 50))]:
            with self.subTest(name=name, row=row), self.assertRaises((ValueError, Failure)):
                run(name, [row] * 2, {"true": 100, "false": 0, "other": None, pipe: 51})

        with self.assertRaises(Failure):
            run("other", [zero, one], {"other": None})
        expected = {"other": None}
        run("other", [zero, zero], expected)
        with self.assertRaises(Failure):
            run("other", [one, one], expected, "new")
        run("other", [one, one], {"other": None})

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
        good = other + zero + total
        self.batch("show route export p count", good, [
            good.replace("1 of", "0 of"), good.replace("of 2", "of 3"), good.replace("for 1", "for 2"),
        ], end="", tables={"master4": (0, 0, 0), "t2": (1, 2, 1)})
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
        self.replies("0011-changes: enabled\n", "0008-changes: already disabled\n")
        with self.assertRaises(ValueError):
            self.meter.commands("changes", "enable changes", "disable changes")
        self.meter.report.assert_not_called()
        self.replies("0011-changes: enabled\n", "0009-changes: disabled\n",
                     "0012-a: restarted\n0012-b: restarted\n", "0009-b1: disabled\n")
        drain(self.node, "enable changes", "disable changes", "restart all", 'disable "b*"')
        node = self.node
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
