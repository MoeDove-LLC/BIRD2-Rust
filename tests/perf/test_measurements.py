"""Phase samples using fixed counters, clocks and process observations."""

import os
import unittest
from itertools import count
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import Mock, patch

from filters import run as run_filters
from meter import Meter as LoadMeter
from netlab import Failure
from phases import Meter, counter_delta, measure_program, plan, run_series
from show_routes import client


class Measurements(unittest.TestCase):
    def test_scale_each_thread_inside_the_window(self):
        start = [[(10, 100, 50), (3, 10, 10)], [(7, 100, 50)]]
        end = [[(11, 200, 150), (5, 20, 15)], [(7, 200, 100)]]
        self.assertEqual(counter_delta(start, end), [1 + 2 * 2, 0])
        end[1][0] = (7, 200, 50)  # Positive cumulative running time, zero delta.
        self.assertEqual(counter_delta(start, end), [])

    def mock_startup(self):
        self.enterContext(patch("builtins.print"))
        self.clock = self.enterContext(patch("time.monotonic", return_value=0))
        self.cpu = self.enterContext(patch("phases.process_cpu", return_value=2))
        self.enterContext(patch("phases.counters", return_value=[[1], [2]]))
        samples = ([[(i * 1_000_000, i, i)]] * 2 for i in count(3))
        self.enterContext(patch("phases.counter_snapshot", side_effect=samples))
        reset = self.enterContext(patch("phases.Process.reset_memory_peak"))
        self.enterContext(patch("phases.memory_sample", side_effect=lambda _: (20, 20 if reset.called else 90)))

    def test_exec_resets_the_peak_and_starts_hardware_counters_at_zero(self):
        self.mock_startup()
        node = Mock()
        node.lab.profile.return_value = False
        m = Meter(node, on_exec=True)
        self.clock.return_value, self.cpu.return_value = 4, 5
        m.report("start")
        self.assertEqual(m.results[0][1], {
            "time": 4000, "cpu": 3000, "Minstr": 3, "Mcycles": 3, "MB": 20, "peak": 20,
        })

    @patch("filters.Lab.for_run")
    def test_filter_configuration_keeps_the_startup_peak(self, for_run):
        self.mock_startup()
        node = for_run.return_value.__enter__.return_value.node.return_value
        node.impl = "new"
        node.start.side_effect = lambda *_: setattr(self.clock, "return_value", 3)
        node.cli.return_value = [(1007, "1 of 1 routes for 1 networks in table t1"), (0, "")]
        results = self.enterContext(patch("bgp_table.Meter.results", {}))
        args = Mock(routes=1, rounds=1, names=[])
        run_filters(args, "new", "", {"true": "true"}, {"true": 1}, workload="filters")
        first, second = results["new"]
        self.assertEqual(first[2], {"s": 3, "s of CPU": 2, "MB": 20, "MB at most": 90})
        self.assertEqual(second[2]["MB at most"], 20)
        self.assertEqual((second[2]["Minstructions"], second[2]["Mcycles"]), (1, 1))

    @patch("builtins.print")
    @patch("time.monotonic", return_value=15)
    @patch("phases.memory_sample", side_effect=[(16, 16), (8, 9)])
    def test_delivery_and_settlement(self, *_):
        m = LoadMeter.__new__(LoadMeter)
        m.t, m.cpu, m.phase, m.events, m.impl = 10, 1, 1, [], "ref"
        m.pid, m.node, m.results = 1, Mock(), {}
        m.cpu_time, m.read = Mock(return_value=3), Mock(return_value=[])
        m.lab, m.restart = Mock(phase_deadline=20), Mock()
        values = m.report("load", until=11.2345, busy=14)
        self.assertEqual((values["s"], values["busy until s"]), (5, 4))
        self.assertAlmostEqual(values["delivery s"], 1.2345)
        self.assertEqual((values["MB"], values["MB at most"]), (16, 16))
        quiet = m.report("quiet")
        self.assertNotIn("delivery s", quiet)
        self.assertEqual((quiet["MB"], quiet["MB at most"]), (8, 9))

    @patch("phases.show")
    def test_profiler_shutdown_is_outside_the_window(self, *_):
        m = Mock(t=10, cpu=1, counts=[], end=None, results=[])
        m.read.return_value = []
        m.memory.return_value = (7, 9)
        with patch("time.monotonic", return_value=15) as clock:
            m.cpu_time.side_effect = lambda: clock() - 10
            m.node.lab.stop_profiler.side_effect = lambda: setattr(clock, "return_value", 17)
            Meter.report(m, "load", delivered=12)
        self.assertEqual(m.results[0][1], {"time": 5000, "cpu": 4000, "delivery ms": 2000, "MB": 7, "peak": 9})

    @patch("show_routes.start")
    @patch("show_routes.measure_program")
    def test_paired_clients_need_distinct_programs(self, measure, start):
        node = Mock()
        with TemporaryDirectory() as tmp, patch.dict(os.environ, PATH=tmp):
            here, other = Path(tmp), Path(tmp) / "other"
            other.mkdir()
            for root in (here, other):
                for name in ("bird", "birdcl"):
                    (root / name).write_bytes(name.encode())
                    (root / name).chmod(0o700)
                node.lab.binaries = {"ref": "bird", "new": root / "bird"}
                with self.assertRaisesRegex(ValueError, "distinct birdcl"):
                    client(None, node, "ref")
            candidate = other / "birdcl"
            candidate.write_bytes(b"candidate")
            candidate.chmod(0o600)
            with self.assertRaisesRegex(ValueError, "birdcl"):
                client(None, node, "ref")
            start.assert_not_called()
            candidate.chmod(0o700)
            client(None, node, "new")
            node.lab.binaries["new"] = None
            client(None, node, "ref")
            programs = {(c.args[1], Path(c.args[3])) for c in measure.call_args_list}
            self.assertEqual(programs, {("ref", here / "birdcl"), ("new", candidate)})


@patch.dict(os.environ, BIRD_PERF_RESULTS="", PERF_RECORD="0", PATH=os.devnull)
class Series(unittest.TestCase):
    @patch("phases.compare")
    def test_required_delivery_must_be_observed_in_the_right_unit(self, compare):
        args = SimpleNamespace(ref="old", new="new", repeat=1)
        loads = {"load": plan("start") + plan("sent", delivery=True)}

        def measure(name, impl):
            return [("dut", "start", {wall: 2}), ("dut", "sent", {wall: 2, **delivery[impl]})]

        for wall, field, other in (("s", "delivery s", "delivery ms"), ("time", "delivery ms", "delivery s")):
            delivery = {"ref": {field: 0}, "new": {field: 1}}
            run_series(args, loads, measure)
            compare.assert_called_once()
            compare.reset_mock()
            for missing in ({}, {other: 1}, {field: None}, {field: -1}, {field: float("nan")}):
                delivery["new"] = missing
                with self.subTest(wall=wall, missing=missing), self.assertRaisesRegex(ValueError, field):
                    run_series(args, loads, measure)
            for new in ({field: 1}, {}):
                delivery = {"ref": {}, "new": new}
                with self.subTest(wall=wall, delivery=delivery), self.assertRaisesRegex(ValueError, field):
                    run_series(args, loads, measure)
            compare.assert_not_called()

    @patch("phases.compare")
    def test_paired_daemons_need_distinct_programs(self, compare):
        measure = Mock(return_value=[("dut", "start", {"s": 1})])
        loads = {"load": plan("start")}
        with TemporaryDirectory() as tmp, patch.dict(os.environ, PATH=tmp):
            original, candidate = Path(tmp) / "bird", Path(tmp) / "other"
            for program in (original, candidate):
                program.write_bytes(b"same")
                program.chmod(0o700)
            args = SimpleNamespace(ref="bird", new=str(candidate), repeat=1)
            self.assertRaisesRegex(ValueError, "distinct", run_series, args, loads, measure)
            measure.assert_not_called()
            args.only = "ref"
            run_series(args, loads, measure)
            measure.assert_called_once_with("load", "ref")
            compare.assert_not_called()
            args.only = None
            candidate.write_bytes(b"different")
            run_series(args, loads, measure)
            compare.assert_called_once()


class ClientMeasurements(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch("phases.show"))
        self.enterContext(patch("phases.counters", return_value=[]))
        self.enterContext(patch("time.sleep"))
        self.clock = self.enterContext(patch("time.monotonic", return_value=0))
        self.launch = self.enterContext(patch("subprocess.Popen"))
        self.wait = self.enterContext(patch("os.wait4"))
        self.started = self.enterContext(patch("os.path.samefile", return_value=False))
        self.pending = (0, 0, None)
        self.done = (1, 0, Mock(ru_utime=0, ru_stime=0))

    def report(self):
        return measure_program(Mock(lab=Mock(phase_deadline=1)), "new", "client", "birdcl").results[0][1]

    def test_timeout_reaps_only_a_pending_child(self):
        def observe(*_):
            self.clock.return_value = 1
            return status

        self.wait.side_effect = observe
        for status in (self.done, self.pending):
            self.clock.return_value = 0
            child = self.launch.return_value = Mock(pid=1, returncode=None)
            self.assertRaisesRegex(Failure, "timeout", self.report)
            self.assertEqual(child.kill.called, status == self.pending)
            self.assertEqual(child.wait.called, status == self.pending)

    def test_only_samples_of_the_client_count(self):
        def measure(started, samples):
            self.started.return_value = started
            self.wait.side_effect = [self.pending] * (len(samples) - 1) + [self.done]
            with patch("phases.memory_sample", side_effect=samples):
                return self.report()

        for values in [measure(False, [(7, 8)]), measure(True, [OSError(), KeyError()])]:
            self.assertNotIn("MB", values)
            self.assertNotIn("peak", values)
        self.assertEqual(measure(True, [(0, 0)])["MB"], 0)
        values = measure(True, [(7, 9), (5, 8)])
        self.assertEqual((values["MB"], values["peak"]), (5, 9))


if __name__ == "__main__":
    unittest.main()
