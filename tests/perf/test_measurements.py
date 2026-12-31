"""Phase samples using fixed counters, clocks and process observations."""

import unittest
from unittest.mock import Mock, patch

from meter import Meter as LoadMeter
from phases import Meter, counter_delta, measure_program


class Measurements(unittest.TestCase):
    def test_scale_each_thread_inside_the_window(self):
        start = [[(10, 100, 50), (3, 10, 10)], [(7, 100, 50)]]
        end = [[(11, 200, 150), (5, 20, 15)], [(7, 200, 100)]]
        self.assertEqual(counter_delta(start, end), [1 + 2 * 2, 0])
        end[1][0] = (7, 200, 50)  # Positive cumulative running time, zero delta.
        self.assertEqual(counter_delta(start, end), [])

    @patch("builtins.print")
    @patch("time.monotonic", return_value=15)
    def test_delivery_and_settlement(self, *_):
        m = LoadMeter.__new__(LoadMeter)
        m.t, m.cpu, m.phase, m.events, m.impl = 10, 1, 1, [], "ref"
        m.node, m.results = Mock(), type(LoadMeter.results)()
        m.cpu_time, m.memory, m.read = Mock(return_value=3), Mock(return_value=12), Mock(return_value=[])
        m.lab, m.restart = Mock(phase_deadline=20), Mock()
        values = m.report("load", until=11.2345, busy=14)
        self.assertEqual((values["s"], values["busy until s"]), (5, 4))
        self.assertAlmostEqual(values["delivery s"], 1.2345)
        self.assertNotIn("delivery s", m.report("quiet"))

    @patch("phases.show")
    @patch("phases.memory_sample", return_value=(7, 9))
    def test_profiler_shutdown_is_outside_the_window(self, *_):
        m = Mock(t=10, cpu=1, counts=[], end=None, results=[])
        m.read.return_value = []
        with patch("time.monotonic", return_value=15) as clock:
            m.cpu_time.side_effect = lambda: clock() - 10
            m.node.lab.stop_profiler.side_effect = lambda: setattr(clock, "return_value", 17)
            Meter.report(m, "load", delivered=12)
        self.assertEqual(m.results[0][1], {"time": 5000, "cpu": 4000, "delivery ms": 2000, "MB": 7, "peak": 9})

    @patch("phases.show")
    @patch("phases.counters", return_value=[])
    @patch("subprocess.Popen")
    @patch("time.sleep")
    def test_only_samples_of_the_client_count(self, *_):
        def measure(started, samples):
            usage = Mock(ru_utime=0, ru_stime=0)
            waits = [(0, 0, None)] * (len(samples) - 1) + [(1, 0, usage)]
            with patch("os.wait4", side_effect=waits), patch("os.path.samefile", return_value=started), \
                    patch("phases.memory_sample", side_effect=samples):
                return measure_program(Mock(), "new", "client", "birdcl").results[0][1]

        for values in [measure(False, [(7, 8)]), measure(True, [OSError(), KeyError()])]:
            self.assertNotIn("MB", values)
            self.assertNotIn("peak", values)
        self.assertEqual(measure(True, [(0, 0)])["MB"], 0)
        values = measure(True, [(7, 9), (5, 8)])
        self.assertEqual((values["MB"], values["peak"]), (5, 9))


if __name__ == "__main__":
    unittest.main()
