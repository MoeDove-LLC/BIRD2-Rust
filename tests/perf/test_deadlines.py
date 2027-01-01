"""A clock shared by actions, observations and cleanup. No daemon is started."""

import io
import unittest
from unittest.mock import Mock, patch

from benchmark import Lab
from bgp_replay import Neighbor
from bgp_table import Meter as TableMeter, finish
from igp_shapes import phase, settle
from meter import Meter as LoadMeter
from netlab import Failure, Node
from phases import Meter


class Deadlines(unittest.TestCase):
    def setUp(self):
        self.now = 0
        self.enterContext(patch("time.monotonic", lambda: self.now))
        # The tests choose when an observation completes, independently of polling rates.
        self.sleep = self.enterContext(patch("time.sleep", side_effect=lambda _: self.advance(1)))
        with patch("tempfile.mkdtemp"):
            self.lab = Lab({})
        self.lab.phase_deadline = 10
        self.node = Node.__new__(Node)
        self.node.lab, self.node.dir, self.node.name, self.node.proc = self.lab, "unused", "dut", Mock()
        self.node.proc.poll.return_value = None
        self.m = Mock(t=0, cpu=0, node=self.node, lab=self.lab)
        self.m.cpu_time.return_value = 0
        self.m.memory.return_value = (1, 1)
        self.m.is_blocked.return_value = False

    def advance(self, seconds):
        self.now += seconds
        return True

    def expire(self, *_):
        self.now = self.lab.phase_deadline
        return True

    def test_waits_share_the_phase_limit_until_cleanup(self):
        wait = self.lab.wait
        self.assertEqual(wait(Mock(side_effect=[ConnectionRefusedError(), Failure(), 3]), 5, "start"), 3)
        self.assertRaisesRegex(ValueError, "bad reply", wait, Mock(side_effect=ValueError("bad reply")), 1, "routes")
        self.assertRaisesRegex(Failure, "timeout waiting for routes", wait, lambda: self.advance(1), 1, "routes")
        self.now = 0
        self.assertTrue(wait(lambda: self.advance(9), 600, "first"))
        self.assertRaisesRegex(Failure, "second", wait, lambda: self.advance(1), 600, "second")
        self.lab.close()
        self.assertTrue(wait(lambda: True, 1, "after cleanup"))

    @patch("netlab.ControlSocket")
    def test_buffered_replies_respect_the_shorter_limit(self, control):
        stream = control.return_value.__enter__.return_value

        def read(cmd, f):
            self.advance(next(delays, 0))
            return Node._reply(f)

        def poll():
            return self.node.commands(["show route count"] * 2, read)

        stream.makefile.side_effect = lambda *a, **kw: io.StringIO("0001 ready\n0000 \n0000 \n")
        for phase, limit, delay in [(100, 60, 20), (100, 1, 0.5), (1, 60, 0.5)]:
            self.now, self.lab.phase_deadline = 0, phase
            delays = iter([delay, delay])
            self.assertRaisesRegex(Failure, "control reply timed out", self.lab.wait, poll, limit, "count")
            self.assertEqual(stream.deadline, min(phase, limit, 20))
            self.assertEqual(self.lab.phase_deadline, phase)
        self.sleep.assert_not_called()

    @patch("builtins.open")
    def test_reader_must_drain_in_time(self, files):
        files.side_effect = lambda _: io.StringIO("header\n" + ("0 0 0 0 0:1\n" if self.now < 1 else ""))
        self.lab.phase_deadline = 1
        self.assertRaisesRegex(Failure, "timeout", LoadMeter.wait_for_reader, self.m, 1)

    @patch("bgp_table.process_cpu")
    def test_busy_quiet_and_delivery_share_one_deadline(self, cpu):
        cpu.side_effect = lambda pid: min(self.now, 1)
        self.assertEqual(finish([self.node], 10), 1)
        self.assertRaisesRegex(Failure, "timeout", finish, [self.node], self.now + 1)
        self.assertRaisesRegex(Failure, "timeout", finish, [self.node], 10, ready=self.expire)
        self.now = 0
        self.assertRaisesRegex(Failure, "timeout", finish, [self.node], 3, ready=Mock(side_effect=[False, True]))

    def test_late_idle_and_activity(self):
        self.sleep.side_effect = self.expire
        self.assertRaisesRegex(Failure, "still busy", Meter.wait_idle, self.m)
        self.now = 0
        self.m.cpu_time.side_effect = lambda: self.now
        self.assertRaisesRegex(Failure, "does nothing", Meter.wait_activity, self.m, restart=False)

    def test_action_and_quiet_consume_the_same_budget(self):
        self.m.cpu_time.side_effect = lambda: min(self.now, 1)
        delivered, quiet = 2, 2
        busy = LoadMeter.settle(self.m, lambda: self.now >= delivered, quiet=quiet)
        self.assertTrue(0 < busy <= delivered)
        self.assertGreaterEqual(self.now, delivered + quiet)
        self.assertLess(self.now, self.lab.phase_deadline)
        self.now = self.lab.phase_deadline
        self.assertRaisesRegex(Failure, "timeout", LoadMeter.settle, self.m, self.fail, timeout=10)
        self.now = 0
        self.assertRaisesRegex(Failure, "timeout", phase, self.m, "load", lambda: self.advance(9), quiet=1, timeout=10)
        self.m.report.assert_not_called()

    def test_final_samples_are_inside_the_window(self):
        for sample in (self.m.read, self.m.memory):
            sample.side_effect = self.expire
            self.assertRaisesRegex(Failure, "still busy", Meter.wait_idle, self.m)
            self.now = 0
            sample.side_effect = None
        self.assertRaisesRegex(Failure, "timeout verifying", TableMeter.report, self.m, "load", verify=self.expire)

    @patch("phases.show")
    def test_validation_after_idle_does_not_change_the_sample(self, _):
        m = self.m
        m.counts = [[(0, 0, 0)]] * 2
        for finish in (Meter.wait_idle, settle):
            with self.subTest(finish=finish):
                self.now = 2
                m.end, m.last_activity, m.results = None, m.t, []
                m.cpu_time.return_value, m.memory.return_value = 1, (7, 9)
                m.read.return_value = [[(1_000_000, 1, 1)], [(2_000_000, 1, 1)]]
                finish(m, 1)
                m.cpu_time.return_value, m.memory.return_value = 2, (15, 18)
                m.read.return_value = []
                Meter.report(m, "load")
                self.assertEqual(m.results[-1][1], {
                    "time": 2000, "cpu": 1000, "Minstr": 1, "Mcycles": 2, "MB": 7, "peak": 9,
                })

    def test_receiver_must_finish_before_the_deadline(self):
        receiver = Mock(i=2, received=[], sessions=1)
        receiver.is_alive.return_value = True
        receiver.sk.fileno.return_value = 3
        self.assertEqual(list(Neighbor.drain(receiver, 1, lambda: True, 10)), [])
        error = "incomplete delivery to receiver 2"
        for done in [lambda: False, self.expire]:
            self.now = 0
            self.assertRaisesRegex(Failure, error, list, Neighbor.drain(receiver, 1, done, 10))
        self.now = 0
        receiver.received = [bytes(19)] * 2
        with patch("bgp_replay.header", return_value=(19, 4)):
            stream = Neighbor.drain(receiver, 1, lambda: True, 10)
            next(stream)
            self.expire()
            self.assertRaisesRegex(Failure, error, next, stream)
