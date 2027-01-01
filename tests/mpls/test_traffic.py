"""Calibrate forwarding assertions without networking or an MPLS kernel."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "interop"))
from netlab import Failure  # noqa: E402
from traffic import check_deliveries  # noqa: E402


class Forwarding(unittest.TestCase):
    def test_one_copy_on_the_expected_receiver(self):
        packets = [[(0, 1), (0, 0)], [(1, 0), (1, 1)]]
        self.assertEqual(check_deliveries(2, packets), 4)
        for receiver, diagnostic in [(0, "duplicate"), (1, "wrong receiver")]:
            with self.subTest(receiver=receiver), self.assertRaisesRegex(Failure, diagnostic):
                extra = [flow.copy() for flow in packets]
                extra[receiver].append((0, 0))
                check_deliveries(2, extra)

    def test_missing_samples_are_not_evidence_of_delivery(self):
        with self.assertRaisesRegex(Failure, "no forwarding samples"):
            check_deliveries(0, [[], []])
        with self.assertRaisesRegex(Failure, "missing"):
            check_deliveries(1, [[(0, 0)], []])

    def test_only_an_unsent_sequence_can_be_absent(self):
        blocked = [{1}]
        packets = [(0, 0), (0, 2)]
        self.assertEqual(check_deliveries(3, [packets], blocked), 2)
        with self.assertRaisesRegex(Failure, "unexpected sequence"):
            check_deliveries(3, [packets + [(0, 1)]], blocked)
        with self.assertRaisesRegex(Failure, "missing"):
            check_deliveries(3, [packets[:1]], blocked)


if __name__ == "__main__":
    unittest.main()
