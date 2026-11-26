import sys
from pathlib import Path
import unittest

import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from temporal import partition, scores, tune
from packets import make_packets, assign_packets


class TemporalTests(unittest.TestCase):
    def test_shuffle_keeps_packets_and_class_support(self):
        times = np.repeat(np.arange(120), 2)
        sources = np.tile(["auth", "dns"], 120)
        labels = np.where(sources == "auth", np.isin(times, [50, 51, 52]), times % 3 == 0)
        packets = make_packets(times, sources, labels, count=24)
        np.testing.assert_array_equal(packets[::2], packets[1::2])
        self.assertEqual(len(np.unique(packets)), 24)
        masks = assign_packets(packets, sources, labels, attempts=1000)
        self.assertTrue((np.sum(list(masks.values()), axis=0) == 1).all())
        for mask in masks.values():
            self.assertTrue(np.array_equal(np.isin(packets, np.unique(packets[mask])), mask))
            for src in ["auth", "dns"]:
                self.assertEqual(set(labels[mask & (sources == src)]), {False, True})

    def test_hourly_purge_and_no_timestamp_overlap(self):
        times = np.repeat(np.arange(96), 3)
        masks = partition(times, 53, 67, gap=1)
        self.assertEqual([m.sum() for m in masks.values()], [159, 39, 84, 6])
        for hour in range(96):
            self.assertEqual(sum(m[times == hour].any() for m in masks.values()), 1)
        self.assertLess(times[masks["train"]].max(), times[masks["validation"]].min())
        self.assertLess(times[masks["validation"]].max(), times[masks["test"]].min())

    def test_constant_classifier_does_not_invent_positive_training(self):
        X = np.arange(40, dtype=float).reshape(20, 2)
        baseline, selected, _, log = tune("Random Forest", X[:10], np.zeros(10, bool),
                                          X[10:], np.ones(10, bool), trials=2)
        self.assertFalse(selected.predict(X).any())
        self.assertIs(baseline, selected)
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["status"], "single_class_constant")

    def test_false_alerts_use_test_calendar_exposure(self):
        result = scores(np.array([1, 1, 0], bool), np.array([1, 0, 1], bool), days=.5)
        self.assertEqual(result["false_alerts_per_day"], 2.)
        self.assertEqual(result["f1"], .5)
        self.assertTrue(np.isnan(scores([False], [True])["fpr"]))


if __name__ == "__main__":
    unittest.main()
