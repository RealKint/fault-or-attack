"""A falling level can still be higher than the flow readings predict."""
import unittest

from test_console_pilot import recorded


def replay(drop, backup):
    header = "tick,sensor,sensor_b,pump_cmd,pump_feedback,power_ok,outflow,packets,new_devices,unknown_writes\n"
    rows = []
    for t in range(9):
        level = 60 - drop * t
        rows.append(f"{t},{level},{level if backup else ''},0,0,1,2,10,0,0\n")
    engine = recorded(header + "".join(rows))
    while engine.step():
        pass
    return engine


class BalanceDirectionTests(unittest.TestCase):
    def test_above_prediction_does_not_imply_loss(self):
        for backup in (True, False):
            with self.subTest(backup=backup):
                engine = replay(drop=1, backup=backup)
                finding, = engine.state()["current_findings"]
                self.assertEqual(finding["label"], "UNKNOWN")
                self.assertIn("1.0%/s above", finding["reason"])
                self.assertNotIn("leak", finding["culprit"].lower())
                self.assertEqual(engine.detector.rule_trace[0]["rule"], "mass_balance")
                review = engine.review(finding["review_id"])
                self.assertEqual(review["assessment"]["summary"], finding["reason"])

    def test_below_prediction_still_flags_possible_loss(self):
        for backup, expected in ((True, "Leak"), (False, "Leak or sensor drift")):
            with self.subTest(backup=backup):
                finding, = replay(drop=3, backup=backup).state()["current_findings"]
                self.assertEqual((finding["label"], finding["culprit"]), ("FAULT", expected))

    def test_expected_drop_is_quiet(self):
        self.assertEqual(replay(drop=2, backup=True).alarms, 0)
