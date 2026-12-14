"""An engineer must be able to tell which asset and assumptions produced a case."""
import csv
import io
import json
import unittest
from copy import deepcopy

from test_console_pilot import recorded


def sample_engine():
    engine = recorded("tick,sensor,equipment_tag,unknown_writes,alarm_code\n400,51,P-101,1,W1\n")
    engine.profile = {"site": "Test works", "tag": "P-101", "name": "Transfer pump",
                      "settings": {"pump_flow": 4, "demand": 2, "normal_packets": 10,
                                   "sensor_noise": 0.3, "low_alarm": 15, "high_alarm": 85},
                      "columns": {"sensor": "LT-A"}, "recording_sha256": "ab"*32}
    engine.step()
    engine.step()
    return engine


class ProfileEvidenceTests(unittest.TestCase):
    def test_profile_is_a_copy_in_monitor_report_and_both_case_types(self):
        e = sample_engine()
        original = deepcopy(e.profile)
        views = [e.state(), e.case_report()] + [e.review(item["id"]) for item in e.review_index()]
        self.assertEqual(len(views), 4)
        for view in views:
            self.assertEqual(view["profile"], original)
            self.assertNotIn("private.csv", json.dumps(view, allow_nan=False))
            view["profile"]["settings"]["pump_flow"] = 0
        self.assertEqual(e.profile, original)
        self.assertEqual(e.state()["profile"], original)

    def test_shift_download_identifies_equipment_and_preserves_old_format(self):
        e = sample_engine()
        default = list(csv.DictReader(io.StringIO(e.log.to_csv())))[0]
        self.assertNotIn("equipment_tag", default)
        rows = list(csv.DictReader(io.StringIO(e.log.to_csv(profile=e.profile))))
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.pop("equipment_tag"), "P-101")
        self.assertEqual(row.pop("site"), "Test works")
        self.assertEqual(row.pop("recording_sha256"), e.profile["recording_sha256"])
        self.assertEqual(row, default)

    def test_shift_text_cannot_be_interpreted_as_a_spreadsheet_formula(self):
        e = sample_engine()
        e.log.acknowledge(1, "=4+2")
        e.profile["site"] = "  +2"
        row = next(csv.DictReader(io.StringIO(e.log.to_csv(profile=e.profile))))
        self.assertEqual(row["site"], "'  +2")
        self.assertEqual(row["owner"], "'=4+2")
        self.assertEqual(e.log.get(1).owner, "=4+2")

    def test_no_profile_on_a_standalone_replay(self):
        e = recorded("sensor,alarm_code\n51,A\n")
        e.step()
        self.assertNotIn("profile", e.state())
        self.assertNotIn("profile", e.review(e.review_index()[0]["id"]))
        self.assertNotIn("profile", e.case_report())
