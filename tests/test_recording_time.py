"""Keep the plant's recording clock separate from row numbers and feedback timing."""
import unittest

from fault_or_attack.admin.engine import Engine
from fault_or_attack.admin.incidents import IncidentLog
from fault_or_attack.admin.sources import CsvSource
from fault_or_attack.config import Config


def source(data, **opts):
    return CsvSource("T-1", Config(), recording=data.encode(), **opts)


class RecordingTimeTests(unittest.TestCase):
    def test_offset_preserved_at_midnight_and_not_used_as_measurement_time(self):
        rows = ("time,Level,alarm_code\n2026-12-10 23:59:59.123+08:00,42,\n"
                "2026-12-11T00:00:00.123+08:00,43,A\n")
        src = source(rows, column_map={"timestamp": "time", "sensor": "Level"})
        e = Engine(src, src.cfg, IncidentLog())
        while e.step() is not None:
            pass
        self.assertEqual(e.clock, 2)
        self.assertEqual(e.last.tick, 1)
        self.assertIsNone(e.last.feedback_age_ms)
        case = e.review(e.review_index()[0]["id"])
        for item in (e.state(), e.case_report(), e.state()["trend"][-1], case["samples"][-1]):
            self.assertEqual(item["metadata"]["timestamp"], "2026-12-11T00:00:00.123+08:00")
        self.assertEqual(case["samples"][0]["metadata"]["timestamp"], "2026-12-10 23:59:59.123+08:00")

    def test_tick_and_timestamp_both_checked(self):
        for stamp in ("2026-12-10 12:10:10", "2026-12-10 12:10:13", "2026-12-10 12:10:09",
                      "2026-12-10 12:10:11Z", "2026-12-10 12:10:11.001", "10/12/26", "",
                      "2026-02-30 12:10:11", "2026-12-10 12:10:11.0000001", "2026-12-10 12:10:11+01:65"):
            with self.subTest(stamp=stamp), self.assertRaisesRegex(ValueError, r"line 3.*timestamp"):
                source(f"tick,timestamp,sensor\n500,2026-12-10 12:10:10,12\n501,{stamp},10\n")
        with self.assertRaisesRegex(ValueError, "ticks must advance"):
            source("tick,timestamp,sensor\n4,2026-12-10 12:10:10,12\n6,2026-12-10 12:10:11,10\n")

    def test_declared_offset_changes_use_elapsed_seconds(self):
        src = source("timestamp,sensor\n2026-11-01T01:59:59-04:00,12\n2026-11-01T01:00:00-05:00,10\n")
        self.assertEqual(len(src.rows), 2)

    def test_optional_clock_does_not_change_legacy_data(self):
        src = source("tick,sensor\n900,20\n901,21\n")
        first = src.next()
        self.assertIsNone(first.timestamp)
        self.assertEqual(first.tick, 900)

    def test_counter_must_remain_exact_in_browser(self):
        for value in ("9007199254740993", "123456789012345.001", "0.00000000000000000001"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "line 2.*tick"):
                source(f"tick,sensor\n{value},21\n")
