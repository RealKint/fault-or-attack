"""Arbitrary recorded times keep the frozen detector state, episode boundaries and operator notes."""
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

from fault_or_attack.admin.intake import prepare, review_site
from fault_or_attack.admin.review import LIMIT, POINT_LIMIT
from fault_or_attack.admin.server import _equipment_summary
from fault_or_attack.admin.site import load_site
from test_local_recording import DATA, OPTIONS


def recorder(raw, columns):
    opts = dict(OPTIONS, columns={k:k for k in columns.split()})
    return review_site(prepare(raw.encode(), opts))


class FinderTests(TestCase):
    def test_anchors_have_all_original_readings_and_decisions(self):
        src = Path(__file__).resolve().parents[1] / "data" / "demo-site" / "site.json"
        for tag, e in load_site(src).engines.items():
            with self.subTest(tag=tag), patch.object(e.detector, "observe", side_effect=AssertionError):
                initial = e.review_index()
                snapshot = e.case_report()
                self.assertTrue(e.can_find)
                for item in initial:
                    before = e.review(item["id"])
                    point = e.review(e.review_point(item["anchor"]))
                    self.assertEqual(point["label"],"REFERENCE")
                    self.assertIsNone(point["incident_id"])
                    self.assertEqual(point["samples"],before["samples"])
                    self.assertEqual(point["assessment"],before["assessment"])
                    self.assertEqual(point["events"],before["events"])
                self.assertEqual(snapshot, e.case_report())
                self.assertEqual(e.recording_times()["first_tick"], e.source.rows[0]["tick"])

    def test_observations_use_supplied_clocks_only(self):
        e = review_site(prepare(DATA, OPTIONS)).engines["P-2"]
        times = e.recording_times()
        self.assertIsNone(times["first_tick"])
        self.assertEqual(times["timestamps"][2],"2026-12-12T09:00:02+08:00")
        self.assertEqual([v["t"] for v in times["events"] if v["kind"] == "mismatch"], [2])
        rid = e.review_point(3)
        e.observe_review(rid,3,"Tester","Independent check")
        self.assertEqual(rid,e.review_point(3))
        self.assertIsNone(e.review(rid)["observations"][0]["source_tick"])
        tick = recorder("tick,packets\n400,10\n401,15\n","tick packets").engines["P-2"]
        rid = tick.review_point(1)
        tick.observe_review(rid,1,"Tester","Counted")
        self.assertEqual(tick.review(rid)["observations"][0]["source_tick"],400)
        self.assertEqual(tick.recording_times()["timestamps"],[])
        self.assertEqual(tick.review(rid)["samples"][0]["sensor"],None)

    def test_metadata_without_a_feedback_reading_is_not_a_motor_event(self):
        header = "tick,pump_feedback,feedback_measured_ms,feedback_received_ms,feedback_clock_shared"
        raw = header+"\n10,,0,2000,1\n11,1,1000,3000,1\n12,,2000,4000,1\n"
        e = recorder(raw,header.replace(","," ")).engines["P-2"]
        timing = [v["t"] for v in e.recording_times()["events"] if v["kind"]=="timing"]
        self.assertEqual(timing,[2])
        self.assertEqual(e.review(e.review_point(1))["investigation"]["checks"][0]["kind"],"reference")

    def test_points_are_bounded_idempotent_and_cannot_consume_the_alarm_queue(self):
        raw = "tick,pump_cmd,alarm_code\n"+"".join(f"{t},1,A{t}\n" for t in range(700))
        site = recorder(raw,"tick pump_cmd alarm_code")
        e = site.engines["P-2"]
        before = _equipment_summary(site,"P-2",e)
        self.assertEqual((before["source_alarms"],before["retained_alarms"]),(700,LIMIT))
        points = [e.review_point(t) for t in range(305,305+POINT_LIMIT)]
        self.assertEqual(e.review_point(305), points[0])
        with self.assertRaisesRegex(ValueError,"review points"):
            e.review_point(4)
        self.assertEqual(len(e.review_index()),LIMIT+POINT_LIMIT)
        d=e.review(points[0])
        self.assertEqual((d["coverage"]["first"],d["coverage"]["last"],d["coverage"]["state"]),(185,365,"complete"))
        self.assertEqual(d["samples"][0]["tick"],184)
        self.assertEqual(d["anchor"],305)
        self.assertEqual(_equipment_summary(site,"P-2",e)["retained_alarms"],LIMIT)
        for bad in [True,0,701,1.0,"3",None]:
            with self.assertRaises(ValueError):
                e.review_point(bad)

    def test_repeats_after_eviction_are_one_alarm_until_clear(self):
        raw = "tick,alarm_code,alarm_state\n"+"".join(f"{t},A{t},active\n" for t in range(201))
        raw += "201,A0,active\n202,A0,clear\n203,A0,active\n"
        e=recorder(raw,"tick alarm_code alarm_state").engines["P-2"]
        self.assertEqual(e.archive.source_count,202)
        self.assertEqual(e.review_index()[0]["anchor"],204)
