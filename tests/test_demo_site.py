"""Offline site fixture with independent pump clocks, settings and alarms."""
from pathlib import Path
import unittest

from fault_or_attack.admin.server import build
from fault_or_attack.admin.site import load_site
from fault_or_attack.config import Config


MANIFEST = Path(__file__).resolve().parents[1] / "data" / "demo-site" / "site.json"


def source_investigation(engine):
    alarm, = [case for case in engine.review_index() if case["label"] == "SOURCE"]
    return engine.review(alarm["id"])["investigation"]


class DemoSiteTests(unittest.TestCase):
    def setUp(self):
        self.engines = load_site(MANIFEST).engines

    def test_three_recordings_have_independent_clocks_and_queues(self):
        self.assertEqual(list(self.engines), ["P-101", "P-202", "P-303"])
        for tag, first, opened in (("P-101", 0, 1), ("P-202", 700, 0), ("P-303", 1200, 1)):
            with self.subTest(tag=tag):
                engine = self.engines[tag]
                self.assertTrue(engine.finished)
                self.assertEqual(engine.log.counts()["open"], opened)
                self.assertEqual(engine.state()["assessment"]["coverage"]["status"], "available")
                self.assertEqual([s["plant_t"] for s in engine.trend], list(range(first, first + 42)))
                self.assertEqual({s["metadata"]["equipment_tag"] for s in engine.trend}, {tag})

    def test_transfer_discrepancy_ends_before_source_alarm(self):
        pump = self.engines["P-101"]
        self.assertEqual([i.label for i in pump.log.items], ["UNKNOWN"])
        review = source_investigation(pump)
        self.assertEqual(review["source_episode"], {"times": [21], "clear": 22})
        check, = review["checks"]
        self.assertEqual((check["kind"], check["times"]), ("feedback_timing", [17, 18]))

    def test_service_water_needs_its_own_flow_settings_and_level_mapping(self):
        pump = self.engines["P-202"]
        self.assertEqual((pump.cfg.pump_flow, pump.cfg.demand), (3.0, 1.5))
        self.assertEqual(pump.review_index(), [])
        self.assertEqual({s["pump_cmd"] for s in pump.trend}, {False, True})
        levels = [s["sensor"] for s in pump.trend]
        self.assertTrue(all(a != b for a, b in zip(levels, levels[1:])))

        wrong = build(Config(), str(MANIFEST.parent / "p-202.csv"), {"sensor": "LT_202"})
        while wrong.step():
            pass
        self.assertIn(("Leak", 15), [(i.culprit, i.first_tick) for i in wrong.log.items])

    def test_storage_write_and_motor_response_are_separate_observations(self):
        pump = self.engines["P-303"]
        self.assertEqual([i.culprit for i in pump.log.items], ["Command injection"])
        review = source_investigation(pump)
        self.assertEqual(review["source_episode"], {"times": [22], "clear": 24})
        checks = {c["kind"]: c for c in review["checks"]}
        self.assertEqual(checks["outside_write"]["times"], [16, 19, 20, 21, 22])
        self.assertEqual(checks["outside_write"]["device_ties"], [16])
        self.assertEqual(checks["feedback_timing"]["times"], [19, 20, 21, 22])
