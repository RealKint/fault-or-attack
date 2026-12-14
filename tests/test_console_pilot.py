"""Regression cases for the offline pump investigation pilot."""
import tempfile
import unittest
from pathlib import Path

from fault_or_attack.admin.server import build
from fault_or_attack.config import Config


def recorded(csv):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "private.csv"
        p.write_text(csv, encoding="utf-8")
        return build(Config(), str(p))


class CurrentTests(unittest.TestCase):
    def test_missing_is_not_zero(self):
        e = recorded("tick,sensor,pump_cmd,pump_feedback,packets\n100,0,0,,0\n101,1,0,0,\n")
        e.step()
        e.step()
        a,b = e.state()["trend"]
        self.assertEqual((a["sensor"],a["packets"],a["pump_feedback"]),(0,0,None))
        self.assertEqual((b["packets"],b["pump_feedback"]),(None,False))
        self.assertIsNone(b["work_order"])

    def test_stale_is_not_normal(self):
        e = recorded("sensor,unknown_writes\n45,1\n")
        e.step()
        self.assertIsNone(e.step())
        self.assertTrue(e.state()["finished"])
        self.assertEqual(e.state()["tick"],1)
        self.assertEqual(e.state()["observation_state"], "ended")
        self.assertEqual(e.case_report()["observation_state"], "ended")
        self.assertFalse(e.state(since=1)["trend"])

    def test_held_suspicion_does_not_become_a_new_observation(self):
        e = recorded("sensor,pump_cmd,pump_feedback,outflow,power_ok,packets,new_devices,unknown_writes\n"
                     "50,0,0,2,1,10,0,1\n48,0,0,2,1,10,0,0\n")
        e.step()
        e.step()
        self.assertIsNotNone(e.state()["verdict_now"])
        self.assertEqual(e.state()["current_findings"],[])
        self.assertEqual(e.state()["assessment"]["basis"], "no_verdict")

    def test_closed_case_still_detected(self):
        e = build(Config())
        e.start_demo("attack")
        for _ in range(19):
            e.step()
        e.log.resolve(1, "Test", "Confirmed attack")
        e.step()
        state = e.state()
        self.assertIsNone(state["headline"])
        self.assertEqual(state["current_findings"][0]["label"], "ATTACK")
        self.assertEqual(state["counts"], dict(open=0, new=0, total=1))
        self.assertEqual(e.case_report()["assessment"]["basis"], "recorded_foreign_write")
        self.assertEqual(e.alarms, 1)

    def test_reset_before_first_sample(self):
        e = build(Config())
        e.step()
        e.reset_plant()
        self.assertIsNone(e.state()["plant"])
        self.assertFalse(e.state()["current_findings"])
        e.step()
        self.assertEqual(e.state()["tick"], 2)
        self.assertEqual(e.state()["plant_tick"], 0)
        self.assertEqual(len(e.trend), 1)

    def test_held_verdict_is_history(self):
        e = recorded("sensor,unknown_writes\n51,1\n52,0\n")
        e.step()
        e.step()
        self.assertEqual(e.state()["current_findings"][0]["label"], "UNKNOWN")
        self.assertEqual(e.state()["assessment"]["basis"], "insufficient_evidence")


class MetadataTests(unittest.TestCase):
    def test_legacy_tick_has_unknown_age(self):
        e = recorded("tick,sensor\n400,52\n")
        e.step()
        self.assertIsNone(e.state()["metadata"]["feedback_age_ms"])
        self.assertEqual(e.state()["plant_tick"], 400)

    def test_bad_timing_has_line_number(self):
        with self.assertRaisesRegex(ValueError, "line 2.*feedback_received_ms"):
            recorded("sensor,feedback_measured_ms,feedback_received_ms,feedback_clock_shared\n51,2000,1000,1\n")
        with self.assertRaisesRegex(ValueError, "line 3.*equipment_tag"):
            recorded("sensor,equipment_tag\n51,P1\n52,P2\n")
        with self.assertRaisesRegex(ValueError, "line 2.*alarm_state"):
            recorded("sensor,alarm_state\n51,mistake\n")

    def test_shared_clock(self):
        e = recorded("sensor,feedback_measured_ms,feedback_received_ms,feedback_clock_shared,alarm_code,equipment_tag\n"
                     "50,0,2000,1,LL,P01\n52,0,1000,0,,P01\n54,0,0,1,,P01\n")
        for age in [2000,None,0]:
            e.step()
            self.assertEqual(e.state()["metadata"]["feedback_age_ms"], age)
            self.assertEqual(e.state()["metadata"]["equipment_tag"], "P01")
