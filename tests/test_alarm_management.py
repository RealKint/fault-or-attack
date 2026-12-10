"""Alarm triage and the sequence-of-events export (the 10 Dec 2026 industry review: focus the pilot on alarm
management; engineers investigate trips from sequence-of-event data)."""

from __future__ import annotations

import csv
import io
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.admin.engine import Engine                      # noqa: E402
from fault_or_attack.admin.incidents import IncidentLog              # noqa: E402
from fault_or_attack.admin.sources import SimulatedSource            # noqa: E402
from fault_or_attack.alarms import AlarmTriage                       # noqa: E402
from fault_or_attack.config import Config                            # noqa: E402
from fault_or_attack.detector import Verdict                         # noqa: E402


def engine_running(key: str | None, seconds: int, lead: int = 150) -> Engine:
    cfg = Config()
    eng = Engine(SimulatedSource(cfg), cfg, IncidentLog(None))
    if key:
        eng.source.start_drill(key, lead=lead)
    for _ in range(seconds):
        eng.step()
    return eng


class AlarmTriageUnitTests(unittest.TestCase):
    def test_chattering_fleeting_unexplained_and_explained(self):
        t = AlarmTriage()
        seq = [None] * 5 + ["High-level alarm", None] * 4 + [None] * 10      # 4 activations in 8 s: chattering
        for i, a in enumerate(seq):
            t.observe(a, None, i)
        self.assertEqual(t.summary()["rows"][0]["triage"], "Nuisance: chattering")

        t = AlarmTriage()
        for i, a in enumerate([None, "Low-level alarm", "Low-level alarm", None] + [None] * 5):
            t.observe(a, None, i)
        self.assertEqual(t.summary()["rows"][0]["triage"], "Nuisance: fleeting")

        t = AlarmTriage()
        for i in range(20):
            t.observe("High-level alarm" if i >= 5 else None, None, i)
        self.assertEqual(t.summary()["rows"][0]["triage"], "Unexplained")
        t.observe("High-level alarm", Verdict(20, "ATTACK", "Command injection", "x"), 20)
        row = t.summary()["rows"][0]
        self.assertEqual(row["triage"], "Explained")
        self.assertIn("ATTACK . Command injection", row["reason"])

    def test_rate_and_flood(self):
        t = AlarmTriage()
        clock = 0
        for k in range(12):                                   # 12 different alarm activations within 10 minutes
            t.observe(f"alarm {k}", None, clock)
            t.observe(None, None, clock + 1)
            clock += 20
        rate = t.summary()["rate"]
        self.assertEqual(rate["last_10_min"], 12)
        self.assertEqual(rate["status"], "flood")
        self.assertIn("ALARM FLOOD", rate["text"])


class ConsoleAlarmTests(unittest.TestCase):
    def test_tank_run_at_its_limit_is_labelled_chattering_not_an_attack(self):
        eng = engine_running("near_limit", 400)
        summary = eng.state()["alarm_list"]
        self.assertTrue(summary["rows"])
        self.assertEqual(summary["rows"][0]["triage"], "Nuisance: chattering")
        self.assertGreater(summary["rows"][0]["count"], 10)
        self.assertNotEqual(summary["rate"]["status"], "ok")
        self.assertFalse(any(i["label"] in ("ATTACK", "FAULT") for i in eng.log.as_list()))

    def test_a_real_attack_explains_its_alarm(self):
        eng = engine_running("command", 500)
        rows = eng.state()["alarm_list"]["rows"]
        self.assertTrue(rows, "the forced pump should raise the high-level alarm")
        self.assertTrue(any(r["triage"] == "Explained" and "ATTACK" in r["reason"] for r in rows), rows)


class SequenceOfEventsTests(unittest.TestCase):
    def test_export_for_a_human_error_incident(self):
        eng = engine_running("human_error", 400)
        incidents = eng.log.as_list()
        human = [i for i in incidents if i["label"] == "HUMAN"]
        self.assertTrue(human, [i["label"] for i in incidents])
        text = eng.soe_csv(human[0]["id"])
        self.assertTrue(text.startswith("# Sequence of events for incident"))
        rows = list(csv.DictReader(io.StringIO(text.split("\n", 1)[1])))
        tags = {(r["tag"], r["event"]) for r in rows}
        self.assertIn(("Work order", "OPEN"), tags)
        self.assertIn(("P-101 running", "YES"), tags)
        self.assertIn(("Detector", "HUMAN"), tags)
        seconds = [int(r["console_second"]) for r in rows]
        self.assertEqual(seconds, sorted(seconds), "a sequence of events is in time order")

    def test_unknown_incident_is_a_clean_error(self):
        eng = engine_running(None, 5)
        with self.assertRaises(ValueError):
            eng.soe_csv(999)


if __name__ == "__main__":
    unittest.main()
