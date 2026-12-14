"""Missing measurements and uncertain motor feedback have their own evidence."""
import unittest

from fault_or_attack.admin.incidents import IncidentLog
from fault_or_attack.detector import Verdict
from test_console_pilot import recorded


class IndependentWarningTests(unittest.TestCase):
    def test_missing_inputs_do_not_extend_a_single_write(self):
        engine = recorded("sensor,unknown_writes\n51,1\n52,0\n53,0\n")
        while engine.step():
            pass
        self.assertEqual(len(engine.log.items), 2)
        write, gap = engine.log.items
        self.assertEqual((write.culprit, write.seconds_seen, write.last_tick), ("Command injection", 1, 1))
        self.assertEqual((gap.culprit, gap.seconds_seen, gap.last_tick), ("Monitoring incomplete", 2, 3))
        self.assertEqual(engine.state()["current_findings"][0]["incident_id"], gap.id)
        review = engine.review(write.review_id)
        self.assertEqual((review["count"], review["last"]), (1, 1))
        self.assertEqual(engine.review(gap.review_id)["count"], 2)

    def test_write_does_not_resolve_preexisting_missing_inputs(self):
        engine = recorded("sensor,unknown_writes\n51,0\n52,1\n53,0\n")
        engine.step()
        gap = engine.log.acknowledge(1, "Test")
        engine.step()
        engine.step()
        self.assertEqual((gap.status, gap.outcome, gap.seconds_seen), ("acknowledged", "", 2))
        self.assertEqual(engine.log.counts()["open"], 2)
        self.assertEqual(engine.state()["current_findings"][0]["review_id"], gap.review_id)

    def test_timing_and_missing_inputs_stay_separate_in_both_orders(self):
        for first, second in ((1, 0), (0, 1)):
            with self.subTest(first=first):
                engine = recorded("sensor,pump_cmd,pump_feedback,power_ok\n"
                                  f"52,1,{first},1\n51,1,{second},1\n50,1,{first},1\n")
                while engine.step():
                    pass
                self.assertEqual([i.seconds_seen for i in engine.log.items], [2, 1])
                self.assertEqual({r["title"] for r in engine.review_index()},
                                 {"Monitoring incomplete", "Check motor feedback timing"})

    def test_only_pump_evidence_supersedes_feedback_warning(self):
        engine = recorded("sensor,pump_cmd,pump_feedback,power_ok,unknown_writes\n"
                          "52,1,0,1,0\n51,1,0,1,1\n50,1,0,1,0\n49,1,0,1,0\n48,1,0,1,0\n")
        for _ in range(3):
            engine.step()
        timing, write = engine.log.items
        self.assertEqual((timing.status, timing.seconds_seen, write.seconds_seen), ("new", 2, 1))
        engine.step()
        engine.step()
        pump = engine.log.items[-1]
        self.assertEqual((pump.culprit, pump.seconds_seen), ("Pump failure", 2))
        self.assertEqual((timing.status, timing.outcome), ("resolved", f"Explained by #{pump.id}"))
        self.assertEqual(engine.review(timing.review_id)["count"], 2)

    def test_fresh_timing_warning_after_escalation_gets_its_own_review(self):
        engine = recorded("sensor,pump_cmd,pump_feedback,power_ok\n"
                          "52,1,0,1\n51,1,0,1\n50,1,0,1\n49,1,0,1\n48,0,1,1\n"
                          "47,1,0,1\n46,1,0,1\n45,1,0,1\n44,1,0,1\n")
        for _ in range(5):
            engine.step()
        current, = engine.state()["current_findings"]
        self.assertEqual((current["culprit"], current["status"]), ("Check motor feedback timing", "new"))
        self.assertEqual(engine.review(current["review_id"])["anchor"], 5)
        while engine.step():
            pass
        self.assertEqual(engine.log.get(3).outcome, "Explained by #2")
        self.assertEqual(engine.log.get(2).seconds_seen, 2)

    def test_timing_escalation_cannot_be_assigned_to_an_unrelated_fault(self):
        log = IncidentLog()
        log.observe(Verdict(1, "FAULT", "Leak", "loss"), 1)
        log.observe(Verdict(2, "UNKNOWN", "Check motor feedback timing", "lag"), 2)
        log.observe(Verdict(3, "FAULT", "Pump failure", "motor stopped"), 3)
        self.assertEqual(log.get(1).seconds_seen, 1)
        self.assertEqual(log.get(2).outcome, "Explained by #3")
        self.assertEqual(log.get(3).culprit, "Pump failure")

    def test_a_later_pump_episode_does_not_explain_an_earlier_delay(self):
        log = IncidentLog()
        log.observe(Verdict(1, "UNKNOWN", "Check motor feedback timing", "delay"), 1)
        log.observe(None, 2)
        log.observe(Verdict(3, "FAULT", "Pump failure", "motor stopped"), 3)
        self.assertEqual(log.get(1).status, "new")

    def test_general_warning_cannot_borrow_a_monitoring_case(self):
        for kind in ("Monitoring incomplete", "Check motor feedback timing"):
            with self.subTest(kind=kind):
                log = IncidentLog()
                log.observe(Verdict(1, "UNKNOWN", kind, "uncertain"), 1)
                log.observe(Verdict(2, "UNKNOWN", "Mass balance drifting", "drift"), 2)
                log.observe(Verdict(3, "FAULT", "Leak", "loss"), 3)
                self.assertEqual([(i.culprit, i.status) for i in log.items],
                                 [(kind, "new"), ("Mass balance drifting", "resolved"), ("Leak", "new")])
