"""A source alarm can arrive after the evidence that deserves a check."""
import json
import unittest

from test_console_pilot import recorded


def replay(*rows):
    fields = ("tick,sensor,pump_cmd,pump_feedback,power_ok,outflow,new_devices,"
              "unknown_writes,packets,work_order,bypass,alarm_code,alarm_state\n")
    engine = recorded(fields + "".join(f"{400+i},{60-2*i},{r}\n" for i, r in enumerate(rows)))
    while engine.step():
        pass
    return engine


def source_review(engine):
    entry = next(i for i in engine.review_index() if i["label"] == "SOURCE")
    return engine.review(entry["id"])


class InvestigationTests(unittest.TestCase):
    def test_context_links_use_console_seconds_even_with_offset_source_ticks(self):
        e = replay("0,0,1,2,1,0,10,0,0,,", *["1,0,1,2,0,0,10,0,0,,"]*4)
        d = e.review(next(c["id"] for c in e.review_index() if c["title"] == "Disguised attack"))
        c = d["investigation"]["checks"][0]
        self.assertEqual(c["times"], [1, 5])
        self.assertEqual(d["samples"][0]["plant_t"], 400)
        self.assertIn("device", c["observation"])
        self.assertIn("1 s", c["observation"])
        self.assertNotIn("400", c["observation"])

    def test_missing_inputs_have_their_own_check_despite_a_prior_write(self):
        e = recorded("sensor,unknown_writes\n50,1\n48,0\n")
        while e.step():
            pass
        d = e.review(e.log.get(2).review_id)
        check = d["investigation"]["checks"][0]
        self.assertEqual(check["kind"], "input_coverage")
        self.assertEqual(check["times"], [2])
        self.assertIn("pump_feedback", check["observation"])
        self.assertIsNone(d["investigation"]["source_episode"])

    def test_known_late_reading_is_distinct_from_suspected_delay(self):
        e = recorded("sensor,pump_cmd,pump_feedback,power_ok,feedback_measured_ms,"
                     "feedback_received_ms,feedback_clock_shared\n50,1,0,1,10,2010,1\n")
        e.step()
        d = e.review(e.log.get(1).review_id)
        check = d["investigation"]["checks"][0]
        self.assertIn("2000 ms", check["observation"])
        self.assertNotIn("may be late", check["uncertainty"])

    def test_unrelated_finding_keeps_its_own_advice(self):
        e = replay("0,0,1,2,0,1,10,0,0,,", "0,0,0,2,0,0,10,0,0,,")
        d = e.review(e.log.get(2).review_id)
        c = d["investigation"]["checks"][0]
        self.assertEqual(c["kind"], "finding")
        self.assertEqual(c["times"], [2])
        self.assertEqual(c["observation"], d["assessment"]["summary"])

    def test_short_write_ends_before_alarm_and_future_writes_stay_out(self):
        d = source_review(replay("0,0,1,2,1,2,10,0,0,,", "0,0,1,2,0,1,10,0,0,,",
                                 "0,0,1,2,0,0,10,0,0,A,active", "0,0,1,2,0,8,10,0,0,,"))
        self.assertEqual(d["assessment"]["basis"], "no_verdict")
        self.assertIsNone(d["incident"])
        guide = d["investigation"]
        self.assertEqual((guide["from"], guide["through"]), (1, 3))
        write = guide["checks"][0]
        self.assertEqual(write["kind"], "outside_write")
        self.assertEqual(write["times"], [1, 2])
        self.assertEqual(write["count"], 3)
        self.assertEqual(write["device_ties"], [1])
        self.assertIn("sender", write["uncertainty"])
        self.assertIn("order", write["uncertainty"])
        self.assertIn("authoris", write["next_check"])

    def test_gaps_do_not_invent_switch_transitions_or_network_events(self):
        d = source_review(replay("0,0,1,2,,,10,,,,", "0,0,1,2,,,10,0,0,A,active"))
        self.assertFalse(any(e["kind"] == "context" for e in d["events"]))
        self.assertIsNone(d["first_observed"])
        self.assertEqual([c["kind"] for c in d["investigation"]["checks"]], ["source_alarm"])
        self.assertIsNone(d["samples"][0]["unknown_writes"])

    def test_unknown_permit_and_observed_bypass_do_not_prove_misconduct(self):
        d = source_review(replay("0,0,1,2,0,0,10,,0,,", "0,0,1,2,0,0,10,,1,A,active"))
        work = d["investigation"]["checks"][0]
        self.assertEqual(work["kind"], "work_context")
        self.assertEqual(work["times"], [2])
        self.assertIn("unavailable", work["observation"])

    def test_check_job_and_time_when_work_precedes_bypass(self):
        d = source_review(replay("0,0,1,2,0,0,10,0,0,,", "0,0,1,2,0,0,10,1,0,,",
                                 "0,0,1,2,0,0,10,1,1,A,active"))
        check = d["investigation"]["checks"][0]
        self.assertEqual(check["times"], [2, 3])
        self.assertEqual(check["kind"], "work_context")
        self.assertIn("job", check["next_check"])
        self.assertIn("time", check["next_check"])

    def test_a_work_order_alone_does_not_explain_an_alarm(self):
        d = source_review(replay("0,0,1,2,0,0,10,1,0,,", "0,0,1,2,0,0,10,1,0,A,active",
                                 "0,0,1,2,0,0,10,1,0,A,active"))
        self.assertEqual(d["investigation"]["checks"][0]["kind"], "source_alarm")
        self.assertEqual(d["investigation"]["source_episode"]["times"], [2, 3])
        self.assertTrue(d["samples"][0]["work_order"])

    def test_alarm_recurrence_has_its_own_evidence_and_clear(self):
        e = replay("0,0,1,2,0,1,10,0,0,A,active", "0,0,1,2,0,0,10,0,0,A,clear",
                   "0,0,1,2,0,0,10,0,0,A,active", "0,0,1,2,0,0,10,0,0,A,active",
                   "0,0,1,2,0,0,10,0,0,B,clear", "0,0,1,2,0,0,10,0,0,A,clear")
        d = source_review(e)
        guide = d["investigation"]
        self.assertEqual((guide["from"], guide["through"]), (3, 3))
        self.assertEqual(guide["source_episode"], {"times": [3, 4], "clear": 6})
        self.assertEqual([c["kind"] for c in guide["checks"]], ["source_alarm"])
        self.assertEqual(guide["checks"][0]["times"], [3])
        self.assertEqual(d["samples"][0]["unknown_writes"], 1)

    def test_recovered_mismatch_is_not_diagnosed_as_a_broken_pump(self):
        d = source_review(replay("0,1,1,2,0,0,10,0,0,,", "0,1,1,2,0,0,10,0,0,,",
                                 "0,0,1,2,0,0,10,0,0,A,active"))
        check = d["investigation"]["checks"][0]
        self.assertEqual(check["kind"], "feedback_timing")
        self.assertEqual(check["times"], [1, 2])
        self.assertIn("agree", check["observation"])
        self.assertIn("measurement", check["next_check"])
        self.assertEqual(d["assessment"]["basis"], "no_verdict")

    def test_active_pump_finding_and_earlier_write_both_need_checks(self):
        d = source_review(replay("0,0,1,2,0,1,10,0,0,,", *["1,0,1,2,0,0,10,0,0,,"]*3,
                                 "1,0,1,2,0,0,10,0,0,A,active"))
        checks = d["investigation"]["checks"]
        self.assertEqual([c["kind"] for c in checks], ["pump_response", "outside_write"])
        self.assertEqual(checks[0]["times"], [2, 3, 4, 5])
        self.assertIn("flow", checks[0]["next_check"])
        self.assertIn("power", checks[0]["next_check"])
        self.assertEqual(checks[1]["device_ties"], [])
        self.assertNotIn("device", checks[1]["observation"].lower())

    def test_distinct_mismatches_and_missing_feedback_are_not_continuous(self):
        d = source_review(replay("0,1,1,2,0,0,10,0,0,,", "0,,1,2,0,0,10,0,0,,",
                                 "1,0,1,2,0,0,10,0,0,A,active"))
        self.assertEqual(d["investigation"]["checks"][0]["times"], [3])

    def test_refresh_preserves_what_was_known_at_the_alarm(self):
        e = recorded("sensor,unknown_writes,new_devices,alarm_code,alarm_state\n"
                     "50,1,,A,active\n48,3,1,A,active\n46,1,0,A,clear\n")
        e.step()
        initial = source_review(e)["investigation"]
        while e.step():
            pass
        latest = source_review(e)["investigation"]
        self.assertEqual(initial["checks"], latest["checks"])
        self.assertEqual(initial["source_episode"], {"times": [1], "clear": None})
        self.assertEqual(latest["source_episode"], {"times": [1, 2], "clear": 3})
        self.assertNotIn("private.csv", json.dumps(latest, allow_nan=False))
