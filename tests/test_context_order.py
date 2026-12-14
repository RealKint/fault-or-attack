"""Evidence recorded after a symptom cannot explain its onset by timing alone."""

import unittest

from test_console_pilot import recorded


def pump_run(**events):
    # The mismatch starts at source tick 402. Without synchronised feedback,
    # the falling level supports a pump fault only at tick 405.
    header = ("tick,sensor,sensor_b,pump_cmd,pump_feedback,power_ok,outflow,packets,"
              "new_devices,unknown_writes,door,work_order,it_alert\n")
    rows = []
    for t in range(400, 411):
        level = 60 - 2 * (t - 400)
        flags = [int(t in events.get(field, ())) for field in
                 ("new_devices", "unknown_writes", "door", "work_order", "it_alert")]
        rows.append(",".join(map(str, [t, level, level, int(t >= 402), 0, 1, 2, 10, *flags])))
    engine = recorded(header + "\n".join(rows))
    results = {}
    while (sample := engine.step()) is not None:
        results[sample.tick] = (engine.state()["current_findings"], engine.detector.rule_trace)
    return results


class ContextOrderTests(unittest.TestCase):
    def test_context_at_or_after_first_symptom_does_not_relabel_it(self):
        for field in ("new_devices", "door", "it_alert"):
            for tick in (402, 404, 408):
                with self.subTest(context=field, tick=tick):
                    results = pump_run(**{field: [tick]})
                    self.assertEqual(results[402][0][0]["label"], "UNKNOWN")
                    for t in range(405, 411):
                        current, trace = results[t]
                        self.assertEqual(current[0]["culprit"], "Pump failure")
                        self.assertFalse(any(r["rule"].endswith("_context") for r in trace))
                    if tick == 402:
                        self.assertIn("order", current[0]["reason"].lower())

    def test_earlier_context_uses_fixed_source_times_and_cannot_prove_interference(self):
        for field, context, label in (("new_devices", "network_context", "ATTACK"),
                                      ("door", "access_context", "PHYSICAL"),
                                      ("it_alert", "office_context", "ATTACK")):
            with self.subTest(context=field):
                results = pump_run(**{field: [400, 407]})
                for t in (405, 410):
                    current, trace = results[t]
                    finding = current[0]
                    self.assertEqual(finding["label"], label)
                    self.assertNotEqual(finding["confidence"], "High")
                    self.assertIn("400", finding["reason"])
                    self.assertIn("402", finding["reason"])
                    self.assertEqual(next(r["from_tick"] for r in trace if r["rule"] == context), 400)

    def test_direct_write_survives_late_device_and_it_context(self):
        results = pump_run(it_alert=[406], new_devices=[407], unknown_writes=[408])
        current, trace = results[408]
        self.assertEqual(current[0]["culprit"], "Command injection")
        self.assertTrue(any(r["rule"] == "foreign_writes" for r in trace))

    def test_simultaneous_device_and_it_alert_do_not_establish_spread(self):
        results = pump_run(it_alert=[402], new_devices=[402])
        self.assertEqual(results[402][0][0]["label"], "UNKNOWN")
        self.assertEqual(results[410][0][0]["culprit"], "Pump failure")

    def test_seal_trace_cites_the_visit_before_the_first_mismatch(self):
        header = "tick,sensor,seal_cmd,seal_open,door,work_order,new_devices,unknown_writes\n"
        for first, expected in ((100, "PHYSICAL"), (112, "UNKNOWN")):
            with self.subTest(first=first):
                rows = [f"{t},{60-t/10},0,{int(t >= 112)},{int(t in (first, 113))},0,0,0"
                        for t in range(100, 115)]
                engine = recorded(header + "\n".join(rows))
                while engine.step() is not None:
                    pass
                self.assertEqual(engine.last_verdict.label, expected)
                if expected == "PHYSICAL":
                    rule = next(r for r in engine.detector.rule_trace if r["rule"] == "seal_position")
                    self.assertEqual(rule["from_tick"], first)
