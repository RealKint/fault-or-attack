"""Replay differential timing without altering the plant or its original evidence."""
import csv
from pathlib import Path
import tempfile
import unittest

from fault_or_attack.config import Config
from fault_or_attack.admin.server import build
from fault_or_attack.admin.sources import VISIBLE_FIELDS


def trial(seed, delay, drill=None, skip_feedback=False):
    source = build(Config(), seed=seed)
    if drill:
        source.start_drill(drill, 'permanent', 30, True)
    records = [source.step() for _ in range(90)]
    with tempfile.TemporaryDirectory() as td:
        path = Path(td)/'trial.csv'
        with path.open('w', encoding='utf-8', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=VISIBLE_FIELDS)
            writer.writeheader()
            for i, r in enumerate(records):
                row = {k: getattr(r,k) for k in VISIBLE_FIELDS}
                offset = delay(i) if callable(delay) else delay
                row['pump_feedback'] = None if skip_feedback else records[max(0, i-offset)].pump_feedback
                writer.writerow(row)
        engine = build(Config(), str(path))
    results = {}
    while engine.step() is not None:
        if engine.clock == engine.last_verdict_tick:
            results[engine.clock] = engine.last_verdict
    return results


class FeedbackTests(unittest.TestCase):
    def test_lag_decision_and_later_fault_retain_their_inputs(self):
        from test_console_pilot import recorded
        e = recorded('tick,sensor,pump_cmd,pump_feedback,power_ok\n'
                     + ''.join(f'{400+i},{50-2*i},1,0,1\n' for i in range(5)))
        while e.step(): pass
        d = e.review(e.review_index()[0]['id'])
        self.assertEqual(d['label'],'FAULT')
        self.assertEqual(d['samples'][0]['rules'][0]['rule'],'feedback_timing')
        rule = next(r for r in d['samples'][3]['rules'] if r['rule']=='pump_no_run')
        self.assertEqual((rule['from_tick'],rule['to_tick']),(400,403))
        self.assertIn('sensor',rule['inputs'])

    def test_delay_only(self):
        for lag in (1, 2, 3, lambda i: 2 if 30 <= i < 45 else 0, lambda i: i % 4):
            with self.subTest(lag=lag):
                got = trial(1, lag)
                self.assertEqual({v.label for v in got.values()}, {"UNKNOWN"})
                self.assertIn('feedback', next(iter(got.values())).reason.lower())
        self.assertEqual(trial(1, 0), {})

    def test_early_probe_does_not_mask_fault(self):
        for seed in (22,40):
            got = trial(seed, 2, 'pump')
            self.assertEqual(got[55].culprit, 'Pump failure')
            self.assertFalse(any(v.label == 'ATTACK' for v in got.values()))

    def test_independent_write_survives_late_feedback(self):
        for missing in (True,False):
            got = trial(23, 2, 'command', missing)
            self.assertEqual(got[31].culprit, 'Command injection')
            self.assertFalse(any(v.label == 'ATTACK' for t,v in got.items() if t < 31))

    def test_reported_limit_is_not_a_stuck_sensor(self):
        from test_console_pilot import recorded
        e = recorded('sensor,sensor_b,switch_high,pump_cmd,pump_feedback,power_ok\n'
                     + '100,99.9,1,0,1,1\n'*8)
        while e.step():
            self.assertEqual(e.last_verdict.label, 'UNKNOWN')

    def test_measured_age_is_used(self):
        from test_console_pilot import recorded
        e = recorded('sensor,pump_feedback,pump_cmd,power_ok,feedback_measured_ms,feedback_received_ms,feedback_clock_shared\n'
                     + ''.join(f'{50+i/10},1,0,1,100,2200,1\n' for i in range(5)))
        while e.step():
            self.assertEqual(e.last_verdict.label,'UNKNOWN')
            self.assertIn('2100',e.last_verdict.reason)
