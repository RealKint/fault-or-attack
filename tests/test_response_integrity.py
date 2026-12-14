"""Regression cases for evidence behind a possible replay."""
from dataclasses import replace
from types import SimpleNamespace
import unittest

from fault_or_attack.config import Config, realistic
from fault_or_attack.detector import FaultOrAttackDetector, diagnose
from fault_or_attack.plant import TankSimulator


class ResponseIntegrityTests(unittest.TestCase):
    def test_larger_fall_is_not_a_missing_pump_response(self):
        d = FaultOrAttackDetector(Config())
        d.h = [SimpleNamespace(tick=t, probe=t in (1, 2)) for t in range(4)]
        d.res = [None, 0, 4, 4]
        d._check_probe()
        self.assertEqual(list(d.probe_results), [True])
        d.res = [None, 0, -4, -4]
        d._check_probe()
        self.assertFalse(d.probe_results)
        self.assertFalse(d.probe_ranges)
        self.assertIsNone(d._probe_echo())

    def test_pid_signed_difference_after_removing_baseline(self):
        cfg = replace(realistic(Config()), probe_bracket=3, probe_tail=0)
        for residual, expected in [(5, [True]), (0, [False]), (-5, [])]:
            with self.subTest(residual=residual):
                d = FaultOrAttackDetector(cfg)
                d.h = [SimpleNamespace(tick=t, probe=t == 4, sensor=30 + t,
                                       valve_pos=10 if t == 5 else 50) for t in range(9)]
                d.pending_probe = (4, 4)
                d.res = [None] + [-1] * 8
                d.res[5] += residual
                d._check_probe_pid()
                self.assertEqual(list(d.probe_results), expected)
                self.assertEqual(len(d.probe_log), len(expected))
                self.assertEqual(d._probe_echo() is not None, residual == 5)

    def test_intermittent_freeze_and_excess_loss(self):
        cfg = replace(realistic(Config()), flatline_ticks=9, replay_match=10,
                      flat_runs_limit=4, link_limit=0.3659623204601481)
        for cause, seed in [('stuck', 9), ('stuck', 10), ('stuck', 11), ('leak', 4), ('drift', 10)]:
            with self.subTest(cause=cause, seed=seed):
                records = TankSimulator(cfg, cause, 'intermittent', False, seed).run()
                verdict, _ = diagnose(records, cfg)
                self.assertIn(verdict.label, ('FAULT', 'UNKNOWN'))
                if cause == 'stuck':
                    self.assertEqual(verdict.label, 'FAULT')
