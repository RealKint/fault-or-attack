"""Exact level cycles in a 1 Hz export can be consistent with the pump."""
import unittest

from fault_or_attack.admin.engine import Engine
from fault_or_attack.admin.incidents import IncidentLog
from fault_or_attack.admin.server import build
from fault_or_attack.admin.sources import CsvSource
from fault_or_attack.config import Config


def cycle(cfg, *, motor_stops=False, missing_flow=False):
    rows = ["tick,sensor,sensor_b,pump_cmd,pump_feedback,power_ok,outflow,packets,new_devices,unknown_writes"]
    level = 40
    for idx in range(40):
        on = idx % 20 < 10
        motor = int(on and not (motor_stops and idx == 26))
        demand = "" if missing_flow else cfg.demand
        rows.append(f"{700+idx},{round(level)},{round(level)},{motor},{motor},1,{demand},10,0,0")
        level += cfg.pump_flow * on - cfg.demand
    source = CsvSource("P-202", cfg, recording="\n".join(rows).encode())
    engine = Engine(source, cfg, IncidentLog())
    while engine.step():
        pass
    return engine


class RepeatedCycleTests(unittest.TestCase):
    def test_healthy_repeat_with_exact_or_rounded_levels(self):
        for cfg in (Config(sensor_noise=0), Config(), Config(pump_flow=3, demand=1.5),
                    Config(pump_flow=3, demand=1.5, sensor_noise=0)):
            with self.subTest(noise=cfg.sensor_noise, flow=cfg.pump_flow):
                self.assertEqual(cycle(cfg).review_index(), [])

    def test_missing_outflow_cannot_corroborate_replay(self):
        engine = cycle(Config(), missing_flow=True)
        self.assertEqual({i.culprit for i in engine.log.items}, {"Monitoring incomplete"})

    def test_gap_during_higher_priority_finding_breaks_match_streak(self):
        rows = ["tick,sensor,pump_cmd,pump_feedback,power_ok,outflow,packets,new_devices,unknown_writes"]
        for idx in range(42):
            # After a gap, the last eight levels match the next expected window.
            # The intervening writes took precedence over the replay rule.
            phase = (idx if idx < 31 else idx - 10) % 20
            level = "" if 31 <= idx <= 33 else 40 + 2 * min(phase, 20 - phase)
            on = int(phase < 10)
            rows.append(f"{700+idx},{level},{on},{on},1,2,10,0,{int(31 <= idx <= 40)}")
        cfg = Config()
        engine = Engine(CsvSource("P-202", cfg, recording="\n".join(rows).encode()), cfg, IncidentLog())
        while engine.step():
            pass
        self.assertEqual(engine.detector.replay_streak, 1)
        self.assertNotIn("Replay attack", [i.culprit for i in engine.log.items])

    def test_repeat_contradicting_flow_retains_source_times_and_inputs(self):
        engine = cycle(Config(), motor_stops=True)
        case = next(i for i in engine.log.items if i.culprit == "Replay attack")
        self.assertEqual((case.label, case.first_tick), ("ATTACK", 32))
        sample = engine.review(case.review_id)["samples"][31]
        original, current = [r for r in sample["rules"] if r["rule"].startswith("replay")]
        self.assertEqual(original["inputs"], ["sensor"])
        self.assertTrue({"sensor", "pump_feedback", "outflow"} <= set(current["inputs"]))
        for rule in (original, current):
            self.assertIn(f'{rule["from_tick"]}-{rule["to_tick"]}', sample["findings"][0]["reason"])

    def test_simulator_replay_still_detected(self):
        engine = build(Config())
        engine.start_drill("replay", "permanent", 40, True)
        for _ in range(100):
            engine.step()
            if any(r["rule"] == "replay" for r in engine.detector.rule_trace):
                self.assertEqual(engine.last_verdict.label, "ATTACK")
                return
        self.fail("No repeated sequence detected in the simulator replay")
