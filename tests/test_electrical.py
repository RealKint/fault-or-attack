"""Electrical faults that look like attacks: a pump relay with welded contacts."""

from __future__ import annotations

import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.config import Config                     # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector, diagnose   # noqa: E402
from fault_or_attack.plant import TankSimulator               # noqa: E402


def first_verdict(records, cfg):
    det = FaultOrAttackDetector(cfg)
    for r in records:
        v = det.observe(r)
        if v and v.label != "UNKNOWN" and r.tick >= cfg.inject_at:
            return v
    return None


class WeldedRelayTests(unittest.TestCase):
    cfg = Config(ticks=400)

    def test_welded_relay_is_a_fault_not_an_attack(self):
        for seed in range(1, 11):
            v, _ = diagnose(TankSimulator(self.cfg, "relay", seed=seed).run(), self.cfg)
            self.assertEqual((v.label, v.culprit), ("FAULT", "Pump will not stop"), f"seed {seed}")
            self.assertIn("breaker", v.action)

    def test_the_tank_really_overfills(self):
        recs = TankSimulator(self.cfg, "relay", seed=1).run()
        self.assertGreaterEqual(max(r.level for r in recs), 99.5)

    def test_command_injection_is_still_an_attack(self):
        for seed in range(1, 11):
            v, _ = diagnose(TankSimulator(self.cfg, "command", seed=seed).run(), self.cfg)
            self.assertEqual(v.label, "ATTACK", f"seed {seed}")

    def test_relay_symptom_after_a_new_network_device_is_an_attack(self):
        """Same symptom, but a never-seen-before device joined the control network just before: not a relay."""
        recs = TankSimulator(self.cfg, "relay", seed=1).run()
        recs = [replace(r, new_devices=1) if r.tick == self.cfg.inject_at - 5 else r for r in recs]
        v = first_verdict(recs, self.cfg)
        self.assertEqual(v.label, "ATTACK")

    def test_transient_relay_clears(self):
        """The relay is replaced (transient fault): afterwards the pump obeys again and the alarm stops."""
        cfg = replace(self.cfg, ticks=900)
        recs = TankSimulator(cfg, "relay", mode="transient", seed=1).run()
        det = FaultOrAttackDetector(cfg)
        late = [det.observe(r) for r in recs][-120:]
        self.assertFalse(any(v and v.culprit == "Pump will not stop" for v in late))


if __name__ == "__main__":
    unittest.main()
