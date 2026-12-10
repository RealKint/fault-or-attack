"""Human error during maintenance (the HUMAN answer), from the 10 Dec 2026 industry review: work done without
isolation tags is a frequent cause of unexpected trips, and must not be reported as a cyberattack."""

from __future__ import annotations

import sys
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.config import Config, realistic            # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector      # noqa: E402
from fault_or_attack.learning import learn_from_normal          # noqa: E402
from fault_or_attack.plant import TankSimulator                 # noqa: E402
from fault_or_attack.scenarios import KNOWN_SCENARIOS           # noqa: E402

SEEDS = range(1, 11)


def first_firm(cfg: Config, key: str, seed: int, tweak=None):
    """The detector's first answer that is not an early warning, or None."""
    sim = TankSimulator(cfg, key, "permanent", True, seed)
    det = FaultOrAttackDetector(cfg)
    for _ in range(cfg.ticks):
        rec = sim.step()
        if tweak:
            tweak(rec)
        v = det.observe(rec)
        if v and v.label != "UNKNOWN":
            return v
    return None


class HumanErrorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        base = replace(Config(), ticks=400, inject_at=150)
        cls.plants = {"simple": base, "realistic": replace(learn_from_normal(realistic(Config())), ticks=400,
                                                            inject_at=150)}

    def test_scenario_is_registered_as_human(self):
        self.assertEqual(KNOWN_SCENARIOS["human_error"].kind, "HUMAN")

    def test_manual_action_during_maintenance_is_human_on_both_plants(self):
        for name, cfg in self.plants.items():
            for seed in SEEDS:
                v = first_firm(cfg, "human_error", seed)
                self.assertIsNotNone(v, f"{name} seed {seed}: no answer")
                self.assertEqual((v.label, v.culprit), ("HUMAN", "Manual action during maintenance"),
                                 f"{name} seed {seed}")
                self.assertIn("crew", v.action)
                self.assertNotIn("BruCERT", v.action.split("If network")[0])   # not a cyber report

    def test_the_same_action_with_no_work_order_is_still_physical(self):
        for name, cfg in self.plants.items():
            for seed in SEEDS:
                v = first_firm(cfg, "hand_valve", seed)
                self.assertEqual(v.label, "PHYSICAL", f"{name} seed {seed}: {v}")

    def test_network_evidence_keeps_it_an_attack(self):
        """An attacker cannot hide behind a maintenance window: a never-seen-before device on the network while the
        crew works means the 'manual action' is treated as an attack."""
        cfg = self.plants["simple"]

        def new_device_before(rec):
            if rec.tick == cfg.inject_at - 10:
                rec.new_devices = 1
        for seed in SEEDS:
            v = first_firm(cfg, "human_error", seed, new_device_before)
            self.assertEqual(v.label, "ATTACK", f"seed {seed}: {v}")

    def test_equipment_faults_without_maintenance_are_unchanged(self):
        cfg = self.plants["simple"]
        for seed in SEEDS:
            self.assertEqual(first_firm(cfg, "relay", seed).culprit, "Pump will not stop")
            self.assertEqual(first_firm(cfg, "valve", seed).label, "FAULT")
            self.assertEqual(first_firm(cfg, "maint_leak", seed).culprit, "Leak")

    def test_confidence_counts_the_work_order(self):
        v = first_firm(self.plants["simple"], "human_error", 1)
        self.assertTrue(any(e.startswith("Hard-wired") and "work order" in e for e in v.evidence), v.evidence)


if __name__ == "__main__":
    unittest.main()
