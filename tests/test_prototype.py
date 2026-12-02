"""Input loss, misleading context and mass accounting for the software-only bench."""

from __future__ import annotations

import csv
import json
import tempfile
import unittest
from pathlib import Path

from fault_or_attack.admin.server import build
from fault_or_attack.admin.sources import CsvSource, write_sample_csv
from fault_or_attack.config import Config, realistic
from fault_or_attack.explanation import explain
from fault_or_attack.detector import FaultOrAttackDetector, Verdict
from fault_or_attack.plant import TankSimulator
from fault_or_attack.rig import CASES, export_rig, run_rig


class RecordedEvidenceTests(unittest.TestCase):
    def playback(self, text, cfg=None):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.csv"
            path.write_text(text, encoding="utf-8")
            engine = build(cfg or Config(), str(path))
            while engine.step() is not None:
                pass
            return engine

    def test_missing_feedback_is_neither_on_nor_off_evidence(self):
        engine = self.playback("sensor,pump_cmd\n" + "50.1,1\n50.2,1\n" * 15)
        state = engine.state()
        self.assertIsNone(state["plant"]["pump_feedback"])
        self.assertIsNone(state["plant"]["packets"])
        self.assertIsNone(state["trend"][-1]["fb"])
        self.assertEqual({i.label for i in engine.log.items}, {"UNKNOWN"})
        self.assertEqual(state["assessment"]["coverage"]["status"], "limited")
        self.assertIn("Monitoring incomplete", [i.culprit for i in engine.log.items])

    def test_it_incident_cannot_get_all_clear_without_network_monitoring(self):
        engine = self.playback("sensor,it_alert\n" + "50.1,1\n50.2,1\n" * 50)
        self.assertNotIn("IT", {i.label for i in engine.log.items})
        self.assertEqual(engine.state()["headline"]["label"], "UNKNOWN")

    def test_blank_feedback_cells_disable_the_check(self):
        engine = self.playback("sensor,pump_cmd,pump_feedback,power_ok\n" + "50.1,1,,1\n50.2,1,,1\n" * 15)
        self.assertNotIn("Pump failure", {i.culprit for i in engine.log.items})
        self.assertIsNone(engine.state()["plant"]["pump_feedback"])

    def test_pid_position_without_command_does_not_crash_or_invent_control(self):
        engine = self.playback("sensor,valve_pos\n" + "50.1,50\n50.2,50\n" * 15, realistic(Config()))
        self.assertNotIn("ATTACK", {i.label for i in engine.log.items})

    def test_real_foreign_write_is_still_reported_with_other_inputs_missing(self):
        engine = self.playback("sensor,unknown_writes\n50.1,1\n")
        self.assertEqual(engine.state()["headline"]["label"], "ATTACK")
        self.assertEqual(engine.state()["assessment"]["basis"], "recorded_foreign_write")

    def test_valve_tracking_works_without_inputs_for_copying_the_control_law(self):
        engine = self.playback("sensor,valve_cmd,valve_pos,power_ok\n" + "50.1,0,50,1\n50.2,0,50,1\n" * 15,
                               realistic(Config()))
        self.assertIn("Valve not following command", {i.culprit for i in engine.log.items})

    def test_a_fresh_seal_mismatch_requires_two_matching_observations(self):
        engine = self.playback("sensor,seal_cmd,seal_open\n50.1,0,1\n50.2,1,0\n")
        self.assertNotIn("Seal not following command", {i.culprit for i in engine.log.items})

    def test_known_tamper_does_not_imply_unplanned_work_when_work_orders_missing(self):
        engine = self.playback("sensor,tamper\n50.1,1\n50.2,1\n")
        self.assertNotIn("PHYSICAL", {i.label for i in engine.log.items})

    def test_full_sample_preserves_simulator_verdicts(self):
        cfg = Config(ticks=160)
        for case in (None, "leak", "spoof", "command", "dos", "stealth"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "input.csv"
                write_sample_csv(str(path), cfg, case, backup=True)
                src = CsvSource(str(path), cfg)
                baseline = FaultOrAttackDetector(cfg)
                expected = [baseline.observe(r) for r in TankSimulator(cfg, case, backup_sensor=True).run()]
                detector = FaultOrAttackDetector(cfg)
                for want in expected:
                    got = detector.observe(src.next())
                    self.assertEqual(None if got is None else (got.label, got.culprit),
                                     None if want is None else (want.label, want.culprit))

    def test_bad_numeric_inputs_have_line_and_column_errors(self):
        for column, value in (("packets", "-1"), ("new_devices", "1.5"), ("pump_cmd", "2"),
                              ("sensor", "1e999"), ("sensor", "101")):
            text = f"sensor,{column}\n50,{value}\n" if column != "sensor" else f"sensor\n{value}\n"
            with self.subTest(column=column, value=value):
                with self.assertRaisesRegex(ValueError, "line 2, column"):
                    self.playback(text)

    def test_duplicate_columns_and_nonsecond_timing_are_rejected(self):
        for text in ("sensor,sensor\n50,50\n", "tick,sensor\n0,50\n2,49\n",
                     "tick,sensor\n0,50\n0,49\n", "tick,sensor\n,50\n"):
            with self.subTest(text=text), self.assertRaises(ValueError):
                self.playback(text)

    def test_case_report_separates_simulation_truth_and_missing_values(self):
        engine = build(Config())
        engine.step()
        report = engine.case_report()
        self.assertNotIn("real", report["inputs"])
        self.assertIn("main_percent", report["simulation_truth"])
        recorded = self.playback("sensor\n50.1\n").case_report()
        self.assertIsNone(recorded["simulation_truth"])
        self.assertIsNone(recorded["inputs"]["unknown_writes"])
        json.dumps(recorded, allow_nan=False)


class RigTests(unittest.TestCase):
    def test_every_model_case_uses_the_expected_diagnostic_category(self):
        expected = {"normal": None, "leak": "FAULT", "manual": "PHYSICAL", "command": "ATTACK",
                    "unexplained": None, "planned": None, "stuck": "FAULT"}
        for case, label in expected.items():
            with self.subTest(case=case):
                result = run_rig(case)
                first = result["first_firm_verdict"]
                self.assertEqual(first["label"] if first else None, label)
                if first:
                    self.assertGreaterEqual(first["tick"], result["inject_at"])
                if case == "unexplained":
                    labels = {f["verdict"]["label"] for f in result["frames"] if f["verdict"]}
                    self.assertEqual(labels, {"UNKNOWN"})
                if case in ("normal", "planned"):
                    self.assertFalse(any(f["verdict"] for f in result["frames"]))

    def test_no_water_is_created_or_destroyed(self):
        for seed in (1, 7):
            for capacity in (0.5, 2, 5):
                for case in CASES:
                    with self.subTest(seed=seed, capacity=capacity, case=case):
                        result = run_rig(case, ticks=240, seed=seed, capacity_l=capacity)
                        self.assertLess(result["max_mass_error_l"], 1e-10)
                        for frame in result["frames"]:
                            truth = frame["simulation_truth"]
                            self.assertTrue(0 <= truth["main_l"] <= capacity + 1e-12)
                            self.assertTrue(0 <= truth["reservoir_l"] <= capacity + 1e-12)
                            self.assertGreaterEqual(truth["tray_l"], -1e-12)

    def test_model_verdicts_can_be_reproduced_from_measured_inputs(self):
        # Changing the exported hidden truth must not affect replayed diagnoses.
        for case in CASES:
            result = run_rig(case)
            with self.subTest(case=case), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "rig.csv"
                with path.open("w", newline="") as file:
                    writer = csv.DictWriter(file, ["tick", *result["frames"][0]["inputs"]])
                    writer.writeheader()
                    for frame in result["frames"]:
                        frame["simulation_truth"]["main_percent"] = -999
                        writer.writerow({"tick": frame["tick"], **frame["inputs"]})
                source = CsvSource(str(path), Config(**result["detector_config"]))
                detector = FaultOrAttackDetector(source.cfg)
                for frame in result["frames"]:
                    got = detector.observe(source.next())
                    want = frame["verdict"]
                    self.assertEqual(None if got is None else (got.label, got.culprit, got.reason),
                                     None if want is None else (want["label"], want["culprit"], want["reason"]))

    def test_export_identifies_detector_and_assumptions(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "rig.json"
            export_rig(path)
            report = json.loads(path.read_text())
            self.assertIn("FaultOrAttackDetector", report["verdict_source"])
            self.assertEqual(set(report["cases"]), set(CASES))
            self.assertTrue(report["assumptions"])

    def test_suspicion_is_explained_without_being_presented_as_confirmation(self):
        record = TankSimulator().step()
        explanation = explain(Verdict(0, "ATTACK", "Disguised attack", "fault after a new device"), record)
        self.assertEqual(explanation["basis"], "contextual_suspicion")
        self.assertTrue(explanation["alternatives"])
        self.assertIn("not a measured probability", explanation["confidence_note"])


if __name__ == "__main__":
    unittest.main()
