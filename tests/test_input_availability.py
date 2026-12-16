"""Missing inputs stay unknown, and the two-tank planning model.

Ported from Azhan's codex/prototype-evidence branch (tests/test_prototype.py, 2 Dec 2026), keeping the tests for
what was brought across: input availability (signals.py), stricter CSV checks, the seal rule and the two-tank model
(rig_model.py). Added here: the live rig reports "Monitoring incomplete", OPC UA is left as before, and a missing
network record is not treated as a quiet network.
"""

from __future__ import annotations

import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.admin.server import build                       # noqa: E402
from fault_or_attack.admin.sources import CsvSource, RowBuilder, write_sample_csv  # noqa: E402
from fault_or_attack.config import Config, realistic                 # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector, Verdict  # noqa: E402
from fault_or_attack.explanation import explain                      # noqa: E402
from fault_or_attack.plant import TankSimulator                      # noqa: E402
from fault_or_attack.rig_model import CASES, export_rig, run_rig     # noqa: E402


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
        self.assertEqual({i.label for i in engine.log.items}, {"UNKNOWN"})
        inc = engine.log.items[0]
        self.assertEqual(inc.culprit, "Monitoring incomplete")
        for name in ("pump_feedback", "outflow", "power_ok", "packets"):
            self.assertIn(name, inc.reason)
        self.assertNotIn("pump_cmd", inc.reason, "a column that is present is not reported missing")

    def test_it_incident_cannot_get_all_clear_without_network_monitoring(self):
        engine = self.playback("sensor,it_alert\n" + "50.1,1\n50.2,1\n" * 50)
        self.assertNotIn("IT", {i.label for i in engine.log.items})
        self.assertEqual(engine.state()["headline"]["label"], "UNKNOWN")

    def test_blank_feedback_cells_disable_the_check(self):
        engine = self.playback("sensor,pump_cmd,pump_feedback,power_ok\n" + "50.1,1,,1\n50.2,1,,1\n" * 15)
        self.assertNotIn("Pump failure", {i.culprit for i in engine.log.items})

    def test_pid_position_without_command_does_not_crash_or_invent_control(self):
        engine = self.playback("sensor,valve_pos\n" + "50.1,50\n50.2,50\n" * 15, realistic(Config()))
        self.assertNotIn("ATTACK", {i.label for i in engine.log.items})

    def test_real_foreign_write_is_still_reported_with_other_inputs_missing(self):
        engine = self.playback("sensor,unknown_writes\n50.1,1\n")
        self.assertEqual(engine.state()["headline"]["label"], "ATTACK")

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

    def test_missing_network_record_is_not_a_quiet_network(self):
        # A pump that keeps running after OFF: with a network log showing nothing, a welded relay (FAULT); with no
        # network log at all, the network is not known to be quiet, so it is not excused as a fault.
        rows = "".join(f"50.{i % 9},{1 if i < 5 else 0},1,1\n" for i in range(20))
        without = self.playback("sensor,pump_cmd,pump_feedback,power_ok\n" + rows)
        self.assertNotIn("Pump will not stop", {i.culprit for i in without.log.items})
        # ... and a missing log is not evidence of an attack either: the answer is UNKNOWN, still with the safe action.
        self.assertEqual({i.label for i in without.log.items}, {"UNKNOWN"})
        stuck = [i for i in without.log.items if i.culprit == "Pump will not stop, cause unclear"]
        self.assertTrue(stuck)
        self.assertNotIn("foreign activity", stuck[0].reason)
        self.assertIn("breaker", stuck[0].action)
        self.assertEqual(without.log.headline().culprit, "Pump will not stop, cause unclear",
                         "the running pump is the headline, not the missing log")
        rows_net = "".join(f"50.{i % 9},{1 if i < 5 else 0},1,1,4,0,0\n" for i in range(20))
        with_net = self.playback("sensor,pump_cmd,pump_feedback,power_ok,packets,unknown_writes,new_devices\n"
                                 + rows_net)
        self.assertIn("Pump will not stop", {i.culprit for i in with_net.log.items})

    def test_network_evidence_still_makes_a_pump_that_will_not_stop_an_attack(self):
        # One foreign write in an otherwise blank network log is real evidence, so the answer stays ATTACK.
        cfg = Config()
        builder, detector = RowBuilder(cfg, track_inputs=True), FaultOrAttackDetector(cfg)
        for i in range(20):
            row = {"sensor": 50 + (i % 9) / 10, "pump_cmd": i < 5, "pump_feedback": True, "power_ok": True}
            if i == 8:
                row["unknown_writes"] = 1
            v = detector.observe(builder.build(row, i))
        self.assertEqual((v.label, v.culprit), ("ATTACK", "Unauthorised pump control"))
        self.assertIn("foreign activity", v.reason)

    def test_full_sample_preserves_simulator_verdicts(self):
        # A CSV with every column gives exactly the same answers as the simulator itself.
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

    def test_evidence_log_records_unmeasured_inputs_as_blank(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.csv"
            path.write_text("sensor,pump_cmd\n" + "50.1,1\n50.2,1\n" * 15, encoding="utf-8")
            engine = build(Config(), str(path), log_dir=Path(directory) / "logs")
            while engine.step() is not None:
                pass
            readings = [json.loads(x) for x in engine.evidence.path.read_text(encoding="utf-8").splitlines()]
            reading = next(e for e in readings if e["kind"] == "reading")
            self.assertIsNone(reading["pump_feedback"], "not measured: blank, not the default")
            self.assertIsNone(reading["packets"])
            self.assertEqual(reading["pump_cmd"], True)


class LiveSourceTests(unittest.TestCase):
    def test_live_rig_without_feedback_or_outflow_says_monitoring_incomplete(self):
        # The 10 Dec 2026 rig measurement: with only a level and the pump command, a leak, drift or spoof gave no
        # answer at all. Now the console says so instead of staying silent.
        cfg = Config()
        builder = RowBuilder(cfg, track_inputs=True)                 # what rig.RigSource uses
        detector = FaultOrAttackDetector(cfg)
        verdicts = [detector.observe(builder.build({"sensor": 50.0 + 0.1 * (i % 3), "pump_cmd": True,
                                                    "packets": 4, "unknown_writes": 0, "new_devices": 0}, i))
                    for i in range(30)]
        self.assertTrue(verdicts[-1] is not None and verdicts[-1].culprit == "Monitoring incomplete", verdicts[-1])
        self.assertIn("outflow", verdicts[-1].reason)
        self.assertIn("pump_feedback", verdicts[-1].reason)

    def test_untracked_sources_behave_as_before(self):
        # OPC UA does not track inputs (it never sees new_devices): a healthy reading stays silent.
        cfg = Config()
        builder = RowBuilder(cfg)
        detector = FaultOrAttackDetector(cfg)
        sim = TankSimulator(cfg, None, backup_sensor=True)
        for rec in sim.run()[:60]:
            row = {k: getattr(rec, k) for k in ("sensor", "sensor_b", "pump_cmd", "pump_feedback", "outflow",
                                                "power_ok", "packets", "unknown_writes", "switch_high", "switch_low")}
            built = builder.build(row, rec.tick)
            self.assertIsNone(built.observed_fields)
            v = detector.observe(built)
            self.assertTrue(v is None or v.culprit != "Monitoring incomplete")


class AssessmentTests(unittest.TestCase):
    """explanation.py (Azhan's, extended): what an answer rests on, without presenting suspicion as confirmation."""

    def setUp(self):
        self.record = TankSimulator().step()

    def test_suspicion_is_explained_without_being_presented_as_confirmation(self):
        a = explain(Verdict(0, "ATTACK", "Disguised attack", "fault after a new device"), self.record)
        self.assertEqual(a["basis"], "contextual_suspicion")
        self.assertTrue(a["alternatives"])
        self.assertTrue(a["summary"].startswith("Suspected cause"))
        self.assertIn("not a measured probability", a["confidence_note"])

    def test_each_kind_of_evidence_has_its_own_basis(self):
        cases = {("ATTACK", "Command injection"): "recorded_foreign_write",
                 ("ATTACK", "Alarm suppression"): "recorded_dcs_log",
                 ("ATTACK", "Password guessing on the DCS"): "recorded_dcs_log",
                 ("HUMAN", "Manual action during maintenance"): "maintenance_context",
                 ("IT", "Office IT hit, plant fine"): "no_monitored_ot_anomaly",
                 ("UNKNOWN", "Monitoring incomplete"): "insufficient_evidence",
                 ("FAULT", "Leak"): "matching_signal_pattern"}
        for (label, culprit), basis in cases.items():
            with self.subTest(culprit=culprit):
                a = explain(Verdict(0, label, culprit, "why"), self.record)
                self.assertEqual(a["basis"], basis)
                self.assertTrue(a["basis_text"])
                self.assertTrue(a["next_checks"])

    def test_no_verdict_is_not_an_all_clear(self):
        a = explain(None, self.record)                          # simulator without sensor B: coverage is limited
        self.assertIn("not an all-clear", a["summary"])
        full = TankSimulator(backup_sensor=True).step()
        self.assertIn("does not prove", explain(None, full)["summary"])

    def test_missing_inputs_are_named_in_the_report(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "input.csv"
            path.write_text("sensor,pump_cmd\n" + "50.1,1\n50.2,1\n" * 15, encoding="utf-8")
            engine = build(Config(), str(path))
            while engine.step() is not None:
                pass
            page = engine.report_html(engine.log.items[0].id)
        self.assertIn("3. What this answer rests on", page)
        self.assertIn("Not enough evidence for a firm answer", page)
        self.assertIn("Not being measured when this report was made", page)
        self.assertIn("pump_feedback", page)

    def test_simulated_attack_report_shows_basis_and_other_causes(self):
        cfg = Config()
        engine = build(cfg)
        engine.source.start_drill("command", lead=150)
        for _ in range(500):
            engine.step()
        attack = [i for i in engine.log.items if i.label == "ATTACK"][0]
        page = engine.report_html(attack.id)
        self.assertIn("A recorded write from a host that is not the controller", page)
        self.assertIn("Other possible causes", page)
        self.assertIn("All the main inputs were being measured", page)


class RigModelTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
