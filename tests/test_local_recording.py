"""Offline review intake must preserve exactly what the operator selected."""
from hashlib import sha256
import json
import unittest
from unittest.mock import patch

from fault_or_attack.admin.intake import inspect_csv, prepare, review_site, MAX_ROWS, MAX_BYTES


DATA = b"""At,Unit,Start,Run,Alarm,State,Door,Noise
2026-12-12T09:00:00+08:00,P-2,1,1,,,0,900
2026-12-12T09:00:01+08:00,P-2,0,1,,,0,901
2026-12-12T09:00:02+08:00,P-2,0,1,,,0,902
2026-12-12T09:00:03+08:00,P-2,0,0,Stop discrepancy,active,0,903
2026-12-12T09:00:04+08:00,P-2,0,0,Stop discrepancy,clear,1,904
"""
MAPPING = {"timestamp":"At","equipment_tag":"Unit","pump_cmd":"Start","pump_feedback":"Run",
           "source_alarm":"Alarm","alarm_state":"State","door":"Door"}
OPTIONS = {"site":"Depot 4", "tag":"P-2", "name":"Utility pump", "mode":"evidence","columns":MAPPING}
SETTINGS = {"pump_flow":4,"demand":2,"normal_packets":10,"sensor_noise":0.3,"low_alarm":15,"high_alarm":85}


class IntakeTests(unittest.TestCase):
    def test_plain_preview_and_coverage(self):
        header = inspect_csv(DATA)
        self.assertEqual(header["headers"], DATA.decode().splitlines()[0].split(","))
        self.assertEqual(header["first"][1], "P-2")
        summary = prepare(DATA, OPTIONS).summary
        self.assertEqual(summary["rows"], 5)
        self.assertEqual(summary["times"], ["2026-12-12T09:00:00+08:00", "2026-12-12T09:00:04+08:00"])
        self.assertEqual(summary["present"]["pump_feedback"], 5)
        self.assertEqual(summary["present"]["source_alarm"], 2)
        self.assertEqual(summary["source_alarms"], 1)
        self.assertEqual(summary["mismatch_samples"], 2)
        self.assertEqual(summary["ignored"], ["Noise"])
        self.assertNotIn("sensor",summary["present"])
        self.assertEqual(summary["recording_sha256"], sha256(DATA).hexdigest())

    def test_never_calls_detector_in_evidence_mode(self):
        with patch("fault_or_attack.admin.engine.FaultOrAttackDetector.observe", side_effect=AssertionError):
            site = review_site(prepare(DATA, OPTIONS))
        e = site.engines["P-2"]
        state = e.state()
        self.assertTrue(e.finished)
        self.assertEqual(state["assessment"]["basis"], "recorded_only")
        self.assertIsNone(state["plant"]["sensor"])
        self.assertIsNone(state["plant"]["power_ok"])
        self.assertIsNone(state["plant"]["packets"])
        self.assertEqual(state["rules"], [])
        self.assertEqual(state["config"], {"control": None})
        self.assertIsNone(e.log.log_path)
        self.assertEqual(len(e.log.items), 0)
        self.assertEqual(len(e.review_index()), 1)
        d = e.review(e.review_index()[0]["id"])
        self.assertEqual(d["profile"]["mode"], "evidence")
        self.assertIsNone(d["profile"]["settings"])
        self.assertEqual(d["assessment"]["basis"], "recorded_only")
        self.assertEqual(d["investigation"]["checks"][0]["times"], [2,3])
        self.assertEqual(d["investigation"]["source_episode"]["clear"], 5)
        self.assertIsNone(d["first_finding"])
        self.assertEqual(d["samples"][2]["metadata"]["timestamp"], "2026-12-12T09:00:02+08:00")
        self.assertNotIn("904",json.dumps(d["samples"]))

    def test_alarm_free_recording_supports_neutral_reference(self):
        raw = b"tick,sensor,unknown_writes\n80,45,0\n81,46,0\n82,47,1\n"
        options = dict(OPTIONS, columns={"tick":"tick","sensor":"sensor","unknown_writes":"unknown_writes"})
        p = prepare(raw,options)
        self.assertEqual(p.summary["source_alarms"],0)
        site=review_site(p, focus=2)
        e=site.engines["P-2"]
        self.assertEqual(e.alarms,0)
        d=e.review(e.review_index()[0]["id"])
        self.assertEqual((d["label"], d["anchor"], d["count"]),("REFERENCE", 2, 0))
        self.assertIsNone(d["first_source_alarm"])
        self.assertFalse(any(c["kind"]=="outside_write" for c in d["investigation"]["checks"]))
        self.assertEqual(d["first_observed"],None)
        self.assertEqual(d["samples"][-1]["unknown_writes"],1)
        for bad in (-1,0,4,True,1.5,"3"):
            with self.subTest(focus=bad), self.assertRaises(ValueError):
                review_site(prepare(raw,options),focus=bad)
        e2=review_site(prepare(raw, options)).engines["P-2"]
        self.assertEqual(e2.review_index()[0]["anchor"],3)

    def test_unselected_headers_do_not_reappear_as_evidence(self):
        data=b"tick,sensor,unknown_writes,new_devices\n100,50,9,8\n"
        opts=dict(OPTIONS,columns={"tick":"tick","sensor":"sensor"})
        p=prepare(data,opts)
        e=review_site(p).engines["P-2"]
        self.assertIsNone(e.state()["plant"]["unknown_writes"])
        self.assertIsNone(e.state()["plant"]["new_devices"])
        self.assertEqual(p.summary["ignored"],["unknown_writes","new_devices"])

    def test_profiled_mode_runs_detector_and_keeps_source_coverage(self):
        raw=b"sec,LT,Write\n110,45,1\n111,,0\n112,46,0\n"
        opts=dict(OPTIONS,mode="detector",settings=SETTINGS,columns={"tick":"sec","sensor":"LT","unknown_writes":"Write"})
        p=prepare(raw,opts)
        self.assertEqual(p.summary["present"]["sensor"],2)
        e=review_site(p).engines["P-2"]
        self.assertTrue(any(i.culprit=="Command injection" for i in e.log.items))
        self.assertEqual(e.profile["settings"],SETTINGS)
        self.assertEqual(e.profile["recording_sha256"],sha256(raw).hexdigest())
        self.assertIsNone(e.state()["trend"][1]["sensor"])
        self.assertIsNone(e.state()["metadata"]["timestamp"])

    def test_no_inferred_identity_no_unchecked_settings(self):
        for bad in (dict(tag="P-3"),dict(name=" "),dict(site=""),dict(tag="aux"),dict(tag="../local"),
                    dict(mode=""),dict(mode="detector"),dict(settings=SETTINGS), dict(fake=1),dict(columns=[]),
                    dict(mode="detector",settings=SETTINGS),dict(columns={"timestamp":"At"}),
                    dict(columns={"timestamp":"At","sensor":"missing"}),dict(columns={"sensor":"Start"}),
                    dict(columns={**MAPPING, "new_devices":"Start"}),dict(columns={**MAPPING, "foo":"Noise"})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                prepare(DATA,dict(OPTIONS,**bad))
        with self.assertRaisesRegex(ValueError, "equipment_tag"):
            prepare(b"tick,equipment_tag,sensor\n0,P-1,54\n1,P-2,56\n",
                    dict(OPTIONS,columns={"tick":"tick","sensor":"sensor"}))

    def test_bad_bytes_and_limits(self):
        for raw in (b"",b"A,B\n",b"xx",b"tick,sensor,sensor\n1,4,4\n",
                    b"tick,Sensor, Sensor \n1,4,5\n",b"tick,\n1,2\n", b"\xff\xfe",b"a,b\n1,2\x00\n",
                    b"tick,sensor\n1,2,3\n",b"x"*(MAX_BYTES+1)):
            with self.subTest(raw=raw[:20]),self.assertRaises(ValueError):
                inspect_csv(raw)
        rows = "tick,sensor\n"+"".join(f"{i},50\n" for i in range(MAX_ROWS+1))
        with self.assertRaisesRegex(ValueError,"rows|samples"):
            prepare(rows.encode(),dict(OPTIONS,columns={"tick":"tick","sensor":"sensor"}))
