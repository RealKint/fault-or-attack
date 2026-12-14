"""Reviewer observations belong to one capture and never alter measured events."""
import json
import unittest
from tempfile import TemporaryDirectory
from pathlib import Path

from fault_or_attack.admin.intake import prepare, review_site
from fault_or_attack.admin.site import load_site
from test_local_recording import OPTIONS, DATA


class ReviewNoteTests(unittest.TestCase):
    def setUp(self):
        self.e = review_site(prepare(DATA, OPTIONS), focus=3).engines["P-2"]
        self.source, self.point = self.e.review_index()

    def test_original_immutable_and_note_uses_captured_clocks(self):
        e = self.e
        rid = self.source["id"]
        before = e.review(rid)
        self.assertEqual(before["observations"], [])
        e.observe_review(rid, 2, "Operator A", "Checked against shift log")
        after = e.review(rid)
        self.assertNotEqual(before["revision"],after["revision"])
        self.assertEqual(before["observations"], [])
        self.assertEqual(e.review(self.point["id"])["observations"], [])
        for k in ("samples","assessment","investigation","events","anchor","title","label","first_observed"):
            self.assertEqual(before[k],after[k],k)
        observation = after["observations"][0]
        self.assertEqual((observation["t"],observation["source_tick"],observation["timestamp"]),
                         (2,None,"2026-12-12T09:00:01+08:00"))
        self.assertEqual(observation["who"],"Operator A")
        self.assertIn("time",observation)
        self.assertEqual(e.review_index()[0]["note_count"],1)
        observation["note"]="Changed"
        self.assertEqual(e.review(rid)["observations"][0]["note"],"Checked against shift log")
        self.assertEqual(e.state()["counts"]["total"],0)
        self.assertEqual(e.case_report()["review_observations"][0]["review_id"],rid)

    def test_rejects_unknown_sample_identity_and_empty_notes(self):
        rid=self.point["id"]
        for at,who,body in [(0,"A","text"),(6,"A","text"),(2.0,"A","text"),(True,"A","text"),
                            (2,"","text"),(2,"B"," "), (2,3,"text"),(2,"A","x"*1901)]:
            with self.subTest(at=at),self.assertRaises(ValueError):
                self.e.observe_review(rid,at,who,body)
        with self.assertRaises(KeyError):
            self.e.observe_review("expired",2,"Operator","hello")
        self.assertEqual(self.e.review(rid)["observations"],[])

    def test_site_audit_records_notes_without_altering_incident_1(self):
        with TemporaryDirectory() as tmp:
            m=Path(__file__).resolve().parents[1]/"data"/"demo-site"/"site.json"
            a=load_site(m, Path(tmp)).engines["P-101"]
            src, incident=a.review_index()
            old = a.log.get(1).history.copy()
            a.observe_review(src["id"],17,"Test","Local check")
            self.assertEqual(a.log.get(1).history,old)
            with self.assertRaises(ValueError):
                a.observe_review(incident["id"],17,"Test","wrong endpoint")
            record=json.loads(a.log.log_path.read_text("utf-8").splitlines()[-1])
            self.assertEqual(record["review_id"],src["id"])
            self.assertEqual(record["equipment_tag"],"P-101")
            self.assertEqual(record["note"],"Local check")
            self.assertIsNone(record["incident"])
