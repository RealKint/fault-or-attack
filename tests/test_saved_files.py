"""A saved review is a separate copy of operator work, never an incident update in place."""
from hashlib import sha256
import json
from pathlib import Path
import unittest

from fault_or_attack.admin.intake import prepare, review_site
from fault_or_attack.admin.saved import _digest, match_file, resume, save_file
from fault_or_attack.admin.site import load_site
from test_local_recording import DATA, OPTIONS


def changed(saved, **fields):
    obj = json.loads(saved)
    del obj["sha256"]
    obj["progress"].update(fields)
    obj["sha256"] = _digest(obj)
    return json.dumps(obj).encode()


def restore(content, data=DATA):
    prepared, _, work, details = match_file(content,data)
    return resume(prepared, work, details)


class SavedTests(unittest.TestCase):
    def setUp(self):
        self.e=review_site(prepare(DATA,OPTIONS), focus=2).engines["P-2"]
        self.source=next(r["id"] for r in self.e.review_index() if r["label"]=="SOURCE")
        self.e.observe_review(self.source,2,"Field tech","Confirmed by the shift log")
        self.point=self.e.review_point(4)
        self.e.observe_review(self.point,4,"Operator","<test> separate record")
        self.file=save_file(self.e,include_work=True,selected=self.source)

    def test_no_readings_in_file_and_profiles_contain_no_notes(self):
        profile=save_file(self.e)
        self.assertNotIn(b"Confirmed by",profile)
        self.assertNotIn(b"Field tech",profile)
        self.assertNotIn(b"2026-12-12T09",self.file)
        self.assertNotIn(b"samples",self.file)
        self.assertNotIn(sha256(DATA).hexdigest().encode(),profile)
        prepared,p,work,details=match_file(profile, DATA.replace(b"900",b"910"))
        self.assertEqual(p,OPTIONS)
        self.assertIsNone(details)
        self.assertIsNone(work)
        with self.assertRaises(ValueError):
            resume(prepared,work,details)
        with self.assertRaisesRegex(ValueError,"conflicts"):
            match_file(profile,DATA.replace(b"P-2",b"T-4"))
        with self.assertRaisesRegex(ValueError,"missing"):
            match_file(profile,DATA.replace(b"Door",b"Other"))

    def test_resume_times_action_identity_and_isolation(self):
        site,selected=restore(self.file)
        other=site.engines["P-2"]
        self.assertNotEqual(other.archive.session,self.e.archive.session)
        self.assertNotEqual(selected,self.source)
        self.assertEqual(other.review(selected)["samples"],self.e.review(self.source)["samples"])
        note=other.review(selected)["observations"][0]
        self.assertEqual(note,{**self.e.review(self.source)["observations"][0],"restored":True})
        point=other.review_point(4)
        self.assertEqual(other.review(point)["observations"][0]["who"],"Operator")
        self.assertEqual(len(other.review_index()),3)
        other.observe_review(point,5,"Test","Added next shift")
        self.assertEqual(len(self.e.review(self.point)["observations"]),1)
        third,key=restore(save_file(other,include_work=True,selected=point))
        self.assertEqual(len(third.engines["P-2"].review(key)["observations"]),2)
        self.assertEqual(other.profile["resumed"]["points"],2)

    def test_wrong_bytes_damaged_file_and_incompatible_results(self):
        with self.assertRaisesRegex(ValueError,"different recording"):
            restore(self.file,DATA.replace(b"900",b"901"))
        with self.assertRaisesRegex(ValueError,"Saved file changed"):
            restore(self.file.replace(b"Operator",b"Changed"))
        with self.assertRaisesRegex(ValueError,"detector results changed"):
            restore(changed(self.file,decisions="different"))
        for content in (b"[]",b"{}",b"malformed", b'{"format":1,"format":2}',
                        changed(self.file,points=[2,2]),changed(self.file,points=[2,99]),
                        changed(self.file,selected=["SOURCE",1,"Unrelated alarm"]),
                        changed(self.file,observations=[{}]),changed(self.file,saved_at="wrong")):
            with self.subTest(content=content[:40]), self.assertRaises(ValueError):
                restore(content)

    def test_site_settings_history_and_resolution_survive_replay(self):
        directory=Path(__file__).resolve().parents[1]/"data"/"demo-site"
        for tag,e in load_site(directory/"site.json").engines.items():
            raw=(directory/(tag.lower()+".csv")).read_bytes()
            if e.log.items:
                e.log.acknowledge(1,"Case owner","Looking")
                e.log.resolve(1,"Case owner","Other","Simulated investigation")
                e.log.add_note(1,"Second shift","Handover")
                e.log.get(1).history[-1]["time"]="2026-12-13T22:12:00+08:00"
            saved=save_file(e,include_work=True)
            site,key=restore(saved,raw)
            self.assertIsNone(key)
            other=site.engines[tag]
            self.assertEqual(other.profile["settings"],e.profile["settings"])
            self.assertEqual(other.source.mapping,e.source.mapping)
            if tag=="P-202":
                self.assertEqual(other.source.mapping["sensor"],"LT_202")
            if e.log.items:
                inc=other.log.get(1)
                self.assertEqual(inc.status,"resolved")
                self.assertEqual(inc.owner,"Case owner")
                self.assertEqual(inc.outcome,"Other")
                self.assertEqual(inc.history[-1], {**e.log.get(1).history[-1],"restored":True})
                self.assertEqual(inc.history[0],e.log.get(1).history[0])
                action=json.loads(saved)["progress"]["actions"][0]
                for edit in [dict(id=99),dict(what="Run"),dict(who=0),dict(note="s"*2001)]:
                    with self.assertRaises(ValueError):
                        restore(changed(saved,actions=[{**action,**edit}]),raw)
