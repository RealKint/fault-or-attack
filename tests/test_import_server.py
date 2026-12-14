"""Local recordings must never share an equipment queue with a template or another import."""
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
import json
from pathlib import Path
from threading import Thread
import unittest
from unittest.mock import patch

from fault_or_attack.admin.server import make_handler
from fault_or_attack.admin.site import load_site
from test_local_recording import DATA, OPTIONS, SETTINGS


def blob(meta, raw=DATA):
    return json.dumps(meta).encode() + b"\n" + raw


class ImportServerTests(unittest.TestCase):
    def setUp(self):
        site = load_site(Path(__file__).resolve().parents[1] / "data" / "demo-site" / "site.json")
        self.host = "127.0.0.1"
        self.server = ThreadingHTTPServer((self.host, 0), make_handler(site, None, local_imports=True))
        thread = Thread(target=self.server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.origin = f"http://{self.host}:{self.server.server_port}"
        self.cookie = ""
        r, page = self.call("/")
        self.assertIn(b"/intake.js", page)
        self.cookie = r.getheader("Set-Cookie").split(";")[0]

    def call(self, path, data=None, *, status=200, headers=None):
        conn = HTTPConnection(self.host, self.server.server_port, timeout=4)
        h = {"Cookie": self.cookie}
        if data is not None:
            h.update({"Content-Type":"application/octet-stream" if isinstance(data,bytes) else "application/json",
                      "Origin":self.origin})
            if not isinstance(data, bytes):
                data = json.dumps(data).encode()
        h.update(headers or {})
        try:
            conn.request("GET" if data is None else "POST",path,body=data,headers=h)
            r = conn.getresponse()
            content = r.read()
            self.assertEqual(r.status, status, (path,content[:180]))
            return json.loads(content) if r.getheader("Content-Type","").startswith("application/json") else (r, content)
        finally:
            conn.close()

    def create(self, profile=OPTIONS, data=DATA, focus=None):
        meta = {"profile":profile}
        checked = self.call("/api/local/validate", blob(meta, data))
        meta.update(check=checked["check"],focus=focus)
        return self.call("/api/local/open",blob(meta,data))

    def test_in_memory_recording_and_discard(self):
        self.assertEqual(self.call("/api/local/recordings")["items"],[])
        self.assertEqual(self.call("/api/local/inspect",blob({}))["headers"][0],"At")
        item = self.create()
        self.assertEqual(self.call("/api/local/recordings")["items"],[item])
        base = "/records/"+item["id"]
        self.assertIn(b"/equipment.js",self.call(base+"/")[1])
        units = self.call(base+"/api/site")["equipment"]
        self.assertEqual([r["tag"] for r in units],["P-2"])
        self.assertEqual(units[0]["source_alarms"],1)
        prefix = base+"/api/equipment/P-2/"
        self.assertEqual(self.call(prefix+"state")["profile"]["mode"],"evidence")
        self.assertEqual(self.call(prefix+"report.json")["incidents"],[])
        self.assertIn(b"equipment_tag", self.call(prefix+"export.csv")[1])
        review = self.call(prefix+"reviews/"+units[0]["review_id"])
        self.assertEqual(review["anchor"],4)
        self.call(base+"/api/equipment/P-101/state",status=404)
        self.call(prefix+"control",{"action":"reset"},status=405)
        self.call("/api/local/remove",{k:item[k] for k in ("id","session","log_version")})
        self.assertEqual(self.call("/api/local/recordings")["items"],[])
        self.call(prefix+"state",status=410)
        self.call(base+"/",status=410)
        self.assertEqual(len(self.call("/api/site")["equipment"]),3)

    def test_profile_and_progress_match_the_recording_before_new_session(self):
        a=self.create(focus=2)
        route="/records/"+a["id"]+"/api/equipment/P-2/"
        key=self.call(route+"reviews")["items"][0]["id"]
        self.call(route+"reviews/"+key+"/note",{"who":"Test","session":a["session"],"t":2,"note":"Handover"})
        self.call(route+"progress.json?session=old",status=409)
        for kind in ["profile","progress"]:
            url=route+kind+".json?session="+a["session"]+"&review="+key
            self.call(url,headers={"Cookie":""},status=410)
            saved=json.dumps(self.call(url),ensure_ascii=False).encode()
            meta={"size":len(saved)}
            self.call("/api/local/match",blob({"size":0},saved+DATA),status=400)
            check=self.call("/api/local/match",blob(meta,saved+DATA))
            meta["check"]=check["check"]
            self.call("/api/local/resume",blob(meta,saved+DATA+b" "),status=400)
            if kind=="profile":
                self.assertIsNone(check["progress"])
                self.call("/api/local/resume",blob(meta,saved+DATA),status=400)
            else:
                self.assertEqual(check["progress"]["observations"],1)
                item=self.call("/api/local/resume",blob(meta,saved+DATA))
                self.assertNotEqual(a["session"],item["session"])
                fresh="/records/"+item["id"]+"/api/equipment/P-2/"
                resumed=self.call(fresh+"reviews/"+item["review_id"])
                self.assertEqual(resumed["observations"][0]["note"],"Handover")
                self.assertTrue(resumed["observations"][0]["restored"])
        self.assertEqual(len(self.call("/api/local/recordings")["items"]),2)

    def test_testbed_report_only_on_the_local_console(self):
        response,document=self.call("/testbed")
        self.assertIn("text/html",response.getheader("Content-Type"))
        self.assertIn(b"HAI 22.04",document)
        self.assertIn(b'"/testbed"',self.call("/")[1])
        _,remote=self.call("/",headers={"Host":"external.invalid"})
        self.assertNotIn(b'"/testbed"',remote)
        self.call("/testbed",headers={"Host":"external.invalid"},status=404)

    def test_time_picker_is_scoped_and_only_creates_manual_points(self):
        item = self.create()
        prefix = "/records/"+item["id"]+"/api/equipment/P-2/"
        lookup = self.call(prefix+"times")
        self.assertEqual(lookup["session"],item["session"])
        self.assertEqual(len(lookup["timestamps"]),5)
        self.call(prefix+"times", headers={"Cookie":""},status=410)
        self.call(prefix+"points", {"t":1}, status=409)
        params = {"t":2,"session":item["session"]}
        self.call(prefix+"points",params,headers={"Origin":"https://example.org"},status=410)
        self.call(prefix+"points",dict(params,t=6),status=400)
        key = self.call(prefix+"points",params)["id"]
        self.assertEqual(self.call(prefix+"points",params)["id"],key)
        view = self.call(prefix+"reviews/"+key)
        self.assertEqual((view["label"],view["anchor"]),("REFERENCE",2))
        self.assertEqual(self.call(prefix+"incidents")["items"],[])
        self.assertEqual(len(self.call(prefix+"reviews")["items"]),2)

    def test_settings_and_bytes_must_match_the_validated_recording(self):
        checked = self.call("/api/local/validate",blob({"profile":OPTIONS}))
        for raw,profile in [(DATA+b"\n",OPTIONS),(DATA,dict(OPTIONS,site="Other"))]:
            args = {"profile":profile,"check":checked["check"],"focus":1}
            result = self.call("/api/local/open",blob(args,raw),status=400)
            self.assertIn("changed",result["error"])
        self.call("/api/local/inspect",blob({"path":"file.csv"}),status=400)
        self.call("/api/local/validate",blob({"profile":OPTIONS},b"\xff\xfe"),status=400)
        self.assertEqual(self.call("/api/local/recordings")["items"],[])

    def test_review_notes_stay_on_one_recording(self):
        a,b=self.create(),self.create()
        def review(item):
            base="/records/"+item["id"]
            unit=self.call(base+"/api/site")["equipment"][0]
            return base+"/api/equipment/P-2/reviews/"+unit["review_id"]
        left, right=review(a),review(b)
        note=dict(who="A",note="Appears in A only",t=3,session=a["session"])
        self.call(left+"/note",note)
        self.call(left+"/note",dict(note,t=0),status=400)
        self.call(right+"/note",note,status=409)
        self.assertEqual(self.call(left)["observations"][0]["t"],3)
        self.assertEqual(self.call(right)["observations"],[])
        self.call("/api/local/remove",{k:a[k] for k in ("id","session","log_version")},status=400)

    def test_browser_and_origin_scope(self):
        for h in ({"Cookie":""},{"Origin":"https://example.invalid"},{"Origin":""},{"Host":"example.invalid"}):
            self.call("/api/local/inspect",blob({}),status=403,headers=h)
        self.call("/api/local/inspect",{},status=415)
        item = self.create()
        _, page=self.call("/",headers={"Host":"example.invalid"})
        self.assertNotIn(b"/intake.js",page)
        self.cookie=self.call("/",headers={"Cookie":""})[0].getheader("Set-Cookie").split(";")[0]
        self.assertEqual(self.call("/api/local/recordings")["items"],[])
        self.call("/records/"+item["id"]+"/api/site",status=410)
        self.call("/api/local/remove",{k:item[k] for k in ("id","session","log_version")},status=410)

    def test_same_tag_imports_have_separate_sessions_and_deletion_checks(self):
        raw=b"tick,sensor,unknown_writes\n7,51,1\n8,52,1\n"
        profile=dict(OPTIONS, tag="P-101",mode="detector",settings=SETTINGS,
                     columns={k:k for k in ("tick","sensor","unknown_writes")})
        with patch("fault_or_attack.admin.recordings.MAX_IMPORTS", 2):
            a, b = self.create(profile,raw,1), self.create(profile,raw,2)
            self.assertNotEqual(a["session"], b["session"])
            files = self.call("/api/local/recordings")["items"]
            self.assertEqual(len(files),2)
            checked = self.call("/api/local/validate",blob({"profile":OPTIONS}))
            self.call("/api/local/open",blob({"profile":OPTIONS,"check":checked["check"],"focus":None}),status=409)
        base=lambda item:"/records/"+item["id"]+"/api/equipment/P-101/"
        note={"session":a["session"],"who":"Reviewer","note":"Only A"}
        self.call(base(a)+"incidents/1/note",note)
        self.call(base(b)+"incidents/1/note",note,status=409)
        self.call("/api/local/remove",{k:a[k] for k in ("id","session","log_version")},status=400)
        self.assertIn(b"Only A",self.call(base(a)+"export.csv")[1])
        self.assertNotIn(b"Only A",self.call(base(b)+"export.csv")[1])
        self.assertNotIn(b"Only A",self.call("/api/equipment/P-101/export.csv")[1])
        for item, anchor in ((a,1),(b,2)):
            unit = self.call("/records/"+item["id"]+"/api/site")["equipment"][0]
            d = self.call(base(item)+"reviews/"+unit["review_id"])
            self.assertEqual((d["label"], d["anchor"]),("REFERENCE",anchor))
