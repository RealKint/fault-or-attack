"""Exercise scoped replay routes and the single-engine compatibility path on loopback."""

import base64
import csv
import io
import json
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from http.client import HTTPConnection
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import Mock, patch

from fault_or_attack import cli
from fault_or_attack.admin.server import MAX_BODY, build, make_handler, serve
from fault_or_attack.admin.site import load_site
from fault_or_attack.config import Config


def fixture(folder):
    settings = dict(pump_flow=4, demand=2, sensor_noise=0.3, normal_packets=10, low_alarm=15, high_alarm=85)
    equipment = []
    for tag, level in (("P-201", 60), ("P-101", 44), ("P-303", 55)):
        filename = tag + ".csv"
        equipment.append(dict(tag=tag, name="Pump " + tag, recording=filename, settings=settings))
        header = ("tick,sensor,sensor_b,switch_high,switch_low,pump_cmd,pump_feedback,power_ok,outflow,"
                  "packets,new_devices,unknown_writes,door,work_order,tamper,source_alarm\n")
        rows = [f"100,{level},{level},0,0,0,0,1,2,10,0,0,0,0,0,{'Low level' if tag == 'P-201' else ''}",
                f"101,{level-2},{level-2},0,0,0,0,1,2,10,0,{int(tag != 'P-303')},0,0,{'' if tag == 'P-101' else '0'},"]
        (folder / filename).write_text(header + "\n".join(rows), encoding="utf-8")
    manifest = folder / "site.json"
    manifest.write_text(json.dumps(dict(site="Works", equipment=equipment)), encoding="utf-8")
    return manifest, load_site(manifest)


class SiteServerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path, self.site = fixture(Path(tmp.name))

    def listen(self, target):
        server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(target, "secret"))
        self.port = server.server_port
        thread = threading.Thread(target=server.serve_forever, args=(0.02,))
        thread.start()
        self.addCleanup(thread.join, 2)
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

    def request(self, path, data=None, status=200, auth=True):
        headers = {"Authorization": "Basic " + base64.b64encode(b"operator:secret").decode()} if auth else {}
        conn = HTTPConnection("127.0.0.1", self.port, timeout=5)
        try:
            conn.request("GET" if data is None else "POST", path,
                         body=None if data is None else json.dumps(data), headers=headers)
            response = conn.getresponse()
            raw = response.read()
            self.assertEqual(response.status, status, (path, raw[:200]))
            if response.getheader("Content-Type", "").startswith("application/json"):
                self.assertNotIn(json.dumps(str(self.path.parent))[1:-1].encode(), raw)
                return json.loads(raw)
            return response, raw
        finally:
            conn.close()

    def test_discovery_and_scoped_replay(self):
        self.listen(self.site)
        for path in ("/", "/console.js", "/console.css", "/lab.js", "/equipment.js", "/api/site", "/api/equipment/P-201/state"):
            self.request(path, status=401, auth=False)
            self.request(path)
        overview = self.request("/api/site")
        self.assertIn(b'<body data-site>', self.request("/")[1])
        self.assertIn(b'src="/equipment.js"', self.request("/")[1])
        self.assertEqual(overview["site"], "Works")
        first, second, quiet = overview["equipment"]
        self.assertEqual([e["tag"] for e in overview["equipment"]], ["P-201", "P-101", "P-303"])
        self.assertEqual([first[k] for k in ("name", "rows", "open", "alarms", "reviews", "source_alarms", "limited")],
                         ["Pump P-201", 2, 1, 1, 2, 1, False])
        self.assertEqual((second["limited"], second["source_alarms"], quiet["review_id"]), (True, 0, None))
        a, b = "/api/equipment/P-201/", "/api/equipment/P-101/"
        self.assertEqual(self.request(a + "reviews/" + first["review_id"])["label"], "SOURCE")
        self.assertEqual(self.request(b + "reviews/" + second["review_id"])["label"], "ATTACK")
        self.assertEqual(len(self.request(a + "reviews")["items"]), 2)
        self.request(a + "reviews/" + second["review_id"], status=404)
        self.assertEqual(self.request(b + "state?since=1")["session"], second["session"])
        self.assertEqual(self.request(a + "report.json")["inputs"]["sensor"], 58)
        self.assertEqual(self.request(b + "scenarios"), dict(lab=False, groups=[], modes=[]))
        self.assertEqual(self.request(a + "demos"), dict(demos=[]))
        for bad in ("/api/state", "/api/incidents", "/api/report.json", "/api/equipment/P-999/state",
                    "/api/equipment//state", "/api/equipment/P-101/site", "/api/export.csv", "/api/reviews"):
            self.request(bad, status=404)
        with ThreadPoolExecutor(max_workers=4) as pool:
            values = list(pool.map(lambda prefix: self.request(prefix + "state")["plant"]["sensor"], [a, b] * 8))
        self.assertEqual(values, [58, 42] * 8)

    def test_same_incident_number_different_sessions(self):
        self.listen(self.site)
        a, b = "/api/equipment/P-201/", "/api/equipment/P-101/"
        first, second, _ = self.request("/api/site")["equipment"]
        note = dict(who="Operator", note="Transfer pump checked")
        self.request(a + "incidents/1/note", note, 409)
        note["session"] = first["session"]
        self.request(b + "incidents/1/note", note, 409)
        self.request("/api/incidents/1/note", note, 404)
        self.request(a + "incidents/1/note", note, 401, auth=False)
        self.request(a + "incidents/1/ack", note)
        self.request(a + "incidents/1/note", note)
        self.request(a + "incidents/1/resolve", {**note, "outcome": "Planned work"})
        self.assertGreater(self.request("/api/site")["equipment"][0]["log_version"], first["log_version"])
        self.assertEqual([item["open"] for item in self.request("/api/site")["equipment"]], [0, 1, 0])
        self.assertEqual(self.request(b + "incidents")["items"][0]["status"], "new")
        response, raw = self.request(a + "export.csv")
        self.assertIn(first["tag"], response.getheader("Content-Disposition"))
        row = next(csv.DictReader(io.StringIO(raw.decode("utf-8"))))
        self.assertEqual((row["equipment_tag"], row["site"]), (first["tag"], "Works"))
        self.assertIn(note["note"], row["history"])
        self.assertNotIn(note["note"].encode(), self.request(b + "export.csv")[1])
        for route in ("control", "drill/start", "demo/start", "drill/end"):
            self.request(b + route, dict(action="pause", session=second["session"]), 405)
        self.assertFalse(self.request(b + "state")["paused"])

    def test_single_engine_routes_unchanged(self):
        self.listen(build(Config()))
        self.assertNotIn(b'data-site', self.request("/")[1])
        self.assertEqual(self.request("/api/site"), dict(site=None, equipment=[]))
        self.assertTrue(self.request("/api/state")["source"]["lab"])
        self.request("/api/equipment/P-201/state", status=404)

    def test_early_rejections_discard_only_bounded_post_bytes_without_decoding(self):
        handler = make_handler(self.site, "secret")
        for auth, expected in (("", 401), ("Basic " + base64.b64encode(b"op:secret").decode(), 404)):
            for size in (64, MAX_BODY, MAX_BODY + 1):
                with self.subTest(status=expected, size=size):
                    request = object.__new__(handler)
                    request.path = "/api/incidents/1/note"
                    request.headers = {"Authorization": auth, "Content-Length": str(size)}
                    request.connection = Mock()
                    request.rfile = io.BytesIO(b"?" * size + b"next")
                    request.send_response = Mock()
                    request.send_header = Mock()
                    request.end_headers = Mock()
                    request.wfile = io.BytesIO()
                    with patch("fault_or_attack.admin.server.json.loads") as decode:
                        request.do_POST()
                        decode.assert_not_called()
                    request.send_response.assert_called_once_with(expected)
                    self.assertEqual(request.rfile.tell(), size if size <= MAX_BODY else 0)

    def test_cli_and_serve_never_start_a_replay_thread(self):
        with patch("fault_or_attack.admin.server.serve") as run:
            cli.main(["--admin", "--site", str(self.path), "--no-log", "--port", "8812", "--password", "demo"])
        target, host, port, password = run.call_args.args
        self.assertEqual((target.name, host, port, password), ("Works", "127.0.0.1", 8812, "demo"))
        with patch("fault_or_attack.admin.server.ThreadingHTTPServer") as httpd, redirect_stdout(io.StringIO()):
            serve(target, host, port, password)
            httpd.return_value.serve_forever.assert_called_once()
            httpd.return_value.server_close.assert_called_once()
        for e in target.engines.values():
            self.assertTrue(e.finished)
            self.assertIsNone(e.thread)
            self.assertIsNone(e.log.log_path)

    def test_cli_rejects_incompatible_modes_before_loading_data(self):
        for options in ([], ["--admin", "--replay-csv=x"], ["--admin", "--columns=sensor=LT"],
                        ["--admin", "--realistic"], ["--admin", "--speed", "8"], ["--admin", "--make-sample=x"],
                        ["--admin", "--fault", "pump"], ["--admin", "--web"]):
            with self.subTest(options=options), redirect_stderr(io.StringIO()) as error:
                with self.assertRaises(SystemExit) as stop:
                    cli.main(["--site", "missing.json", *options])
                self.assertEqual(stop.exception.code, 2)
                self.assertIn("--site", error.getvalue().split("error:")[-1])
