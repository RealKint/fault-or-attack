"""Tests for the live rig link: the receiver runlinc sends to, and what the detector makes of it."""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.admin.engine import Engine                     # noqa: E402
from fault_or_attack.admin.incidents import IncidentLog             # noqa: E402
from fault_or_attack.admin.sources import CsvSource                 # noqa: E402
from fault_or_attack.config import Config                           # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector          # noqa: E402
from fault_or_attack.plant import TankSimulator                     # noqa: E402
from fault_or_attack.rig import RigSource, fake_rig, rig_payload    # noqa: E402


class RigTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.cfg = Config()
        self.rig = RigSource(self.cfg, host="127.0.0.1", port=0, record_dir=Path(self.tmp.name), echo=False)
        self.port = self.rig.server.server_address[1]

    def tearDown(self):
        self.rig.close()
        self.tmp.cleanup()

    def request(self, method, body=None, source=None, path="/rig"):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5,
                                          source_address=(source, 0) if source else None)
        try:
            conn.request(method, path, json.dumps(body) if body is not None else None,
                         {"Content-Type": "application/json"})
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, dict(resp.getheaders()), (json.loads(raw) if raw else None)
        finally:
            conn.close()

    def test_waits_for_the_first_reading_without_ending_the_console(self):
        self.assertIsNone(self.rig.next())
        engine = Engine(self.rig, self.cfg, IncidentLog())
        engine.step()
        self.assertFalse(engine.finished)

    def test_a_reading_becomes_one_second_of_plant_data(self):
        status, _, reply = self.request("POST", {"level": 47.5, "pump_cmd": True, "high_switch": False,
                                                 "door": "1"})
        self.assertEqual((status, reply["ok"]), (200, True))
        rec = self.rig.next()
        self.assertEqual((rec.sensor, rec.pump_cmd, rec.switch_high, rec.door), (47.5, True, False, True))
        self.assertIsNone(rec.outflow)
        self.assertEqual(self.rig.trusted, "127.0.0.1")

    def test_browser_preflight_gets_cors_headers(self):
        status, headers, _ = self.request("OPTIONS")
        self.assertEqual(status, 204)
        self.assertEqual(headers["Access-Control-Allow-Origin"], "*")
        self.assertEqual(headers["Access-Control-Allow-Private-Network"], "true")

    def test_bad_readings_are_refused(self):
        self.assertEqual(self.request("POST", {"pump_cmd": True})[0], 400)
        self.assertEqual(self.request("POST", {"level": 160})[0], 400)
        self.assertEqual(self.request("POST", {"distance_cm": 10})[0], 400)    # no calibration given

    def test_distance_is_converted_with_the_calibration(self):
        self.rig.empty_cm, self.rig.full_cm = 20.0, 4.0
        self.request("POST", {"distance_cm": 12})
        self.assertEqual(self.rig.next().sensor, 50.0)

    def test_spoofed_reading_from_another_device_is_ignored_and_is_an_attack(self):
        det = FaultOrAttackDetector(self.cfg)
        self.request("POST", {"level": 50.0})
        det.observe(self.rig.next())
        status, _, reply = self.request("POST", {"level": 99.0}, source="127.0.0.66")
        self.assertEqual(status, 403)
        rec = self.rig.next()
        self.assertEqual(rec.sensor, 50.0)                    # the fake value was not used
        self.assertEqual((rec.new_devices, rec.unknown_writes), (1, 1))
        v = det.observe(rec)
        self.assertEqual((v.label, v.culprit), ("ATTACK", "Command injection"))

    def test_wrong_token_is_refused(self):
        self.rig.token = "s3cret"
        self.assertEqual(self.request("POST", {"level": 50.0, "token": "guess"})[0], 403)
        self.assertEqual(self.request("POST", {"level": 50.0, "token": "s3cret"})[0], 200)

    def test_rig_going_quiet_is_a_link_fault(self):
        det = FaultOrAttackDetector(self.cfg)
        sim = TankSimulator(self.cfg, None, seed=3)
        for _ in range(60):
            self.rig.accept("127.0.0.1", rig_payload(sim.step()))
            det.observe(self.rig.next())
        self.rig.stale = 0.01
        time.sleep(0.05)
        verdicts = [det.observe(self.rig.next()) for _ in range(10)]
        self.assertIn(("FAULT", "Sensor link failure"), {(v.label, v.culprit) for v in verdicts if v})

    def test_recording_replays_as_recorded_data(self):
        for level in (40.0, 41.0, 42.0):
            self.rig.accept("127.0.0.1", {"level": level, "pump_cmd": True})
            self.rig.next()
        replay = CsvSource(str(self.rig.record_path), self.cfg)
        self.assertEqual([replay.next().sensor for _ in range(3)], [40.0, 41.0, 42.0])

    def test_fake_rig_sends_like_runlinc(self):
        t = threading.Thread(target=fake_rig, kwargs=dict(url=f"http://127.0.0.1:{self.port}/rig", seconds=3,
                                                          interval=0.0, say=lambda _: None))
        t.start()
        t.join(10)
        rec = self.rig.next()
        self.assertIsNotNone(rec.sensor)


class RigDetectionTests(unittest.TestCase):
    """What the detector can and cannot see through the rig on the shopping list (no outflow meter, no pump feedback).
    The rig is driven second by second with the simulator's readings, sent exactly as the rig would send them."""

    def run_rig(self, scenario, seconds=600, seed=1, extra=False):
        cfg = Config()
        rig = RigSource(cfg, host="127.0.0.1", port=0, record_dir=None, echo=False)
        try:
            sim, det, out = TankSimulator(cfg, scenario, seed=seed), FaultOrAttackDetector(cfg), []
            for _ in range(seconds):
                rec = sim.step()
                if rec.sensor is not None:
                    body = rig_payload(rec)
                    if extra:                                  # a pump current sensor and a drain flow meter fitted
                        body.update(pump_feedback=rec.pump_feedback, outflow=rec.outflow)
                    rig.accept("127.0.0.1", body)
                elif rig.latest:
                    rig.latest = (0.0, rig.latest[1])          # a lost message: the rig goes quiet this second
                v = det.observe(rig.next())
                if v and v.label != "UNKNOWN" and rec.tick >= cfg.inject_at:
                    out.append(v)
            return out
        finally:
            rig.close()

    def test_healthy_rig_raises_no_firm_alarm(self):
        for extra in (False, True):
            firm = self.run_rig(None, 1800, extra=extra)
            self.assertEqual(firm, [], [(v.tick, v.label, v.culprit) for v in firm[:5]])

    def test_rig_as_bought_misses_slow_faults_and_spoofing(self):
        """Known limit, measured 10 Dec 2026: with no outflow meter the mass balance cannot run, so a leak, a drifting
        sensor and a spoofed level give no firm answer, and the float-switch witness (which needs the mass balance)
        stays silent while the tank overflows. Since 12 Dec 2026 the console at least shows UNKNOWN "Monitoring
        incomplete" (signals.py) instead of nothing. If this test starts failing, the limit has been fixed: update it."""
        for scenario in ("leak", "drift", "spoof"):
            self.assertEqual(self.run_rig(scenario), [], scenario)

    def test_pump_feedback_and_outflow_meter_catch_them(self):
        for scenario in ("leak", "drift", "spoof", "pump", "command"):
            self.assertTrue(self.run_rig(scenario, extra=True), scenario)
        # The rig link carries no network log, so a forced pump that was already running reads as a welded relay:
        # FAULT "Pump will not stop", whose advice (switch it off at the breaker) is safe either way.
        self.assertEqual(self.run_rig("command", extra=True)[0].culprit, "Pump will not stop")


if __name__ == "__main__":
    unittest.main()
