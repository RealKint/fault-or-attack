"""Tests for the OPC UA link: the simulated DCS, the console's read-only reader, and the lab attacker.

Everything runs over real OPC UA (TCP) on this computer. Skipped when the optional asyncua library is not installed
(python -m pip install asyncua)."""

from __future__ import annotations

import json
import socket
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.config import Config                         # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector         # noqa: E402
from fault_or_attack.opcua.tags import default_map, parse_tag_map  # noqa: E402

try:
    import asyncua  # noqa: F401
    HAVE_ASYNCUA = True
except ImportError:
    HAVE_ASYNCUA = False

WARMUP = 150   # healthy seconds before anything happens, so the detector's windows are full


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class TagMapTests(unittest.TestCase):
    """No network needed."""

    def test_pairs_and_json(self):
        m = parse_tag_map("sensor=ns=3;s=TK101_LVL,pump_cmd=ns=3;s=TK101_P_CMD")
        self.assertEqual(m, {"sensor": "ns=3;s=TK101_LVL", "pump_cmd": "ns=3;s=TK101_P_CMD"})
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "site.json"
            p.write_text(json.dumps({"sensor": "ns=2;i=1001"}), encoding="utf-8")
            self.assertEqual(parse_tag_map(str(p)), {"sensor": "ns=2;i=1001"})

    def test_bad_maps_are_refused(self):
        with self.assertRaises(ValueError):
            parse_tag_map("pump_cmd=ns=3;s=X")                 # no level sensor
        with self.assertRaises(ValueError):
            parse_tag_map("sensor=ns=3;s=X,unknown_writes=ns=3;s=Y")   # network counters do not come from a DCS
        with self.assertRaises(ValueError):
            parse_tag_map("sensor")

    def test_default_map_names_the_namespace(self):
        m = default_map()
        self.assertTrue(m["sensor"].startswith("nsu=urn:fault-or-attack:dcs;s=T101.LIT101"))


@unittest.skipUnless(HAVE_ASYNCUA, "needs the optional asyncua library")
class OpcUaLabTests(unittest.TestCase):
    """The simulated DCS stepped by hand, the reader reading it, the detector judging what the reader gives it."""

    def start(self, scenario=None, cfg=None, **kw):
        from fault_or_attack.opcua.dcs import SimDcs
        from fault_or_attack.opcua.reader import OpcUaSource
        self.cfg = cfg or Config()
        self.dcs = SimDcs(self.cfg, port=free_port(), scenario=scenario, autostep=False, echo=False, **kw)
        self.addCleanup(self.dcs.close)
        self.dcs.step()
        self.reader = OpcUaSource(self.cfg, self.dcs.url, interval=0, record_dir=None, echo=False)
        self.addCleanup(self.reader.close)
        self.det = FaultOrAttackDetector(self.cfg)
        self.verdicts = []

    def tick(self, seconds):
        recs = []
        for _ in range(seconds):
            self.dcs.step()
            rec = self.reader.next()
            recs.append(rec)
            v = self.det.observe(rec)
            if v:
                self.verdicts.append(v)
        return recs

    def labels(self):
        return {(v.label, v.culprit) for v in self.verdicts}

    def test_reader_sees_what_the_dcs_publishes_and_stays_quiet(self):
        self.start()
        recs = self.tick(WARMUP)
        truth = self.dcs.last
        self.assertAlmostEqual(recs[-1].sensor, truth.sensor, places=6)
        self.assertEqual((recs[-1].pump_cmd, recs[-1].pump_feedback), (truth.pump_cmd, truth.pump_feedback))
        self.assertAlmostEqual(recs[-1].outflow, truth.outflow, places=6)
        self.assertEqual([v for v in self.verdicts if v.label != "UNKNOWN"], [], "the healthy tank raised an alarm")
        self.assertTrue(self.reader.describe()["opcua"]["connected"])

    def test_a_leak_read_over_opcua_is_a_fault(self):
        self.start("leak", cfg=replace(Config(), inject_at=WARMUP))
        self.tick(WARMUP + 300)
        firm = [v for v in self.verdicts if v.label != "UNKNOWN"]
        self.assertTrue(firm, "no verdict for the leak")
        self.assertEqual(firm[0].label, "FAULT")
        self.assertNotIn("ATTACK", {v.label for v in firm})

    def test_pump_forced_over_opcua_is_an_attack_and_the_dcs_logs_who(self):
        from fault_or_attack.opcua.attacker import run as attack
        self.start()
        self.tick(WARMUP)
        # wait for the controller to have the pump OFF, so the forced pump is "running against the controller"
        for _ in range(300):
            r = self.tick(1)[0]
            if not r.pump_cmd and not r.pump_feedback:
                break
        self.verdicts.clear()
        out = []
        attack("pump-on", self.dcs.url, say=out.append)
        self.tick(30)
        attack("pump-off", self.dcs.url, say=out.append)
        self.assertIn(("ATTACK", "Unauthorised pump control"), self.labels())
        self.assertTrue(any("wrote T101.P101.FORCE = True" in e for e in self.dcs.events))
        self.assertTrue(any("no username or password" in line for line in out))

    def test_overfill_setpoint_is_only_an_early_warning_known_limit(self):
        """Known limit: a raised setpoint is obeyed by the controller, so the physics stays consistent. Reading only
        the process tags (no network tap), the detector cannot tell who changed it: it warns UNKNOWN (field-check the
        level within 15 minutes) and never calls it a FAULT. The DCS's own log shows the write."""
        from fault_or_attack.opcua.attacker import run as attack
        self.start()
        self.tick(WARMUP)
        attack("overfill", self.dcs.url, say=lambda _: None)
        recs = self.tick(300)
        self.assertGreater(max(r.sensor for r in recs if r.sensor is not None), 90)
        self.assertTrue(self.verdicts, "the overfill raised no warning at all")
        self.assertEqual({v.label for v in self.verdicts}, {"UNKNOWN"})
        self.assertTrue(any("wrote T101.LIC101.SP = 98.0" in e for e in self.dcs.events))

    def test_a_lost_reading_has_bad_quality_and_comes_through_as_none(self):
        self.start()
        self.tick(5)
        self.dcs.sim.forced = False
        # Make the DCS publish one lost reading, the way a failed transmitter shows up.
        real_step = self.dcs.sim.step

        def lossy_step():
            rec = real_step()
            rec.sensor = None
            return rec
        self.dcs.sim.step = lossy_step
        rec = self.tick(1)[0]
        self.assertIsNone(rec.sensor)

    def test_dcs_going_silent_means_no_reading_not_a_crash(self):
        self.start()
        self.tick(5)
        self.dcs.close()
        rec = self.reader.next()
        self.assertIsNotNone(rec)
        self.assertIsNone(rec.sensor)
        self.assertFalse(self.reader.describe()["opcua"]["connected"])

    def test_missing_tags_are_dropped_but_the_level_is_required(self):
        from fault_or_attack.opcua.reader import OpcUaSource
        self.start()
        tags = dict(default_map(), door="nsu=urn:fault-or-attack:dcs;s=T101.NO_SUCH_TAG")
        r = OpcUaSource(self.cfg, self.dcs.url, tags, interval=0, record_dir=None, echo=False)
        self.addCleanup(r.close)
        self.assertNotIn("door", r.nodes)
        with self.assertRaises(ConnectionError):
            OpcUaSource(self.cfg, self.dcs.url, {"sensor": "nsu=urn:fault-or-attack:dcs;s=T101.NOPE"},
                        interval=0, record_dir=None, echo=False)

    def test_the_reader_paces_itself_to_one_reading_a_second(self):
        from fault_or_attack.opcua.reader import OpcUaSource
        self.start()
        r = OpcUaSource(self.cfg, self.dcs.url, interval=1.0, record_dir=None, echo=False)
        self.addCleanup(r.close)
        self.assertIsNotNone(r.next())
        self.assertIsNone(r.next(), "a second reading within the same second should wait")


@unittest.skipUnless(HAVE_ASYNCUA, "needs the optional asyncua library")
class SecureModeTests(unittest.TestCase):
    """--dcs --secure: the defence. Test-only passwords, certificates in a temporary folder."""

    CONSOLE_PW = "test-console-pw-1"
    ENGINEER_PW = "test-engineer-pw-1"

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.certs = Path(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def setUp(self):
        from fault_or_attack.opcua.dcs import SimDcs
        self.cfg = Config()
        self.dcs = SimDcs(self.cfg, port=free_port(), autostep=False, echo=False, secure=True,
                          console_password=self.CONSOLE_PW, engineer_password=self.ENGINEER_PW, cert_dir=self.certs)
        self.addCleanup(self.dcs.close)
        self.dcs.step()

    def attack(self, action, password=None, user=None):
        from fault_or_attack.opcua.attacker import run
        out = []
        ok = run(action, self.dcs.url, say=out.append, user=user, password=password, cert_dir=self.certs)
        return ok, out

    def reader(self, password=CONSOLE_PW):
        from fault_or_attack.opcua.reader import OpcUaSource
        r = OpcUaSource(self.cfg, self.dcs.url, interval=0, record_dir=None, echo=False, password=password,
                        cert_dir=self.certs)
        self.addCleanup(r.close)
        return r

    def test_the_open_attack_is_refused(self):
        for action in ("browse", "pump-on", "overfill"):
            ok, out = self.attack(action)
            self.assertFalse(ok, action)
            self.assertTrue(any("REFUSED" in x for x in out), out)
        self.dcs.step()
        self.assertFalse(self.dcs.sim.forced)
        self.assertFalse(any(" wrote " in e for e in self.dcs.events))

    def test_a_stolen_console_password_can_read_but_not_write(self):
        ok, out = self.attack("browse", password=self.CONSOLE_PW)
        self.assertTrue(ok)
        self.assertTrue(any("T101.LIT101.PV" in x for x in out))
        ok, out = self.attack("pump-on", password=self.CONSOLE_PW)
        self.assertFalse(ok)
        self.assertTrue(any("write REFUSED" in x for x in out), out)
        self.dcs.step()
        self.assertFalse(self.dcs.sim.forced)
        self.assertTrue(any("REFUSED (read-only account)" in e for e in self.dcs.events), list(self.dcs.events))

    def test_a_wrong_password_is_refused_and_logged(self):
        ok, out = self.attack("browse", password="not-the-password")
        self.assertFalse(ok)
        self.assertTrue(any("login REFUSED" in x for x in out), out)
        self.assertTrue(any("login REFUSED" in e for e in self.dcs.events))

    def test_the_engineer_account_may_write(self):
        ok, _ = self.attack("pump-on", password=self.ENGINEER_PW, user="engineer")
        self.assertTrue(ok)
        self.dcs.step()
        self.assertTrue(self.dcs.sim.forced)
        self.assertTrue(any("(engineer) wrote T101.P101.FORCE" in e for e in self.dcs.events), list(self.dcs.events))

    def test_the_console_reads_a_secured_dcs_and_stays_quiet(self):
        r = self.reader()
        det = FaultOrAttackDetector(self.cfg)
        verdicts = []
        for _ in range(WARMUP):
            self.dcs.step()
            rec = r.next()
            v = det.observe(rec)
            if v and v.label != "UNKNOWN":
                verdicts.append(v)
        self.assertEqual(verdicts, [])
        self.assertAlmostEqual(rec.sensor, self.dcs.last.sensor, places=6)
        self.assertTrue(r.describe()["opcua"]["secure"])

    def test_the_console_without_the_password_cannot_connect(self):
        with self.assertRaises(ConnectionError) as e:
            self.reader(password=None)
        self.assertIn("REFUSED", str(e.exception))

    def test_secure_mode_needs_a_console_password(self):
        from fault_or_attack.opcua.dcs import SimDcs
        with self.assertRaises(ValueError):
            SimDcs(self.cfg, port=free_port(), autostep=False, echo=False, secure=True, cert_dir=self.certs)


@unittest.skipUnless(HAVE_ASYNCUA, "needs the optional asyncua library")
class OpcUaAttackerSafetyTests(unittest.TestCase):
    def test_refuses_public_internet_targets(self):
        from fault_or_attack.opcua.attacker import run as attack
        for url in ("opc.tcp://8.8.8.8:4840/", "opc.tcp://plc.example.com:4840/"):
            with self.assertRaises(ValueError):
                attack("browse", url, say=lambda _: None)

    def test_nothing_listening_is_a_clear_error(self):
        from fault_or_attack.opcua.attacker import run as attack
        with self.assertRaises(ConnectionError):
            attack("browse", f"opc.tcp://127.0.0.1:{free_port()}/fault-or-attack/", say=lambda _: None)


if __name__ == "__main__":
    unittest.main()
