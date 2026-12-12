"""Alarm priorities and alarm suppression (ANSI/ISA-18.2-2016: every alarm has a priority and a documented response;
shelving must be authorised, time-limited and recorded, and unauthorised suppression must never happen. MITRE ATT&CK
for ICS T0878 Alarm Suppression)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.alarms import AlarmTriage, rationale                 # noqa: E402
from fault_or_attack.config import Config, realistic                      # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector                # noqa: E402
from fault_or_attack.plant import TankSimulator                           # noqa: E402

try:
    import asyncua  # noqa: F401
    HAVE_ASYNCUA = True
except ImportError:
    HAVE_ASYNCUA = False

WARMUP = 150


def run(scenario, cfg=None, seed=1):
    cfg = cfg or Config()
    sim = TankSimulator(cfg, scenario, "permanent", True, seed)
    det = FaultOrAttackDetector(cfg)
    out = []
    for r in sim.run():
        v = det.observe(r)
        if v:
            out.append(v)
    return cfg, out


class PriorityTests(unittest.TestCase):
    def test_every_tank_alarm_has_a_priority_and_a_response(self):
        for text in ("No power", "High-level alarm", "Low-level alarm", "Sensor A signal lost, backup in use",
                     "Sensor mismatch, backup in use"):
            r = rationale(text)
            self.assertIsNotNone(r, text)
            self.assertIn(r.priority, ("High", "Medium", "Low"))
            self.assertTrue(r.action and r.consequence and r.respond_in)

    def test_overfill_outranks_low_level(self):
        self.assertEqual(rationale("High-level alarm").priority, "High")
        self.assertEqual(rationale("Low-level alarm").priority, "Low")

    def test_an_unknown_alarm_is_marked_not_rated(self):
        t = AlarmTriage()
        t.observe("Compressor trip", None, 1)
        s = t.summary()
        self.assertEqual(s["rows"][0]["priority"], "Not rated")
        self.assertEqual(s["priorities"]["counts"]["Not rated"], 1)
        self.assertEqual(s["priorities"]["target_percent"], {"High": 5, "Medium": 15, "Low": 80})

    def test_rate_uses_target_and_manageable_levels(self):
        t = AlarmTriage()
        statuses = []
        for i in range(12):                       # 12 separate alarms, 30 s apart
            t.observe("High-level alarm" if i % 2 == 0 else "Low-level alarm", None, i * 70)
            t.observe(None, None, i * 70 + 1)
            statuses.append(t.rate()["status"])
        self.assertEqual(statuses[0], "ok")
        self.assertEqual(statuses[1], "busy")
        self.assertEqual(statuses[2], "high")


class ShelveTriageTests(unittest.TestCase):
    def test_a_hidden_alarm_is_listed_as_suppressed_and_not_counted_in_the_rate(self):
        t = AlarmTriage()
        t.observe(None, None, 1, hidden="High-level alarm", shelved=True, authorised=False)
        s = t.summary()
        self.assertEqual(s["rows"][0]["triage"], "SUPPRESSED")
        self.assertEqual(s["rate"]["last_10_min"], 0)
        self.assertFalse(s["shelve"]["authorised"])
        self.assertIn("SUPPRESSED", s["shelve"]["text"])

    def test_an_authorised_shelve_is_listed_as_shelved(self):
        t = AlarmTriage()
        t.observe(None, None, 1, hidden="High-level alarm", shelved=True, authorised=True)
        self.assertEqual(t.summary()["rows"][0]["triage"], "Shelved")
        self.assertTrue(t.summary()["shelve"]["authorised"])

    def test_no_shelve_no_banner(self):
        t = AlarmTriage()
        t.observe("High-level alarm", None, 1)
        self.assertIsNone(t.summary()["shelve"])


class SuppressionScenarioTests(unittest.TestCase):
    def test_suppression_is_an_attack_the_moment_the_alarms_are_silenced(self):
        for cfg in (Config(), realistic(Config())):
            cfg, verdicts = run("suppress", cfg)
            firm = [v for v in verdicts if v.label != "UNKNOWN"]
            self.assertTrue(firm)
            self.assertEqual((firm[0].label, firm[0].culprit), ("ATTACK", "Alarm suppression"))
            self.assertEqual(firm[0].tick, cfg.inject_at)

    def test_the_shelve_hides_the_high_level_alarm_from_the_operator(self):
        sim = TankSimulator(Config(), "suppress", "permanent", True, 1)
        recs = sim.run()
        hidden = [r for r in recs if r.hidden_alarm]
        self.assertTrue(hidden)
        self.assertTrue(all(r.screen_alarm != "High-level alarm" for r in hidden))
        self.assertEqual(hidden[0].hidden_alarm, "High-level alarm")

    def test_an_authorised_shelve_under_a_work_order_stays_quiet(self):
        for cfg in (Config(), realistic(Config())):
            _, verdicts = run("shelve_planned", cfg)
            self.assertEqual(verdicts, [])

    def test_every_shelve_expires(self):
        cfg = replace(Config(), shelve_limit=20)
        sim = TankSimulator(cfg)
        for _ in range(5):
            sim.step()
        sim.shelve(authorised=True)
        self.assertTrue(sim.step().alarm_shelved)
        for _ in range(25):
            rec = sim.step()
        self.assertFalse(rec.alarm_shelved)


def free_port() -> int:
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@unittest.skipUnless(HAVE_ASYNCUA, "needs the optional asyncua library")
class SuppressionOverOpcUaTests(unittest.TestCase):
    """End to end over real OPC UA: the hacker shelves the level alarms on the DCS, and the console is told."""

    def start(self, **kw):
        from fault_or_attack.opcua.dcs import SimDcs
        from fault_or_attack.opcua.reader import OpcUaSource
        self.cfg = Config()
        self.dcs = SimDcs(self.cfg, port=free_port(), autostep=False, echo=False, **kw)
        self.addCleanup(self.dcs.close)
        self.dcs.step()
        self.reader = OpcUaSource(self.cfg, self.dcs.url, interval=0, record_dir=None, echo=False,
                                  password=kw.get("console_password"), cert_dir=kw.get("cert_dir"))
        self.addCleanup(self.reader.close)
        self.det = FaultOrAttackDetector(self.cfg)
        self.tick(WARMUP)

    def tick(self, n):
        out = []
        for _ in range(n):
            self.dcs.step()
            v = self.det.observe(self.reader.next())
            if v:
                out.append(v)
        return out

    def test_an_outsider_silencing_the_alarms_is_an_attack(self):
        from fault_or_attack.opcua.attacker import run as attack
        self.start()
        self.assertTrue(attack("silence", self.dcs.url, say=lambda _: None))
        verdicts = self.tick(5)
        self.assertIn(("ATTACK", "Alarm suppression"), {(v.label, v.culprit) for v in verdicts})
        self.assertTrue(self.dcs.sim.shelved)
        self.assertFalse(self.dcs.sim.shelve_authorised)
        self.assertTrue(any("NOT AUTHORISED" in e for e in self.dcs.events))
        self.assertTrue(attack("unsilence", self.dcs.url, say=lambda _: None))
        self.tick(2)
        self.assertFalse(self.dcs.sim.shelved)

    def test_secure_mode_refuses_it_and_the_engineer_may_shelve(self):
        from fault_or_attack.opcua.attacker import run as attack
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        certs = Path(tmp.name)
        self.start(secure=True, console_password="c-pw-test", engineer_password="e-pw-test", cert_dir=certs)
        quiet = lambda _: None   # noqa: E731
        self.assertFalse(attack("silence", self.dcs.url, say=quiet, cert_dir=certs))                 # no login
        self.assertFalse(attack("silence", self.dcs.url, say=quiet, password="c-pw-test", cert_dir=certs))  # read-only
        self.tick(2)
        self.assertFalse(self.dcs.sim.shelved)
        self.assertTrue(attack("silence", self.dcs.url, say=quiet, user="engineer", password="e-pw-test",
                               cert_dir=certs))
        verdicts = self.tick(5)
        self.assertTrue(self.dcs.sim.shelved)
        self.assertTrue(self.dcs.sim.shelve_authorised)
        self.assertNotIn(("ATTACK", "Alarm suppression"), {(v.label, v.culprit) for v in verdicts})


if __name__ == "__main__":
    unittest.main()
