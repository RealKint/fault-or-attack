"""Tests for the hacker laptop: finding a control system and attacking it over the (loopback) network."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack import hacker                               # noqa: E402
from fault_or_attack.config import Config                        # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector        # noqa: E402
from fault_or_attack.modbus.attacker import allowed_target        # noqa: E402
from fault_or_attack.modbus.lab import ModbusSource               # noqa: E402
from fault_or_attack.rig import RigSource                         # noqa: E402

WARMUP = 150


class TargetGuardTests(unittest.TestCase):
    def test_loopback_and_private_allowed_public_refused(self):
        for ok in ("127.0.0.1", "localhost", "192.168.1.50", "10.0.0.3", "172.16.4.4"):
            self.assertTrue(allowed_target(ok), ok)
        for bad in ("8.8.8.8", "1.1.1.1", "example.com", "not-an-ip"):   # real routable/internet addresses
            self.assertFalse(allowed_target(bad), bad)

    def test_do_and_menu_refuse_public_targets(self):
        with self.assertRaises(ValueError):
            hacker.do("probe", "8.8.8.8", say=lambda _: None)
        with self.assertRaises(ValueError):
            hacker.menu("8.8.8.8", say=lambda _: None, ask=lambda _: "0")


class HackerVsModbusTests(unittest.TestCase):
    def setUp(self):
        self.cfg = Config()
        self.src = ModbusSource(self.cfg, port=0, decoy_port=0, echo=False)
        self.port = self.src.plc.server_address[1]
        self.decoy_port = self.src.decoy.server_address[1]
        self.det = FaultOrAttackDetector(self.cfg)
        for _ in range(WARMUP):
            self.det.observe(self.src.next())

    def tearDown(self):
        self.src.close()

    def step(self, n):
        return [self.det.observe(self.src.next()) for _ in range(n)]

    def say(self, *_):
        pass

    def test_probe_finds_the_plc_and_decoy(self):
        found = hacker.probe("127.0.0.1", self.say, modbus_port=self.port, decoy_port=self.decoy_port,
                             rig_port=1, opcua_port=1)   # port 1 for the rig and DCS: nothing there
        self.assertEqual((found["modbus"], found["decoy"], found["dcs"], found["rig"]), (True, True, False, False))

    def test_read_plc_needs_no_login(self):
        lines = []
        hacker.read_plc("127.0.0.1", self.port, lines.append)
        self.assertTrue(any("no password" in x for x in lines))

    def test_force_pump_is_seen_as_an_attack(self):
        hacker.do("pump-on", "127.0.0.1", self.say, modbus_port=self.port)
        verdicts = [v for v in self.step(20) if v]
        self.assertTrue(any(v.label == "ATTACK" for v in verdicts), [(v.label, v.culprit) for v in verdicts])
        hacker.do("pump-off", "127.0.0.1", self.say, modbus_port=self.port)

    def test_overfill_writes_the_setpoint(self):
        hacker.do("overfill", "127.0.0.1", self.say, modbus_port=self.port, level=97.0)
        self.assertEqual(self.src.fill_level(), 97.0)        # the write landed on the PLC at once
        self.assertTrue(any(v and v.label == "ATTACK" for v in self.step(5)))   # and reads as a foreign write

    def test_menu_runs_an_action_then_quits(self):
        out = []
        answers = iter(["2", "0"])          # read the PLC, then quit
        hacker.menu("127.0.0.1", say=out.append, ask=lambda _: next(answers),
                    modbus_port=self.port, decoy_port=self.decoy_port, rig_port=1)
        self.assertTrue(any("no password" in x for x in out))
        self.assertTrue(any("Bye" in x for x in out))

    def test_dcs_action_with_no_dcs_is_a_message_not_a_crash(self):
        out = []
        answers = iter(["9", "0"])          # force the pump through a DCS that is not running, then quit
        hacker.menu("127.0.0.1", say=out.append, ask=lambda _: next(answers),
                    modbus_port=self.port, decoy_port=self.decoy_port, rig_port=1, opcua_port=1)
        self.assertTrue(any("That didn't work" in x for x in out), out)


try:
    import asyncua  # noqa: F401
    HAVE_ASYNCUA = True
except ImportError:
    HAVE_ASYNCUA = False


@unittest.skipUnless(HAVE_ASYNCUA, "needs the optional asyncua library")
class HackerVsDcsTests(unittest.TestCase):
    """The hacker menu against the simulated DCS, with the console's read-only OPC UA reader watching."""

    def setUp(self):
        import socket
        from fault_or_attack.opcua.dcs import SimDcs
        from fault_or_attack.opcua.reader import OpcUaSource
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.cfg = Config()
        self.dcs = SimDcs(self.cfg, port=self.port, autostep=False, echo=False)
        self.addCleanup(self.dcs.close)
        self.dcs.step()
        self.reader = OpcUaSource(self.cfg, self.dcs.url, interval=0, record_dir=None, echo=False)
        self.addCleanup(self.reader.close)
        self.det = FaultOrAttackDetector(self.cfg)
        self.step(WARMUP)

    def step(self, n):
        out = []
        for _ in range(n):
            self.dcs.step()
            out.append(self.det.observe(self.reader.next()))
        return out

    def test_probe_finds_the_dcs(self):
        found = hacker.probe("127.0.0.1", lambda _: None, modbus_port=1, decoy_port=1, rig_port=1,
                             opcua_port=self.port)
        self.assertTrue(found["dcs"])
        self.assertFalse(found["modbus"])

    def test_menu_reads_the_dcs_tags_with_no_login(self):
        out = []
        answers = iter(["3", "0"])
        hacker.menu("127.0.0.1", say=out.append, ask=lambda _: next(answers), modbus_port=1, rig_port=1,
                    opcua_port=self.port)
        self.assertTrue(any("T101.LIT101.PV" in x for x in out), out)
        self.assertTrue(any("no username or password" in x for x in out))

    def test_forcing_the_pump_through_the_dcs_is_an_attack(self):
        for _ in range(300):                 # wait until the controller has the pump OFF
            self.step(1)
            if not self.dcs.last.pump_cmd and not self.dcs.last.pump_feedback:
                break
        hacker.do("dcs-pump-on", "127.0.0.1", lambda _: None, opcua_port=self.port)
        verdicts = [v for v in self.step(30) if v]
        hacker.do("dcs-pump-off", "127.0.0.1", lambda _: None, opcua_port=self.port)
        self.assertIn(("ATTACK", "Unauthorised pump control"), {(v.label, v.culprit) for v in verdicts})
        self.assertTrue(any("wrote T101.P101.FORCE = True" in e for e in self.dcs.events))
        self.dcs.step()
        self.assertFalse(self.dcs.sim.forced, "menu 10 should release the pump")

    def test_dcs_attack_refuses_public_targets(self):
        with self.assertRaises(ValueError):
            hacker.do("dcs-pump-on", "8.8.8.8", lambda _: None)


class HackerVsRigTests(unittest.TestCase):
    def setUp(self):
        self.cfg = Config()
        self.tmp = tempfile.TemporaryDirectory()
        self.rig = RigSource(self.cfg, host="127.0.0.1", port=0, record_dir=Path(self.tmp.name), echo=False)
        self.port = self.rig.server.server_address[1]
        self.det = FaultOrAttackDetector(self.cfg)

    def tearDown(self):
        self.rig.close()
        self.tmp.cleanup()

    def test_spoof_from_another_machine_is_refused_and_flagged(self):
        # The real rig (127.0.0.1) is the trusted sender; the console has seen it for a while.
        for _ in range(WARMUP):
            self.rig.accept("127.0.0.1", {"level": 50.0})
            self.det.observe(self.rig.next())
        out = []
        hacker.spoof_rig("127.0.0.1", 20.0, self.port, out.append)   # comes from 127.0.0.66 on one laptop
        self.assertTrue(any("REFUSED" in x for x in out))
        rec = self.rig.next()
        self.assertEqual(rec.sensor, 50.0)                            # the fake value was not used
        self.assertEqual((rec.new_devices, rec.unknown_writes), (1, 1))
        v = self.det.observe(rec)
        self.assertEqual((v.label, v.culprit), ("ATTACK", "Command injection"))


if __name__ == "__main__":
    unittest.main()
