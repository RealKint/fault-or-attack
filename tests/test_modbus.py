"""Tests for the Modbus lab: the protocol, the tank as a Modbus device, the decoy PLC and the lab attacker.

Everything runs over real TCP sockets on this computer's loopback addresses, on ports the system picks."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fault_or_attack.config import Config                         # noqa: E402
from fault_or_attack.detector import FaultOrAttackDetector         # noqa: E402
from fault_or_attack.modbus import protocol as mb                  # noqa: E402
from fault_or_attack.modbus.attacker import run as attack          # noqa: E402
from fault_or_attack.modbus.lab import LOOPBACK_ATTACKER, ModbusSource   # noqa: E402

WARMUP = 150   # healthy seconds before anything happens, so the detector's windows are full


class Bank(mb.Device):
    def __init__(self):
        self.coils, self.regs = [False] * 4, [0] * 4

    def read_bits(self, table, start, count):
        if start + count > 4:
            raise mb.ModbusError(mb.ILLEGAL_ADDRESS)
        return self.coils[start:start + count]

    def read_registers(self, table, start, count):
        if start + count > 4:
            raise mb.ModbusError(mb.ILLEGAL_ADDRESS)
        return self.regs[start:start + count]

    def write_bits(self, start, values, peer):
        self.coils[start:start + len(values)] = values

    def write_registers(self, start, values, peer):
        self.regs[start:start + len(values)] = values


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.bank = Bank()
        self.server = mb.Server(self.bank, "127.0.0.1", 0).start()
        self.client = mb.Client("127.0.0.1", self.server.server_address[1])

    def tearDown(self):
        self.client.close()
        self.server.close()

    def test_reads_and_writes_round_trip(self):
        self.client.write_coil(2, True)
        self.client.write_register(1, 734)
        self.assertEqual(self.client.read_coils(0, 4), [False, False, True, False])
        self.assertEqual(self.client.read_holding(0, 2), [0, 734])
        self.assertEqual(self.client.read_input(1, 1), [734])

    def test_bad_address_and_unknown_function_are_refused(self):
        with self.assertRaises(mb.ModbusError) as e:
            self.client.read_holding(3, 5)
        self.assertEqual(e.exception.code, mb.ILLEGAL_ADDRESS)
        with self.assertRaises(mb.ModbusError) as e:
            self.client.request(bytes([43, 14, 1, 0]))          # "read device identification": not supported
        self.assertEqual(e.exception.code, mb.ILLEGAL_FUNCTION)

    def test_multiple_writes(self):
        pdu = bytes([mb.WRITE_REGISTERS, 0, 0, 0, 2, 4, 0, 5, 0, 6])
        self.client.request(pdu)
        self.assertEqual(self.bank.regs[:2], [5, 6])
        pdu = bytes([mb.WRITE_COILS, 0, 0, 0, 3, 1, 0b101])
        self.client.request(pdu)
        self.assertEqual(self.bank.coils[:3], [True, False, True])


class LabTests(unittest.TestCase):
    """The console's tank behind Modbus, stepped by hand one second at a time, with the detector watching."""

    def setUp(self):
        self.cfg = Config()
        self.src = ModbusSource(self.cfg, port=0, decoy_port=0, echo=False)
        self.port = self.src.plc.server_address[1]
        self.decoy_port = self.src.decoy.server_address[1]
        self.det = FaultOrAttackDetector(self.cfg)
        self.verdicts = []
        self.tick(WARMUP)
        self.assertEqual([v for v in self.verdicts if v.label != "UNKNOWN"], [], "the healthy warm-up raised an alarm")
        self.verdicts.clear()

    def tearDown(self):
        self.src.close()

    def tick(self, seconds):
        recs = []
        for _ in range(seconds):
            rec = self.src.next()
            recs.append(rec)
            v = self.det.observe(rec)
            if v:
                self.verdicts.append(v)
        return recs

    def client(self, source_ip=LOOPBACK_ATTACKER, port=None):
        return mb.Client("127.0.0.1", port or self.port, source_ip)

    def labels(self):
        return {(v.label, v.culprit) for v in self.verdicts}

    def test_known_host_reads_are_quiet(self):
        with self.client("127.0.0.1") as c:
            level = c.read_input(0)[0]
        recs = self.tick(30)
        self.assertLess(abs(level / 10 - recs[0].sensor), 5)
        self.assertEqual(sum(r.new_devices + r.unknown_writes + r.decoy_hits for r in recs), 0)
        self.assertEqual(self.verdicts, [])

    def test_foreign_pump_write_is_an_attack(self):
        with self.client() as c:
            c.write_coil(0, True)
            first = self.tick(1)[0]
            self.assertEqual((first.new_devices, first.unknown_writes), (1, 1))
            self.tick(20)
            c.write_coil(0, False)
        # The write itself is caught the same second. A real attacker writes once and the coil stays latched, so
        # after that second the pump running against the controller's OFF keeps it ATTACK (Control evidence).
        self.assertEqual((self.verdicts[0].label, self.verdicts[0].culprit), ("ATTACK", "Command injection"))
        self.assertEqual({v.label for v in self.verdicts}, {"ATTACK"})
        self.assertIn(("ATTACK", "Unauthorised pump control"), self.labels())
        self.assertEqual(self.verdicts[-1].confidence, "Medium")

    def wait_for_pump(self, running: bool):
        for _ in range(300):
            r = self.tick(1)[0]
            if r.pump_cmd == running and r.pump_feedback == running:
                self.verdicts.clear()
                return
        self.fail("the pump never reached that state")

    def test_known_host_starting_the_pump_is_an_attack(self):
        """A compromised engineering workstation (a known host, so no network alarm) starts the pump while the
        controller has it OFF. A pump cannot start itself, so the physics still says ATTACK."""
        self.wait_for_pump(False)
        with self.client("127.0.0.1") as c:
            c.write_coil(0, True)
            recs = self.tick(30)
            c.write_coil(0, False)
        self.assertEqual(sum(r.unknown_writes + r.new_devices for r in recs), 0)
        self.assertEqual((self.verdicts[0].label, self.verdicts[0].culprit), ("ATTACK", "Unauthorised pump control"))

    def test_known_host_forcing_a_running_pump_looks_like_a_welded_relay(self):
        """Known limit: the same workstation forces the pump while it is already running. When the controller
        switches it OFF it keeps running, exactly like a relay with welded contacts, and the network is quiet. The
        detector says FAULT 'Pump will not stop' and tells the operator to switch the pump off at its breaker first,
        which is the safe move whichever it is."""
        self.wait_for_pump(True)
        with self.client("127.0.0.1") as c:
            c.write_coil(0, True)
            self.tick(60)
            c.write_coil(0, False)
        first = self.verdicts[0]
        self.assertEqual((first.label, first.culprit), ("FAULT", "Pump will not stop"))
        self.assertIn("breaker", first.action)

    def test_fill_level_write_overfills_and_is_an_attack(self):
        with self.client() as c:
            c.write_register(0, 980)
            self.assertEqual(c.read_holding(0)[0], 980)
            with self.assertRaises(mb.ModbusError):
                c.write_register(0, 1500)                          # above 100 %: refused like a real PLC
        recs = self.tick(300)
        self.assertGreater(max(r.level for r in recs), 90)
        self.assertIn(("ATTACK", "Command injection"), self.labels())

    def test_decoy_contact_alone_is_only_a_warning(self):
        with self.client(port=self.decoy_port) as c:
            c.read_holding(0, 2)
        self.tick(30)
        self.assertTrue(self.verdicts)
        self.assertEqual({v.label for v in self.verdicts}, {"UNKNOWN"})
        self.assertEqual(self.verdicts[-1].culprit, "Decoy PLC contacted")
        self.assertIn("planned network scan", self.verdicts[-1].action)
        self.tick(self.cfg.fusion_window + 10)
        self.verdicts.clear()
        self.tick(5)
        self.assertEqual(self.verdicts, [], "the warning should end once the contacts stop")

    def test_decoy_write_says_so(self):
        with self.client(port=self.decoy_port) as c:
            c.write_register(0, 999)
        self.tick(5)
        self.assertEqual(self.verdicts[-1].culprit, "Write attempt on the decoy PLC")
        self.assertEqual(self.verdicts[-1].label, "UNKNOWN")

    def test_decoy_then_fault_symptom_is_a_disguised_attack(self):
        with self.client(port=self.decoy_port) as c:
            c.read_holding(0, 1)
        self.src.start_drill("pump", lead=5)        # a "pump failure" shortly after someone scanned
        self.tick(110)
        self.assertIn("ATTACK", {v.label for v in self.verdicts}, self.labels())
        fused = [v for v in self.verdicts if v.label == "ATTACK"]
        self.assertTrue(any("decoy" in v.reason for v in fused))

    def test_flood_drops_sensor_messages_and_is_dos(self):
        self.src.plc_capacity = 5
        with self.client() as c:
            for _ in range(20):
                for _ in range(60):
                    c.read_input(0)
                self.tick(1)
        self.assertIn(("ATTACK", "Denial of service"), self.labels())

    def test_scan_attack_script(self):
        out = []
        attack("scan", port=self.port, decoy_port=self.decoy_port, say=out.append)
        recs = self.tick(5)
        self.assertEqual(sum(r.new_devices for r in recs), 1)
        self.assertGreater(sum(r.decoy_hits for r in recs), 0)
        self.assertTrue(any("DECOY" in line for line in out))
        self.assertEqual(self.verdicts[-1].culprit, "Decoy PLC contacted")

    def test_restart_forgets_modbus_writes(self):
        with self.client("127.0.0.1") as c:
            c.write_coil(0, True)
            c.write_register(0, 900)
        self.src.reset()
        self.assertFalse(self.src.forced)
        self.assertIsNone(self.src.fill_to)


class AttackerSafetyTests(unittest.TestCase):
    def test_refuses_public_internet_targets(self):
        for target in ("8.8.8.8", "1.1.1.1", "plc.example.com"):
            with self.assertRaises(ValueError):
                attack("scan", host=target, say=lambda _: None)

    def test_refuses_a_public_source_address(self):
        with self.assertRaises(ValueError):
            attack("scan", host="127.0.0.1", source_ip="8.8.8.8", say=lambda _: None)

    def test_a_private_lan_target_is_allowed_through_the_guard(self):
        # Allowed by the guard (own Wi-Fi), so it gets as far as trying to connect, not a ValueError refusal.
        with self.assertRaises(ConnectionError):
            attack("scan", host="192.168.199.199", port=5399, say=lambda _: None)


if __name__ == "__main__":
    unittest.main()
