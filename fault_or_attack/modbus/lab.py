"""The tank as a real Modbus TCP device, plus a decoy PLC, for the admin console.

    python "FAULT OR ATTACK.py" --admin --modbus

ModbusSource is the console's simulated tank (lab panel and all), but its PLC now also answers Modbus TCP:

    port 5020  the tank's PLC. Register map below.
    port 5021  the decoy: a fake "booster pump" PLC. Nothing in the plant is set up to talk to it.

What the network does is turned into the evidence the detector already understands, every second:
    every request             -> packets (a request and its reply are two packets)
    a write from an unknown   -> unknown_writes   (known hosts: the controller / engineering workstation)
    a never-seen-before host  -> new_devices
    any contact with decoy    -> decoy_hits, decoy_writes
    too many requests for the -> sensor messages dropped (a real PLC's communications processor is small;
       PLC to keep up            floods make it miss sensor updates)

And writes really act on the plant: forcing the pump ON or raising the fill level makes the tank overfill.

Tank PLC register map (values with one decimal are sent x10, e.g. 734 = 73.4 %):
    coil 0              pump force ON (1 = pump runs whatever the controller says)    read/write
    discrete input 0-4  pump command, pump feedback, high-high switch, low-low switch, power OK
    input register 0    sensor A level x10   (65535 = no reading)
    input register 1    sensor B level x10   (65535 = not fitted / no reading)
    input register 2    metered outflow x100
    input register 3    valve position x10   (realistic plant only, else 65535)
    holding register 0  fill level x10: pump stops above this (simple plant) / level setpoint (realistic plant)
"""

from __future__ import annotations

import threading
from collections import deque

from ..config import Config
from ..admin.sources import SimulatedSource
from ..plant import Record
from . import protocol as mb
from .protocol import NO_READING, ModbusError

LOOPBACK_ATTACKER = "127.0.0.66"   # the lab attacker's address: a "different machine" on the same laptop


def _reg(value: float | None, scale: int = 10) -> int:
    if value is None:
        return NO_READING
    return max(0, min(NO_READING - 1, round(value * scale)))


class _Counters:
    def __init__(self) -> None:
        self.requests = self.foreign_writes = self.new_devices = self.decoy_hits = self.decoy_writes = 0


class TankPlc(mb.Device):
    """The tank's PLC as seen over Modbus. Reads come from the latest Record; writes go to the simulator."""

    def __init__(self, lab: "ModbusSource"):
        self.lab = lab

    def on_connect(self, peer: str) -> None:
        self.lab._seen(peer, "connected to the tank PLC")

    def on_request(self, peer: str, function: int, start: int, values: list | None) -> None:
        lab = self.lab
        with lab.lock:
            lab.count.requests += 1
            if function in mb.WRITES and peer not in lab.known_hosts:
                lab.count.foreign_writes += 1
        if function in mb.WRITES:
            lab.event(f"{peer} {mb.NAMES[function]} {start} = {values}"
                      + ("" if peer in lab.known_hosts else "   <- NOT a known host"))

    def read_bits(self, table: int, start: int, count: int) -> list[bool]:
        r = self.lab.last
        if table == mb.READ_COILS:
            bits = [self.lab.forced]
        else:
            bits = [False] * 5 if r is None else [r.pump_cmd, r.pump_feedback, r.switch_high, r.switch_low, r.power_ok]
        if start + count > len(bits):
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        return bits[start:start + count]

    def read_registers(self, table: int, start: int, count: int) -> list[int]:
        if table == mb.READ_HOLDING:
            regs = [_reg(self.lab.fill_level())]
        else:
            r = self.lab.last
            regs = [NO_READING] * 4 if r is None else [_reg(r.sensor), _reg(r.sensor_b), _reg(r.outflow, 100),
                                                        _reg(r.valve_pos)]
        if start + count > len(regs):
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        return regs[start:start + count]

    def write_bits(self, start: int, values: list[bool], peer: str) -> None:
        if start != 0 or len(values) != 1:
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        self.lab.forced = values[0]

    def write_registers(self, start: int, values: list[int], peer: str) -> None:
        if start != 0 or len(values) != 1:
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        if values[0] > 1000:
            raise ModbusError(mb.ILLEGAL_VALUE)          # more than 100.0 %: a real PLC rejects it too
        self.lab.set_fill_level(values[0] / 10)


class DecoyPlc(mb.Device):
    """A fake booster-pump PLC. It answers like a real one (so a scanner keeps going and shows its hand), keeps
    what is written to it, and reports every contact. It controls nothing."""

    def __init__(self, lab: "ModbusSource"):
        self.lab = lab
        self.coils = [False] * 8
        self.holding = [450, 1200, 0, 0, 0, 0, 0, 0]       # looks like a pressure setpoint and a speed
        self.inputs = [437, 1187, 612, 0, 0, 0, 0, 0]

    def on_connect(self, peer: str) -> None:
        with self.lab.lock:
            self.lab.count.decoy_hits += 1
        self.lab.event(f"{peer} connected to the DECOY PLC")

    def on_request(self, peer: str, function: int, start: int, values: list | None) -> None:
        write = function in mb.WRITES
        with self.lab.lock:
            self.lab.count.decoy_hits += 1
            self.lab.count.decoy_writes += write
        self.lab.event(f"{peer} {mb.NAMES.get(function, f'function {function}')} {start}"
                       + (f" = {values}" if write else "") + " on the DECOY PLC")

    def read_bits(self, table: int, start: int, count: int) -> list[bool]:
        bits = self.coils if table == mb.READ_COILS else [True, False, False, True, False, False, False, False]
        if start + count > len(bits):
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        return bits[start:start + count]

    def read_registers(self, table: int, start: int, count: int) -> list[int]:
        regs = self.holding if table == mb.READ_HOLDING else self.inputs
        if start + count > len(regs):
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        return regs[start:start + count]

    def write_bits(self, start: int, values: list[bool], peer: str) -> None:
        if start + len(values) > len(self.coils):
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        self.coils[start:start + len(values)] = values

    def write_registers(self, start: int, values: list[int], peer: str) -> None:
        if start + len(values) > len(self.holding):
            raise ModbusError(mb.ILLEGAL_ADDRESS)
        self.holding[start:start + len(values)] = values


class ModbusSource(SimulatedSource):
    """The simulated tank, with its PLC on a real Modbus TCP port and a decoy PLC next to it."""

    kind = "modbus"

    def __init__(self, cfg: Config, backup: bool = True, seed: int = 1, disturbances: bool = True,
                 host: str = "127.0.0.1", port: int = 5020, decoy_port: int | None = 5021,
                 known_hosts: tuple[str, ...] = ("127.0.0.1",), plc_capacity: int = 200, echo: bool = True):
        self.lock = threading.Lock()
        self.count = _Counters()
        self.known_hosts = set(known_hosts)
        self.hosts_seen = set(known_hosts)
        self.forced = False
        self.fill_to: float | None = None       # a fill level written over Modbus (None = the plant's own)
        self.last: Record | None = None
        self.plc_capacity = plc_capacity        # requests per second the PLC can answer and still read its sensor
        self.echo = echo                        # also print network events in the terminal
        self.events: deque[str] = deque(maxlen=20)
        super().__init__(cfg, backup=backup, seed=seed, disturbances=disturbances)
        self.plc = mb.Server(TankPlc(self), host, port).start()
        try:
            self.decoy = mb.Server(DecoyPlc(self), host, decoy_port).start() if decoy_port is not None else None
        except OSError:
            self.plc.close()
            raise

    # --- what the network did ----------------------------------------------------
    def event(self, text: str) -> None:
        line = f"[second {self.tick}] {text}"
        with self.lock:
            self.events.append(line)
        if self.echo:
            print("  modbus:", line, flush=True)

    def _seen(self, peer: str, what: str) -> None:
        with self.lock:
            new = peer not in self.hosts_seen
            if new:
                self.hosts_seen.add(peer)
                self.count.new_devices += 1
        if new:
            self.event(f"{peer} {what}   <- never seen on this network before")

    def fill_level(self) -> float:
        with self.lock:
            if self.fill_to is not None:
                return self.fill_to
        cfg = self.sim.cfg
        return cfg.setpoint if cfg.control == "pid" else cfg.pump_off_above

    def set_fill_level(self, level: float) -> None:
        with self.lock:
            self.fill_to = level

    # --- the console's interface -------------------------------------------------
    def reset(self) -> None:
        """A fresh, healthy plant: forget anything written over Modbus too (the hosts seen are kept)."""
        super().reset()
        self.forced, self.fill_to = False, None

    def next(self) -> Record:
        with self.lock:
            c, self.count = self.count, _Counters()
            forced, fill_to = self.forced, self.fill_to
        s = self.sim
        s.forced = forced
        if fill_to is not None:
            if s.cfg.control == "pid":
                s.cfg.setpoint = fill_to
            else:
                s.cfg.pump_off_above = fill_to
                s.cfg.pump_on_below = min(s.cfg.pump_on_below, fill_to - 1)
        # A flood: beyond what the PLC can answer, it starts missing its own sensor updates.
        s.extra_loss = 0.0 if c.requests <= self.plc_capacity else min(0.9, 1 - self.plc_capacity / c.requests)
        rec = s.step()
        rec.packets += 2 * c.requests
        rec.unknown_writes += c.foreign_writes
        rec.new_devices += c.new_devices
        rec.decoy_hits += c.decoy_hits
        rec.decoy_writes += c.decoy_writes
        self.last = rec
        return rec

    def describe(self) -> dict:
        d = super().describe()
        with self.lock:
            events = list(self.events)
        d.update(kind=self.kind, name=d["name"] + f" on Modbus TCP {self.plc.address}",
                 modbus={"plant": self.plc.address, "decoy": self.decoy.address if self.decoy else None,
                         "known_hosts": sorted(self.known_hosts), "forced": self.forced, "events": events})
        return d

    def close(self) -> None:
        self.plc.close()
        if self.decoy:
            self.decoy.close()
