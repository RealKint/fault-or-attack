"""Where the console's readings come from, one Record per second.

SimulatedSource  the project's tank simulator, running forever, with a lab panel to start drills.
CsvSource        recorded readings (a historian export, or a file made with --make-sample), played back in order.

A future Modbus or OPC UA source only has to provide the same three things: next(), lab (False) and describe().
"""

from __future__ import annotations

import csv
import io
import math
import re
from collections import deque
from dataclasses import fields, replace
from datetime import datetime, timedelta
from decimal import Decimal, InvalidOperation

from ..config import Config
from ..plant import Record, TankSimulator, choose_reading, classify, screen_alarm
from ..scenarios import KNOWN_SCENARIOS, MODES, REPLAYS


NEVER = 10 ** 12   # "the scenario has not been scheduled": a start second the plant never reaches

# Columns a CSV may carry: everything the detector is allowed to see. Hidden plant truth (real level, whether the
# pump really ran, real valve position) is never needed. Only "sensor" is required.
VISIBLE_FIELDS = (
    "tick", "sensor", "sensor_b", "pump_cmd", "pump_feedback", "outflow", "packets", "unknown_writes", "new_devices",
    "probe", "power_ok", "valve_cmd", "valve_pos", "switch_high", "switch_low", "tamper", "door", "work_order",
    "bypass", "gas_alarm", "bund", "interface", "wall", "it_alert", "seal_cmd", "seal_open",
)
BOOL_FIELDS = {"pump_cmd", "pump_feedback", "probe", "power_ok", "switch_high", "switch_low", "tamper", "door",
               "work_order", "bypass", "gas_alarm", "it_alert", "seal_cmd", "seal_open"}
INT_FIELDS = {"tick", "packets", "unknown_writes", "new_devices"}

TEXT_FIELDS = ("equipment_tag", "alarm_code", "source_alarm", "alarm_state", "timestamp")
TIMES = ("feedback_measured_ms", "feedback_received_ms")
METADATA = (*TEXT_FIELDS, *TIMES, "feedback_clock_shared")

# Scenarios offered in the lab panel, grouped the way an instructor thinks about them.
LAB_GROUPS = {
    "Equipment faults": ("drift", "stuck", "pump", "valve", "leak", "power", "maint_leak", "water", "thinning"),
    "Cyberattacks": ("spoof", "replay", "smart_replay", "stealth", "command", "dos", "forge"),
    "Physical (on site)": ("theft", "hand_valve", "bypass", "tamper_b", "drone", "corrosion"),
    "Office IT incidents": ("it_hit", "it_spread", "it_fault"),
    "Planned work (should stay quiet)": ("bypass_planned",),
}


class SimulatedSource:
    """The tank simulator, stepped one second at a time with no end. Scenarios are started from the lab panel."""

    kind = "simulated"
    lab = True

    def __init__(self, cfg: Config, backup: bool = True, seed: int = 1, disturbances: bool = True):
        self.base_cfg, self.backup, self.seed, self.disturbances = cfg, backup, seed, disturbances
        self.resets = 0
        self.reset()

    def reset(self) -> None:
        """A fresh, healthy plant. The simulator gets its own copy of the settings, because a drill moves its
        start second (inject_at) while the plant is running."""
        cfg = replace(self.base_cfg, ticks=NEVER + 1, inject_at=NEVER)
        self.sim = TankSimulator(cfg, None, "permanent", self.backup, self.seed + self.resets,
                                 disturbances=self.disturbances)
        self.resets += 1
        self.drill: dict | None = None

    @property
    def tick(self) -> int:
        return self.sim.tick

    def next(self) -> Record:
        return self.sim.step()

    def request_probe(self) -> None:
        """The detector asked the controller to run a probe (realistic plant only)."""
        self.sim.probe_requested = True

    def start_drill(self, key: str, mode: str = "permanent", lead: int = 60, hidden: bool = False) -> dict:
        if key not in KNOWN_SCENARIOS:
            raise ValueError(f"Unknown scenario {key!r}")
        if mode not in MODES:
            raise ValueError(f"Unknown mode {mode!r}")
        if self.drill is not None:
            raise ValueError("A drill is already running. End it first.")
        # Site events (a door, a work order) happen up to 60 s before the event itself, and a replay attacker
        # needs time to record, so the scenario starts a little after the button is pressed.
        lead = max(lead, 60 if key in ("theft", "hand_valve", "maint_leak", "bypass_planned") else 0,
                   self.sim.cfg.replay_length if key in REPLAYS else 0, 1)
        s = self.sim
        s.fault, s.mode = key, mode
        s.cfg.inject_at = s.tick + lead
        # Forget anything left over from an earlier drill.
        s.announced, s.replay_i, s.fake, s.twin, s.frozen = False, None, None, None, None
        s.stealth_offset = s.drift = 0.0
        info = KNOWN_SCENARIOS[key]
        self.drill = {"key": key, "name": info.name, "kind": info.kind, "mode": mode, "starts_at": s.cfg.inject_at,
                      "hidden": hidden, "what_happens": info.what_happens, "how_caught": info.how_caught}
        return self.drill

    def describe(self) -> dict:
        cfg = self.base_cfg
        return {"kind": self.kind, "name": "Simulated tank (" + ("realistic PI valve" if cfg.control == "pid"
                                                                 else "simple on/off pump") + ")",
                "backup_sensor": self.backup, "lab": True}


_CLOCK = re.compile(r"([0-9]{4}-[0-9]{2}-[0-9]{2}[ T][0-9]{2}:[0-9]{2}:[0-9]{2})"
                    r"(?:\.([0-9]{1,6}))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?")


def _recorded_time(value: str | None, previous: datetime | None) -> datetime:
    clock = _CLOCK.fullmatch(value or "")
    if clock is None:
        raise ValueError("expected YYYY-MM-DD HH:MM:SS, optionally with a fraction and Z or ±HH:MM")
    base, fraction, zone = clock.groups()
    # Python 3.10 recognises microseconds and +00:00. Keep the source text in the case.
    stamp = datetime.fromisoformat(base + "." + (fraction or "").ljust(6, "0") +
                                   ("+00:00" if zone == "Z" else zone or ""))
    if previous:
        if (stamp.tzinfo is None) != (previous.tzinfo is None):
            raise ValueError("cannot mix local times and times with a UTC offset")
        delta = stamp - previous
        if delta != timedelta(seconds=1):
            raise ValueError(f"expected a one-second step, got {delta.total_seconds():g} s. "
                             "Select a continuous section of the recording")
    return stamp


def _parse(name: str, text: str):
    text = (text or "").strip()
    if text == "" or text.lower() in ("none", "null", "nan"):
        return None
    if name in TEXT_FIELDS:
        if len(text) > 256:
            raise ValueError("maximum 256 characters")
        if name == "alarm_state" and text.lower() not in ("active", "clear"):
            raise ValueError("expected active or clear")
        return text.lower() if name == "alarm_state" else text
    if name in TIMES:
        if not text.isdecimal() or int(text) > 2**53 - 1:
            raise ValueError("expected non-negative integer milliseconds")
        return int(text)
    if name in BOOL_FIELDS or name == "feedback_clock_shared":
        low = text.lower()
        if low in ("1", "true", "yes", "on", "y", "t"):
            return True
        if low in ("0", "false", "no", "off", "n", "f"):
            return False
        if low not in ("0.0", "1.0"):
            raise ValueError("expected a boolean (0/1, true/false, on/off)")
        return float(text) != 0
    if name in INT_FIELDS:
        try:
            number = Decimal(text)
            if number.is_finite() and 0 <= number <= 2**53 - 1 and number == number.to_integral_value():
                return int(number)
        except InvalidOperation:
            pass
        raise ValueError("expected a non-negative integer up to 9007199254740991")
    number = float(text)
    if not math.isfinite(number):
        raise ValueError("expected a finite number")
    if name in ("sensor", "sensor_b", "valve_cmd", "valve_pos", "interface", "wall") and not 0 <= number <= 100:
        raise ValueError("expected a percentage between 0 and 100")
    if name in ("outflow", "bund") and number < 0:
        raise ValueError("expected a non-negative reading")
    return number


def _checked_lines(stream):
    # Even csv.reader(strict=True) accepts a bare quote inside an unquoted field.
    # Quoted fields can span lines, and doubled quotes leave the quote state unchanged.
    quoted = False
    for line in stream:
        at = line.find('"')
        while at >= 0:
            if not quoted and at and line[at - 1] not in ',"':
                raise csv.Error("quote inside an unquoted field")
            quoted = not quoted
            at = line.find('"', at + 1)
        yield line


def _csv_rows(stream, strict):
    reader = csv.reader(_checked_lines(stream) if strict else stream, strict=strict)
    while True:
        line = reader.line_num + 1
        try:
            cells = next(reader)
        except StopIteration:
            return
        except csv.Error as exc:
            raise ValueError(f"line {line}: malformed CSV ({exc})") from None
        yield line, cells


class CsvSource:
    """Recorded readings at one-second intervals. Compatibility defaults are masked
    by observed_fields: neither the detector nor the API may present them as measurements."""

    kind = "recorded"
    lab = False

    def __init__(self, path: str, cfg: Config, column_map: dict[str, str] | None = None,
                 *, recording: bytes | None = None, explicit: bool = False,
                 evidence_only: bool = False, max_rows: int | None = None):
        self.path, self.cfg = path, cfg
        self.byte_count = len(recording) if recording is not None else 0
        # A site passes the exact bytes it hashed, with the equipment tag as the display name.
        stream = (open(path, newline="", encoding="utf-8-sig") if recording is None else
                  io.TextIOWrapper(io.BytesIO(recording), newline="", encoding="utf-8-sig"))
        with stream as f:
            strict = recording is not None
            reader = _csv_rows(f, strict)
            _, header = next(reader, (0, []))
            self.header = tuple(header)
            if len(set(header)) != len(header):
                raise ValueError(f"{path}: duplicate column names")
            rename = {v: k for k, v in (column_map or {}).items()}   # file column -> our field
            cols = {rename.get(c, c).strip(): c for c in header if not explicit or c in rename}
            if not explicit and len(cols) != len(header):
                raise ValueError(f"{path}: column mapping gives more than one column the same name")
            if not evidence_only and "sensor" not in cols:
                raise ValueError(f"{path}: needs a 'sensor' column (sensor A's level in %). Found: {header}. "
                                 "Use --columns to map your own names, e.g. --columns sensor=LIT101,pump_cmd=P101")
            self.rows = []
            previous_tick = None
            previous_stamp = None
            self.equipment = None
            for line, cells in reader:
                if max_rows is not None and len(self.rows) >= max_rows:
                    raise ValueError(f"Select at most {max_rows:,} rows around the event")
                if strict and len(cells) != len(header):
                    raise ValueError(f"line {line}: expected {len(header)} CSV cells, got {len(cells)}")
                if not cells:
                    continue
                row = dict(zip(header, cells))
                parsed = {}
                for k, c in cols.items():
                    if k not in VISIBLE_FIELDS and k not in METADATA:
                        continue
                    try:
                        parsed[k] = _parse(k, row.get(c))
                    except (ValueError, TypeError) as e:
                        raise ValueError(f"{path}, line {line}, column {c}: {e}") from None
                tag = parsed.get("equipment_tag")
                if "timestamp" in cols:
                    try:
                        previous_stamp = _recorded_time(parsed.get("timestamp"), previous_stamp)
                    except ValueError as exc:
                        raise ValueError(f"{path}, line {line}, timestamp: {exc}") from None
                if self.equipment and tag and tag != self.equipment:
                    raise ValueError(f"{path}, line {line}, equipment_tag: one asset per recording")
                self.equipment = tag or self.equipment
                measured, received = (parsed.get(k) for k in TIMES)
                if parsed.get("feedback_clock_shared") and None not in (measured, received) and received < measured:
                    raise ValueError(f"{path}, line {line}, feedback_received_ms: receipt precedes measurement")
                if parsed.get("alarm_state") and not (parsed.get("alarm_code") or parsed.get("source_alarm")):
                    raise ValueError(f"{path}, line {line}, alarm_state: supply an alarm code or source alarm")
                tick = parsed.get("tick")
                if "tick" in cols:
                    if tick is None:
                        raise ValueError(f"{path}, line {line}: tick is missing")
                    if previous_tick is not None and tick != previous_tick + 1:
                        raise ValueError(f"{path}, line {line}: ticks must advance by exactly one second; "
                                         "resample the file before playback")
                    previous_tick = tick
                self.rows.append(parsed)
        if not self.rows:
            raise ValueError(f"{path}: no data rows")
        self.columns = sorted(k for k in cols if k in VISIBLE_FIELDS or k in METADATA)
        self.mapping = {k:cols[k] for k in self.columns}
        self.i = 0
        self.tick = 0
        self.last_rx = cfg.start_level
        self.duty_window: deque[float] = deque(maxlen=cfg.duty_window)

    @property
    def finished(self) -> bool:
        return self.i >= len(self.rows)

    def next(self) -> Record | None:
        if self.finished:
            return None
        row, cfg = self.rows[self.i], self.cfg
        self.i += 1
        get = lambda k, default: default if row.get(k) is None else row[k]   # noqa: E731
        tick = get("tick", self.i - 1)
        self.tick = tick
        sensor, sensor_b = row.get("sensor"), row.get("sensor_b")
        power_ok = get("power_ok", True)
        trusted, mismatch, a_lost = choose_reading(sensor, sensor_b, self.last_rx, cfg)
        self.last_rx = trusted
        pump_cmd = get("pump_cmd", False)
        valve_cmd = row.get("valve_cmd")
        self.duty_window.append(valve_cmd / 100 if valve_cmd is not None else (1.0 if pump_cmd else 0.0))
        duty = sum(self.duty_window) / len(self.duty_window)
        tone, status = classify(trusted, power_ok, mismatch, cfg, a_lost, sensor_b is not None)
        return Record(
            tick=tick, level=trusted, sensor=sensor, sensor_b=sensor_b, pump_cmd=pump_cmd,
            pump_flow=get("pump_feedback", pump_cmd), pump_feedback=get("pump_feedback", pump_cmd),
            outflow=row.get("outflow"), packets=get("packets", cfg.normal_packets),
            unknown_writes=get("unknown_writes", 0), new_devices=get("new_devices", 0), probe=get("probe", False),
            power_ok=power_ok, valve_cmd=valve_cmd, valve_pos=row.get("valve_pos"), valve_real=None,
            switch_high=get("switch_high", False), switch_low=get("switch_low", False),
            duty=duty, run_duty=duty, fault_active=False, tone=tone, status=status,
            screen_alarm=screen_alarm(trusted, power_ok, mismatch, a_lost, sensor_b is not None, cfg),
            tamper=get("tamper", False), door=get("door", False), work_order=get("work_order", False),
            bypass=get("bypass", False), gas_alarm=get("gas_alarm", False), bund=get("bund", 0.0),
            interface=row.get("interface"), wall=row.get("wall"), it_alert=get("it_alert", False),
            observed_fields=frozenset(k for k, value in row.items()
                                      if value is not None or k in ("sensor", "sensor_b")),
            equipment_tag=self.equipment, **{k: row.get(k) for k in METADATA if k != "equipment_tag"},
            seal_cmd=row.get("seal_cmd"), seal_open=row.get("seal_open"),
        )

    def describe(self) -> dict:
        return {"kind": self.kind, "name": f"Recorded data: {self.path}", "rows": len(self.rows),
                "columns": self.columns, "lab": False}


def write_sample_csv(path: str, cfg: Config, scenario: str | None, seed: int = 1, backup: bool = True,
                     mode: str = "permanent") -> int:
    """Write a simulated run as a CSV of visible readings only, in the format CsvSource reads. Handy for trying the
    recorded-data path, or as a template for a historian export."""
    sim = TankSimulator(cfg, scenario, mode, backup, seed)
    recs = sim.run()
    names = [f.name for f in fields(Record) if f.name in VISIBLE_FIELDS]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(names)
        for r in recs:
            row = []
            for n in names:
                v = getattr(r, n)
                row.append("" if v is None else int(v) if isinstance(v, bool) else v)
            w.writerow(row)
    return len(recs)
