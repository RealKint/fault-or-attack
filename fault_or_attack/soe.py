"""Sequence of events (SOE): every state change, timestamped, for the engineers who investigate a trip.

From the 10 Dec 2026 industry review: after a trip, operators extract sequence-of-event data for the onshore
instrumentation, electrical, reliability and DCS engineers, who verify and validate it before anything is escalated.
The console keeps the same kind of record and can export it for any incident (CSV), with the detector's answers in
the same timeline, so the engineers see what happened and what the detector concluded, side by side.

What is recorded: changes only (not every reading), like a DCS SOE.
    pump command, pump running feedback, valve command moves, power, float switches,
    the operator's screen alarm, doors, tamper, work orders, bypass, gas alarm, office IT incident,
    network events (new device, foreign writes, decoy contact, attempts the DCS refused),
    sensor A or B starting / stopping to report, and every change in the detector's answer.
"""

from __future__ import annotations

import csv
import io
from collections import deque
from datetime import datetime

KEEP = 50_000                 # events kept (a busy day; old ones drop off)
VALVE_STEP = 5.0              # a valve command move smaller than this (%) is not an event
QUIET = 30                    # the same detector answer after this many quiet seconds is logged again

# (field, tag shown in the SOE, how its states are named)
STATES = (
    ("pump_cmd", "P-101 command", ("STOP", "RUN")),
    ("pump_feedback", "P-101 running", ("NO", "YES")),
    ("power_ok", "Instrument power", ("LOST", "OK")),
    ("switch_high", "LSHH-101 high-high switch", ("NORMAL", "TRIPPED")),
    ("switch_low", "LSLL-101 low-low switch", ("NORMAL", "TRIPPED")),
    ("door", "Site gate / door", ("CLOSED", "OPEN")),
    ("tamper", "Instrument tamper switch", ("NORMAL", "OPEN")),
    ("work_order", "Work order", ("CLOSED", "OPEN")),
    ("bypass", "Overfill trip bypass", ("OFF", "ON")),
    ("gas_alarm", "Gas detector", ("NORMAL", "ALARM")),
    ("it_alert", "Office IT incident", ("NONE", "OPEN")),
    ("alarm_shelved", "Tank level alarms", ("IN SERVICE", "SHELVED")),
)
COUNTS = (
    ("new_devices", "Network", "never-seen-before device"),
    ("unknown_writes", "Network", "write from a host that is not the controller"),
    ("decoy_hits", "Network", "decoy PLC contacted"),
    ("blocked_logins", "DCS security", "login refused"),
    ("blocked_writes", "DCS security", "write refused"),
)


class SoeRecorder:
    def __init__(self) -> None:
        self.events: deque[dict] = deque(maxlen=KEEP)
        self.prev = None
        self.prev_answer: str | None = None
        self.answer_seen = -10 ** 9
        self.last_valve: float | None = None
        self.evidence = None      # an EvidenceLog: each event is also written to disk, fingerprinted (evidence.py)

    def _add(self, second: int, tag: str, event: str, detail: str = "") -> None:
        self.events.append({"second": second, "time": datetime.now().isoformat(timespec="seconds"), "tag": tag,
                            "event": event, "detail": detail})
        if self.evidence is not None:
            self.evidence.append("event", second=second, tag=tag, event=event, detail=detail)

    def observe(self, rec, verdict, second: int) -> None:
        p = self.prev
        for field, tag, (off, on) in STATES:
            now = bool(getattr(rec, field))
            if p is None or now != bool(getattr(p, field)):
                if p is not None or now:              # at the start, record only what is already "on"
                    self._add(second, tag, on if now else off)
        for field, tag in (("sensor", "LIT-101 sensor A"), ("sensor_b", "LIT-102 sensor B")):
            now, was = getattr(rec, field), None if p is None else getattr(p, field)
            if p is not None and (now is None) != (was is None):
                self._add(second, tag, "NO SIGNAL" if now is None else "SIGNAL BACK",
                          "" if now is None else f"{now:.1f} %")
        if (rec.screen_alarm or None) != (None if p is None else p.screen_alarm or None):
            if rec.screen_alarm:
                self._add(second, "Operator alarm", "ACTIVE", rec.screen_alarm)
            elif p is not None and p.screen_alarm:
                self._add(second, "Operator alarm", "CLEARED", p.screen_alarm)
        if rec.valve_cmd is not None and (self.last_valve is None or abs(rec.valve_cmd - self.last_valve) >= VALVE_STEP):
            if self.last_valve is not None:
                self._add(second, "FCV-101 command", "MOVED", f"{self.last_valve:.0f} % -> {rec.valve_cmd:.0f} %")
            self.last_valve = rec.valve_cmd
        for field, tag, what in COUNTS:
            n = getattr(rec, field)
            if n:
                self._add(second, tag, what.upper(), f"{n} this second")
        answer = None if verdict is None else f"{verdict.label} . {verdict.culprit}"
        if answer is not None:
            # A new answer is an event; so is the same answer coming back after a quiet spell.
            if answer != self.prev_answer or second - self.answer_seen > QUIET:
                self._add(second, "Detector", verdict.label,
                          f"{verdict.culprit} ({verdict.confidence or 'no'} confidence)")
            self.prev_answer, self.answer_seen = answer, second
        self.prev = rec

    def between(self, start: int, end: int) -> list[dict]:
        return [e for e in self.events if start <= e["second"] <= end]

    def to_csv(self, start: int, end: int, title: str = "") -> str:
        out = io.StringIO()
        w = csv.writer(out)
        if title:
            w.writerow([f"# {title}"])
        w.writerow(["console_second", "time", "tag", "event", "detail"])
        for e in self.between(start, end):
            w.writerow([e["second"], e["time"], e["tag"], e["event"], e["detail"]])
        return out.getvalue()
