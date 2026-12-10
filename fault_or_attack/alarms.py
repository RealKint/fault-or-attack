"""Alarm triage: label each of the operator's own screen alarms, the way alarm management asks.

The 10 Dec 2026 industry review recommended focusing the pilot on alarm management: control rooms handle many alarms
and must tell critical ones from nuisance ones. The DCS raises its alarms (high-high, low-low, signal lost); this
layer puts the detector's answer next to each one:

    Explained          the detector has a firm answer for it (FAULT, ATTACK, HUMAN, PHYSICAL, IT)
    Nuisance: chattering   the same alarm fired 3 or more times within 60 s with nothing behind it (the ISA-18.2
                           definition). Fix: a deadband or an on-delay on that alarm.
    Nuisance: fleeting     it cleared within 5 s with nothing behind it
    Unexplained        still active and the detector sees no cause: field-check it
    Cleared            it cleared and nothing explained it (worth a look in the alarm review)

and keeps the alarm rate: alarms in the last 10 minutes. EEMUA 191 uses about 1 per 10 minutes as manageable and
more than 10 in 10 minutes as an alarm flood.

It reads only the alarm text and the detector's verdicts, so it never changes an answer.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

CHATTER_COUNT, CHATTER_WINDOW = 3, 60     # ISA-18.2: 3 or more activations of one alarm within 60 s
FLEETING = 5                              # cleared within this many seconds
LINK = 30                                 # a verdict this close to an alarm explains it
RATE_WINDOW, FLOOD = 600, 10              # EEMUA 191: alarms per 10 minutes; more than 10 = flood
KEEP = 50                                 # rows kept for the screen


@dataclass
class AlarmRow:
    id: int
    text: str
    first: int                            # console second of the first activation
    last: int                             # console second of the latest activation
    active: bool = True
    cleared_at: int | None = None
    activations: list[int] = field(default_factory=list)
    explained_by: str | None = None

    def recent_activations(self, now: int) -> int:
        return sum(1 for t in self.activations if now - t <= CHATTER_WINDOW)


class AlarmTriage:
    def __init__(self) -> None:
        self.rows: deque[AlarmRow] = deque(maxlen=KEEP)
        self.starts: deque[int] = deque()            # every activation, for the alarm rate
        self.firm: deque[tuple[int, str]] = deque(maxlen=500)   # (second, "LABEL . culprit") of firm verdicts
        self.current: str | None = None
        self.next_id = 1
        self.now = 0

    def observe(self, alarm: str | None, verdict, clock: int) -> None:
        """One console second: the operator's screen alarm (None = none) and the detector's verdict (or None)."""
        self.now = clock
        if verdict is not None and verdict.label != "UNKNOWN":
            self.firm.append((clock, f"{verdict.label} . {verdict.culprit}"))
        if alarm != self.current:
            if self.current is not None:
                self._clear(self.current, clock)
            if alarm is not None:
                self._activate(alarm, clock)
            self.current = alarm
        while self.starts and clock - self.starts[0] > RATE_WINDOW:
            self.starts.popleft()
        for row in self.rows:
            if row.explained_by is None:
                row.explained_by = self._explanation(row)

    def _activate(self, text: str, clock: int) -> None:
        self.starts.append(clock)
        for row in reversed(self.rows):
            if row.text == text and clock - row.last <= CHATTER_WINDOW:
                row.last, row.active, row.cleared_at = clock, True, None
                row.activations.append(clock)
                return
        self.rows.append(AlarmRow(self.next_id, text, clock, clock, activations=[clock]))
        self.next_id += 1

    def _clear(self, text: str, clock: int) -> None:
        for row in reversed(self.rows):
            if row.text == text and row.active:
                row.active, row.cleared_at = False, clock
                return

    def _explanation(self, row: AlarmRow) -> str | None:
        end = row.cleared_at if row.cleared_at is not None else self.now
        for t, what in reversed(self.firm):
            if row.first - LINK <= t <= end + LINK:
                return what
        return None

    # --- what the console shows ---------------------------------------------------------------
    def triage(self, row: AlarmRow) -> tuple[str, str]:
        if row.explained_by:
            return "Explained", f"by the detector: {row.explained_by}"
        n = len(row.activations)
        if n >= CHATTER_COUNT and row.activations[-1] - row.activations[-CHATTER_COUNT] <= CHATTER_WINDOW:
            return ("Nuisance: chattering",
                    f"fired {n} times since second {row.first} with no fault or attack behind it. Add a deadband "
                    "or an on-delay to this alarm (ISA-18.2).")
        if not row.active and row.cleared_at - row.last <= FLEETING:
            return ("Nuisance: fleeting",
                    f"cleared after {row.cleared_at - row.last} s with nothing behind it. Consider an on-delay.")
        if row.active:
            return "Unexplained", "active, and the detector sees no fault or attack: field-check it."
        return "Cleared", "cleared, and nothing explained it: look at it in the alarm review."

    def rate(self) -> dict:
        n = len(self.starts)
        status = "flood" if n > FLOOD else "high" if n > 1 else "ok"
        return {"last_10_min": n, "status": status,
                "text": (f"{n} alarm(s) in the last 10 minutes: "
                         + ("an ALARM FLOOD (more than 10; EEMUA 191)" if status == "flood"
                            else "above the 1-per-10-minutes guideline" if status == "high"
                            else "within the 1-per-10-minutes guideline"))}

    def summary(self, limit: int = 8) -> dict:
        rows = []
        for row in list(self.rows)[-limit:][::-1]:
            label, reason = self.triage(row)
            rows.append({"id": row.id, "text": row.text, "first": row.first, "last": row.last, "active": row.active,
                         "count": len(row.activations), "triage": label, "reason": reason})
        counts: dict[str, int] = {}
        for row in self.rows:
            label = self.triage(row)[0]
            counts[label] = counts.get(label, 0) + 1
        return {"rate": self.rate(), "rows": rows, "counts": counts}
