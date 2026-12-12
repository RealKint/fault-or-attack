"""Alarm triage: label each of the operator's own screen alarms, the way alarm management asks.

The 10 Dec 2026 industry review recommended focusing the pilot on alarm management: control rooms handle many alarms
and must tell critical ones from nuisance ones. The DCS raises its alarms (high-high, low-low, signal lost); this
layer puts the detector's answer next to each one:

    Explained          the detector has a firm answer for it (FAULT, ATTACK, HUMAN, PHYSICAL, IT)
    SUPPRESSED         the alarm is active but hidden from the operator by a shelve nobody authorised
    Shelved            the alarm is active but shelved by an authorised engineer, with a time limit (ISA-18.2 11.7.2)
    Nuisance: chattering   the same alarm fired 3 or more times within 60 s with nothing behind it.
                           Fix: a deadband or an on-delay on that alarm.
    Nuisance: fleeting     it cleared within 5 s with nothing behind it
    Unexplained        still active and the detector sees no cause: field-check it
    Cleared            it cleared and nothing explained it (worth a look in the alarm review)

Where the numbers come from (checked against ANSI/ISA-18.2-2016 and Eni's 2021 summary of EEMUA 191):
    - alarm flood: more than 10 alarms in 10 minutes. ISA-18.2 and EEMUA 191 agree.
    - alarm rate: about 1 alarm per 10 minutes is the target, about 2 may be manageable (both documents).
    - chattering and fleeting: both documents want ZERO of them but give no numeric definition, so 3-in-60 s and
      5 s are our own design choices.
    - priority: every alarm gets one from the consequence of not acting and the time the operator has (ISA-18.2
      rationalisation; Eni's in-house matrix works the same way). Across a plant, aim for about 80 % low, 15 %
      medium, 5 % high.

Each alarm also carries its rationalisation record (consequence, what to do, time to respond): the fields
ISA-18.2 asks the alarm documentation to hold, so the operator never sees an alarm without an action.

It reads only the alarm text, the shelve state and the detector's verdicts, so it never changes an answer.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

CHATTER_COUNT, CHATTER_WINDOW = 3, 60     # our threshold: the standards want zero chattering but give no number
FLEETING = 5                              # cleared within this many seconds (our threshold, as above)
LINK = 30                                 # a verdict this close to an alarm explains it
RATE_WINDOW, FLOOD = 600, 10              # ISA-18.2 / EEMUA 191: alarms per 10 minutes; more than 10 = flood
TARGET, MANAGEABLE = 1, 2                 # alarms per 10 minutes: the target, and the most that may be manageable
KEEP = 50                                 # rows kept for the screen

PRIORITIES = ("High", "Medium", "Low")
PRIORITY_TARGET = {"High": 5, "Medium": 15, "Low": 80}   # % of a plant's alarms (ISA-18.2 and EEMUA 191)


@dataclass(frozen=True)
class Rationale:
    """One alarm's rationalisation record: why it exists and what the operator must do."""
    priority: str        # High / Medium / Low, from consequence x time to respond
    consequence: str     # what happens if nobody acts
    action: str          # what the operator does
    respond_in: str      # how long the operator has


# Priority = how bad the consequence is if nobody acts x how fast they must act (the matrix ISA-18.2 rationalisation
# and Eni's in-house standard use). The hard-wired high-high switch and trip stay the last protection either way.
RATIONALE: dict[str, Rationale] = {
    "No power": Rationale(
        "High", "The controller and level instruments go dark; the tank can overfill or run dry unseen.",
        "Check the instrument supply and the UPS; put the pump in a safe state; send a technician.", "under 3 min"),
    "High-level alarm": Rationale(
        "High", "Overfill and spill: fire and environmental risk. Only the hard-wired high-high trip is left.",
        "Confirm on backup sensor B; stop the pump; check nothing is forcing it on.", "3 to 30 min"),
    "Sensor A signal lost": Rationale(
        "Medium", "The controller runs on the backup reading, or blind if there is none.",
        "Confirm the backup reading looks right; raise a work order for sensor A.", "3 to 30 min"),
    "Sensor mismatch": Rationale(
        "Medium", "One level reading is wrong and it is not yet known which.",
        "Check the real level in the field; raise a work order for the bad sensor.", "3 to 30 min"),
    "Low-level alarm": Rationale(
        "Low", "The pump downstream can lose suction; supply is interrupted.",
        "Check the supply and the outflow; refill the tank.", "over 30 min"),
}


def rationale(text: str) -> Rationale | None:
    """The record for an alarm text (the screen adds detail like ', backup in use'), or None if not rated."""
    for key, r in RATIONALE.items():
        if text.startswith(key):
            return r
    return None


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
    hidden: str | None = None             # "authorised" / "unauthorised": shelved, so the operator never saw it

    def recent_activations(self, now: int) -> int:
        return sum(1 for t in self.activations if now - t <= CHATTER_WINDOW)


class AlarmTriage:
    def __init__(self) -> None:
        self.rows: deque[AlarmRow] = deque(maxlen=KEEP)
        self.starts: deque[int] = deque()            # every activation the operator saw, for the alarm rate
        self.firm: deque[tuple[int, str]] = deque(maxlen=500)   # (second, "LABEL . culprit") of firm verdicts
        self.current: str | None = None
        self.next_id = 1
        self.now = 0
        self.shelve: dict | None = None              # the level alarms' shelve, while one is on

    def observe(self, alarm: str | None, verdict, clock: int, hidden: str | None = None, shelved: bool = False,
                authorised: bool = False) -> None:
        """One console second: the operator's screen alarm (None = none), the detector's verdict (or None), and the
        shelve state: whether the level alarms are shelved, whether an authorised account did it, and the alarm the
        shelve is hiding right now (None if nothing would be showing anyway)."""
        self.now = clock
        if verdict is not None and verdict.label != "UNKNOWN":
            self.firm.append((clock, f"{verdict.label} . {verdict.culprit}"))
        if shelved:
            if self.shelve is None or self.shelve["authorised"] != authorised:
                self.shelve = {"since": clock, "authorised": authorised}
        else:
            self.shelve = None
        how = ("authorised" if authorised else "unauthorised") if shelved and hidden and not alarm else None
        seen = alarm or (hidden if how else None)
        if seen != self.current:
            if self.current is not None:
                self._clear(self.current, clock)
            if seen is not None:
                self._activate(seen, clock, how)
            self.current = seen
        elif seen is not None and how:
            for row in reversed(self.rows):
                if row.text == seen and row.active:
                    row.hidden = row.hidden or how
                    break
        while self.starts and clock - self.starts[0] > RATE_WINDOW:
            self.starts.popleft()
        for row in self.rows:
            if row.explained_by is None:
                row.explained_by = self._explanation(row)

    def _activate(self, text: str, clock: int, hidden: str | None = None) -> None:
        if hidden is None:
            self.starts.append(clock)                # a shelved alarm is not annunciated, so it is not in the rate
        for row in reversed(self.rows):
            if row.text == text and clock - row.last <= CHATTER_WINDOW:
                row.last, row.active, row.cleared_at = clock, True, None
                row.activations.append(clock)
                row.hidden = row.hidden or hidden
                return
        self.rows.append(AlarmRow(self.next_id, text, clock, clock, activations=[clock], hidden=hidden))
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
        if row.hidden == "unauthorised":
            return ("SUPPRESSED",
                    "active but hidden from the operator by a shelve nobody authorised. ISA-18.2 says unauthorised "
                    "suppression must never happen: treat it as an attack until proven otherwise.")
        if row.hidden == "authorised":
            return ("Shelved", "active but shelved by an authorised engineer, with a time limit. It returns by itself "
                               "when the shelve expires.")
        if row.explained_by:
            return "Explained", f"by the detector: {row.explained_by}"
        n = len(row.activations)
        if n >= CHATTER_COUNT and row.activations[-1] - row.activations[-CHATTER_COUNT] <= CHATTER_WINDOW:
            return ("Nuisance: chattering",
                    f"fired {n} times since second {row.first} with no fault or attack behind it. Add a deadband "
                    "or an on-delay to this alarm.")
        if not row.active and row.cleared_at - row.last <= FLEETING:
            return ("Nuisance: fleeting",
                    f"cleared after {row.cleared_at - row.last} s with nothing behind it. Consider an on-delay.")
        if row.active:
            return "Unexplained", "active, and the detector sees no fault or attack: field-check it."
        return "Cleared", "cleared, and nothing explained it: look at it in the alarm review."

    def rate(self) -> dict:
        n = len(self.starts)
        status = "flood" if n > FLOOD else "high" if n > MANAGEABLE else "busy" if n > TARGET else "ok"
        text = {"flood": "an ALARM FLOOD (more than 10 in 10 minutes; ISA-18.2 and EEMUA 191)",
                "high": "above the 2-per-10-minutes most operators can manage",
                "busy": "above the 1-per-10-minutes target, still manageable",
                "ok": "within the 1-per-10-minutes target"}[status]
        return {"last_10_min": n, "status": status, "text": f"{n} alarm(s) in the last 10 minutes: {text}"}

    def shelve_state(self) -> dict | None:
        if self.shelve is None:
            return None
        s = self.shelve
        if s["authorised"]:
            text = (f"Tank level alarms SHELVED since second {s['since']} by an authorised engineer (time-limited, "
                    "logged).")
        else:
            text = (f"Tank level alarms SUPPRESSED since second {s['since']}: shelved by an account that is not "
                    "authorised to. The operator would not see a high level.")
        return {"since": s["since"], "authorised": s["authorised"], "text": text}

    def summary(self, limit: int = 8) -> dict:
        rows = []
        for row in list(self.rows)[-limit:][::-1]:
            label, reason = self.triage(row)
            r = rationale(row.text)
            rows.append({"id": row.id, "text": row.text, "first": row.first, "last": row.last, "active": row.active,
                         "count": len(row.activations), "triage": label, "reason": reason,
                         "priority": r.priority if r else "Not rated",
                         "consequence": r.consequence if r else None, "action": r.action if r else None,
                         "respond_in": r.respond_in if r else None})
        counts: dict[str, int] = {}
        by_priority = {p: 0 for p in (*PRIORITIES, "Not rated")}
        for row in self.rows:
            label = self.triage(row)[0]
            counts[label] = counts.get(label, 0) + 1
            r = rationale(row.text)
            by_priority[r.priority if r else "Not rated"] += 1
        return {"rate": self.rate(), "rows": rows, "counts": counts, "shelve": self.shelve_state(),
                "priorities": {"counts": by_priority, "target_percent": PRIORITY_TARGET}}
