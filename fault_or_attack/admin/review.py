"""Bounded, run-scoped captures of observed signals. Called under the engine lock."""
from __future__ import annotations

from collections import OrderedDict, deque
from copy import deepcopy
from dataclasses import asdict, dataclass, field
from uuid import uuid4

from ..explanation import explain
from ..signals import has_signals
from .incidents import now
from .investigation import investigate
from .sources import METADATA, VISIBLE_FIELDS

BEFORE, AFTER, LIMIT = 120, 60, 200
FIND_ROWS, POINT_LIMIT = 14_400, 24


def readings(rec):
    return {k: getattr(rec, k) if has_signals(rec, k) else None for k in VISIBLE_FIELDS}


def metadata(rec):
    return {k: getattr(rec, k) for k in (*METADATA, "feedback_age_ms")}


def finding(v):
    result = asdict(v)
    result.pop("also", None)
    result.pop("action", None)
    return result


@dataclass
class Capture:
    info: dict
    samples: list
    assessment: dict
    ended: bool = False
    observations: list[dict] = field(default_factory=list)

    def coverage(self):
        begin, end = self.samples[0]["t"], self.samples[-1]["t"]
        anchor = self.info["anchor"]
        complete = begin == anchor - BEFORE and end == anchor + AFTER
        state = "complete" if complete else "partial" if self.ended or end == anchor + AFTER else "collecting"
        return {"state": state, "first": begin, "last": end,
                "prefix_missing": begin > anchor - BEFORE, "suffix_missing": end < anchor + AFTER}


def _sample(t, rec, findings, rules):
    sample = dict(t=t, plant_t=rec.tick, metadata=metadata(rec), **readings(rec),
                  findings=findings, rules=rules)
    sample["work_context"] = ("No permit data" if sample["work_order"] is None else
                              "Open work order" if sample["work_order"] else "No work order recorded")
    return sample


def timeline(samples):
    events = []
    prev = None
    for sample in samples:
        t = sample["t"]
        def event(kind, text):
            events.append({"t": t, "kind": kind, "text": text})

        m = sample["metadata"]
        if m["alarm_code"] or m["source_alarm"]:
            event("source", " · ".join(x for x in (m["alarm_code"], m["source_alarm"], m["alarm_state"]) if x))
        if sample["new_devices"]:
            event("device", f'New devices recorded: {sample["new_devices"]}')
        if sample["unknown_writes"]:
            event("write", f'Writes from outside the controller: {sample["unknown_writes"]}')
        if sample["pump_feedback"] is not None and (m["feedback_age_ms"] or 0) >= 1000:
            if (not prev or prev["pump_feedback"] is None
                    or prev["metadata"]["feedback_age_ms"] != m["feedback_age_ms"]):
                event("timing", f'Motor feedback arrived {m["feedback_age_ms"]} ms after measurement')
        for field, name in (("work_order","Work order"), ("bypass","Overfill trip bypass"),
                            ("door","Access"), ("tamper","Tamper switch"), ("switch_high","High switch"),
                            ("switch_low","Low switch"), ("power_ok","Power")):
            if prev and prev[field] is not None and sample[field] is None:
                event("coverage", name + " unavailable")
            elif sample[field] is not None and (not prev or prev[field] is None):
                if sample[field] != (field == "power_ok"):
                    event("context", name + (" observed on" if sample[field] else " observed off"))
                elif prev:
                    event("available", name + " available")
            elif sample[field] is not None and prev[field] != sample[field]:
                event("context", name + (" on" if sample[field] else " off"))
        if None not in (sample["pump_cmd"], sample["pump_feedback"]):
            if sample["pump_cmd"] != sample["pump_feedback"]:
                if not prev or any(prev[k] != sample[k] for k in ("pump_cmd","pump_feedback")):
                    event("mismatch", "Command on · motor reports stopped" if sample["pump_cmd"]
                          else "Command off · motor reports running")
            elif prev and None not in (prev["pump_cmd"], prev["pump_feedback"]) and prev["pump_cmd"] != prev["pump_feedback"]:
                event("agreement", "Command and feedback agree again")
        if prev:
            for k in ("pump_cmd", "pump_feedback", "sensor", "sensor_b", "unknown_writes", "new_devices", "packets"):
                if (prev[k] is None) != (sample[k] is None):
                    missing = sample[k] is None
                    event("coverage" if missing else "available", k.replace("_"," ") + (" missing" if missing else " available"))
        for v in sample["findings"]:
            if prev is None or not any(all(old[k] == v[k] for k in ("label", "culprit", "confidence"))
                                        for old in prev["findings"]):
                event("finding", f'{v["label"]} · {v["culprit"]} · {v["confidence"]} agreement')
        if prev and prev["findings"] and not sample["findings"]:
            event("quiet", "No rule fired on this sample")
        prev = sample
    return events


class Archive:
    def __init__(self):
        self.session = uuid4().hex
        self.serial = 0
        self.version = 0
        self.windows = OrderedDict()
        self.before = deque(maxlen=BEFORE)
        self.collecting = set()
        self.source_active = {}
        self.source_count = 0
        self.recording = []  # bounded, completed site replays only

    def finish_run(self):
        for key in self.collecting:
            self.windows[key].ended = True
        self.collecting.clear()
        self.before.clear()
        self.source_active.clear()
        self.version += 1

    def _begin(self, sample, run, title, assessment, incident=None, *, reference=False):
        self.serial += 1
        key = f"{self.session}-{run}-{self.serial}"
        t = sample["t"]
        info = dict(id=key, run=run, anchor=t, title=title, incident_id=incident.id if incident else None,
                    label=incident.label if incident else "SOURCE", last=t, count=1)
        if reference:
            info.update(label="REFERENCE", count=0)
        if sample["metadata"].get("timestamp"):
            info["timestamp"] = sample["metadata"]["timestamp"]
        self.windows[key] = Capture(info, [*self.before, sample], assessment)
        self.collecting.add(key)
        if len(self.windows) > LIMIT:
            # Keep the requested review point even when a noisy recording fills the queue.
            expired = next(key for key, w in self.windows.items() if w.info["label"] != "REFERENCE")
            del self.windows[expired]
            self.collecting.discard(expired)
            # Only a clear ends an active source episode, even after its capture expires.
        self.version += 1
        return key

    def append(self, rec, t, log, trace, *, evidence_only=False, reference=False, index=False):
        verdict = log.matches[0][1] if log.matches else None
        findings = [finding(v) for _,v,_ in log.matches]
        rules = deepcopy(trace)
        sample = _sample(t, rec, findings, rules)
        if index:
            # Retain exact observations and decisions. Seeking never runs the detector again.
            self.recording.append((rec, verdict, findings, rules))
        for key in tuple(self.collecting):
            window = self.windows[key]
            window.samples.append(sample)
            if t >= window.info["anchor"] + AFTER:
                self.collecting.remove(key)
                self.version += 1
        for inc,v,begins in log.matches:
            if begins:
                inc.review_id = self._begin(sample, log.run, v.culprit, explain(v,rec), inc)
            elif inc.review_id in self.windows:
                self._repeat(inc.review_id,t)
        source_key = rec.alarm_code or rec.source_alarm
        if source_key:
            if rec.alarm_state == "clear":
                self.source_active.pop(source_key, None)
            elif source_key in self.source_active:
                if self.source_active[source_key] in self.windows:
                    self._repeat(self.source_active[source_key],t)
            else:
                self.source_count += 1
                title = " · ".join(x for x in (rec.alarm_code, rec.source_alarm) if x)
                v = log.matches[0][1] if log.matches else None
                self.source_active[source_key] = self._begin(sample,log.run,title,explain(v,rec,evidence_only=evidence_only))
        if reference:
            v = log.matches[0][1] if log.matches else None
            self._begin(sample, log.run, "Selected sample", explain(v, rec, evidence_only=evidence_only), reference=True)
        self.before.append(sample)

    def _range(self, first, last):
        for t in range(first, last + 1):
            rec, _, findings, rules = self.recording[t-1]
            yield _sample(t, rec, findings, rules)

    def times(self):
        """Compact event list and exact row clocks for a completed recording."""
        rows = self.recording
        rec = rows[0][0]
        events = timeline(self._range(1, len(rows)))
        return dict(session=self.session, rows=len(rows), first_tick=readings(rec)["tick"],
                    timestamps=[r.timestamp for r, *_ in rows] if rec.timestamp else [],
                    events=events, before=BEFORE, after=AFTER, max_points=POINT_LIMIT)

    def point(self, t, run, *, evidence_only):
        """Pin a new window without displacing alarms or modifying an existing review."""
        if type(t) is not int or not 1 <= t <= len(self.recording):
            raise ValueError("Choose a sample in this recording")
        points = [w for w in self.windows.values() if w.info["label"] == "REFERENCE"]
        for window in points:
            if window.info["anchor"] == t:
                return window.info["id"]
        if len(points) >= POINT_LIMIT:
            raise ValueError(f"All {POINT_LIMIT} review points are in use. Export your work before reopening the recording.")
        first, last = max(1, t - BEFORE), min(len(self.recording), t + AFTER)
        samples = list(self._range(first, last))
        rec, verdict, _, _ = self.recording[t-1]
        assessment = explain(verdict, rec, evidence_only=evidence_only)
        self.serial += 1
        key = f"{self.session}-{run}-{self.serial}"
        info = dict(id=key, run=run, anchor=t, title="Selected sample", incident_id=None,
                    label="REFERENCE", last=t, count=0)
        if rec.timestamp:
            info["timestamp"] = rec.timestamp
        self.windows[key] = Capture(info, samples, assessment, ended=True)
        self.version += 1
        return key

    def _repeat(self, key, t):
        info = self.windows[key].info
        if info["last"] != t:
            info["last"] = t
            info["count"] += 1
            self.version += 1

    def index(self, log):
        return [{**w.info, "state": w.coverage()["state"], "note_count": len(w.observations),
                 "status": log.get(w.info["incident_id"]).status if w.info["incident_id"] else "recorded"}
                for w in reversed(self.windows.values())]

    def add_observation(self, key, t, who, note):
        window = self.windows[key]
        if window.info["incident_id"] is not None:
            raise ValueError("Add the note to the incident record instead")
        if not isinstance(who,str) or not 1 <= len(who.strip()) <= 60:
            raise ValueError("Enter an operator name up to 60 characters")
        if not isinstance(note,str) or not 1 <= len(note.strip()) <= 1900:
            raise ValueError("Enter a field observation up to 1,900 characters")
        if type(t) is not int or not window.samples[0]["t"] <= t <= window.samples[-1]["t"]:
            raise ValueError("Select a sample in this capture")
        row = window.samples[t - window.samples[0]["t"]]
        item = dict(time=now(), who=who.strip(), note=note.strip(), t=t, source_tick=row["tick"],
                    timestamp=row["metadata"].get("timestamp"))
        window.observations.append(item)
        self.version += 1
        return item

    def observation_index(self):
        return [dict(review_id=key, label=w.info["label"], title=w.info["title"], anchor=w.info["anchor"], **item)
                for key,w in self.windows.items() for item in w.observations]

    def snapshot(self, key, log, kind):
        window = self.windows[key]
        inc_id = window.info["incident_id"]
        incident = asdict(log.get(inc_id)) if inc_id else None
        if incident:
            for field in ("drill", "review_id", "playbook", "action"):
                incident.pop(field, None)
        # Samples never change after capture. Copy the list under lock and
        # expand the payload only once the engine can continue stepping.
        return dict(**window.info, source=kind, captured_at=now(), coverage=window.coverage(),
                    observations=list(window.observations),
                    revision=f"{self.version}.{log.version}.{window.samples[-1]['t']}",
                    samples=list(window.samples), assessment=window.assessment, incident=incident)


def materialise(snapshot):
    result = deepcopy(snapshot)
    result["investigation"] = investigate(result)
    result["events"] = timeline(result["samples"])
    events = result["events"]
    result["first_finding"] = next((e["t"] for e in events if e["kind"] == "finding"), None)
    result["first_source_alarm"] = next((s["t"] for s in result["samples"]
        if (s["metadata"]["source_alarm"] or s["metadata"]["alarm_code"])
        and s["metadata"]["alarm_state"] != "clear"), None)
    result["first_observed"] = next((e["t"] for e in events
        if result["investigation"]["from"] <= e["t"] <= result["anchor"] and
        e["kind"] in ("device", "write", "timing", "mismatch", "coverage", "context")), None)
    return result
