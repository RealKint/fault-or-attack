"""Bounded, in-memory CSV intake for a local historical review. No file paths from the client."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import io

from ..config import Config
from .engine import Engine
from .incidents import IncidentLog
from .review import FIND_ROWS
from .site import Site, _config, _keys, _source, _tag, _text
from .sources import CsvSource, VISIBLE_FIELDS, _csv_rows


MAX_BYTES = 4 * 1024 * 1024
MAX_ROWS = FIND_ROWS
MAX_COLUMNS = 96


def inspect_csv(raw: bytes) -> dict:
    """Preview just the first record. The complete file is checked after column selection."""
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError("Choose a nonempty CSV up to 4 MiB")
    if b"\0" in raw:
        raise ValueError("Use a UTF-8 CSV without null characters")
    with io.TextIOWrapper(io.BytesIO(raw), newline="", encoding="utf-8-sig") as stream:
        reader = _csv_rows(stream, True)
        _, headers = next(reader, (None, []))
        if not 2 <= len(headers) <= MAX_COLUMNS:
            raise ValueError(f"Expected a comma-separated header with 2 to {MAX_COLUMNS} columns")
        if any(not h.strip() or not h.isprintable() or len(h) > 128 for h in headers):
            raise ValueError("Each column needs a readable name up to 128 characters")
        if len({h.strip().casefold() for h in headers}) != len(headers):
            raise ValueError("Duplicate column names. Give each CSV column a distinct name")
        line, first = next(reader, (None, []))
        if not line:
            raise ValueError("CSV has a header but no data rows")
        if len(first) != len(headers):
            raise ValueError(f"line {line}: expected {len(headers)} CSV cells, got {len(first)}")
        return {"headers": headers, "first": [x[:128] for x in first]}


@dataclass
class Prepared:
    source: CsvSource
    profile: dict
    summary: dict


def _summary(src: CsvSource, digest: str) -> dict:
    rows = src.rows
    present = {k: sum(r.get(k) is not None for r in rows) for k in src.columns}
    stamps = [r.get("timestamp") for r in (rows[0], rows[-1])]
    ticks = [r.get("tick") for r in (rows[0], rows[-1])]
    active = set()
    alarms = mismatches = writes = compared = ages = 0
    for r in rows:
        key = r.get("alarm_code") or r.get("source_alarm")
        if key:
            if r.get("alarm_state") == "clear":
                active.discard(key)
            elif key not in active:
                alarms += 1
                active.add(key)
        if r.get("pump_cmd") is not None and r.get("pump_feedback") is not None:
            compared += 1
            mismatches += int(r["pump_cmd"] != r["pump_feedback"])
        if (r.get("feedback_clock_shared") and r.get("pump_feedback") is not None
                and r.get("feedback_measured_ms") is not None and r.get("feedback_received_ms") is not None):
            ages += 1
        if r.get("unknown_writes"):
            writes += 1
    return dict(rows=len(rows), times=stamps, ticks=ticks, present=present, source_alarms=alarms,
                mismatch_samples=mismatches, compared_samples=compared, feedback_ages=ages,
                write_samples=writes, recording_sha256=digest)


def prepare(raw: bytes, options: dict) -> Prepared:
    """Use only mapped channels. Never substitute simulator values for missing CSV cells."""
    header = inspect_csv(raw)["headers"]
    _keys(options, {"site", "name", "tag", "mode", "columns"}, {"settings"})
    tag = _tag(options["tag"])
    site, name = _text(options["site"], "site"), _text(options["name"], "equipment name")
    if len(site) > 100 or len(name) > 100:
        raise ValueError("Site and equipment names must each fit in 100 characters")
    mode = options["mode"]
    if mode not in ("evidence", "detector"):
        raise ValueError("Choose evidence only or the on/off pump detector")
    evidence = mode == "evidence"
    if evidence and "settings" in options:
        raise ValueError("Evidence only does not use detector settings")
    # CsvSource uses Config for playback bookkeeping. No detector is created in evidence mode.
    cfg = Config() if evidence else _config(options.get("settings"))
    mapping = options["columns"]
    if not isinstance(mapping, dict):
        raise ValueError("Map signals to CSV column names")
    for col in header:
        if col.strip().casefold() == "equipment_tag" and mapping.get("equipment_tag") != col:
            raise ValueError("Map the equipment_tag column so the recording identity can be verified")
    src = _source(tag, cfg, mapping, raw, explicit=True, evidence_only=evidence, max_rows=MAX_ROWS)
    digest = sha256(raw).hexdigest()
    summary = _summary(src, digest)
    summary["ignored"] = [h for h in header if h not in mapping.values()]
    signals = (set(VISIBLE_FIELDS) - {"tick"}) | {"source_alarm", "alarm_code"}
    if not any(summary["present"].get(k) for k in signals):
        raise ValueError("Map at least one populated signal or alarm column")
    if not evidence and not summary["present"].get("sensor"):
        raise ValueError("The on/off pump detector requires level A readings in percent")
    profile = dict(site=site, tag=tag, name=name, mode=mode, settings=options.get("settings"),
                   columns=dict(mapping), recording_sha256=digest, present=summary["present"],
                   rows=len(src.rows), times=summary["times"], ticks=summary["ticks"])
    return Prepared(src, profile, summary)


def review_site(prepared: Prepared, focus: int | None = None) -> Site:
    """Open one isolated recording. A selected sample never becomes a source alarm."""
    source, profile = prepared.source, prepared.profile
    if source.i:
        raise ValueError("This recording has already been reviewed")
    if focus is not None and (type(focus) is not int or not 1 <= focus <= len(source.rows)):
        raise ValueError(f"Choose a review second between 1 and {len(source.rows)}")
    evidence = profile["mode"] == "evidence"
    if evidence and not prepared.summary["source_alarms"] and focus is None:
        focus = len(source.rows)
    engine = Engine(source, source.cfg, IncidentLog(), evidence_only=evidence, reference=focus)
    engine.profile = profile
    while engine.step() is not None:
        pass
    tag = profile["tag"]
    return Site(profile["site"], {tag: engine}, {tag: profile})
