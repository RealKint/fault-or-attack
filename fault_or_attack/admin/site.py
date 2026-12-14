"""Replay a site's on/off tank recordings independently, without starting a server."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from hashlib import sha256
import json
import math
from pathlib import Path, PureWindowsPath
import re

from ..config import Config
from .engine import Engine
from .incidents import IncidentLog
from .sources import CsvSource, METADATA, VISIBLE_FIELDS


@dataclass
class Site:
    name: str
    engines: dict[str, Engine]
    profiles: dict[str, dict]


SETTINGS = {"pump_flow", "demand", "sensor_noise", "normal_packets", "low_alarm", "high_alarm"}
FIELDS = set(VISIBLE_FIELDS) | set(METADATA)
RESERVED = re.compile(r"(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\.|$)", re.IGNORECASE)


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _keys(obj, required, optional=()):
    if not isinstance(obj, dict):
        raise ValueError("expected a JSON object")
    missing = required - obj.keys()
    unknown = obj.keys() - required - set(optional)
    if missing:
        raise ValueError("missing keys: " + ", ".join(sorted(missing)))
    if unknown:
        raise ValueError("unknown keys: " + ", ".join(sorted(unknown)))


def _text(value, field):
    if not isinstance(value, str) or not value.strip() or not value.isprintable():
        raise ValueError(f"{field} must be nonempty text")
    return value


def _config(settings):
    _keys(settings, SETTINGS)
    for key, value in settings.items():
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError(f"{key} must be a finite number")
    packets = settings["normal_packets"]
    if type(packets) is not int or packets <= 0:
        raise ValueError("normal_packets must be a positive integer")
    # Config validates the flow, noise, and alarm ranges used by the detector.
    return Config(control="onoff", **settings)


def _recording(root, filename):
    # Apply the Windows path rules even when verifying a manifest on another OS.
    relative = PureWindowsPath(_text(filename, "recording"))
    if (relative.anchor or relative.suffix.lower() != ".csv"
            or any(p.endswith((" ", ".")) or ":" in p or RESERVED.match(p) for p in relative.parts)):
        raise ValueError("recording must be a relative CSV path inside the site directory")
    path = root.joinpath(*relative.parts).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError(f"recording {filename!r} missing or outside the site directory")
    return path


def _tag(tag):
    tag = _text(tag, "tag")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", tag) or RESERVED.match(tag):
        raise ValueError(f"invalid tag {tag!r}. Use 1–64 letters, digits, hyphens or underscores, starting with a letter or digit")
    return tag


def _source(tag, cfg, columns, data, *, explicit=False, evidence_only=False, max_rows=None):
    if not isinstance(columns, dict):
        raise ValueError("columns must map signal names to CSV headers")
    for field, header in columns.items():
        if field not in FIELDS:
            raise ValueError(f"unknown signal {field!r} in columns")
        _text(header, field)
        if header.strip() in {"equipment_tag", "tick", "timestamp"} and header.strip() != field:
            raise ValueError(f"cannot remap {header!r} to {field!r}")
    if len(set(columns.values())) != len(columns):
        raise ValueError("duplicate source column mapping")
    source = CsvSource(tag, cfg, columns, recording=data, explicit=explicit, evidence_only=evidence_only, max_rows=max_rows)
    for field, header in columns.items():
        if header not in source.header:
            raise ValueError(f"mapped column {header!r} for {field} is missing")
    if not {"tick", "timestamp"}.intersection(source.columns):
        raise ValueError("site recordings require a tick or timestamp column")
    if source.equipment is not None and source.equipment != tag:
        raise ValueError(f"recorded equipment_tag {source.equipment!r} conflicts with manifest")
    source.equipment = tag
    return source


def load_site(path: str | Path, log_dir: Path | None = None) -> Site:
    """Validate the full manifest before writing audit logs. Return completed replays in manifest order."""
    manifest = Path(path).resolve()
    data = json.loads(manifest.read_text(encoding="utf-8-sig"), object_pairs_hook=_unique)
    _keys(data, {"site", "equipment"})
    name = _text(data["site"], "site")
    if not isinstance(data["equipment"], list) or not data["equipment"]:
        raise ValueError("equipment must be a nonempty list")
    audit = Path(log_dir).resolve() if log_dir is not None else None
    sources, profiles = {}, {}
    tags, recordings = set(), set()
    for item in data["equipment"]:
        _keys(item, {"tag", "name", "recording", "settings"}, {"columns"})
        tag = _tag(item["tag"])
        if tag.casefold() in tags:
            raise ValueError(f"duplicate equipment tag {tag!r}")
        tags.add(tag.casefold())
        try:
            if audit is not None and (audit / tag).resolve() != audit / tag:
                raise ValueError("audit directory cannot redirect to another location")
            title = _text(item["name"], "name")
            cfg = _config(item["settings"])
            recording = _recording(manifest.parent, item["recording"])
            if recording in recordings:
                raise ValueError("duplicate recording path")
            recordings.add(recording)
            columns = item.get("columns", {})
            raw = recording.read_bytes()
            sources[tag] = _source(tag, cfg, columns, raw)
            profiles[tag] = dict(site=name, tag=tag, name=title, settings=item["settings"],
                                 columns=columns, recording_sha256=sha256(raw).hexdigest())
        except (OSError, ValueError, OverflowError, csv.Error) as exc:
            raise ValueError(f"{tag}: {exc}") from exc

    engines = {}
    for tag, source in sources.items():
        log = IncidentLog(audit / tag if audit is not None else None)
        engine = Engine(source, source.cfg, log)
        engine.profile = profiles[tag]
        log.scope_recording(engine.profile, engine.archive.session)
        while engine.step() is not None:
            pass
        engines[tag] = engine
    return Site(name, engines, profiles)
