"""Portable, operator-initiated profiles and progress. No source CSV rows in either file."""
from __future__ import annotations

from datetime import datetime
from hashlib import sha256
import json

from .incidents import now, OUTCOMES
from .intake import prepare, review_site, MAX_BYTES, MAX_COLUMNS
from .review import POINT_LIMIT
from .site import _keys, _unique

MAX_FILE = 1024 * 1024
FORMAT = "fault-or-attack/1"
ACTIONS = {"Note", "Acknowledged", *("Resolved: " + outcome for outcome in OUTCOMES)}


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _id(info):
    return [info["label"], info["anchor"], info["title"]]


def _decision_id(e):
    """Stable across server restarts. User work and generated wall times are excluded."""
    incidents = [[i.id, i.label, i.first_tick, i.last_tick, i.culprit] for i in e.log.items]
    alarm_keys = [_id(w.info) for w in e.archive.windows.values() if w.info["label"] != "REFERENCE"]
    checksum = sha256(_digest([incidents, alarm_keys]).encode())
    for t, (_, _, findings, rules) in enumerate(e.archive.recording, start=1):
        if findings or rules:
            checksum.update(_digest([t, findings, rules]).encode())
    return checksum.hexdigest()


def _profile(e):
    p = e.profile
    profile = {k:p[k] for k in ("site","tag","name")}
    profile["columns"] = e.source.mapping
    profile["mode"] = "evidence" if e.evidence_only else "detector"
    if not e.evidence_only:
        profile["settings"] = p["settings"]
    return profile


def _progress(e, selected):
    points = []
    observations = []
    active = None
    for key, w in e.archive.windows.items():
        if w.info["label"] == "REFERENCE":
            points.append(w.info["anchor"])
        if key == selected:
            active = _id(w.info)
        for item in w.observations:
            observations.append({"case":_id(w.info), **{k:item[k] for k in ("t","who","note","time")}})
    if selected and active is None:
        raise ValueError("Selected review expired. Select an available case or the last sample.")
    actions = []
    generated_times = []
    for incident in e.log.items:
        times = []
        for h in incident.history:
            if h["what"] in ACTIONS:
                actions.append({"id":incident.id, **{k:h[k] for k in ("who","what","note","time")}})
            else:
                times.append(h["time"])
        generated_times.append(times)
    return dict(saved_at=now(), source=e.profile["recording_sha256"], decisions=_decision_id(e),
                initial=e.reference, selected=active, points=points, observations=observations,
                actions=actions, generated_times=generated_times)


def save_file(e, *, include_work=False, selected=None):
    """The digest checks accidental changes. It does not authenticate the operator."""
    with e.lock, e.log.lock:
        if not e.profile or not e.finished:
            raise ValueError("Select a completed site recording")
        if include_work and (not e.can_find or e.source.byte_count > MAX_BYTES
                             or len(e.source.header) > MAX_COLUMNS):
            raise ValueError("This file exceeds the browser import limits. Export the individual cases instead.")
        data = {"format":FORMAT, "profile":_profile(e)}
        if include_work:
            data["progress"] = _progress(e, selected)
        data["sha256"] = _digest(data)
        encoded = json.dumps(data, ensure_ascii=False, allow_nan=False, indent=2).encode("utf-8")
    if len(encoded)>MAX_FILE:
        raise ValueError("Progress exceeds 1 MiB. Download the individual cases instead.")
    return encoded


def _time(value):
    if not isinstance(value,str) or len(value)>40:
        raise ValueError("Invalid saved time")
    stamp = datetime.fromisoformat(value)
    if stamp.tzinfo is None:
        raise ValueError("Saved times must have a UTC offset")
    return stamp.isoformat(timespec="seconds")


def match_file(content, raw):
    if not 0 < len(content) <= MAX_FILE:
        raise ValueError("Choose a nonempty profile or progress file up to 1 MiB")
    try:
        data = json.loads(content.decode("utf-8-sig"), object_pairs_hook=_unique)
    except (ValueError, UnicodeError):
        raise ValueError("Choose a valid profile or progress JSON file from this console") from None
    if not isinstance(data,dict) or data.get("format") != FORMAT:
        raise ValueError("Choose a profile or progress file. Case JSON is a snapshot and cannot resume a review.")
    _keys(data, {"format","profile","sha256"}, {"progress"})
    if data.pop("sha256") != _digest(data):
        raise ValueError("Saved file changed. Choose the original profile or progress file.")
    work = data.get("progress")
    details = None
    if "progress" in data:
        _keys(work, {"saved_at","source","decisions","initial","selected","points","observations",
                     "actions","generated_times"})
        if work["source"] != sha256(raw).hexdigest():
            raise ValueError("This progress belongs to a different recording. Choose the original CSV, unchanged.")
        if any(not isinstance(work[k],list) for k in ("points","observations","actions","generated_times")):
            raise ValueError("Invalid progress lists")
        if len(work["points"]) > POINT_LIMIT:
            raise ValueError("Too many saved review points")
        details = dict(saved_at=_time(work["saved_at"]), observations=len(work["observations"]),
                       actions=len(work["actions"]), points=len(work["points"]))
    prepared = prepare(raw, data["profile"])
    return prepared, data["profile"], work, details

def _locate(e, identity):
    if not isinstance(identity,list) or len(identity)!=3 or type(identity[1]) is not int:
        raise ValueError("Invalid saved case")
    matches = [key for key,w in e.archive.windows.items() if _id(w.info)==identity]
    if len(matches)!=1:
        raise ValueError("Saved case does not match one review in this recording")
    return matches[0]


def _actions(e, work):
    if len(work["generated_times"]) != len(e.log.items):
        raise ValueError("Saved incident list differs from the replay")
    for inc, times in zip(e.log.items,work["generated_times"]):
        if not isinstance(times,list) or len(times)!=len(inc.history) or not times:
            raise ValueError("Saved incident history differs from the replay")
        for item, saved in zip(inc.history,times):
            item["time"] = _time(saved)
        inc.opened = inc.history[0]["time"]
    for item in work["actions"]:
        _keys(item, {"id","who","what","note","time"})
        i, who, note, what = (item[k] for k in ("id","who","note","what"))
        if (type(i) is not int or not 1<=i<=len(e.log.items)
                or not isinstance(who,str) or not who.strip() or len(who)>60
                or not isinstance(note,str) or len(note)>2000
                or not isinstance(what,str) or what not in ACTIONS):
            raise ValueError("Invalid saved incident action")
        if what == "Note":
            inc = e.log.add_note(i,who,note)
        elif what == "Acknowledged":
            inc = e.log.acknowledge(i,who,note)
        else:
            inc = e.log.resolve(i,who,what.removeprefix("Resolved: "),note)
        inc.history[-1].update(time=_time(item["time"]),restored=True)


def resume(prepared, work, details):
    """Re-run the original inputs and validate prior work before publishing a new session."""
    if work is None:
        raise ValueError("A profile has no saved progress")
    site = review_site(prepared, work["initial"])
    e = next(iter(site.engines.values()))
    if work["decisions"] != _decision_id(e):
        raise ValueError("The detector results changed. Start a fresh review and compare the saved handoff.")
    for second in work["points"]:
        e.review_point(second)
    if work["points"] != [w.info["anchor"] for w in e.archive.windows.values() if w.info["label"]=="REFERENCE"]:
        raise ValueError("Saved review points do not match this recording")
    for item in work["observations"]:
        _keys(item, {"case","t","who","note","time"})
        key = _locate(e, item["case"])
        e.observe_review(key,item["t"],item["who"],item["note"])
        e.archive.windows[key].observations[-1].update(time=_time(item["time"]),restored=True)
    _actions(e, work)
    e.profile["resumed"] = details
    selected = _locate(e, work["selected"]) if work["selected"] is not None else None
    return site,selected
