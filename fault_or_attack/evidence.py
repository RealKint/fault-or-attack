"""Evidence log: a tamper-evident record of what the plant did and what the detector concluded.

Why it exists (Dragos 2025 OT Year in Review webinar, oil and gas edition): when something goes wrong in a plant,
the engineers cannot tell a fault from an attack because the data has already gone; nobody kept it. Oil and gas
tabletop exercises scored "major challenges" on DOCUMENT. And from our 10 Dec 2026 industry review: after a trip the
onshore engineers verify sequence-of-event data before anything is escalated to BruCERT.

So the console writes every state change, every detector answer, every operator action and regular readings to
disk the moment they happen (one JSON object per line, in admin_logs/evidence-*.jsonl). It survives a console crash.

Tamper-evident: every line carries a SHA-256 fingerprint of itself AND of the line before it (a hash chain, the
idea behind certificate-transparency logs). Change one number in an old line and its fingerprint no longer matches;
delete a line and the next line's "prev" no longer matches. `verify()` finds the first broken line.

What it cannot do on its own: someone with full control of the laptop could rewrite the WHOLE file and recompute
every fingerprint. The defence is to keep the latest fingerprint somewhere else (the printed incident report shows
it; copy it to a second laptop or the shift log). `verify(path, expect=that_fingerprint)` then proves the file
still contains it, i.e. nothing up to that point was rewritten or cut off.

    python "FAULT OR ATTACK.py" --verify-log                      # the newest evidence log in admin_logs/
    python "FAULT OR ATTACK.py" --verify-log FILE --expect HASH   # and check it still holds a fingerprint
"""

from __future__ import annotations

import hashlib
import json
import threading
from datetime import datetime
from pathlib import Path

GENESIS = "0" * 64          # the "previous fingerprint" of the very first line


def now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def fingerprint(entry: dict) -> str:
    """SHA-256 of the entry without its own "hash" field. Keys are sorted so the same entry always gives the same
    text, whatever order Python happens to keep them in. The entry includes "prev", which chains it to the line
    before."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    text = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class EvidenceLog:
    """Appends fingerprinted lines to one file. Safe to call from the engine thread and the web server's threads."""

    def __init__(self, path: Path, source: str = "") -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.lock = threading.Lock()
        self.count = 0
        self.head = GENESIS
        self.write_errors = 0
        self.append("start", source=source, note="evidence log started")

    def append(self, kind: str, **fields) -> str:
        """Write one entry; returns its fingerprint."""
        with self.lock:
            entry = {"n": self.count + 1, "time": now(), "kind": kind, **fields, "prev": self.head}
            entry["hash"] = fingerprint(entry)
            try:
                with open(self.path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, ensure_ascii=False) + "\n")
            except OSError:
                self.write_errors += 1      # a full disk must not stop the console; verify() will show the gap
            self.count += 1
            self.head = entry["hash"]
            return self.head

    def verify_now(self, expect: str | None = None) -> dict:
        """Check the file as it is right now (no line is half-written while we read)."""
        with self.lock:
            return verify(self.path, expect)


def verify(path: Path | str, expect: str | None = None) -> dict:
    """Walk the chain line by line.

    Returns {"ok", "entries", "head", "bad_line", "problem", "message"}. `bad_line` is the 1-based line number of the
    first line that does not check out. With `expect`, the fingerprint must appear somewhere in the chain: if it does
    not, lines were removed from the end or the whole file was rewritten after that fingerprint was copied."""
    path = Path(path)
    result = {"ok": False, "entries": 0, "head": GENESIS, "bad_line": None, "problem": "", "message": "",
              "path": str(path)}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        result["problem"] = f"cannot read the file: {e}"
        result["message"] = f"NOT CHECKED: {result['problem']}"
        return result

    prev, seen = GENESIS, set()
    for i, raw in enumerate(lines, start=1):
        if not raw.strip():
            continue
        problem = ""
        try:
            entry = json.loads(raw)
        except json.JSONDecodeError:
            entry, problem = None, ("the line is not complete (the console may have stopped while writing it)"
                                    if i == len(lines) else "the line is damaged: it is no longer valid JSON")
        if entry is not None:
            if not isinstance(entry, dict) or "hash" not in entry or "prev" not in entry:
                problem = "the line has no fingerprint"
            elif entry.get("n") != result["entries"] + 1:
                problem = (f"entry number {entry.get('n')} where {result['entries'] + 1} was expected: "
                           f"a line was removed, added or moved")
            elif entry["prev"] != prev:
                problem = "it does not follow on from the line before: a line was removed, added or moved"
            elif fingerprint(entry) != entry["hash"]:
                problem = "its contents were changed after it was written (the fingerprint no longer matches)"
        if problem:
            result.update(bad_line=i, problem=problem,
                          message=f"TAMPERED: line {i}: {problem}. "
                                  f"The {result['entries']} entries before it check out.")
            return result
        prev = entry["hash"]
        seen.add(prev)
        result["entries"] += 1

    result["head"] = prev
    if result["entries"] == 0:
        result["problem"] = "the file is empty"
        result["message"] = "NOT CHECKED: the file is empty"
        return result
    if expect:
        expect = expect.strip().lower()
        if expect not in seen:
            result["problem"] = ("the expected fingerprint is not in this log: lines were removed from the end, or the "
                                 "whole file was rewritten, after that fingerprint was copied")
            result["message"] = f"TAMPERED: {result['problem']}"
            return result
    result["ok"] = True
    extra = ""
    if expect and expect != prev:
        extra = " The expected fingerprint is in the chain; entries written after it also check out."
    elif expect:
        extra = " It ends exactly at the expected fingerprint."
    result["message"] = f"INTACT: all {result['entries']} entries check out. Latest fingerprint {prev}.{extra}"
    return result


def newest(log_dir: Path) -> Path | None:
    files = sorted(Path(log_dir).glob("evidence-*.jsonl"))
    return files[-1] if files else None
