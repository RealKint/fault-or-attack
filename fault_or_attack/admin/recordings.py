"""Short-lived recording workspaces for the loopback-only equipment console."""
from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
import json
from secrets import token_hex
from threading import BoundedSemaphore, Lock

from .intake import inspect_csv, prepare, review_site, MAX_BYTES
from .site import Site, _keys, _unique
from .saved import MAX_FILE, match_file, resume

MAX_IMPORTS = 6
MAX_ENVELOPE = 16_384
MAX_REQUEST = MAX_BYTES + MAX_ENVELOPE + 1


class Expired(KeyError):
    """The requested recording isn't held in this browser's current session."""


class Busy(RuntimeError):
    """The laptop is already processing a recording or needs one closed."""


@dataclass
class Recording:
    owner: str
    site: Site

    def describe(self, key: str) -> dict:
        tag, e = next(iter(self.site.engines.items()))
        return dict(id=key, site=self.site.name, tag=tag, name=e.profile["name"], mode=e.profile["mode"],
                    rows=e.clock, session=e.archive.session, log_version=e.log.version,
                    recording_sha256=e.profile["recording_sha256"])


class Recordings:
    def __init__(self):
        self.entries: dict[str, Recording] = {}
        self.lock = Lock()
        self.worker = BoundedSemaphore(1)

    def index(self, owner: str) -> list[dict]:
        with self.lock:
            return [item.describe(key) for key, item in self.entries.items() if item.owner == owner]

    def get(self, owner: str, key: str) -> Recording:
        with self.lock:
            result = self.entries.get(key)
            if result is None or result.owner != owner:
                raise Expired()
            return result

    def discard(self, owner: str, body: dict):
        _keys(body, {"id", "session", "log_version"})
        if not isinstance(body["id"], str):
            raise ValueError("Choose a recording")
        item = self.get(owner, body["id"])
        with self.lock:
            current = item.describe(body["id"])
            if (self.entries.get(body["id"]) is not item or body["session"] != current["session"]
                    or body["log_version"] != current["log_version"]):
                raise ValueError("Recording changed. Reload the list before removing it")
            del self.entries[body["id"]]

    def process(self, owner: str, action: str, payload: bytes) -> dict:
        # A single UTF-8 JSON line followed by the original file. No path or filename is accepted.
        meta, sep, raw = payload.partition(b"\n")
        if not sep or len(meta) > MAX_ENVELOPE:
            raise ValueError("Expected the column selection followed by the CSV")
        options = json.loads(meta.decode("utf-8"), object_pairs_hook=_unique)
        if not self.worker.acquire(blocking=False):
            raise Busy("Another file is being checked. Try again when it finishes.")
        try:
            if action == "inspect":
                _keys(options, set())
                return inspect_csv(raw)
            if action in ("match", "resume"):
                _keys(options, {"size"} if action == "match" else {"size","check"})
                size = options["size"]
                if type(size) is not int or not 0 < size <= MAX_FILE:
                    raise ValueError("Choose a profile or progress file up to 1 MiB")
                check = sha256(raw).hexdigest()
                if action == "resume" and options["check"] != check:
                    raise ValueError("Files changed. Check the progress file and CSV again")
                prepared, profile, work, details = match_file(raw[:size],raw[size:])
                if action == "match":
                    return dict(profile=profile, progress=details, summary=prepared.summary, check=check)
                self._check_space()
                site, selected = resume(prepared, work, details)
                return {**self._register(owner, site), "review_id":selected}
            if action not in ("validate","open"):
                raise ValueError("Unknown recording operation")
            _keys(options, {"profile"} if action == "validate" else {"profile", "check", "focus"})
            profile = options["profile"]
            check = sha256(json.dumps(profile, sort_keys=True, allow_nan=False).encode() + b"\n" + raw).hexdigest()
            if action == "open" and check != options["check"]:
                raise ValueError("The CSV or settings changed. Check the recording again")
            prepared = prepare(raw, profile)
            if action == "validate":
                return {**prepared.summary, "check": check}
            self._check_space()
            return self._register(owner, review_site(prepared, options["focus"]))
        finally:
            self.worker.release()

    def _check_space(self):
        with self.lock:
            if len(self.entries) >= MAX_IMPORTS:
                raise Busy("Six local reviews are already open. Save your progress and remove an old review. "
                           "If the browser session ended, restart the server after saving any other work.")

    def _register(self, owner, site):
        item = Recording(owner, site)
        key = token_hex(16)
        with self.lock:
            self.entries[key] = item
        return item.describe(key)
