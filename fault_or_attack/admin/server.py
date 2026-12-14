"""The console's small web server (standard library only) and its command-line start-up.

    python "FAULT OR ATTACK.py" --admin [--realistic] [--speed 1] [--port 8800] [--password SECRET]
    python "FAULT OR ATTACK.py" --admin --replay-csv plant.csv [--columns sensor=LIT101,pump_cmd=P101]
    python "FAULT OR ATTACK.py" --admin --site site.json
    python "FAULT OR ATTACK.py" --admin --make-sample sample.csv [--attack spoof]

By default it listens on this computer only (127.0.0.1). To let other computers on the network see it, add
--host 0.0.0.0, and then always set --password too.
"""

from __future__ import annotations

import base64
import hmac
import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from secrets import token_hex
from time import monotonic
from urllib.parse import parse_qs, urlsplit

from ..config import PROJECT_DIR, Config
from ..scenarios import KNOWN_SCENARIOS, MODES
from ..signals import coverage
from .demos import DEMOS
from .engine import Engine
from .incidents import OUTCOMES, IncidentLog
from .site import Site
from .sources import LAB_GROUPS
from .recordings import Busy, Expired, MAX_REQUEST, Recordings
from .saved import MAX_FILE, save_file

PAGE = Path(__file__).with_name("console.html")
TESTBED = PROJECT_DIR / "reports" / "hai-review.html"
MAX_BODY = 16_000


def _equipment_summary(site: Site, tag: str, engine: Engine) -> dict:
    """Site replays have ended. Only incident workflow status can still change."""
    reviews = engine.review_index()  # newest first
    sources = [r for r in reviews if r["label"] == "SOURCE"]
    latest = [r for r in reviews if r["label"] == "REFERENCE"] or sources or reviews
    return dict(tag=tag, name=site.profiles[tag]["name"], session=engine.archive.session,
                rows=engine.clock, alarms=engine.alarms, reviews=len(reviews),
                can_find=engine.can_find,
                source_alarms=engine.archive.source_count, retained_alarms=len(sources),
                alarm_log=bool({"alarm_code","source_alarm"}.intersection(engine.source.columns)),
                limited=engine.last is None or coverage(engine.last)["status"] == "limited",
                review_id=latest[0]["id"] if latest else None)


def make_handler(engine: Engine | Site, password: str | None, *, local_imports: bool = False):
    site = engine if isinstance(engine, Site) else None
    summaries = [_equipment_summary(site, tag, item) for tag, item in site.engines.items()] if site else []
    recordings = Recordings() if site and local_imports else None

    class Handler(BaseHTTPRequestHandler):
        server_version = "FaultOrAttackConsole/1.0"

        # --- plumbing ------------------------------------------------------------
        def log_message(self, fmt, *args):   # keep the terminal quiet; the audit log is the record
            pass

        def _authorised(self) -> bool:
            if not password:
                return True
            header = self.headers.get("Authorization", "")
            if header.startswith("Basic "):
                try:
                    _, _, given = base64.b64decode(header[6:]).decode("utf-8").partition(":")
                except (ValueError, UnicodeDecodeError):
                    pass
                else:
                    if hmac.compare_digest(given.encode(), password.encode()):
                        return True
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="Fault or Attack console"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return False

        def _send(self, code: int, body: bytes, ctype: str, extra: dict | None = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, data, code: int = 200) -> None:
            self._send(code, json.dumps(data, allow_nan=False).encode(), "application/json; charset=utf-8")

        def _error(self, message: str, code: int = 400) -> None:
            self._json({"error": message}, code)

        def _body_size(self, maximum=MAX_BODY) -> int:
            n = int(self.headers.get("Content-Length") or 0)
            if not 0 <= n <= maximum:
                raise ValueError("Invalid request size")
            return n

        def _discard_rejected_post(self) -> None:
            # On Windows, closing with unread data can reset the connection and
            # lose the 401/404 already sent. Never decode a rejected request.
            self.close_connection = True
            deadline = monotonic() + 0.25
            try:
                remaining = self._body_size()
                while remaining:
                    timeout = deadline - monotonic()
                    if timeout <= 0:
                        break
                    self.connection.settimeout(timeout)
                    chunk = self.rfile.read1(remaining)
                    if not chunk:
                        break
                    remaining -= len(chunk)
            except (ValueError, OSError):
                pass  # Invalid length, timed out, or peer closed first.

        def _body(self) -> dict:
            n = self._body_size()
            raw = self.rfile.read(n) if n else b"{}"
            data = json.loads(raw or b"{}")
            if not isinstance(data, dict):
                raise ValueError("Expected a JSON object")
            return data

        @staticmethod
        def _who(data: dict) -> str:
            who = str(data.get("who", "")).strip()[:60]
            if not who:
                raise ValueError("Enter your name first (top right), so the log shows who did it")
            return who

        def _local(self, *, writing=False) -> bool:
            # Bind, peer, host and browser origin must all identify this local console.
            host = self.headers.get("Host", "")
            port = self.server.server_port
            if (recordings is None or self.server.server_address[0] != "127.0.0.1"
                    or self.client_address[0] != "127.0.0.1"
                    or host not in (f"127.0.0.1:{port}", f"localhost:{port}")):
                return False
            origin = self.headers.get("Origin")
            if writing or origin:
                return origin == f"http://{host}"
            return True

        def _owner(self) -> str:
            name = f"foa_local_{self.server.server_port}"
            match = re.search(rf"(?:^|;\s*){name}=([a-f0-9]{{32}})(?:;|$)", self.headers.get("Cookie", ""))
            return match[1] if match else ""

        def _workspace(self, path: str) -> str:
            self.site, self.summaries = site, summaries
            if not path.startswith("/records/"):
                return path
            match = re.fullmatch(r"/records/([0-9a-f]{32})(/.*)", path)
            if not match or not self._local(writing=self.command == "POST") or not self._owner():
                raise Expired()
            self.site = recordings.get(self._owner(), match[1]).site
            self.summaries = [_equipment_summary(self.site, tag, item) for tag, item in self.site.engines.items()]
            return match[2]

        def _route(self, path: str) -> tuple[Engine | None, str]:
            # Resolve every request independently. Two operators can work on
            # different pumps at the same time, even with identical incident IDs.
            if site is None:
                return engine, path
            match = re.fullmatch(r"/api/equipment/([^/]+)/(.+)", path)
            if not match:
                return None, path
            return self.site.engines.get(match[1]), "/api/" + match[2]

        def _intake(self, action: str):
            if not self._local(writing=True) or not self._owner():
                self._error("Open this review from the local console", 403)
                return self._discard_rejected_post()
            try:
                if action == "remove":
                    recordings.discard(self._owner(), self._body())
                    return self._json({"removed": True})
                if self.headers.get_content_type() != "application/octet-stream":
                    self._error("Use the local CSV form", 415)
                    return self._discard_rejected_post()
                size = self._body_size(MAX_REQUEST + (MAX_FILE if action in ("match", "resume") else 0))
                raw = self.rfile.read(size)
                if len(raw) != size:
                    raise ValueError("Incomplete file. Select the CSV again")
                self._json(recordings.process(self._owner(), action, raw))
            except Expired:
                self._error("Recording unavailable in this session", 410)
            except Busy as exc:
                self._error(str(exc), 409)
            except UnicodeError:
                self._error("Save the CSV with UTF-8 encoding and try again")
            except (ValueError, TypeError, OverflowError, RecursionError) as exc:
                self._error(str(exc))

        # --- GET -------------------------------------------------------------------
        def do_GET(self):
            if not self._authorised():
                return
            url = urlsplit(self.path)
            q = parse_qs(url.query)
            try:
                if url.path == "/api/local/recordings":
                    if not self._local() or not self._owner():
                        return self._error("Open the local console first", 403)
                    return self._json({"items": recordings.index(self._owner())})
                if url.path == "/testbed" and self._local() and TESTBED.is_file():
                    return self._send(200, TESTBED.read_bytes(), "text/html; charset=utf-8")
                if url.path == "/example.csv" and self._local():
                    return self._send(200, (PROJECT_DIR / "data" / "demo-site" / "simulated-trip.csv").read_bytes(),
                                      "text/csv; charset=utf-8", {"Content-Disposition": 'attachment; filename="Simulated pump trip.csv"'})
                route = self._workspace(url.path)
                if route in ("/", "/index.html"):
                    page = PAGE.read_bytes().replace(b"<!-- signal-history -->",
                        b'<script defer src="/traces.js"></script><script defer src="/handoff.js"></script>', 1)
                    headers = {}
                    if site:
                        extra = b'<script defer src="/equipment.js"></script><script defer src="/finder.js"></script>'
                        if self._local():
                            if TESTBED.is_file():
                                link = ('<a href="/testbed" target="_blank" rel="noopener noreferrer">'
                                        'Testbed results ↗</a>')
                                page = page.replace(b"<!-- testbed-link -->", link.encode())
                            extra += b'<script defer src="/intake.js"></script>'
                            page = page.replace(b"</head>", b'<link rel="stylesheet" href="/intake.css"></head>', 1)
                            page = page.replace(b"</body>", PAGE.with_name("intake.html").read_bytes() + b"</body>", 1)
                            if not self._owner():
                                headers["Set-Cookie"] = (f"foa_local_{self.server.server_port}={token_hex(16)}; "
                                                         "Path=/; HttpOnly; SameSite=Strict")
                        page = page.replace(b"<body>", b"<body data-site>" + extra, 1)
                    return self._send(200, page, "text/html; charset=utf-8", headers)
                elif url.path in ("/console.js", "/console.css", "/lab.js", "/equipment.js",
                                  "/intake.js", "/intake.css", "/traces.js", "/handoff.js", "/finder.js"):
                    asset = PAGE.with_name(url.path[1:])
                    mime = "text/css" if asset.suffix == ".css" else "text/javascript"
                    return self._send(200, asset.read_bytes(), mime + "; charset=utf-8")
                elif route == "/api/site":
                    equipment = [{**row, "review_version": self.site.engines[row["tag"]].archive.version,
                                   "log_version": self.site.engines[row["tag"]].log.version,
                                   "open": self.site.engines[row["tag"]].log.counts()["open"]}
                                 for row in self.summaries]
                    return self._json({"site": self.site.name if self.site else None, "equipment": equipment})
                engine, path = self._route(route)
                if engine is None:
                    return self._error("Equipment missing or unknown", 404)
                if path == "/api/state":
                    since = q.get("since", [None])[0]
                    self._json(engine.state(int(since) if since not in (None, "") else None))
                elif path in ("/api/profile.json","/api/progress.json") and self._local():
                    if q.get("session",[""])[0] != engine.archive.session:
                        return self._error("Recording changed. Reload before saving.", 409)
                    work = path == "/api/progress.json"
                    payload = save_file(engine, include_work=work, selected=q.get("review",[None])[0])
                    name = engine.profile["tag"] + ("-progress.json" if work else "-profile.json")
                    return self._send(200, payload, "application/json; charset=utf-8",
                                      {"Content-Disposition": f'attachment; filename="{name}"'})
                elif path == "/api/times" and site:
                    self._json(engine.recording_times())
                elif path == "/api/reviews":
                    self._json({"items": engine.review_index()})
                elif path.startswith("/api/reviews/"):
                    try:
                        self._json(engine.review(path[len("/api/reviews/"):]))
                    except KeyError:
                        self._error("Review missing or expired", 404)
                elif path == "/api/incidents":
                    self._json({"version": engine.log.version, "items": engine.log.as_list(),
                                "outcomes": OUTCOMES})
                elif path == "/api/scenarios":
                    if site:
                        return self._json({"lab": False, "groups": [], "modes": []})
                    groups = [{"group": g, "items": [{"key": k, "name": KNOWN_SCENARIOS[k].name,
                                                      "kind": KNOWN_SCENARIOS[k].kind} for k in keys]}
                              for g, keys in LAB_GROUPS.items()]
                    self._json({"lab": engine.source.lab, "groups": groups, "modes": list(MODES)})
                elif path == "/api/demos":
                    self._json({"demos": [d.as_dict() for d in DEMOS] if engine.source.lab else []})
                elif path == "/api/export.csv":
                    data = engine.log.to_csv(profile=engine.profile) if site else engine.log.to_csv()
                    name = f'{engine.profile["tag"]}-incidents.csv' if site else "incidents.csv"
                    self._send(200, data.encode("utf-8"), "text/csv; charset=utf-8",
                               {"Content-Disposition": f'attachment; filename="{name}"'})
                elif path == "/api/report.json":
                    name = f'{engine.profile["tag"]}-case-report.json' if site else "case-report.json"
                    self._send(200, json.dumps(engine.case_report(), allow_nan=False).encode("utf-8"),
                               "application/json; charset=utf-8",
                               {"Content-Disposition": f'attachment; filename="{name}"'})
                else:
                    self._error("Not found", 404)
            except Expired:
                if url.path.endswith("/"):
                    return self._send(410, b'<!doctype html><title>Recording expired</title>'
                                      b'<p>Recording unavailable in this session.</p><a href="/">Open local console</a>',
                                      "text/html; charset=utf-8")
                self._error("Recording expired. Return to the local console.", 410)
            except ValueError as e:
                self._error(str(e))
            except OSError as e:
                if site:
                    self._error("Unable to read the console resource", 500)
                else:
                    self._error(str(e))

        # --- POST ------------------------------------------------------------------
        def do_POST(self):
            if not self._authorised():
                return self._discard_rejected_post()
            route = urlsplit(self.path).path
            if route.startswith("/api/local/"):
                return self._intake(route.rsplit("/", 1)[-1])
            try:
                engine, path = self._route(self._workspace(route))
            except Expired:
                self._error("Recording unavailable in this session", 410)
                return self._discard_rejected_post()
            if engine is None:
                self._error("Equipment missing or unknown", 404)
                return self._discard_rejected_post()
            try:
                data = self._body()
                if path == "/api/points" and site:
                    if data.get("session") != engine.archive.session:
                        return self._error("Recording changed. Reopen it before choosing a time.", 409)
                    return self._json({"id": engine.review_point(data.get("t"))})
                observation = re.fullmatch(r"/api/reviews/([0-9a-f-]+)/note", path)
                if observation:
                    if data.get("session") != engine.archive.session:
                        return self._error("Session changed. Reopen the case before adding a note.", 409)
                    engine.observe_review(observation[1], data.get("t"), data.get("who"), data.get("note"))
                    return self._json({"ok": True})
                m = re.fullmatch(r"/api/incidents/(\d+)/(ack|resolve|note)", path)
                if m:
                    inc_id, what = int(m.group(1)), m.group(2)
                    if data.get("session", None if site else engine.archive.session) != engine.archive.session:
                        message = ("Session mismatch. Reopen the equipment case before saving." if site else
                                   "Server restarted. Reopen the case before saving.")
                        return self._error(message, 409)
                    who, note = self._who(data), str(data.get("note", ""))[:2000]
                    if what == "ack":
                        inc = engine.log.acknowledge(inc_id, who, note)
                    elif what == "resolve":
                        inc = engine.log.resolve(inc_id, who, str(data.get("outcome", "")), note)
                    else:
                        inc = engine.log.add_note(inc_id, who, note)
                    self._json({"ok": True, "id": inc.id, "status": inc.status})
                elif site:
                    self._error("Completed site recordings only accept incident updates", 405)
                elif path == "/api/control":
                    action = data.get("action")
                    if action == "pause":
                        engine.paused = True
                    elif action == "resume":
                        engine.paused = False
                    elif action == "speed":
                        engine.set_speed(float(data.get("speed", 1)))
                    elif action == "reset":
                        engine.reset_plant()
                    else:
                        raise ValueError(f"Unknown action {action!r}")
                    self._json({"ok": True})
                elif path == "/api/drill/start":
                    d = engine.start_drill(str(data.get("key", "")), str(data.get("mode", "permanent")),
                                           int(data.get("lead", 30)), bool(data.get("hidden", False)))
                    self._json({"ok": True, "starts_at": d["starts_at"], "hidden": d["hidden"]})
                elif path == "/api/demo/start":
                    d = engine.start_demo(str(data.get("id", "")))
                    self._json({"ok": True, "starts_at": d["starts_at"]})
                elif path == "/api/drill/end":
                    self._json({"ok": True, "result": engine.end_drill()})
                else:
                    self._error("Not found", 404)
            except KeyError as e:
                self._error(str(e).strip("'\""), 404)
            except (ValueError, TypeError, json.JSONDecodeError) as e:
                self._error(str(e))

    return Handler


def build(cfg: Config, replay_csv: str | None = None, columns: dict | None = None, speed: float = 1.0,
          backup: bool = True, seed: int = 1, log_dir: Path | None = None) -> Engine:
    from .sources import CsvSource, SimulatedSource
    source = CsvSource(replay_csv, cfg, columns) if replay_csv else SimulatedSource(cfg, backup=backup, seed=seed)
    engine = Engine(source, cfg, IncidentLog(log_dir), speed=speed)
    return engine


def parse_columns(text: str | None) -> dict[str, str] | None:
    """'sensor=LIT101,pump_cmd=P101' -> {'sensor': 'LIT101', 'pump_cmd': 'P101'}"""
    if not text:
        return None
    out = {}
    for part in text.split(","):
        ours, sep, theirs = part.partition("=")
        if not sep or not ours.strip() or not theirs.strip():
            raise ValueError(f"--columns wants ours=theirs pairs separated by commas, got {part!r}")
        out[ours.strip()] = theirs.strip()
    return out


def serve(engine: Engine | Site, host: str = "127.0.0.1", port: int = 8800, password: str | None = None,
          *, open_browser: bool = False) -> None:
    if host not in ("127.0.0.1", "localhost", "::1") and not password:
        print("Refusing to listen on the network without a password. Add --password, or leave out --host.",
              file=sys.stderr)
        raise SystemExit(2)
    httpd = ThreadingHTTPServer((host, port), make_handler(engine, password, local_imports=host in ("127.0.0.1","localhost")))
    single = not isinstance(engine, Site)
    shown = "127.0.0.1" if host in ("0.0.0.0", "::") else host
    url = f"http://{shown}:{httpd.server_port}/"
    print(f"Fault or Attack console: {url}", flush=True)
    try:
        if single:
            engine.start()
            print(f"  data:   {engine.source.describe()['name']}")
        else:
            print(f"  site:   {engine.name} ({len(engine.engines)} completed recordings)")
        for item in ([engine] if single else engine.engines.values()):
            if item.log.log_path:
                print(f"  audit log: {item.log.log_path}")
        print("  Ctrl+C to stop.", flush=True)
        if open_browser:
            import threading
            import webbrowser
            threading.Thread(target=webbrowser.open_new_tab, args=(url,), daemon=True).start()
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        if single:
            engine.stop()
        httpd.server_close()


DEFAULT_LOG_DIR = PROJECT_DIR / "admin_logs"
