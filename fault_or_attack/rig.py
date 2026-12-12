"""The live tabletop rig: runlinc sends one reading a second to the console, and the detector judges it.

    python "FAULT OR ATTACK.py" --admin --rig                     console + rig receiver on port 8810
    python "FAULT OR ATTACK.py" --fake-rig                        no hardware yet: send simulated readings instead

How the reading gets here (the same way as runlinc's own guide I15, "Light sensor data logging to local CSV"):
runlinc's code runs as JavaScript in the browser page. Its loop reads the sensors once a second and sends them with
fetch(), as a JSON POST, to this laptop's Wi-Fi address (192.168.x.x, not 127.0.0.1), port 8810, path /rig.
Because the runlinc page comes from a different address, the reply must carry CORS headers, as in the guide.
The runlinc code to paste is in docs/runlinc rig sender.md.

The JSON a reading may carry (only the level is required):
    level          tank level in %             or  distance_cm (sensor to water surface; needs --rig-empty-cm/--rig-full-cm)
    pump_cmd       true/false  what the rig's code told the pump relay
    pump_feedback  true/false  an independent "pump is really running" signal (e.g. a current sensor), if fitted
    high_switch    true/false  the hard-wired float switch (tank full)
    low_switch     true/false  a low-level switch, if fitted
    door           true/false  the reed switch on the cabinet / lid opened
    work_order     true/false  planned work is going on (so people on site are expected)
    valve_cmd      0-100       the servo valve command in %, if used
    sensor_b       %           a second level sensor, if fitted
    outflow        %/s         a flow meter on the drain, if fitted
    token          text        only if the console was started with --rig-token

Security, on purpose visible for the demo: this is plain HTTP over Wi-Fi with no login, like the runlinc page itself.
So the receiver trusts ONE sender: the first device that sends a reading (or the one named with --rig-from).
Readings from anyone else are not used; they count as a never-seen-before device and as foreign writes, which is
exactly what someone spoofing the rig's sensor over Wi-Fi would look like. --rig-token adds a shared secret.
"""

from __future__ import annotations

import csv
import hmac
import http.client
import json
import socket
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from .admin.sources import VISIBLE_FIELDS, RowBuilder
from .config import PROJECT_DIR, Config
from .plant import Record, TankSimulator

DEFAULT_PORT = 8810
DEFAULT_RECORD_DIR = PROJECT_DIR / "rig_logs"
MAX_BODY = 4096
BOOL_KEYS = {"pump_cmd": "pump_cmd", "pump_feedback": "pump_feedback", "high_switch": "switch_high",
             "switch_high": "switch_high", "low_switch": "switch_low", "switch_low": "switch_low", "door": "door",
             "tamper": "tamper", "work_order": "work_order", "power_ok": "power_ok"}
NUMBER_KEYS = {"sensor_b": "sensor_b", "outflow": "outflow", "valve_cmd": "valve_cmd", "valve_pos": "valve_pos"}


def _bool(value) -> bool:
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on", "high")
    return bool(value)


def lan_addresses() -> list[str]:
    """This laptop's own network addresses, to type into the runlinc page (works offline too)."""
    try:
        names = socket.gethostbyname_ex(socket.gethostname())[2]
    except OSError:
        names = []
    return [a for a in names if not a.startswith("127.")] or ["(no Wi-Fi address found: is Wi-Fi on?)"]


class _Counters:
    def __init__(self) -> None:
        self.requests = self.foreign = self.new_devices = 0


class RigSource:
    """The console's data source for the live rig. Each console second uses the newest reading from the rig."""

    kind = "rig"
    lab = False
    live = True              # the engine waits for the first reading instead of treating "no data" as the end

    def __init__(self, cfg: Config, host: str = "0.0.0.0", port: int = DEFAULT_PORT, token: str | None = None,
                 trusted: str | None = None, empty_cm: float | None = None, full_cm: float | None = None,
                 stale: float = 2.5, record_dir: Path | None = DEFAULT_RECORD_DIR, echo: bool = True):
        if (empty_cm is None) != (full_cm is None):
            raise ValueError("--rig-empty-cm and --rig-full-cm go together")
        if empty_cm is not None and empty_cm <= full_cm:
            raise ValueError("--rig-empty-cm (sensor to the bottom) must be more than --rig-full-cm (sensor to 'full')")
        self.cfg, self.token, self.trusted = cfg, token, trusted
        self.empty_cm, self.full_cm, self.stale, self.echo = empty_cm, full_cm, stale, echo
        self.lock = threading.Lock()
        self.count = _Counters()
        self.hosts_seen: set[str] = set()
        self.latest: tuple[float, dict] | None = None      # (arrival time, row) of the newest trusted reading
        self.events: list[str] = []
        # Track which inputs the rig really sends: without pump feedback or an outflow meter the console says
        # "Monitoring incomplete" instead of staying silent (signals.py; README Known limits).
        self.builder = RowBuilder(cfg, track_inputs=True)
        self.tick = 0
        self.record_path: Path | None = None
        if record_dir is not None:
            record_dir.mkdir(parents=True, exist_ok=True)
            self.record_path = record_dir / f"rig-{datetime.now():%Y%m%d-%H%M%S}.csv"
            with open(self.record_path, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(VISIBLE_FIELDS)
        self.server = ThreadingHTTPServer((host, port), _make_handler(self))
        self.server.daemon_threads = True
        threading.Thread(target=self.server.serve_forever, name="rig-receiver", daemon=True).start()

    # --- receiving -----------------------------------------------------------------
    def event(self, text: str) -> None:
        line = f"[second {self.tick}] {text}"
        with self.lock:
            self.events = (self.events + [line])[-20:]
        if self.echo:
            print("  rig:", line, flush=True)

    def to_level(self, data: dict) -> float | None:
        if data.get("level") is not None:
            return float(data["level"])
        if data.get("distance_cm") is not None:
            if self.empty_cm is None:
                raise ValueError("distance_cm needs the console started with --rig-empty-cm and --rig-full-cm")
            d = float(data["distance_cm"])
            return 100.0 * (self.empty_cm - d) / (self.empty_cm - self.full_cm)
        raise ValueError("a reading needs 'level' (%) or 'distance_cm'")

    def accept(self, peer: str, data: dict) -> tuple[int, dict]:
        """One reading arrived from `peer`. Returns (HTTP status, reply)."""
        with self.lock:
            self.count.requests += 1
            new = peer not in self.hosts_seen
            if new:
                self.hosts_seen.add(peer)
        if self.token is not None and not hmac.compare_digest(str(data.get("token", "")), self.token):
            self._foreign(peer, new, "sent a reading with the wrong token")
            return 403, {"ok": False, "error": "wrong token"}
        if self.trusted is None:
            self.trusted = peer
            self.event(f"rig connected from {peer}: this is now the only trusted sender")
        elif peer != self.trusted:
            self._foreign(peer, new, f"sent a reading, but the rig is {self.trusted}: ignored")
            return 403, {"ok": False, "error": "not the trusted rig"}
        try:
            level = self.to_level(data)
            if not -5 <= level <= 105:
                raise ValueError(f"level {level:.1f}% is outside 0-100%: check the calibration")
            row = {"sensor": round(min(100.0, max(0.0, level)), 2)}
            for key, field in BOOL_KEYS.items():
                if data.get(key) is not None:
                    row[field] = _bool(data[key])
            for key, field in NUMBER_KEYS.items():
                if data.get(key) is not None:
                    row[field] = float(data[key])
            # An inference, not a measurement: a reading arriving means the board and its sensors are powered. The
            # rig has no power monitor, so without this the link-failure and forced-pump checks (which rule out a
            # power cut first) would be switched off by input tracking. A rig that sends "power_ok" overrides it.
            row.setdefault("power_ok", True)
        except (TypeError, ValueError) as e:
            return 400, {"ok": False, "error": str(e)}
        with self.lock:
            self.latest = (time.monotonic(), row)
        return 200, {"ok": True, "second": self.tick}

    def _foreign(self, peer: str, new: bool, what: str) -> None:
        with self.lock:
            self.count.foreign += 1
            self.count.new_devices += new
        self.event(f"{peer} {what}" + ("   <- never seen on this network before" if new else ""))

    # --- the console's interface -----------------------------------------------------
    def next(self) -> Record | None:
        with self.lock:
            latest, c, self.count = self.latest, self.count, _Counters()
        if latest is None:
            return None                                     # still waiting for the rig's first reading
        arrived, row = latest
        row = dict(row)
        if time.monotonic() - arrived > self.stale:
            row["sensor"] = None                            # the rig went quiet: the control room hears nothing
        # One reading a second is the rig's normal traffic. Extra requests (a flood, a spoofer) show as more packets.
        row["packets"] = self.cfg.normal_packets + 2 * max(0, c.requests - 1)
        row["unknown_writes"] = c.foreign
        row["new_devices"] = c.new_devices
        rec = self.builder.build(row, self.tick)
        self.tick += 1
        self._record(rec)
        return rec

    def _record(self, rec: Record) -> None:
        if self.record_path is None:
            return
        with open(self.record_path, "a", newline="", encoding="utf-8") as f:
            csv.writer(f).writerow(["" if (v := getattr(rec, n)) is None else int(v) if isinstance(v, bool) else v
                                    for n in VISIBLE_FIELDS])

    def describe(self) -> dict:
        host, port = self.server.server_address[:2]
        with self.lock:
            events = list(self.events)
        return {"kind": self.kind, "name": "Live rig (runlinc)", "lab": False, "backup_sensor": False,
                "rig": {"port": port, "addresses": [f"http://{a}:{port}/rig" for a in lan_addresses()],
                        "trusted": self.trusted, "token": self.token is not None,
                        "recording": str(self.record_path) if self.record_path else None, "events": events}}

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _make_handler(rig: RigSource):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args) -> None:       # keep the terminal for rig events
            pass

        def _send(self, status: int, body: dict) -> None:
            raw = json.dumps(body).encode()
            self.send_response(status)
            self._cors()
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _cors(self) -> None:
            # The runlinc page is served from the board's address, so the browser asks first (CORS), as in guide I15.
            self.send_header("Access-Control-Allow-Origin", "*")
            self.send_header("Access-Control-Allow-Headers", "Content-Type")
            self.send_header("Access-Control-Allow-Methods", "POST, GET, OPTIONS")
            self.send_header("Access-Control-Allow-Private-Network", "true")

        def do_OPTIONS(self) -> None:
            self.send_response(204)
            self._cors()
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            if self.path.split("?")[0] != "/rig":
                return self._send(404, {"ok": False, "error": "not found"})
            info = rig.describe()["rig"]
            self._send(200, {"ok": True, "second": rig.tick, "trusted": info["trusted"], "events": info["events"][-5:]})

        def do_POST(self) -> None:
            if self.path.split("?")[0] not in ("/rig", "/upload"):
                return self._send(404, {"ok": False, "error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= MAX_BODY:
                    raise ValueError("empty or too large")
                data = json.loads(self.rfile.read(length))
                if not isinstance(data, dict):
                    raise ValueError("send a JSON object")
            except (ValueError, json.JSONDecodeError) as e:
                return self._send(400, {"ok": False, "error": f"bad reading: {e}"})
            self._send(*rig.accept(self.client_address[0], data))

    return Handler


def rig_payload(rec: Record) -> dict:
    """What the rig on the shopping list can send for one simulated second: the level, what its code told the pump,
    the float switches and the lid's reed switch. No outflow meter and no pump feedback are fitted."""
    return {"level": rec.sensor, "pump_cmd": rec.pump_cmd, "high_switch": rec.switch_high,
            "low_switch": rec.switch_low, "door": rec.door}


def fake_rig(url: str = f"http://127.0.0.1:{DEFAULT_PORT}/rig", scenario: str | None = None, seed: int = 1,
             source_ip: str | None = None, seconds: int | None = None, interval: float = 1.0,
             token: str | None = None, say=print) -> None:
    """No hardware yet: send the simulator's readings to the console exactly as the runlinc loop would, once a second.
    Like the real rig, it sends only what the rig can measure (no outflow meter)."""
    parts = urlsplit(url if "//" in url else "http://" + url)
    host, port, path = parts.hostname or "127.0.0.1", parts.port or 80, parts.path or "/rig"
    cfg = Config(ticks=10 ** 9)
    sim = TankSimulator(cfg, scenario, backup_sensor=False, seed=seed)
    say(f"Fake rig -> {url}" + (f", scenario {scenario} from second {cfg.inject_at}" if scenario else ", healthy"))
    sent = 0
    while seconds is None or sent < seconds:
        began = time.monotonic()
        rec = sim.step()
        if rec.sensor is not None:                           # a lost message is simply not sent
            body = rig_payload(rec)
            if token:
                body["token"] = token
            conn = http.client.HTTPConnection(host, port, timeout=5,
                                               source_address=(source_ip, 0) if source_ip else None)
            try:
                conn.request("POST", path, json.dumps(body), {"Content-Type": "application/json"})
                reply = json.loads(conn.getresponse().read() or b"{}")
            except OSError as e:
                raise ConnectionError(f"cannot reach the console's rig receiver at {url}: start it with "
                                      f'python "FAULT OR ATTACK.py" --admin --rig  ({e})') from e
            finally:
                conn.close()
            if not reply.get("ok"):
                say(f"  refused: {reply.get('error')}")
            elif sent % 10 == 0:
                say(f"  second {rec.tick}: level {rec.sensor:.1f} %, pump {'ON' if rec.pump_cmd else 'OFF'}")
        sent += 1
        time.sleep(max(0.0, interval - (time.monotonic() - began)))

