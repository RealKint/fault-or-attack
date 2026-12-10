"""The console's OPC UA data source: read the tank's tags from a DCS, read-only, once a second.

    python "FAULT OR ATTACK.py" --admin --opcua                                    our simulated DCS on this laptop
    python "FAULT OR ATTACK.py" --admin --opcua opc.tcp://192.168.1.50:4840/fault-or-attack/
    python "FAULT OR ATTACK.py" --admin --opcua opc.tcp://dcs:4840 --opcua-tags site_tags.json   a real DCS

Read-only on purpose: this source only ever reads. It has no code path that writes a tag, so connecting it cannot
change the plant (the easiest thing for a site's Management of Change process to approve).

What it gives the detector: the process readings (level, flow, pump command and feedback, float switches, valve).
That feeds the Physics, Control and Hard-wired evidence. It also reads the DCS's own security counters (refused
logins, refused writes) when the DCS publishes them, so an attempt the DCS blocked still reaches the control room:
blocked is not the same as reported. What it cannot see: the rest of the network (who else talks to the DCS
successfully) needs a separate passive network tap, so those network counters stay at their quiet defaults here.

A tag with a Bad status (a failed transmitter, lost communication) is treated as no reading, never as a number.
If the DCS stops answering, the control room hears nothing (sensor = no reading) and the reader keeps reconnecting.
Every second is also recorded to opcua_logs/ (replay later with --admin --replay-csv).
"""

from __future__ import annotations

import csv
import time
from datetime import datetime
from pathlib import Path

from ..admin.sources import BOOL_FIELDS, INT_FIELDS, VISIBLE_FIELDS, RowBuilder
from ..config import PROJECT_DIR, Config
from ..plant import Record
from . import default_url, require
from ._loop import LoopThread
from .security import CERT_DIR, CONSOLE, explain, secure_client
from .tags import CLOCK_TAG, COUNTER_FIELDS, check_tag_map, default_map, node_id

DEFAULT_RECORD_DIR = PROJECT_DIR / "opcua_logs"
_SAYS = {"blocked_logins": "the DCS turned away {n} login(s)",
         "blocked_writes": "the DCS turned away {n} write(s)",
         "unknown_writes": "the DCS accepted {n} write(s) from someone not authorised to change the plant"}
RETRY_EVERY = 3.0      # seconds between reconnection attempts


class OpcUaSource:
    """Reads a DCS over OPC UA. The console calls next() once a second."""

    kind = "opcua"
    lab = False
    live = True            # None means "no new second yet", not "the data has ended"

    def __init__(self, cfg: Config, url: str | None = None, tags: dict[str, str] | None = None,
                 interval: float = 1.0, timeout: float = 4.0, record_dir: Path | None = DEFAULT_RECORD_DIR,
                 echo: bool = True, user: str | None = None, password: str | None = None,
                 cert_dir: Path = CERT_DIR):
        require()
        self.cfg, self.url, self.interval, self.timeout, self.echo = cfg, url or default_url(), interval, timeout, echo
        # A password means a secured DCS: log in over an encrypted connection (as the read-only console account).
        self.user = (user or CONSOLE) if password else None
        self.password, self.cert_dir = password, cert_dir
        self.tags = dict(tags or default_map())
        check_tag_map(self.tags)
        self.builder = RowBuilder(cfg)
        self.events: list[str] = []
        self.client = None
        self.nodes: dict = {}               # field -> asyncua Node, for the tags the DCS really has
        self.resolved: dict[str, str] = {}  # field -> node id as the server numbers it
        self.connected = False
        self.last_row: dict | None = None
        self.counters: dict[str, int] = {}  # last running total of each security counter
        self.clock_node = None              # the DCS's second counter, if it publishes one (ours does)
        self.last_clock: int | None = None
        self.own_requests = 0               # read requests this reader made since its last reading (not traffic)
        self.last_emit: float | None = None
        self.next_retry = 0.0
        self.tick = 0
        self.loop = LoopThread("opcua-reader")
        try:
            self.loop.run(self._connect(), timeout=timeout + 6)
        except BaseException as e:
            self.loop.close()
            if isinstance(e, (KeyboardInterrupt, SystemExit)):
                raise
            raise ConnectionError(f"cannot read the DCS at {self.url}: {e or type(e).__name__}. Is it running? "
                                  'For the simulated one: python "FAULT OR ATTACK.py" --dcs') from e
        self.record_path: Path | None = None
        if record_dir is not None:
            record_dir.mkdir(parents=True, exist_ok=True)
            self.record_path = record_dir / f"opcua-{datetime.now():%Y%m%d-%H%M%S}.csv"
            with open(self.record_path, "w", newline="", encoding="utf-8") as f:
                csv.writer(f).writerow(VISIBLE_FIELDS)

    # --- connecting ----------------------------------------------------------------
    async def _connect(self) -> None:
        from asyncua import Client, ua
        client = Client(self.url, timeout=self.timeout)
        if self.password:
            await secure_client(client, self.user, self.password, self.cert_dir)
        try:
            await client.connect()
        except Exception as e:
            raise ConnectionError(explain(e)) from e
        try:
            nodes, resolved = {}, {}
            for field, text in self.tags.items():
                if text.startswith("nsu="):                 # namespace by name: look up its number on this server
                    uri, _, rest = text[4:].partition(";")
                    text = f"ns={await client.get_namespace_index(uri)};{rest}"
                nodes[field], resolved[field] = client.get_node(text), text
            values = await client.read_attributes(list(nodes.values()))
            missing = [f for f, dv in zip(nodes, values) if dv.StatusCode.value == ua.StatusCodes.BadNodeIdUnknown]
            if "sensor" in missing:
                raise ValueError(f"the DCS has no tag {resolved['sensor']} for sensor A's level: check --opcua-tags")
            for f in missing:
                self.event(f"tag {resolved[f]} ({f}) not found on the DCS: not used")
                del nodes[f], resolved[f]
            # Our DCS publishes its second counter. Following it means every DCS second is read exactly once,
            # never twice (two separate clocks drift; a repeated reading makes the water balance jump).
            clock = None
            try:
                ns = await client.get_namespace_index(node_id(CLOCK_TAG)[4:].partition(";")[0])
                clock = client.get_node(f"ns={ns};s={CLOCK_TAG}")
                if not (await client.read_attributes([clock]))[0].StatusCode.is_good():
                    clock = None
            except Exception:
                clock = None
        except BaseException:
            await client.disconnect()
            raise
        self.client, self.nodes, self.resolved, self.connected = client, nodes, resolved, True
        self.clock_node = clock
        how = f"encrypted, logged in as {self.user!r}" if self.password else "no security"
        self.event(f"connected to {self.url} ({how}), reading {len(nodes)} tags, read-only")

    def _reconnect(self) -> None:
        old = self.client
        self.client, self.connected = None, False
        if old is not None:
            try:
                self.loop.run(old.disconnect(), timeout=2)
            except Exception:
                pass
        try:
            self.loop.run(self._connect(), timeout=self.timeout + 2)
        except Exception as e:
            self.next_retry = time.monotonic() + RETRY_EVERY
            if self.echo:
                print(f"  opcua: still cannot reach the DCS ({e or type(e).__name__}); retrying", flush=True)

    def event(self, text: str) -> None:
        line = f"[second {self.tick}] {text}"
        self.events = (self.events + [line])[-20:]
        if self.echo:
            print("  opcua:", line, flush=True)

    # --- reading -------------------------------------------------------------------
    def _read(self) -> dict | None:
        """One read of every tag. None when the DCS cannot be reached."""
        if not self.connected:
            if time.monotonic() < self.next_retry:
                return None
            self._reconnect()
            if not self.connected:
                return None
        try:
            self._wait_for_new_second()
            self.own_requests += 1
            values = self.loop.run(self.client.read_attributes(list(self.nodes.values())), timeout=self.timeout)
        except Exception as e:
            self.event(f"lost the DCS ({e or type(e).__name__}): the control room hears nothing until it is back")
            self.connected, self.next_retry = False, time.monotonic() + RETRY_EVERY
            return None
        row: dict = {}
        for field, dv in zip(self.nodes, values):
            if not dv.StatusCode.is_good() or dv.Value is None or dv.Value.Value is None:
                row[field] = None                         # Bad or Uncertain: not a reading we can use
                continue
            v = dv.Value.Value
            if field in COUNTER_FIELDS:
                row[field] = self._per_second(field, int(v))
                continue
            row[field] = bool(v) if field in BOOL_FIELDS else int(v) if field in INT_FIELDS else float(v)
        # The DCS's load -> network traffic, as the detector counts it (packets: a request and its reply). Only
        # other clients' requests count: this reader's own are taken off.
        own, self.own_requests = self.own_requests, 0
        if "requests" in row:
            others = max(0, (row.pop("requests") or 0) - own)
            row["packets"] = self.cfg.normal_packets + 2 * others
        return row

    def _wait_for_new_second(self, limit: float = 1.5) -> None:
        """If the DCS publishes its clock, wait (briefly) until it has moved on since the last reading."""
        if self.clock_node is None:
            return
        end = time.monotonic() + limit
        while True:
            self.own_requests += 1
            dv = self.loop.run(self.client.read_attributes([self.clock_node]), timeout=self.timeout)[0]
            now = dv.Value.Value if dv.StatusCode.is_good() and dv.Value is not None else None
            if now is None or now != self.last_clock or time.monotonic() >= end:
                self.last_clock = now
                return
            time.sleep(0.05)

    def _per_second(self, field: str, total: int) -> int:
        """A running total from the DCS -> how many happened since the last reading. The first reading only sets the
        starting point, and a total that went DOWN means the DCS restarted: start again from there."""
        last = self.counters.get(field)
        self.counters[field] = total
        if last is None or total < last:
            return 0
        if total > last and field in _SAYS:
            self.event(_SAYS[field].format(n=total - last))
        return total - last

    def next(self) -> Record | None:
        now = time.monotonic()
        if self.last_emit is not None and now - self.last_emit < 0.9 * self.interval:
            return None                                   # the console asked early: one reading a second
        self.last_emit = now
        row = self._read()
        if row is None:
            if self.last_row is None:
                return None
            row = dict(self.last_row, sensor=None, sensor_b=None)   # DCS silent: no level reading this second
            for field in COUNTER_FIELDS & set(row):
                row[field] = 0                                       # and nothing new from its security log
        else:
            self.last_row = row
        row = {k: v for k, v in row.items() if v is not None or k in ("sensor", "sensor_b")}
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
        secured = f", encrypted, as {self.user!r}" if self.password else ""
        return {"kind": self.kind, "name": f"DCS over OPC UA, read-only ({self.url}{secured})", "lab": False,
                "backup_sensor": "sensor_b" in self.nodes,
                "opcua": {"url": self.url, "connected": self.connected, "tags": dict(self.resolved),
                          "secure": bool(self.password),
                          "recording": str(self.record_path) if self.record_path else None,
                          "events": list(self.events)}}

    def close(self) -> None:
        if self.loop.loop.is_closed():
            return
        client, self.client, self.connected = self.client, None, False
        if client is not None:
            try:
                self.loop.run(client.disconnect(), timeout=3)
            except Exception:
                pass
        self.loop.close()
