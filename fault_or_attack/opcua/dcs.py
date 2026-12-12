"""A simulated DCS: the tank simulator, with its controller inside, published as OPC UA tags.

    python "FAULT OR ATTACK.py" --dcs                                 healthy tank, opc.tcp://127.0.0.1:4840/fault-or-attack/
    python "FAULT OR ATTACK.py" --dcs --fault leak --inject-at 120    a leak starts 120 s after the DCS starts
    python "FAULT OR ATTACK.py" --dcs --opcua-host 0.0.0.0            reachable from another laptop on your Wi-Fi

It plays the part of a site's DCS so the console's OPC UA reader has something real to read offline. Every second
the controller runs one step and the DCS updates its tags (see tags.py). A reading the plant lost is published with
a Bad status code, as a real DCS marks a failed transmitter, instead of a made-up number.

Like many DCS installs in the field, it runs with no OPC UA security (no encryption, anonymous login), so anyone
who reaches it can read every tag and write the three writable ones:
    T101.P101.FORCE          pump hand override: ON runs the pump whatever the controller says
    T101.LIC101.SP           level setpoint / pump stops above this level, in %
    T101.ALM.LEVEL.SHELVED   shelve the tank's level alarms (they expire by themselves after cfg.shelve_limit)
That is the weakness --opcua-attack shows. The DCS logs every write with the address it came from, and publishes
T101.ALM.LEVEL.SHELVE_AUTH: whether the current shelve came from the engineer account or an engineering workstation.

--secure turns on the defence (see security.py): encryption only, no anonymous login, and a read-only console
account. The same attack is then refused.
"""

from __future__ import annotations

import asyncio
import threading
import time
from collections import deque
from dataclasses import replace

from pathlib import Path

from ..admin.sources import NEVER
from ..config import Config
from ..plant import Record, TankSimulator
from . import DEFAULT_PATH, DEFAULT_PORT, default_url, require
from ._loop import LoopThread
from .security import CERT_DIR
from .tags import CLOCK_TAG, DIAG_TAGS, FILL_TAG, FORCE_TAG, NAMESPACE, PROCESS_TAGS, SECURITY_TAGS, SHELVE_TAG, TANK

CAPACITY = 200      # read requests a second the DCS can answer and still keep its sensor readings up to date


class SimDcs:
    """The simulated DCS. With autostep it runs one plant second per `interval` by itself; without, call step()."""

    def __init__(self, cfg: Config, host: str = "127.0.0.1", port: int = DEFAULT_PORT, scenario: str | None = None,
                 mode: str = "permanent", backup: bool = True, seed: int = 1, known_hosts: tuple[str, ...] = (),
                 interval: float = 1.0, autostep: bool = True, echo: bool = True, secure: bool = False,
                 console_password: str | None = None, engineer_password: str | None = None,
                 cert_dir: Path = CERT_DIR, capacity: int = CAPACITY):
        require()
        if secure and not console_password:
            raise ValueError("--secure needs a password for the console account: add --opcua-password")
        self.secure, self.cert_dir = secure, cert_dir
        self.console_password, self.engineer_password = console_password, engineer_password
        self.cfg = replace(cfg, ticks=NEVER + 1, inject_at=cfg.inject_at if scenario else NEVER)
        self.sim = TankSimulator(self.cfg, scenario, mode, backup, seed)
        self.scenario = scenario
        self.host, self.port, self.interval, self.echo = host, port, interval, echo
        self.known_hosts = set(known_hosts)
        self.lock = threading.Lock()
        self.events: deque[str] = deque(maxlen=20)
        self.peers_seen: set[str] = set()
        # Running totals, published as the DCS.SEC.* and DCS.DIAG.* tags.
        self.refused = {field: 0 for field in (*SECURITY_TAGS, *DIAG_TAGS)}
        self.capacity = capacity
        self.requests_now = 0                    # read requests since the last plant second
        self.last: Record | None = None
        self.fill_applied = self._own_fill()
        self.shelve_by_engineer = False          # the latest accepted write to the shelve tag came from an engineer
        self.server = None
        self._task = None
        self.loop = LoopThread("opcua-dcs")
        try:
            self.loop.run(self._start(), timeout=30)
        except BaseException:
            self.loop.close()
            raise
        if autostep:
            self._task = self.loop.submit(self._run())

    @property
    def url(self) -> str:
        return default_url("127.0.0.1" if self.host in ("0.0.0.0", "") else self.host, self.port)

    # --- the OPC UA server ---------------------------------------------------------
    async def _start(self) -> None:
        from asyncua import Server, ua
        server = Server()
        await server.init()
        server.set_endpoint(f"opc.tcp://{self.host}:{self.port}{DEFAULT_PATH}")
        server.set_server_name("Fault or Attack simulated DCS")
        if self.secure:
            from .security import secure_server
            await secure_server(
                server, self.cert_dir, self.console_password, self.engineer_password,
                on_refused=lambda user: self._refused("blocked_logins", f"login REFUSED for user {user or '(none)'!r}"),
                on_refused_write=lambda user, tags: self._refused(
                    "blocked_writes", f"user {user!r} tried to write {', '.join(tags)}: REFUSED (read-only account)"))
        else:
            server.set_security_policy([ua.SecurityPolicyType.NoSecurity])
        idx = await server.register_namespace(NAMESPACE)
        self._watch_sessions(server)
        tank = await server.nodes.objects.add_object(ua.NodeId(TANK, idx), TANK)
        kinds = {"Double": ua.VariantType.Double, "Boolean": ua.VariantType.Boolean}
        start = {"Double": 0.0, "Boolean": False}
        self.nodes = {}
        for field, (tag, kind, _) in PROCESS_TAGS.items():
            self.nodes[field] = (await tank.add_variable(ua.NodeId(tag, idx), tag, start[kind], kinds[kind]), kind)
        self.n_force = await tank.add_variable(ua.NodeId(FORCE_TAG, idx), FORCE_TAG, False, ua.VariantType.Boolean)
        self.n_fill = await tank.add_variable(ua.NodeId(FILL_TAG, idx), FILL_TAG, float(self.fill_applied),
                                              ua.VariantType.Double)
        self.n_clock = await tank.add_variable(ua.NodeId(CLOCK_TAG, idx), CLOCK_TAG, 0, ua.VariantType.UInt32)
        diag = await server.nodes.objects.add_object(ua.NodeId("DCS", idx), "DCS")
        self.n_security = {field: await diag.add_variable(ua.NodeId(tag, idx), tag, 0, ua.VariantType.UInt32)
                           for field, (tag, _) in {**SECURITY_TAGS, **DIAG_TAGS}.items()}
        await self.nodes["alarm_shelved"][0].set_writable()
        await self.n_force.set_writable()
        await self.n_fill.set_writable()
        await server.start()
        self.server = server

    def _watch_sessions(self, server) -> None:
        """Log who connects and who writes. A session is named after the client's (address, port)."""
        iserver = server.iserver
        create = iserver.create_session

        def create_session(name, *args, **kwargs):
            session = create(name, *args, **kwargs)
            peer = name[0] if isinstance(name, tuple) and name else str(name)
            if kwargs.get("external") or (args and args[-1] is True):
                self._seen(peer)
                if self.secure:
                    start = session.create_session

                    async def checked_start(params, *a, **kw):
                        # A secure client always sends its certificate here. None means someone trying to come in
                        # with no encryption: they will see there is no such way in and give up.
                        if not params.ClientCertificate:
                            self._refused("blocked_logins", f"{peer} tried to connect with no encryption and no "
                                                            "login: REFUSED")
                        return await start(params, *a, **kw)

                    session.create_session = checked_start
                read = session.read

                async def counted_read(params):
                    with self.lock:
                        self.requests_now += 1
                    return await read(params)

                session.read = counted_read
                write = session.write

                async def logged_write(params):
                    user = getattr(getattr(session, "user", None), "name", None)
                    who = f"{peer} ({user})" if user else peer
                    try:
                        results = await write(params)
                    except Exception as e:
                        self._on_write(who, params, None, e, user)
                        raise
                    self._on_write(who, params, results, user=user)
                    return results

                session.write = logged_write
            return session

        iserver.create_session = create_session

    def event(self, text: str) -> None:
        tick = self.sim.tick
        line = f"[second {tick}] {text}"
        with self.lock:
            self.events.append(line)
        if self.echo:
            print("  dcs:", line, flush=True)

    def _refused(self, counter: str, text: str) -> None:
        """An attempt the DCS turned away: count it (the console reads the counter) and log it."""
        with self.lock:
            self.refused[counter] += 1
        self.event(text)

    def _seen(self, peer: str) -> None:
        with self.lock:
            new = peer not in self.peers_seen
            self.peers_seen.add(peer)
        if new:
            self.event(f"{peer} opened an OPC UA session" + (" (must log in)" if self.secure else " (no login needed)"))

    def _on_write(self, who: str, params, results=None, error: Exception | None = None,
                  user: str | None = None) -> None:
        peer = who.split(" ")[0]
        for i, wv in enumerate(params.NodesToWrite):
            tag = wv.NodeId.Identifier
            value = wv.Value.Value.Value if wv.Value is not None and wv.Value.Value is not None else None
            status = results[i] if results is not None and i < len(results) else None
            if error is not None or (status is not None and not status.is_good()):
                why = error or status.name
                self.event(f"{who} tried to write {tag} = {value}: REFUSED ({why})")
                continue
            authorised = user == "engineer" or peer in self.known_hosts
            if tag == SHELVE_TAG:
                with self.lock:
                    self.shelve_by_engineer = authorised
                if value:
                    self.event(f"TANK LEVEL ALARMS SHELVED by {who}"
                               + (" (authorised; expires by itself)" if authorised else "   <- NOT AUTHORISED"))
            if user == "engineer":
                flag = "   (engineer account: check there is a work order)"
            elif peer in self.known_hosts:
                flag = ""
            else:
                flag = "   <- not an engineering workstation"
                with self.lock:
                    self.refused["unknown_writes"] += 1     # accepted, but from someone not authorised to change it
            self.event(f"{who} wrote {tag} = {value}{flag}")

    # --- the plant -----------------------------------------------------------------
    def _own_fill(self) -> float:
        c = self.sim.cfg
        return c.setpoint if c.control == "pid" else c.pump_off_above

    async def _step(self) -> Record:
        from asyncua import ua
        s = self.sim
        s.forced = bool(await self.n_force.read_value())
        shelve = bool(await self.nodes["alarm_shelved"][0].read_value())
        if shelve and not s.shelved:
            with self.lock:
                by_engineer = self.shelve_by_engineer
            s.shelve(authorised=by_engineer)
        elif not shelve and s.shelved:
            s.unshelve()
        fill = float(await self.n_fill.read_value())
        if fill != self.fill_applied:
            if 1.0 <= fill <= 100.0:
                if s.cfg.control == "pid":
                    s.cfg.setpoint = fill
                else:
                    s.cfg.pump_off_above = fill
                    s.cfg.pump_on_below = min(s.cfg.pump_on_below, fill - 1)
                self.fill_applied = fill
            else:                                       # out of range: refused, as a real controller clamps it
                self.event(f"setpoint {fill} refused (must be 1-100 %)")
                await self.n_fill.write_value(ua.Variant(float(self.fill_applied), ua.VariantType.Double))
        # Load: beyond what the DCS can answer, it starts missing its own sensor updates (as a flooded PLC does).
        with self.lock:
            req, self.requests_now = self.requests_now, 0
            self.refused["requests"] += req
        s.extra_loss = 0.0 if req <= self.capacity else min(0.9, 1 - self.capacity / req)
        if req > self.capacity and not getattr(self, "_overloaded", False):
            self.event(f"OVERLOADED: {req} read requests this second (it can answer {self.capacity}); sensor "
                       "updates are being missed")
        self._overloaded = req > self.capacity
        was_shelved = s.shelved
        rec = s.step()
        if was_shelved and not s.shelved:
            self.event(f"shelve on the tank level alarms EXPIRED after {s.cfg.shelve_limit} s: alarms back in service")
        bad = ua.StatusCode(ua.StatusCodes.BadNoCommunication)
        for field, (node, kind) in self.nodes.items():
            value = getattr(rec, field)
            vtype = ua.VariantType.Double if kind == "Double" else ua.VariantType.Boolean
            if value is None:
                dv = ua.DataValue(ua.Variant(0.0 if kind == "Double" else False, vtype), StatusCode=bad)
            else:
                dv = ua.DataValue(ua.Variant(float(value) if kind == "Double" else bool(value), vtype))
            await node.write_value(dv)
        await self.n_clock.write_value(ua.Variant(rec.tick, ua.VariantType.UInt32))
        with self.lock:
            totals = dict(self.refused)
        for field, node in self.n_security.items():
            await node.write_value(ua.Variant(totals[field], ua.VariantType.UInt32))
        self.last = rec
        return rec

    async def _run(self) -> None:
        loop = asyncio.get_running_loop()
        while True:
            began = loop.time()
            try:
                await self._step()
            except asyncio.CancelledError:
                raise
            except Exception as e:                       # keep the DCS alive; say what went wrong
                self.event(f"step failed: {e}")
            await asyncio.sleep(max(0.0, self.interval - (loop.time() - began)))

    def step(self) -> Record:
        """One plant second, for tests and scripted demos (use with autostep=False)."""
        return self.loop.run(self._step(), timeout=10)

    def close(self) -> None:
        if self.loop.loop.is_closed():
            return                                      # already closed
        if self._task is not None:
            self._task.cancel()
            self._task = None
        server, self.server = self.server, None
        if server is not None:
            try:
                self.loop.run(server.stop(), timeout=10)
            except Exception:
                pass
        self.loop.close()


def serve_dcs(cfg: Config, host: str = "127.0.0.1", port: int = DEFAULT_PORT, scenario: str | None = None,
              mode: str = "permanent", backup: bool = True, seed: int = 1, say=print, secure: bool = False,
              console_password: str | None = None, engineer_password: str | None = None) -> None:
    """Run the simulated DCS until Ctrl+C, printing a status line every 10 seconds."""
    dcs = SimDcs(cfg, host, port, scenario, mode, backup, seed, secure=secure, console_password=console_password,
                 engineer_password=engineer_password)
    say(f"Simulated DCS on OPC UA: {dcs.url}")
    if host in ("0.0.0.0", ""):
        from ..rig import lan_addresses
        say(f"  from another laptop: {', '.join(default_url(a, port) for a in lan_addresses())}")
    if secure:
        say("  security: ON. Encrypted connections only (Basic256Sha256), no anonymous login.")
        say("            accounts: 'console' (read only)" + (", 'engineer' (read and write)" if engineer_password
                                                             else "; no engineer password, so nobody can write"))
        say(f"            certificate: {dcs.cert_dir}")
        say('  read it:  python "FAULT OR ATTACK.py" --admin --opcua --opcua-password <console password>')
        say('  attack:   python "FAULT OR ATTACK.py" --opcua-attack pump-on     (it will be refused)')
    else:
        say("  security: none, anonymous login (like many DCS installs; that is the weakness the lab attack shows)")
        say("            add --secure --opcua-password <password> to turn the defence on")
        say('  read it:  python "FAULT OR ATTACK.py" --admin --opcua            (second terminal)')
        say('  attack:   python "FAULT OR ATTACK.py" --opcua-attack pump-on     (third terminal)')
    if scenario:
        say(f"  scenario: {scenario} ({mode}) from second {dcs.cfg.inject_at}")
    say("  Ctrl+C to stop.")
    try:
        while True:
            time.sleep(10)
            r = dcs.last
            if r is not None:
                level = "no reading" if r.sensor is None else f"{r.sensor:.1f} %"
                say(f"  second {r.tick}: level {level}, pump {'ON' if r.pump_cmd else 'OFF'}"
                    + (", pump FORCED on" if dcs.sim.forced else ""))
    except KeyboardInterrupt:
        say("\nStopped.")
    finally:
        dcs.close()
