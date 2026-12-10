"""The stage demo: the whole DCS story from one command, on one laptop.

    python "FAULT OR ATTACK.py" --stage

It starts the simulated DCS and the control-room console together, opens the console in the browser, and fast-forwards
the detector's learning (it needs 150 s of normal running; at 10x that takes about 15 s). Then a numbered menu plays
the story, one step per key, and says what the console should now be showing:

    1  Hacker reads the DCS with no password
    2  Hacker forces the pump ON                      console: ATTACK, Unauthorised pump control
    3  Release the pump
    4  Turn on the defence (secure mode)             the console logs in; the detector relearns (about 15 s)
    5  Hacker tries again                            refused; console: Blocked login attempt
    6  Hacker uses a stolen console password         write refused; console: Blocked write attempt
    7  Back to the open DCS (to run it again)
    0  Quit

No passwords to type: each run makes a fresh random console password, which step 6 "steals". The open DCS listens on
--opcua-port (default 4840) and the secured one on the next port, so switching never waits for a port to free up.

One trap it avoids for you: forcing the pump while it is already running looks exactly like a pump relay with welded
contacts (the documented trade-off, a FAULT "Pump will not stop"). So step 2 waits for the pump's off cycle first,
and the stage always shows the ATTACK.
"""

from __future__ import annotations

import secrets
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer

from ..admin.engine import Engine
from ..admin.incidents import IncidentLog
from ..admin.server import make_handler
from ..config import Config
from . import DEFAULT_PORT, require
from .attacker import run as attack
from .dcs import SimDcs
from .reader import OpcUaSource

LEARN = 150        # seconds of normal running the detector needs before the first attack
FAST = 10          # fast-forward factor while it learns


class _Lockstep:
    """The console's source for the stage: each console second first moves the DCS on by exactly one second, then
    reads it over OPC UA. With two separate clocks (DCS and console) the reader can catch the same DCS second twice
    or miss one; at fast-forward speed that makes the water balance jump, and the detector rightly calls such jumpy
    data forged. In lockstep every second is read exactly once, at any speed."""

    def __init__(self, dcs: SimDcs, reader: OpcUaSource):
        self.dcs, self.reader = dcs, reader
        self.kind, self.lab, self.live = reader.kind, reader.lab, reader.live

    def next(self):
        self.dcs.step()
        return self.reader.next()

    def describe(self) -> dict:
        return self.reader.describe()

    def close(self) -> None:
        self.reader.close()


class Stage:
    def __init__(self, cfg: Config | None = None, opcua_port: int = DEFAULT_PORT, console_port: int = 8800,
                 fast: float = FAST, open_browser: bool = True, say=print, cert_dir=None):
        require()
        self.cfg = cfg or Config()
        self.opcua_port, self.console_port, self.fast, self.say = opcua_port, console_port, fast, say
        self.password = secrets.token_urlsafe(9)         # this run's console password ("stolen" in step 6)
        self.cert_dir = cert_dir
        self.secure = False
        self.dcs: SimDcs | None = None
        self.engine: Engine | None = None
        self.httpd: ThreadingHTTPServer | None = None
        self.open_browser = open_browser

    # --- starting and switching ---------------------------------------------------------
    def _dcs(self, secure: bool) -> SimDcs:
        kw = {"secure": True, "console_password": self.password} if secure else {}
        if secure and self.cert_dir is not None:
            kw["cert_dir"] = self.cert_dir
        dcs = SimDcs(self.cfg, port=self.opcua_port + (1 if secure else 0), autostep=False, echo=False, **kw)
        dcs.step()                                          # publish a first second before the console connects
        return dcs

    def _reader(self, dcs: SimDcs, secure: bool) -> _Lockstep:
        kw = {"password": self.password} if secure else {}
        if secure and self.cert_dir is not None:
            kw["cert_dir"] = self.cert_dir
        return _Lockstep(dcs, OpcUaSource(self.cfg, dcs.url, interval=0, record_dir=None, echo=False, **kw))

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}" if self.httpd else ""

    def start(self) -> None:
        self.dcs = self._dcs(False)
        self.engine = Engine(self._reader(self.dcs, False), self.cfg, IncidentLog(None), speed=self.fast)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", self.console_port), make_handler(self.engine, None))
        self.httpd.daemon_threads = True
        threading.Thread(target=self.httpd.serve_forever, name="stage-console", daemon=True).start()
        self.engine.start()
        self.say(f"Console: {self.url}" + ("   (opening it in your browser)" if self.open_browser else ""))
        if self.open_browser:
            webbrowser.open(self.url)
        self.learn()

    def learn(self) -> None:
        """Fast-forward until the detector has seen LEARN seconds of normal running, then back to real time."""
        self._speed(self.fast)
        start = self.engine.clock
        self.say(f"The detector is learning normal running ({LEARN} s of plant time, about "
                 f"{LEARN / self.fast:.0f} s here) ...")
        while self.engine.clock - start < LEARN:
            time.sleep(0.2)
        self._speed(1.0)
        self.say("Ready. The console shows NORMAL.")

    def _speed(self, factor: float) -> None:
        self.engine.set_speed(min(50.0, factor))           # the console's pace sets the DCS's too (lockstep)

    def switch(self, secure: bool) -> None:
        """Restart the DCS open or secured, and have the console read the new one (and relearn)."""
        old_dcs = self.dcs
        self.dcs = self._dcs(secure)
        old_source = self.engine.replace_source(self._reader(self.dcs, secure))
        old_source.close()
        old_dcs.close()
        self.secure = secure
        if secure:
            self.say("Defence ON: encrypted connections only, no anonymous login, and the console's account can "
                     "only read. The console has logged in.")
        else:
            self.say("Back to the open DCS: no encryption, no login.")
        self.learn()

    # --- the hacker's steps ------------------------------------------------------------
    def _hack(self, action: str, stolen: bool = False) -> bool:
        return attack(action, self.dcs.url, say=lambda line: self.say("  hacker: " + line),
                      password=self.password if stolen else None, cert_dir=self.cert_dir)

    def wait_for_pump_off(self, timeout: float = 120) -> bool:
        end = time.monotonic() + timeout
        shown = False
        while time.monotonic() < end:
            r = self.dcs.last
            if r is not None and not r.pump_cmd and not r.pump_feedback:
                return True
            if not shown:
                self.say("  (waiting for the pump's off cycle, so the forced pump cannot pass for a stuck relay)")
                shown = True
            time.sleep(0.2)
        return False

    def console_shows(self, label: str | None = None, about: str = "", timeout: float = 12) -> str:
        """Wait for the console's verdict (a given label, whose culprit mentions `about`) and describe it."""
        end = time.monotonic() + timeout
        v = None
        while time.monotonic() < end:
            v = self.engine.last_verdict
            if v is not None and (label is None or v.label == label) and about.lower() in v.culprit.lower():
                break
            time.sleep(0.2)
        text = "NORMAL" if v is None else f"{v.label} . {v.culprit}"
        self.say(f"  console now shows: {text}")
        return text

    def step(self, choice: str) -> None:
        if choice == "1":
            self._hack("browse", stolen=False)
        elif choice == "2":
            if self.secure:
                self.say("  The defence is ON: use 5 or 6 for the attack, or 7 to go back to the open DCS.")
                return
            self.wait_for_pump_off()
            self._hack("pump-on")
            self.console_shows("ATTACK", "pump")
        elif choice == "3":
            if not self.secure:
                self._hack("pump-off")
        elif choice == "4":
            if self.secure:
                self.say("  The defence is already ON.")
                return
            self._hack("pump-off")                         # never leave a forced pump behind
            self.switch(True)
        elif choice == "5":
            if not self.secure:
                self.say("  Turn on the defence first (4).")
                return
            self._hack("pump-on")
            self.console_shows("UNKNOWN", "login")
        elif choice == "6":
            if not self.secure:
                self.say("  Turn on the defence first (4).")
                return
            self._hack("pump-on", stolen=True)
            self.console_shows("UNKNOWN", "write")
        elif choice == "7":
            if self.secure:
                self.switch(False)
        else:
            self.say("  Pick a number from the menu.")

    def close(self) -> None:
        if self.engine is not None:
            self.engine.stop()
            try:
                self.engine.source.close()
            except Exception:
                pass
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
        if self.dcs is not None:
            self.dcs.close()


_MENU = """
================ STAGE DEMO ({mode}) ================
  1) Hacker reads the DCS with no password
  2) Hacker forces the pump ON              -> ATTACK
  3) Release the pump
  4) Turn on the defence (secure mode)
  5) Hacker tries again                     -> refused, and reported
  6) Hacker uses a stolen console password  -> write refused, and reported
  7) Back to the open DCS
  0) Quit
=====================================================
Choose: """


def run_stage(cfg: Config | None = None, opcua_port: int = DEFAULT_PORT, console_port: int = 8800,
              say=print, ask=input, open_browser: bool = True) -> None:
    stage = Stage(cfg, opcua_port, console_port, open_browser=open_browser, say=say)
    try:
        stage.start()
        say(f"(This run's console password, for step 6: {stage.password})")
        while True:
            try:
                choice = ask(_MENU.format(mode="defence ON" if stage.secure else "open DCS")).strip()
            except (EOFError, KeyboardInterrupt):
                break
            if choice == "0":
                break
            try:
                stage.step(choice)
            except (OSError, ValueError, RuntimeError) as e:
                say(f"  That didn't work: {e}")
    finally:
        say("Stopping the stage demo.")
        stage.close()
