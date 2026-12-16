# Hibiscus LEAP 2026 Hackathon

## Goal
Win the Hibiscus LEAP 2026 hackathon (Hibiscus Petroleum x Brunei Innovation Lab).
Theme: **safety for oil and gas critical infrastructure**.

## Our entry
- Main problem statement: **Downstream Oil & Gas: Safety and Operational Reliability** — "How might we
  enhance safety, reliability, and asset integrity across downstream facilities?"
- Secondary focus: **ICT: Cybersecurity and Resilience** — "How might we strengthen our cybersecurity
  posture and build resilient digital operations?" Lead with plant safety; cyber is one cause of an
  unsafe tank, not the whole story.
- Team of 2–3 HND Software Engineering students in Brunei.
- Core idea: help operators tell a **fault** (send a technician) apart from a **cyberattack**
  (call the cybersecurity team and report to BruCERT) in an oil storage tank's control system.
  Motto: *faults obey physics, attacks have to fake it.*
- GitHub repo: `RealKint/fault-or-attack` (public). The website in `web/` is published to
  GitHub Pages by `.github/workflows/pages.yml`: realkint.github.io/fault-or-attack

## Project layout
- `FAULT OR ATTACK.py` — starter script: menu and command-line options (calls `fault_or_attack.cli`).
- `fault_or_attack/` — the program:
  - `plant.py` — tank simulator (pump, outlet valve, level sensor A, optional backup sensor);
    simple on/off mode and `--realistic` mode with a PI-controlled valve shaped by HAI data.
  - `scenarios.py` — catalogue of 6 faults (`drift`, `stuck`, `pump`, `valve`, `leak`, `power`),
    6 attacks (`spoof`, `replay`, `smart_replay`, `stealth`, `command`, `dos`), a stress
    attack (`forge`), physical-side events (corrosion, water ingress, wall thinning, theft,
    tampering, drone, planned work...) and office-IT cases (`it_hit`, `it_spread`, `it_fault`).
    `KNOWN_SCENARIOS` holds them all. MITRE ATT&CK for ICS IDs and recommended responses
    included. Each runs `permanent`, `transient` or `intermittent`.
  - `admin/` — the control-room console (`--admin`, http://127.0.0.1:8800): live plant,
    NORMAL/FAULT/ATTACK/HUMAN/PHYSICAL/IT/UNKNOWN banner, incidents with ack/notes/resolve, alarm list with
    triage (`alarms.py`), per-incident sequence-of-events CSV (`soe.py`, `/api/incidents/<id>/soe.csv`),
    audit log in `admin_logs/` (git-ignored), CSV playback, lab panel for drills.
    Evidence log (`fault_or_attack/evidence.py`, added 12 Dec 2026 from the Dragos 2025 OT YIR "Document" gap):
    `IncidentLog` creates `admin_logs/evidence-*.jsonl` beside the audit log; SoeRecorder events, incident audit
    lines, detector answers on change and readings (`VISIBLE_FIELDS` only; every `READING_EVERY` 10 s, every second
    while busy) are SHA-256 hash-chained. `--verify-log [FILE] [--expect HASH]` (exit 1 = tampered). Printable
    incident report `admin/report.py` at `/api/incidents/<id>/report.html` (condenses per-second repeats; logs a
    "report" entry, shows the latest fingerprint). Tests: `tests/test_evidence.py`. Not a detector change.
    Standard library only. Shows High/Medium/Low confidence with the evidence behind it.
    `admin/demos.py` holds the 3 one-click stage demos (fault = `leak`, attack = `command`,
    tricky = `stealth`); a test checks each still shows what its button text promises, so
    change the words and the test together.
  - `detector.py` — the FAULT/ATTACK decision: mass balance, CUSUM, active probing,
    control-law consistency, network checks.
  - `learning.py` — learns thresholds from healthy runs only (`learned_thresholds.json`).
  - `evaluation.py` — accuracy, confusion matrix, false-alarm runs (`--eval`, `--dashboard`).
  - `hai_validation.py` — check against the real HAI 22.04 testbed dataset (`--hai`).
  - `live_demo.py`, `plots.py` — animated demo and graphs (need matplotlib).
  - `web_export.py` — writes `web/data.js` (`--web`).
  - `cli.py` — argument parsing and menu.
  - `modbus/` — Modbus lab (standard library, loopback only): `protocol.py` (Modbus TCP server and
    client), `lab.py` (`ModbusSource`: the console's tank with its PLC on port 5020 and a decoy PLC on
    5021; network activity becomes `packets`/`unknown_writes`/`new_devices`/`decoy_hits`),
    `attacker.py` (`--modbus-attack scan|pump|fill|flood`, refuses non-loopback targets).
    Decoy contact alone = UNKNOWN (a technician's scan can touch it); with a fault-like symptom within
    `fusion_window` = ATTACK. A one-off Modbus write is network evidence only for that second; after
    that the Control family carries the ATTACK verdict (Medium confidence).
  - `rig.py` — live tabletop rig (`--admin --rig`): `RigSource` receives runlinc's once-a-second JSON
    POST on port 8810 (`/rig`, CORS on, as in runlinc guide I15), trusts only the first sender (or
    `--rig-from`), records every second to `rig_logs/` (git-ignored, replay with `--replay-csv`).
    Readings from any other device are ignored and count as `new_devices` + `unknown_writes`.
    `--fake-rig` sends simulator readings the same way. Rig code to paste: `docs/runlinc rig sender.md`.
    Without an outflow meter the mass balance (and the float-switch witness that depends on it) is
    off: see the README's Known limits and `tests/test_rig.py`.
  - `signals.py` — input availability (ported 12 Dec 2026 from Azhan's `codex/prototype-evidence` branch, which
    is NOT merged: it conflicts in 8 files). `Record.observed_fields` (None = simulator, everything measured) is set
    by `RowBuilder(track_inputs=True)`: on for CsvSource and RigSource, OFF for OPC UA (it never sees new_devices, so
    it would always say incomplete). `detector._ready()` skips a check unless `RULE_INPUTS` were measured over its
    history window; essential inputs missing and nothing stronger = UNKNOWN "Monitoring incomplete";
    `_network_quiet` / `_fuse_site` treat an unrecorded network as not quiet. A new detector rule needs a
    `RULE_INPUTS` entry (KeyError otherwise). CsvSource validates units, duplicate columns and 1-s ticks.
    Also ported (12 Dec 2026): his honest wording ("suspected attack ... an unrelated fault remains possible";
    IT = "no effect detected", the site decides whether to keep running; same style applied to the decoy and
    blocked-attempt fusion messages) and `explanation.py` (basis / other causes / next checks / confidence note),
    extended to alarm suppression, password guessing and HUMAN, shown as section 3 of the incident report.
    His console design sample is in `models/proposals/` (committed with him as author, so he shows as a GitHub
    contributor). Still only on his branch: `/api/report.json`, nulling unmeasured values in the console state.
    Team (README "Team"): Zahin = project manager, Azhan Azman, Ahmed Wasif = slides.
  - `rig_model.py` — Azhan's two-tank planning model (main tank, reservoir, seal + reed switch, tray), renamed from
    his `rig.py`; `--rig-model FILE.json`. Seal inputs `seal_cmd`/`seal_open` and `detector._seal_position` only
    act when those inputs exist. `hardware/` — his ESP32 bench sketches (Arduino; not read by the console).
    Tests: `tests/test_input_availability.py`.
  - `hacker.py` — the hacker laptop's menu (`--hacker [IP]`, or `--hacker IP --do <action>`): probe, read the
    PLC, force the pump, overfill, flood (Modbus), and spoof a rig reading. Reuses `modbus/attacker.py`.
    `modbus.attacker.allowed_target` gates every attack to loopback or a private-LAN address; public internet
    addresses are refused. Two-laptop setup: `docs/two-laptop demo.md`. Tests: `tests/test_hacker.py`.
  - `opcua/` — OPC UA, the realistic path to a real DCS (needs the optional asyncua library, like matplotlib):
    `dcs.py` (`--dcs`: simulated DCS, port 4840, tank published as ISA-style tags such as `T101.LIT101.PV`, no
    security, logs every write with its address), `reader.py` (`--admin --opcua [URL]`: `OpcUaSource`, read-only,
    Bad status = no reading, reconnects, records to `opcua_logs/`; real DCS tag names via `--opcua-tags`),
    `attacker.py` (`--opcua-attack browse|pump-on|pump-off|overfill|reset-fill`, loopback/private-LAN only;
    returns False and prints REFUSED against a secure DCS), `security.py` (`--dcs --secure --opcua-password P
    [--engineer-password E]`: Basic256Sha256 Sign&Encrypt only, no anonymous, `console` read-only, `engineer`
    read/write; self-signed certs in `opcua_certs/`, git-ignored; clients log in with `--opcua-password`).
    The hacker menu's DCS actions use the same attacker (`--opcua-password` = a stolen console password).
    Blocked attempts reach the console: the DCS publishes `DCS.SEC.REFUSED_LOGINS` / `REFUSED_WRITES` (running
    totals; the reader turns them into per-second `blocked_logins` / `blocked_writes` Record fields).
    `detector._blocked_attempt` = UNKNOWN on its own (like the decoy), ATTACK "Disguised attack" with a fault-like
    symptom within `fusion_window`. Zero in the simulator, so all six evaluations were identical (10 Dec 2026).
    `detector._password_guessing`: `cfg.guess_logins` (5) refused logins within `guess_window` (60 s) -> ATTACK
    "Password guessing on the DCS" (keep running; block the machine). The DCS also publishes
    `DCS.SEC.UNAUTH_WRITES` (accepted writes not from the engineer account or `known_hosts`; reader -> Record
    `unknown_writes`, so a setpoint change on the open DCS is "Command injection") and `DCS.DIAG.REQUESTS` (reader
    subtracts its own reads -> Record `packets`; past `dcs.CAPACITY` 200/s the DCS drops sensor updates via
    `sim.extra_loss`, so `--opcua-attack flood` / hacker menu 13 is "Denial of service").
    `stage.py` (`--stage`): DCS + console + menu in one process. It runs the DCS in LOCKSTEP with the console
    (`_Lockstep`): with two clocks, fast-forward made the reader repeat/skip seconds and the detector called the
    healthy plant "False data injection". The reader also follows the DCS's `T101.CLOCK` tag so it never reads the
    same second twice. Engine gained `replace_source()` (switch open -> secure DCS). Test: `StageDemoTests`.
    The reader sees the process plus the DCS's own security/diagnostic counters, not the rest of the network
    (README Known limits, `tests/test_opcua.py`). Added 10 Dec 2026.
- Industry review 10 Dec 2026 (offshore operations): DCS has no cyberattack code, human error causes many trips,
  pilot should focus on alarm management on pumps/motors. Added in response (detector change, six evaluations
  re-run against the previous commit):
  - HUMAN verdict (`detector._fuse_human`): "Unauthorised pump/valve control", "Pump will not stop" or "Valve not
    following command" while a work order is open (`cfg.planned_grace`) and `_network_quiet` -> HUMAN "Manual action
    during maintenance". Scenario `human_error` (`scenarios.HUMAN_SCENARIOS`, scored separately, tests/test_human.py).
  - Alarm triage (`fault_or_attack/alarms.py`, engine `triage`, state `alarm_list`): chattering = 3+ activations in
    60 s and fleeting = 5 s are OUR thresholds (ISA-18.2 / EEMUA 191 want zero but give no number; never call them
    "the ISA definition"); rate per 10 min: target 1, manageable 2, flood > 10 (both standards). Each alarm has a
    priority + rationale (`alarms.RATIONALE`). Scenario `near_limit` (`NUISANCE_SCENARIOS`, kind UNKNOWN).
  - Alarm suppression (ISA-18.2 11.7.2 / 16.5; MITRE T0878): Record `alarm_shelved`, `shelve_authorised`,
    `hidden_alarm`; `TankSimulator.shelve()/unshelve()`, expiry `cfg.shelve_limit`; DCS tags
    T101.ALM.LEVEL.SHELVED (writable) and .SHELVE_AUTH (set by the DCS from who wrote it);
    `detector._alarm_suppression` (before `_foreign_writes`) -> ATTACK "Alarm suppression". Scenarios
    `suppress` (ATTACK) and `shelve_planned` (NONE) in `ALARM_SCENARIOS`, not in headline scores. Hacker menu
    16/17, `--opcua-attack silence/unsilence`. Tests: tests/test_alarm_suppression.py.
  - Sources checked for alarm numbers: ANSI/ISA-18.2-2016 (copyrighted, never commit it) and Eni's 2021 alarm
    management talk (EEMUA 191 figures side by side).
  - Sequence of events (`fault_or_attack/soe.py`, engine `soe_csv`): state changes only, with detector answers.
- Electrical fault `relay` (`scenarios.ELECTRICAL_SCENARIOS`, simple plant only, not in the headline
  scores): pump relay welded shut. `detector._pump_without_command` tells "failed to stop" (running on
  command, kept running after OFF) from "started by itself"; failed-to-stop with a quiet network
  (`_network_quiet`) = FAULT "Pump will not stop"; with network evidence (`_network_evidence`) = ATTACK; with the
  network record missing = UNKNOWN "Pump will not stop, cause unclear" (fixed 16 Dec 2026: it used to say ATTACK and
  claim foreign activity), which always opens its own incident (`incidents.URGENT_UNKNOWN`). Added 10 Dec 2026; all six
  evaluations (eval both plants, physical, stress, IT, 10 healthy hours) identical to main.
- `tests/` — `test_fault_or_attack.py`; expected outputs in `tests/golden/`; the first
  simulator kept for comparison in `tests/reference/original_simulator.py`.
- `web/` — static website (story, two games, results, topology map). `index_v1_backup.html`
  is an old copy and is git-ignored.
- `reports/`, `research_notes/` — research reports and saved evaluation runs.
- `data/hai/` — HAI 22.04 dataset (~150 MB), committed unmodified under CC BY-SA 4.0 (see its README).
- `models/tank-rig-3d.html` — interactive 3D plan of the tabletop rig (verdicts are scripted; it loads
  three.js from the internet, so it does NOT work offline).
- Demo media in the root: `demo*.gif`, `accuracy_dashboard.png`, `fault_or_attack_grid.png`,
  `mind_map.svg`, `topology_map.svg`.
- Not in this repo: the old `fault_sim.py` / `fault_sim_gui.py` (Tkinter window). The
  package above replaced the simulator; the GUI, if still wanted, lives elsewhere on my laptop.

## Commands
```bash
python "FAULT OR ATTACK.py"                   # menu
python "FAULT OR ATTACK.py" --all             # every fault and attack
python "FAULT OR ATTACK.py" --attack replay   # one attack and the verdict
python "FAULT OR ATTACK.py" --mystery         # live demo of a hidden scenario
python "FAULT OR ATTACK.py" --eval 20         # accuracy over 20 seeds
python "FAULT OR ATTACK.py" --admin           # control-room console in the browser
python "FAULT OR ATTACK.py" --admin --modbus  # console + tank PLC on Modbus TCP 5020, decoy on 5021
python "FAULT OR ATTACK.py" --modbus-attack scan   # second terminal: lab attack (scan|pump|fill|flood)
python "FAULT OR ATTACK.py" --admin --rig     # console judging the live runlinc rig (readings on port 8810)
python "FAULT OR ATTACK.py" --fake-rig        # second terminal: simulated rig readings, no hardware needed
python "FAULT OR ATTACK.py" --hacker 192.168.1.50   # hacker laptop: menu attacking the control laptop at that IP
python "FAULT OR ATTACK.py" --stage                 # ONE-command stage demo: DCS + console + attack/defence menu
python "FAULT OR ATTACK.py" --dcs                   # simulated DCS on OPC UA (needs: python -m pip install asyncua)
python "FAULT OR ATTACK.py" --admin --opcua         # console reading the DCS over OPC UA, read-only
python "FAULT OR ATTACK.py" --opcua-attack pump-on  # lab attack through the DCS (browse|pump-on|pump-off|overfill|reset-fill|flood)
python "FAULT OR ATTACK.py" --verify-log      # check the newest evidence log has not been changed
python "FAULT OR ATTACK.py" --rig-model reports/rig_model.json   # two-tank planning model, all seven cases
python "FAULT OR ATTACK.py" --web             # regenerate web/data.js
python -m unittest discover -s tests          # tests (2 skip without matplotlib)
python -m http.server 8765 --directory web    # serve the website locally
```
The simulator and detector use only the standard library (Python 3.10+);
matplotlib (`requirements.txt`) is only for plots, GIFs and the live demo, and asyncua only for OPC UA.

## Results
- The README's Results table and Known limits are the single source of truth; don't copy
  numbers here. Never quote a number in a pitch that hasn't been re-run on current code.
- If detector logic changes, re-run the evaluations and tests, then update the README,
  `accuracy_dashboard.png` and `web/data.js` together.
- Evaluations score only the detector's FIRST firm answer. Also test what it says later
  in a run and in back-to-back console drills: that is how two bugs hid (fixed 26 Nov 2026:
  incidents surviving a plant restart, and fusion forgetting the new device after 120 s).
- Confidence (High/Medium/Low) counts independent evidence families (Physics, Hard-wired,
  Network, Control) in `detector.py` `_grade`; it never changes an answer (tested). A family
  counts only when one of its own checks fires. Measured 26 Nov 2026 (main 12 scenarios, both
  plants, 10 seeds): High right 14,803/14,803 seconds shown; Medium 96.8%; Low 93.1%.
- Sensor B tampering (fixed 26 Nov 2026): a tamper switch with no work order makes the
  detector stop trusting sensor B (`_b()`) and counts as unplanned site access. Site fusion,
  like network fusion, judges by when the problem BEGAN (`episode_start`), so it no longer
  forgets the visit after `access_window`. `tamper_b` now stays PHYSICAL for a whole 30-min run.
  Trade-off: an insider helping a network forger who leaves no network trace is shown as
  PHYSICAL (on-site tampering), not ATTACK.

## Reference material
- `docs/Hibiscus X BIL - LEAP 2026 Problem Statements.pdf` — official problem statements.
  Check it before suggesting features so ideas stay inside the chosen statement.
- `docs/WhatsApp Image 2026-11-05 at 7.02.52 PM.jpeg` — event information.
- Those two organiser files are git-ignored by name (public repo): they exist only on this
  laptop, teammates need their own copy, never commit them.
- `docs/Brunei OT Incident Playbook.md` — our own playbook, linked from each detector
  answer; this one IS committed.

## How to work with me
- I'm a student: explain changes step by step and say why, not just what.
- Keep the demo runnable offline on a laptop (no access to a live plant).
- Judges include an oil and gas company: frame features around plant safety and
  operator decisions.
