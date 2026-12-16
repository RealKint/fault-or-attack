# Fault or Attack

A detector for oil and gas storage tanks that tells a **broken part** from a **cyberattack**, and explains how it decided.

Built for Hibiscus LEAP 2026 (Downstream Oil & Gas Safety, ICT Cybersecurity), Brunei.

**Try the website:** [realkint.github.io/fault-or-attack](https://realkint.github.io/fault-or-attack/)

![The detector deciding live](demo.gif)

## The idea

Faults obey physics. Attacks have to fake it.

That is a guide for the checks, not proof of intent. Equipment failures can be abrupt, and a capable attacker can make forged readings agree with physics. The verdict is an investigation lead: its reasons, the other possible causes it lists, and independent evidence matter.

A leak loses water at a steady rate, an ageing sensor drifts slowly, a dead pump stops. An attacker who wants to cause damage without being seen has to forge readings, and forged readings leave marks: numbers that repeat exactly, a level that falls while the pump is running, a pump that starts by itself, or commands from a computer that is not the controller.

The detector checks every reading against the tank's physics and the network, then says **FAULT** (send a technician) or **ATTACK** (call the cybersecurity team and, in Brunei, report it to BruCERT).

## Results

| Test | Result |
|---|---|
| Simple plant, 1,440 runs | 99.9% right |
| Realistic plant (PI valve) | 93.0% right |
| Normal running, 120 healthy hours per plant with rain, gas-detector tests, planned visits and the daily temperature swing | 0 false alarms on either plant |
| Office IT incident (120 runs): no detected plant effect, possible spread to the control network, fault during the incident | Expected escalation response in 120/120 runs; this scores the response policy, not proof of the underlying cause |
| Physical side: corrosion, wall thinning, water ingress, theft, tampering, drone damage, planned work (400 runs) | 400 right |
| Physical side, two events at once (280 runs) | 200 right with both causes found; the 80 misses are the two theft cases listed under Known limits |
| Smallest slow event caught every time (one-hour runs, random start) | corrosion leak or theft 0.01% of the tank per second (half a percent of normal flow), water ingress 0.005% |
| Real HAI testbed data, tank attacks | 7 of 8 caught (test day 1: 3 of 3, day 2: 4 of 5); 7 of 24 attacks overall, as most target other parts of the plant; 4 false alarms in 42 hours |

![Accuracy dashboard](accuracy_dashboard.png)

## Run it

You need Python 3.10 or newer.

```bash
python "FAULT OR ATTACK.py"                       # menu
python "FAULT OR ATTACK.py" --all                 # every fault and attack
python "FAULT OR ATTACK.py" --attack replay       # one attack and the detector's verdict
python "FAULT OR ATTACK.py" --fault leak          # one fault
python "FAULT OR ATTACK.py" --mystery             # live demo of a hidden scenario
python "FAULT OR ATTACK.py" --admin               # control-room console in your browser
```

The simulator and detector need only the standard library. For pictures and the live demo, install matplotlib:

```bash
pip install -r requirements.txt
```

## The admin console: the control-room screen

```bash
python "FAULT OR ATTACK.py" --admin                 # simple plant; open http://127.0.0.1:8800
python "FAULT OR ATTACK.py" --admin --realistic     # PI-valve plant
```

Everything above runs a scenario and prints a verdict. The console is what an operator would actually sit in front of. The detector runs live, one reading per second, and the screen shows:
- **The answer now.** A banner that reads NORMAL, or FAULT, ATTACK, HUMAN, PHYSICAL, IT or UNKNOWN with the evidence, what to do, the playbook section and the MITRE ATT&CK for ICS technique.
- **The alarm list (triage).** Each of the operator's own screen alarms, labelled: *Explained* (by the detector's answer), *Nuisance: chattering* (3 or more activations in 60 s with nothing behind it; ISA-18.2 and EEMUA 191 want zero chattering alarms but set no number, so 3-in-60 s is our design choice; fix with a deadband or on-delay), *Nuisance: fleeting* (cleared within 5 s), *Unexplained* (field-check it) or *Cleared*. Plus the alarm rate: alarms in the last 10 minutes against the target of 1 and the manageable limit of 2, flagged as a flood above 10 (ISA-18.2 and EEMUA 191 agree on these).
- **Alarm priorities.** Every tank alarm carries a priority (High / Medium / Low) from the consequence of not acting and the time the operator has, plus its rationale: what happens if ignored, what to do, how fast. *High-level alarm* (overfill) and *No power* are High; sensor problems are Medium; *Low-level alarm* is Low. Across a plant both standards aim for about 80 % low, 15 % medium, 5 % high, so "High" stays rare and means something.
- **Alarm suppression.** An attacker who silences the alarms first can then overfill the tank unseen (MITRE ATT&CK for ICS T0878). ISA-18.2 says shelving must be authorised, time-limited and logged, and unauthorised suppression must never happen. The DCS publishes whether the tank's level alarms are shelved and whether an engineer did it; a shelve by anyone else is **ATTACK, "Alarm suppression"** the moment it happens, and the alarm list shows the hidden alarm as **SUPPRESSED** instead of letting it vanish. An engineer's shelve under a work order shows as *Shelved* and expires by itself (10 minutes in the demo). Try it: `--attack suppress`, or hacker menu 16 on the DCS path.
- **The sequence of events.** Every incident has a *Download sequence of events (CSV)* button: every state change around it (pump command and feedback, alarms, doors, work orders, network and DCS security events, sensor signal lost or back) with the detector's answers in the same timeline, for the engineers' root-cause analysis.
- **The plant.** The tank, a trend of sensors A and B with the pump or valve, and the readings the detector uses: process, control network (packets, new devices, foreign writes) and the hard-wired site signals.
- **Incidents.** The detector repeats its verdict every second; the console turns that into one incident per problem. An operator acknowledges it, adds notes and resolves it with an outcome (confirmed attack, confirmed fault, false alarm...). Closing an ATTACK as anything else needs a note saying how it was ruled out. An early warning (UNKNOWN) is closed into the firm answer that explains it.
- **An audit log.** Every change is written with the time and the operator's name to `admin_logs/` (one JSON line per event), and the incident list downloads as CSV for the shift report.
- **A tamper-evident evidence log.** After an incident the data is usually gone: Dragos's 2025 OT Year in Review found oil and gas tabletop exercises struggle most with *documenting* what happened. The console writes every state change, every detector answer (with its reason and MITRE technique), every operator action, and the readings (every 10 s while quiet, every second while something is wrong) to `admin_logs/evidence-*.jsonl` the moment they happen, so a console crash loses nothing. Each line carries a SHA-256 fingerprint of itself and of the line before it (a hash chain): change one value, delete or insert a line, and `python "FAULT OR ATTACK.py" --verify-log` names the first broken line (exit code 1). Only what the detector could see is recorded, never the simulator's hidden truth.
- **An incident report.** Every incident has an *Incident report* button: one printable page (print or save as PDF) with the answer, confidence and evidence, why, **what the answer rests on** (by Azhan: the kind of evidence, such as a recorded foreign write versus suspicion from timing, the other possible causes, what to check next, any inputs not being measured, and a reminder that High/Medium/Low is agreement between checks, not a probability), the sequence of events, what the operators did, the playbook section, and the evidence log's check result and latest fingerprint, with lines to sign. Copy that fingerprint to the shift log or another computer; later `--verify-log FILE --expect FINGERPRINT` proves the log still holds it.
- **A lab panel** (simulated plant only) for drills: start any fault, attack, physical or office-IT scenario, permanent, transient or intermittent. A *hidden* drill keeps the scenario secret until the instructor ends it; then the console says what it was and whether the detector was right, and resets the plant. The instructor can also change the speed, pause, and show the real level the control room cannot see.

Each lab scenario was run as a drill on both plants (52 drills); the detector's answer was right in all 52.

**Recorded data instead of the simulator.** A CSV of readings plays back through the same screen:

```bash
python "FAULT OR ATTACK.py" --make-sample spoof.csv --attack spoof --ticks 300 --inject-at 120
python "FAULT OR ATTACK.py" --admin --replay-csv spoof.csv
python "FAULT OR ATTACK.py" --admin --replay-csv historian.csv --columns sensor=LIT101,pump_cmd=P101
```

Only a `sensor` column (sensor A, in %) is required. The others the detector can use are `tick, sensor_b, pump_cmd, pump_feedback, outflow, packets, unknown_writes, new_devices, probe, power_ok, valve_cmd, valve_pos, switch_high, switch_low, tamper, door, work_order, bypass, gas_alarm, bund, interface, wall, it_alert, decoy_hits, decoy_writes, blocked_logins, blocked_writes, alarm_shelved, shelve_authorised, seal_cmd, seal_open`. Add `--realistic` for a valve-controlled plant. This is the input a Modbus or historian connection would feed (see `research_notes/Ideas for later/Test on real Modbus traffic.md`).

**Missing inputs stay unknown** (by Azhan, from his `codex/prototype-evidence` branch). A missing column, or a blank cell, is not evidence: a recording with no network log cannot show the network was quiet, and one with no motor-feedback column cannot show the motor followed its command. So every check runs only when all the inputs it needs were really recorded (`fault_or_attack/signals.py`), and when essential inputs are missing and nothing stronger is found the console says **UNKNOWN, "Monitoring incomplete"** and names them, instead of staying silent. Without a network record, "nothing happened on the network" is unknown too, so a symptom is not excused as a fault or as the maintenance crew. The live rig (`--rig`) works the same way. Values are checked for the project's units (levels and valve positions 0–100 %, counts as whole numbers, ticks one second apart), and a bad value is reported with its line and column. The simulator measures everything, so every published result is unchanged.

**Sharing it on a network.** It listens on this computer only. `--host 0.0.0.0 --password SECRET` lets other computers in the room open it; it refuses to do that without a password. The password travels unencrypted (plain HTTP), so use it only on a lab network you trust.

## Two-laptop demo: control room vs hacker

One laptop runs the control room; a second laptop is the attacker. On the same Wi-Fi:

```bash
# control laptop
python "FAULT OR ATTACK.py" --admin --modbus          # add --rig to also accept live rig readings

# hacker laptop (use the control laptop's Wi-Fi address)
python "FAULT OR ATTACK.py" --hacker 192.168.1.50
```

The hacker gets a menu: find the control system, read the PLC (no password needed), force the pump, overfill the tank, flood the PLC, and spoof a rig reading. The control room shows **ATTACK** as it happens. The attack tools refuse any target that is not this laptop or a private-LAN address, so they can never reach the internet; attack only your own control laptop. Full script and troubleshooting: `docs/two-laptop demo.md`. You can rehearse it all on one laptop with `python "FAULT OR ATTACK.py" --hacker` (targets 127.0.0.1).

## Stage demo: one command

```bash
python "FAULT OR ATTACK.py" --stage
```

Starts the simulated DCS and the console together, opens the console in the browser, fast-forwards the detector's learning (about 15 s), then a numbered menu plays the story one key at a time: the hacker reads the DCS with no password, forces the pump (**ATTACK**), you turn on the defence (secure mode), the same attack is refused **and still reported** ("Blocked login attempt"), and a stolen console password can read but its write is refused and reported. After each step the terminal says what the console should now show. No passwords to type (a fresh random one each run), and it waits for the pump's off cycle before forcing it, so the stage never shows the stuck-relay look-alike. Needs asyncua (below). For two laptops, use the separate commands below and `docs/two-laptop demo.md`.

## Reading a DCS over OPC UA

On a real terminal the detector would not sit on the tank's wires. It would read the tank's tags from the site's DCS (Distributed Control System), **read-only**, over OPC UA, the standard way to read live data from a DCS. The lab shows that path offline, in three terminals:

```bash
python -m pip install asyncua                       # once: the one optional library OPC UA needs
python "FAULT OR ATTACK.py" --dcs                   # 1. a simulated DCS: the tank published as OPC UA tags
python "FAULT OR ATTACK.py" --admin --opcua         # 2. the console reads those tags, read-only
python "FAULT OR ATTACK.py" --opcua-attack pump-on  # 3. lab attack: force the pump through the DCS
```

- **The simulated DCS** (`--dcs`, port 4840) runs the tank and its controller and publishes plant-style tags: `T101.LIT101.PV` (level), `T101.FIT101.PV` (outflow), `T101.P101.CMD` / `.RUN` (pump command and running feedback), `T101.LSHH101.PV` (high-high float switch) and more. A lost reading is published with a Bad status code, the way a DCS marks a failed transmitter. Add `--fault leak` (or any scenario) to start one after 120 s; `--opcua-host 0.0.0.0` makes it reachable from another laptop.
- **The reader** (`--admin --opcua [URL]`) never writes. It reads every tag once a second, treats Bad quality as no reading, keeps reconnecting if the DCS goes silent, and records every second to `opcua_logs/` (replay with `--replay-csv`). For a real DCS, map our names to the site's tags with `--opcua-tags site.json` (or `sensor=ns=3;s=TK101_LVL,pump_cmd=...`).
- **The attack** works because the lab DCS runs with no OPC UA security and anonymous login, as many field installs do. `--opcua-attack browse` reads every tag with no password; `pump-on` forces the pump and the console shows **ATTACK, Unauthorised pump control**; the DCS logs every write with the address it came from. OPC UA itself supports logins, signing and encryption: the weakness is the setup, not the protocol.

**The defence: secure mode.** Start the DCS with `--secure` and the same attack is refused:

```bash
python "FAULT OR ATTACK.py" --dcs --secure --opcua-password CONSOLE_PW --engineer-password ENGINEER_PW
python "FAULT OR ATTACK.py" --admin --opcua --opcua-password CONSOLE_PW      # the console logs in to read
python "FAULT OR ATTACK.py" --opcua-attack pump-on                          # REFUSED
python "FAULT OR ATTACK.py" --opcua-attack pump-on --opcua-password CONSOLE_PW   # a stolen password: write REFUSED
```

| Who | Open DCS | Secure DCS |
|---|---|---|
| Anyone on the network, no password | reads and writes everything | refused: encrypted connections with a login only |
| Someone with the console password | (no accounts) | can read, cannot write: the console account is read-only |
| The engineer account | (no accounts) | reads and writes; the DCS logs it as an engineer change |

**Password guessing and floods.** Five or more logins refused within 60 s is no longer a warning but **ATTACK, "Password guessing on the DCS"** (one mistyped password stays a warning). The advice keeps the plant running, because nothing got in: block the machine, check passwords, report to BruCERT. `--opcua-attack flood` (hacker menu 13) keeps the DCS busy with read requests; past what it can answer (200 a second) it misses its own sensor updates, and the console calls it **ATTACK, "Denial of service"**, the same rule as a Modbus flood.

**Blocked is not the same as reported.** A refused attack must still reach the control room: someone tried. The DCS publishes its security log as two counters, `DCS.SEC.REFUSED_LOGINS` and `DCS.SEC.REFUSED_WRITES`, and the console's reader turns them into evidence. On its own, a blocked attempt is an early warning, like a decoy contact: **UNKNOWN, "Blocked login attempt on the DCS"** (or **"Blocked write attempt"**, which suggests a stolen password), with the advice to keep running, find the machine, call the cyber team and report to BruCERT. If a fault-like symptom follows within two minutes, it becomes **ATTACK, "Disguised attack"**. The rule only uses these counters, which are always zero in the simulator, so every published result is unchanged (all six evaluations re-run on 10 Dec 2026 and compared line by line).

Secure mode means: only Basic256Sha256 Sign-and-Encrypt connections; no anonymous login; a read-only `console` account (all the detector needs) and an `engineer` account that may write. Leave out `--engineer-password` and nobody can write at all. Refused logins and refused writes are logged. The DCS makes its own certificate the first time, in `opcua_certs/` (git-ignored). It is lab-grade: passwords on the command line, and any client certificate is accepted; a real site would use its own accounts and a certificate trust list.

## Planning the two-tank rig, and the sensor bench (by Azhan)

**A two-tank planning model** (`fault_or_attack/rig_model.py`) for the proposed rig: a main tank, a reservoir, a return pump, a connecting seal with a reed switch, and a spill tray, accounted for in litres. Seven cases run through the real detector, sampled once a second; the verdicts are the detector's, not scripted:

| Case | Expected answer |
|---|---|
| Seal closed, normal running | No verdict |
| Main-tank leak | FAULT, from the water balance |
| Seal forced open after unplanned access | PHYSICAL |
| Foreign command opens the seal | ATTACK, from the recorded foreign write |
| Seal opens with nothing to explain it | UNKNOWN: a position mismatch alone does not show intent |
| Controller opens the seal under a work order | No verdict while command and position agree |
| Controller asks to open, switch stays closed | FAULT: check the actuator, power and switch alignment |

```bash
python "FAULT OR ATTACK.py" --rig-model reports/rig_model.json
```

It writes the readings, verdicts, assumptions and the volume-accounting error for each case (liquid is never created or destroyed: tested over three tank sizes and two seeds). The capacities and flow coefficients are planning assumptions, not calibrated against the parts; sensor B and the reed switch are trusted witnesses in these cases.

**The ESP32 sensor bench** (`hardware/`): Arduino sketches that show the sonar distance, the water probe and the MC-38 contact on an SH1106 OLED and print them over USB, with wiring tables and a 9 Dec 2026 serial capture in `data/bench/`. The detector and console do not read this stream yet; the live rig link (`--rig`) is the runlinc path.

## The website

`web/` is a static site with the story, two games (find the leaking pipe, then fault or attack?), the results and a topology map. Open `web/index.html` in a browser, or serve the folder:

```bash
python -m http.server 8765 --directory web
```

`web/data.js` is generated by `python "FAULT OR ATTACK.py" --web`.

## Real data

The `--hai` check uses the HAI 22.04 dataset from [github.com/icsdataset/hai](https://github.com/icsdataset/hai) (about 150 MB). `train1.csv`, `test1.csv` and `test2.csv` are included unmodified in `data/hai/` under CC BY-SA 4.0. Run:

```bash
python "FAULT OR ATTACK.py" --hai
```

## Tests

```bash
python -m unittest discover -s tests
```

The real-data test is skipped if the HAI files are missing. Two tests that draw pictures are skipped without matplotlib, and the OPC UA tests are skipped without asyncua.

## Project layout

```
FAULT OR ATTACK.py     starter: menu and command-line options
fault_or_attack/       the program: plant, detector, scenarios, evaluation, plots, web export
fault_or_attack/admin/ the control-room console: data sources, incidents, web server and page
fault_or_attack/modbus/ Modbus lab: the tank's PLC on Modbus TCP, a decoy PLC, lab attacks
fault_or_attack/opcua/ OPC UA: a simulated DCS, the read-only reader, lab attacks (needs asyncua)
hardware/              ESP32 sensor bench sketches and wiring (Arduino IDE)
tests/                 unit tests and saved expected outputs
web/                   the website
models/                3D plan of the tabletop rig (open in a browser; needs internet)
models/proposals/      console evidence design sample (a proposal; works offline)
data/hai/              the real HAI 22.04 data (CC BY-SA 4.0, see its README)
reports/               research reports and saved evaluation runs
research_notes/        notes behind the reports
```

## Stress test: an attacker who knows the detector

```bash
python "FAULT OR ATTACK.py" --stress                # simple plant
python "FAULT OR ATTACK.py" --stress --realistic    # realistic plant
```

An adaptive attacker (or AI agent) on a trusted device forges sensor A, the motor feedback and the valve position so that every networked signal agrees with physics. Without help the detector loses to it. A hard-wired witness check (backup sensor B and the high-level switch, on by default) catches it in every run before the tank overflows, when backup sensor B is fitted. `--stress` shows the result with the check off and on. Results and the risk review are in `reports/stress_consistent_forgery.txt` and the topology report.

## Office IT hit: can the plant keep running?

```bash
python "FAULT OR ATTACK.py" --it        # add --realistic for the PID plant
```

In May 2021 ransomware hit Colonial Pipeline's office IT. The pipeline's control system was not touched, but nobody could prove that, so the company shut the whole pipeline for about five days. This test asks the detector the same question. When the office security team reports an IT incident, the detector watches the plant for a minute. If every plant check passes, no new device joins the control network and nothing foreign writes to the controller, it answers **IT: no effect detected in the plant signals; cut the IT-OT link**. That is evidence for the site's decision to keep running, not proof the plant is untouched: the operator still decides through the site's incident process and independent safety checks. If a never-seen-before device then appears on the control network, it says the attack is spreading (ATTACK) at once. A fault during the incident (here, the pump stopping two minutes in) is treated as an attack until a technician rules it out, as the incident playbook says. Results: the expected response in 120 of 120 runs over both plants (`reports/office_it_incidents.txt`); the "no effect detected" answer comes 60 s after the alert. The fault-during-the-incident runs score the precautionary escalation policy (ATTACK until ruled out), not proof that the pump was hacked.

## Fewer false alarms on the realistic plant

The realistic plant's sensor rounds to 0.1%, so over many hours its readings sometimes repeat an old stretch, or sit on one value, purely by chance. Over 120 healthy hours that caused 9 false alarms (one every 13 hours). Two changes fixed it, both based on how real problems behave:
- **A replay keeps playing.** A recording matches the past again second after second; a chance repeat breaks at once. A replay is now called only after the match has followed the same recording for 5 seconds in a row (in 120 healthy hours a chance repeat never lasted that long).
- **Challenge a flat sensor.** Before calling sensor A stuck, the controller runs a probe (the supply valve closes briefly, so the real level dips). A live sensor follows; a stuck one stays flat.

Result: 0 false alarms in 120 healthy hours on both plants. Headline accuracy is unchanged on the simple plant and 93.0% on the realistic plant (was 93.1%).

## Physical side: corrosion, theft, tampering and damage

```bash
python "FAULT OR ATTACK.py" --physical                # simple plant
python "FAULT OR ATTACK.py" --physical --realistic    # realistic plant
```

Not every problem comes over the network. Hard-wired site signals (tamper switches, gate and badge events with work orders, the safety bypass flag, a gas detector, the bund level and a water-interface probe) let the detector give a third answer, **PHYSICAL: send site security**, for a valve forced by hand, fuel theft, an insider tampering with sensor B, a safety trip bypassed with no work order, or drone damage. A slow-balance check averages the water balance over five minutes, where sensor noise cancels out, and catches corrosion leaks and water ingress that the per-second checks miss (a leak under about 0.5% of the tank per second went unseen before). An electrical-resistance corrosion probe warns of a thinning pipe wall before anything leaks. Planned work under a work order stays a FAULT or stays silent. Results: `reports/physical_side.txt`.

```bash
python "FAULT OR ATTACK.py" --sweep         # detection curve: each slow event at a range of sizes and start times
python "FAULT OR ATTACK.py" --mixed         # two events at once
python "FAULT OR ATTACK.py" --healthy 120   # false alarms over 120 healthy hours with ordinary disturbances
```

These deeper tests (add `--realistic` for the PID plant; results in `reports/physical_deeper_tests.txt`) go beyond one size of each scenario:
- **Detection curve.** Corrosion leaks and theft are caught in every run from 0.01% of the tank per second (about 4 minutes to call), water ingress from 0.005%; nothing smaller than that is caught. A typical day's warming and cooling of the product stays well below this limit.
- **Two events at once.** A cyberattack and a theft, a network flood and a leak, a leak after sensor B has died, a drone during planned work, a leak and water ingress together: in every run the first answer was one of the true causes and both causes were reported. A physical problem found during something else is reported as a second finding beside the main verdict.
- **Healthy days.** Rain filling the bund, gas-detector tests and planned visits under a work order raised no false alarms on either plant.

The slow-balance check is the tank version of **computational pipeline monitoring (API RP 1130)**, and the `--physical` runs are the kind of simulated-leak testing **API RP 1175** asks leak detection programmes to do. The bypass verdict flags the safety-critical equipment deviations that the Petroleum Authority's **Directive No. 01/2021 (Asset Integrity Management)** requires operators to close out and report, and the detector's records can support a major-hazard **safety case** under SHENA's COMAH regulations. It is a safety net between inspections (API 510, 570 and 653), not a replacement for them.

This matches a gap regulators are now naming. Australia's 2026 independent review of its critical-infrastructure law found the regime too cyber-heavy, saying it "neglects physical security, personnel security, and all-hazards supply chain". It also asked for physical threat vectors such as drones, and OT cybersecurity, to be examined. Fault or Attack answers FAULT, ATTACK or PHYSICAL in one system.

## Human error and alarm management (from an industry review)

On 10 Dec 2026 we walked an offshore operations professional through the project. Three things he said shaped this:
the DCS flags only high-high and low-low limits and has no code that identifies a cyberattack; human error (work
without isolation tags, a valve moved by accident) is a frequent cause of trips and false alarms; and a pilot should
focus on alarm management on small equipment such as pumps and motors.

- **HUMAN, a sixth answer.** A pump or valve that does not do what the controller says (started by itself, will not
  stop, valve not following its command) while a **work order is open and the network is quiet** is most likely the
  crew on site: *check with the maintenance crew, put the isolation back; not a cyber report*. Before this, a
  technician running a pump by hand during maintenance was reported as a cyberattack. Any network or IT evidence keeps
  it an ATTACK, so an attacker cannot hide behind a maintenance window. Scenario `human_error` (lab panel group *Human
  error*): HUMAN in 10 of 10 seeds on both plants (`tests/test_human.py`); the same hand action with no work order is
  still PHYSICAL. Scored separately, so the headline results are unchanged.
- **Alarm triage and the sequence-of-events export** (see the console section above). Scenario `near_limit` runs the
  tank just under its high alarm: the alarm chatters every few seconds, the detector stays at UNKNOWN, and triage
  labels it *Nuisance: chattering* (`tests/test_alarm_management.py`).

## What the control room does next: the incident playbook

[`docs/Brunei OT Incident Playbook.md`](<docs/Brunei OT Incident Playbook.md>) is a one-page plan for a Brunei control room: when to escalate, whether to isolate or keep running, the order to restore systems in, and who to report to (BruCERT, the Commissioner of Cybersecurity, SHENA, the Petroleum Authority). Each detector answer leads to a row in it:

| Detector says | Playbook |
|---|---|
| FAULT, with a clear cause | Maintenance as normal (section 1) |
| FAULT soon after a new device, a foreign write or an office IT incident | Treat as ATTACK until ruled out (section 1); the detector already does this |
| ATTACK | Safe state and call the incident team (section 1); isolate or shut down by the table in section 2; report to BruCERT and, for critical infrastructure, the Commissioner (section 4) |
| IT (office IT hit, no effect detected in the plant signals) | Cut the IT-OT link; the site decides whether to keep running (sections 1 and 2) |
| PHYSICAL | Site security; SHENA and the Petroleum Authority for safety or spill incidents; a bypassed safety trip under Directive No. 01/2021 (section 4) |
| UNKNOWN | Field-check the real level within 15 minutes, then escalate (section 1) |
| HUMAN | Check with the maintenance crew and restore the isolation; not a cyber report (section 1) |

The playbook is a snapshot of a shared document; it is a student proposal, not legal advice.

The risks behind it are in [`docs/Risk register, RACI and PICERL.md`](<docs/Risk register, RACI and PICERL.md>): 24 risks for the tank, seen from the operator, maintenance, cyber team, HSE, security and management, each with its likelihood, severity, owner, the controls that exist today (tagged code, playbook or site), what is still a next step, and why the residual risk remains. The playbook's section 7 carries the same register in short form.

## Known limits

Evidence log:
- **A hash chain shows tampering; it does not prevent it.** Someone with full control of the console laptop could rewrite the whole file and recompute every fingerprint, and `--verify-log` alone would pass it (tested in `tests/test_evidence.py`). The defence is a fingerprint kept somewhere else: the printed incident report, the shift log, or a second computer, checked with `--expect`. Writing the log to a separate, write-once log server is the production answer.
- **It records what the console saw.** If a sensor message never arrived, or was forged before it reached the console, the log faithfully records the missing or forged value. It proves the record was not changed afterwards, not that the plant data was true.

Physical side, found by the deeper tests:
- **Theft under cover of a work order.** If the thief is on site legitimately (a work order is open), the theft is reported as a FAULT "slow leak", not as theft. Insider risk needs personnel security, not only sensors.
- **During maintenance, a pump or valve that misbehaves is blamed on the crew first.** With a work order open and a quiet network, a pump relay or valve that really fails, or an insider in the crew acting by hand, is shown as HUMAN, not FAULT or ATTACK. The advice covers both: check with the crew; if nobody touched it, it is the equipment (switch it off at its breaker).
- **Alarm triage reads only the alarm text and timing.** It cannot see an alarm's priority, its setpoint or how a site has configured it; a real pilot would read those from the DCS's alarm configuration.
- **Theft with no access record.** Someone who climbs the fence leaves no gate or badge event, so a theft tap outside the bund looks like a slow leak outside the bund. It is still flagged within minutes and sends someone to walk the line, but as a FAULT. Perimeter sensors (fence vibration, CCTV analytics) would close this.
- **Very slow events.** Losses under about 0.01% of the tank per second (0.005% for water ingress) are not caught within an hour; daily inventory reconciliation and inspections (API 653) remain the backstop.
- **Rain plus theft.** Heavy rain raises the bund like a leak does; the detector only treats a rising bund as a leak when the gas detector also smells product, but a theft during a heavy shower has not been tested.
- **Slower stuck-sensor call on the realistic plant.** To stop false alarms, a flat reading is now challenged with a probe before it is called stuck. This costs about 10 seconds (26 s on average instead of 15) and two of the 120 stuck-sensor runs.
- **Simulator only.** All physical results come from scenarios written for this project; none has been checked against a real leak or theft.

Admin console:
- **No connection to a real plant.** It runs the simulator (optionally behind real Modbus TCP on the laptop, `--modbus`), plays back a CSV, watches the tabletop rig live (`--rig`: runlinc sends one reading a second over Wi-Fi; see `docs/runlinc rig sender.md`), or reads a DCS over OPC UA (`--opcua`). The OPC UA reader has only been tested against our own simulated DCS; it has never been connected to a real DCS or other industrial equipment.
- **Who changed a setpoint comes from the DCS's own log.** A setpoint raised to 98 % is obeyed by the controller, so the physics stays consistent; it is caught because our simulated DCS publishes `DCS.SEC.UNAUTH_WRITES` (writes accepted from someone who is not an authorised engineer or workstation), read as a foreign write: ATTACK, "Command injection". A real DCS that does not publish such a counter needs a passive network tap or its audit log for this; without either, the overfill is only an UNKNOWN warning when the high-level alarm trips.
- **Floods are judged from the DCS's request count.** The reader takes its own requests off, so normal reading is normal traffic. A busy DCS with other legitimate clients (an HMI, a historian) would add to that count; a real site would subtract those too, or use a network tap. Secure mode stops a flood from outsiders who cannot log in, but not a flood of connection attempts.
- **The rig as bought cannot show every check.** It has no outflow meter and no pump feedback, so the mass balance cannot run. Measured through the rig link (10 Dec 2026, one seed): a leak, a drifting sensor, a spoofed level and a smart replay get no answer; a pump failure and a forced pump are named "sensor stuck"; the float-switch check stays silent too, because it needs the mass balance. With a pump current sensor and a drain flow meter added, all 12 main scenarios are caught within 9 s. The overfill must be stopped by the float switch wired into the pump's power, not by software. Since 12 Dec 2026 the console says so on screen: with those inputs missing it shows **UNKNOWN, "Monitoring incomplete"** (naming them) whenever nothing stronger is found, so a quiet screen is never mistaken for a healthy tank. Re-measured through the rig link the same day (simulated readings, one seed): a healthy tank, a leak, a drifting sensor, a spoofed level and a smart replay all show "Monitoring incomplete" (honest, but still not caught); a pump failure and a forced pump are still named "sensor stuck". The rig has no power monitor, so a reading arriving is taken to mean the board is powered (`power_ok`), which keeps the link-failure and forced-pump checks working; a rig that sends `power_ok` overrides it.
- **The OPC UA reader does not track missing inputs yet.** It reads the DCS's own counters but cannot see the wider network (no never-seen-before devices), so with input tracking on it would always report incomplete monitoring. It is off for OPC UA (`RowBuilder(track_inputs=False)`); a network tap feeding `new_devices` would let it be switched on.
- **One shared password, plain HTTP.** Fine for a lab or a demo, not for a real control network, which would need named accounts, HTTPS and the site's own access control.
- **Long runs.** The detector keeps every reading it has seen. Every 6 hours, while nothing is wrong, the console swaps in a fresh detector that has re-read the last hour; the page pauses for a few seconds while it does.

Cyber side:

An insider who fakes a slow, smooth drift from a device that is already trusted leaves no network trace, and physics alone cannot tell that from real sensor drift.

A pump that will not stop (it was running on command and kept running when switched OFF) is called a FAULT, "Pump will not stop", when the network is quiet, because that is how a pump relay with welded contacts behaves (`--fault relay`, 30 of 30 seeds). The cost: an attacker on an already-trusted device who forces the pump while it is already running looks the same and is also called a FAULT. Its advice, switch the pump off at its breaker by hand before anything else, is the safe move either way. A pump that starts while commanded OFF, or any foreign write, new device, decoy contact or open IT incident, still makes it an ATTACK. If the network record is missing, nobody can say whether the network was quiet, so the answer is UNKNOWN, "Pump will not stop, cause unclear", with the same breaker advice. The headline results above are unchanged by this rule.

An attacker who forges every networked signal consistently can only be caught by hard-wired witnesses (see the stress test). If they can also reach backup sensor B, nothing in this project catches them. The headline accuracy above is measured against attackers who do not adapt to the detector.

## Team

| Name | Role |
|---|---|
| Zahin | Project manager |
| Azhan Azman | Missing-input checks ("Monitoring incomplete"), the "what this answer rests on" assessment and the honest verdict wording, the two-tank rig planning model, the ESP32 sensor bench (`hardware/`) and the console evidence design sample (`models/proposals/`) |
| Ahmed Wasif | Slides |

## Credits

Photographs on the website are shown in greyscale, which is a change to the originals. Full credits and licences are in `web/img/credits.json` and the website footer:

- "Ellwood oil storage tanks" by Dreamyshade, CC BY-SA 4.0, via Wikimedia Commons
- "Snowfall at night over Brofjorden and Preemraff oil refinery" by W.carter, CC0, via Wikimedia Commons
- "Close-up view of a red valve on a metallic pipe system with a pressure gauge in an industrial setting" by Shixart1985, CC BY 2.0, via Wikimedia Commons
- "Oil storage tanks, Slick, Oklahoma" by Russell Lee (Library of Congress), CC0, via rawpixel
- "Brunei LNG (02062022)" by DeltaSquad833, CC BY-SA 4.0, via Wikimedia Commons

HAI dataset: NSR/ETRI, [github.com/icsdataset/hai](https://github.com/icsdataset/hai), CC BY-SA 4.0, included unmodified in `data/hai/`.

The Brunei reporting details (BruCERT contacts, Cybersecurity Order 2023) were checked on official sites in November 2026. This is a student project, not legal advice.

## Licence

The code is under the MIT licence (see `LICENSE`). The photographs keep their own licences, listed above, and the HAI dataset in `data/hai/` keeps its own licence (CC BY-SA 4.0).
