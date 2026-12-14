# Fault or Attack

An offline console for investigating pump and tank alarms. It lines up commands, sensor readings and network events so a reviewer can see what changed first, weigh equipment faults against possible interference and choose the next check.

Built for Hibiscus LEAP 2026 (Downstream Oil & Gas Safety, ICT Cybersecurity), Brunei.

**Open the console on Windows** with [Open offline review.cmd](Open%20offline%20review.cmd) and Python 3.10 or newer. It starts a local server, opens three simulated pump recordings in the browser and keeps the session in memory. To follow one alarm, choose **Open CSV → Try a sample → Check recording → Open review**. See the [review guide](docs/Software%20prototype%20improvements.md) for saving a case and interpreting the results.

The ESP32 bench reads the ultrasonic sensor, water probe and magnetic contact. See the [bench wiring and test notes](hardware/README.md).

**Try the website:** [realkint.github.io/fault-or-attack](https://realkint.github.io/fault-or-attack/)

![The detector deciding live](demo.gif)

## The idea

Faults obey physics. Attacks have to fake it.

That is a guide for the checks, not proof of intent. Equipment failures can be abrupt, and a capable attacker can make forged readings agree with physics. The verdict is an investigation lead; its reasons and independent evidence matter.

A leak loses water at a steady rate, an ageing sensor drifts slowly, a dead pump stops. An attacker who wants to cause damage without being seen has to forge readings, and forged readings leave marks: numbers that repeat exactly, a level that falls while the pump is running, a pump that starts by itself, or commands from a computer that is not the controller.

The detector checks available signals against the tank model. **FAULT** and **ATTACK** suggest lines of investigation. **UNKNOWN** leaves the cause open. Check the evidence and the site's incident procedures before acting.

## Results

The table and dashboard below describe earlier prototype runs. See the [December review results](docs/Software%20prototype%20improvements.md) for the revised response checks and [HAI report](reports/hai-review.html) for the duration of testbed alarms.

| Test | Result |
|---|---|
| Simple plant, 1,440 runs | 99.9% right |
| Realistic plant (PI valve) | 93.0% right |
| Normal running, 120 healthy hours per plant with rain, gas-detector tests, planned visits and the daily temperature swing | 0 false alarms on either plant |
| Office IT incident policy (120 runs): no detected plant effect, possible spread, fault during the incident | Expected escalation response in 120/120 runs; this is not proof of the underlying cause |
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
- **The answer now.** A banner that reads NORMAL, or FAULT, ATTACK, PHYSICAL, IT or UNKNOWN with the evidence, what to do, the playbook section and the MITRE ATT&CK for ICS technique.
- **The plant.** The tank, a trend of sensors A and B with the pump or valve, and the readings the detector uses: process, control network (packets, new devices, foreign writes) and the hard-wired site signals.
- **Incidents.** The detector repeats its verdict every second; the console turns that into one incident per problem. An operator acknowledges it, adds notes and resolves it with an outcome (confirmed attack, confirmed fault, false alarm...). Closing an ATTACK as anything else needs a note saying how it was ruled out. An early warning (UNKNOWN) is closed into the firm answer that explains it.
- **An audit log.** Every change is written with the time and the operator's name to `admin_logs/` (one JSON line per event), and the incident list downloads as CSV for the shift report.
- **A lab panel** (simulated plant only) for drills: start any fault, attack, physical or office-IT scenario, permanent, transient or intermittent. A *hidden* drill keeps the scenario secret until the instructor ends it; then the console says what it was and whether the detector was right, and resets the plant. The instructor can also change the speed, pause, and show the real level the control room cannot see.

Each lab scenario was run as a drill on both plants (52 drills); the detector's answer was right in all 52.

**Recorded data instead of the simulator.** A CSV of readings plays back through the same screen:

```bash
python "FAULT OR ATTACK.py" --make-sample spoof.csv --attack spoof --ticks 300 --inject-at 120
python "FAULT OR ATTACK.py" --admin --replay-csv spoof.csv
python "FAULT OR ATTACK.py" --admin --replay-csv historian.csv --columns sensor=LIT101,pump_cmd=P101
```

Only a `sensor` column (sensor A, in %) is required. The others the detector can use are `tick, sensor_b, pump_cmd, pump_feedback, outflow, packets, unknown_writes, new_devices, probe, power_ok, valve_cmd, valve_pos, switch_high, switch_low, tamper, door, work_order, bypass, gas_alarm, bund, interface, wall, it_alert, seal_cmd, seal_open`. Missing inputs disable the checks that need them; essential missing inputs produce UNKNOWN: Monitoring incomplete. Missing network logs are not treated as evidence of a quiet network. Explicit ticks must advance by one second. Add `--realistic` for a valve-controlled plant. This is the input a Modbus or historian connection would feed (see `research_notes/Ideas for later/Test on real Modbus traffic.md`).

**Sharing it on a network.** It listens on this computer only. `--host 0.0.0.0 --password SECRET` lets other computers in the room open it; it refuses to do that without a password. The password travels unencrypted (plain HTTP), so use it only on a lab network you trust.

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

The real-data test is skipped if the HAI files are missing. Two tests that draw pictures are skipped without matplotlib.

## Project layout

```
FAULT OR ATTACK.py     starter: menu and command-line options
fault_or_attack/       the program: plant, detector, scenarios, evaluation, plots, web export
fault_or_attack/admin/ the control-room console: data sources, incidents, web server and page
tests/                 unit tests and saved expected outputs
web/                   the website
models/                3D plan of the tabletop rig (open in a browser; needs internet)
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

In May 2021 ransomware hit Colonial Pipeline's office IT. The pipeline's control system was not touched, but nobody could prove that, so the company shut the whole pipeline for about five days. This test asks the detector the same question. When the office security team reports an IT incident, the detector watches the plant for a minute. If every plant check passes, no new device joins the control network and nothing foreign writes to the controller, it answers **IT: keep running, cut the IT-OT link**. If a never-seen-before device then appears on the control network, it says the attack is spreading (ATTACK) at once. A fault during the incident (here, the pump stopping two minutes in) is treated as an attack until a technician rules it out, as the incident playbook says. Results: 120 of 120 runs right over both plants (`reports/office_it_incidents.txt`); the "plant fine" answer comes 60 s after the alert.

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

## What the control room does next: the incident playbook

[`docs/Brunei OT Incident Playbook.md`](<docs/Brunei OT Incident Playbook.md>) is a one-page plan for a Brunei control room: when to escalate, whether to isolate or keep running, the order to restore systems in, and who to report to (BruCERT, the Commissioner of Cybersecurity, SHENA, the Petroleum Authority). Each detector answer leads to a row in it:

| Detector says | Playbook |
|---|---|
| FAULT, with a clear cause | Maintenance as normal (section 1) |
| FAULT soon after a new device, a foreign write or an office IT incident | Treat as ATTACK until ruled out (section 1); the detector already does this |
| ATTACK | Safe state and call the incident team (section 1); isolate or shut down by the table in section 2; report to BruCERT and, for critical infrastructure, the Commissioner (section 4) |
| IT (office IT hit, plant fine) | Keep running and cut the IT-OT link (sections 1 and 2) |
| PHYSICAL | Site security; SHENA and the Petroleum Authority for safety or spill incidents; a bypassed safety trip under Directive No. 01/2021 (section 4) |
| UNKNOWN | Field-check the real level within 15 minutes, then escalate (section 1) |

The playbook is a snapshot of a shared document; it is a student proposal, not legal advice.

## Known limits

Software-only development now includes input-availability checks, a downloadable evidence report and a two-tank planning model whose verdicts come from the Python detector. See [Software work before the hardware arrives](<docs/Software prototype improvements.md>) for the assumptions, cases and explained commands. The existing 3D construction illustration still has scripted verdicts.

Physical side, found by the deeper tests:
- **Theft under cover of a work order.** If the thief is on site legitimately (a work order is open), the theft is reported as a FAULT "slow leak", not as theft. Insider risk needs personnel security, not only sensors.
- **Theft with no access record.** Someone who climbs the fence leaves no gate or badge event, so a theft tap outside the bund looks like a slow leak outside the bund. It is still flagged within minutes and sends someone to walk the line, but as a FAULT. Perimeter sensors (fence vibration, CCTV analytics) would close this.
- **Very slow events.** Losses under about 0.01% of the tank per second (0.005% for water ingress) are not caught within an hour; daily inventory reconciliation and inspections (API 653) remain the backstop.
- **Rain plus theft.** Heavy rain raises the bund like a leak does; the detector only treats a rising bund as a leak when the gas detector also smells product, but a theft during a heavy shower has not been tested.
- **Slower stuck-sensor call on the realistic plant.** To stop false alarms, a flat reading is now challenged with a probe before it is called stuck. This costs about 10 seconds (26 s on average instead of 15) and two of the 120 stuck-sensor runs.
- **Simulator only.** All physical results come from scenarios written for this project; none has been checked against a real leak or theft.

Admin console:
- **No live plant connection yet.** It runs the simulator or plays back a CSV. A Modbus or historian connection that writes the same columns is the next step; until then, recorded data is replayed, not watched as it happens.
- **One shared password, plain HTTP.** Fine for a lab or a demo, not for a real control network, which would need named accounts, HTTPS and the site's own access control.
- **Long runs.** The detector keeps every reading it has seen. Every 6 hours, while nothing is wrong, the console swaps in a fresh detector that has re-read the last hour; the page pauses for a few seconds while it does.

Cyber side:

An insider who fakes a slow, smooth drift from a device that is already trusted leaves no network trace, and physics alone cannot tell that from real sensor drift.

An attacker who forges every networked signal consistently can only be caught by hard-wired witnesses (see the stress test). If they can also reach backup sensor B, nothing in this project catches them. The headline accuracy above is measured against attackers who do not adapt to the detector.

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
