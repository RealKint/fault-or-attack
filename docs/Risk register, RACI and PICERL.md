# Fault or Attack: Risk Register, RACI and PICERL

Draft of 16 December 2026, for the T101 tank (level sensor A, backup sensor B, pump P101, high-high float switch LSHH101).
It builds on the Brunei OT Incident Playbook (10 December snapshot) and the README results. Section numbers below
("s1", "s2"...) are playbook sections.

## 1. Risk register

Likelihood, severity and residual risk are the team's own judgement (Low / Medium / High), not measured frequencies.
They answer three different questions. **Likelihood:** how likely is it to happen? **Severity:** how bad is the worst
credible outcome? **Residual risk:** what is left after the controls that exist today, judged by what those controls
actually cover, not by the fact that a control exists. Low likelihood with High severity is not a contradiction.
Severity is the worst credible outcome if nothing stops it: **High** = fire, injury, overfill or a spill beyond the bund;
**Medium** = product loss, downtime, a regulatory penalty or a wrong decision in an incident; **Low** = delay or extra work only.
Where a number appears, it comes from our test results in the README. Controls use the Prevent / Detect / Limit split
and the (code) / (playbook) / (site) tags explained in section 1b.

| # | Risk | Cause | Consequence | Likelihood | Severity | Controls (what exists today) | Owner | Residual risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | **Tank overfill** | Pump forced on or setpoint raised by an attacker (MITRE T0855, T0831); controller or valve failure | Loss of containment, vapour cloud, fire (Buncefield 2005 began as an overfill) | Low | High | **Prevent:** hard-wired float switch on pump power, independent of software and never switched off (site; rule in playbook s2). **Detect:** a forced pump or foreign write = ATTACK; High-priority overfill alarm (code). **Limit:** none | Shift supervisor | **Low**, provided the independent hard-wired trip is in service, regularly proof-tested and maintained: the switch, its wiring and the pump contactor it opens can each fail (R10, R11). On the rig the trip must be the float switch, not software |
| R2 | **Stuck level gauge** | Sensor freezes or fails | Operator and controller are blind; tank can overfill or run dry | Medium | High | **Prevent:** none. **Detect:** flat-sensor probe, where the supply valve dips the level and a live sensor follows; Medium-priority sensor alarm (code). **Limit:** backup sensor B gives a second reading (site sensor, used by code) | Maintenance (I&E) | **Low–Medium.** Not Low, because the call takes about 26 s on the realistic plant and 2 of 120 stuck-sensor runs were missed. Not higher, because while the call is made backup sensor B still reads the level and the hard-wired trip (R1) still stops an overfill |
| R3 | **Slow leak** (corrosion, theft) | Pipe wall thinning, loose fitting, theft tap | Product lost to the bund or ground; environmental report to the regulator (s4) | Medium | High | **Prevent:** none. **Detect:** five-minute slow-balance check, API RP 1130 style (code); corrosion probe, bund level and gas detector (site instruments, read by code). **Limit:** bund holds the spill (site) | Maintenance (I&E) | **Medium.** Nothing below 0.01% of the tank per second is caught; theft under an open work order is shown as a leak; simulator results only |
| R4 | **Forged readings** (spoofing, replay, false data injection) | Attacker on the control network (T0856, T0832) | Operators act on false data; overfill hidden behind a normal-looking level | Medium | High | **Prevent:** none. **Detect:** physics checks: water balance, repeated values, level falling while pumping (code); hard-wired witness, sensor B + float switch, catches a fully consistent forgery before overflow (code, needs both on site). **Limit:** hard-wired trip (R1) | CIRT lead | **Medium–High,** because a coordinated compromise of several sensor channels can keep forged readings undetected: an attacker who also reaches sensor B is not caught; a slow insider drift looks like real drift; real HAI data: 7 of 8 tank attacks caught, 4 false alarms in 42 h. Sensor B is only a witness while it fails independently of sensor A (see the note below) |
| R5 | **Silenced alarms** | Alarms shelved by someone who is not an authorised engineer (T0878) | Overfill or leak goes unseen; a safety function is lost (s2: shut down that unit) | Low | High | **Prevent:** none. **Detect:** a shelve by anyone else = ATTACK "Alarm suppression" at once; the hidden alarm shows as SUPPRESSED (code). **Limit:** engineer shelves need a work order and expire after 10 minutes (code, in our simulated DCS) | Shift supervisor | **Low in the simulator only.** On a real site: **Medium** until the DCS publishes who shelved each alarm and shelving is limited to authorised engineer accounts (site), because the detection depends on that information |
| R6 | **Detector failure or wrong answer** | Detector crashes, loses an input, raises a false alarm, or operators trust it blindly | Missed attack; or an unneeded shutdown; or a real fault treated as an attack | Medium | Medium | **Prevent:** read-only decision support that never trips the plant (code). **Detect:** missing inputs shown as UNKNOWN "Monitoring incomplete" (code); "heartbeat stops" escalation rule and field check before acting on UNKNOWN (playbook s1). **Limit:** independent safety trip (R1); tamper-evident evidence log (code) | CIRT lead | **Medium.** The console does not yet raise its own alarm when the detector stops: the playbook rule relies on someone noticing. **Next step:** a heartbeat watchdog (code) |

**Biggest open risks:** R4 (an attacker who controls every signal) and R6 (no automatic watchdog). Both are already
named in the README Known limits; this register makes them visible as owned risks with a next step.

**Note on R4, R11 and R24: two sensors agreeing is not proof.** Our hard-wired checks compare sensor A, sensor B and the
float switch. That only helps when they fail separately. Three cases are different:

- **Independent failure:** one sensor drifts or sticks on its own. The others disagree with it, and the detector can
  see that. This is what our checks are built for.
- **Common-mode failure (R24):** both sensors go wrong the same way because they share something: the same calibration
  procedure or reference, power supply, cable route, junction box or network path. They agree with each other and
  are both wrong.
- **Deliberate compromise of several channels:** an attacker reaches sensor A *and* sensor B (R4), so every witness
  tells the same false story.

Software cannot fix the last two. They are limits we document, not problems we try to solve with more code. The
answer is physical: separate power, cable routes and calibration for the backup sensor, keeping it off the control
network, and proof testing (site).

### 1b. More risks, seen from each role (proposed 16 December 2026, for team review)

R1–R6 mostly look at the tank and the detector. These rows look at the same tank through the eyes of the people in
the RACI table below: what worries the operator, the maintenance crew, the cyber team, the HSE side and the site
manager. Same rules as above: ratings are the team's judgement; any number is from our own tests.

Controls are split three ways, because spotting a problem is not the same as stopping it:
**Prevent** (stops it happening), **Detect** (tells someone it has happened or is developing) and **Limit** (reduces
the harm once it has). Every control is tagged with where it exists today:

- **(code)**: built into Fault or Attack and covered by its tests or results.
- **(playbook sN)**: written in our Brunei OT Incident Playbook, section N. A procedure, not software.
- **(site)**: has to come from the site's own procedures or equipment; our project assumes it but does not provide it.

"None" means no control of that kind exists in our project. Improvements that are not built yet are never listed as
controls: they appear as **Next step** in the last column.

**Basis for likelihood.** We have no site records, so Low / Medium / High is judgement, not a measured frequency.
Low does not mean low priority: R10 and R11 are Low likelihood but High severity. Buncefield (2005) shows why they
belong in the register: the tank gauge stuck, and the independent high-level switch had been left unable to work after
testing. That shows safety barriers can be lost through maintenance and testing errors; it does not tell us how likely
that is here. A real pilot should replace our ratings with the site's own bypass log and proof-test records.

| # | Perspective | Risk | Cause | Consequence | Likelihood | Severity | Controls (what exists today) | Owner | Residual risk (and why the controls fall short) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R7 | Operator | **Alarm flood:** too many alarms arrive at once and overwhelm the operator | Plant upset, or an attacker triggering many alarms at once | The one alarm that matters, such as high level, is missed in the noise | Medium | High | **Prevent:** alarm rationalisation (site). **Detect:** alarm rate shown against the ISA-18.2 / EEMUA 191 target (1 per 10 min), flagged as a flood above 10; nuisance alarms labelled *chattering* or *fleeting* (code). **Limit:** High / Medium / Low priorities so the overfill alarm stands out (code) | Shift supervisor | **Medium.** Triage reads only alarm text and timing, not the site's alarm configuration, so it can label bad alarms but cannot fix them |
| R8 | Operator | **Lost handover:** an incident is passed between shifts without its full story, so the next shift decides on half the facts | Incident still open at shift change; handover is verbal | Next shift repeats checks, misses a warning sign, or closes the incident too early | Medium | Medium | **Prevent:** incidents stay open until resolved with an outcome; closing an ATTACK as anything else needs a written reason (code). **Detect:** audit log shows who acknowledged what and when (code). **Limit:** incident CSV and notes for the shift report (code) | Shift supervisor | **Low–Medium.** The console keeps the record, but nothing forces the next shift to read it. **Next step:** the site's handover procedure points to the open incident list |
| R9 | Maintenance | **Human error during work:** the crew operates equipment by hand and causes an unplanned change | Pump or valve operated manually during maintenance (10 Dec industry review: human error causes many trips) | Unplanned level change, trip, or a spill | Medium | Medium | **Prevent:** work orders and permit to work (site). **Detect:** HUMAN verdict "Manual action during maintenance" when a work order is open and the network is quiet (code). **Limit:** advice to check with the crew, then switch off at the breaker (code); hard-wired trip (R1) | Maintenance (I&E) | **Medium.** A real equipment failure, or an insider in the crew, during the work is also shown as HUMAN, because the detector cannot see who touched what; the breaker advice is safe for all three |
| R10 | Maintenance | **Trip left in bypass:** the overfill trip is bypassed and not put back, so the tank has no automatic overfill protection | Trip bypassed for testing or maintenance and not restored | The last line of defence (R1) is gone without anyone knowing | Low | High | **Prevent:** none. **Detect:** a bypass with no work order = PHYSICAL "Safety bypass without a work order" (code). **Limit:** a bypassed or failed trip is reported to the Petroleum Authority (playbook s4, Directive 01/2021) | Maintenance (I&E) | **Medium.** Our project only detects; nothing stops the switch being moved, and a bypass under a work order that is never closed is not flagged. **Next step:** signed bypass authorisation (site) and a time limit on bypasses (code) |
| R11 | Maintenance | **Float switch fails on demand:** the overfill switch does not trip when the tank is actually full | Switch sticks or its wiring breaks; nobody notices until it is needed | R1 assumes a trip that does not work: overfill | Low | High | **Prevent:** none. **Detect:** none. The detector *uses* the float switch as a trusted witness against forged readings, but never checks the switch itself. **Limit:** High-priority high-level alarm from the level sensors still warns the operator (code) | Maintenance (I&E) | **Medium.** A switch that never changes state gives a monitor nothing to compare, so only a physical proof test shows it works. **Next step:** written proof-test schedule (site); a "float switch discrepancy" alarm (code, see below) |
| R12 | Cyber team | **IT-to-plant spread:** an office IT attack reaches the control network | Ransomware or phishing in office IT crosses the IT–OT link | Plant computers locked; operators lose their screens | Medium | Medium | **Prevent:** firewall or data diode between IT and OT (site). **Detect:** IT verdict (code). **Limit:** cut the IT–OT link within 1 minute and treat any later FAULT as ATTACK (playbook s1, s2); the hard-wired trip does not depend on any computer (R1) | CIRT lead | **Medium.** The office IT scenarios answered as expected in 120/120 runs, but those runs score the response policy, not proof of the cause; the link cut is a manual step someone must take |
| R13 | Cyber team | **Stolen or guessed password:** an attacker logs in to the DCS as a real user | Weak, shared, reused or phished password | Attacker writes setpoints that look authorised, up to an overfill | Medium | High | **Prevent:** OPC UA secure mode: encrypted, no anonymous access, console account read-only (code). **Detect:** 5 refused logins in 60 s = ATTACK "Password guessing"; writes from non-engineer accounts = "Command injection" (code). **Limit:** reset OT passwords during recovery (playbook s3) | CIRT lead | **Medium.** A stolen *engineer* password produces writes that look authorised, so the detector falls back to physics checks; the console itself uses one shared password over plain HTTP |
| R14 | Cyber team | **Infected device or vendor link:** malware or an attacker enters through a laptop, USB drive or remote connection | Contractor or vendor connects to the control network | Malware or an attacker inside the plant network | Medium | High | **Prevent:** callback on a known number before opening remote access (playbook s1). **Detect:** new-device and decoy-PLC alarms (code). **Limit:** find and close the entry point before restoring (playbook s3 step 2) | CIRT lead | **Medium–High.** No USB or remote-session monitoring is built, and a device that is already trusted is not "new", so the detector may not see it arrive. **Next step:** vendor access procedure and USB control (site) |
| R15 | Cyber team | **Wrong "normal":** the detector is trained on bad data and accepts abnormal behaviour as normal | On a real site, thresholds learned from data that already holds a slow drift or attack | The detector stays quiet during the attack | Low | Medium | **Prevent:** thresholds learned only from healthy runs; today these are simulator runs (code). **Detect:** none. **Limit:** re-check the learned baseline after an incident (playbook s3 step 7) | CIRT lead | **Medium** for a real pilot. Recorded site data can be checked but never proved healthy. **Next step:** review site data with the plant engineers before learning from it |
| R16 | Cyber team | **Evidence tampering:** someone alters the incident log after the event | Someone with full control of the console laptop rewrites the log and recomputes every fingerprint | Investigation and regulator reports rest on altered evidence | Low | Medium | **Prevent:** none. **Detect:** SHA-256 hash chain, checked with `--verify-log --expect` against a fingerprint kept elsewhere (code). **Limit:** latest fingerprint printed on the signed incident report (code) | CIRT lead | **Low–Medium.** The chain shows tampering but does not stop it, and only works if someone kept the fingerprint. **Next step:** a write-once log server |
| R17 | HSE | **Ignition from added electronics:** a device fitted near the tank sparks in flammable vapour | ESP32, relays or sensors fitted where vapour can collect | Fire or explosion | Low | High | **Prevent:** the rig is a lab model only; on a site use IECEx-certified instruments or read the plant's existing ones (playbook s5). **Detect / Limit:** hazardous-area controls (site) | Site manager | **Low**, only if the rule is followed; software cannot tell a certified device from an uncertified one, and Brunei's own hazardous-area rule was not found |
| R18 | HSE / environment | **Rain confuses the leak check:** heavy rain hides a real leak or looks like one | Monsoon rain fills the bund like a leak would | False alarm, or a real leak or theft missed during a storm | Medium | Medium | **Prevent:** none. **Detect:** a rising bund counts as a leak only when the gas detector also smells product; the slow-balance check (R3) still compares level with flows; 0 false alarms in healthy runs with rain (code). **Limit:** bund contains the spill (site) | Maintenance (I&E) | **Medium.** Theft during a heavy shower has not been tested, and all rain results are from the simulator |
| R19 | Security | **Trusted insider:** an authorised person steals product or fakes a slow sensor drift, so losses are hidden and operators make decisions on false readings | Insider works under a genuine work order, or sends readings from a device that is already trusted | Product lost without investigation; wrong operating decisions; a deliberate act recorded as a leak or sensor ageing | Low | Medium | **Prevent:** work orders and site access control (site). **Detect:** gate and badge events, door and tamper switches feed the detector; losses are still flagged as a leak or drift, so someone is sent to look (code). **Limit:** none | Site manager | **Medium–High.** An insider's actions look like normal work: theft under a work order shows as a leak, and a slow drift from a trusted device looks like real drift. **Next step:** personnel security and two-person rules (site) |
| R20 | Management / compliance | **Inconsistent or late reports:** regulators receive different stories, or a deadline is missed | Several bodies (BruCERT, Commissioner, SHENA, Petroleum Authority) each reported to separately | Penalty under Cybersecurity Act s16 (up to B$100,000 and/or 2 years); loss of trust | Medium | Medium | **Prevent:** "report once": one incident record sent to every body; site manager Accountable (playbook s4, s6). **Detect:** none. **Limit:** printable incident report with evidence and sign-off lines (code) | Site manager | **Medium.** The s16 reporting deadline is not yet published, so the procedure cannot name a time limit |
| R21 | Management / compliance | **Personal data exposed:** logs collect operator names and site movements that then leak or are kept too long | Audit log stores operator names; detector uses door, badge and CCTV events | Breach of the Personal Data Protection Order 2025 | Medium | Medium | **Prevent:** treat logs as personal data under the site's policy (playbook s5). **Detect / Limit:** none | Site manager | **Low–Medium.** The names cannot be removed, because the evidence log must show who did what; they can only be protected. **Next step:** an access and retention rule for the logs (site) |
| R22 | Maintenance | **Sensor calibration drift:** a level sensor slowly reads wrong by accident, so the level shown is not the real level | Ageing, temperature or a missed calibration; no one tampered with it | A rising level is under-read: delayed overfill or leak detection | Medium | High | **Prevent:** scheduled calibration (site). **Detect:** sensor A compared with backup sensor B, and the mass balance; the verdict is "Leak or sensor drift", so a field check decides which (code). **Limit:** High-priority high-level alarm (code); hard-wired trip (R1) | Maintenance (I&E) | **Medium.** Simulator results only: caught 120/120 on the simple plant (about 6 s) but 104/120 on the realistic plant, so 16 runs were missed, and the call took about 24 s. The physical rig cannot catch drift at all today: without an outflow meter it shows UNKNOWN "Monitoring incomplete". **Next step:** calibration schedule (site); drain flow meter and pump current sensor on the rig |
| R23 | Maintenance / cyber team | **Lost sensor readings:** readings stop reaching the console, from a broken link or a flood of network traffic | Cut cable, dead transmitter, or a denial-of-service flood | Operators lose sight of the level; an overfill or leak could go unseen | Medium | High | **Prevent:** protected cabling and network separation (site); OPC UA secure mode refuses outsiders who cannot log in (code). **Detect:** the detector names the *condition* and *infers* a cause (code): sensor silent while traffic is normal = FAULT "Sensor link failure" (consistent with a cut cable or dead transmitter, not proof of one); messages lost while traffic is over 3x normal and power is healthy = ATTACK "Denial of service" (a design threshold, not proof of intent); everything dark together = FAULT "Power loss". **Limit:** missing inputs shown as UNKNOWN "Monitoring incomplete" (code); hard-wired trip (R1) | CIRT lead | **Medium.** Denial of service was caught 120/120 on both plants, but there is no published test result for link failure. Floods are judged from the DCS request count, which other legitimate clients also raise (README Known limits). **Next step:** add link failure to the published evaluation (code); redundant network path (site) |
| R24 | Maintenance | **Common-mode sensor failure:** sensors A and B go wrong the same way from a shared cause, so they agree and are both wrong | Shared calibration reference, power supply, cable route, junction box or network path | The detector trusts two agreeing readings; an overfill is hidden | Low | High | **Prevent:** none in place; separate power, cable routes and calibration for sensor B are a next step, not existing controls. **Detect:** none: our checks compare the sensors, and a shared fault makes them agree. **Limit:** float switch, which measures the level a different way, only if its power and wiring are independent and it is proof-tested (site; R11) | Maintenance (I&E) | **Medium–High.** It stays High if the float switch shares power or wiring with the sensors; it falls to Medium only once that independence is checked on site. Different from R4: R4 is deliberate, R24 is accidental. **Next step:** separate power, cable routes and calibration for sensor B; check the float switch's independence (site) |

**Why there is no separate power-failure row.** Power is already covered, but process safety and monitoring are kept
apart. Plant power loss: FAULT "Power loss", caught 120/120 on both plants at once (code), with a High-priority "No
power" alarm. The pump stopping is the safe direction for overfill only; it does not make every effect of a site power
cut safe. Losing the readings is a monitoring problem, covered by R23. The detector losing its own power is R6, and
the playbook's heartbeat rule only works if whoever watches the heartbeat is on a separate supply.

**Improvement priorities.** The highest priorities are R14 (infected laptops and vendor connections) and R19 (trusted
insiders). Both need stronger access management, security procedures and staff awareness, because the detector can
only partly see them. R10 (trip left in bypass) and R11 (float switch failure) should also get attention: both have
High severity, and both can be addressed through practical procedural and maintenance measures (bypass authorisation
with a time limit, and a written proof-test schedule), although proof testing takes maintenance time and may need a
short planned outage. R11 also has a code improvement: a **float switch discrepancy** alarm that raises when sensors A and B, both
passing their own validity checks, stay above the switch's trip point for a set time while the switch still reads
off. It shows a disagreement, not a proven switch failure: the two sensors could share a calibration error, or the
switch wiring could be at fault. It improves diagnostic coverage; it is not a safety function and not part of the overfill protection. The
hard-wired trip and physical proof testing stay separate safety barriers. Design rules for when it is built:

- **Settings, not hard-coded numbers.** The trip point and the validation period are settings in `config.py`,
  with their values and the reason for them documented in the README.
- **Invalid inputs are never read as healthy.** If sensor A, sensor B or both are invalid (missing, out of range, or
  already judged stuck or drifting), or the float switch signal is unavailable, the check does not run, and the
  console shows UNKNOWN "Monitoring incomplete" naming the input, the same way it already treats missing inputs.
  A quiet screen must never mean "switch OK" when the check could not run.
- **Wording.** It says "float switch disagrees with both level sensors: proof-test the switch", never "float
  switch failed".

## 2. RACI: who does what in an incident

**R** = Responsible (does the work) · **A** = Accountable (owns the outcome; one per row) · **C** = Consulted
(asked before) · **I** = Informed (told after).

| Activity (playbook section) | Operator | Shift supervisor | Maintenance (I&E) | CIRT lead | Site manager |
| --- | --- | --- | --- | --- | --- |
| Read the detector verdict and put the process in a safe state (s1) | R | A | I | I | – |
| Field-check the real level with an independent gauge on UNKNOWN (s1) | R | A | C | I | – |
| Order a stop or controlled shutdown (s2) | R | **A** | C | I | I |
| Decide to isolate or reconnect the control network (s2) | I | C | C | **A/R** | I |
| Preserve evidence: logs, historian, evidence-log fingerprint (s2) | R | C | – | **A** | – |
| Repair a confirmed FAULT (s1, last line) | I | A | R | – | – |
| Approve alarm shelving and work orders (R5) | I | **A** | R | I | – |
| Restore systems in order and sign off each step (s3) | I | C | R | **A** | I |
| Report to BruCERT and the Commissioner (s4) | – | I | – | R | **A** |
| Report safety, spill or asset-integrity events to SHENA / Petroleum Authority (s4) | – | R | C | C | **A** |
| Lessons learned within two weeks; update the playbook (s3 step 9) | C | C | C | R | **A** |

Two rules come straight from the playbook: the **shift supervisor can stop the plant without waiting for anyone**, and
the **CIRT lead decides when to isolate or reconnect**. The site manager is added as Accountable for legal reports,
because the duty to report under the Cybersecurity Act (s16) falls on the owner of the critical infrastructure.

## 3. PICERL: where each step already is in the playbook

PICERL is the six-phase incident response cycle used by SANS: Preparation, Identification, Containment, Eradication,
Recovery, Lessons learned. Most of it is already written; this table just labels it.

| Phase | Playbook section | Already covered |
| --- | --- | --- |
| **Preparation** | s5 (site rules); s3 "Practise once a year"; s2 security emergency plan | Hazardous-area, data protection, Computer Misuse Act and management-of-change rules; yearly exercise |
| **Identification** | s1 escalation criteria | Detector verdicts, UNKNOWN field check, no-work-order changes, heartbeat, callback rule |
| **Containment** | s2 isolate or keep running | Four-way decision table; who has authority; keep evidence before switching off |
| **Eradication** | s3 steps 2–6 | Find and close the entry point, reset OT passwords, rebuild PCs from clean images, check controller programs against signed backups |
| **Recovery** | s3 steps 1, 7–8 | Hold the safe state, re-check the detector's baseline, reconnect office IT last |
| **Lessons learned** | s3 step 9; s4 report once | Review within two weeks, update the plan, one incident record for every regulator |

**Gap PICERL showed, now closed:** Eradication rebuilt what the attacker touched but never said *find how they got
in and close it* before reconnecting. Section 3 step 2 of the playbook now says so.

The playbook now opens with a PICERL structure line, and carries the RACI table and risk register above as its
sections 6 and 7.
