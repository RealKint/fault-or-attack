# Brunei OT Incident Playbook

Snapshot of 16 December 2026. The working copy is a Claude Doc; re-export this file after changing it there.

One page for a Brunei oil and gas control room: when a strange reading becomes a cyber incident, whether to isolate or keep running, how to restore safely, and who to tell. It is the next-step roadmap for Fault or Attack (Hibiscus LEAP 2026, Day 5).

**Structure.** This playbook follows the PICERL incident cycle (SANS). Preparation: sections 2 (security emergency plan), 3 (yearly exercise) and 5. Identification: section 1. Containment: section 2. Eradication: section 3, steps 2–6. Recovery: section 3, steps 1, 7 and 8. Lessons learned: section 3, step 9, and section 4. Who does each step is in section 6; the risks it answers are in section 7.

## 1. Escalation criteria

Any one of these starts a cyber investigation, not just a maintenance job. Dragos found 82% of organisations have no such rule, and 30% of its incidents began as plant problems nobody could explain.

| Trigger | Who acts | Within |
| --- | --- | --- |
| Detector says **ATTACK** (any confidence) | Operator puts the process in a safe state; calls the incident team (CIRT) | Immediately |
| Detector says **UNKNOWN**, or a fault nobody can explain | Field-check the real level with an independent gauge; escalate to CIRT if still unexplained | 15 minutes |
| A FAULT verdict soon after a new device, foreign write, or office IT incident | Treat as ATTACK until ruled out | Immediately |
| Detector says **IT** (office IT hit, plant checks all normal) | Keep running; cut the IT–OT link and keep watching (see section 2). Any later FAULT counts as ATTACK | Within 1 minute of the IT alert |
| Alarm silenced, setpoint or controller program changed without a work order | CIRT | Immediately |
| Detector heartbeat stops | Operator runs on independent gauges; CIRT checks the detector | Immediately |
| Urgent call or email asking to change a setting, open remote access or move money | Confirm by callback on a known number before acting | Before acting |

A FAULT verdict with a clear cause goes to maintenance as normal.

## 2. Isolate or keep running

Safety first: the overfill trip and safety system act on their own and are never switched off to keep production going. Then decide with this table. Colonial Pipeline stopped in about 15 minutes but took about 5 days to restart, so stop only what the evidence requires.

| Situation | Decision |
| --- | --- |
| Office IT hit; detector says plant physics normal; OT shows no new devices or foreign writes | **Keep running.** Cut the IT–OT link at the data diode or firewall and watch closely |
| ATTACK verdict on the plant, but hard-wired gauges and manual control work | **Isolate the control network from outside** and run critical parts by hand (manual switch) |
| Readings can't be trusted and the plant can't run safely by hand | **Controlled shutdown** by the site's normal procedure |
| A safety function is affected (alarm silenced, safety system changed) | **Shut down** that unit and call CIRT |

Authority: the shift supervisor can order a stop without waiting for anyone; the CIRT lead decides when to isolate or reconnect. Before switching anything off, keep the evidence: network logs, historian data and, where possible, a memory image.

Keep a written **security emergency plan** for deliberate attacks, by network or on site, alongside the normal emergency plan. Norway requires one by law (Petroleum Act section 9-3), and it is a useful model for Brunei sites.

## 3. Restoration order

Recovery is an engineering check, not "wipe and reinstall": one named person signs off each step, following the site's normal start-up procedure.

1. Agree the safe state and keep it while you work.
2. Find how the attacker got in (an account, a laptop, a remote link or a USB drive) from the evidence log and network logs, and close it before restoring anything.
3. Network and security equipment: firewalls, data diode, switches.
4. Servers that host OT software, and OT user accounts (reset passwords).
5. Engineering PC and operator screens, rebuilt from clean images.
6. Controller programs and settings, checked against signed backups; alarm limits and interlocks verified.
7. Detector and historian, with the detector's learned baseline re-checked.
8. The link to office IT (scheduling, billing), last.
9. Lessons learned within two weeks; update the response plan (Code of Practice 7.1.4).

**Practise once a year (our recommendation).** Run a yearly exercise of this playbook with at least two set objectives, for example "decide isolate or run within 15 minutes" and "restore one controller from a signed backup".

## 4. Who to report to in Brunei

A cyber incident is an act "without lawful authority" (Cybersecurity Act, Cap. 272, s2), so a genuine equipment fault needs no cyber report, but an attack does.

**Report once.** Write one incident record, then send the same facts to every body below that applies, so reports never disagree.

| Who | When | How |
| --- | --- | --- |
| **BruCERT** (Cyber Security Brunei) | Any confirmed or suspected cyberattack | Hotline 245 8001 · cert@brucert.org.bn · online incident form at brucert.org.bn |
| **Commissioner of Cybersecurity** | Owners of designated critical information infrastructure (energy is an essential service), for prescribed incidents on it or any connected system | Within the "prescribed period" (not yet published); failing to report: up to B$100,000 and/or 2 years (Act s16) |
| **SHENA and the Petroleum Authority** | Anyone hurt, or a safety or environmental incident | Their reporting channels; check current forms and deadlines |
| **The Director named in the 2008 Regulations** | Oil reaching the sea | Prevention of Pollution of the Sea (Reporting of Pollution Incidents) Regulations 2008 |
| **Petroleum Authority (asset integrity)** | A safety-critical equipment deviation, such as the overfill trip bypassed or failed | Close it out by its deadline and report asset integrity status at the agreed frequency (Directive No. 01/2021) |
| **SHENA (major hazards)** | A loss of containment or major-hazard event at a site with a safety case | Follow the safety case under the WSH (Control of Major Accident Hazards) Regulations, and its reporting procedure |
| **The environmental regulator** | Oil or product on land, for example an overfill that escapes the bund | Environmental Protection and Management Order, 2016, which covers pollution of air, water and land. The exact reporting provision for a spill was not found: check the Order |

Open question: the exact deadline under s16 is set by regulation and was not found in any public document.

## 5. Rules for putting the detector on a real site

These do not change what the control room does in an incident. They decide how Fault or Attack may be built, tested and connected.

| Rule | Why it matters | What we do |
| --- | --- | --- |
| **Hazardous areas** (IEC 60079 equipment, certified through IECEx) | Around tanks the air can hold flammable vapour, and a spark from an ESP32, a sensor or a relay could ignite it. We did not find Brunei's own rule; PETRONAS in Malaysia works to the 60079 series | The tabletop rig is a lab model only. On a site, use certified instruments, or read the plant's existing ones without adding electronics in the zone |
| **Personal Data Protection Order, 2025** (most parts in force from 1 January 2026, per secondary sources) | The console's audit log stores operator names, and the detector uses door, badge and CCTV events | Treat the logs as personal data under the site's data protection policy. An exception for employees acting in their job may apply: check AITI's guidance before relying on it, especially for CCTV |
| **Computer Misuse Act, Chapter 194** | Unauthorised access to a computer is an offence, with higher penalties for protected computers: up to B$100,000 and 20 years | Our attack tools only reach this laptop (the Modbus attacker refuses any address outside it). Never test against a real plant or company system without written permission |
| **Management of change** (good practice under the site's safety case; no specific rule verified) | Adding any device to a control network changes the plant | Connect only through the site's change process, and prefer passive, read-only connections |

## 6. Who does what (RACI)

R = Responsible (does the work) · A = Accountable (owns the outcome; one per row) · C = Consulted (asked before) · I = Informed (told after).

| Activity (section) | Operator | Shift supervisor | Maintenance (I&E) | CIRT lead | Site manager |
| --- | --- | --- | --- | --- | --- |
| Read the detector verdict and put the process in a safe state (1) | R | A | I | I | – |
| Field-check the real level with an independent gauge on UNKNOWN (1) | R | A | C | I | – |
| Order a stop or controlled shutdown (2) | R | **A** | C | I | I |
| Decide to isolate or reconnect the control network (2) | I | C | C | **A/R** | I |
| Preserve evidence: logs, historian, evidence-log fingerprint (2) | R | C | – | **A** | – |
| Repair a confirmed FAULT (1) | I | A | R | – | – |
| Approve alarm shelving and work orders | I | **A** | R | I | – |
| Restore systems in order and sign off each step (3) | I | C | R | **A** | I |
| Report to BruCERT and the Commissioner (4) | – | I | – | R | **A** |
| Report safety, spill or asset-integrity events to SHENA and the Petroleum Authority (4) | – | R | C | C | **A** |
| Lessons learned within two weeks; update this playbook (3, step 9) | C | C | C | R | **A** |

The site manager is Accountable for legal reports because the duty to report under the Cybersecurity Act (s16) falls on the owner of the critical infrastructure.

## 7. Risk register

Twenty-four risks for tank T101 (level sensor A, backup sensor B, pump P101, high-high float switch LSHH101): R1–R6 for the tank and the detector, R7–R24 seen from each role in section 6. Likelihood, severity and residual risk are the team's judgement, not measured frequencies; figures come from the Fault or Attack test results. The full register, with design notes, is in `docs/Risk register, RACI and PICERL.md`.

**How to read it.** Severity is the worst credible outcome: High = fire, injury, overfill or a spill beyond the bund; Medium = product loss, downtime, a penalty or a wrong decision in an incident; Low = delay or extra work only. Residual risk is what is left after today's controls, judged by what they actually cover, not by the fact that a control exists; Low likelihood with High severity is not a contradiction. Controls are split into Prevent (stops it), Detect (tells someone) and Limit (reduces the harm), and tagged by where they exist: (code) = built into Fault or Attack; (section N) = a procedure in this playbook; (site) = must come from the site, not provided by us. Anything not built yet is a Next step, never a control.

**Likelihood basis.** We have no site records. Low does not mean low priority: R10 and R11 are Low likelihood but High severity. Buncefield (2005) shows why they belong here: the tank gauge stuck, and the independent high-level switch had been left unable to work after testing. That shows barriers can be lost through maintenance and testing errors; it does not tell us how likely that is here. A pilot should use the site's bypass log and proof-test records instead.

**Tank and detector (R1–R6)**

| # | Risk | Cause | Consequence | Likelihood | Severity | Controls | Owner | Residual risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | Tank overfill | Pump forced on or setpoint raised by an attacker (MITRE T0855, T0831); controller or valve failure | Loss of containment, vapour cloud, fire (Buncefield 2005 began as an overfill) | Low | High | Prevent: hard-wired float switch on pump power, never switched off (site; section 2). Detect: forced pump or foreign write = ATTACK; High-priority overfill alarm (code). Limit: none | Shift supervisor | Low, provided the independent hard-wired trip is in service, regularly proof-tested and maintained: the switch, its wiring and the pump contactor can each fail (R10, R11) |
| R2 | Stuck level gauge | Sensor freezes or fails | Operator and controller blind; overfill or dry run | Medium | High | Prevent: none. Detect: flat-sensor probe; Medium-priority sensor alarm (code). Limit: backup sensor B gives a second reading (site sensor, used by code) | Maintenance (I&E) | Low–Medium: not Low, because the call takes about 26 s on the realistic plant and 2 of 120 runs were missed; not higher, because sensor B still reads the level and the hard-wired trip (R1) still stops an overfill meanwhile |
| R3 | Slow leak (corrosion, theft) | Pipe wall thinning, loose fitting, theft tap | Product lost to bund or ground; environmental report (section 4) | Medium | High | Prevent: none. Detect: five-minute slow-balance check, API RP 1130 style (code); corrosion probe, bund level and gas detector (site instruments, read by code). Limit: bund holds the spill (site) | Maintenance (I&E) | Medium: nothing below 0.01% of the tank per second is caught; theft under a work order looks like a leak |
| R4 | Forged readings (spoofing, replay, false data injection) | Attacker on the control network (T0856, T0832) | Operators act on false data; overfill hidden behind a normal level | Medium | High | Prevent: none. Detect: physics checks: water balance, repeated values, level falling while pumping (code); hard-wired witness, sensor B + float switch (code, needs both on site). Limit: hard-wired trip (R1) | CIRT lead | Medium–High, because a coordinated compromise of several sensor channels can keep forged readings undetected: an attacker who also reaches sensor B is not caught; sensor B is a witness only while it fails independently of sensor A; real HAI data: 7 of 8 tank attacks caught, 4 false alarms in 42 h |
| R5 | Silenced alarms | Alarms shelved by someone who is not an authorised engineer (T0878) | Overfill or leak goes unseen; a safety function is lost | Low | High | Prevent: none. Detect: unauthorised shelve = ATTACK "Alarm suppression" at once; alarm shown as SUPPRESSED (code). Limit: engineer shelves need a work order and expire (code, in our simulated DCS) | Shift supervisor | Low in the simulator only. On a real site: Medium until the DCS records who shelved each alarm and shelving is limited to authorised engineer accounts (site) |
| R6 | Detector failure or wrong answer | Detector crashes, loses an input, raises a false alarm, or is trusted blindly | Missed attack, unneeded shutdown, or a fault treated as an attack | Medium | Medium | Prevent: read-only decision support that never trips the plant (code). Detect: missing inputs shown as UNKNOWN "Monitoring incomplete" (code); heartbeat rule and field check on UNKNOWN (section 1). Limit: independent safety trip (R1); tamper-evident evidence log (code) | CIRT lead | Medium: the console does not yet alarm when the detector stops. Next step: a heartbeat watchdog (code) |

**Seen from each role (R7–R24)**

| # | Perspective | Risk | Cause | Consequence | Likelihood | Severity | Controls | Owner | Residual risk |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| R7 | Operator | Alarm flood: too many alarms at once overwhelm the operator | Plant upset, or an attacker triggering many alarms | The alarm that matters, such as high level, is missed | Medium | High | Prevent: alarm rationalisation (site). Detect: alarm rate against the ISA-18.2 / EEMUA 191 target, flood flag above 10 in 10 min; nuisance alarms labelled (code). Limit: High / Medium / Low priorities (code) | Shift supervisor | Medium: triage reads only alarm text and timing, so it can label bad alarms but not fix them |
| R8 | Operator | Lost handover: an incident passes between shifts without its full story | Incident open at shift change; handover is verbal | Next shift repeats checks, misses a warning sign, or closes it too early | Medium | Medium | Prevent: incidents stay open until resolved; closing an ATTACK otherwise needs a written reason (code). Detect: audit log of who acknowledged what (code). Limit: incident CSV and notes (code) | Shift supervisor | Low–Medium: nothing forces the next shift to read the record. Next step: handover procedure points to the open incident list (site) |
| R9 | Maintenance | Human error during work: the crew operates equipment by hand and causes an unplanned change | Pump or valve operated manually (10 Dec industry review: human error causes many trips) | Unplanned level change, trip or spill | Medium | Medium | Prevent: work orders and permit to work (site). Detect: HUMAN verdict when a work order is open and the network is quiet (code). Limit: check with the crew, then switch off at the breaker (code); hard-wired trip (R1) | Maintenance (I&E) | Medium: an equipment failure or an insider in the crew during the work is also shown as HUMAN; the breaker advice is safe for all three |
| R10 | Maintenance | Trip left in bypass: no automatic overfill protection | Trip bypassed for testing or maintenance and not restored | The last line of defence (R1) is gone unseen | Low | High | Prevent: none. Detect: bypass with no work order = PHYSICAL "Safety bypass without a work order" (code). Limit: report a bypassed or failed trip to the Petroleum Authority (section 4) | Maintenance (I&E) | Medium: detection only, and a bypass under a work order never closed is not flagged. Next step: signed bypass authorisation (site) and a bypass time limit (code) |
| R11 | Maintenance | Float switch fails on demand: it does not trip when the tank is full | Switch sticks or its wiring breaks unnoticed | R1 relies on a trip that does not work: overfill | Low | High | Prevent: none. Detect: none; the detector uses the switch as a witness but never checks the switch itself. Limit: High-priority high-level alarm from the level sensors (code) | Maintenance (I&E) | Medium: only a physical proof test shows the switch works. Next step: proof-test schedule (site); a float switch discrepancy alarm, a diagnostic only, not a safety function (code) |
| R12 | Cyber team | IT-to-plant spread: an office IT attack reaches the control network | Ransomware or phishing crosses the IT–OT link | Plant computers locked; operators lose screens | Medium | Medium | Prevent: firewall or data diode (site). Detect: IT verdict (code). Limit: cut the IT–OT link within 1 minute; any later FAULT counts as ATTACK (sections 1, 2); hard-wired trip (R1) | CIRT lead | Medium: the 120/120 office IT runs score the response policy, not the cause; the link cut is manual |
| R13 | Cyber team | Stolen or guessed password: an attacker logs in to the DCS as a real user | Weak, shared, reused or phished password | Authorised-looking setpoint writes, up to an overfill | Medium | High | Prevent: OPC UA secure mode, no anonymous access, read-only console account (code). Detect: password guessing; non-engineer writes = "Command injection" (code). Limit: reset OT passwords (section 3) | CIRT lead | Medium: a stolen engineer password looks authorised; the console uses one shared password over plain HTTP |
| R14 | Cyber team | Infected device or vendor link: malware enters through a laptop, USB drive or remote connection | Contractor or vendor connects to the control network | Malware or an attacker inside the plant network | Medium | High | Prevent: callback before opening remote access (section 1). Detect: new-device and decoy-PLC alarms (code). Limit: find and close the entry point first (section 3, step 2) | CIRT lead | Medium–High: no USB or remote-session monitoring; a trusted device is not "new". Next step: vendor access procedure and USB control (site) |
| R15 | Cyber team | Wrong "normal": the detector is trained on bad data and accepts abnormal behaviour | Thresholds learned from site data that already holds a drift or attack | Detector stays quiet during an attack | Low | Medium | Prevent: thresholds learned only from healthy runs, today simulator runs (code). Detect: none. Limit: re-check the baseline after an incident (section 3, step 7) | CIRT lead | Medium for a pilot: site data can be checked, never proved healthy. Next step: engineers review data before learning |
| R16 | Cyber team | Evidence tampering: someone alters the incident log afterwards | Full control of the console laptop; every fingerprint recomputed | Investigation and reports rest on altered evidence | Low | Medium | Prevent: none. Detect: SHA-256 hash chain checked against a fingerprint kept elsewhere (code). Limit: fingerprint on the signed incident report (code) | CIRT lead | Low–Medium: shows tampering, does not stop it. Next step: write-once log server |
| R17 | HSE | Ignition from added electronics in flammable vapour | ESP32, relays or sensors fitted near the tank | Fire or explosion | Low | High | Prevent: lab rig only; certified instruments on a site (section 5). Detect / Limit: hazardous-area controls (site) | Site manager | Low, only if the rule is followed; Brunei's own hazardous-area rule was not found |
| R18 | HSE / environment | Rain confuses the leak check: heavy rain hides a leak or looks like one | Monsoon rain fills the bund | False alarm, or a leak or theft missed in a storm | Medium | Medium | Prevent: none. Detect: rising bund = leak only with the gas detector; slow-balance check (R3); 0 false alarms in healthy runs with rain (code). Limit: bund (site) | Maintenance (I&E) | Medium: theft in heavy rain untested; simulator results only |
| R19 | Security | Trusted insider steals product or fakes a slow sensor drift, hiding losses and misleading operators | Insider under a genuine work order, or on a trusted device | Product lost without investigation; wrong operating decisions | Low | Medium | Prevent: work orders and access control (site). Detect: gate, badge, door and tamper events; losses still flagged as leak or drift (code). Limit: none | Site manager | Medium–High: insider actions look like normal work. Next step: personnel security, two-person rules (site) |
| R20 | Management / compliance | Inconsistent or late reports to regulators | Each body reported to separately | Penalty under Cybersecurity Act s16; loss of trust | Medium | Medium | Prevent: report once; site manager Accountable (sections 4, 6). Detect: none. Limit: printable incident report (code) | Site manager | Medium: the s16 deadline is not yet published |
| R21 | Management / compliance | Personal data exposed: operator names and movements in logs leak or are kept too long | Audit log names; door, badge and CCTV events | Breach of the Personal Data Protection Order 2025 | Medium | Medium | Prevent: treat logs as personal data (section 5). Detect / Limit: none | Site manager | Low–Medium: names must stay for evidence, so they can only be protected. Next step: access and retention rule (site) |
| R22 | Maintenance | Sensor calibration drift: a level sensor slowly reads wrong by accident | Ageing, temperature or a missed calibration; nobody tampered with it | A rising level is under-read: delayed overfill or leak detection | Medium | High | Prevent: scheduled calibration (site). Detect: sensor A against backup sensor B and the mass balance; the verdict is "Leak or sensor drift", so a field check decides which (code). Limit: High-priority high-level alarm (code); hard-wired trip (R1) | Maintenance (I&E) | Medium: simulator only, 120/120 on the simple plant but 104/120 on the realistic plant (16 missed, about 24 s); the physical rig cannot catch drift today. Next step: calibration schedule (site); drain flow meter and pump current sensor on the rig |
| R23 | Maintenance / cyber team | Lost sensor readings: readings stop reaching the console, from a broken link or a traffic flood | Cut cable, dead transmitter, or a denial-of-service flood | Operators lose sight of the level; an overfill or leak could go unseen | Medium | High | Prevent: protected cabling and network separation (site); OPC UA secure mode refuses outsiders (code). Detect: condition named, cause inferred (code): silent sensor with normal traffic = FAULT "Sensor link failure"; messages lost with traffic over 3x normal and power healthy = ATTACK "Denial of service" (a threshold, not proof); all dark = FAULT "Power loss". Limit: UNKNOWN "Monitoring incomplete" (code); hard-wired trip (R1) | CIRT lead | Medium: denial of service caught 120/120 on both plants, but no published result for link failure; other DCS clients also raise the request count. Next step: add link failure to the evaluation (code); redundant network path (site) |
| R24 | Maintenance | Common-mode sensor failure: sensors A and B go wrong the same way from a shared cause | Shared calibration reference, power supply, cable route, junction box or network path | The detector trusts two agreeing readings; an overfill is hidden | Low | High | Prevent: none in place. Detect: none; a shared fault makes the sensors agree. Limit: float switch, a different way of measuring, only if its power and wiring are independent and it is proof-tested (site; R11) | Maintenance (I&E) | Medium–High: High if the float switch shares power or wiring with the sensors, Medium once its independence is checked. R4 is deliberate, R24 accidental. Next step: separate power, routes and calibration for sensor B; check the float switch's independence (site) |

**Two sensors agreeing is not proof (R24).** Sensor B and the float switch help only when they fail separately from sensor A. A common-mode failure (shared calibration, power, cable route or network path) or an attacker who reaches several channels makes them agree and all be wrong. Software cannot fix that; separate power, routes and calibration, and proof testing, can (site).

**No separate power-failure row.** Plant power loss is FAULT "Power loss", caught 120/120 on both plants at once (code), with a High-priority alarm. The pump stopping is safe for overfill only; losing the readings is covered by R23, and the detector losing its own power by R6, whose heartbeat rule needs its watcher on a separate supply.

**Priorities.** R14 and R19 first: both need access management, security procedures and staff awareness, because the detector only partly sees them. Then R10 and R11 (High severity): bypass authorisation with a time limit, and a written proof-test schedule, which takes maintenance time and may need a short planned outage.

## Sources

- Brunei [Cybersecurity Order, 2023](https://aipalync.org/document/view/1813), now the Cybersecurity Act, Chapter 272 (Revised Edition 2024): s2 definitions, s16 reporting
- Cyber Security Brunei, Code of Practice for Critical Information Infrastructure v2.0 (September 2026): clauses 6.1, 6.2, 7.1, 10.2–10.4
- [BruCERT incident reporting](https://www.brucert.org.bn/form/incident-reporting)
- [Dragos 2026 OT Year in Review](https://www.dragos.com/blog/dragos-2026-ot-cybersecurity-year-in-review): escalation gap, incident origins
- [Colonial Pipeline CEO testimony, June 2021](https://www.hsgac.senate.gov/imo/media/doc/Testimony-Blount-2021-06-08.pdf): stop and restart times
- [SANS: closing the remediation gap](https://www.sans.org/blog/dont-just-detect-restore-closing-remediation-gap): restoration as engineering verification
- [Brunei pollution incident regulations, 2008](https://lpr.adb.org/sites/default/files/resource/%5Bnid%5D/bru91358.pdf)
- [Petroleum Authority Directive No. 01/2021, Asset Integrity Management of Oil and Gas Facilities](https://www.pa.gov.bn/wp-content/uploads/2025/12/UP-Directive-No.-012021-Asset-Integrity-Management-of-Oil-and-Gas-Facilities.pdf)
- Brunei [Workplace Safety and Health Order, 2009](https://lpr.adb.org/sites/default/files/resource/%5Bnid%5D/brunei-darussalam-workplace-safety-and-health-order-2009-english.pdf) and its Control of Major Accident Hazards Regulations (2013, 2017)
- Havtil (Norwegian Ocean Industry Authority), *Safety and Responsibility: Understanding the Norwegian Regime* (2024): safety versus security, Petroleum Act section 9-3
- [Independent Review of the Security of Critical Infrastructure Act 2018, final report](https://www.homeaffairs.gov.au) (Australia, February 2026): report once, all-hazards; [White & Case summary](https://www.whitecase.com/insight-alert/review-soci-act) (July 2026)
- Brunei [Personal Data Protection Order, 2025](https://pdp.aiti.gov.bn/) (AITI); commencement date from [DLA Piper](https://www.dlapiperdataprotection.com/index.html?c=BN&t=law)
- Brunei [Computer Misuse Act, Chapter 194](https://sherloc.unodc.org/cld/uploads/res/document/computer-misuse-act_html/Brunei_Computer_Misuse.pdf) (UNODC copy): s3 unauthorised access, penalties for protected computers
- Brunei [Environmental Protection and Management Order](https://faolex.fao.org/docs/pdf/bru162820.pdf) (FAOLEX)
- [IECEx: about the scheme](https://iecex.com/information/about-iecex); [PETRONAS hazardous-area standards, IECEx conference 2014](https://www.iecex.com/archive/malaysia/docs/D1P5_IECExConf2014_Tiong%20Kung%20Sing.pdf)
