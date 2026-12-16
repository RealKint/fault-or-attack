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

Six risks for tank T101 (level sensor A, backup sensor B, pump P101, high-high float switch LSHH101). Likelihood and residual risk are the team's judgement, not measured frequencies; figures come from the Fault or Attack test results.

| # | Risk | Cause | Consequence | Likelihood | Controls | Owner | Residual risk |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | Tank overfill | Pump forced on or setpoint raised by an attacker (MITRE T0855, T0831); controller or valve failure | Loss of containment, vapour cloud, fire (Buncefield 2005 began as an overfill) | Low | Hard-wired float switch on pump power, never switched off (section 2); forced pump or foreign write = ATTACK; High-priority overfill alarm | Shift supervisor | Low, only if the trip is hard-wired and proof-tested |
| R2 | Stuck level gauge | Sensor freezes or fails | Operator and controller blind; overfill or dry run | Medium | Flat-sensor probe; backup sensor B; Medium-priority sensor alarm | Maintenance (I&E) | Low–Medium: about 26 s to call on the realistic plant; 2 of 120 runs missed |
| R3 | Slow leak (corrosion, theft) | Pipe wall thinning, loose fitting, theft tap | Product lost to bund or ground; environmental report (section 4) | Medium | Five-minute slow-balance check (API RP 1130 style); corrosion probe; bund level and gas detector | Maintenance (I&E) | Medium: nothing below 0.01% of the tank per second is caught; theft under a work order looks like a leak |
| R4 | Forged readings (spoofing, replay, false data injection) | Attacker on the control network (T0856, T0832) | Operators act on false data; overfill hidden behind a normal level | Medium | Physics checks (water balance, repeated values, level falling while pumping); hard-wired witness (sensor B + float switch) | CIRT lead | Medium–High: an attacker who also reaches sensor B is not caught; real HAI data: 7 of 8 tank attacks caught, 4 false alarms in 42 h |
| R5 | Silenced alarms | Alarms shelved by someone who is not an authorised engineer (T0878) | Overfill or leak goes unseen; a safety function is lost | Low | Unauthorised shelve = ATTACK "Alarm suppression" at once; alarm shown as SUPPRESSED; engineer shelves need a work order and expire | Shift supervisor | Low in the simulator; on a site it depends on the DCS logging who shelved the alarm |
| R6 | Detector failure or wrong answer | Detector crashes, loses an input, raises a false alarm, or is trusted blindly | Missed attack, unneeded shutdown, or a fault treated as an attack | Medium | Read-only decision support that never trips the plant; independent safety trip (R1); missing inputs shown as UNKNOWN "Monitoring incomplete"; heartbeat rule (section 1); tamper-evident evidence log; human check before escalation | CIRT lead | Medium: the console does not yet alarm when the detector stops; planned fix is a heartbeat watchdog |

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
