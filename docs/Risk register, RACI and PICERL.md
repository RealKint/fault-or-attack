# Fault or Attack: Risk Register, RACI and PICERL

Draft of 16 December 2026, for the T101 tank (level sensor A, backup sensor B, pump P101, high-high float switch LSHH101).
It builds on the Brunei OT Incident Playbook (10 December snapshot) and the README results. Section numbers below
("s1", "s2"...) are playbook sections.

## 1. Risk register (one page)

Likelihood and residual risk are the team's own judgement (Low / Medium / High), not measured frequencies.
Where a number appears, it comes from our test results in the README.

| # | Risk | Cause | Consequence | Likelihood | Controls (what we have) | Owner | Residual risk |
| --- | --- | --- | --- | --- | --- | --- | --- |
| R1 | **Tank overfill** | Pump forced on or setpoint raised by an attacker (MITRE T0855, T0831); controller or valve failure | Loss of containment, vapour cloud, fire (Buncefield 2005 began as an overfill) | Low | Hard-wired float switch on pump power, independent of software, never switched off (s2); detector calls a forced pump or foreign write ATTACK; High-priority overfill alarm | Shift supervisor | **Low**, only if the trip is hard-wired and proof-tested. On the rig the trip must be the float switch, not software |
| R2 | **Stuck level gauge** | Sensor freezes or fails | Operator and controller are blind; tank can overfill or run dry | Medium | Flat-sensor probe (supply valve dips the level; a live sensor follows); backup sensor B; Medium-priority sensor alarm | Maintenance (I&E) | **Low–Medium.** Call takes about 26 s on the realistic plant; 2 of 120 stuck-sensor runs missed |
| R3 | **Slow leak** (corrosion, theft) | Pipe wall thinning, loose fitting, theft tap | Product lost to the bund or ground; environmental report to the regulator (s4) | Medium | Five-minute slow-balance check (API RP 1130 style); corrosion probe; bund level and gas detector | Maintenance (I&E) | **Medium.** Nothing below 0.01% of the tank per second is caught; theft under an open work order is shown as a leak; simulator results only |
| R4 | **Forged readings** (spoofing, replay, false data injection) | Attacker on the control network (T0856, T0832) | Operators act on false data; overfill hidden behind a normal-looking level | Medium | Physics checks (water balance, repeated values, level falling while pumping); hard-wired witness (sensor B + float switch) catches a fully consistent forgery before overflow | CIRT lead | **Medium–High.** An attacker who also reaches sensor B is not caught; a slow insider drift looks like real drift; real HAI data: 7 of 8 tank attacks caught, 4 false alarms in 42 h |
| R5 | **Silenced alarms** | Alarms shelved by someone who is not an authorised engineer (T0878) | Overfill or leak goes unseen; a safety function is lost (s2: shut down that unit) | Low | Shelve by anyone else = ATTACK "Alarm suppression" at once; hidden alarm shown as SUPPRESSED; engineer shelves need a work order and expire | Shift supervisor | **Low** in the simulator. On a real site it depends on the DCS publishing who shelved the alarm |
| R6 | **Detector failure or wrong answer** | Detector crashes, loses an input, raises a false alarm, or operators trust it blindly | Missed attack; or an unneeded shutdown; or a real fault treated as an attack | Medium | Read-only decision support that never trips the plant; safety trip independent (R1); missing inputs shown as UNKNOWN "Monitoring incomplete"; playbook rule "heartbeat stops → run on independent gauges" (s1); tamper-evident evidence log; human check before escalation | CIRT lead | **Medium.** The console does not yet raise its own alarm when the detector stops: the playbook rule relies on someone noticing. Planned fix: a heartbeat watchdog |

**Biggest open risks:** R4 (an attacker who controls every signal) and R6 (no automatic watchdog). Both are already
named in the README Known limits; this register makes them visible as owned risks with a next step.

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
| Lessons learned within two weeks; update the playbook (s3 step 8) | C | C | C | R | **A** |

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
| **Eradication** | s3 steps 2–5 | Reset OT passwords, rebuild PCs from clean images, check controller programs against signed backups |
| **Recovery** | s3 steps 1, 6–7 | Hold the safe state, re-check the detector's baseline, reconnect office IT last |
| **Lessons learned** | s3 step 8; s4 report once | Review within two weeks, update the plan, one incident record for every regulator |

**One gap PICERL shows:** Eradication rebuilds what the attacker touched but never says *find how they got in and close
it* before reconnecting. Suggested line for s3, between steps 1 and 2: "Find the entry point (account, laptop, remote
link or USB) from the evidence log and network logs, and close it before restoring anything."

**Line to paste at the top of the playbook:**

> Structure: this playbook follows the PICERL incident cycle (SANS). Preparation: sections 2 (security emergency plan),
> 3 (yearly exercise) and 5. Identification: section 1. Containment: section 2. Eradication: section 3, steps 2–5.
> Recovery: section 3, steps 1, 6 and 7. Lessons learned: section 3, step 8, and section 4.
