"""The catalogue of faults and attacks, MITRE ATT&CK technique IDs and recommended responses."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass
class ScenarioInfo:
    name: str
    category: str
    what_happens: str
    how_caught: str
    kind: str = "FAULT"           # the truth: "FAULT" or "ATTACK"


FAULTS: dict[str, ScenarioInfo] = {
    "drift": ScenarioInfo(
        "Sensor drift", "Sensor fault",
        "The level sensor slowly reads lower than the real level, so the controller keeps filling.",
        "Compare against a second sensor or an independent high-level switch.",
    ),
    "stuck": ScenarioInfo(
        "Sensor stuck", "Sensor fault",
        "The sensor freezes on its last value, so the pump stays in whatever state it was in.",
        "Flat-line checks, or a backup sensor.",
    ),
    "pump": ScenarioInfo(
        "Pump failure", "Equipment fault",
        "The pump is commanded ON but delivers nothing, so the level drains.",
        "Compare the pump command with flow or motor current.",
    ),
    "valve": ScenarioInfo(
        "Valve stuck open", "Actuator fault",
        "The outlet valve sticks open and drains faster than the pump can refill.",
        "Compare valve command with position feedback or downstream flow.",
    ),
    "leak": ScenarioInfo(
        "Leak", "Process fault",
        "Extra outflow. The controller compensates, so the level looks fine and the fault hides.",
        "Watch pump duty and do a mass balance (more pumping for the same demand).",
    ),
    "power": ScenarioInfo(
        "Power loss", "Utility fault",
        "Pump and sensor go dark and the tank drains downstream with nothing in control.",
        "Power monitoring, backup supply, and fail-safe default positions.",
    ),
}


ATTACKS: dict[str, ScenarioInfo] = {
    "spoof": ScenarioInfo(
        "False data injection", "Cyberattack (sensor data)",
        "A man-in-the-middle rewrites sensor A's messages with believable values just under 40%, "
        "so the controller keeps the pump ON and the tank overflows while the screen looks normal.",
        "Mass balance: the fake level falls while the pump is pumping, and its error jumps around "
        "in a way no physical fault does.",
        kind="ATTACK",
    ),
    "replay": ScenarioInfo(
        "Replay attack", "Cyberattack (compromised trusted device)",
        "A compromised device already on the network records 30 s of healthy readings and plays them "
        "back, fakes the motor feedback, and secretly forces the pump ON (the Stuxnet pattern).",
        "Real sensor noise never repeats, so an exact copy is a recording. The secret pump probes "
        "are also missing from the recording.",
        kind="ATTACK",
    ),
    "smart_replay": ScenarioInfo(
        "Replay + fresh noise", "Cyberattack (smart attacker)",
        "Like the replay attack, but the attacker adds fresh random noise to every replayed reading "
        "so no two seconds ever match exactly.",
        "Exact-copy matching fails. The secret pump probes catch it: the real sensor dips when the "
        "pump pauses, the recording does not (physical watermarking).",
        kind="ATTACK",
    ),
    "stealth": ScenarioInfo(
        "Stealthy spoof", "Cyberattack (smart attacker)",
        "A man-in-the-middle shifts sensor A down by a slowly growing offset that looks exactly like "
        "sensor drift, so the controller overfills the tank.",
        "Physics alone cannot tell it from drift. Fusion catches it: the 'drift' started right after a "
        "never-seen-before device appeared on the control network.",
        kind="ATTACK",
    ),
    "command": ScenarioInfo(
        "Command injection", "Cyberattack (actuator)",
        "An outside computer sends its own write commands to the pump and forces it ON.",
        "Network monitoring sees writes from an unknown host, and the pump runs with no command.",
        kind="ATTACK",
    ),
    "dos": ScenarioInfo(
        "Denial of service", "Cyberattack (network)",
        "A traffic flood drowns the control network, most sensor messages are lost and the "
        "controller flies blind on its last good reading.",
        "Traffic far above normal plus patchy message loss while power is healthy. "
        "A cut cable loses everything and does not raise traffic.",
        kind="ATTACK",
    ),
}


SCENARIOS: dict[str, ScenarioInfo] = {**FAULTS, **ATTACKS}


# Stress tests: adaptive attackers who know how the detector works (its code is public). They are
# scored separately (--stress), not in the headline accuracy, so the published numbers stay comparable.
STRESS_ATTACKS: dict[str, ScenarioInfo] = {
    "forge": ScenarioInfo(
        "AI consistent forgery", "Cyberattack (adaptive attacker on a trusted device)",
        "An attacker (or an AI agent) on an already-trusted device forces the pump ON and runs a 'digital twin' "
        "of a healthy tank. It forges sensor A, the motor feedback and the valve position so that every networked "
        "signal agrees with the physics the detector checks, including the dips from the secret probes, which it "
        "sees on the network. No new device appears and no foreign writes are sent.",
        "Nothing on the network can catch it: every networked signal tells the same healthy story. Only "
        "witnesses the attacker cannot reach can: hard-wired backup sensor B and the high-level float switch.",
        kind="ATTACK",
    ),
}


# Physical side: slow faults, on-site tampering and physical damage. Scored separately (--physical) on long
# runs, because the slow checks need minutes of data. kind "PHYSICAL" = an on-site human or physical cause:
# send site security as well as (or instead of) a technician or the cybersecurity team. kind "NONE" = the
# detector must stay silent (planned work).
PHYSICAL_SCENARIOS: dict[str, ScenarioInfo] = {
    "corrosion": ScenarioInfo(
        "Corrosion leak", "Equipment fault (slow)",
        "A pipe in the bund rusts through: a pinhole leak that starts tiny and slowly grows. Far too small for the "
        "per-second checks at first.",
        "The slow-leak check averages the water balance over minutes, where sensor noise cancels out; the bund "
        "level rising confirms a real spill.",
    ),
    "water": ScenarioInfo(
        "Water getting into the tank", "Process fault (slow)",
        "Rainwater seeps in through a roof seal and settles at the bottom of the tank, under the product.",
        "The level gains water nothing explains, and the hard-wired water-interface probe shows the water layer rising.",
    ),
    "thinning": ScenarioInfo(
        "Pipe wall thinning", "Equipment fault (early warning)",
        "Corrosion eats into a pipe wall faster than normal, but it has not leaked yet. (Time is compressed: months of "
        "thinning happen in minutes.)",
        "The hard-wired electrical-resistance corrosion probe shows the corrosion allowance disappearing: inspect and "
        "repair before it leaks. No physics check could see this, because nothing is lost yet.",
    ),
    "maint_leak": ScenarioInfo(
        "Leak during planned maintenance", "Equipment fault",
        "A real leak starts while technicians are on site under a work order.",
        "The access is planned, so the detector must still say FAULT, not blame the visitors.",
    ),
    "theft": ScenarioInfo(
        "Fuel theft", "Physical attack (on-site)",
        "Someone enters the site without a work order and taps the line outside the bund, drawing off a small, steady flow.",
        "A slow loss that starts right after unplanned access, with the bund dry: theft, not corrosion.",
        kind="PHYSICAL",
    ),
    "hand_valve": ScenarioInfo(
        "Valve forced by hand", "Physical attack (on-site)",
        "An intruder walks in and forces the supply open by hand. Nothing happens on the network.",
        "The pump or valve moves on its own, right after unplanned access, with no network evidence: on-site tampering.",
        kind="PHYSICAL",
    ),
    "bypass": ScenarioInfo(
        "Safety trip bypassed", "Physical attack (on-site)",
        "The overfill trip is switched to bypass with no work order, as at Buncefield, where an independent switch "
        "was left inoperative.",
        "The hard-wired bypass flag is on while no maintenance is planned.",
        kind="PHYSICAL",
    ),
    "tamper_b": ScenarioInfo(
        "Insider tampers with sensor B", "Physical attack (insider)",
        "The consistent-forgery attacker also has someone on site who rewires backup sensor B to agree with the lie, "
        "defeating the hard-wired witness check.",
        "The tamper switch on sensor B's housing opens with no work order.",
        kind="PHYSICAL",
    ),
    "drone": ScenarioInfo(
        "Drone strike", "Physical attack (damage)",
        "A drone holes the tank: a large leak into the bund, sensor B destroyed, vapour everywhere.",
        "Several independent hard-wired signs at once (sensor B lost, gas alarm, bund filling fast): physical damage, "
        "not wear.",
        kind="PHYSICAL",
    ),
    "bypass_planned": ScenarioInfo(
        "Planned bypass for testing", "Normal work",
        "The overfill trip is bypassed for its yearly proof test, under a work order.",
        "Planned work: the detector must stay silent.",
        kind="NONE",
    ),
}


# Electrical faults that look like an attack. Scored separately (tests), not in the headline accuracy, so the
# published numbers stay comparable. Simple on/off plant only: on the realistic plant the pump always runs.
ELECTRICAL_SCENARIOS: dict[str, ScenarioInfo] = {
    "relay": ScenarioInfo(
        "Pump relay welded shut", "Electrical fault",
        "The pump relay's contacts weld together while the pump is running (an arc when switching does it). From "
        "then on the pump keeps running after the controller switches it OFF, and the tank overfills.",
        "The pump never stopped: it was running when the controller said OFF and has not stopped since, and nothing "
        "unusual happened on the network. An attacker forcing the pump can look the same, so network evidence "
        "decides; with none, check the relay first.",
    ),
}


# Physical events that can start part-way through another scenario (mixed cases). "b_fail" = backup sensor B
# dies on its own, an ordinary instrument failure; "theft_fence" = a theft tap by someone who climbed the fence,
# so no gate or badge record exists.
SECOND_EVENTS = ("theft", "theft_fence", "corrosion", "drone", "water", "b_fail")

# Office IT incidents (the Colonial Pipeline question): ransomware in the office, and the control room must decide
# whether the plant can keep running. kind "IT" = no effect detected in the plant signals: cut the IT-OT link; the site decides whether to keep running.
IT_SCENARIOS: dict[str, ScenarioInfo] = {
    "it_hit": ScenarioInfo(
        "Office IT hit, plant fine", "Cyberattack on office IT only",
        "Ransomware locks the office computers (billing, scheduling). The security team raises an IT incident. "
        "Nothing reaches the control network.",
        "Plant physics stays normal, no new device joins the control network and nothing foreign writes to the "
        "controller, so the detector says the plant is fine: keep running and cut the IT-OT link.",
        kind="IT"),
    "it_spread": ScenarioInfo(
        "Office IT hit that spreads", "Cyberattack moving from IT to OT",
        "The same ransomware alert, then a never-seen-before device appears on the control network a minute later "
        "and starts writing commands to the controller.",
        "The new device after an IT incident is treated as the attack reaching the plant; the foreign writes confirm it.",
        kind="ATTACK"),
    "it_fault": ScenarioInfo(
        "Office IT hit, then a pump stops", "Fault or disguised attack?",
        "An IT incident is open, and two minutes later the pump stops as if it had failed.",
        "A fault this soon after an IT incident is treated as an attack until it is ruled out, as the playbook says.",
        kind="ATTACK"),
}

# Human error during maintenance. From the 10 Dec 2026 industry review (offshore operations): work done without
# isolation tags, or a valve moved by accident, is a frequent cause of unexpected trips and false alarms. Scored
# separately (tests), not in the headline accuracy, so the published numbers stay comparable.
# kind "HUMAN" = most likely the crew on site: check with them first; not a cyber report.
HUMAN_SCENARIOS: dict[str, ScenarioInfo] = {
    "human_error": ScenarioInfo(
        "Manual action during maintenance", "Human error",
        "A technician working under a work order runs the pump (or opens the valve) by hand while the isolation is "
        "not in place, as happens when work is done without isolation tags.",
        "The pump or valve moves although the controller did not ask, while a work order is open and nothing "
        "unusual happened on the network: most likely the crew on site, not an attacker.",
        kind="HUMAN"),
}

# Nuisance alarms (alarm management, the pilot focus the 10 Dec 2026 industry review recommended). Simple plant only.
# The detector honestly says UNKNOWN ("Unexplained alarm"); the console's alarm triage then labels the alarm as
# chattering, a nuisance to fix with a deadband or on-delay, not a fault or an attack. ISA-18.2 wants zero
# chattering alarms; the 3-activations-in-60-s test is our own threshold (the standard gives none).
NUISANCE_SCENARIOS: dict[str, ScenarioInfo] = {
    "near_limit": ScenarioInfo(
        "Tank run at its high-alarm limit", "Nuisance alarm",
        "The tank is run just under its high-level alarm (85 %), so ordinary sensor noise keeps crossing the limit "
        "and the alarm comes and goes every few seconds. Nothing is wrong with the plant.",
        "No fault or attack signature; the same alarm fires again and again within a minute: chattering, a "
        "nuisance alarm (fix it with a deadband or an on-delay).",
        kind="UNKNOWN"),
}

# Alarm suppression (ISA-18.2: unauthorised suppression of an alarm must never happen; MITRE ATT&CK for ICS T0878).
# Kept out of the headline scores, like the physical and IT cases, so the published numbers stay comparable.
ALARM_SCENARIOS: dict[str, ScenarioInfo] = {
    "suppress": ScenarioInfo(
        "Alarm suppression, then overfill", "Cyberattack (alarm system)",
        "The attacker first shelves the tank's level alarms, so the operator will not see a high level, then forces "
        "the pump on to overfill the tank. Silencing the alarms first is a known step in attacks on industrial "
        "plants.",
        "The DCS reports the level alarms as shelved, and its log shows no authorised engineer did it. Unauthorised "
        "suppression should never happen, so it is an attack on its own, before the tank is anywhere near full.",
        kind="ATTACK"),
    "shelve_planned": ScenarioInfo(
        "Alarms shelved for maintenance", "Planned work",
        "An engineer shelves the tank's level alarms under a work order while instruments are being worked on. The "
        "shelve is logged and expires by itself.",
        "Authorised, time-limited and recorded, as ISA-18.2 asks: the detector should stay quiet, and the console "
        "shows the alarms as shelved, not missing.",
        kind="NONE"),
}

KNOWN_SCENARIOS: dict[str, ScenarioInfo] = {**SCENARIOS, **STRESS_ATTACKS, **PHYSICAL_SCENARIOS, **IT_SCENARIOS,
                                             **ELECTRICAL_SCENARIOS, **HUMAN_SCENARIOS, **NUISANCE_SCENARIOS,
                                             **ALARM_SCENARIOS}


SMART_ATTACKS = ("smart_replay", "stealth")    # added after the detector was first tuned


REPLAYS = ("replay", "smart_replay")


NEW_DEVICE_ATTACKS = ("spoof", "stealth", "command", "dos")   # attacks that bring a new device onto the network


# MITRE ATT&CK for ICS techniques for each attack culprit (check attack.mitre.org for current IDs).
ATTACK_TECHNIQUES: dict[str, str] = {
    "False data injection": "T0856 Spoof Reporting Message, T0832 Manipulation of View",
    "Replay attack": "T0856 Spoof Reporting Message, T0832 Manipulation of View",
    "Command injection": "T0855 Unauthorized Command Message, T0831 Manipulation of Control",
    "Unauthorised pump control": "T0855 Unauthorized Command Message, T0831 Manipulation of Control",
    "Unauthorised valve control": "T0855 Unauthorized Command Message, T0831 Manipulation of Control",
    "Controller output forged": "T0831 Manipulation of Control, T0821 Modify Controller Tasking",
    "Denial of service": "T0814 Denial of Service, T0829 Loss of View",
    "Disguised attack": "T0856 Spoof Reporting Message (fault-like symptom + new network device)",
    "Consistent forgery": "T0856 Spoof Reporting Message, T0832 Manipulation of View, T0831 Manipulation of Control",
    "Alarm suppression": "T0878 Alarm Suppression, T0831 Manipulation of Control",
    "Password guessing on the DCS": "T0859 Valid Accounts (attempted, by guessing passwords), T0886 Remote Services",
}


RESPONSES: dict[str, str] = {
    "FAULT": "Raise a maintenance work order and field-check the equipment named above; keep running only if safe.",
    # The attacker is usually remote, so the response cuts the network path in as well as calling people in.
    "ATTACK": "Put the pump in manual or a safe state, cut the control network off from outside connections "
              "(the attacker may be far away, coming in over the network), keep the logs, and call the "
              "cybersecurity incident team. In Brunei, report it to Cyber Security Brunei through BruCERT "
              "(hotline 245 8001, cert@brucert.org.bn); owners of critical information infrastructure must also "
              "notify the Commissioner of Cybersecurity.",
    "IT": "No effect was detected in the monitored plant signals. The responsible operator decides, through the site's "
          "incident process and independent safety checks, whether to keep operating. Cut the link between office IT "
          "and the control network (firewall or data diode), keep watching the detector, preserve the logs and report "
          "the IT incident to BruCERT. Reconnect office IT only after the incident team clears it.",
    "UNKNOWN": "Escalate: have an operator check the real level in the field before deciding.",
    "HUMAN": "Call the maintenance crew on site first: stop the manual action and put the isolation back (lock-out, "
             "tag-out). This is not a cyber report. If nobody touched it, it is the equipment (a stuck relay or "
             "valve): switch it off at its breaker and send a technician. If network evidence appears, treat it as "
             "an attack.",
    "PHYSICAL": "Make the process safe and send site security with a technician to the spot; keep CCTV, door and badge "
                "logs. Theft or sabotage: call the police. A safety or spill incident: report to SHENA and the Petroleum "
                "Authority. If there is network evidence too, treat it as a cyberattack as well and report to BruCERT.",
}


MODES = ("permanent", "transient", "intermittent")
