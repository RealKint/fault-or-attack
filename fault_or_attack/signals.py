"""Input availability: which readings were really measured, and which inputs each detector check needs.

Ported from Azhan's codex/prototype-evidence branch (2 Dec 2026). The idea: a missing value is not evidence of a
healthy input. A recording with no network log cannot show the network was quiet; one with no motor-feedback column
cannot show the motor followed its command. So for recorded and live data (Record.observed_fields is set) a check runs
only when every input it needs was really measured, and when essential inputs are missing the detector says
UNKNOWN "Monitoring incomplete" instead of staying silent. Simulated plants measure everything (observed_fields is
None), so their behaviour, and every published score, is unchanged.
"""

from __future__ import annotations


SIGNAL_GROUPS = {
    "Level": ("sensor",),
    "Independent witness": ("sensor_b", "switch_high", "switch_low"),
    "Pump control": ("pump_cmd", "pump_feedback", "power_ok"),
    "Water balance": ("sensor", "pump_feedback", "outflow"),
    "Network": ("packets", "unknown_writes", "new_devices"),
    "Site access": ("door", "work_order", "tamper"),
    "Rig seal": ("seal_cmd", "seal_open"),
}

# Without these the detector cannot judge the plant at all; with any missing it says "Monitoring incomplete" when
# nothing stronger is found.
ESSENTIAL = ("sensor", "pump_cmd", "pump_feedback", "outflow", "power_ok", "packets", "new_devices", "unknown_writes")


def has_signals(record, *names: str) -> bool:
    """True when every named input was measured this second. A level reading may be an explicit "no message" (None):
    the link-loss rule needs to see that observation, so sensor and sensor_b count as measured even when None."""
    fields = record.observed_fields
    return all((fields is None or name in fields) and
               (getattr(record, name) is not None or name in ("sensor", "sensor_b")) for name in names)


def missing_essentials(record) -> list[str]:
    return [name for name in ESSENTIAL if not has_signals(record, name)]


def coverage(record) -> dict:
    groups = []
    for name, fields in SIGNAL_GROUPS.items():
        missing = [f for f in fields if not has_signals(record, f) or getattr(record, f) is None]
        groups.append({"name": name, "status": "available" if not missing else "limited",
                       "missing": missing, "optional": name == "Rig seal"})
    return {"status": "available" if all(g["status"] == "available" for g in groups if not g["optional"]) else "limited",
            "groups": groups,
            "note": "Availability describes recorded inputs, not proof that a sensor is accurate or secure."}


# Minimum inputs for each check. History is checked too (detector._ready), so a blank cell cannot be replaced by a
# normal value and later used as evidence. Event-triggered rules (decoy, blocked attempts) can never fire on a missing
# count, because a missing count reads as 0; they are listed with the count they read.
RULE_INPUTS = {
    "_site_switches": ("work_order",),
    "_physical_damage": ("power_ok", "gas_alarm", "bund"),
    "_power": ("power_ok",),
    "_network": ("sensor", "power_ok", "packets"),
    "_it_spread": ("it_alert", "new_devices"),
    "_alarm_suppression": ("alarm_shelved", "shelve_authorised"),
    "_foreign_writes": ("unknown_writes",),
    "_seal_position": ("seal_cmd", "seal_open"),
    "_pump_without_command": ("pump_cmd", "pump_feedback", "power_ok"),
    "_valve_tracking": ("valve_cmd", "valve_pos", "power_ok"),
    "_control_law": ("sensor", "sensor_b", "valve_cmd", "probe", "power_ok"),
    "_replay": ("sensor",),
    "_probe_echo": ("sensor", "pump_feedback", "outflow", "probe"),
    "_ignores_valve": ("sensor", "pump_feedback", "outflow", "valve_pos"),
    "_physics_violation": ("sensor", "pump_feedback", "outflow"),
    "_hardwired_witness": ("sensor", "pump_feedback", "outflow"),
    "_pump_no_run": ("pump_cmd", "pump_feedback", "power_ok"),
    "_outflow_high": ("outflow",),
    "_flatline": ("sensor",),
    "_freezing": ("sensor",),
    "_drift_vs_backup": ("sensor", "sensor_b"),
    "_mass_balance": ("sensor", "pump_feedback", "outflow"),
    "_slow_balance": ("sensor", "pump_feedback", "outflow", "bund"),
    "_wall_thinning": ("wall",),
    "_water_layer": ("interface",),
    "_bund_leak": ("bund", "gas_alarm", "work_order"),
    "_decoy_contact": ("decoy_hits",),
    "_password_guessing": ("blocked_logins",),
    "_blocked_attempt": (),
    "_it_only": ("sensor", "sensor_b", "pump_feedback", "outflow", "power_ok",
                 "packets", "new_devices", "unknown_writes", "it_alert"),
}

# Network inputs: without all of them, "nothing happened on the network" is unknown, not quiet.
NETWORK_INPUTS = ("new_devices", "unknown_writes")
