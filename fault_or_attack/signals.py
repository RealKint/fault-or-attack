"""Input availability shared by playback, detector checks and evidence reports."""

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

# A missing value is not evidence of a healthy input. A level column can explicitly
# report no message (None); the link-loss rule needs to see that observation.
def has_signals(record, *names: str) -> bool:
    fields = record.observed_fields
    return all((fields is None or name in fields) and
               (getattr(record, name) is not None or name in ("sensor", "sensor_b")) for name in names)


def coverage(record) -> dict:
    groups = []
    for name, fields in SIGNAL_GROUPS.items():
        missing = [f for f in fields if not has_signals(record, f) or getattr(record, f) is None]
        groups.append({"name": name, "status": "available" if not missing else "limited",
                       "missing": missing, "optional": name == "Rig seal"})
    return {"status": "available" if all(g["status"] == "available" for g in groups if not g["optional"]) else "limited",
            "groups": groups,
            "note": "Availability describes recorded inputs, not proof that a sensor is accurate or secure."}


# Minimum inputs for each check. History is checked too, so a blank cell cannot be
# replaced by a normal value and later used as evidence. Simulation records retain
# the original path; their observed_fields is None.
RULE_INPUTS = {
    "_site_switches": ("work_order",),
    "_physical_damage": ("power_ok", "gas_alarm", "bund"),
    "_power": ("power_ok",),
    "_network": ("sensor", "power_ok", "packets"),
    "_it_spread": ("it_alert", "new_devices"),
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
    "_it_only": ("sensor", "sensor_b", "pump_feedback", "outflow", "power_ok",
                 "packets", "new_devices", "unknown_writes", "it_alert"),
}
