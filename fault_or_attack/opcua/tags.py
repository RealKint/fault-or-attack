"""Tag names: what the simulated DCS publishes, and how the reader finds each reading.

The names follow plant tagging (ISA-5.1), the way a real DCS would show them: LIT = level indicator/transmitter,
FIT = flow, LSHH / LSLL = high-high / low-low level switch, FCV = flow control valve, P = pump, LIC = level
controller. ".PV" is the process value, ".SP" a setpoint, ".OP" a controller output.

A tag map links our field names (the same columns as a historian CSV) to OPC UA node ids:
    {"sensor": "nsu=urn:fault-or-attack:dcs;s=T101.LIT101.PV", "pump_cmd": "ns=3;s=TK101_PUMP_RUN_CMD", ...}
"nsu=<namespace URI>;" is resolved to the server's namespace number when the reader connects, so the map does not
depend on the order a server registers its namespaces. For a real DCS, write a map with the site's own node ids.
"""

from __future__ import annotations

import json
from pathlib import Path

from ..admin.sources import VISIBLE_FIELDS

NAMESPACE = "urn:fault-or-attack:dcs"
TANK = "T101"

# Readings the console needs: our field -> (DCS tag, OPC UA type, what it is)
PROCESS_TAGS: dict[str, tuple[str, str, str]] = {
    "sensor":        ("T101.LIT101.PV", "Double", "tank level, sensor A (%)"),
    "sensor_b":      ("T101.LIT102.PV", "Double", "tank level, backup sensor B (%)"),
    "outflow":       ("T101.FIT101.PV", "Double", "metered outflow (% of the tank per second)"),
    "pump_cmd":      ("T101.P101.CMD", "Boolean", "what the controller tells the pump"),
    "pump_feedback": ("T101.P101.RUN", "Boolean", "pump really running (motor current)"),
    "switch_high":   ("T101.LSHH101.PV", "Boolean", "hard-wired high-high float switch"),
    "switch_low":    ("T101.LSLL101.PV", "Boolean", "hard-wired low-low float switch"),
    "power_ok":      ("T101.PWR.OK", "Boolean", "instrument power healthy"),
    "valve_cmd":     ("T101.FCV101.OP", "Double", "valve command (%), realistic plant"),
    "valve_pos":     ("T101.FCV101.PV", "Double", "valve position (%), realistic plant"),
    "alarm_shelved": ("T101.ALM.LEVEL.SHELVED", "Boolean", "tank level alarms shelved (writable: shelve / unshelve)"),
    "shelve_authorised": ("T101.ALM.LEVEL.SHELVE_AUTH", "Boolean",
                          "set by the DCS itself: the current shelve was done by an authorised engineer account"),
}

# Tags an operator (or an intruder) can write. The reader never writes anything.
FORCE_TAG = "T101.P101.FORCE"     # hand override: ON runs the pump whatever the controller says
FILL_TAG = "T101.LIC101.SP"       # level setpoint (realistic plant) / pump stops above this (simple plant), in %
CLOCK_TAG = "T101.CLOCK"          # the DCS's second counter: a heartbeat
SHELVE_TAG = PROCESS_TAGS["alarm_shelved"][0]   # alarm shelving: TRUE hides the tank's high and low level alarms
# A real DCS keeps alarm shelving in its alarm system (OPC UA Part 9, Alarms & Conditions, has a shelving state for
# each alarm) with an audit trail of who shelved what. Here it is one Boolean, plus the DCS's own verdict on who did it.

# The DCS's own security counters (its audit log, as numbers). Each is a running total since the DCS started; the
# reader turns it into "how many this second". A real DCS may publish these under other names, or not at all.
SECURITY_TAGS: dict[str, tuple[str, str]] = {
    "blocked_logins": ("DCS.SEC.REFUSED_LOGINS", "logins turned away (no encryption, no account, wrong password)"),
    "blocked_writes": ("DCS.SEC.REFUSED_WRITES", "writes turned away (an account that may only read)"),
    "unknown_writes": ("DCS.SEC.UNAUTH_WRITES", "writes ACCEPTED from someone who is not an authorised engineer "
                                                "account or engineering workstation"),
}
# The DCS's load: requests it has answered since it started. The reader turns it into network traffic (minus its
# own requests), so a flood of requests shows up the way a flood of Modbus packets does.
DIAG_TAGS: dict[str, tuple[str, str]] = {
    "requests": ("DCS.DIAG.REQUESTS", "read requests answered since the DCS started"),
}
COUNTER_FIELDS = set(SECURITY_TAGS) | set(DIAG_TAGS)

NOT_FROM_A_DCS = {"tick", "packets", "new_devices", "decoy_hits", "decoy_writes"}


def node_id(tag: str) -> str:
    return f"nsu={NAMESPACE};s={tag}"


def default_map() -> dict[str, str]:
    """The tag map for our own simulated DCS: the process readings and its security counters."""
    m = {field: node_id(tag) for field, (tag, _, _) in PROCESS_TAGS.items()}
    m.update({field: node_id(tag) for field, (tag, _) in {**SECURITY_TAGS, **DIAG_TAGS}.items()})
    return m


def parse_tag_map(text: str | None) -> dict[str, str] | None:
    """--opcua-tags: a .json file, or pairs like  sensor=ns=3;s=TK101_LVL,pump_cmd=ns=3;s=TK101_P_CMD"""
    if not text:
        return None
    if text.lower().endswith(".json") or Path(text).is_file():
        data = json.loads(Path(text).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError(f"{text}: the tag map must be a JSON object of field -> node id")
        mapping = {str(k): str(v) for k, v in data.items()}
    else:
        mapping = {}
        for part in text.split(","):
            ours, sep, node = part.partition("=")
            if not sep or not ours.strip() or not node.strip():
                raise ValueError(f"--opcua-tags wants field=nodeid pairs separated by commas, got {part!r}")
            mapping[ours.strip()] = node.strip()
    check_tag_map(mapping)
    return mapping


def check_tag_map(mapping: dict[str, str]) -> None:
    allowed = (set(VISIBLE_FIELDS) - NOT_FROM_A_DCS) | set(DIAG_TAGS)
    unknown = sorted(set(mapping) - allowed)
    if unknown:
        raise ValueError(f"unknown field(s) in the tag map: {', '.join(unknown)}. Allowed: {', '.join(sorted(allowed))}")
    if "sensor" not in mapping:
        raise ValueError("the tag map needs 'sensor' (sensor A's level in %)")
