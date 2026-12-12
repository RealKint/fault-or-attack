"""Offline two-tank planning model for the proposed rig. Every verdict comes from the Python detector.

By Azhan (codex/prototype-evidence, 2 Dec 2026); renamed from rig.py so it does not clash with the live runlinc rig
link (fault_or_attack/rig.py). A main tank, a reservoir, a return pump, a connecting seal with a reed switch, and a
spill tray. Volumes are litres, flow is litres/second, tanks have equal constant cross-sections. This is a planning
model, not calibrated hardware: the capacities and flow coefficients are assumptions. Ground truth is exported
separately and is never passed to the detector as an input.

    python "FAULT OR ATTACK.py" --rig-model reports/rig_model.json
"""

from __future__ import annotations

import json
import math
import random
from dataclasses import asdict
from pathlib import Path

from .admin.sources import VISIBLE_FIELDS
from .config import Config
from .detector import FaultOrAttackDetector
from .plant import Record, screen_alarm


CASES = {
    "normal": "Normal running, seal closed",
    "leak": "Main-tank leak into the tray",
    "manual": "Seal forced open after unplanned access",
    "command": "Foreign write opens the seal",
    "unexplained": "Seal opens with no corroborating access or network event",
    "planned": "Controller opens the seal under a work order",
    "stuck": "Seal stays closed when the controller asks it to open",
}


def run_rig(case: str, ticks: int = 180, inject_at: int = 40, seed: int = 1,
            capacity_l: float = 2.0) -> dict:
    """Run a construction-plan scenario and return measured inputs, verdicts and mass accounting."""
    if case not in CASES:
        raise ValueError(f"Unknown rig case {case!r}; choose from {', '.join(CASES)}")
    if not math.isfinite(capacity_l) or capacity_l <= 0:
        raise ValueError("capacity_l must be a finite positive number")
    cfg = Config(ticks=ticks, inject_at=inject_at, start_level=55, demand=0, pump_flow=3,
                 pump_on_below=45, pump_off_above=55, probe=False, sensor_noise=0.03)
    rng = random.Random(seed)
    detector = FaultOrAttackDetector(cfg)
    # Percentages below are converted from physical volumes; they are not extra water.
    main, reservoir, tray = 0.55 * capacity_l, 0.50 * capacity_l, 0.0
    initial_volume = main + reservoir
    pump_on = False
    frames = []
    first = None
    max_mass_error = 0.0
    for tick in range(ticks):
        active = tick >= inject_at
        seal_cmd = active and case in ("planned", "stuck")
        seal_open = active and case in ("manual", "command", "unexplained", "planned")
        work_order = active and case == "planned"
        level = 100 * main / capacity_l
        # The construction plan interlocks the pump while the seal is open. This
        # switch is independent of the normal network command path in the model.
        if seal_open or reservoir <= 0 or level >= cfg.pump_off_above:
            pump_on = False
        elif level < cfg.pump_on_below:
            pump_on = True
        pump_l = min(reservoir, capacity_l * cfg.pump_flow / 100) if pump_on else 0.0
        # A gravity connection transfers only downhill and cannot remove more than
        # is present or overfill the receiving tank in one step.
        head = max(0.0, (main - reservoir) / capacity_l)
        transfer_l = min(main, capacity_l - reservoir, 0.06 * math.sqrt(head)) if seal_open else 0.0
        leak_l = min(main - transfer_l, 0.012 * capacity_l) if active and case == "leak" else 0.0
        sensor = max(0.0, min(100.0, level + rng.uniform(-cfg.sensor_noise, cfg.sensor_noise)))
        sensor_b = max(0.0, min(100.0, level + rng.uniform(-cfg.sensor_noise, cfg.sensor_noise)))
        alarm = screen_alarm(sensor, True, False, False, True, cfg)
        rec = Record(tick=tick, level=level, sensor=sensor, sensor_b=sensor_b,
                     pump_cmd=pump_on, pump_flow=pump_l > 0, pump_feedback=pump_l > 0,
                     outflow=100 * transfer_l / capacity_l, packets=cfg.normal_packets,
                     unknown_writes=int(case == "command" and tick == inject_at), new_devices=0,
                     probe=False, power_ok=True, valve_cmd=None, valve_pos=None, valve_real=None,
                     switch_high=level >= 99.5, switch_low=level <= 0.5,
                     duty=float(pump_on), run_duty=float(pump_l > 0), fault_active=active,
                     tone="ok", status="Planning model", screen_alarm=alarm,
                     door=case == "manual" and tick == inject_at - 5, work_order=work_order,
                     bund=100 * tray / capacity_l, seal_cmd=seal_cmd, seal_open=seal_open)
        verdict = detector.observe(rec)
        if verdict is not None and verdict.label != "UNKNOWN" and first is None:
            first = {"tick": tick, "label": verdict.label, "culprit": verdict.culprit}
        hidden = {"main_l": main, "reservoir_l": reservoir, "tray_l": tray,
                  "main_percent": level, "reservoir_percent": 100 * reservoir / capacity_l}
        measured = {name: getattr(rec, name) for name in VISIBLE_FIELDS if name != "tick"}
        frames.append({"tick": tick, "inputs": measured, "simulation_truth": hidden,
                       "verdict": asdict(verdict) if verdict else None})
        main += pump_l - transfer_l - leak_l
        reservoir += transfer_l - pump_l
        tray += leak_l
        overflow = max(0.0, main - capacity_l)
        main -= overflow
        tray += overflow
        max_mass_error = max(max_mass_error, abs(main + reservoir + tray - initial_volume))
    return {"case": case, "name": CASES[case], "seed": seed, "inject_at": inject_at,
            "detector_config": asdict(cfg),
            "parameters": {"tank_capacity_l": capacity_l, "pump_l_per_s": capacity_l * cfg.pump_flow / 100,
                           "leak_l_per_s": 0.012 * capacity_l, "gravity_coefficient_l_per_s": 0.06},
            "first_firm_verdict": first, "max_mass_error_l": max_mass_error, "frames": frames}


def export_rig(path: str | Path, ticks: int = 180, inject_at: int = 40, seed: int = 1) -> dict:
    result = {"schema_version": 1, "verdict_source": "fault_or_attack.detector.FaultOrAttackDetector",
              "scope": "Uncalibrated two-tank planning model. No physical hardware validation.",
              "assumptions": ["Equal tank capacities and constant cross-sections.",
                              "Gravity transfer is one-way from a higher main tank to the reservoir.",
                              "Pump interlock uses independent seal-position feedback.",
                              "Sensor B, reed switch and network-event inputs are trusted in these cases.",
                              "Flow readings and authorisation events are idealised; they need a real source later."],
              "cases": {case: run_rig(case, ticks, inject_at, seed) for case in CASES}}
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(result, allow_nan=False, separators=(",", ":")) + "\n", encoding="utf-8")
    return result
