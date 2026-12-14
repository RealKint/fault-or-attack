"""Review observed readings up to an alarm, separately from its exact detector result."""
from __future__ import annotations


def _source_episode(samples, anchor):
    """Bound this occurrence by clears of the same source code on the same run."""
    def key(sample):
        meta = sample["metadata"]
        return meta["alarm_code"] or meta["source_alarm"]

    code = key(anchor)
    start = samples[0]["t"]
    times = []
    clear = None
    for s in samples:
        if key(s) != code:
            continue
        t = s["t"]
        if s["metadata"]["alarm_state"] == "clear":
            if t < anchor["t"]:
                start = t + 1
            else:
                clear = t
                break
        elif t >= anchor["t"]:
            times.append(t)
    return start, {"times": times, "clear": clear}


def _write_check(rows):
    writes = [s for s in rows if s["unknown_writes"]]
    if not writes:
        return
    count = sum(s["unknown_writes"] for s in writes)
    times = [s["t"] for s in writes]
    ties = [s["t"] for s in writes if s["new_devices"]]
    observation = (f"{count} outside write{'s' if count != 1 else ''} recorded in "
                   f"{len(times)} sample{'s' if len(times) != 1 else ''}.")
    uncertainty = "The sender and intent are unknown. An approved tool or an operator mistake could explain this."
    if ties:
        observation += f" A new device appears in the same sample at {ties[0]} s."
        uncertainty = "The log cannot establish order or identify the sender. An approved tool could also write."
    return dict(kind="outside_write", times=times, count=count, device_ties=ties,
                observation=observation, uncertainty=uncertainty, team="Controls and maintenance",
                next_check="Identify the sender in the command log and check authorisation against the work record.")


def _motor_check(rows, *, reference=False):
    # A gap, agreement or command reversal ends a continuous discrepancy.
    span = []
    for s in rows:
        if (s["pump_cmd"] is not None and s["pump_feedback"] is not None
                and s["pump_cmd"] != s["pump_feedback"]):
            if span and (s["t"] != span[-1]["t"] + 1 or s["pump_cmd"] != span[-1]["pump_cmd"]):
                span = []
            span.append(s)
    last = rows[-1]
    late = [s for s in rows if (s["metadata"]["feedback_age_ms"] or 0) >= 1000
            and s["pump_feedback"] is not None]
    if not span and not late:
        return
    when = "at the selected sample" if reference else "at the alarm"
    observation = ""
    times = []
    if span:
        times = [s["t"] for s in span]
        observation = ("Command on, feedback stopped" if span[-1]["pump_cmd"] else "Command off, feedback running")
        observation += f" for {len(times)} consecutive samples." if len(times) > 1 else " for one sample."
        if times[-1] != last["t"]:
            observation += (f" The signals agree {when}." if None not in (last["pump_cmd"], last["pump_feedback"])
                            else f" The comparison is unavailable {when}.")
        elif any(f["culprit"] == "Pump failure" for f in last["findings"]):
            return dict(kind="pump_response", times=times, observation=observation,
                        uncertainty="A pump fault fits. A faulty feedback contact could also report a stopped motor.",
                        team="Maintenance and instrumentation",
                        next_check="Verify motor power and compare independent flow with the command and feedback.")
    uncertainty = "The feedback may be late. The motor state still needs independent confirmation."
    next_check = "Compare measurement and arrival times on a shared clock, then check independent flow."
    if late and (not span or late[-1]["t"] >= span[0]["t"]):
        s = late[-1]
        times = sorted(set(times + [s["t"]]))
        age = s["metadata"]["feedback_age_ms"]
        observation = (observation + f' At {s["t"]} s, feedback arrived {age} ms after measurement.').strip()
        uncertainty = f"The timestamps establish a delay. They cannot confirm the motor state {when}."
        next_check = "Compare the original motor log with an independent flow reading during the delay."
    return dict(kind="feedback_timing", times=times, observation=observation, uncertainty=uncertainty,
                team="Instrumentation", next_check=next_check)


def _work_check(rows):
    # Refer to transitions and initial observations. An open order alone cannot
    # authorise a specific action or identify who was present.
    bypass = next((i for i in reversed(range(len(rows))) if rows[i]["bypass"]), None)
    if bypass is None:
        return
    while bypass > 0 and rows[bypass-1]["bypass"]:
        bypass -= 1
    t = rows[bypass]["t"]
    times = [t]
    observation = f"Overfill trip bypass on at {t} s."
    if rows[bypass]["work_order"]:
        job = bypass
        while job > 0 and rows[job-1]["work_order"]:
            job -= 1
        if job < bypass:
            times.insert(0, rows[job]["t"])
        observation = f'Work order open at {rows[job]["t"]} s. ' + observation
    elif rows[bypass]["work_order"] is None:
        observation += " Work order status unavailable at that time."
    else:
        observation += " No open work order recorded at that time."
    return dict(kind="work_context", times=times, observation=observation,
                uncertainty="The work flag cannot confirm who acted or whether the job covered this equipment.",
                team="Operations and maintenance",
                next_check="Check the job scope, equipment tag and time against the permit and shift log.")


def _finding_check(review, culprit, rows):
    assessment = review["assessment"]
    if culprit == "Monitoring incomplete":
        return dict(kind="input_coverage", times=[review["anchor"]], team="Instrumentation",
                    observation=assessment["summary"],
                    uncertainty="The missing channels may hide a separate problem.",
                    next_check="Compare the missing channels with the original recording and its column mapping.")
    if culprit == "Disguised attack":
        rules = rows[-1]["rules"]
        context = next((r for r in rules if r["rule"] in ("network_context", "office_context")
                        and r["observation"] == culprit), None)
        if context:
            event = next((s for s in rows if s["plant_t"] == context["from_tick"]), None)
            if event and event["t"] < review["anchor"]:
                device = context["rule"] == "network_context"
                name = "A new device" if device else "An office IT alert"
                return dict(kind="context", times=[event["t"], review["anchor"]], team="Controls and maintenance",
                            observation=f'{name} was recorded at {event["t"]} s. The detector flagged an equipment '
                                        f'change at {review["anchor"]} s.',
                            uncertainty="Timing alone cannot establish interference. An unrelated equipment or sensor fault fits too.",
                            next_check=("Check device ownership against approved work and verify the equipment readings independently."
                                        if device else "Compare the IT alert with the control logs and independent equipment readings."))
    team = "Operations and maintenance" if assessment["basis"] == "contextual_suspicion" else "Operations"
    return dict(kind="finding", times=[review["anchor"]], team=team, observation=assessment["summary"],
                uncertainty=" ".join(assessment["alternatives"]), next_check=" ".join(assessment["next_checks"]))


def investigate(review):
    """Use the frozen capture only. Later events can describe repeats, never change advice at onset."""
    samples = review["samples"]
    through = review["anchor"]
    anchor = next(s for s in samples if s["t"] == through)
    start, episode = samples[0]["t"], None
    if review["label"] == "SOURCE":
        start, episode = _source_episode(samples, anchor)
    rows = [s for s in samples if start <= s["t"] <= through]
    reference = review["label"] == "REFERENCE"
    checks = [check for check in (_write_check(rows), _motor_check(rows, reference=reference), _work_check(rows)) if check]
    # Give priority to observations at the alarm. Keep independent lines of enquiry.
    checks.sort(key=lambda c: c["times"][-1], reverse=True)
    if anchor["findings"]:
        culprit = anchor["findings"][0]["culprit"] if episode or reference else review["title"]
        tailored = {"Command injection": "outside_write", "Pump failure": "pump_response",
                    "Check motor feedback timing": "feedback_timing",
                    "Unauthorised pump control": "feedback_timing",
                    "Safety bypass without a work order": "work_context"}
        kind = tailored.get(culprit)
        if any(c["kind"] == kind for c in checks):
            checks.sort(key=lambda c: c["kind"] != kind)
        elif culprit != "Monitoring incomplete" or not episode:
            checks.insert(0, _finding_check(review, culprit, rows))
    if not checks and episode:
        checks.append(dict(kind="source_alarm", times=[through], observation="The source recorded an alarm.",
                           uncertainty="The alarm alone cannot establish the cause.", team="Operations",
                           next_check="Check the source alarm history for repeats and a clear. Verify the equipment log."))
    if not checks and reference:
        checks.append(dict(kind="reference", times=[through], observation="This is a review point in the recording.",
                           uncertainty="The selected time alone does not establish a fault or an attack.", team="Operations",
                           next_check="Compare this sample with the operator log and the readings immediately before it."))
    return {"from": start, "through": through, "checks": checks, "source_episode": episode}
