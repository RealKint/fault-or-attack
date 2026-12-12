"""What an answer rests on, what else could cause it, and what to check next. Kept separate from the verdict score.

By Azhan (codex/prototype-evidence, 2 Dec 2026), extended on 12 Dec 2026 to the answers added since (alarm
suppression, password guessing, HUMAN). The point: a verdict is an investigation lead, not a confirmation. A recorded
foreign write is strong evidence; "a fault began soon after a new device appeared" is suspicion from timing. The
incident report (admin/report.py) shows this beside every answer.
"""

from __future__ import annotations

from .signals import coverage

# Plain words for the report.
BASIS_TEXT = {
    "no_verdict": "No rule fired",
    "contextual_suspicion": "Suspicion from timing and context",
    "recorded_foreign_write": "A recorded write from a host that is not the controller",
    "recorded_dcs_log": "The control system's own security log",
    "maintenance_context": "A symptom during open maintenance with a quiet network",
    "insufficient_evidence": "Not enough evidence for a firm answer",
    "no_monitored_ot_anomaly": "No effect detected in the monitored plant signals",
    "matching_signal_pattern": "The readings match the known pattern for this answer",
}

CONFIDENCE_NOTE = "High/Medium/Low describes agreement between rule families; it is not a measured probability."


def explain(verdict, record) -> dict:
    """Describe what an answer establishes without pretending confidence is probability. `verdict` needs label,
    culprit and reason; `record` is the reading whose inputs are described (coverage)."""
    inputs = coverage(record)
    result = {"coverage": inputs, "basis": "no_verdict", "alternatives": [], "next_checks": [],
              "confidence_note": CONFIDENCE_NOTE}
    if inputs["status"] == "limited":
        result["next_checks"].append("Restore the missing inputs before using their absence to rule out a cause.")
    if verdict is None:
        result["summary"] = ("No rule fired on the available inputs. This does not prove the plant is safe or attack-free."
                             if inputs["status"] == "available" else
                             "Monitoring is limited. Some checks cannot run; no verdict is not an all-clear.")
        result["basis_text"] = BASIS_TEXT["no_verdict"]
        return result
    result["summary"] = verdict.reason
    culprit = verdict.culprit
    if culprit in ("Disguised attack", "Attack spreading from office IT", "On-site tampering or theft",
                   "Product theft", "Seal opened after unplanned access"):
        result["basis"] = "contextual_suspicion"
        result["alternatives"] = ["A legitimate device or visit followed by an unrelated equipment failure."]
        result["next_checks"] += ["Confirm device ownership or site access against the work order.",
                                  "Compare command logs and a field inspection before assigning intent."]
        result["summary"] = "Suspected cause based on timing and context. " + verdict.reason
    elif culprit in ("Command injection", "Unauthorised seal control"):
        result["basis"] = "recorded_foreign_write"
        result["alternatives"] = ["An authorised maintenance tool missing from the controller allowlist."]
        result["next_checks"].append("Identify the sender and verify its authorisation; preserve the original command log.")
    elif culprit in ("Alarm suppression", "Password guessing on the DCS"):
        result["basis"] = "recorded_dcs_log"
        result["alternatives"] = (["An authorised engineer whose shelve was not logged against their account."]
                                  if culprit == "Alarm suppression" else
                                  ["A misconfigured client or script retrying an old password."])
        result["next_checks"].append("Find the machine and account in the DCS log; confirm with the engineers before "
                                     "assigning intent, and preserve the log.")
    elif verdict.label == "HUMAN":
        result["basis"] = "maintenance_context"
        result["alternatives"] = ["The equipment failing on its own during maintenance.",
                                  "An insider in the crew acting by hand."]
        result["next_checks"].append("Confirm with the crew; if nobody touched it, isolate the equipment at its breaker.")
    elif verdict.label == "UNKNOWN":
        result["basis"] = "insufficient_evidence"
        result["alternatives"] = ["Equipment failure, measurement error or deliberate interference."]
        result["next_checks"].append("Field-check the real level or seal position and inspect independent readings.")
    elif verdict.label == "IT":
        result["basis"] = "no_monitored_ot_anomaly"
        result["alternatives"] = ["An attack outside the monitored signals or too subtle for the current checks."]
        result["next_checks"].append("Use the site's incident process and independent safety checks to decide whether to operate.")
    else:
        result["basis"] = "matching_signal_pattern"
        result["alternatives"] = ["A different fault or a coordinated attack can mimic the same signal pattern."]
        result["next_checks"].append("Verify the named component and compare with an independent measurement.")
    result["basis_text"] = BASIS_TEXT[result["basis"]]
    return result
