"""Operator-facing limits and follow-up checks, kept separate from the verdict score."""

from __future__ import annotations

from .signals import coverage


def explain(verdict, record) -> dict:
    """Describe what an answer establishes without pretending confidence is probability."""
    inputs = coverage(record)
    result = {"coverage": inputs, "basis": "no_verdict", "alternatives": [], "next_checks": [],
              "confidence_note": "High/Medium/Low describes agreement between rule families; it is not a measured probability."}
    if inputs["status"] == "limited":
        result["next_checks"].append("Restore the missing inputs before using their absence to rule out a cause.")
    if verdict is None:
        result["summary"] = ("No rule fired on the available inputs. This does not prove the plant is safe or attack-free."
                             if inputs["status"] == "available" else
                             "Monitoring is limited. Some checks cannot run; no verdict is not an all-clear.")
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
    return result
