"""Operator-facing limits and follow-up checks, kept separate from the verdict score."""

from __future__ import annotations

from .signals import coverage


def explain(verdict, record, *, evidence_only=False) -> dict:
    """Describe what an answer establishes without pretending confidence is probability."""
    inputs = coverage(record)
    result = {"coverage": inputs, "basis": "no_verdict", "alternatives": [], "next_checks": [],
              "confidence_note": "High/Medium/Low describes agreement between rule families; it is not a measured probability."}
    if evidence_only:
        result.update(basis="recorded_only", summary="Evidence only. The detector did not run.",
                      confidence_note="No fault or attack classification was attempted.",
                      next_checks=["Compare the recorded changes with the original equipment and work logs."])
        return result
    if inputs["status"] == "limited":
        result["next_checks"].append("Restore the missing inputs before using their absence to rule out a cause.")
    if verdict is None:
        result["summary"] = ("No rule fired on the available inputs. This does not prove the plant is safe or attack-free."
                             if inputs["status"] == "available" else
                             "Monitoring is limited. Some checks cannot run; no verdict is not an all-clear.")
        return result
    result["summary"] = verdict.reason
    culprit = verdict.culprit
    if culprit == "Check motor feedback timing":
        result["basis"] = "feedback_timing"
        result["alternatives"] = ["Delayed feedback, a contact fault or an unexpected motor state."]
        result["next_checks"].append("Ask instrumentation to compare source timestamps and an independent flow reading.")
    elif culprit in ("Disguised attack", "Attack spreading from office IT", "On-site tampering or theft",
                   "Product theft", "Seal opened after unplanned access"):
        result["basis"] = "contextual_suspicion"
        result["alternatives"] = ["A legitimate device or visit followed by an unrelated equipment failure."]
        result["next_checks"] += ["Confirm device ownership or site access against the work order.",
                                  "Compare command logs and a field inspection before assigning intent."]
        result["summary"] = "Suspected cause based on timing and context. " + verdict.reason
    elif culprit in ("Command injection", "Unauthorised seal control"):
        result["basis"] = "recorded_foreign_write"
        result["alternatives"] = ["An authorised maintenance tool missing from the controller allowlist or operator error."]
        result["next_checks"].append("Identify the sender and verify its authorisation against the original command log.")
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
