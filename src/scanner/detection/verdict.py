"""Policy layer. Score is evidence; verdict is a decision.
UNKNOWN is structural: incomplete analysis can never become LOW.
Analyst verdicts are versioned history — 'benign' never silently allows."""
from __future__ import annotations

from .scoring import score_findings

POLICY_VERSION = "0.1.0"
HIGH_THRESHOLD = 75
REVIEW_THRESHOLD = 20


def assess(findings, static_status, analyst=None) -> dict:
    score, breakdown = score_findings(findings)
    base = {"score": score, "breakdown": breakdown}

    if static_status != "completed":
        return {**base, "verdict": "unknown", "level": "unknown",
                "reason": "Static analysis incomplete — fail-closed. UNKNOWN is not CLEAN."}

    if analyst and analyst["verdict"] == "malicious":
        return {**base, "verdict": "high", "level": "high",
                "reason": f"Analyst-confirmed malicious ({analyst['created_at']}, "
                          f"rules {analyst['rules_version']}). Policy override."}

    if score >= HIGH_THRESHOLD:
        verdict = "high"
        reason = f"Score {score} >= {HIGH_THRESHOLD}: multiple strong indicators."
    elif score >= REVIEW_THRESHOLD:
        verdict = "review"
        reason = f"Score {score}: indicators require investigation."
    else:
        verdict = "low"
        reason = "No significant findings. Not proof of safety."

    if analyst and analyst["verdict"] == "benign":
        reason += (f" Analyst reviewed benign under rules {analyst['rules_version']}; "
                   "reassessed under current rules — no permanent override.")
    return {**base, "verdict": verdict, "level": verdict, "reason": reason}
