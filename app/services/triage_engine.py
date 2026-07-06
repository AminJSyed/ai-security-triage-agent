import json
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parents[2]
HISTORY_FILE = BASE_DIR / "data" / "historical_decisions.json"

MOCK_KEV_CVES = {
    "CVE-2024-3094"
}

SEVERITY_SCORE = {
    "CRITICAL": 40,
    "HIGH": 30,
    "MEDIUM": 20,
    "LOW": 10,
    "INFO": 5
}


def load_history():
    if not HISTORY_FILE.exists():
        return []

    with open(HISTORY_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def build_fingerprint(finding):
    tool = finding.get("tool", "").lower()
    title = finding.get("title", "").lower()
    asset = finding.get("asset", "").lower()

    return f"{tool}|{title}|{asset}"


def find_historical_match(finding):
    fingerprint = build_fingerprint(finding)
    history = load_history()

    for item in history:
        if item.get("fingerprint") == fingerprint:
            return item

    return None


def calculate_risk_score(finding, historical_match):
    severity = finding.get("severity", "INFO").upper()
    score = SEVERITY_SCORE.get(severity, 5)

    if finding.get("environment") == "prod":
        score += 15

    if finding.get("internet_exposed") is True:
        score += 15

    if finding.get("cve"):
        score += 10

    if finding.get("cve") in MOCK_KEV_CVES:
        score += 20

    if historical_match:
        previous = historical_match.get("previous_decision")

        if previous == "false_positive":
            score -= 20

        if previous == "accepted_risk":
            score -= 10

        if previous == "true_positive":
            score += 15

    return max(0, min(score, 100))


def recommend_action(finding, score, historical_match):
    if historical_match:
        previous = historical_match.get("previous_decision")

        if previous == "false_positive":
            return "manual_review_possible_false_positive"

        if previous == "accepted_risk" and score < 50:
            return "keep_as_accepted_risk_review_later"

        if previous == "true_positive":
            return "prioritize_review"

    if score >= 80:
        return "urgent_human_review"

    if score >= 60:
        return "review_required"

    if score >= 40:
        return "triage_backlog"

    return "low_risk_monitor"


def generate_summary(finding, score, action, historical_match):
    title = finding.get("title")
    severity = finding.get("severity")
    asset = finding.get("asset")
    environment = finding.get("environment")
    cve = finding.get("cve")

    summary = (
        f"{title} was reported with severity {severity} on asset {asset} "
        f"in {environment} environment. The calculated risk score is {score}. "
    )

    if cve:
        summary += f"The finding is linked to {cve}. "

    if finding.get("internet_exposed"):
        summary += "The affected asset is marked as internet-exposed. "

    if historical_match:
        previous = historical_match.get("previous_decision")
        reason = historical_match.get("reason")
        clean_reason = reason.rstrip(".")
        summary += (
            f"A historical match was found with previous decision "
            f"'{previous}'. Reason: {clean_reason}. "
        )

    summary += f"Recommended action: {action}."

    return summary


def triage_finding(finding):
    historical_match = find_historical_match(finding)
    score = calculate_risk_score(finding, historical_match)
    action = recommend_action(finding, score, historical_match)

    approval_required = action in [
        "urgent_human_review",
        "review_required",
        "prioritize_review",
        "manual_review_possible_false_positive"
    ]

    return {
        "finding_id": finding.get("finding_id"),
        "tool": finding.get("tool"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "asset": finding.get("asset"),
        "cve": finding.get("cve"),
        "risk_score": score,
        "recommendation": action,
        "approval_required": approval_required,
        "historical_match": historical_match,
        "summary": generate_summary(
            finding,
            score,
            action,
            historical_match
        )
    }
