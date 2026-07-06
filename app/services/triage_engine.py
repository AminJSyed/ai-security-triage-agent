import json
from pathlib import Path

from app.services.enrichment import enrich_cve


BASE_DIR = Path(__file__).resolve().parents[2]
HISTORY_FILE = BASE_DIR / "data" / "historical_decisions.json"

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


def calculate_enrichment_score(enrichment):
    if not enrichment:
        return 0

    score = 0

    kev = enrichment.get("kev", {})
    epss = enrichment.get("epss", {})

    if kev.get("is_known_exploited") is True:
        score += 20

    epss_score = epss.get("epss")

    if isinstance(epss_score, float):
        if epss_score >= 0.70:
            score += 15
        elif epss_score >= 0.30:
            score += 10
        elif epss_score >= 0.10:
            score += 5

    return score


def calculate_risk_score(finding, historical_match, enrichment):
    severity = finding.get("severity", "INFO").upper()
    score = SEVERITY_SCORE.get(severity, 5)

    if finding.get("environment") == "prod":
        score += 15

    if finding.get("internet_exposed") is True:
        score += 15

    if finding.get("cve"):
        score += 10

    score += calculate_enrichment_score(enrichment)

    if historical_match:
        previous = historical_match.get("previous_decision")

        if previous == "false_positive":
            score -= 20

        if previous == "accepted_risk":
            score -= 10

        if previous == "true_positive":
            score += 15

    return max(0, min(score, 100))


def recommend_action(finding, score, historical_match, enrichment):
    kev = {}
    if enrichment:
        kev = enrichment.get("kev", {})

    if kev.get("is_known_exploited") is True and score >= 70:
        return "urgent_human_review"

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


def generate_summary(finding, score, action, historical_match, enrichment):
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

    if enrichment:
        kev = enrichment.get("kev", {})
        epss = enrichment.get("epss", {})

        if kev.get("is_known_exploited") is True:
            summary += "CISA KEV indicates this CVE is known to be exploited. "

        if epss.get("source_status") == "ok":
            epss_score = epss.get("epss")
            percentile = epss.get("percentile")
            summary += (
                f"EPSS score is {epss_score} with percentile {percentile}. "
            )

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

    enrichment = None
    if finding.get("cve"):
        enrichment = enrich_cve(finding.get("cve"))

    score = calculate_risk_score(
        finding,
        historical_match,
        enrichment
    )

    action = recommend_action(
        finding,
        score,
        historical_match,
        enrichment
    )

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
        "enrichment": enrichment,
        "summary": generate_summary(
            finding,
            score,
            action,
            historical_match,
            enrichment
        )
    }
