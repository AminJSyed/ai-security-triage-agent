import json
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.services.enrichment import enrich_cve
from app.services.triage_engine import triage_finding


BASE_DIR = Path(__file__).resolve().parents[1]
FINDINGS_FILE = BASE_DIR / "data" / "sample_findings.json"
AUDIT_FILE = BASE_DIR / "evidence" / "audit_log.jsonl"

app = FastAPI(
    title="AI Security Triage Agent",
    description="Human-in-the-loop AI-assisted vulnerability triage lab",
    version="0.2.0"
)


class ReviewDecision(BaseModel):
    finding_id: str
    decision: str
    reviewer: str
    notes: str


def load_findings():
    with open(FINDINGS_FILE, "r", encoding="utf-8") as file:
        return json.load(file)


def find_by_id(finding_id):
    findings = load_findings()

    for finding in findings:
        if finding.get("finding_id") == finding_id:
            return finding

    return None


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "ai-security-triage-agent",
        "version": "0.2.0",
        "features": [
            "triage",
            "historical_decision_matching",
            "cve_enrichment",
            "human_review",
            "audit_logging"
        ]
    }


@app.get("/findings")
def list_findings():
    return load_findings()


@app.get("/enrich/{cve}")
def enrich_single_cve(cve: str):
    if not cve.startswith("CVE-"):
        raise HTTPException(
            status_code=400,
            detail="CVE must start with CVE-"
        )

    return enrich_cve(cve)


@app.get("/triage/all")
def triage_all_findings():
    findings = load_findings()
    return [triage_finding(finding) for finding in findings]


@app.get("/triage/{finding_id}")
def triage_single_finding(finding_id: str):
    finding = find_by_id(finding_id)

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    return triage_finding(finding)


@app.post("/review")
def submit_review(decision: ReviewDecision):
    finding = find_by_id(decision.finding_id)

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    triage_report = triage_finding(finding)

    audit_event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "finding_id": decision.finding_id,
        "reviewer": decision.reviewer,
        "human_decision": decision.decision,
        "notes": decision.notes,
        "ai_recommendation": triage_report.get("recommendation"),
        "risk_score": triage_report.get("risk_score"),
        "approval_required": triage_report.get("approval_required")
    }

    AUDIT_FILE.parent.mkdir(parents=True, exist_ok=True)

    with open(AUDIT_FILE, "a", encoding="utf-8") as file:
        file.write(json.dumps(audit_event) + "\n")

    return {
        "status": "review_saved",
        "audit_event": audit_event
    }
