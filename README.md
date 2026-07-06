# AI Security Triage Agent

A human-in-the-loop security triage platform for analyzing vulnerability findings, matching them against historical decisions, calculating contextual risk, generating review recommendations, and storing analyst decisions with audit evidence.

The project demonstrates a controlled agentic security workflow where automated analysis supports vulnerability review, while high-risk decisions remain subject to human approval.

---

## Overview

Security teams receive findings from multiple sources such as SAST, DAST, container scanners, secret scanners, dependency scanners, and advisory feeds. These findings require validation, prioritization, false-positive review, remediation tracking, and auditability.

AI Security Triage Agent provides a local workflow for:

- Ingesting scanner findings
- Matching findings with historical decisions
- Calculating contextual risk scores
- Generating review recommendations
- Requiring human review for risky findings
- Recording decisions in an audit log
- Preserving evidence for review and traceability

---

## Architecture

![AI Security Triage Agent Workflow](docs/images/ai-security-triage-workflow.png)

### Workflow

Scanner findings  
→ finding ingestion  
→ historical decision lookup  
→ risk scoring  
→ recommendation generation  
→ human review  
→ audit logging  
→ controlled outcome

---

## Current Features

- FastAPI backend
- Local scanner finding ingestion
- Historical decision matching
- Risk scoring engine
- Recommendation engine
- Human review endpoint
- JSONL audit logging
- API documentation through FastAPI Swagger UI
- Evidence files and screenshots for milestone validation

---

## Screenshots

### Triage API Response

![Triage API Response](docs/images/triage-api-response.png)

### Health Check Evidence

![Health Check Output](evidence/screenshots/health-output.png)

### Triage Output Evidence

![Triage Output](evidence/screenshots/triage-all-output.png)

### Audit Log Evidence

![Audit Log Output](evidence/screenshots/audit-log-output.png)

---

## Supported Sample Inputs

| Source | Example Finding |
|---|---|
| Trivy | Critical CVE in a package/component |
| Semgrep | Hardcoded secret finding |
| OWASP ZAP | Missing security header |
| Historical Store | Previous true positive, false positive, and accepted-risk decisions |

---

## Risk Scoring Signals

The triage engine calculates risk using contextual security signals.

| Signal | Effect |
|---|---|
| Severity | Higher severity increases the score |
| Production environment | Increases the score |
| Internet exposure | Increases the score |
| CVE present | Increases the score |
| Known exploited CVE flag | Increases the score |
| Previous true positive | Increases the score |
| Previous accepted risk | Reduces the score |
| Previous false positive | Reduces the score |

Risk scores are capped between `0` and `100`.

---

## Recommendation Logic

| Recommendation | Description |
|---|---|
| `urgent_human_review` | High-risk finding requiring immediate analyst review |
| `review_required` | Finding requires human validation |
| `prioritize_review` | Similar finding was previously confirmed as true positive |
| `manual_review_possible_false_positive` | Similar finding was previously marked false positive |
| `keep_as_accepted_risk_review_later` | Similar finding was previously accepted as risk |
| `triage_backlog` | Medium-priority finding for later review |
| `low_risk_monitor` | Low-risk finding that can be monitored |

---

## API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| GET | `/health` | Service health check |
| GET | `/findings` | List raw sample findings |
| GET | `/triage/all` | Triage all findings |
| GET | `/triage/{finding_id}` | Triage a single finding |
| POST | `/review` | Submit a human review decision |

---

## Local Setup

### 1. Create virtual environment

```bash
python3 -m venv .venv
```

### 2. Activate virtual environment

```bash
source .venv/bin/activate
```

### 3. Install dependencies

```bash
pip install -r requirements.txt
```

### 4. Start the API

```bash
uvicorn app.main:app --reload
```

### 5. Open Swagger documentation

```bash
open http://127.0.0.1:8000/docs
```

---

## Test Commands

### Health check

```bash
curl http://127.0.0.1:8000/health
```

### List all findings

```bash
curl http://127.0.0.1:8000/findings
```

### Triage all findings

```bash
curl http://127.0.0.1:8000/triage/all
```

### Pretty-print triage output

```bash
curl -s http://127.0.0.1:8000/triage/all \
  | python3 -m json.tool
```

### Submit a review decision

```bash
curl -X POST http://127.0.0.1:8000/review \
  -H "Content-Type: application/json" \
  -d '{
    "finding_id": "CVE-2024-3094",
    "decision": "approved_for_urgent_remediation",
    "reviewer": "amin",
    "notes": "Critical production finding. Requires remediation ticket."
  }'
```

### View audit log

```bash
cat evidence/audit_log.jsonl
```

---

## Example Findings

### Critical CVE

| Field | Value |
|---|---|
| Tool | Trivy |
| Finding ID | CVE-2024-3094 |
| Severity | CRITICAL |
| Asset | api-service |
| Environment | prod |
| Internet Exposed | true |
| Risk Score | 100 |
| Recommendation | urgent_human_review |
| Approval Required | true |

### Hardcoded Secret

| Field | Value |
|---|---|
| Tool | Semgrep |
| Finding ID | SG-001 |
| Severity | HIGH |
| Asset | auth-service |
| Historical Match | true_positive |
| Risk Score | 60 |
| Recommendation | prioritize_review |
| Approval Required | true |

### Missing Security Header

| Field | Value |
|---|---|
| Tool | OWASP ZAP |
| Finding ID | ZAP-001 |
| Severity | LOW |
| Asset | frontend |
| Environment | dev |
| Historical Match | accepted_risk |
| Risk Score | 0 |
| Recommendation | keep_as_accepted_risk_review_later |
| Approval Required | false |

---

## Evidence

Evidence files are stored under:

```text
docs/milestone-1-local-mvp.md
evidence/health-output.json
evidence/triage-all-output.json
evidence/audit_log.jsonl
evidence/screenshots/
```

The evidence captures:

- API health validation
- Triage output
- Risk score calculation results
- Historical decision matching
- Human review submission
- Audit log entry

---

## Project Structure

```text
ai-security-triage-agent/
├── app/
│   ├── __init__.py
│   ├── main.py
│   └── services/
│       ├── __init__.py
│       └── triage_engine.py
├── data/
│   ├── sample_findings.json
│   └── historical_decisions.json
├── docs/
│   ├── milestone-1-local-mvp.md
│   └── images/
│       ├── ai-security-triage-workflow.png
│       └── triage-api-response.png
├── evidence/
│   ├── audit_log.jsonl
│   ├── health-output.json
│   ├── triage-all-output.json
│   └── screenshots/
│       ├── audit-log-output.png
│       ├── health-output.png
│       └── triage-all-output.png
├── requirements.txt
└── README.md
```

---

## Security Controls Demonstrated

- Human approval for risky actions
- No blind automatic remediation
- Historical decision tracking
- Risk-based prioritization
- Audit logging
- Review traceability
- Controlled remediation foundation
- Separation of recommendation and approval

---

## Roadmap

### Milestone 1: Local MVP

Status: Completed

- FastAPI backend
- Sample scanner findings
- Historical decision lookup
- Risk scoring
- Recommendation generation
- Human review endpoint
- Audit logging
- Evidence documentation

### Milestone 2: Vulnerability Enrichment

Planned:

- CVE metadata enrichment
- CISA KEV lookup
- EPSS scoring
- Advisory link collection
- Exploitability-based prioritization

### Milestone 3: Scanner Report Import

Planned:

- Trivy report parser
- Semgrep report parser
- OWASP ZAP report parser
- Gitleaks report parser
- Normalized finding schema

### Milestone 4: AI-Assisted Review Reports

Planned:

- AI-generated finding summary
- Risk explanation
- False-positive reasoning
- Remediation recommendation
- Confidence score
- Evidence references

### Milestone 5: Analyst Review UI

Planned:

- Web dashboard
- Finding queue
- Recommendation view
- Review decision buttons
- Audit history view

### Milestone 6: Controlled Remediation

Planned:

- Create GitHub issue
- Trigger rescan
- Notify responsible team
- Generate remediation ticket
- Draft safe remediation recommendation

---

## Disclaimer

This project is a local security lab for demonstrating vulnerability triage, review workflow, and controlled security automation concepts. It does not perform production remediation and should not be connected to production systems without proper authentication, authorization, logging, monitoring, and approval controls.
