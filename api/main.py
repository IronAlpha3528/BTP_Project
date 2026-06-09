"""
api/main.py
===========
FastAPI REST server — exposes the audit pipeline as an HTTP API.
This is the integration point for:
  - A web frontend / dashboard
  - VS Code / Cursor extension (sends contract on save)
  - CI/CD pipelines (GitHub Actions, GitLab CI)

Production TODO:
  - Add OAuth2 / API key authentication (FastAPI Security)
  - Add async background task queue (Celery + Redis) so large contracts
    don't block the HTTP response — return audit_id immediately, poll later
  - Add rate limiting (slowapi)
  - Add PostgreSQL persistence (SQLAlchemy + Alembic)
  - Add S3 storage for raw agent outputs
  - Serve generated PDF reports from /reports/{audit_id}/pdf

Run locally:
    uvicorn api.main:app --reload --port 8000
    # then: curl -X POST http://localhost:8000/audit -F "file=@VulnerableVault.sol"
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from fastapi import FastAPI, UploadFile, File, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from agents.orchestrator import run_audit
from core.models import AuditReport


app = FastAPI(
    title="Smart Contract Agentic Auditor",
    description=(
        "Multi-agent AI system for smart contract vulnerability detection. "
        "Extends GenSecAI-Ops (SEDE 2025) with OWASP SCSVS compliance scoring."
    ),
    version="0.1.0-demo",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],   # Production: restrict to your frontend domain
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory report store for demo. Production: replace with DB.
_reports: dict[str, AuditReport] = {}


# ── Request/Response schemas ──────────────────────────────────────────────────

class AuditRequest(BaseModel):
    source_code: str
    contract_name: str = "Contract"


class AuditSummary(BaseModel):
    audit_id: str
    contract_name: str
    overall_severity: str
    cvss_max: float
    scsvs_compliance_pct: float
    finding_count: int
    timestamp: str


# ── Endpoints ──────────────────────────────────────────────────────────────────

@app.get("/", tags=["health"])
def root():
    return {
        "service": "Smart Contract Agentic Auditor",
        "version": "0.1.0-demo",
        "status": "ok",
        "docs": "/docs",
    }


@app.post("/audit", response_model=AuditReport, tags=["audit"])
def audit_contract_json(request: AuditRequest):
    """
    Submit a contract source via JSON body and receive the full AuditReport.

    Production: this should submit to a background task queue and return
    {audit_id, status: "queued"} immediately, then the client polls /audit/{id}.
    """
    try:
        report = run_audit(request.source_code, request.contract_name)
        _reports[report.audit_id] = report
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/audit/upload", response_model=AuditReport, tags=["audit"])
async def audit_contract_file(file: UploadFile = File(...)):
    """
    Upload a .sol file directly and receive the full AuditReport.
    Useful for CI/CD pipeline integration and the VS Code extension.
    """
    if not file.filename.endswith(".sol"):
        raise HTTPException(status_code=400, detail="File must be a .sol Solidity file")

    source = (await file.read()).decode("utf-8")
    contract_name = file.filename.replace(".sol", "")

    try:
        report = run_audit(source, contract_name)
        _reports[report.audit_id] = report
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/audit/{audit_id}", response_model=AuditReport, tags=["audit"])
def get_report(audit_id: str):
    """Retrieve a previously generated audit report by ID."""
    report = _reports.get(audit_id.upper())
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return report


@app.get("/audit/{audit_id}/summary", response_model=AuditSummary, tags=["audit"])
def get_summary(audit_id: str):
    """Lightweight summary — useful for CI/CD pass/fail gate checks."""
    report = _reports.get(audit_id.upper())
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    return AuditSummary(
        audit_id=report.audit_id,
        contract_name=report.contract_name,
        overall_severity=report.overall_severity.value,
        cvss_max=report.cvss_max,
        scsvs_compliance_pct=report.scsvs_compliance_pct,
        finding_count=len(report.findings),
        timestamp=report.timestamp,
    )


@app.get("/reports", response_model=list[AuditSummary], tags=["audit"])
def list_reports():
    """List all audit reports in the current session."""
    return [
        AuditSummary(
            audit_id=r.audit_id,
            contract_name=r.contract_name,
            overall_severity=r.overall_severity.value,
            cvss_max=r.cvss_max,
            scsvs_compliance_pct=r.scsvs_compliance_pct,
            finding_count=len(r.findings),
            timestamp=r.timestamp,
        )
        for r in _reports.values()
    ]


@app.get("/health", tags=["health"])
def health():
    return {"status": "ok", "reports_in_memory": len(_reports)}
