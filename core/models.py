"""
core/models.py
==============
Shared Pydantic models used by every agent and the API layer.
In production: add SQLAlchemy ORM models here and wire to PostgreSQL.
"""

from __future__ import annotations
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


# ─── Enumerations ────────────────────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "critical"   # CVSS 9.0–10.0
    HIGH     = "high"       # CVSS 7.0–8.9
    MEDIUM   = "medium"     # CVSS 4.0–6.9
    LOW      = "low"        # CVSS 0.1–3.9
    INFO     = "info"       # CVSS 0.0


class AgentName(str, Enum):
    STATIC      = "static_analysis"
    RAG         = "rag_retrieval"
    SEMANTIC    = "semantic_reasoning"
    EXPLOIT     = "exploit_simulation"
    REMEDIATION = "remediation"


class VulnCategory(str, Enum):
    """Maps to OWASP SCSVS top-level control groups."""
    ARCH    = "SCSVS-ARCH"   # Architecture & design
    CODE    = "SCSVS-CODE"   # Secure development
    GOV     = "SCSVS-GOV"   # Business logic / economic
    AUTH    = "SCSVS-AUTH"   # Access control
    COMM    = "SCSVS-COMM"   # Contract interaction
    CRYPTO  = "SCSVS-CRYPTO" # Cryptographic usage
    ORACLE  = "SCSVS-ORACLE" # Arithmetic / oracles
    BLOCK   = "SCSVS-BLOCK"  # DoS / resource exhaustion


# ─── Core Finding ────────────────────────────────────────────────────────────

class Finding(BaseModel):
    """A single vulnerability finding produced by one agent."""

    id: str                                 # e.g. "FIND-001"
    agent: AgentName
    title: str
    description: str
    severity: Severity
    cvss_score: float = Field(ge=0.0, le=10.0)
    scsvs_control: str                      # e.g. "SCSVS-CODE-2.3"
    scsvs_category: VulnCategory
    location: str                           # e.g. "withdraw() line 42"
    confidence: float = Field(ge=0.0, le=1.0)  # 0–1, used for hallucination filter
    evidence: str                           # snippet or reasoning trace
    similar_exploit: Optional[str] = None  # link to DeFiHackLabs entry

    # Production TODO:
    # - Add `cwe_id: Optional[int]` for CWE cross-reference
    # - Add `test_case_id: Optional[str]` linking to SCSTG test cases


class RemediationSuggestion(BaseModel):
    """Patch suggestion produced by the Remediation Agent."""

    finding_id: str
    patched_code: str          # The fixed Solidity snippet
    explanation: str
    confidence: float = Field(ge=0.0, le=1.0)
    references: list[str] = []  # e.g. OpenZeppelin docs, EIPs

    # Production TODO:
    # - Run the patch through static analysis again to confirm fix
    # - Add `gas_impact: Optional[str]` to flag expensive fixes


class AgentResult(BaseModel):
    """Everything one agent returns to the orchestrator."""

    agent: AgentName
    findings: list[Finding] = []
    raw_output: str = ""       # Full LLM response, kept for audit trail
    error: Optional[str] = None
    duration_seconds: float = 0.0

    # Production TODO:
    # - Persist raw_output to S3 / object storage for reproducibility
    # - Add `token_usage: dict` for cost tracking


# ─── Final Audit Report ───────────────────────────────────────────────────────

class SCSSVSCoverage(BaseModel):
    """OWASP SCSVS compliance breakdown per control group."""
    category: VulnCategory
    total_controls: int
    passed: int
    failed: int
    coverage_pct: float


class AuditReport(BaseModel):
    """
    The final aggregated output of the full agentic pipeline.
    This is what gets returned by the API and written to disk.
    """

    contract_name: str
    contract_hash: str          # SHA-256 of source, for dedup
    audit_id: str
    timestamp: str

    # Findings
    findings: list[Finding]
    remediations: list[RemediationSuggestion]

    # Scores
    overall_severity: Severity
    cvss_max: float
    scsvs_compliance_pct: float          # 0–100
    scsvs_coverage: list[SCSSVSCoverage]
    hallucination_filtered: int          # findings dropped by confidence filter

    # Agent performance
    agent_results: list[AgentResult]
    total_duration_seconds: float

    # Production TODO:
    # - Add `pdf_report_url: Optional[str]` after PDF generation
    # - Add `ci_gate_passed: bool` (True if no CRITICAL/HIGH findings)
    # - Add `diff_from_previous: Optional[str]` for incremental audits
