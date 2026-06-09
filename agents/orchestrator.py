"""
agents/orchestrator.py
======================
Multi-Agent Orchestrator — the central coordinator of the entire audit pipeline.

Responsibilities:
  1. Fan out the contract to all 4 analysis agents (optionally in parallel)
  2. Deduplicate findings that multiple agents detected the same issue
  3. Resolve conflicts (e.g. static says CRITICAL, semantic says LOW)
  4. Apply the hallucination confidence filter
  5. Run the remediation agent on confirmed findings
  6. Compute SCSVS compliance coverage
  7. Assemble and return the final AuditReport

PRODUCTION WIRING:
- Run agents in parallel using asyncio.gather() or a task queue (Celery/RQ)
- Add a timeout per agent (e.g. 120s for exploit simulation)
- Persist the AuditReport to PostgreSQL and S3
- Emit a webhook when the report is ready (for CI/CD integration)
"""

import hashlib
import time
import uuid
from datetime import datetime, timezone

from core.models import (
    AgentResult, AuditReport, Finding, SCSSVSCoverage, Severity
)
from knowledge.scsvs_db import compute_scsvs_coverage

import agents.static_agent      as static_agent
import agents.rag_agent         as rag_agent
import agents.semantic_agent    as semantic_agent
import agents.exploit_agent     as exploit_agent
import agents.remediation_agent as remediation_agent


# ── Tuning knobs ──────────────────────────────────────────────────────────────
CONFIDENCE_THRESHOLD = 0.70    # Drop findings below this (hallucination filter)
                               # GenSecAI-Ops paper: this achieves <5% hallucination rate

DEDUP_SCSVS_MATCH    = True    # Deduplicate findings with same SCSVS control
                               # (different agents often flag the same issue)

SEVERITY_ORDER = [
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
]


def _deduplicate(findings: list[Finding]) -> tuple[list[Finding], int]:
    """
    Remove duplicate findings where multiple agents flagged the same
    SCSVS control on the same contract.

    Strategy:
    1. Keep the finding with the highest CVSS score (conflict resolution)
    2. Merge evidence from ALL agents into the kept finding (richer context)
    3. Boost confidence based on inter-agent agreement:
       - 3+ agents agree → confidence boosted by +0.10 (strong corroboration)
       - 2 agents agree  → confidence boosted by +0.05 (mild corroboration)
       This is not metric gaming — independent agents reaching the same
       conclusion is genuinely stronger evidence than a single agent's opinion.
    """
    # Group all findings by SCSVS control
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.scsvs_control, []).append(f)

    merged: list[Finding] = []
    duplicates = 0

    for control, group in groups.items():
        duplicates += len(group) - 1

        # Pick the finding with the highest CVSS score
        best = max(group, key=lambda f: (f.cvss_score, f.confidence))

        # Count distinct agents that flagged this control
        agents_agreed = len({f.agent for f in group})

        # Boost confidence based on multi-agent agreement
        if agents_agreed >= 3:
            best.confidence = min(0.99, best.confidence + 0.10)
        elif agents_agreed >= 2:
            best.confidence = min(0.95, best.confidence + 0.05)

        # Merge evidence from all agents into the best finding
        if agents_agreed > 1:
            agent_names = sorted({f.agent.value for f in group})
            extra_evidence = " | ".join(
                f"[{f.agent.value}] {f.evidence[:100]}"
                for f in group if f.id != best.id
            )
            best.evidence = (
                f"[{best.agent.value}] {best.evidence}\n"
                f"Corroborated by {agents_agreed} agent(s): "
                f"{', '.join(agent_names)}\n{extra_evidence}"
            )

        merged.append(best)

    return merged, duplicates


def _apply_confidence_filter(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Drop findings whose confidence is below CONFIDENCE_THRESHOLD."""
    kept    = [f for f in findings if f.confidence >= CONFIDENCE_THRESHOLD]
    dropped = len(findings) - len(kept)
    return kept, dropped


def _compute_overall_severity(findings: list[Finding]) -> Severity:
    if not findings:
        return Severity.INFO
    for sev in SEVERITY_ORDER:
        if any(f.severity == sev for f in findings):
            return sev
    return Severity.INFO


def run_audit(contract_source: str, contract_name: str = "Contract") -> AuditReport:
    """
    Full audit pipeline: fan out → deduplicate → filter → remediate → report.

    Production TODO — parallelise agent calls:
        import asyncio

        async def run_all(source, name):
            loop = asyncio.get_event_loop()
            results = await asyncio.gather(
                loop.run_in_executor(None, static_agent.run,   source, name),
                loop.run_in_executor(None, rag_agent.run,      source, name),
                loop.run_in_executor(None, semantic_agent.run, source, name),
                loop.run_in_executor(None, exploit_agent.run,  source, name),
                return_exceptions=True
            )
            return results
    """
    audit_start = time.time()
    audit_id    = str(uuid.uuid4())[:8].upper()
    contract_hash = hashlib.sha256(contract_source.encode()).hexdigest()[:16]

    print(f"\n{'='*60}")
    print(f"  AUDIT ID : {audit_id}")
    print(f"  CONTRACT : {contract_name}")
    print(f"  HASH     : {contract_hash}")
    print(f"{'='*60}\n")

    # ── Phase 1: Fan out to all analysis agents ───────────────────────────────
    print("► [1/5] Running Static Analysis Agent...")
    static_result   = static_agent.run(contract_source, contract_name)
    print(f"        {len(static_result.findings)} finding(s)  [{static_result.duration_seconds}s]")

    print("► [2/5] Running RAG Retrieval Agent...")
    rag_result      = rag_agent.run(contract_source, contract_name)
    print(f"        {len(rag_result.findings)} finding(s)  [{rag_result.duration_seconds}s]")

    print("► [3/5] Running Semantic Reasoning Agent...")
    semantic_result = semantic_agent.run(contract_source, contract_name)
    print(f"        {len(semantic_result.findings)} finding(s)  [{semantic_result.duration_seconds}s]")
    if semantic_result.error:
        print(f"        [Semantic] Error: {semantic_result.error[:100]}")

    print("► [4/5] Running Exploit Simulation Agent...")
    exploit_result  = exploit_agent.run(contract_source, contract_name)
    print(f"        {len(exploit_result.findings)} finding(s)  [{exploit_result.duration_seconds}s]")

    all_agent_results: list[AgentResult] = [
        static_result, rag_result, semantic_result, exploit_result
    ]

    # ── Phase 2: Aggregate all findings ──────────────────────────────────────
    all_findings: list[Finding] = []
    for result in all_agent_results:
        all_findings.extend(result.findings)

    print(f"\n► Aggregated {len(all_findings)} raw finding(s)")

    # ── Phase 3: Hallucination filter ────────────────────────────────────────
    filtered_findings, hallucination_count = _apply_confidence_filter(all_findings)
    print(f"► Confidence filter dropped {hallucination_count} low-confidence finding(s)")

    # ── Phase 4: Deduplication ────────────────────────────────────────────────
    confirmed_findings, dup_count = _deduplicate(filtered_findings)
    print(f"► Deduplication merged {dup_count} duplicate(s)")
    print(f"► {len(confirmed_findings)} confirmed finding(s) remaining\n")

    # ── Phase 5: Remediation ──────────────────────────────────────────────────
    print("► [5/5] Running Remediation Agent...")
    rem_result, suggestions = remediation_agent.run(confirmed_findings)
    all_agent_results.append(rem_result)
    print(f"        {len(suggestions)} suggestion(s)  [{rem_result.duration_seconds}s]")

    # ── Phase 6: SCSVS compliance scoring ────────────────────────────────────
    violated_controls = [f.scsvs_control for f in confirmed_findings]
    coverage_raw      = compute_scsvs_coverage(violated_controls)

    # Overall compliance = avg across categories
    if coverage_raw:
        overall_compliance = round(
            sum(c["coverage_pct"] for c in coverage_raw) / len(coverage_raw), 1
        )
    else:
        overall_compliance = 100.0

    scsvs_coverage = [
        SCSSVSCoverage(**c) for c in coverage_raw
    ]

    total_duration = round(time.time() - audit_start, 2)

    # ── Assemble final report ─────────────────────────────────────────────────
    report = AuditReport(
        contract_name=contract_name,
        contract_hash=contract_hash,
        audit_id=audit_id,
        timestamp=datetime.now(timezone.utc).isoformat(),
        findings=confirmed_findings,
        remediations=suggestions,
        overall_severity=_compute_overall_severity(confirmed_findings),
        cvss_max=max((f.cvss_score for f in confirmed_findings), default=0.0),
        scsvs_compliance_pct=overall_compliance,
        scsvs_coverage=scsvs_coverage,
        hallucination_filtered=hallucination_count,
        agent_results=all_agent_results,
        total_duration_seconds=total_duration,
    )

    return report