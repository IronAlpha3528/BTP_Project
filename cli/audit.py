"""
cli/audit.py
============
Command-line interface for the Smart Contract Auditor.

BUG-5 FIX: Default contract path now resolves relative to the project root
(detected from __file__ with abspath), not from the cwd. This means
`python demo.py`, `python cli/audit.py`, and `python -m cli.audit`
all find VulnerableVault.sol correctly.

Usage:
    python demo.py                              # audits VulnerableVault.sol
    python demo.py --contract MyContract.sol   # audits a specific file
    python demo.py --json                      # machine-readable JSON output
    python demo.py --list                      # list all available demo contracts
"""

import argparse
import json
import os
import sys

# Project root is two levels above this file (cli/audit.py → cli/ → root)
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # BUG-5 fix
sys.path.insert(0, PROJECT_ROOT)

from agents.orchestrator import run_audit
from core.models import AuditReport, Severity

# ── ANSI colours ──────────────────────────────────────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
GREEN  = "\033[92m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

SEV_COLOUR = {
    Severity.CRITICAL: RED, Severity.HIGH: YELLOW,
    Severity.MEDIUM: CYAN, Severity.LOW: GREEN, Severity.INFO: DIM,
}
SEV_ICON = {
    Severity.CRITICAL: "CRIT", Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MED", Severity.LOW: "LOW", Severity.INFO: "INFO",
}


def _bar(pct: float, width: int = 30) -> str:
    filled = int(width * pct / 100)
    colour = GREEN if pct >= 80 else (YELLOW if pct >= 50 else RED)
    return colour + "#" * filled + DIM + "." * (width - filled) + RESET


def _list_demo_contracts() -> list[str]:
    """Return paths of all .sol files in the project root."""
    return sorted(
        os.path.join(PROJECT_ROOT, f)
        for f in os.listdir(PROJECT_ROOT)
        if f.endswith(".sol")
    )


def print_report(report: AuditReport) -> None:
    w = 70
    print(f"\n{BOLD}{'─'*w}{RESET}")
    print(f"{BOLD}  SMART CONTRACT AUDIT REPORT{RESET}")
    print(f"{'─'*w}")
    print(f"  Contract   : {BOLD}{report.contract_name}{RESET}")
    print(f"  Audit ID   : {report.audit_id}")
    print(f"  Hash       : {report.contract_hash}")
    print(f"  Timestamp  : {report.timestamp}")
    print(f"  Duration   : {report.total_duration_seconds}s")
    print(f"{'─'*w}")

    sev_colour = SEV_COLOUR[report.overall_severity]
    print(f"\n  {BOLD}OVERALL SEVERITY{RESET}  : "
          f"{sev_colour}{BOLD}{report.overall_severity.value.upper()}{RESET}")
    print(f"  {BOLD}CVSS MAX{RESET}          : "
          f"{sev_colour}{report.cvss_max:.1f} / 10.0{RESET}")
    print(f"  {BOLD}SCSVS COMPLIANCE{RESET}  : "
          f"{_bar(report.scsvs_compliance_pct)}  {report.scsvs_compliance_pct:.1f}%")
    print(f"  {BOLD}FINDINGS{RESET}          : "
          f"{len(report.findings)} confirmed  "
          f"({DIM}{report.hallucination_filtered} filtered as low-confidence{RESET})")

    # SCSVS breakdown
    print(f"\n{BOLD}{'─'*w}{RESET}")
    print(f"{BOLD}  OWASP SCSVS COMPLIANCE BREAKDOWN{RESET}")
    print(f"{'─'*w}")
    for cov in sorted(report.scsvs_coverage, key=lambda c: c.coverage_pct):
        print(f"  {str(cov.category.value):<16}  "
              f"{_bar(cov.coverage_pct, 20)}  "
              f"{cov.coverage_pct:5.1f}%  "
              f"({cov.failed} failed / {cov.total_controls} controls)")

    # Findings
    print(f"\n{BOLD}{'─'*w}{RESET}")
    print(f"{BOLD}  FINDINGS{RESET}")
    print(f"{'─'*w}")
    for finding in sorted(report.findings, key=lambda f: -f.cvss_score):
        colour = SEV_COLOUR[finding.severity]
        icon   = SEV_ICON[finding.severity]
        print(f"\n  [{icon}] {BOLD}[{finding.id}] {finding.title}{RESET}")
        print(f"     Severity   : {colour}{finding.severity.value.upper()}{RESET}"
              f"  (CVSS {finding.cvss_score:.1f})")
        print(f"     SCSVS      : {finding.scsvs_control}")
        print(f"     Agent      : {DIM}{finding.agent.value}{RESET}")
        print(f"     Location   : {finding.location}")
        print(f"     Confidence : {finding.confidence:.0%}")
        # Truncate description to 120 chars
        desc = finding.description
        print(f"     Description: {desc[:120]}{'...' if len(desc)>120 else ''}")
        if finding.evidence:
            for line in finding.evidence.strip().split("\n")[:5]:
                print(f"       {DIM}{line}{RESET}")
        if finding.similar_exploit:
            print(f"     Reference  : {CYAN}{finding.similar_exploit}{RESET}")

    # Remediations
    print(f"\n{BOLD}{'─'*w}{RESET}")
    print(f"{BOLD}  REMEDIATION SUGGESTIONS{RESET}")
    print(f"{'─'*w}")
    for rem in report.remediations:
        matching = next(
            (f.title for f in report.findings if f.id == rem.finding_id),
            rem.finding_id
        )
        print(f"\n  [{rem.finding_id}] {BOLD}{matching}{RESET}")
        print(f"    Confidence : {rem.confidence:.0%}")
        expl = rem.explanation
        print(f"    Explanation: {expl[:130]}{'...' if len(expl)>130 else ''}")
        if rem.references:
            print(f"    Reference  : {CYAN}{rem.references[0]}{RESET}")
        for line in rem.patched_code.strip().split("\n")[:8]:
            print(f"      {DIM}{line}{RESET}")

    # Agent performance
    print(f"\n{BOLD}{'─'*w}{RESET}")
    print(f"{BOLD}  AGENT PERFORMANCE{RESET}")
    print(f"{'─'*w}")
    for ar in report.agent_results:
        status = f"{GREEN}OK{RESET}" if not ar.error else f"{RED}ERR{RESET}"
        print(f"  {status} {ar.agent.value:<22}  "
              f"{len(ar.findings):>2} findings  {ar.duration_seconds:.3f}s")
        if ar.error:
            print(f"      Error: {ar.error[:80]}")

    print(f"\n{'─'*w}\n")


def main():
    parser = argparse.ArgumentParser(description="Smart Contract Agentic Auditor")
    parser.add_argument("--contract", type=str, default=None,
                        help="Path to .sol file to audit")
    parser.add_argument("--json", action="store_true",
                        help="Output machine-readable JSON")
    parser.add_argument("--list", action="store_true",
                        help="List available demo contracts")
    args = parser.parse_args()

    if args.list:
        print("\nAvailable demo contracts:")
        for sol in _list_demo_contracts():
            print(f"  {os.path.basename(sol)}")
        return

    if args.contract:
        path = args.contract if os.path.isabs(args.contract) \
               else os.path.join(os.getcwd(), args.contract)
    else:
        # BUG-5 fix: always relative to PROJECT_ROOT, not cwd
        path = os.path.join(PROJECT_ROOT, "VulnerableVault.sol")

    if not os.path.exists(path):
        print(f"Error: contract file not found: {path}", file=sys.stderr)
        sys.exit(1)

    with open(path, encoding="utf-8") as f:
        source = f.read()
    name = os.path.basename(path).replace(".sol", "")

    report = run_audit(source, name)

    if args.json:
        print(report.model_dump_json(indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
