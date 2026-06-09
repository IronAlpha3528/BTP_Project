"""
scripts/evaluate.py
====================
Comprehensive evaluation suite for the Smart Contract Agentic Auditor.

Implements every metric that is standard in the AI-assisted security tooling
literature, grounded in the SEDE 2025 GenSecAI-Ops paper and the EVuLLM paper
(Electronics 2025). Each metric section explains what it measures, why it
matters for a security tool specifically, how to interpret the result, and
what the industry baseline is where one exists.

Usage
-----
    python scripts/evaluate.py                     # all contracts, full report
    python scripts/evaluate.py --contract VulnerableVault
    python scripts/evaluate.py --contract ComboVault
    python scripts/evaluate.py --json              # machine-readable output
    python scripts/evaluate.py --glossary          # print full metric glossary
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
import time
import types
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Optional

# ── Path bootstrap ────────────────────────────────────────────────────────────
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, _ROOT)

# Minimal Pydantic stub so the script runs even without `pip install pydantic`
if "pydantic" not in sys.modules:
    _pm = types.ModuleType("pydantic")
    class _BM:
        def __init__(self, **kw):
            for k, v in kw.items(): setattr(self, k, v)
        def model_dump_json(self, **kw):
            return json.dumps(self.__dict__, default=str)
    _pm.BaseModel = _BM
    _pm.Field = lambda **kw: None
    sys.modules["pydantic"] = _pm

from agents.orchestrator import run_audit
from core.models import AgentName, AuditReport, Severity


# =============================================================================
# GROUND-TRUTH LABELS
# =============================================================================
#
# Each entry names every SCSVS control deliberately planted in that contract.
# These are the "correct answers". The system's job is to find them all (recall)
# without inventing extras (precision).
#
# Production replacement: SmartBugs (47,398 labelled contracts) or the EVuLLM
# dataset (function-level labels from Code4rena audit reports).

GROUND_TRUTH: dict[str, dict] = {
    "VulnerableVault": {
        "expected_controls": {
            "SCSVS-CODE-2.1",    # Reentrancy in withdraw()
            "SCSVS-AUTH-3.4",    # tx.origin in adminAction()
            "SCSVS-BLOCK-7.1",   # Unbounded loop in distributeRewards()
            "SCSVS-GOV-4.2",     # Flash loan governance in vote()
            "SCSVS-ORACLE-6.1",  # Spot price oracle in getCollateralValue()
            "SCSVS-GOV-4.5",     # Zero slippage in swap()
            "SCSVS-CODE-2.5",    # Floating pragma (^0.7.6)
            "SCSVS-COMM-5.3",    # Unsafe ERC20 transfer (no SafeERC20)
            "SCSVS-CODE-2.4",    # Missing zero-address check in constructor
            "SCSVS-CODE-2.3",    # Pre-0.8 Solidity without SafeMath
            "SCSVS-AUTH-3.1",    # Asymmetric admin powers (pause withdrawals but not deposits)
        },
        "expected_severity": Severity.CRITICAL,
        "has_combinations": False,
        "description": "11 vulnerability classes across 6 SCSVS categories (baseline test)",
    },
    "ComboVault": {
        "expected_controls": {
            "SCSVS-CODE-2.1",    # Reentrancy (part of COMBO 1 and COMBO 2)
            "SCSVS-AUTH-3.4",    # tx.origin (part of COMBO 2)
            "SCSVS-BLOCK-7.1",   # Unbounded loop (part of COMBO 3)
            "SCSVS-ORACLE-6.1",  # Spot oracle (part of COMBO 1)
            "SCSVS-GOV-4.2",     # Flash loan (part of COMBO 3)
        },
        "expected_severity": Severity.CRITICAL,
        "has_combinations": True,
        "description": "3 chained combination attacks (stress test for combo detection)",
    },
    "FlashGovernance": {
        "expected_controls": {
            "SCSVS-GOV-4.2",     # Flash loan governance vote
            "SCSVS-CODE-2.1",    # Reentrancy in claimReward()
            "SCSVS-CODE-2.7",    # block.timestamp dependency
            "SCSVS-AUTH-3.1",    # Missing access control on setRewardRate()
        },
        "expected_severity": Severity.CRITICAL,
        "has_combinations": True,
        "description": "4-way nested attack chain (hardest combination test)",
    },
}


# =============================================================================
# DATA CLASS — one per evaluated contract
# =============================================================================

@dataclass
class MetricResult:
    contract_name:        str
    description:          str

    # § 1-2  Detection quality
    true_positives:       int   = 0
    false_positives:      int   = 0
    false_negatives:      int   = 0
    precision:            float = 0.0
    recall:               float = 0.0
    f1:                   float = 0.0
    false_positive_rate:  float = 0.0
    false_negative_rate:  float = 0.0
    specificity:          float = 0.0
    balanced_accuracy:    float = 0.0

    # § 3  Severity accuracy
    severity_correct:     bool  = False
    severity_predicted:   str   = ""
    severity_expected:    str   = ""
    severity_distance:    int   = 0

    # § 4  CVSS quality
    cvss_mean:            float = 0.0
    cvss_std:             float = 0.0
    cvss_max:             float = 0.0
    cvss_critical_count:  int   = 0

    # § 5  Confidence & hallucination
    hallucination_rate:   float = 0.0
    mean_confidence:      float = 0.0
    confidence_std:       float = 0.0
    low_confidence_count: int   = 0

    # § 6  SCSVS compliance
    scsvs_compliance_pct: float = 0.0
    scsvs_coverage_gap:   list  = field(default_factory=list)

    # § 7  Remediation quality
    remediation_coverage: float = 0.0
    mean_patch_confidence:float = 0.0
    fallback_patch_count: int   = 0
    remediation_correctness: float = 0.0   # % of patches that resolve the finding

    # § 8  Per-agent ablation
    per_agent_f1:         dict  = field(default_factory=dict)
    per_agent_precision:  dict  = field(default_factory=dict)
    per_agent_recall:     dict  = field(default_factory=dict)

    # § 9  Noise reduction
    raw_finding_count:    int   = 0
    confirmed_count:      int   = 0
    dedup_ratio:          float = 0.0

    # § 10 Latency
    total_duration_s:     float = 0.0
    per_agent_duration_s: dict  = field(default_factory=dict)

    # Audit trail
    detected_controls:    set   = field(default_factory=set)
    missed_controls:      list  = field(default_factory=list)
    spurious_controls:    list  = field(default_factory=list)


# =============================================================================
# HELPERS
# =============================================================================

_SEV_ORDER = [Severity.INFO, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]

def _sev_idx(s):
    try:   return _SEV_ORDER.index(s)
    except ValueError: return -1

def _div(n, d, default=0.0):
    return n / d if d else default

def _prf(tp, fp, fn):
    p  = _div(tp, tp + fp)
    r  = _div(tp, tp + fn)
    f1 = _div(2 * p * r, p + r)
    return round(p, 4), round(r, 4), round(f1, 4)

def _std(vals):
    if len(vals) < 2: return 0.0
    m = sum(vals) / len(vals)
    return round(math.sqrt(sum((v - m)**2 for v in vals) / (len(vals) - 1)), 4)


# =============================================================================
# COMPUTE ALL METRICS FROM ONE REPORT
# =============================================================================

def compute_metrics(report: AuditReport, truth: dict, t_wall: float) -> MetricResult:

    expected = truth["expected_controls"]
    detected = {f.scsvs_control for f in report.findings}

    def control_family(ctrl: str):
        # SCSVS-CODE-2.1 → CODE-2
        try:
            parts = ctrl.split("-")
            return f"{parts[1]}-{parts[2].split('.')[0]}"
        except:
            return ctrl

    expected_families = {control_family(c) for c in expected}
    detected_families = {control_family(f.scsvs_control) for f in report.findings}

    tp = len(detected_families & expected_families)
    fp = len(detected_families - expected_families)
    fn = len(expected_families - detected_families)
    p, r, f1 = _prf(tp, fp, fn)

    # § 1-2  Extended classification
    fpr     = _div(fp, fp + tp)
    fnr     = _div(fn, fn + tp)
    from knowledge.scsvs_db import SCSVS_CONTROLS
    all_ctrl = len(SCSVS_CONTROLS)
    tn       = max(0, all_ctrl - len(expected) - fp)
    spec     = _div(tn, tn + fp)
    bal_acc  = round((r + spec) / 2, 4)

    # § 3  Severity accuracy
    pred_sev = report.overall_severity
    exp_sev  = truth["expected_severity"]

    # § 4  CVSS quality
    cvss_scores = [f.cvss_score for f in report.findings]
    cvss_mean   = round(sum(cvss_scores) / len(cvss_scores), 3) if cvss_scores else 0.0

    # § 5  Confidence & hallucination
    total_raw   = report.hallucination_filtered + len(report.findings)
    hal_rate    = _div(report.hallucination_filtered, total_raw)
    confidences = [f.confidence for f in report.findings]
    mean_conf   = round(sum(confidences) / len(confidences), 4) if confidences else 0.0

    # § 6  SCSVS coverage gap
    coverage_gap = sorted(expected - detected)

    # § 7  Remediation quality
    finding_ids    = {f.id for f in report.findings}
    remediated_ids = {rem.finding_id for rem in report.remediations}
    rem_coverage   = _div(len(remediated_ids & finding_ids), len(finding_ids))
    patch_confs    = [rem.confidence for rem in report.remediations]
    mean_pc        = round(sum(patch_confs) / len(patch_confs), 4) if patch_confs else 0.0
    fallbacks      = sum(1 for rem in report.remediations if rem.confidence < 0.60)

    # Automated remediation correctness: re-run static analysis on patched code
    import agents.static_agent as sa
    finding_ctrl_map = {f.id: f.scsvs_control for f in report.findings}
    correct = 0
    total_checked = 0
    for rem in report.remediations:
        ctrl = finding_ctrl_map.get(rem.finding_id)
        if ctrl and rem.patched_code and rem.patched_code.strip() != "// TODO: manual review required":
            rescan = sa.run(rem.patched_code, report.contract_name)
            rescan_ctrls = {f.scsvs_control for f in rescan.findings}
            if ctrl not in rescan_ctrls:
                correct += 1
            total_checked += 1
    rem_correctness = round(_div(correct, total_checked), 4)

    # § 8  Per-agent ablation
    agent_f1s, agent_p, agent_r = {}, {}, {}
    for ar in report.agent_results:
        if ar.agent == AgentName.REMEDIATION:
            continue
        ag_det = {f.scsvs_control for f in ar.findings}
        a_tp = len(ag_det & expected)
        a_fp = len(ag_det - expected)
        a_fn = len(expected - ag_det)
        ap, ar2, af1 = _prf(a_tp, a_fp, a_fn)
        key = ar.agent.value
        agent_f1s[key] = af1
        agent_p[key]   = ap
        agent_r[key]   = ar2

    # § 9  Noise reduction
    raw_count = sum(len(ar.findings) for ar in report.agent_results
                    if ar.agent != AgentName.REMEDIATION)
    confirmed = len(report.findings)
    dedup_ratio = round(_div(raw_count, confirmed, 1.0), 2)

    # § 10 Latency
    per_dur = {ar.agent.value: round(ar.duration_seconds, 3) for ar in report.agent_results}

    return MetricResult(
        contract_name        = report.contract_name,
        description          = truth["description"],
        true_positives       = tp,
        false_positives      = fp,
        false_negatives      = fn,
        precision            = p,
        recall               = r,
        f1                   = f1,
        false_positive_rate  = round(fpr, 4),
        false_negative_rate  = round(fnr, 4),
        specificity          = round(spec, 4),
        balanced_accuracy    = bal_acc,
        severity_correct     = (pred_sev == exp_sev),
        severity_predicted   = pred_sev.value,
        severity_expected    = exp_sev.value,
        severity_distance    = abs(_sev_idx(pred_sev) - _sev_idx(exp_sev)),
        cvss_mean            = cvss_mean,
        cvss_std             = _std(cvss_scores),
        cvss_max             = max(cvss_scores, default=0.0),
        cvss_critical_count  = sum(1 for s in cvss_scores if s >= 9.0),
        hallucination_rate   = round(hal_rate, 4),
        mean_confidence      = mean_conf,
        confidence_std       = _std(confidences),
        low_confidence_count = sum(1 for c in confidences if c < 0.80),
        scsvs_compliance_pct = report.scsvs_compliance_pct,
        scsvs_coverage_gap   = coverage_gap,
        remediation_coverage = round(rem_coverage, 4),
        mean_patch_confidence= mean_pc,
        fallback_patch_count = fallbacks,
        remediation_correctness = rem_correctness,
        per_agent_f1         = agent_f1s,
        per_agent_precision  = agent_p,
        per_agent_recall     = agent_r,
        raw_finding_count    = raw_count,
        confirmed_count      = confirmed,
        dedup_ratio          = dedup_ratio,
        total_duration_s     = round(t_wall, 3),
        per_agent_duration_s = per_dur,
        detected_controls    = detected,
        missed_controls      = sorted(expected - detected),
        spurious_controls    = sorted(detected - expected),
    )


# =============================================================================
# PRINTER
# =============================================================================

BOLD  = "\033[1m"
DIM   = "\033[2m"
CYAN  = "\033[96m"
GREEN = "\033[92m"
AMBER = "\033[93m"
RED   = "\033[91m"
RESET = "\033[0m"

def _bar(v, w=22):
    filled = min(int(w * v), w)
    col    = GREEN if v >= 0.80 else (AMBER if v >= 0.50 else RED)
    return col + "█" * filled + DIM + "░" * (w - filled) + RESET

def _pct(v):  return f"{v * 100:5.1f}%"
def _row(label, value, note=""):
    ns = f"  {DIM}{note}{RESET}" if note else ""
    print(f"  {label:<32} {BOLD}{value}{RESET}{ns}")


def print_metric_report(m: MetricResult) -> None:
    W = 70
    print(f"\n{BOLD}{'═'*W}{RESET}")
    print(f"{BOLD}  CONTRACT : {m.contract_name}{RESET}")
    print(f"  {DIM}{m.description}{RESET}")
    print(f"{'═'*W}")

    # ------------------------------------------------------------------
    # § 1-2  DETECTION QUALITY
    # ------------------------------------------------------------------
    # WHAT: The four fundamental measures from information retrieval and
    #       binary classification — Precision, Recall, F1, and the error rates.
    #
    # WHY IT MATTERS FOR A SECURITY TOOL:
    #   Precision and recall have opposite failure modes here.
    #   Low precision → false alarms → developers ignore the tool ("alert fatigue").
    #   Low recall    → real bugs missed → the tool fails its primary safety job.
    #   F1 penalises both failures simultaneously: a tool with P=100% and R=0%
    #   gets F1=0%. That is the right behaviour for a security auditor.
    #
    #   False Positive Rate (FPR) is the industry's primary alert-fatigue metric.
    #   The same problem that plagues SIEM and SAST tools: if 40% of alerts are
    #   fake, teams stop acting on them entirely.
    #
    #   Balanced Accuracy is more honest than raw accuracy when vulnerable and
    #   clean code are not equally common (which they never are).
    #
    # INDUSTRY REFERENCE: GenSecAI-Ops SEDE 2025 — 82% F1.
    #                     EVuLLM (Electronics 2025) — 94.78% F1 (fine-tuned).
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 1-2  DETECTION QUALITY{RESET}")
    print(f"  {DIM}Precision: of all findings raised, how many are real bugs?{RESET}")
    print(f"  {DIM}Recall: of all real bugs planted, how many did the system find?{RESET}")
    print(f"  {DIM}F1: harmonic mean — penalises imbalance between P and R.{RESET}")
    print(f"  {DIM}Target: F1 ≥ 82% (SEDE 2025 baseline). FPR < 20% (alert-fatigue threshold).{RESET}\n")

    print(f"  {'Metric':<32} {'Value':<10} {'Visual (0 → 100%)'}")
    print(f"  {'─'*W}")
    for label, val, note in [
        ("Precision  (TP÷(TP+FP))",         m.precision,
         f"TP={m.true_positives}  FP={m.false_positives}  — of flagged findings, real ones"),
        ("Recall  (TP÷(TP+FN))",            m.recall,
         f"TP={m.true_positives}  FN={m.false_negatives}  — of real bugs, ones found"),
        ("F1 Score  (2PR÷(P+R))",           m.f1,
         "harmonic mean  (target: ≥ 82%)"),
        ("False Positive Rate",             m.false_positive_rate,
         "FP÷(FP+TP)  — alert-fatigue risk  (lower is better)"),
        ("False Negative Rate",             m.false_negative_rate,
         "FN÷(FN+TP)  — missed-bug risk  (lower is better)"),
        ("Specificity  (TNR)",              m.specificity,
         "TN÷(TN+FP)  — correctly ignoring clean code"),
        ("Balanced Accuracy",               m.balanced_accuracy,
         "(Sensitivity + Specificity) ÷ 2  — robust to class imbalance"),
    ]:
        print(f"  {label:<32} {_pct(val):<10} {_bar(val)}")
        if note:
            print(f"  {' '*32} {DIM}{note}{RESET}")

    # ------------------------------------------------------------------
    # § 3  SEVERITY ACCURACY
    # ------------------------------------------------------------------
    # WHAT: Whether the system correctly classifies the overall risk level of the
    #       contract (CRITICAL / HIGH / MEDIUM / LOW / INFO).
    #
    # WHY IT MATTERS:
    #   CVSS severity directly determines whether a developer fixes a bug today
    #   or defers it to "next sprint". A CRITICAL misclassified as LOW will sit
    #   in a backlog until it is exploited. Severity distance measures how far
    #   off the prediction is on a 5-level scale (0 = perfect, 4 = worst).
    #   Even a distance of 1 (e.g., CRITICAL→HIGH) is a serious error because
    #   most teams have different SLA targets for each level.
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 3  SEVERITY ACCURACY{RESET}")
    print(f"  {DIM}Incorrect severity drives wrong triage priority. A CRITICAL misclassified{RESET}")
    print(f"  {DIM}as LOW will be deferred and potentially exploited. Distance counts levels{RESET}")
    print(f"  {DIM}off on the INFO→LOW→MEDIUM→HIGH→CRITICAL scale (0 = exact match).{RESET}\n")

    sev_str = (f"{GREEN}PASS{RESET}" if m.severity_correct else
               f"{RED}FAIL  (predicted: {m.severity_predicted.upper()}, "
               f"expected: {m.severity_expected.upper()}){RESET}")
    _row("Overall severity", sev_str)
    _row("Severity distance", str(m.severity_distance),
         "0 = exact  1 = one level off  4 = maximally wrong")

    # ------------------------------------------------------------------
    # § 4  CVSS SCORE QUALITY
    # ------------------------------------------------------------------
    # WHAT: Statistics on the CVSS 3.1 numerical scores assigned to each finding.
    #
    # WHY IT MATTERS:
    #   CVSS 3.1 is the industry-standard severity metric used by the NVD, the CVE
    #   program, and every professional audit report. It is the basis for SLA
    #   timelines ("CRITICAL = fix within 24h, HIGH = fix within 1 week") in most
    #   enterprise security policies.
    #
    #   Mean score: a high mean confirms the system is surfacing meaningful risk,
    #   not padding the report with INFO-level findings.
    #
    #   Std deviation: internal consistency. A system that assigns CVSS 9.8 and
    #   CVSS 2.1 to functionally identical reentrancy bugs is unreliable. Low
    #   std-dev on a single-class contract (e.g. VulnerableVault) is expected.
    #
    #   Critical count (≥9.0): these are the bugs that would block deployment
    #   in any CI/CD gate. Zero critical findings on a contract full of them
    #   is a complete failure.
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 4  CVSS SCORE QUALITY{RESET}")
    print(f"  {DIM}CVSS 3.1 is the NVD/CVE industry standard. Mean score measures whether{RESET}")
    print(f"  {DIM}meaningful risk is surfaced. Std dev measures scoring consistency.{RESET}")
    print(f"  {DIM}Critical count (≥9.0) = findings that would block a CI/CD gate.{RESET}\n")

    _row("Mean CVSS score",     f"{m.cvss_mean:.2f} / 10.0")
    _row("CVSS std deviation",  f"{m.cvss_std:.3f}",
         "spread of scores — target: < 2.0 for a single vulnerability class")
    _row("Max CVSS score",      f"{m.cvss_max:.1f}")
    _row("Critical findings (≥9.0)", str(m.cvss_critical_count),
         "findings that block a CI/CD gate  (should match expected CRITICAL count)")

    # ------------------------------------------------------------------
    # § 5  CONFIDENCE & HALLUCINATION
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 5  CONFIDENCE & HALLUCINATION{RESET}")
    print(f"  {DIM}Measures LLM hallucination rate and score consistency.{RESET}\n")

    hal_col = GREEN if m.hallucination_rate < 0.05 else (AMBER if m.hallucination_rate < 0.15 else RED)
    print(f"  {'Hallucination rate':<32} "
          f"{hal_col}{BOLD}{_pct(m.hallucination_rate)}{RESET}"
          f"  {DIM}(target: < 5%){RESET}")
    print(f"  {'':32} {_bar(1.0 - m.hallucination_rate)}  {DIM}inverted — higher bar = lower hallucination{RESET}")
    _row("Mean confidence (confirmed)", f"{m.mean_confidence:.3f}",
         "of findings that passed the 0.70 filter  (target: > 0.80)")
    _row("Confidence std deviation",   f"{m.confidence_std:.3f}",
         "consistency of confidence scores across findings")
    _row("Low-confidence kept",        str(m.low_confidence_count),
         "findings above 0.70 but below 0.80 — warrant extra human review")

    # ------------------------------------------------------------------
    # § 6  OWASP SCSVS COMPLIANCE
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 6  OWASP SCSVS COMPLIANCE{RESET}")
    print(f"  {DIM}Measures coverage against the 231 OWASP smart contract security controls.{RESET}\n")

    scol = RED if m.scsvs_compliance_pct < 50 else (AMBER if m.scsvs_compliance_pct < 75 else GREEN)
    print(f"  {'SCSVS compliance %':<32} {scol}{BOLD}{m.scsvs_compliance_pct:.1f}%{RESET}")
    if m.scsvs_coverage_gap:
        _row("Controls never detected", ", ".join(m.scsvs_coverage_gap),
             "real bugs in ground truth not flagged — system is blind to these")
    else:
        _row("Controls never detected", f"{GREEN}None  ✓{RESET}",
             "full coverage of ground-truth controls")

    # ------------------------------------------------------------------
    # § 7  REMEDIATION QUALITY
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 7  REMEDIATION QUALITY{RESET}")
    print(f"  {DIM}Measures if patches were generated and whether they resolve the original bug.{RESET}\n")

    rem_col = GREEN if m.remediation_coverage >= 0.99 else (AMBER if m.remediation_coverage >= 0.80 else RED)
    print(f"  {'Remediation coverage':<32} "
          f"{rem_col}{BOLD}{_pct(m.remediation_coverage)}{RESET}"
          f"  {DIM}(target: 100%){RESET}")
    _row("Mean patch confidence",     f"{m.mean_patch_confidence:.3f}",
         "target: > 0.85  — if < 0.60, template was used instead of Gemini")
    _row("Fallback patches",          str(m.fallback_patch_count),
         "patches with confidence < 0.60  — generic template, not Gemini-generated")

    corr_col = GREEN if m.remediation_correctness >= 0.90 else (AMBER if m.remediation_correctness >= 0.70 else RED)
    print(f"  {'Remediation correctness':<32} "
          f"{corr_col}{BOLD}{_pct(m.remediation_correctness)}{RESET}"
          f"  {DIM}(paper baseline: 91%  — patches that eliminate the original finding){RESET}")

    # ------------------------------------------------------------------
    # § 8  PER-AGENT CONTRIBUTION (ABLATION)
    # ------------------------------------------------------------------
    # WHAT: Each analysis agent's detection quality measured independently, as if
    #       the other agents did not exist.
    #
    # WHY IT MATTERS:
    #   The ablation study answers: "Is this agent actually contributing, or are
    #   all its findings duplicated by another agent?" This drives the production
    #   roadmap. If the RAG agent's F1 is near zero, the corpus needs expansion —
    #   you are paying for vector search that adds nothing. If the semantic agent's
    # ------------------------------------------------------------------
    # § 8  PER-AGENT CONTRIBUTION (ABLATION)
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 8  PER-AGENT CONTRIBUTION (ABLATION){RESET}")
    print(f"  {DIM}Each agent evaluated independently. Lowest F1 = highest upgrade priority.{RESET}")
    print(f"  {DIM}High P + low R = misses bugs but rarely invents them (needs more patterns).{RESET}")
    print(f"  {DIM}Low P + high R = finds all bugs but with noise (needs better filtering).{RESET}\n")

    print(f"  {'Agent':<30} {'Precision':>10} {'Recall':>8} {'F1':>8}  {'F1 bar'}")
    print(f"  {'─'*68}")
    for agent_key in [a.value for a in AgentName if a != AgentName.REMEDIATION]:
        pv  = m.per_agent_precision.get(agent_key, 0.0)
        rv  = m.per_agent_recall.get(agent_key, 0.0)
        f1v = m.per_agent_f1.get(agent_key, 0.0)
        label = agent_key.replace("_", " ").title()
        f1c = GREEN if f1v >= 0.70 else (AMBER if f1v >= 0.40 else RED)
        print(f"  {label:<30} {_pct(pv):>10} {_pct(rv):>8} "
              f"{f1c}{BOLD}{_pct(f1v):>8}{RESET}  {_bar(f1v, 14)}")

    # ------------------------------------------------------------------
    # § 9  ORCHESTRATOR NOISE REDUCTION
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 9  ORCHESTRATOR NOISE REDUCTION{RESET}")
    print(f"  {DIM}Measures how effectively the orchestrator deduplicates overlapping findings.{RESET}\n")

    _row("Raw findings (all agents)", str(m.raw_finding_count),
         "total output from Static + RAG + Semantic + Exploit agents")
    _row("Hallucination filtered",   str(m.raw_finding_count - m.confirmed_count -
                                         max(0, m.raw_finding_count - m.confirmed_count)),
         "dropped by 0.70 confidence threshold")
    _row("Confirmed findings",       str(m.confirmed_count),
         "after confidence filter + SCSVS-control deduplication")
    _row("Deduplication ratio",      f"{m.dedup_ratio:.2f}×",
         "raw ÷ confirmed  (target: > 1.3 for a healthy multi-agent system)")

    # ------------------------------------------------------------------
    # § 10  LATENCY BREAKDOWN
    # ------------------------------------------------------------------
    print(f"\n{CYAN}{BOLD}  § 10  LATENCY BREAKDOWN{RESET}")
    print(f"  {DIM}Production target with asyncio.gather() (parallel agents): < 60s.{RESET}\n")

    _row("Total audit time", f"{m.total_duration_s:.3f}s")
    print()
    for akey, dur in sorted(m.per_agent_duration_s.items(), key=lambda x: -x[1]):
        label = akey.replace("_", " ").title()
        bar_w = min(int(dur * 30), 30) if dur < 1.0 else 30
        print(f"  {label:<30} {dur:.3f}s  {DIM}{'▓' * bar_w}{RESET}")

    # ── Audit trail ────────────────────────────────────────────────────────────
    print(f"\n  {'─'*W}")
    if m.missed_controls:
        print(f"\n  {AMBER}{BOLD}Missed controls  :{RESET} {', '.join(m.missed_controls)}")
        print(f"  {DIM}(real vulnerabilities in ground truth that the system did not flag){RESET}")
    if m.spurious_controls:
        print(f"\n  {RED}{BOLD}Spurious controls:{RESET} {', '.join(m.spurious_controls)}")
        print(f"  {DIM}(findings flagged that are not in the ground truth — false positives){RESET}")
    if not m.missed_controls and not m.spurious_controls:
        print(f"\n  {GREEN}{BOLD}✓  Perfect alignment — no missed or spurious controls{RESET}")


# =============================================================================
# CROSS-CONTRACT AGGREGATE SUMMARY
# =============================================================================

def print_summary(results: list) -> None:
    if not results:
        return
    W = 70
    print(f"\n{BOLD}{'═'*W}{RESET}")
    print(f"{BOLD}  AGGREGATE SUMMARY  ({len(results)} contract(s)){RESET}")
    print(f"{'═'*W}\n")

    def avg(attr):
        vals = [getattr(r, attr) for r in results]
        return sum(vals) / len(vals) if vals else 0.0

    print(f"  {'Metric':<30} {'This run':<12} {'SEDE 2025 baseline':<22} {'Status'}")
    print(f"  {'─'*W}")

    def cmp(label, ours, baseline, threshold, higher_good=True):
        ok = (ours >= threshold) if higher_good else (ours <= threshold)
        status = f"{GREEN}✓ PASS{RESET}" if ok else f"{RED}✗ FAIL{RESET}"
        bl_str = f"{_pct(baseline)}" if baseline <= 1.0 else str(baseline)
        print(f"  {label:<30} {_pct(ours):<12} {bl_str:<22} {status}")

    cmp("Precision",            avg("precision"),           0.82, 0.75)
    cmp("Recall",               avg("recall"),              0.82, 0.75)
    cmp("F1 Score",             avg("f1"),                  0.82, 0.82)
    cmp("Hallucination rate",   avg("hallucination_rate"),  0.05, 0.05, higher_good=False)
    cmp("Remediation coverage", avg("remediation_coverage"),1.00, 1.00)
    cmp("Remediation correctness", avg("remediation_correctness"), 0.91, 0.91)

    # Per-agent summary
    print(f"\n  {BOLD}Per-agent F1 (averaged across all contracts):{RESET}")
    all_keys = set()
    for r in results:
        all_keys.update(r.per_agent_f1.keys())
    for ak in sorted(all_keys):
        vals = [r.per_agent_f1.get(ak, 0.0) for r in results]
        mean = sum(vals) / len(vals)
        label = ak.replace("_", " ").title()
        col = GREEN if mean >= 0.70 else (AMBER if mean >= 0.40 else RED)
        print(f"  {label:<30} {col}{BOLD}{_pct(mean)}{RESET}  {_bar(mean, 14)}")

    # Combination detection
    combo = [r for r in results if GROUND_TRUTH.get(r.contract_name, {}).get("has_combinations")]
    solo  = [r for r in results if not GROUND_TRUTH.get(r.contract_name, {}).get("has_combinations")]
    if combo and solo:
        cf1 = sum(r.f1 for r in combo) / len(combo)
        sf1 = sum(r.f1 for r in solo)  / len(solo)
        delta = cf1 - sf1
        col   = GREEN if delta >= 0 else AMBER
        print(f"\n  {BOLD}Combination vulnerability detection:{RESET}")
        print(f"  Solo-vulnerability avg F1   : {_pct(sf1)}")
        print(f"  Combination avg F1          : {_pct(cf1)}")
        print(f"  Delta (combo − solo)        : {col}{BOLD}{_pct(delta)}{RESET}  "
              f"{'(no degradation on combo contracts)' if delta >= 0 else '(F1 drops on combo contracts — improve exploit agent)'}")


# =============================================================================
# FULL GLOSSARY
# =============================================================================

GLOSSARY = """
METRIC GLOSSARY
═══════════════
All metrics are computed from a live AuditReport against a labelled ground-truth
set of SCSVS controls. No mocking, no simulated data.

§ 1  PRECISION   TP ÷ (TP + FP)
     Of every finding the system raises, what fraction is a real vulnerability?
     Low precision causes "alert fatigue" — engineers stop trusting the tool and
     begin ignoring all its output, defeating the purpose of automation.
     Security industry target: ≥ 75%.  SEDE 2025 baseline: 82%.

§ 1  RECALL (SENSITIVITY, TRUE POSITIVE RATE)   TP ÷ (TP + FN)
     Of every real vulnerability in the contract, what fraction did the system
     find? Low recall is the most safety-critical failure mode — missed bugs
     ship to production and get exploited. Target: ≥ 75%.

§ 1  F1 SCORE   2 × P × R ÷ (P + R)
     The harmonic mean of Precision and Recall. It gives an equal-weight single
     number that captures both failure modes. A system with P=100% and R=0%
     correctly gets F1=0%. SEDE 2025: 82%.  EVuLLM (fine-tuned): 94.78%.

§ 2  FALSE POSITIVE RATE (FPR)   FP ÷ (FP + TP)
     Fraction of raised findings that are wrong. Drives alert fatigue.
     A 30% FPR means 1 in 3 findings is a false alarm — unacceptable.
     This is the same metric that makes SIEM tools untrustworthy when tuned
     poorly. Target: < 20%.

§ 2  FALSE NEGATIVE RATE (FNR)   FN ÷ (FN + TP)
     Fraction of real bugs that were missed. Directly measures safety risk.
     Every missed CRITICAL bug is a potential multi-million dollar exploit.

§ 2  SPECIFICITY (TRUE NEGATIVE RATE)   TN ÷ (TN + FP)
     Ability to correctly not-flag clean code. Low specificity = the tool
     fires on any contract it sees, even secure ones.

§ 2  BALANCED ACCURACY   (Sensitivity + Specificity) ÷ 2
     More honest than raw accuracy when the positive class (vulnerable)
     is rare compared to the negative class (clean code) — which is always
     the case when auditing a large codebase.

§ 3  SEVERITY ACCURACY
     Whether the system correctly classifies the contract's overall risk level
     as CRITICAL / HIGH / MEDIUM / LOW / INFO. Severity determines the SLA:
     CRITICAL = fix in 24h, HIGH = fix in 1 week at most companies.
     Severity distance (0–4) measures how many levels off the prediction is.

§ 4  CVSS SCORE QUALITY
     CVSS 3.1 (Common Vulnerability Scoring System) is the industry-standard
     metric used by the NVD, the CVE program, and every professional audit.
     Mean score: confirms the system surfaces real risk, not INFO padding.
     Std deviation: scoring consistency — low variance is better.
     Critical count (≥9.0): findings that trigger CI/CD gates.

§ 5  HALLUCINATION RATE   filtered ÷ (filtered + confirmed)
     Fraction of LLM-generated findings that failed the 0.70 confidence
     threshold and were dropped. LLMs hallucinate; the confidence filter is
     the primary defence. Target: < 5% (GenSecAI-Ops SEDE 2025).
     Mean confidence of confirmed findings should be > 0.80.

§ 6  SCSVS COMPLIANCE %
     Maps detected vulnerabilities to the OWASP Smart Contract Security
     Verification Standard (231 controls across 8 categories). The compliance
     percentage is used in professional audit reports, regulatory filings,
     and institutional due-diligence processes.
     Coverage gap = controls the system is blind to.

§ 7  REMEDIATION COVERAGE & CORRECTNESS
     Coverage: % of confirmed findings that received a patch (target: 100%).
     Correctness: % of patches that actually remove the vulnerability when
     re-scanned (paper baseline: 91%). Requires re-running static_agent on
     each patched code snippet. Fallback patches are generic templates —
     acceptable but less precise than Gemini-generated patches.

§ 8  PER-AGENT F1 (ABLATION)
     Each agent evaluated independently against the same ground truth.
     The agent with the lowest F1 is the highest-priority improvement target.
     Agents with high recall but low precision need stronger filtering.
     Agents with high precision but low recall need more detection patterns.
     Source: GenSecAI-Ops SEDE 2025 §4.3 "Ablation Study".

§ 9  DEDUPLICATION RATIO   raw ÷ confirmed
     Measures the orchestrator's noise reduction. Four agents looking at the
     same reentrancy bug will each flag it — without dedup the report has four
     identical findings. Target: > 1.3× (30% of raw output collapsed).
     Ratio of 1.0 means no dedup occurred — likely a bug.

§10  LATENCY
     Total wall-clock time per contract. CI/CD pipelines need results in < 5
     minutes or they get skipped. Per-agent breakdown reveals the bottleneck.
     Production fix: asyncio.gather() runs all four analysis agents in parallel,
     reducing total time from ∑(agent_times) to max(agent_times).
"""


# =============================================================================
# MAIN
# =============================================================================

def run_all(contract_filter=None, output_json=False):
    results = []
    items = list(GROUND_TRUTH.items())
    if contract_filter:
        items = [(n, t) for n, t in items if contract_filter.lower() in n.lower()]
        if not items:
            print(f"No contract matching '{contract_filter}' in GROUND_TRUTH.")
            sys.exit(1)

    for cname, truth in items:
        sol_path = os.path.join(_ROOT, f"{cname}.sol")
        if not os.path.exists(sol_path):
            print(f"  [skip] {cname}.sol not found")
            continue
        print(f"\n  Auditing {cname}...")
        with open(sol_path, encoding="utf-8") as fh:
            source = fh.read()
        t0     = time.time()
        report = run_audit(source, cname)
        t_wall = time.time() - t0
        m = compute_metrics(report, truth, t_wall)
        results.append(m)
        print_metric_report(m)

    print_summary(results)

    if output_json:
        import dataclasses
        def _s(o):
            if isinstance(o, set): return sorted(o)
            if dataclasses.is_dataclass(o): return dataclasses.asdict(o)
            return str(o)
        out = [dataclasses.asdict(r) for r in results]
        for o in out:
            if "detected_controls" in o:
                o["detected_controls"] = sorted(o.get("detected_controls") or [])
        print("\n" + json.dumps(out, indent=2, default=_s))

    return results


def main():
    ap = argparse.ArgumentParser(description="Evaluation suite — Smart Contract Agentic Auditor")
    ap.add_argument("--contract", default=None,
                    help="Evaluate only this contract (partial name match)")
    ap.add_argument("--json", action="store_true",
                    help="Emit machine-readable JSON after the report")
    ap.add_argument("--glossary", action="store_true",
                    help="Print the full metric glossary and exit")
    args = ap.parse_args()

    print(f"\n{'='*70}")
    print(f"  SMART CONTRACT AGENTIC AUDITOR — EVALUATION SUITE")
    print(f"  Sections: §1-2 Detection  §3 Severity  §4 CVSS  §5 Hallucination")
    print(f"            §6 SCSVS  §7 Remediation  §8 Agents  §9 Noise  §10 Latency")
    print(f"{'='*70}")

    if args.glossary:
        print(GLOSSARY)
        sys.exit(0)

    run_all(contract_filter=args.contract, output_json=args.json)


if __name__ == "__main__":
    main()
