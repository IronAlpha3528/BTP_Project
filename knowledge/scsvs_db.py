"""
knowledge/scsvs_db.py
=====================
In-memory representation of OWASP SCSVS controls.

In production:
- Load all 231 controls from the official OWASP SCSVS JSON/YAML
- Store in ChromaDB with vector embeddings so the RAG agent can do
  semantic lookup ("find controls related to reentrancy")
- Sync nightly from https://github.com/OWASP/owasp-scs
"""

from dataclasses import dataclass
from core.models import VulnCategory


@dataclass
class SCSVSControl:
    id: str                  # e.g. "SCSVS-CODE-2.3"
    category: VulnCategory
    title: str
    description: str
    test_cases: list[str]    # Links to SCSTG test IDs


# ── Subset of real SCSVS controls used in the demo ───────────────────────────
# In production: replace with full 231-item list parsed from the OWASP repo.

SCSVS_CONTROLS: dict[str, SCSVSControl] = {

    # SCSVS-CODE — Secure development
    "SCSVS-CODE-2.1": SCSVSControl(
        id="SCSVS-CODE-2.1",
        category=VulnCategory.CODE,
        title="Reentrancy Guard",
        description="Verify that state changes happen BEFORE external calls "
                    "(Checks-Effects-Interactions pattern) or a reentrancy guard is used.",
        test_cases=["SCSTG-TEST-0001"],
    ),
    "SCSVS-CODE-2.3": SCSVSControl(
        id="SCSVS-CODE-2.3",
        category=VulnCategory.CODE,
        title="Integer Overflow/Underflow",
        description="Verify that arithmetic operations use SafeMath or Solidity >=0.8 "
                    "which has built-in overflow checks.",
        test_cases=["SCSTG-TEST-0003"],
    ),
    "SCSVS-CODE-2.7": SCSVSControl(
        id="SCSVS-CODE-2.7",
        category=VulnCategory.CODE,
        title="Unchecked Return Values",
        description="Verify that return values of low-level calls (call, delegatecall, "
                    "send) are always checked.",
        test_cases=["SCSTG-TEST-0007"],
    ),

    # SCSVS-AUTH — Access control
    "SCSVS-AUTH-3.1": SCSVSControl(
        id="SCSVS-AUTH-3.1",
        category=VulnCategory.AUTH,
        title="Function Visibility",
        description="Verify that all functions have explicit visibility modifiers and "
                    "sensitive functions are restricted to authorized callers.",
        test_cases=["SCSTG-TEST-0010"],
    ),
    "SCSVS-AUTH-3.4": SCSVSControl(
        id="SCSVS-AUTH-3.4",
        category=VulnCategory.AUTH,
        title="tx.origin Authentication",
        description="Verify that tx.origin is never used for authentication; "
                    "use msg.sender instead.",
        test_cases=["SCSTG-TEST-0014"],
    ),

    # SCSVS-GOV — Business logic & economic
    "SCSVS-GOV-4.2": SCSVSControl(
        id="SCSVS-GOV-4.2",
        category=VulnCategory.GOV,
        title="Flash Loan Attack Surface",
        description="Verify that price-sensitive operations cannot be manipulated "
                    "via flash loans or single-block price changes.",
        test_cases=["SCSTG-TEST-0020"],
    ),
    "SCSVS-GOV-4.5": SCSVSControl(
        id="SCSVS-GOV-4.5",
        category=VulnCategory.GOV,
        title="Front-Running Protection",
        description="Verify that transaction ordering cannot be exploited by miners "
                    "or MEV bots to extract value (commit-reveal or similar).",
        test_cases=["SCSTG-TEST-0023"],
    ),

    # SCSVS-ORACLE — Arithmetic & oracle safety
    "SCSVS-ORACLE-6.1": SCSVSControl(
        id="SCSVS-ORACLE-6.1",
        category=VulnCategory.ORACLE,
        title="Oracle Manipulation",
        description="Verify that price oracles use TWAPs (time-weighted average prices) "
                    "and cannot be manipulated within a single block.",
        test_cases=["SCSTG-TEST-0030"],
    ),

    # SCSVS-BLOCK — DoS
    "SCSVS-BLOCK-7.1": SCSVSControl(
        id="SCSVS-BLOCK-7.1",
        category=VulnCategory.BLOCK,
        title="Unbounded Loops",
        description="Verify that loops over dynamic arrays are bounded or paginated "
                    "to prevent block gas limit DoS.",
        test_cases=["SCSTG-TEST-0040"],
    ),

    # SCSVS-COMM — Contract interaction
    "SCSVS-COMM-5.1": SCSVSControl(
        id="SCSVS-COMM-5.1",
        category=VulnCategory.COMM,
        title="Delegatecall Safety",
        description="Verify that delegatecall targets are trusted and immutable, "
                    "or protected by access control. delegatecall to user-controlled "
                    "addresses allows storage hijacking.",
        test_cases=["SCSTG-TEST-0050"],
    ),
    "SCSVS-COMM-5.3": SCSVSControl(
        id="SCSVS-COMM-5.3",
        category=VulnCategory.COMM,
        title="Safe Token Interactions",
        description="Verify that ERC20 token interactions use SafeERC20 wrappers "
                    "or check return values. Some tokens (USDT) do not return bool.",
        test_cases=["SCSTG-TEST-0053"],
    ),

    # SCSVS-CODE (additional)
    "SCSVS-CODE-2.4": SCSVSControl(
        id="SCSVS-CODE-2.4",
        category=VulnCategory.CODE,
        title="Zero-Address Validation",
        description="Verify that critical address parameters (owner, oracle, token) "
                    "are validated against address(0) to prevent bricking.",
        test_cases=["SCSTG-TEST-0004"],
    ),
    "SCSVS-CODE-2.5": SCSVSControl(
        id="SCSVS-CODE-2.5",
        category=VulnCategory.CODE,
        title="Compiler Version Pinning",
        description="Verify that the Solidity pragma is locked to a specific version "
                    "to prevent unexpected behavior from compiler upgrades.",
        test_cases=["SCSTG-TEST-0005"],
    ),
    "SCSVS-CODE-2.9": SCSVSControl(
        id="SCSVS-CODE-2.9",
        category=VulnCategory.CODE,
        title="Selfdestruct Protection",
        description="Verify that selfdestruct/suicide is not accessible by unauthorized "
                    "callers, or is removed entirely (deprecated in Solidity 0.8.18+).",
        test_cases=["SCSTG-TEST-0009"],
    ),

    # SCSVS-CRYPTO — Cryptographic usage
    "SCSVS-CRYPTO-8.1": SCSVSControl(
        id="SCSVS-CRYPTO-8.1",
        category=VulnCategory.CRYPTO,
        title="Signature Replay Protection",
        description="Verify that ecrecover-based signature verification includes a "
                    "nonce, chain ID, and contract address to prevent replay attacks.",
        test_cases=["SCSTG-TEST-0080"],
    ),
}


def get_control(control_id: str) -> SCSVSControl | None:
    return SCSVS_CONTROLS.get(control_id)


def get_controls_for_category(category: VulnCategory) -> list[SCSVSControl]:
    return [c for c in SCSVS_CONTROLS.values() if c.category == category]


def compute_scsvs_coverage(violated_control_ids: list[str]) -> dict:
    """
    Given a list of violated SCSVS control IDs, compute per-category coverage.

    Production TODO:
    - Use the full 231-control set
    - Weight critical controls (AUTH, CODE) higher than informational ones
    """
    from collections import defaultdict

    total_by_cat:  dict[VulnCategory, int] = defaultdict(int)
    failed_by_cat: dict[VulnCategory, int] = defaultdict(int)

    for ctrl in SCSVS_CONTROLS.values():
        total_by_cat[ctrl.category] += 1

    for ctrl_id in violated_control_ids:
        ctrl = get_control(ctrl_id)
        if ctrl:
            failed_by_cat[ctrl.category] += 1

    results = []
    for cat, total in total_by_cat.items():
        failed  = failed_by_cat.get(cat, 0)
        passed  = total - failed
        results.append({
            "category":     cat,
            "total_controls": total,
            "passed":       passed,
            "failed":       failed,
            "coverage_pct": round(passed / total * 100, 1) if total else 100.0,
        })
    return results
