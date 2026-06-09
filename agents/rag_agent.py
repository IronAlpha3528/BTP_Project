"""
agents/rag_agent.py
===================
RAG Retrieval Agent.

BUG-3 FIX: Finding IDs are now assigned sequentially from the deduplicated
list, not from the index in the pre-dedup all_hits list. This ensures IDs
are always RAG-001, RAG-002, ... with no gaps.
"""

import time
from core.models import AgentName, AgentResult, Finding, Severity, VulnCategory
from knowledge.vuln_corpus import search_corpus, ExploitEntry

VULN_TYPE_META = {
    "reentrancy": dict(severity=Severity.CRITICAL, cvss_score=9.1,
                       scsvs_control="SCSVS-CODE-2.1", scsvs_category=VulnCategory.CODE),
    "flash loan": dict(severity=Severity.CRITICAL, cvss_score=9.3,
                       scsvs_control="SCSVS-GOV-4.2", scsvs_category=VulnCategory.GOV),
    "oracle":     dict(severity=Severity.HIGH, cvss_score=8.2,
                       scsvs_control="SCSVS-ORACLE-6.1", scsvs_category=VulnCategory.ORACLE),
    "integer overflow": dict(severity=Severity.HIGH, cvss_score=7.8,
                             scsvs_control="SCSVS-CODE-2.3", scsvs_category=VulnCategory.CODE),
    "access control":  dict(severity=Severity.HIGH, cvss_score=8.0,
                             scsvs_control="SCSVS-AUTH-3.1", scsvs_category=VulnCategory.AUTH),
    "logic error": dict(severity=Severity.HIGH, cvss_score=7.5,
                        scsvs_control="SCSVS-CODE-2.7", scsvs_category=VulnCategory.CODE),
    "slippage":   dict(severity=Severity.HIGH, cvss_score=7.4,
                       scsvs_control="SCSVS-GOV-4.5", scsvs_category=VulnCategory.GOV),
    "delegatecall": dict(severity=Severity.CRITICAL, cvss_score=9.5,
                         scsvs_control="SCSVS-COMM-5.1", scsvs_category=VulnCategory.COMM),
    "selfdestruct": dict(severity=Severity.CRITICAL, cvss_score=9.0,
                         scsvs_control="SCSVS-CODE-2.9", scsvs_category=VulnCategory.CODE),
    "signature":  dict(severity=Severity.HIGH, cvss_score=8.1,
                       scsvs_control="SCSVS-CRYPTO-8.1", scsvs_category=VulnCategory.CRYPTO),
    "unsafe erc20": dict(severity=Severity.MEDIUM, cvss_score=5.8,
                         scsvs_control="SCSVS-COMM-5.3", scsvs_category=VulnCategory.COMM),
}


def _extract_keywords(source: str) -> list[str]:
    """
    Keyword extraction from Solidity source.
    In production: replace with SentenceTransformer + ChromaDB cosine search.
    """
    src_lower = source.lower()
    kw = []
    if any(k in source for k in [".call{", ".send(", ".transfer("]):
        kw.append("reentrancy")
    if "flashloan" in src_lower or "flash_loan" in src_lower:
        kw.append("flash loan")
    if "getspotprice" in src_lower or "oracle" in src_lower or "twap" in src_lower:
        kw.append("oracle")
    # FP fix: require actual overflow indicators, not just balanceOf+transfer
    if any(k in src_lower for k in ["overflow", "underflow", "unchecked"]) or \
       ("pragma solidity" in src_lower and "^0.7" in src_lower and
        any(op in source for op in ["* ", " *"])):
        kw.append("integer overflow")
    # FP fix: only fire on unprotected initializer patterns (SCSVS-AUTH-3.1),
    # NOT on tx.origin contracts (which are SCSVS-AUTH-3.4, caught by static agent)
    if ("initialize" in src_lower and "onlyowner" not in src_lower and
            "require(msg.sender" not in src_lower.replace(" ", "")):
        kw.append("access control")
    # Slippage / sandwich attack detection (SCSVS-GOV-4.5)
    if "minamountout" in src_lower or \
       ("swap" in src_lower and "slippage" in src_lower):
        kw.append("slippage")
    # Delegatecall — proxy pattern / storage hijack (SCSVS-COMM-5.1)
    if "delegatecall" in src_lower:
        kw.append("delegatecall")
    # Selfdestruct — contract kill risk (SCSVS-CODE-2.9)
    if "selfdestruct" in src_lower or "suicide" in src_lower:
        kw.append("selfdestruct")
    # Signature verification without replay protection (SCSVS-CRYPTO-8.1)
    if "ecrecover" in src_lower or "ecdsa.recover" in src_lower:
        kw.append("signature")
    # Unsafe ERC20 interactions — no SafeERC20 (SCSVS-COMM-5.3)
    if ("ierc20" in src_lower or ".transfer(" in src_lower) and \
       "safeerc20" not in src_lower and "safetransfer" not in src_lower:
        kw.append("unsafe erc20")
    return kw


def run(contract_source: str, contract_name: str = "Contract") -> AgentResult:
    start    = time.time()
    all_hits: list[ExploitEntry] = []

    for kw in _extract_keywords(contract_source):
        all_hits.extend(search_corpus(kw))

    # Deduplicate by exploit id, keeping first occurrence
    seen: set[str] = set()
    unique_hits: list[ExploitEntry] = []
    for exploit in all_hits:
        if exploit.id not in seen:
            seen.add(exploit.id)
            unique_hits.append(exploit)

    # BUG-3 FIX: assign sequential IDs from the DEDUPLICATED list
    findings: list[Finding] = []
    seq = 1
    for exploit in unique_hits:
        meta = None
        for k, v in VULN_TYPE_META.items():
            if k in exploit.vuln_type.lower():
                meta = v
                break
        if not meta:
            continue

        findings.append(Finding(
            id=f"RAG-{seq:03d}",          # sequential, never gaps
            agent=AgentName.RAG,
            title=f"Pattern match: {exploit.title}",
            description=(
                f"Contract matches the vulnerability pattern from "
                f"{exploit.protocol} ({exploit.date}, loss: {exploit.loss_usd}). "
                f"{exploit.description}"
            ),
            location=f"{contract_name}.sol (corpus match)",
            confidence=0.78,
            evidence=exploit.vulnerable_pattern.strip(),
            similar_exploit=exploit.source_url,
            **meta,
        ))
        seq += 1

    return AgentResult(
        agent=AgentName.RAG,
        findings=findings,
        raw_output=(f"[DEMO] RAG: {len(all_hits)} corpus hits → "
                    f"{len(unique_hits)} unique → {len(findings)} findings."),
        duration_seconds=round(time.time() - start, 3),
    )
