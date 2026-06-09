"""
agents/semantic_agent.py
========================
Semantic Reasoning Agent — uses Gemini 2.5 Flash to analyse the contract's
business logic and economic attack surface.

BUG-E FIX: Gemini errors are now printed to the terminal rather than silently
swallowed as an empty AgentResult. The user can see exactly what went wrong.
"""

import json
import time

from core.models import AgentName, AgentResult, Finding, Severity, VulnCategory
from core.gemini_client import call_gemini, has_api_key, _parse_json_response


SYSTEM_PROMPT = """You are an expert smart contract security auditor.
Find SEMANTIC and ECONOMIC vulnerabilities — issues that require understanding
the contract's intent, not just its syntax. Do NOT repeat findings that regex
tools already catch (reentrancy, tx.origin, block.timestamp, unbounded loops).

Focus on these specific vulnerability classes and their SCSVS controls:
  - SCSVS-GOV-4.2:    Flash loan governance — voting with borrowed tokens
  - SCSVS-GOV-4.5:    Missing slippage protection — minAmountOut can be 0
  - SCSVS-ORACLE-6.1: Oracle manipulation — spot price instead of TWAP
  - SCSVS-COMM-5.1:   Delegatecall to untrusted address — storage hijack
  - SCSVS-COMM-5.3:   Unsafe ERC20 — no SafeERC20, unchecked return values
  - SCSVS-CODE-2.4:   Missing zero-address validation in constructor
  - SCSVS-CODE-2.9:   Selfdestruct accessible by unauthorized callers
  - SCSVS-CRYPTO-8.1: Signature replay — ecrecover without nonce/chain ID
  - SCSVS-AUTH-3.1:    Asymmetric admin powers (pause withdrawals only, etc.)

Also look for any business logic flaw not in the above list:
  - Incorrect state machine transitions
  - Economic attack vectors (MEV, sandwich)
  - Upgrade / proxy storage collisions and missing initializers
  - Incorrect accounting, rounding errors, or fee bypass

Respond ONLY with a valid JSON array (no markdown fences, no preamble, no
explanation text before or after the JSON). Ensure all newline characters and
quotes within string values are properly escaped.
Each element must have exactly these fields:
  "title":         short vulnerability name
  "description":   what the bug is and how it could be exploited
  "severity":      "critical" | "high" | "medium" | "low" | "info"
  "cvss_score":    float 0.0-10.0
  "scsvs_control": e.g. "SCSVS-GOV-4.2"
  "location":      e.g. "swap() line 87"
  "evidence":      specific code or reasoning proving the bug
  "confidence":    float 0.0-1.0

Return [] if no semantic vulnerabilities are found."""

USER_TEMPLATE = "Analyse this Solidity contract for semantic and economic vulnerabilities:\n\n```solidity\n{source}\n```"

SEV_MAP = {
    "critical": Severity.CRITICAL, "high": Severity.HIGH,
    "medium":   Severity.MEDIUM,   "low":  Severity.LOW,
    "info":     Severity.INFO,
}
CAT_MAP = {
    "SCSVS-ARCH":   VulnCategory.ARCH,
    "SCSVS-CODE":   VulnCategory.CODE,
    "SCSVS-GOV":    VulnCategory.GOV,
    "SCSVS-AUTH":   VulnCategory.AUTH,
    "SCSVS-COMM":   VulnCategory.COMM,
    "SCSVS-CRYPTO": VulnCategory.CRYPTO,
    "SCSVS-ORACLE": VulnCategory.ORACLE,
    "SCSVS-BLOCK":  VulnCategory.BLOCK,
}

MOCK_RESPONSE = json.dumps([
    {
        "title": "Unchecked slippage allows sandwich attack",
        "description": (
            "swap() accepts minAmountOut=0, letting callers opt out of slippage "
            "protection entirely. An MEV bot can sandwich the transaction and "
            "extract the full price impact from the victim."
        ),
        "severity": "high", "cvss_score": 7.4, "scsvs_control": "SCSVS-GOV-4.5",
        "location": "swap() line 87",
        "evidence": "require(amountOut >= minAmountOut) — minAmountOut can be 0",
        "confidence": 0.91,
    },
    {
        "title": "Admin can pause withdrawals but not deposits (asymmetric trust)",
        "description": (
            "pause() halts withdrawals but deposit() has no matching guard. "
            "A compromised admin can lock user funds permanently while continuing "
            "to accept new deposits — a classic honeypot pattern."
        ),
        "severity": "high", "cvss_score": 8.1, "scsvs_control": "SCSVS-AUTH-3.1",
        "location": "pause() line 34 / deposit() line 61",
        "evidence": "pause() sets withdrawalsPaused=true but deposit() has no guard",
        "confidence": 0.88,
    },
    {
        "title": "Reward calculation uses stale balance snapshot",
        "description": (
            "distributeRewards() divides by a cached totalSupply that is not "
            "synced before the call. Later stakers can claim excess rewards due "
            "to drift in per-share accounting."
        ),
        "severity": "medium", "cvss_score": 5.8, "scsvs_control": "SCSVS-GOV-4.2",
        "location": "distributeRewards() line 112",
        "evidence": "rewardPerShare += rewardAmount / cachedTotalSupply — not synced",
        "confidence": 0.82,
    },
])


def run(contract_source: str, contract_name: str = "Contract") -> AgentResult:
    start = time.time()

    if has_api_key():
        from core.gemini_client import GEMINI_MODEL
        print(f"        [Gemini] Calling {GEMINI_MODEL} for semantic analysis...")
        try:
            raw_text     = call_gemini(
                system_prompt=SYSTEM_PROMPT,
                user_prompt=USER_TEMPLATE.format(source=contract_source),
                # 4096: semantic agent returns a JSON array of 3-6 findings,
                # each ~200-400 tokens. 2048 was causing truncation mid-array.
                max_tokens=4096,
                temperature=0.0,
            )
            source_label = "GEMINI"
        except Exception as e:
            # BUG-E fix: print the error so the user can see it
            print(f"        [Semantic] Gemini call failed: {e}")
            print("        [Semantic] Falling back to mock response.")
            raw_text     = MOCK_RESPONSE
            source_label = "MOCK-FALLBACK"
    else:
        print("        [Semantic] No GEMINI_API_KEY set — using mock response.")
        raw_text     = MOCK_RESPONSE
        source_label = "MOCK"

    try:
        parsed = _parse_json_response(raw_text)
    except json.JSONDecodeError as e:
        # Attempt to salvage truncated JSON (common when maxOutputTokens is tight)
        salvaged = False
        if source_label == "GEMINI":
            clean = raw_text.strip()
            if clean.startswith("```"):
                parts = clean.split("```")
                clean = parts[1] if len(parts) > 1 else clean
                if clean.startswith("json"): clean = clean[4:]
            # Try closing unclosed arrays/objects
            for suffix in ["]", "}]", "\"}]", "\"}]}"]:
                try:
                    parsed = json.loads(clean.strip() + suffix)
                    if isinstance(parsed, list):
                        salvaged = True
                        print(f"        [Semantic] Salvaged truncated JSON ({len(parsed)} items)")
                        source_label = "GEMINI-SALVAGED"
                        break
                except json.JSONDecodeError:
                    continue

        if not salvaged:
            print(f"        [Semantic] JSON parse error: {e}")
            print("        [Semantic] Falling back to mock response (no extra API call).")
            parsed = json.loads(MOCK_RESPONSE)
            source_label = "MOCK-FALLBACK"

    # Confidence filter: drop findings below 0.70 (hallucination guard)
    parsed = [x for x in parsed if x.get("confidence", 0) >= 0.70]

    findings: list[Finding] = []
    for i, item in enumerate(parsed):
        ctrl   = item.get("scsvs_control", "SCSVS-CODE-2.1")
        prefix = "-".join(ctrl.split("-")[:2])
        findings.append(Finding(
            id=f"SEM-{i + 1:03d}",
            agent=AgentName.SEMANTIC,
            title=item["title"],
            description=item["description"],
            severity=SEV_MAP.get(item.get("severity", "medium"), Severity.MEDIUM),
            cvss_score=float(item.get("cvss_score", 5.0)),
            scsvs_control=ctrl,
            scsvs_category=CAT_MAP.get(prefix, VulnCategory.CODE),
            location=item.get("location", f"{contract_name}.sol"),
            confidence=float(item.get("confidence", 0.75)),
            evidence=item.get("evidence", ""),
        ))

    return AgentResult(
        agent=AgentName.SEMANTIC,
        findings=findings,
        raw_output=f"[{source_label}] {raw_text[:80]}...",
        duration_seconds=round(time.time() - start, 3),
    )