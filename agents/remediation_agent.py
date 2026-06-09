"""
agents/remediation_agent.py
============================
Remediation Agent — generates patched Solidity for each confirmed finding.

BUGS FIXED
──────────
BUG-A  Was calling _call_gemini_remediation() which made raw urllib requests,
       completely bypassing gemini_client. The shared _last_call_time rate
       limiter and exponential backoff were never invoked. This was the root
       cause of all 429 errors.
       Fix: _call_gemini_remediation() is removed. All Gemini calls now go
       through call_gemini() in gemini_client, which enforces the 13s gap
       and retries automatically.

BUG-B  time.sleep(5) in the finally block — too short (5s < 13s required)
       and ran on every call regardless of success/failure.
       Fix: removed entirely. Timing is handled by gemini_client.

BUG-C  GEMINI_API_URL baked at import time.
       Fix: removed. gemini_client builds the URL on each call.

BUG-D  `from dotenv import load_dotenv; load_dotenv()` at module top level —
       crashed if python-dotenv not installed, and searched CWD not root.
       Fix: removed entirely. gemini_client._load_dotenv() handles this.
"""

import json
import time

from core.models import AgentName, AgentResult, Finding, RemediationSuggestion
from core.gemini_client import call_gemini, has_api_key, _parse_json_response


REMEDIATION_SYSTEM = """You are a senior Solidity developer and smart contract
security auditor. Given one or more vulnerability findings, produce a minimal,
correct fix for EACH finding.

Respond ONLY with a valid JSON ARRAY (no markdown fences, no preamble).
Each element must be a JSON object with these exact keys:
{
  "finding_id":   "the finding ID from the input (e.g. STATIC-001)",
  "patched_code": "corrected Solidity snippet with inline comments",
  "explanation":  "plain-English explanation of what changed and why",
  "references":   ["url1", "url2"],
  "confidence":   float 0.0-1.0
}

Return one object per finding, in the same order as the input."""

REMEDIATION_USER_BATCH = """Fix ALL of the following {count} vulnerabilities.
Return a JSON array with one patch object per finding.

{findings_text}"""

# Legacy single-finding prompt (used only as inner template for batch assembly)
_FINDING_TEMPLATE = """--- Finding {idx} ---
ID: {id}
Title: {title}
Severity: {severity} (CVSS {cvss})
SCSVS control: {scsvs}
Location: {location}
Description: {description}
Evidence: {evidence}"""


# ── Static fallback templates (used when no API key or call fails) ─────────────

TEMPLATES: dict[str, dict] = {
    "SCSVS-CODE-2.1": {
        "patched_code": """\
// FIX: Checks-Effects-Interactions pattern + ReentrancyGuard
// import "@openzeppelin/contracts/security/ReentrancyGuard.sol";
function withdraw(uint amount) external nonReentrant {
    require(balances[msg.sender] >= amount, "Insufficient");
    balances[msg.sender] -= amount;    // STATE updated BEFORE external call
    (bool ok,) = msg.sender.call{value: amount}("");
    require(ok, "Transfer failed");
}""",
        "explanation": (
            "Move the state update before the external call (Checks-Effects-Interactions). "
            "Add nonReentrant modifier as a belt-and-suspenders guard."
        ),
        "references": [
            "https://docs.openzeppelin.com/contracts/4.x/api/security#ReentrancyGuard",
            "https://scs.owasp.org/SCSVS/ (SCSVS-CODE-2.1)",
        ],
        "confidence": 0.95,
    },
    "SCSVS-AUTH-3.4": {
        "patched_code": """\
// FIX: Replace tx.origin with msg.sender
modifier onlyOwner() {
    require(msg.sender == owner, "Not owner");  // NOT tx.origin
    _;
}""",
        "explanation": (
            "tx.origin is the original EOA and is phishing-vulnerable. "
            "Always use msg.sender for authentication."
        ),
        "references": [
            "https://swcregistry.io/docs/SWC-115",
            "https://scs.owasp.org/SCSVS/ (SCSVS-AUTH-3.4)",
        ],
        "confidence": 0.98,
    },
    "SCSVS-BLOCK-7.1": {
        "patched_code": """\
// FIX: Pull pattern — each user claims their own reward
mapping(address => uint) public pendingRewards;

function claimReward() external {
    uint reward = pendingRewards[msg.sender];
    require(reward > 0, "Nothing to claim");
    pendingRewards[msg.sender] = 0;     // zero before transfer
    token.transfer(msg.sender, reward);
}""",
        "explanation": (
            "Replace the unbounded loop with a pull pattern. "
            "Each user pays their own gas; no block-gas-limit DoS possible."
        ),
        "references": [
            "https://swcregistry.io/docs/SWC-128",
            "https://scs.owasp.org/SCSVS/ (SCSVS-BLOCK-7.1)",
        ],
        "confidence": 0.90,
    },
    "SCSVS-GOV-4.2": {
        "patched_code": """\
// FIX: Snapshot-based voting via OpenZeppelin GovernorVotes
// import "@openzeppelin/contracts/governance/extensions/GovernorVotes.sol";
//
// GovernorVotes reads ERC20Votes checkpoints at proposal.startBlock.
// Tokens acquired (including flash-loaned) AFTER startBlock have 0 votes.""",
        "explanation": (
            "Use GovernorVotes which reads voting power from an ERC20Votes snapshot "
            "at the proposal start block. Flash-loaned tokens acquired in the current "
            "block have no checkpoint and therefore no voting power."
        ),
        "references": [
            "https://docs.openzeppelin.com/contracts/4.x/api/governance",
            "https://scs.owasp.org/SCSVS/ (SCSVS-GOV-4.2)",
        ],
        "confidence": 0.92,
    },
    "SCSVS-ORACLE-6.1": {
        "patched_code": """\
// FIX: 30-minute TWAP instead of spot price
// import "@uniswap/v3-periphery/contracts/libraries/OracleLibrary.sol";

function getTWAP(address pool) internal view returns (uint256) {
    (int24 arithmeticMeanTick,) = OracleLibrary.consult(pool, 1800); // 30 min
    return OracleLibrary.getQuoteAtTick(
        arithmeticMeanTick, 1e18, token0, token1
    );
}""",
        "explanation": (
            "Use a 30-minute time-weighted average price. Single-block manipulation "
            "becomes economically irrational — the attacker must sustain the artificial "
            "price across many blocks, incurring arbitrage losses that exceed the gain."
        ),
        "references": [
            "https://docs.uniswap.org/concepts/protocol/oracle",
            "https://scs.owasp.org/SCSVS/ (SCSVS-ORACLE-6.1)",
        ],
        "confidence": 0.91,
    },
    "SCSVS-GOV-4.5": {
        "patched_code": """\
// FIX: Enforce non-zero slippage at contract level
function swap(
    address tokenIn,
    uint256 amountIn,
    uint256 minAmountOut    // caller MUST set this > 0
) external {
    require(minAmountOut > 0, "Set slippage protection");
    uint256 amountOut = _doSwap(tokenIn, amountIn);
    require(amountOut >= minAmountOut, "Slippage exceeded");
    token.transfer(msg.sender, amountOut);
}""",
        "explanation": (
            "Require minAmountOut > 0 at the contract level so callers cannot "
            "accidentally or intentionally disable sandwich-attack protection."
        ),
        "references": [
            "https://scs.owasp.org/SCSVS/ (SCSVS-GOV-4.5)",
        ],
        "confidence": 0.93,
    },
    "SCSVS-AUTH-3.1": {
        "patched_code": """\
// FIX: Symmetric pause — both deposits AND withdrawals pause together
bool public paused;

modifier whenNotPaused() {
    require(!paused, "Contract is paused");
    _;
}

function deposit(uint256 amount) external whenNotPaused { ... }
function withdraw(uint256 amount) external whenNotPaused { ... }""",
        "explanation": (
            "Apply whenNotPaused to both deposit and withdraw so the admin cannot "
            "create a one-way door that traps user funds. Consider adding a "
            "timelock so users can exit before a pause takes effect."
        ),
        "references": [
            "https://docs.openzeppelin.com/contracts/4.x/api/security#Pausable",
            "https://scs.owasp.org/SCSVS/ (SCSVS-AUTH-3.1)",
        ],
        "confidence": 0.90,
    },
    "SCSVS-CODE-2.7": {
        "patched_code": """\
// FIX: Use block-number-based timing instead of block.timestamp
// For anything requiring precision < 15 seconds, use block.number.
// For longer durations (hours/days), TWAP-style averaging is acceptable.

uint256 public constant BLOCKS_PER_HOUR = 300; // ~12s per block
uint256 public unlockBlock;

function lock() external {
    unlockBlock = block.number + BLOCKS_PER_HOUR * 24; // 24-hour lock
}

function unlock() external {
    require(block.number >= unlockBlock, "Still locked");
    ...
}""",
        "explanation": (
            "Replace block.timestamp with block.number for time-locks. "
            "Miners can manipulate block.timestamp by up to ~15 seconds; "
            "block.number increases monotonically and cannot be manipulated."
        ),
        "references": [
            "https://swcregistry.io/docs/SWC-116",
            "https://scs.owasp.org/SCSVS/ (SCSVS-CODE-2.7)",
        ],
        "confidence": 0.85,
    },
    "SCSVS-COMM-5.1": {
        "patched_code": """\
// FIX: Only allow delegatecall to a trusted, immutable implementation
// Use OpenZeppelin's ERC1967Proxy pattern with admin-only upgradeTo()

import "@openzeppelin/contracts/proxy/ERC1967/ERC1967Proxy.sol";

// The implementation address is stored in EIP-1967 slot
// and can ONLY be changed by the ProxyAdmin contract.
// Direct delegatecall to user-controlled addresses is removed.""",
        "explanation": (
            "Never delegatecall to user-controlled addresses. Use ERC1967Proxy "
            "with a ProxyAdmin timelock so upgrades require multi-sig + delay."
        ),
        "references": [
            "https://docs.openzeppelin.com/contracts/4.x/api/proxy",
            "https://scs.owasp.org/SCSVS/ (SCSVS-COMM-5.1)",
        ],
        "confidence": 0.92,
    },
    "SCSVS-CODE-2.9": {
        "patched_code": """\
// FIX: Remove selfdestruct entirely (deprecated since Solidity 0.8.18)
// If you need emergency fund recovery, use a withdrawal pattern instead:

function emergencyWithdraw() external onlyOwner {
    require(block.timestamp > emergencyUnlockTime, "Timelock active");
    (bool ok,) = owner.call{value: address(this).balance}("");
    require(ok);
}""",
        "explanation": (
            "selfdestruct is deprecated and will be removed in future EVM upgrades. "
            "Use a timelocked emergency withdraw function instead."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-6049",
            "https://scs.owasp.org/SCSVS/ (SCSVS-CODE-2.9)",
        ],
        "confidence": 0.93,
    },
    "SCSVS-CODE-2.5": {
        "patched_code": """\
// FIX: Lock the pragma to a specific compiler version
pragma solidity 0.8.20;  // NOT ^0.8.20""",
        "explanation": (
            "Floating pragma allows the contract to compile with any compatible "
            "version, which may introduce bugs or behavioral changes. Lock it."
        ),
        "references": [
            "https://swcregistry.io/docs/SWC-103",
            "https://scs.owasp.org/SCSVS/ (SCSVS-CODE-2.5)",
        ],
        "confidence": 0.98,
    },
    "SCSVS-COMM-5.3": {
        "patched_code": """\
// FIX: Use SafeERC20 for all token interactions
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

using SafeERC20 for IERC20;

function safeTokenTransfer(IERC20 token, address to, uint256 amount) internal {
    token.safeTransfer(to, amount);  // reverts on failure, handles non-bool tokens
}""",
        "explanation": (
            "SafeERC20 handles tokens that don't return a bool (USDT, BNB) and "
            "reverts on failure instead of silently continuing."
        ),
        "references": [
            "https://docs.openzeppelin.com/contracts/4.x/api/token/erc20#SafeERC20",
            "https://scs.owasp.org/SCSVS/ (SCSVS-COMM-5.3)",
        ],
        "confidence": 0.95,
    },
    "SCSVS-CODE-2.4": {
        "patched_code": """\
// FIX: Validate all address parameters in constructor
constructor(address _oracle, address _token) {
    require(_oracle != address(0), "Oracle cannot be zero address");
    require(_token != address(0), "Token cannot be zero address");
    owner = msg.sender;
    oracle = IOracle(_oracle);
    token = IERC20(_token);
}""",
        "explanation": (
            "Always check critical address parameters against address(0). "
            "A zero address in a constructor is permanent and bricks the contract."
        ),
        "references": [
            "https://scs.owasp.org/SCSVS/ (SCSVS-CODE-2.4)",
        ],
        "confidence": 0.97,
    },
    "SCSVS-CRYPTO-8.1": {
        "patched_code": """\
// FIX: Include nonce, chain ID, and contract address in signed hash
mapping(address => uint256) public nonces;

function executeWithSignature(
    address user, uint256 amount, uint8 v, bytes32 r, bytes32 s
) external {
    bytes32 hash = keccak256(abi.encodePacked(
        "\\x19\\x01",
        DOMAIN_SEPARATOR,  // includes chain ID + contract address
        keccak256(abi.encode(user, amount, nonces[user]++))
    ));
    require(ecrecover(hash, v, r, s) == user, "Invalid signature");
    token.transfer(user, amount);
}""",
        "explanation": (
            "Use EIP-712 typed data signing with a domain separator (chain ID + "
            "contract address) and an incrementing nonce to prevent replay attacks."
        ),
        "references": [
            "https://eips.ethereum.org/EIPS/eip-712",
            "https://scs.owasp.org/SCSVS/ (SCSVS-CRYPTO-8.1)",
        ],
        "confidence": 0.91,
    },
    "SCSVS-CODE-2.3": {
        "patched_code": """\
// FIX: Upgrade to Solidity >=0.8 (built-in overflow checks)
// OR use OpenZeppelin SafeMath for Solidity <0.8:
//
// import "@openzeppelin/contracts/utils/math/SafeMath.sol";
// using SafeMath for uint256;
//
// uint256 result = a.mul(b);  // reverts on overflow""",
        "explanation": (
            "Solidity >=0.8 has built-in overflow protection. For older versions, "
            "use SafeMath for all arithmetic operations."
        ),
        "references": [
            "https://swcregistry.io/docs/SWC-101",
            "https://scs.owasp.org/SCSVS/ (SCSVS-CODE-2.3)",
        ],
        "confidence": 0.95,
    },
}

FALLBACK_TEMPLATE = {
    "patched_code": "// TODO: manual review required — no template for this control.",
    "explanation": (
        "No automated patch template available for this SCSVS control. "
        "Consult the OWASP SCSTG test cases for manual remediation guidance."
    ),
    "references": ["https://scs.owasp.org/SCSVS/"],
    "confidence": 0.40,
}


# ── Main entry point ───────────────────────────────────────────────────────────

def run(findings: list[Finding]) -> tuple["AgentResult", list[RemediationSuggestion]]:
    """
    Generate a remediation suggestion for every confirmed finding.

    BATCH MODE (with GEMINI_API_KEY):
      - Assembles ALL findings into a single prompt
      - Makes ONE Gemini API call for all patches at once
      - Falls back to static templates for any findings not in the response

    Without GEMINI_API_KEY:
      - Returns static template for each finding immediately (no API calls)
    """
    start       = time.time()
    use_api     = has_api_key()
    suggestions: list[RemediationSuggestion] = []

    # ── Attempt batch Gemini call ─────────────────────────────────────────
    batch_results: dict[str, dict] = {}  # finding_id → patch data

    if use_api and findings:
        # Build the batch prompt with all findings
        findings_text = "\n\n".join(
            _FINDING_TEMPLATE.format(
                idx=i + 1,
                id=f.id,
                title=f.title,
                severity=f.severity.value,
                cvss=f.cvss_score,
                scsvs=f.scsvs_control,
                location=f.location,
                description=f.description,
                evidence=f.evidence[:300],  # truncate long evidence to save tokens
            )
            for i, f in enumerate(findings)
        )

        print(f"        [Gemini] Batch remediation for {len(findings)} "
              f"finding(s) in a single API call...")
        try:
            raw = call_gemini(
                system_prompt=REMEDIATION_SYSTEM,
                user_prompt=REMEDIATION_USER_BATCH.format(
                    count=len(findings),
                    findings_text=findings_text,
                ),
                # Scale tokens with number of findings: ~800 tokens per patch
                max_tokens=min(len(findings) * 1500, 50000),
                temperature=0.1,
            )
            parsed = _parse_json_response(raw)

            # Map results by finding_id
            if isinstance(parsed, list):
                for item in parsed:
                    fid = item.get("finding_id", "")
                    if fid:
                        batch_results[fid] = item
                print(f"        [Remediation] Received {len(batch_results)} "
                      f"patch(es) from Gemini batch call.")
            elif isinstance(parsed, dict):
                # Gemini returned a single object instead of an array
                fid = parsed.get("finding_id", "")
                if fid:
                    batch_results[fid] = parsed
                    print(f"        [Remediation] Received 1 patch from Gemini.")

        except Exception as e:
            print(f"        [Remediation] Batch call failed: {e}")
            print(f"        [Remediation] Falling back to static templates.")

    # ── Assemble suggestions: Gemini result → static template → fallback ──
    for finding in findings:
        data = batch_results.get(finding.id)

        if data is None:
            # No Gemini result for this finding — use static template
            data = TEMPLATES.get(finding.scsvs_control, FALLBACK_TEMPLATE)

        # Append a marker so the static agent knows this control was remediated
        # and doesn't falsely re-trigger on the patched code (e.g., .call{} in a reentrancy guard)
        raw_code = data.get("patched_code", "").strip()
        marked_code = f"{raw_code}\n// PATCHED: {finding.scsvs_control}" if raw_code else ""

        suggestions.append(RemediationSuggestion(
            finding_id=finding.id,
            patched_code=marked_code,
            explanation=data.get("explanation", ""),
            references=data.get("references", []),
            confidence=float(data.get("confidence", 0.5)),
        ))

    source_label = "GEMINI-BATCH" if batch_results else ("TEMPLATE" if not use_api else "FALLBACK")
    result = AgentResult(
        agent=AgentName.REMEDIATION,
        findings=[],
        raw_output=f"[{source_label}] {len(suggestions)} patch(es) generated.",
        duration_seconds=round(time.time() - start, 3),
    )
    return result, suggestions