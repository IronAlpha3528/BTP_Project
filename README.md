# 🛡️ Smart Contract Agentic Auditor

A **multi-agent AI system** that audits Solidity smart contracts for security vulnerabilities, maps findings to the **OWASP SCSVS** compliance framework, generates **CVSS 3.1** scored reports, and produces **patched code** suggestions — powered by **Google Gemini 2.5**.

Built as a BTP (B.Tech Project) demonstration of the **GenSecAI-Ops** architecture (SEDE 2025), extended with OWASP SCSVS compliance scoring and combination-vulnerability detection.

---

## 📑 Table of Contents

- [Features](#-features)
- [Architecture](#-architecture)
- [Project Structure](#-project-structure)
- [Quickstart — Zero Config](#-quickstart--zero-config)
- [Quickstart — With Gemini API](#-quickstart--with-gemini-api)
- [Demo Contracts](#-demo-contracts)
- [The Five Agents](#-the-five-agents)
- [Combination Vulnerability Detection](#-combination-vulnerability-detection)
- [Evaluation & Metrics](#-evaluation--metrics)
- [REST API](#-rest-api)
- [Configuration](#%EF%B8%8F-configuration)
- [Known Limitations](#-known-limitations)
- [Production Roadmap](#-production-roadmap)
- [References](#-references)
- [License](#-license)

---

## ✨ Features

| Capability | Description |
|---|---|
| **Pattern-based detection** | Reentrancy, `tx.origin` auth, unbounded loops, timestamp dependency, floating pragma, unsafe ERC20, delegatecall, selfdestruct |
| **Corpus-matched exploits** | Matches against 11 real DeFi hacks (The DAO, Parity, Beanstalk, Mango Markets, BEC, Nomad, Wormhole, Poly Network, Ronin, Cream Finance) |
| **AI semantic reasoning** | Gemini 2.5 analyses business logic, economic attack surfaces, and asymmetric admin powers |
| **Combination attacks** | Detects multi-vulnerability chains (reentrancy + oracle, phishing + reentry, flash loan + DoS) |
| **PoC exploit construction** | Generates concrete Solidity attacker contracts with step-by-step attack paths |
| **Auto-remediation** | Produces patched Solidity code with inline comments and OpenZeppelin references |
| **OWASP SCSVS scoring** | Maps every finding to specific SCSVS controls with per-category compliance percentages |
| **CVSS 3.1 scores** | Industry-standard severity scoring (0.0–10.0) for every finding |
| **Hallucination filtering** | Confidence threshold at 0.70 drops low-quality LLM outputs |
| **Multiple output formats** | Coloured terminal reports, JSON for CI/CD, REST API for integrations |

---

## 🏗️ Architecture

```
User uploads contract
        ↓
┌──────────────────────────────────────────────────────────┐
│                     ORCHESTRATOR                          │
│  Routes → Aggregates → Deduplicates → Scores → Reports   │
└──┬──────────┬──────────┬──────────┬──────────┬───────────┘
   ↓          ↓          ↓          ↓          ↓
 Static     RAG       Semantic   Exploit   Remediation
 Agent      Agent      Agent      Agent      Agent
 (regex)   (corpus)   (Gemini)   (PoC)     (Gemini)
   ↓          ↓          ↓          ↓          ↓
 Pattern   Exploit    Business   Concrete   Patched
 matches   history    logic      attacks    Solidity
```

**Pipeline flow:**
1. **Fan out** — Contract sent to 4 analysis agents (static, RAG, semantic, exploit)
2. **Aggregate** — All findings collected into a single pool
3. **Filter** — Hallucination confidence filter drops findings below 0.70
4. **Deduplicate** — Same SCSVS control from multiple agents → keep highest CVSS
5. **Remediate** — Remediation agent generates patches for confirmed findings
6. **Score** — SCSVS compliance computed per category
7. **Report** — Final `AuditReport` output (terminal / JSON / API)

---

## 📁 Project Structure

```
BTPSmartContractChecker/
│
├── demo.py                      # Top-level entry point
│
├── VulnerableVault.sol          # Demo: 6 individual vulnerabilities
├── ComboVault.sol               # Demo: 3 combined vulnerability chains
├── FlashGovernance.sol          # Demo: 4-way nested combo attack
│
├── .env.example                 # Copy to .env and add GEMINI_API_KEY
├── .gitignore
├── requirements.txt
├── LICENSE
│
├── agents/
│   ├── orchestrator.py          # Central coordinator — runs all agents
│   ├── static_agent.py          # Pattern matching (Slither/Mythril in prod)
│   ├── rag_agent.py             # Keyword search over exploit corpus
│   ├── semantic_agent.py        # Gemini 2.5 — business logic analysis
│   ├── exploit_agent.py         # PoC construction — 9 patterns + 3 combos
│   └── remediation_agent.py     # Gemini 2.5 — patch generation
│
├── core/
│   ├── models.py                # Pydantic data models (Finding, AuditReport, etc.)
│   └── gemini_client.py         # Gemini REST client with retry + rate limiting
│
├── knowledge/
│   ├── scsvs_db.py              # OWASP SCSVS controls (15 of 231 for demo)
│   └── vuln_corpus.py           # Exploit history (11 real DeFi hacks)
│
├── api/
│   └── main.py                  # FastAPI REST server
│
├── cli/
│   └── audit.py                 # Coloured terminal report renderer
│
└── scripts/
    ├── evaluate.py              # Comprehensive metrics (F1, precision, recall, etc.)
    └── create_pptx.py           # Presentation generator
```

---

## 🚀 Quickstart — Zero Config

The demo runs **without an API key** and without any blockchain toolchain. The semantic and remediation agents return realistic mock responses.

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/BTPSmartContractChecker.git
cd BTPSmartContractChecker

# 2. Create a virtual environment (recommended)
python -m venv venv
source venv/bin/activate        # Linux/Mac
# venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the demo on the built-in vulnerable contract
python demo.py

# 5. Audit a specific contract
python demo.py --contract ComboVault.sol

# 6. Audit all demo contracts in sequence
python demo.py --all

# 7. List available demo contracts
python demo.py --list

# 8. JSON output (for piping or saving)
python demo.py --json > report.json
```

---

## 🔑 Quickstart — With Gemini API

When `GEMINI_API_KEY` is set, the **semantic agent** calls Gemini to reason about business logic, and the **remediation agent** generates bespoke patches.

```bash
# 1. Get a free Gemini API key (no credit card needed)
#    https://aistudio.google.com/app/apikey

# 2. Copy the example env and add your key
cp .env.example .env
# Edit .env → set GEMINI_API_KEY=your-key-here

# 3. Run (Gemini is used automatically when the key is present)
python demo.py
```

### Rate Limits

The free tier for Gemini 2.5 allows **5 requests per minute**. The client enforces a **13-second gap** between calls (60 ÷ 5 = 12s + 1s safety margin). On 429 errors, it retries up to 2 times with exponential backoff.

Typical audit time with Gemini:
- **Semantic analysis**: ~15–25s (including rate-limit wait)
- **Remediation** (batch call): ~20–40s

---

## 📄 Demo Contracts

### `VulnerableVault.sol` — 6 Individual Vulnerabilities

A DeFi vault with one of each of the most common vulnerability classes, planted in separate functions.

| Vulnerability | Function | SCSVS Control | CVSS |
|---|---|---|---|
| Reentrancy | `withdraw()` | SCSVS-CODE-2.1 | 9.1 |
| tx.origin auth | `adminAction()` | SCSVS-AUTH-3.4 | 7.5 |
| Unbounded loop | `distributeRewards()` | SCSVS-BLOCK-7.1 | 5.3 |
| Flash loan governance | `vote()` | SCSVS-GOV-4.2 | 9.3 |
| Spot price oracle | `getCollateralValue()` | SCSVS-ORACLE-6.1 | 8.2 |
| Zero slippage | `swap()` | SCSVS-GOV-4.5 | 7.4 |

> ⚠️ **DO NOT DEPLOY** — These contracts are intentionally vulnerable for educational purposes only.

### `ComboVault.sol` — 3 Combined Chains

A lending vault where three vulnerabilities **amplify each other**:

- **Chain 1** — Reentrancy + Oracle manipulation (Euler / Mango Markets pattern)
- **Chain 2** — tx.origin phishing + reentrancy amplifier
- **Chain 3** — Flash loan + unbounded loop → permanent DoS

### `FlashGovernance.sol` — 4-Way Nested Combo

The hardest test case — a governance + staking contract with a deeply nested attack chain:

1. Flash loan 1M governance tokens
2. Vote with flash-loaned balance (no snapshot)
3. Execute proposal immediately (no timelock)
4. Proposal calls `setRewardRate(MAX_UINT)`
5. Re-enter `claimReward()` during token transfer
6. `claimReward()` uses `block.timestamp` — miner skews it
7. Attacker claims 10× legitimate reward, repays loan, keeps profit

---

## 🤖 The Five Agents

### 1. Static Analysis Agent (`agents/static_agent.py`)

**Method:** Regex pattern matching on Solidity source code.

**Detects:** Reentrancy, `tx.origin`, unbounded loops, `block.timestamp`, delegatecall, selfdestruct, floating pragma, unsafe ERC20, missing zero-address checks, pre-0.8 arithmetic, unchecked call return values, ecrecover without replay protection.

**Confidence:** 0.85 — high precision but limited to syntactic patterns.

**Production upgrade:** Replace with [Slither](https://github.com/crytic/slither) (350+ detectors) and [Mythril](https://github.com/Consensys/mythril) (symbolic execution).

### 2. RAG Retrieval Agent (`agents/rag_agent.py`)

**Method:** Keyword extraction → search against a curated corpus of 11 real DeFi exploits.

**Detects:** Patterns matching The DAO, Parity, Beanstalk, Mango Markets, BEC Token, Nomad Bridge, Wormhole, Poly Network, Ronin, and Cream Finance attacks.

**Confidence:** 0.78 — keyword matching is imprecise.

**Production upgrade:** Replace with [ChromaDB](https://www.trychroma.com/) + [sentence-transformers](https://www.sbert.net/) for vector similarity search over 550+ DeFiHackLabs exploits.

### 3. Semantic Reasoning Agent (`agents/semantic_agent.py`)

**Method:** Sends the full contract to **Gemini 2.5** with a security-expert system prompt.

**Detects:** Business logic flaws, economic attack vectors, asymmetric admin powers, stale snapshots, missing slippage protection, MEV exposure.

**Confidence:** 0.82–0.91 per finding.

**Fallback:** Returns realistic mock responses when no API key is set.

### 4. Exploit Simulation Agent (`agents/exploit_agent.py`)

**Method:** Matches against a playbook of 9 attack patterns (6 single + 3 combination). Combination patterns fire only when **ALL** trigger keywords are present.

**Detects:** Concrete attack scenarios with full Solidity PoC code.

**Confidence:** 0.72–0.93.

**Production upgrade:** Deploy to [Foundry/Anvil](https://book.getfoundry.sh/) fork and run the PoC to confirm exploitability.

### 5. Remediation Agent (`agents/remediation_agent.py`)

**Method:** For each confirmed finding, calls Gemini for a tailored patch. Falls back to static templates keyed by SCSVS control ID when the API is unavailable.

**Covers:** 15 SCSVS controls with pre-built templates. Gemini generates patches for any finding.

**Confidence:** 0.90–0.98 (known controls), 0.40 (novel/unknown).

---

## 🔗 Combination Vulnerability Detection

The system detects attacks where **multiple vulnerabilities chain together**:

| Combo | Pattern | Real-World Example |
|---|---|---|
| Reentrancy + Oracle | Manipulate spot price → borrow against inflated collateral → re-enter | Mango Markets ($117M) |
| tx.origin + Reentrancy | Phishing traps admin → re-enters withdraw path | Poly Network ($611M) |
| Flash Loan + Loop DoS | Flash loan registers thousands of addresses → loop hits gas limit | Various protocols |

The **semantic agent** (when Gemini is live) can also detect combinations not in the playbook by reasoning about how functions interact.

---

## 📊 Evaluation & Metrics

Run the comprehensive evaluation suite:

```bash
python scripts/evaluate.py                          # All contracts
python scripts/evaluate.py --contract VulnerableVault
python scripts/evaluate.py --json                    # Machine-readable
python scripts/evaluate.py --glossary                # Full metric glossary
```

### Metrics Computed

| Metric | Formula | Target |
|---|---|---|
| Precision | TP / (TP + FP) | ≥ 75% |
| Recall | TP / (TP + FN) | ≥ 75% |
| F1 Score | 2 × P × R / (P + R) | ≥ 82% (SEDE 2025) |
| Hallucination rate | Filtered / (Filtered + Kept) | < 5% |
| False Positive Rate | FP / (FP + TP) | < 20% |
| Remediation correctness | Patches that fix / Total | ≥ 91% |

The evaluation includes **10 sections**: Detection Quality, Severity Accuracy, CVSS Quality, Confidence & Hallucination, SCSVS Compliance, Remediation Quality, Per-Agent Ablation, Noise Reduction, and Latency Breakdown.

### Ground Truth

Three demo contracts with labelled SCSVS control violations:
- **VulnerableVault**: 11 vulnerability classes across 6 SCSVS categories
- **ComboVault**: 5 controls across 3 chained combinations
- **FlashGovernance**: 4 controls in a 4-way nested attack chain

---

## 🌐 REST API

```bash
# Install API dependencies
pip install fastapi uvicorn python-multipart

# Start the server
uvicorn api.main:app --reload --port 8000

# Interactive API docs
# Visit: http://localhost:8000/docs
```

### Endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Health check |
| `POST` | `/audit` | Submit contract as JSON body |
| `POST` | `/audit/upload` | Upload a `.sol` file directly |
| `GET` | `/audit/{id}` | Retrieve report by audit ID |
| `GET` | `/audit/{id}/summary` | Lightweight summary for CI gates |
| `GET` | `/reports` | List all reports in session |
| `GET` | `/health` | Reports-in-memory count |

### Example Usage

```bash
# Submit via JSON
curl -X POST http://localhost:8000/audit \
  -H "Content-Type: application/json" \
  -d '{"source_code": "pragma solidity ^0.7.0; ...", "contract_name": "MyContract"}'

# Upload a file
curl -X POST http://localhost:8000/audit/upload -F "file=@VulnerableVault.sol"
```

---

## ⚙️ Configuration

All configuration is done through the `.env` file:

```bash
# Copy the example and edit
cp .env.example .env
```

| Variable | Default | Description |
|---|---|---|
| `GEMINI_API_KEY` | *(required for AI features)* | Your Gemini API key |
| `GEMINI_MODEL` | `gemini-2.5-pro` | Model to use for semantic + remediation agents |

### Internal Tuning Parameters

| Parameter | Location | Default | Purpose |
|---|---|---|---|
| `CONFIDENCE_THRESHOLD` | `orchestrator.py` | 0.70 | Hallucination filter cutoff |
| `MIN_CALL_GAP` | `gemini_client.py` | 13.0s | Rate limit between API calls |
| `MAX_RETRIES` | `gemini_client.py` | 2 | Retry attempts on 429/5xx |

---

## ⚠️ Known Limitations

| Limitation | Impact | Production Fix |
|---|---|---|
| Static agent uses regex, not AST | False positives on safe `.call{}` patterns | Replace with Slither's control-flow analysis |
| RAG uses keyword matching | FP on common patterns (e.g., `balanceOf + transfer`) | Vector similarity with sentence-transformers |
| Semantic agent mocked without API key | No LLM reasoning available | Set `GEMINI_API_KEY` |
| 3 hardcoded combination patterns | Limited combo detection | Cross-agent finding merger + LLM reasoning |
| Single-file contracts only | Multi-contract protocols unsupported | Add import resolver |
| Exploit PoCs not executed | No on-chain verification | Foundry/Anvil integration |
| 15 of 231 SCSVS controls | Subset coverage only | Ingest full OWASP SCSVS YAML |

---

## 🗺️ Production Roadmap

1. **Real static analysis** — Slither (350+ detectors) + Mythril (symbolic execution)
2. **Vector RAG** — ChromaDB + sentence-transformers over 550+ DeFiHackLabs exploits
3. **Parallel agents** — `asyncio.gather()` reduces audit time from ~4min to ~1min
4. **Exploit simulation** — Foundry/Anvil deploys and runs PoC tests
5. **Full SCSVS** — All 231 controls from the OWASP SCSVS YAML repository
6. **CI/CD integration** — GitHub Actions workflow for audit-on-PR
7. **Persistence** — PostgreSQL + SQLAlchemy for audit history
8. **Cross-contract analysis** — Multi-file protocol auditing

---

## 📚 References

- **OWASP SCSVS** — [Smart Contract Security Verification Standard](https://scs.owasp.org/SCSVS)
- **GenSecAI-Ops** — Multi-agent security operations architecture (SEDE 2025)
- **SWC Registry** — [Smart Contract Weakness Classification](https://swcregistry.io)
- **CVSS v3.1** — [Common Vulnerability Scoring System](https://www.first.org/cvss/v3.1/specification-document)
- **DeFiHackLabs** — [Real-world DeFi exploit repository](https://github.com/SunWeb3Sec/DeFiHackLabs)
- **Google Gemini API** — [Documentation](https://ai.google.dev/docs)
- **OpenZeppelin** — [Smart contract security library](https://docs.openzeppelin.com/)
- **EVuLLM** — LLM-based vulnerability detection framework (Electronics 2025)

---

## 📄 License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.

---

> **Disclaimer:** The Solidity contracts included in this repository (`VulnerableVault.sol`, `ComboVault.sol`, `FlashGovernance.sol`) are **intentionally vulnerable** and exist solely for educational and demonstration purposes. **DO NOT deploy them** on any blockchain network.
