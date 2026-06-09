"""
knowledge/vuln_corpus.py
========================
A small, curated corpus of known smart contract exploits used by the RAG agent.

In production:
- This is replaced by a ChromaDB / FAISS vector store
- Each entry is embedded with sentence-transformers (all-MiniLM-L6-v2 or similar)
- The RAG agent embeds the incoming contract, then does a cosine-similarity
  top-k lookup to find the most relevant historical exploits
- Sources to ingest:
    * DeFiHackLabs   — https://github.com/SunWeb3Sec/DeFiHackLabs
    * DeFiVulnLabs  — https://github.com/SunWeb3Sec/DeFiVulnLabs
    * Trail of Bits "Not So Smart Contracts"
    * Smart Contract VulnDB (tintinweb)
    * Solodit audit reports (263+ reports)
"""

from dataclasses import dataclass


@dataclass
class ExploitEntry:
    id: str
    title: str
    protocol: str           # e.g. "The DAO", "Parity Wallet"
    date: str
    loss_usd: str
    vuln_type: str          # Plain-text category
    scsvs_control: str      # Which SCSVS control it violates
    description: str
    vulnerable_pattern: str  # Canonical Solidity anti-pattern
    source_url: str


EXPLOIT_CORPUS: list[ExploitEntry] = [

    ExploitEntry(
        id="EXPLOIT-001",
        title="The DAO Reentrancy Attack",
        protocol="The DAO",
        date="2016-06-17",
        loss_usd="$60,000,000",
        vuln_type="Reentrancy",
        scsvs_control="SCSVS-CODE-2.1",
        description="The DAO's withdraw function sent ETH before zeroing the balance, "
                    "allowing the attacker to recursively call back and drain funds.",
        vulnerable_pattern="""
// VULNERABLE: external call BEFORE state update
function withdraw(uint amount) public {
    require(balances[msg.sender] >= amount);
    (bool ok, ) = msg.sender.call{value: amount}("");  // ← attacker re-enters here
    require(ok);
    balances[msg.sender] -= amount;  // ← never reached on re-entry
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiVulnLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-002",
        title="Parity Wallet Freeze",
        protocol="Parity Multisig",
        date="2017-11-06",
        loss_usd="$150,000,000",
        vuln_type="Access Control / Uninitialized Library",
        scsvs_control="SCSVS-AUTH-3.1",
        description="The Parity library contract's initWallet() had no access control "
                    "and could be called by anyone to take ownership, then self-destruct.",
        vulnerable_pattern="""
// VULNERABLE: no access control on initialization
function initWallet(address[] _owners) public {
    // missing: require(owners.length == 0, "already initialized");
    owners = _owners;
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-003",
        title="Beanstalk Flash Loan Governance Attack",
        protocol="Beanstalk",
        date="2022-04-17",
        loss_usd="$182,000,000",
        vuln_type="Flash Loan / Governance Manipulation",
        scsvs_control="SCSVS-GOV-4.2",
        description="Attacker used a flash loan to acquire supermajority voting power "
                    "within a single transaction and passed a malicious governance proposal.",
        vulnerable_pattern="""
// VULNERABLE: governance vote counted in same block as token acquisition
function vote(uint proposalId) public {
    uint votes = token.balanceOf(msg.sender);  // ← flash-loaned balance counts
    proposals[proposalId].votes += votes;
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-004",
        title="Mango Markets Oracle Manipulation",
        protocol="Mango Markets",
        date="2022-10-11",
        loss_usd="$117,000,000",
        vuln_type="Oracle Manipulation",
        scsvs_control="SCSVS-ORACLE-6.1",
        description="Attacker manipulated the spot price of MNGO on a low-liquidity "
                    "market that was used as a price oracle to borrow against inflated collateral.",
        vulnerable_pattern="""
// VULNERABLE: using spot price as oracle — manipulable in one block
function getCollateralValue() public view returns (uint) {
    uint spotPrice = dex.getSpotPrice(token);  // ← no TWAP, single-block price
    return balance * spotPrice;
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-005",
        title="Integer Overflow — BEC Token",
        protocol="BeautyChain (BEC)",
        date="2018-04-22",
        loss_usd="$900,000,000 (market cap impact)",
        vuln_type="Integer Overflow",
        scsvs_control="SCSVS-CODE-2.3",
        description="batchTransfer() multiplied amount * recipients with no overflow "
                    "check, wrapping to near-zero and minting effectively unlimited tokens.",
        vulnerable_pattern="""
// VULNERABLE: unchecked multiplication (Solidity <0.8)
function batchTransfer(address[] receivers, uint256 value) public {
    uint cnt = receivers.length;
    uint256 amount = cnt * value;  // ← overflows if cnt * value > 2^256
    require(balances[msg.sender] >= amount);
    balances[msg.sender] -= amount;
    for (uint i = 0; i < cnt; i++) {
        balances[receivers[i]] += value;
    }
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiVulnLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-006",
        title="Nomad Bridge Improper Initialization",
        protocol="Nomad Bridge",
        date="2022-08-02",
        loss_usd="$190,000,000",
        vuln_type="Logic Error / Merkle Root Bypass",
        scsvs_control="SCSVS-CODE-2.7",
        description="A routine upgrade set the trusted root to 0x00, which was "
                    "treated as valid by the Replica contract — anyone could prove "
                    "any message without a valid Merkle proof.",
        vulnerable_pattern="""
// VULNERABLE: zero value treated as initialized/valid
function initialize(bytes32 _committedRoot) external {
    committedRoot = _committedRoot;  // set to 0x00 by mistake
}

function process(bytes memory message) public {
    // bytes32(0) matches committedRoot — every message passes!
    require(acceptableRoot(messages[keccak256(message)]), "!proven");
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-007",
        title="Zero Slippage Sandwich Attack",
        protocol="Various DEXes",
        date="2023-01-15",
        loss_usd="$25,000,000+",
        vuln_type="Slippage / MEV",
        scsvs_control="SCSVS-GOV-4.5",
        description="Swap functions that accept minAmountOut=0 allow MEV bots to "
                    "sandwich transactions, extracting the full price impact as profit.",
        vulnerable_pattern="""
// VULNERABLE: minAmountOut can be zero — no sandwich protection
function swap(address tokenIn, uint256 amountIn, uint256 minAmountOut) external {
    uint256 out = _doSwap(tokenIn, amountIn);
    require(out >= minAmountOut);  // passes when minAmountOut=0!
}
""",
        source_url="https://eigenphi.io/mev/ethereum/sandwich",
    ),

    ExploitEntry(
        id="EXPLOIT-008",
        title="Wormhole Bridge Signature Bypass",
        protocol="Wormhole",
        date="2022-02-02",
        loss_usd="$326,000,000",
        vuln_type="Signature Verification / Crypto",
        scsvs_control="SCSVS-CRYPTO-8.1",
        description="Attacker bypassed the signature verification on the Wormhole "
                    "bridge by exploiting an unchecked 'verify_signatures' instruction, "
                    "minting 120,000 wETH on Solana without depositing on Ethereum.",
        vulnerable_pattern="""
// VULNERABLE: signature not bound to action or nonce
function verifySignature(bytes memory sig, bytes32 hash) internal {
    address signer = ecrecover(hash, v, r, s);
    require(guardians[signer], "Invalid guardian");
    // Missing: nonce check, chain ID, action binding
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-009",
        title="Poly Network Delegatecall Hijack",
        protocol="Poly Network",
        date="2021-08-10",
        loss_usd="$611,000,000",
        vuln_type="Delegatecall / Cross-chain",
        scsvs_control="SCSVS-COMM-5.1",
        description="Attacker exploited a delegatecall in the cross-chain relay contract "
                    "to call a function that changed the 'keeper' role to an attacker-"
                    "controlled address, then drained funds across 3 chains.",
        vulnerable_pattern="""
// VULNERABLE: delegatecall to user-controlled address
function crossChainCall(address target, bytes memory data) public {
    (bool ok,) = target.delegatecall(data);  // ← attacker chooses target + data
    require(ok);
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-010",
        title="Ronin Bridge Centralized Key Compromise",
        protocol="Ronin Network (Axie Infinity)",
        date="2022-03-23",
        loss_usd="$624,000,000",
        vuln_type="Access Control / Centralization",
        scsvs_control="SCSVS-AUTH-3.1",
        description="The Ronin bridge required only 5 of 9 validator signatures. "
                    "The Lazarus Group compromised 5 private keys, forging withdrawal "
                    "transactions. Insufficient decentralization of the validator set "
                    "was the root cause.",
        vulnerable_pattern="""
// VULNERABLE: low threshold multi-sig with centralized keys
function executeWithdrawal(bytes[] sigs) public {
    require(sigs.length >= threshold);  // threshold = 5/9, all Sky Mavis-controlled
    // No time lock, no cooldown, no secondary approval
    token.transfer(msg.sender, amount);
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),

    ExploitEntry(
        id="EXPLOIT-011",
        title="Cream Finance Unsafe Token Interaction",
        protocol="Cream Finance",
        date="2021-10-27",
        loss_usd="$130,000,000",
        vuln_type="Unsafe ERC20 / Reentrancy",
        scsvs_control="SCSVS-COMM-5.3",
        description="Attacker exploited an unsafe token callback during a flash loan "
                    "to re-enter the lending protocol and inflate their borrow capacity, "
                    "draining $130M across multiple lending markets.",
        vulnerable_pattern="""
// VULNERABLE: token.transfer triggers callback before state update
function borrow(uint amount) external {
    require(getAccountLiquidity(msg.sender) > 0);
    token.transfer(msg.sender, amount);   // ← callback possible here
    borrows[msg.sender] += amount;        // ← state updated too late
}
""",
        source_url="https://github.com/SunWeb3Sec/DeFiHackLabs",
    ),
]


def search_corpus(vuln_type_keyword: str) -> list[ExploitEntry]:
    """
    Naive keyword search — stand-in for vector similarity search.

    Production replacement:
        embedder = SentenceTransformer('all-MiniLM-L6-v2')
        query_vec = embedder.encode(contract_code_snippet)
        results = chroma_collection.query(query_embeddings=[query_vec], n_results=3)
    """
    kw = vuln_type_keyword.lower()
    return [e for e in EXPLOIT_CORPUS if kw in e.vuln_type.lower()
                                      or kw in e.description.lower()]
