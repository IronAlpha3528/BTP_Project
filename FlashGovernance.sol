// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * FlashGovernance.sol
 * ====================
 * A governance + staking contract with a deeply nested combo vulnerability:
 *
 *   COMBO: Flash loan → governance manipulation → reentrancy → timestamp lock bypass
 *   ──────────────────────────────────────────────────────────────────────────────────
 *   The attack chain works as follows:
 *     1. Flash loan 1M governance tokens in block N
 *     2. Call vote() — snapshot uses current balance (flash-loaned)
 *     3. Proposal passes immediately (no quorum delay)
 *     4. Execute proposal which calls setRewardRate() — a privileged function
 *     5. The setRewardRate() callback re-enters claimReward()
 *     6. claimReward() uses block.timestamp for reward calculation
 *     7. Miner skews timestamp forward — inflates reward amount
 *     8. Attacker claims 10× the legitimate reward in a single transaction
 *     9. Repay flash loan — net profit: inflated rewards + governance control
 *
 * This models real-world attacks where a single transaction chains:
 *   flash loan → price/governance manipulation → reentrancy → timestamp abuse
 *
 * DO NOT DEPLOY — EDUCATIONAL/DEMO PURPOSES ONLY.
 */

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
}

interface IFlashLender {
    function flashLoan(address receiver, address token, uint256 amount, bytes calldata data) external;
}

contract FlashGovernance {
    IERC20  public govToken;
    address public owner;

    // Governance
    struct Proposal {
        address target;
        bytes   callData;
        uint256 votes;
        bool    executed;
        uint256 createdAt;
    }
    Proposal[] public proposals;

    // Staking / rewards
    mapping(address => uint256) public stakedAmount;
    mapping(address => uint256) public lastClaimTime;  // uses block.timestamp
    uint256 public rewardRate = 100;  // tokens per second per staked token

    // Events
    event ProposalCreated(uint256 indexed id);
    event Voted(uint256 indexed id, address voter, uint256 votes);
    event ProposalExecuted(uint256 indexed id);
    event RewardClaimed(address indexed user, uint256 amount);

    constructor(address _govToken) {
        govToken = IERC20(_govToken);
        owner    = msg.sender;
    }

    // ── VULNERABILITY A (part of combo): Flash-loan-vulnerable voting ─────────
    // Votes counted from current balance — flash loans give instant supermajority.
    function vote(uint256 proposalId) external {
        require(proposalId < proposals.length, "Bad id");
        uint256 votes = govToken.balanceOf(msg.sender); // BUG: spot balance, no snapshot
        proposals[proposalId].votes += votes;
        emit Voted(proposalId, msg.sender, votes);
    }

    // No timelock, no quorum threshold — proposal executes immediately
    function executeProposal(uint256 proposalId) external {
        Proposal storage p = proposals[proposalId];
        require(!p.executed, "Already executed");
        require(p.votes > 0, "No votes");
        p.executed = true;
        // VULN: arbitrary external call — can trigger re-entry (part of combo)
        (bool ok,) = p.target.call(p.callData);
        require(ok, "Execution failed");
        emit ProposalExecuted(proposalId);
    }

    // ── VULNERABILITY B (part of combo): Reentrancy in claimReward() ─────────
    // External token transfer happens BEFORE lastClaimTime is updated.
    function claimReward() external {
        uint256 elapsed = block.timestamp - lastClaimTime[msg.sender]; // BUG: timestamp
        uint256 reward  = stakedAmount[msg.sender] * rewardRate * elapsed / 1e18;

        // BUG: external call before state update — re-entry possible
        require(govToken.transfer(msg.sender, reward), "Transfer failed");
        lastClaimTime[msg.sender] = block.timestamp;  // too late
        emit RewardClaimed(msg.sender, reward);
    }

    // ── VULNERABILITY C (part of combo): Timestamp for reward calculation ─────
    // Miners can skew block.timestamp by ±15s per block.
    // In claimReward() above, elapsed is derived from block.timestamp.
    // A validator can mine with a skewed timestamp to inflate elapsed time
    // and thus inflate the reward amount per claim cycle.
    //
    // Combined with reentrancy (B): attacker calls claimReward() →
    //   token.transfer() re-enters claimReward() → elapsed is still the same
    //   large value (lastClaimTime not yet updated) → reward paid again.

    // ── VULNERABILITY D: Privileged function callable via proposal ────────────
    // If a governance proposal executes setRewardRate(), the callback chain is:
    //   executeProposal() → target.call(setRewardRate) → claimReward() [re-entry]
    function setRewardRate(uint256 newRate) external {
        require(msg.sender == address(this) || msg.sender == owner, "Denied");
        rewardRate = newRate;
        // BUG: immediately triggers claimReward for all stakers would be ideal
        // but even just setting rate=MAX_UINT inflates all pending rewards
    }

    function createProposal(address target, bytes calldata data) external {
        proposals.push(Proposal({
            target:    target,
            callData:  data,
            votes:     0,
            executed:  false,
            createdAt: block.timestamp,
        }));
        emit ProposalCreated(proposals.length - 1);
    }

    function stake(uint256 amount) external {
        require(govToken.transferFrom(msg.sender, address(this), amount), "Transfer failed");
        stakedAmount[msg.sender]  += amount;
        lastClaimTime[msg.sender]  = block.timestamp;
    }

    receive() external payable {}
}
