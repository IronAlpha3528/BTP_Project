// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

/**
 * VulnerableVault.sol
 * ====================
 * A deliberately vulnerable DeFi vault used as the DEMO target contract.
 * Contains 6 intentional vulnerabilities spanning 5 SCSVS categories.
 *
 * DO NOT DEPLOY — FOR EDUCATIONAL / DEMO PURPOSES ONLY.
 *
 * Vulnerabilities planted:
 *  1. Reentrancy in withdraw()                   → SCSVS-CODE-2.1
 *  2. tx.origin authentication in adminAction()  → SCSVS-AUTH-3.4
 *  3. Unbounded loop in distributeRewards()      → SCSVS-BLOCK-7.1
 *  4. Flash-loan-vulnerable governance vote()    → SCSVS-GOV-4.2
 *  5. Spot-price oracle in getCollateral()       → SCSVS-ORACLE-6.1
 *  6. Zero slippage allowed in swap()            → SCSVS-GOV-4.5
 */

interface IOracle {
    function getSpotPrice(address token) external view returns (uint256);
}

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
}

contract VulnerableVault {

    address public owner;
    IOracle public oracle;
    IERC20  public token;

    mapping(address => uint256) public balances;
    mapping(uint256 => uint256) public proposalVotes;

    address[] public users;
    mapping(address => bool) public isUser;

    bool public withdrawalsPaused;  // deposits not paused — asymmetric

    event Deposit(address indexed user, uint256 amount);
    event Withdrawal(address indexed user, uint256 amount);

    constructor(address _oracle, address _token) {
        owner  = msg.sender;
        oracle = IOracle(_oracle);
        token  = IERC20(_token);
    }

    // ── VULNERABILITY 1: Reentrancy ──────────────────────────────────────────
    // External call is made BEFORE the state update.
    // Fix: move `balances[msg.sender] -= amount` ABOVE the .call()
    function withdraw(uint256 amount) external {
        require(!withdrawalsPaused, "Paused");
        require(balances[msg.sender] >= amount, "Insufficient");

        // BUG: ETH sent before balance zeroed — attacker's fallback can re-enter
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");

        balances[msg.sender] -= amount;   // ← too late
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        if (!isUser[msg.sender]) {
            users.push(msg.sender);
            isUser[msg.sender] = true;
        }
        emit Deposit(msg.sender, msg.value);
    }

    // ── VULNERABILITY 2: tx.origin authentication ────────────────────────────
    // tx.origin is the original EOA, not the immediate caller.
    // A malicious contract can call this on behalf of the admin.
    function adminAction(address target, uint256 amount) external {
        require(tx.origin == owner, "Not owner");  // BUG: use msg.sender
        token.transfer(target, amount);
    }

    // ── VULNERABILITY 3: Unbounded loop ──────────────────────────────────────
    // If users[] grows large, this function hits the block gas limit.
    function distributeRewards(uint256 totalReward) external {
        uint256 perUser = totalReward / users.length;
        for (uint256 i = 0; i < users.length; i++) {   // BUG: unbounded
            token.transfer(users[i], perUser);
        }
    }

    // ── VULNERABILITY 4: Flash loan governance manipulation ──────────────────
    // Token balance is read in the same block as the vote — flash-loan-able.
    function vote(uint256 proposalId) external {
        uint256 votes = token.balanceOf(msg.sender);  // BUG: spot balance, not snapshot
        proposalVotes[proposalId] += votes;
    }

    // ── VULNERABILITY 5: Spot price oracle ───────────────────────────────────
    // Single-block spot price can be manipulated by a flash loan.
    function getCollateralValue(address userToken, uint256 balance)
        public view returns (uint256)
    {
        uint256 spotPrice = oracle.getSpotPrice(userToken);  // BUG: no TWAP
        return balance * spotPrice;
    }

    // ── VULNERABILITY 6: Zero slippage allowed ───────────────────────────────
    // minAmountOut can be 0, removing all sandwich-attack protection.
    function swap(address tokenIn, uint256 amountIn, uint256 minAmountOut)
        external returns (uint256 amountOut)
    {
        // BUG: require(minAmountOut > 0) missing
        amountOut = _simulateSwap(tokenIn, amountIn);
        require(amountOut >= minAmountOut, "Slippage");  // passes when minAmountOut=0
        token.transfer(msg.sender, amountOut);
    }

    // ── Admin ────────────────────────────────────────────────────────────────
    // Also vulnerable: only withdrawals pause, deposits continue — honeypot
    function pause() external {
        require(msg.sender == owner, "Not owner");
        withdrawalsPaused = true;   // BUG: deposits still open
    }

    function unpause() external {
        require(msg.sender == owner, "Not owner");
        withdrawalsPaused = false;
    }

    // ── Internal stub ────────────────────────────────────────────────────────
    function _simulateSwap(address, uint256 amountIn)
        internal pure returns (uint256)
    {
        return amountIn * 99 / 100;  // 1% fee stub
    }

    receive() external payable {}
}
