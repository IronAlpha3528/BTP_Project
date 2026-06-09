// SPDX-License-Identifier: MIT
pragma solidity ^0.7.6;

/**
 * ComboVault.sol
 * ==============
 * A lending vault that combines THREE vulnerabilities working together:
 *
 *   COMBO 1: Reentrancy + Oracle manipulation (Euler / Mango pattern)
 *   ─────────────────────────────────────────────────────────────────
 *   The borrow() function reads a spot-price oracle THEN makes an external
 *   call to transfer collateral. An attacker can:
 *     1. Inflate the spot price in the same block via a large DEX swap
 *     2. Call borrow() — collateral value is read at inflated price
 *     3. The external transfer re-enters borrow() before state is updated
 *     4. Borrow again against the same (now double-counted) collateral
 *     5. Walk away with 2× the maximum borrow, backed by nothing
 *
 *   COMBO 2: tx.origin auth + Reentrancy amplifier (phishing attack)
 *   ─────────────────────────────────────────────────────────────────
 *   emergencyWithdraw() authenticates with tx.origin == owner.
 *   A malicious contract tricked into calling this (phishing) bypasses the
 *   check because tx.origin is still the owner's EOA. The malicious contract
 *   can then re-enter borrow() to amplify the damage beyond a simple drain.
 *
 *   COMBO 3: Flash loan + unbounded loop → permanent DoS
 *   ────────────────────────────────────────────────────
 *   Users are registered in a dynamic array on every deposit. A flash loan
 *   can register thousands of addresses in one transaction, making the
 *   liquidateAll() loop hit the block gas limit on every future call.
 *
 * DO NOT DEPLOY — EDUCATIONAL/DEMO PURPOSES ONLY.
 */

interface ISpotOracle {
    function getSpotPrice(address token) external view returns (uint256);
}

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function transfer(address, uint256) external returns (bool);
    function transferFrom(address, address, uint256) external returns (bool);
}

interface IFlashLoanReceiver {
    function executeOperation(address token, uint256 amount, uint256 fee) external;
}

contract ComboVault {
    address public owner;
    ISpotOracle public oracle;
    IERC20 public collateralToken;

    mapping(address => uint256) public collateralDeposited;
    mapping(address => uint256) public borrowed;

    address[] public depositors;
    mapping(address => bool) public isDepositor;

    uint256 public constant BORROW_RATIO = 75; // can borrow up to 75% of collateral value

    event Deposited(address indexed user, uint256 amount);
    event Borrowed(address indexed user, uint256 amount);
    event Liquidated(address indexed user, uint256 amount);

    constructor(address _oracle, address _collateral) {
        owner          = msg.sender;
        oracle         = ISpotOracle(_oracle);
        collateralToken = IERC20(_collateral);
    }

    // ── VULNERABILITY 1 (part of COMBO 1 & 2): Reentrancy in borrow() ────────
    // External call to collateralToken.transfer() happens BEFORE borrowed[] update.
    // State change must come FIRST (Checks-Effects-Interactions pattern).
    function borrow(uint256 amount) external {
        // VULN: Oracle reads spot price — manipulable in same block (COMBO 1)
        uint256 spotPrice      = oracle.getSpotPrice(address(collateralToken));
        uint256 collateralWei  = collateralDeposited[msg.sender];
        uint256 maxBorrow      = (collateralWei * spotPrice * BORROW_RATIO) / (100 * 1e18);

        require(borrowed[msg.sender] + amount <= maxBorrow, "Undercollateralised");

        // VULN: External call BEFORE state update (reentrancy — COMBO 1 & 2)
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");

        borrowed[msg.sender] += amount;   // too late — re-entry already happened
    }

    function deposit(uint256 amount) external {
        require(collateralToken.transferFrom(msg.sender, address(this), amount));
        collateralDeposited[msg.sender] += amount;

        // VULN: every deposit appends to dynamic array (part of COMBO 3)
        if (!isDepositor[msg.sender]) {
            depositors.push(msg.sender);
            isDepositor[msg.sender] = true;
        }
        emit Deposited(msg.sender, amount);
    }

    // ── VULNERABILITY 2 (COMBO 2): tx.origin authentication ──────────────────
    // A malicious contract can call this if the owner is tricked into
    // triggering it — tx.origin will still be the owner's EOA.
    function emergencyWithdraw(address to, uint256 amount) external {
        require(tx.origin == owner, "Not owner"); // BUG: should be msg.sender
        (bool ok,) = to.call{value: amount}("");  // Also re-entrant!
        require(ok, "Withdraw failed");
    }

    // ── VULNERABILITY 3 (COMBO 3): Unbounded loop ────────────────────────────
    // If depositors[] is inflated via flash loan, this hits the block gas limit.
    function liquidateAll() external {
        for (uint256 i = 0; i < depositors.length; i++) {  // BUG: unbounded
            address user = depositors[i];
            uint256 debt = borrowed[user];
            if (debt > 0) {
                uint256 spotPrice = oracle.getSpotPrice(address(collateralToken));
                uint256 col = collateralDeposited[user];
                if (col * spotPrice < debt * 1e18) {
                    collateralDeposited[user] = 0;
                    borrowed[user]            = 0;
                    emit Liquidated(user, col);
                }
            }
        }
    }

    receive() external payable {}
}
