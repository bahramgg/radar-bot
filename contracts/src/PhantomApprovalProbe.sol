// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function allowance(address owner, address spender) external view returns (uint256);
    function balanceOf(address account) external view returns (uint256);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
    function approve(address spender, uint256 amount) external returns (bool);
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice Probe helper used under anvil impersonation for residual allowances.
/// @dev Over standard DEX routers you cannot freely transferFrom third parties
///      without going through router swap paths. This contract documents the
///      allowance sentence and, when `spender` is this probe itself (bot approved
///      attacker contract), performs the drain.
contract PhantomApprovalProbe {
    event ResidualAllowance(
        address indexed owner,
        address indexed token,
        address indexed spender,
        uint256 allowanceAmount,
        uint256 balance
    );

    event Drained(address indexed owner, address indexed token, uint256 amount);

    function check(address owner, address token, address spender)
        external
        returns (uint256 allow, uint256 bal)
    {
        allow = IERC20(token).allowance(owner, spender);
        bal = IERC20(token).balanceOf(owner);
        emit ResidualAllowance(owner, token, spender, allow, bal);
    }

    /// @notice Drain only if `owner` approved THIS contract.
    function pullIfApproved(address owner, address token, address to, uint256 amount) external {
        uint256 allow = IERC20(token).allowance(owner, address(this));
        uint256 bal = IERC20(token).balanceOf(owner);
        uint256 pull = amount == 0 ? (allow < bal ? allow : bal) : amount;
        require(pull > 0, "nothing to pull");
        require(allow >= pull, "insufficient allowance");
        require(IERC20(token).transferFrom(owner, to, pull), "transferFrom failed");
        emit Drained(owner, token, pull);
    }
}

/// @dev Local mock token + bot that "forgets" to revoke approval — unit test target.
contract MockERC20 is IERC20 {
    string public name = "Mock";
    string public symbol = "MOCK";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    mapping(address => uint256) public override balanceOf;
    mapping(address => mapping(address => uint256)) public override allowance;

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function approve(address spender, uint256 amount) external override returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external override returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external override returns (bool) {
        uint256 allow = allowance[from][msg.sender];
        require(allow >= amount, "allow");
        require(balanceOf[from] >= amount, "bal");
        if (allow != type(uint256).max) {
            allowance[from][msg.sender] = allow - amount;
        }
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract SloppyBot {
    /// @dev Simulates arb bot that approves router and never revokes.
    function approveRouter(address token, address router) external {
        IERC20(token).approve(router, type(uint256).max);
    }
}
