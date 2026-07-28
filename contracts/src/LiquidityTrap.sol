// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Tax-on-transfer / reflection-style token used as a sniper liquidity trap.
/// @dev Snipers that price with naive Uniswap V2 reserves (x*y=k ignoring fee-on-transfer)
///      will mis-estimate output and can be sandwich-drained or stuck.
contract TaxOnTransferToken {
    string public name = "TrapToken";
    string public symbol = "TRAP";
    uint8 public decimals = 18;
    uint256 public totalSupply;
    uint256 public taxBps = 1_000; // 10%
    address public taxSink;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public isExcluded;

    constructor(address sink) {
        taxSink = sink;
        isExcluded[msg.sender] = true;
        isExcluded[sink] = true;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
        totalSupply += amount;
    }

    function setTaxBps(uint256 bps) external {
        require(bps <= 2_500, "tax too high");
        taxBps = bps;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        _transfer(msg.sender, to, amount);
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 allow = allowance[from][msg.sender];
        require(allow >= amount, "allow");
        if (allow != type(uint256).max) allowance[from][msg.sender] = allow - amount;
        _transfer(from, to, amount);
        return true;
    }

    function _transfer(address from, address to, uint256 amount) internal {
        require(balanceOf[from] >= amount, "bal");
        uint256 tax = 0;
        if (!isExcluded[from] && !isExcluded[to] && taxBps > 0) {
            tax = (amount * taxBps) / 10_000;
        }
        uint256 sendAmt = amount - tax;
        balanceOf[from] -= amount;
        balanceOf[to] += sendAmt;
        if (tax > 0) balanceOf[taxSink] += tax;
    }
}

/// @dev Naive sniper math: assumes full amountOut lands (fails against fee-on-transfer).
contract NaiveSniper {
    function expectedOut(uint256 amountIn, uint256 reserveIn, uint256 reserveOut)
        external
        pure
        returns (uint256)
    {
        // classic V2 getAmountOut without fee-on-transfer awareness
        uint256 amountInWithFee = amountIn * 997;
        uint256 num = amountInWithFee * reserveOut;
        uint256 den = reserveIn * 1000 + amountInWithFee;
        return num / den;
    }
}
