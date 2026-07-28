// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/LiquidityTrap.sol";

contract LiquidityTrapTest is Test {
    TaxOnTransferToken internal token;
    NaiveSniper internal sniper;
    address internal sink = address(0x51C);

    function setUp() public {
        token = new TaxOnTransferToken(sink);
        sniper = new NaiveSniper();
        token.mint(address(this), 1_000_000 ether);
    }

    function test_TaxReducesReceivedAmount() public {
        address holder = address(0xCAFE);
        address victim = address(0xBEEF);
        // mint directly so holder is not tax-excluded deployer
        token.mint(holder, 100 ether);
        vm.prank(holder);
        token.transfer(victim, 100 ether);
        assertEq(token.balanceOf(victim), 90 ether);
        assertEq(token.balanceOf(sink), 10 ether);
    }

    function test_NaiveSniperOverestimatesAgainstTaxToken() public {
        uint256 reserveIn = 1000 ether;
        uint256 reserveOut = 1000 ether;
        uint256 amountIn = 10 ether;

        uint256 expected = sniper.expectedOut(amountIn, reserveIn, reserveOut);
        uint256 effectiveIn = amountIn - (amountIn * 1000) / 10_000;
        uint256 realOut = sniper.expectedOut(effectiveIn, reserveIn, reserveOut);

        assertGt(expected, realOut, "naive sniper must overestimate vs tax token");
        emit log_named_uint("naive_expected", expected);
        emit log_named_uint("real_out", realOut);
        emit log_named_uint("overestimate_bps", ((expected - realOut) * 10_000) / expected);
    }
}
