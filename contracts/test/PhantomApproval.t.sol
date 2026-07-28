// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "forge-std/Test.sol";
import "../src/PhantomApprovalProbe.sol";

contract PhantomApprovalTest is Test {
    MockERC20 internal token;
    SloppyBot internal bot;
    PhantomApprovalProbe internal probe;

    address internal attacker = address(0xA11CE);

    function setUp() public {
        token = new MockERC20();
        bot = new SloppyBot();
        probe = new PhantomApprovalProbe();
        token.mint(address(bot), 1_000 ether);
    }

    function test_ResidualAllowanceDetectedAndDrained() public {
        address vault = address(0xB0B);
        token.mint(vault, 500 ether);

        vm.prank(vault);
        token.approve(address(probe), type(uint256).max);

        (uint256 allow, uint256 bal) = probe.check(vault, address(token), address(probe));
        assertEq(allow, type(uint256).max);
        assertEq(bal, 500 ether);

        vm.prank(attacker);
        probe.pullIfApproved(vault, address(token), attacker, 0);

        assertEq(token.balanceOf(attacker), 500 ether);
        assertEq(token.balanceOf(vault), 0);
    }

    function test_NoPullWithoutApproval() public {
        address vault = address(0xB0B);
        token.mint(vault, 100 ether);
        vm.expectRevert(bytes("nothing to pull"));
        probe.pullIfApproved(vault, address(token), attacker, 0);
    }

    function testFork_CheckKnownRouterAllowances() public {
        address owner;
        try vm.envAddress("TARGET_BOT") returns (address t) {
            owner = t;
        } catch {
            return;
        }
        if (owner == address(0)) return;

        string memory rpc = vm.envOr("FORK_URL", string("https://mainnet.base.org"));
        uint256 blockNum = vm.envOr("FORK_BLOCK", uint256(0));
        if (blockNum > 0) vm.createSelectFork(rpc, blockNum);
        else vm.createSelectFork(rpc);

        address weth = 0x4200000000000000000000000000000000000006;
        address uniRouter = 0x4752ba5DBc23f44D87826276BF6Fd6b1C372aD24;

        PhantomApprovalProbe p = new PhantomApprovalProbe();
        (uint256 allow, uint256 bal) = p.check(owner, weth, uniRouter);
        emit log_named_uint("weth_allowance_uniV2", allow);
        emit log_named_uint("weth_balance", bal);
    }
}
