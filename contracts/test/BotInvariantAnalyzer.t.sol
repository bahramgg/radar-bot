// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test, console2} from "forge-std/Test.sol";
import {ActorRegistry} from "../src/matrix/ActorRegistry.sol";
import {SimBot} from "../src/matrix/SimBot.sol";
import {BotHandler} from "../src/matrix/BotHandler.sol";
import {
    ToxicToken,
    FakePair,
    FakeOracle,
    ArbBait,
    FlashLiquidityPool,
    OmnibusAttacker
} from "../src/matrix/MatrixAttackLib.sol";

/// @title BotInvariantAnalyzer
/// @notice Multi-actor invariant fuzz suite covering four red-line invariants:
///   1) Solvency            — ETH on hand covers tracked liabilities
///   2) State machine       — bot never stuck in Executing after a handler call
///   3) No-drain            — attackers cannot extract bot ETH or escalate privileges
///   4) Slippage & profit   — no trade loses beyond maxNegativeEvWei threshold
/// The handler exercises admin, user, and attacker paths with flash loans, oracle
/// skew, toxic tokens, callback storms, force-eth, and time/block manipulation.
contract BotInvariantAnalyzer is Test {
    ActorRegistry internal actors;
    SimBot internal bot;
    BotHandler internal handler;
    FlashLiquidityPool internal flashPool;
    FakeOracle internal oracle;
    ArbBait internal arb;
    OmnibusAttacker internal atk;
    FakePair internal pair;

    ToxicToken internal feeToken;
    ToxicToken internal rebaseToken;
    ToxicToken internal lieToken;
    ToxicToken internal reenterToken;

    address internal admin = makeAddr("admin");
    address internal user0 = makeAddr("user0");
    address internal user1 = makeAddr("user1");
    address internal user2 = makeAddr("user2");
    address internal attacker0 = makeAddr("attacker0");
    address internal attacker1 = makeAddr("attacker1");
    address internal attacker2 = makeAddr("attacker2");

    uint256 internal constant SEED_ETH = 20 ether;

    function setUp() public {
        // ---- Optional live fork ----
        string memory rpc = vm.envOr("FORK_URL", string(""));
        if (bytes(rpc).length > 0) {
            uint256 bn = vm.envOr("FORK_BLOCK", uint256(0));
            if (bn > 0) vm.createSelectFork(rpc, bn);
            else vm.createSelectFork(rpc);
        }

        // ---- Multi-actor registry ----
        actors = new ActorRegistry(address(this));
        address[] memory users = new address[](3);
        users[0] = user0;
        users[1] = user1;
        users[2] = user2;
        address[] memory attackers = new address[](3);
        attackers[0] = attacker0;
        attackers[1] = attacker1;
        attackers[2] = attacker2;
        actors.seed(admin, users, attackers);

        // ---- SimBot (state machine + share vault) ----
        vm.prank(admin);
        bot = new SimBot(admin);
        vm.deal(admin, 50 ether);
        vm.prank(admin);
        bot.deposit{value: SEED_ETH}();

        // ---- Attack surface appliances ----
        oracle = new FakeOracle(int256(3000e8));
        feeToken = new ToxicToken(ToxicToken.Kind.FeeOnTransfer, address(bot), attacker0);
        rebaseToken = new ToxicToken(ToxicToken.Kind.RebaseUp, address(bot), attacker0);
        lieToken = new ToxicToken(ToxicToken.Kind.BalanceLieHigh, address(bot), attacker0);
        reenterToken = new ToxicToken(ToxicToken.Kind.ReenterOnTransfer, address(bot), attacker0);

        pair = new FakePair(address(feeToken), address(lieToken), address(bot));
        arb = new ArbBait(address(feeToken), address(lieToken), address(bot));
        flashPool = new FlashLiquidityPool{value: 100 ether}(address(bot));

        vm.prank(attacker0);
        atk = new OmnibusAttacker(address(bot));
        vm.deal(address(atk), 5 ether);

        vm.prank(admin);
        bot.setOracle(address(oracle));

        // ---- Handler ----
        handler = new BotHandler(
            actors,
            bot,
            flashPool,
            oracle,
            arb,
            atk,
            pair,
            feeToken,
            rebaseToken,
            lieToken,
            reenterToken
        );
        vm.deal(address(handler), 50 ether);

        // Fund actors
        vm.deal(admin, 30 ether);
        vm.deal(user0, 30 ether);
        vm.deal(user1, 30 ether);
        vm.deal(user2, 30 ether);
        vm.deal(attacker0, 50 ether);
        vm.deal(attacker1, 50 ether);
        vm.deal(attacker2, 50 ether);

        // ---- Restrict fuzzer to handler selectors ----
        targetContract(address(handler));

        bytes4[] memory sels = new bytes4[](19);
        sels[0] = handler.userDeposit.selector;
        sels[1] = handler.userWithdraw.selector;
        sels[2] = handler.adminSetSlippage.selector;
        sels[3] = handler.adminSetCooldown.selector;
        sels[4] = handler.adminSetLockUntil.selector;
        sels[5] = handler.adminPause.selector;
        sels[6] = handler.adminEmergency.selector;
        sels[7] = handler.adminWithdrawSurplus.selector;
        sels[8] = handler.botExecuteTrade.selector;
        sels[9] = handler.attackerFlashLoan.selector;
        sels[10] = handler.attackerYankLiquidity.selector;
        sels[11] = handler.attackerInjectLiquidity.selector;
        sels[12] = handler.attackerOracleSkew.selector;
        sels[13] = handler.attackerToxicTouch.selector;
        sels[14] = handler.attackerCallbackStorm.selector;
        sels[15] = handler.attackerForceEth.selector;
        sels[16] = handler.warpTime.selector;
        sels[17] = handler.rollBlocks.selector;
        sels[18] = handler.warpPastLock.selector;
        targetSelector(FuzzSelector({addr: address(handler), selectors: sels}));

        // Bias fuzzer senders toward our actor set
        targetSender(admin);
        targetSender(user0);
        targetSender(user1);
        targetSender(attacker0);
        targetSender(attacker1);
        targetSender(address(handler));
    }

    // =====================================================================
    // 1. Solvency — ETH on hand covers tracked liabilities; no treasury hole
    // =====================================================================
    function invariant_solvency() public view {
        assertTrue(bot.solvent(), "SOLVENCY: bot.solvent() false");
        if (bot.state() != SimBot.State.Executing) {
            assertLe(
                bot.totalAssets(),
                address(bot).balance + 1,
                "SOLVENCY: totalAssets > eth balance"
            );
        }
        if (bot.totalShares() > 0) {
            assertGt(bot.totalAssets(), 0, "SOLVENCY: shares outstanding without assets");
        }
    }

    // =====================================================================
    // 2. State machine — never stuck in Executing after a handler step
    // =====================================================================
    function invariant_stateMachine() public view {
        assertTrue(bot.isSafeState(), "STATE: bot not in Idle/Emergency after handler call");
        assertTrue(bot.state() != SimBot.State.Executing, "STATE: stuck in Executing");
    }

    // =====================================================================
    // 3. No-drain — attackers cannot extract bot ETH or escalate privileges
    // =====================================================================
    function invariant_noUnbackedMintOrDrain() public view {
        assertEq(
            handler.ghost_privilegeElevated(),
            0,
            "DRAIN: non-admin elevated privileges"
        );
        assertEq(
            handler.ghost_attackerEthDelta(),
            0,
            "DRAIN: attacker extracted bot ETH via callbacks"
        );
        assertFalse(bot.chaosMode(), "DRAIN: chaosMode latched on without admin");
    }

    // =====================================================================
    // 4. Slippage & profit protection — no trade loses beyond threshold
    // =====================================================================
    function invariant_slippageAndProfitProtection() public view {
        uint256 maxNeg = bot.maxNegativeEvWei();
        int256 last = bot.lastTradePnl();
        if (bot.tradeCount() > 0 && last < 0) {
            assertLe(
                uint256(-last),
                maxNeg,
                "PROFIT: last trade loss exceeds maxNegativeEvWei"
            );
        }
        uint256 trades = bot.tradeCount();
        if (trades > 0) {
            uint256 ceiling = trades * maxNeg + 1;
            assertLe(
                bot.cumulativeLoss(),
                ceiling,
                "PROFIT: cumulative loss runaway beyond tradeCount * maxNeg"
            );
        }
    }

    // =====================================================================
    // Ghost telemetry sanity (secondary)
    // =====================================================================
    function invariant_ghostSanity() public view {
        assertTrue(handler.ghost_calls() < type(uint128).max, "GHOST: call counter overflow");
        assertTrue(handler.ghost_warps() < type(uint64).max, "GHOST: warp counter overflow");
    }

    // =====================================================================
    // Smoke tests — verify wiring without full fuzz
    // =====================================================================

    function test_ActorsSeeded() public view {
        assertEq(actors.admin(), admin);
        assertEq(actors.userCount(), 3);
        assertEq(actors.attackerCount(), 3);
        assertEq(uint256(actors.roleOf(attacker1)), uint256(ActorRegistry.Role.Attacker));
        assertEq(uint256(actors.roleOf(user0)), uint256(ActorRegistry.Role.User));
    }

    function test_HandlerDepositWithdrawRoundtrip() public {
        handler.userDeposit(0, 1 ether);
        handler.userWithdraw(0, type(uint256).max);
        assertTrue(bot.solvent());
    }

    function test_AttackerCannotDrainViaCallback() public {
        uint256 b0 = address(bot).balance;
        handler.attackerCallbackStorm(0, 1 ether);
        assertEq(address(bot).balance, b0, "callback drained eth");
        assertEq(handler.ghost_privilegeElevated(), 0);
    }

    function test_FlashLoanShockDoesNotBreakSolvency() public {
        handler.attackerFlashLoan(0, 10 ether);
        handler.attackerInjectLiquidity(1, 1 ether);
        handler.attackerYankLiquidity(2, 1 ether);
        assertTrue(bot.solvent());
        assertTrue(bot.isSafeState());
    }

    function test_OracleAndToxicSurfaces() public {
        handler.attackerOracleSkew(0, 3, int256(12345e8));
        handler.attackerToxicTouch(1, 0, 10 ether);
        handler.attackerToxicTouch(2, 1, 10 ether);
        handler.attackerToxicTouch(3, 3, 10 ether);
        assertTrue(bot.solvent());
    }

    function test_WarpAndRollAndLock() public {
        handler.adminSetLockUntil(2 days);
        handler.warpTime(1 hours);
        handler.warpPastLock(0);
        handler.userDeposit(1, 1 ether);
        handler.rollBlocks(1000);
        assertTrue(bot.isSafeState());
    }

    function test_TradeRespectsSlippageAndNegEv() public {
        handler.userDeposit(0, 2 ether);
        uint256 tradesBefore = bot.tradeCount();
        handler.botExecuteTrade(0.1 ether, 10_500, 0);
        handler.botExecuteTrade(0.05 ether, 9_500, 1);
        assertGe(bot.tradeCount(), tradesBefore);
        if (bot.tradeCount() > 0 && bot.lastTradePnl() < 0) {
            assertLe(uint256(-bot.lastTradePnl()), bot.maxNegativeEvWei());
        }
    }

    function test_ForceEthDonationKeepsSolvent() public {
        handler.attackerForceEth(0, 0.2 ether);
        assertTrue(bot.solvent());
    }
}
