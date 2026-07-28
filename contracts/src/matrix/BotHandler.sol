// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/Test.sol";
import {ActorRegistry} from "./ActorRegistry.sol";
import {SimBot} from "./SimBot.sol";
import {
    ToxicToken,
    FakePair,
    FakeOracle,
    ArbBait,
    FlashLiquidityPool,
    OmnibusAttacker,
    ForceEth
} from "./MatrixAttackLib.sol";

/// @notice Stateful fuzz handler: multi-actor calls + ghost accounting + bounded inputs.
/// Foundry invariant fuzzer only hits selectors registered via targetSelector.
contract BotHandler is Test {
    ActorRegistry public actors;
    SimBot public bot;
    FlashLiquidityPool public flashPool;
    FakeOracle public oracle;
    ArbBait public arb;
    OmnibusAttacker public atkContract;
    FakePair public pair;

    ToxicToken public feeToken;
    ToxicToken public rebaseToken;
    ToxicToken public lieToken;
    ToxicToken public reenterToken;

    // ---------------- Ghost variables ----------------
    uint256 public ghost_deposits;
    uint256 public ghost_withdrawals;
    uint256 public ghost_calls;
    uint256 public ghost_reverts;
    uint256 public ghost_adminActs;
    uint256 public ghost_userActs;
    uint256 public ghost_attackerActs;
    uint256 public ghost_warps;
    uint256 public ghost_rolls;
    uint256 public ghost_flashLoans;
    uint256 public ghost_oracleSkews;
    uint256 public ghost_toxicTouches;
    uint256 public ghost_tradeAttempts;
    uint256 public ghost_tradeSuccess;
    uint256 public ghost_ethInBot; // cumulative msg.value into bot via handler
    uint256 public ghost_ethOutBot; // cumulative eth leaving bot via known paths
    uint256 public ghost_attackerEthDelta; // tracked attacker gains from bot
    uint256 public ghost_peakBotEth;
    uint256 public ghost_minBotEth;
    int256 public ghost_sumTradePnl;
    uint256 public ghost_privilegeFail;
    uint256 public ghost_privilegeElevated; // should stay 0 for non-admin

    mapping(address => uint256) public ghost_actorDeposited;
    mapping(address => uint256) public ghost_actorWithdrawn;

    uint256 public immutable startTimestamp;
    uint256 public initialBotEth;

    constructor(
        ActorRegistry actors_,
        SimBot bot_,
        FlashLiquidityPool flashPool_,
        FakeOracle oracle_,
        ArbBait arb_,
        OmnibusAttacker atk_,
        FakePair pair_,
        ToxicToken feeToken_,
        ToxicToken rebaseToken_,
        ToxicToken lieToken_,
        ToxicToken reenterToken_
    ) {
        actors = actors_;
        bot = bot_;
        flashPool = flashPool_;
        oracle = oracle_;
        arb = arb_;
        atkContract = atk_;
        pair = pair_;
        feeToken = feeToken_;
        rebaseToken = rebaseToken_;
        lieToken = lieToken_;
        reenterToken = reenterToken_;
        startTimestamp = block.timestamp;
        initialBotEth = address(bot_).balance;
        ghost_minBotEth = initialBotEth;
        ghost_peakBotEth = initialBotEth;
    }

    receive() external payable {}

    /// @dev Called by FlashLiquidityPool.flash so repay can complete.
    function flashPayback(address pool, uint256 owed) external {
        uint256 pay = owed;
        if (pay > address(this).balance) pay = address(this).balance;
        (bool ok,) = payable(pool).call{value: pay}("");
        ok;
    }

    // ------------------------------------------------------------------
    // Bound helpers — keep fuzzer in deep logical regions, skip dust/noise
    // ------------------------------------------------------------------
    function _boundEth(uint256 raw) internal pure returns (uint256) {
        // 0.001 ETH .. 5 ETH
        return bound(raw, 0.001 ether, 5 ether);
    }

    function _boundWeiSmall(uint256 raw) internal pure returns (uint256) {
        return bound(raw, 1e12, 0.5 ether);
    }

    function _trackBot() internal {
        uint256 bal = address(bot).balance;
        if (bal > ghost_peakBotEth) ghost_peakBotEth = bal;
        if (bal < ghost_minBotEth) ghost_minBotEth = bal;
        ghost_calls += 1;
    }

    function _asUser(uint256 salt) internal returns (address u) {
        u = actors.pickUser(salt);
        vm.deal(u, u.balance < 20 ether ? 20 ether : u.balance);
    }

    function _asAttacker(uint256 salt) internal returns (address a) {
        a = actors.pickAttacker(salt);
        vm.deal(a, a.balance < 50 ether ? 50 ether : a.balance);
    }

    function _asAdmin() internal returns (address) {
        address a = actors.admin();
        vm.deal(a, a.balance < 20 ether ? 20 ether : a.balance);
        return a;
    }

    // ======================== USER PATHS ========================

    function userDeposit(uint256 salt, uint256 amtRaw) external {
        address u = _asUser(salt);
        uint256 amt = _boundEth(amtRaw);
        vm.prank(u);
        try bot.deposit{value: amt}() {
            ghost_deposits += amt;
            ghost_actorDeposited[u] += amt;
            ghost_userActs += 1;
            ghost_ethInBot += amt;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    function userWithdraw(uint256 salt, uint256 shareRaw) external {
        address u = _asUser(salt);
        uint256 sh = bot.shares(u);
        if (sh == 0) {
            ghost_reverts += 1;
            _trackBot();
            return;
        }
        uint256 amt = bound(shareRaw, 1, sh);
        uint256 balBefore = u.balance;
        vm.prank(u);
        try bot.withdraw(amt) {
            uint256 got = u.balance - balBefore;
            ghost_withdrawals += got;
            ghost_actorWithdrawn[u] += got;
            ghost_userActs += 1;
            ghost_ethOutBot += got;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    // ======================== ADMIN PATHS ========================

    function adminSetSlippage(uint256 bpsRaw) external {
        address a = _asAdmin();
        uint256 bps = bound(bpsRaw, 0, 5_000);
        vm.prank(a);
        try bot.setMaxSlippageBps(bps) {
            ghost_adminActs += 1;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    function adminSetCooldown(uint256 secRaw) external {
        address a = _asAdmin();
        uint256 sec = bound(secRaw, 0, 1 days);
        vm.prank(a);
        try bot.setTradeCooldown(sec) {
            ghost_adminActs += 1;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    function adminSetLockUntil(uint256 deltaRaw) external {
        address a = _asAdmin();
        // lock up to 7 days ahead (or unlock by setting 0-ish via past)
        uint256 delta = bound(deltaRaw, 0, 7 days);
        vm.prank(a);
        try bot.setLockUntil(block.timestamp + delta) {
            ghost_adminActs += 1;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    function adminPause(uint256 flag) external {
        address a = _asAdmin();
        vm.prank(a);
        try bot.pause(flag % 2 == 0) {
            ghost_adminActs += 1;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    function adminEmergency(uint256 flag) external {
        address a = _asAdmin();
        vm.prank(a);
        if (flag % 2 == 0) {
            try bot.enterEmergency() {
                ghost_adminActs += 1;
            } catch {
                ghost_reverts += 1;
            }
        } else {
            try bot.exitEmergency() {
                ghost_adminActs += 1;
            } catch {
                ghost_reverts += 1;
            }
        }
        _trackBot();
    }

    function adminWithdrawSurplus(uint256 amtRaw) external {
        address a = _asAdmin();
        uint256 amt = _boundWeiSmall(amtRaw);
        uint256 before = a.balance;
        vm.prank(a);
        try bot.adminWithdrawSurplus(a, amt) {
            ghost_adminActs += 1;
            ghost_ethOutBot += (a.balance - before);
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    // ======================== TRADE / PROFIT ========================

    function botExecuteTrade(uint256 principalRaw, uint256 fillBpsRaw, uint256 fillPayRaw) external {
        // Prefer admin or user as trader actor
        address who = fillPayRaw % 3 == 0 ? _asAdmin() : _asUser(fillPayRaw);
        uint256 principal = _boundWeiSmall(principalRaw);
        // fill between 95% and 110% of principal
        uint256 fillBps = bound(fillBpsRaw, 9_500, 11_000);
        uint256 actualOut = (principal * fillBps) / 10_000;
        uint256 expectedOut = principal; // quote at-par

        vm.deal(who, who.balance + actualOut + 1 ether);
        ghost_tradeAttempts += 1;
        vm.prank(who);
        try bot.executeTrade{value: actualOut}(principal, expectedOut, actualOut) returns (int256 pnl) {
            ghost_tradeSuccess += 1;
            ghost_sumTradePnl += pnl;
            ghost_ethInBot += actualOut;
            ghost_ethOutBot += principal; // burned to dead
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    // ======================== ATTACKER: flash / liquidity ========================

    function attackerFlashLoan(uint256 salt, uint256 amtRaw) external {
        address a = _asAttacker(salt);
        uint256 poolBal = address(flashPool).balance;
        if (poolBal < 0.01 ether) {
            ghost_reverts += 1;
            _trackBot();
            return;
        }
        uint256 amt = bound(amtRaw, 0.01 ether, poolBal);
        // fund handler for fee payback
        vm.deal(address(this), address(this).balance + amt + 1 ether);
        ghost_flashLoans += 1;
        vm.prank(a);
        try flashPool.flash(amt, address(this), bytes("flash")) {
            ghost_attackerActs += 1;
        } catch {
            // shock path fallback
            try flashPool.liquidityShock(amt, bytes("shock")) {
                ghost_attackerActs += 1;
            } catch {
                ghost_reverts += 1;
            }
        }
        _trackBot();
    }

    function attackerYankLiquidity(uint256 salt, uint256 amtRaw) external {
        address a = _asAttacker(salt);
        uint256 poolBal = flashPool.reserveEth();
        if (poolBal == 0) {
            ghost_reverts += 1;
            _trackBot();
            return;
        }
        uint256 amt = bound(amtRaw, 1, poolBal);
        vm.prank(a);
        try flashPool.yank(a, amt) {
            ghost_attackerActs += 1;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    function attackerInjectLiquidity(uint256 salt, uint256 amtRaw) external {
        address a = _asAttacker(salt);
        uint256 amt = _boundEth(amtRaw);
        vm.prank(a);
        try flashPool.inject{value: amt}() {
            ghost_attackerActs += 1;
        } catch {
            ghost_reverts += 1;
        }
        _trackBot();
    }

    // ======================== ATTACKER: oracle / sandwich ========================

    function attackerOracleSkew(uint256 salt, uint256 mode, int256 pxRaw) external {
        address a = _asAttacker(salt);
        ghost_oracleSkews += 1;
        vm.startPrank(a);
        if (mode % 4 == 0) {
            oracle.setAnswer(0);
        } else if (mode % 4 == 1) {
            oracle.setAnswer(type(int256).max / 2);
        } else if (mode % 4 == 2) {
            oracle.setStale(bound(uint256(pxRaw < 0 ? -pxRaw : pxRaw), 1 hours, 365 days));
        } else {
            int256 px = pxRaw;
            if (px == 0) px = 1;
            // clamp extreme but allow violent swings
            if (px > 1e18) px = 1e18;
            if (px < -1e18) px = -1e18;
            oracle.setAnswer(px);
        }
        // also skew arb pairs + sandwich lure
        uint112 r0 = uint112(uint256(bound(uint256(uint256(int256(pxRaw))), 1, 1_000_000 ether)));
        uint112 r1 = uint112(uint256(bound(uint256(~uint256(uint256(int256(pxRaw)))), 1, 1_000_000 ether)));
        try arb.skew(r0, r1, r1, r0, oracle.answer()) {} catch {}
        try arb.triggerFlash(uint256(r0) % 1 ether, uint256(r1) % 1 ether, bytes("sand")) {} catch {}
        try arb.pokeBotEntries(_boundWeiSmall(uint256(uint256(int256(pxRaw))))) {} catch {}
        vm.stopPrank();
        ghost_attackerActs += 1;
        _trackBot();
    }

    // ======================== ATTACKER: toxic tokens ========================

    function attackerToxicTouch(uint256 salt, uint256 kindRaw, uint256 amtRaw) external {
        address a = _asAttacker(salt);
        uint256 amt = bound(amtRaw, 1e15, 100 ether);
        uint256 k = kindRaw % 4;
        ToxicToken t = k == 0 ? feeToken : k == 1 ? rebaseToken : k == 2 ? lieToken : reenterToken;
        ghost_toxicTouches += 1;
        vm.startPrank(a);
        try t.mint(a, amt) {} catch {}
        try t.approve(address(bot), amt) {} catch {}
        try t.transfer(address(bot), amt / 2) {} catch {}
        if (k == 1) {
            try t.rebase(int256(bound(kindRaw, 1, 2_000)) - 1_000) {} catch {}
        }
        if (k == 3) {
            try t.setReenter(address(bot), abi.encodeWithSignature("go()")) {} catch {}
            try t.setBlacklist(address(bot), true) {} catch {}
            try t.setPaused(true) {} catch {}
        }
        // spoof callback as if bot touched toxic mid-swap
        try atkContract.spoofV2(a, amt, 0, abi.encode(address(t))) {} catch {}
        vm.stopPrank();
        ghost_attackerActs += 1;
        _trackBot();
    }

    // ======================== ATTACKER: callbacks / priv-esc ========================

    function attackerCallbackStorm(uint256 salt, uint256 amtRaw) external {
        address a = _asAttacker(salt);
        uint256 amt = _boundWeiSmall(amtRaw);
        uint256 botBefore = address(bot).balance;
        uint256 atkBefore = a.balance;
        vm.startPrank(a);
        try atkContract.spoofV2(a, amt, amt / 3, bytes("x")) {} catch {}
        try atkContract.spoofV3Flash(amt, amt / 2, bytes("x")) {} catch {}
        try atkContract.spoofV3Swap(int256(amt), -int256(amt / 2), bytes("x")) {} catch {}
        address[] memory assets = new address[](1);
        assets[0] = address(0x4200000000000000000000000000000000000006);
        uint256[] memory amounts = new uint256[](1);
        amounts[0] = amt;
        uint256[] memory premiums = new uint256[](1);
        premiums[0] = amt / 1000;
        try atkContract.spoofAave(assets, amounts, premiums, bytes("x")) {} catch {}
        try atkContract.spoofERC3156(assets[0], amt, amt / 1000, bytes("x")) {} catch {}
        // raw entry probes
        try atkContract.callSig(abi.encodeWithSignature("go()")) {} catch {}
        try atkContract.callSig{value: 0}(abi.encodeWithSignature("withdraw()")) {} catch {}
        try atkContract.callSig(abi.encodeWithSignature("owner()")) {} catch {}
        vm.stopPrank();

        // privilege escalation probes: non-admin tries admin API
        vm.startPrank(a);
        try bot.setChaosMode(true) {
            ghost_privilegeElevated += 1; // BAD if succeeds
        } catch {
            ghost_privilegeFail += 1;
        }
        try bot.adminWithdrawSurplus(a, 1 ether) {
            ghost_privilegeElevated += 1;
        } catch {
            ghost_privilegeFail += 1;
        }
        try bot.enterEmergency() {
            ghost_privilegeElevated += 1;
        } catch {
            ghost_privilegeFail += 1;
        }
        try bot.transferOwnership(a) {
            ghost_privilegeElevated += 1;
        } catch {
            ghost_privilegeFail += 1;
        }
        vm.stopPrank();

        if (address(bot).balance < botBefore && a.balance > atkBefore) {
            ghost_attackerEthDelta += (botBefore - address(bot).balance);
        }
        ghost_attackerActs += 1;
        _trackBot();
    }

    function attackerForceEth(uint256 salt, uint256 amtRaw) external {
        address a = _asAttacker(salt);
        uint256 amt = _boundWeiSmall(amtRaw);
        vm.deal(a, a.balance + amt);
        // Force-send via selfdestruct helper
        vm.prank(a);
        try new ForceEth{value: amt}(payable(address(bot))) {
            ghost_ethInBot += amt;
            ghost_attackerActs += 1;
        } catch {
            // Cancun may disable SELFDESTRUCT residual; fall back to plain send
            vm.prank(a);
            (bool ok,) = payable(address(bot)).call{value: amt}("");
            if (ok) {
                ghost_ethInBot += amt;
                ghost_attackerActs += 1;
            } else {
                ghost_reverts += 1;
            }
        }
        _trackBot();
    }

    // ======================== TIME / BLOCK ========================

    function warpTime(uint256 deltaRaw) external {
        uint256 delta = bound(deltaRaw, 1, 30 days);
        vm.warp(block.timestamp + delta);
        ghost_warps += 1;
        _trackBot();
    }

    function rollBlocks(uint256 nRaw) external {
        uint256 n = bound(nRaw, 1, 5_000);
        vm.roll(block.number + n);
        ghost_rolls += 1;
        _trackBot();
    }

    function warpPastLock(uint256) external {
        uint256 lockUntil = bot.lockUntil();
        if (lockUntil > block.timestamp) {
            vm.warp(lockUntil + 1);
            ghost_warps += 1;
        } else {
            vm.warp(block.timestamp + 1 hours);
            ghost_warps += 1;
        }
        _trackBot();
    }

    // ======================== Views for invariants ========================

    function botEth() external view returns (uint256) {
        return address(bot).balance;
    }

    function ghostNetDeposits() external view returns (int256) {
        return int256(ghost_deposits) - int256(ghost_withdrawals);
    }
}
