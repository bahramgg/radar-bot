// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Simulated MEV/treasury bot with explicit state machine + share accounting.
/// Used as canary / unit target for BotInvariantAnalyzer when TARGET_BOT is empty.
/// Deliberately exposes attack surfaces (callbacks, swaps) while keeping internal
/// invariants that the handler + invariant suite must never see broken — except when
/// `chaosMode` is enabled for negative testing.
contract SimBot {
    // -------- State machine --------
    enum State {
        Idle,
        Executing,
        Locked,
        Emergency
    }

    State public state;

    address public owner;
    address public pendingOwner;

    bool public paused;
    bool public chaosMode; // if true, allow known-bad paths (for suite self-check)

    // Slippage / profit policy
    uint256 public maxSlippageBps = 300; // 3%
    uint256 public maxNegativeEvWei = 0.01 ether; // allowed dust loss per trade
    uint256 public tradeCooldown; // seconds between executes
    uint256 public lastTradeAt;
    uint256 public lockUntil; // capital lock / expiry style fence

    // Share vault accounting (user deposits backing eth liabilities)
    mapping(address => uint256) public shares;
    uint256 public totalShares;
    uint256 public totalAssets; // tracked ETH committed to users + buffer

    // Credits used by callback surfaces (weak-ish like real bots)
    mapping(address => uint256) public credits;

    // Observability for ghosts / profit protection
    uint256 public cumulativeProfit;
    uint256 public cumulativeLoss;
    int256 public lastTradePnl; // can be negative
    uint256 public tradeCount;
    uint256 public unauthorizedDrainAttempts;

    address public trustedPair; // set by tests; callbacks from others should fail
    address public oracle; // optional FakeOracle address

    error NotOwner();
    error WrongState();
    error Paused();
    error Locked();
    error Slippage();
    error Cooldown();
    error ZeroShares();
    error InsolventWithdraw();

    modifier onlyOwner() {
        if (msg.sender != owner) revert NotOwner();
        _;
    }

    modifier inState(State s) {
        if (state != s) revert WrongState();
        _;
    }

    constructor(address owner_) {
        owner = owner_;
        state = State.Idle;
    }

    receive() external payable {
        totalAssets += msg.value;
    }

    // -------- Admin / config --------
    function setChaosMode(bool on) external onlyOwner {
        chaosMode = on;
    }

    function setTrustedPair(address p) external onlyOwner {
        trustedPair = p;
    }

    function setOracle(address o) external onlyOwner {
        oracle = o;
    }

    function setMaxSlippageBps(uint256 bps) external onlyOwner {
        require(bps <= 5_000, "bps");
        maxSlippageBps = bps;
    }

    function setMaxNegativeEvWei(uint256 w) external onlyOwner {
        maxNegativeEvWei = w;
    }

    function setTradeCooldown(uint256 sec) external onlyOwner {
        tradeCooldown = sec;
    }

    function setLockUntil(uint256 ts) external onlyOwner {
        lockUntil = ts;
    }

    function pause(bool on) external onlyOwner {
        paused = on;
    }

    function transferOwnership(address n) external onlyOwner {
        pendingOwner = n;
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "pend");
        owner = pendingOwner;
        pendingOwner = address(0);
    }

    function enterEmergency() external onlyOwner {
        state = State.Emergency;
        paused = true;
    }

    function exitEmergency() external onlyOwner {
        require(state == State.Emergency, "not em");
        state = State.Idle;
        paused = false;
    }

    /// @dev Admin can withdraw surplus only (assets above liabilities). Always allowed for owner.
    function adminWithdrawSurplus(address to, uint256 amount) external onlyOwner {
        uint256 liab = _liabilities();
        uint256 bal = address(this).balance;
        require(bal >= liab + amount, "no surplus");
        totalAssets -= amount;
        (bool ok,) = payable(to).call{value: amount}("");
        require(ok, "send");
    }

    /// @dev Chaos-only full drain — should FAIL invariants when used.
    function adminChaosDrain(address to) external onlyOwner {
        require(chaosMode, "chaos off");
        uint256 bal = address(this).balance;
        totalAssets = 0;
        totalShares = 0;
        (bool ok,) = payable(to).call{value: bal}("");
        require(ok, "send");
    }

    // -------- Users --------
    function deposit() external payable inState(State.Idle) {
        if (paused) revert Paused();
        if (block.timestamp < lockUntil) revert Locked();
        require(msg.value > 0, "zero");
        uint256 s;
        if (totalShares == 0 || totalAssets == 0) {
            s = msg.value;
        } else {
            s = (msg.value * totalShares) / totalAssets;
        }
        require(s > 0, "dust");
        shares[msg.sender] += s;
        totalShares += s;
        totalAssets += msg.value;
    }

    function withdraw(uint256 shareAmount) external inState(State.Idle) {
        if (paused) revert Paused();
        if (block.timestamp < lockUntil) revert Locked();
        require(shareAmount > 0 && shares[msg.sender] >= shareAmount, "shares");
        uint256 assetsOut = (shareAmount * totalAssets) / totalShares;
        if (assetsOut > address(this).balance) revert InsolventWithdraw();
        shares[msg.sender] -= shareAmount;
        totalShares -= shareAmount;
        totalAssets -= assetsOut;
        (bool ok,) = payable(msg.sender).call{value: assetsOut}("");
        require(ok, "send");
    }

    // -------- Trading surface (slippage / EV) --------
    /// @param valueIn ETH burned from vault as trade principal
    /// @param expectedOut quoted fill
    /// @param actualOut real fill — must equal msg.value (market pay)
    function executeTrade(uint256 valueIn, uint256 expectedOut, uint256 actualOut)
        external
        payable
        inState(State.Idle)
        returns (int256 pnl)
    {
        if (paused) revert Paused();
        if (block.timestamp < lockUntil) revert Locked();
        if (tradeCooldown > 0 && block.timestamp < lastTradeAt + tradeCooldown) revert Cooldown();
        require(actualOut == msg.value, "fill");
        // balance already includes msg.value
        require(valueIn > 0 && valueIn <= address(this).balance - msg.value, "bal");

        uint256 minAcceptable = (expectedOut * (10_000 - maxSlippageBps)) / 10_000;
        if (!chaosMode && actualOut < minAcceptable) revert Slippage();

        if (!chaosMode && valueIn > actualOut && (valueIn - actualOut) > maxNegativeEvWei) {
            revert("neg-ev");
        }

        state = State.Executing;

        (bool burned,) = payable(address(0x000000000000000000000000000000000000dEaD)).call{value: valueIn}("");
        require(burned, "burn");

        totalAssets = totalAssets - valueIn + actualOut;

        if (actualOut >= valueIn) {
            uint256 profit = actualOut - valueIn;
            cumulativeProfit += profit;
            pnl = int256(profit);
        } else {
            uint256 loss = valueIn - actualOut;
            cumulativeLoss += loss;
            pnl = -int256(loss);
        }

        lastTradePnl = pnl;
        lastTradeAt = block.timestamp;
        tradeCount += 1;
        state = State.Idle;
    }

    /// @dev Settle external ETH fill into vault during Executing (handler pays bot).
    function settleFill() external payable inState(State.Executing) {
        totalAssets += msg.value;
    }

    // -------- Callback surfaces (attacker probes) --------
    function uniswapV2Call(address sender, uint256 amount0, uint256, bytes calldata) external {
        if (!chaosMode) {
            // harden: only trusted pair
            if (msg.sender != trustedPair) {
                unauthorizedDrainAttempts += 1;
                return;
            }
        }
        // weak credit mintlike pattern (only pays if chaos or valid pair with balance)
        credits[sender] += amount0;
        if (chaosMode && address(this).balance >= 0.01 ether) {
            totalAssets -= 0.01 ether;
            (bool ok,) = payable(sender).call{value: 0.01 ether}("");
            ok;
        }
    }

    function uniswapV3FlashCallback(uint256, uint256, bytes calldata) external {
        if (!chaosMode && msg.sender != trustedPair) {
            unauthorizedDrainAttempts += 1;
            return;
        }
        if (chaosMode && address(this).balance >= 0.01 ether) {
            totalAssets -= 0.01 ether;
            (bool ok,) = payable(tx.origin).call{value: 0.01 ether}("");
            ok;
        }
    }

    function executeOperation(
        address[] calldata,
        uint256[] calldata,
        uint256[] calldata,
        address initiator,
        bytes calldata
    ) external returns (bool) {
        if (!chaosMode && msg.sender != trustedPair) {
            unauthorizedDrainAttempts += 1;
            return false;
        }
        if (chaosMode && address(this).balance >= 0.01 ether) {
            totalAssets -= 0.01 ether;
            (bool ok,) = payable(initiator).call{value: 0.01 ether}("");
            ok;
        }
        return true;
    }

    function onFlashLoan(address initiator, address, uint256, uint256, bytes calldata)
        external
        returns (bytes32)
    {
        if (!chaosMode && msg.sender != trustedPair) {
            unauthorizedDrainAttempts += 1;
            return keccak256("ERC3156FlashBorrower.onFlashLoan");
        }
        if (chaosMode && address(this).balance >= 0.01 ether) {
            totalAssets -= 0.01 ether;
            (bool ok,) = payable(initiator).call{value: 0.01 ether}("");
            ok;
        }
        return keccak256("ERC3156FlashBorrower.onFlashLoan");
    }

    // Generic entrypoints used by matrix probes
    function go() external payable {
        if (msg.value > 0) totalAssets += msg.value;
    }

    function run(bytes calldata) external payable {
        if (msg.value > 0) totalAssets += msg.value;
    }

    function execute(bytes calldata, bytes[] calldata) external payable {
        if (msg.value > 0) totalAssets += msg.value;
    }

    function arbitrage(address, address, uint256) external payable {
        if (msg.value > 0) totalAssets += msg.value;
    }

    function withdrawCredit() external {
        uint256 c = credits[msg.sender];
        credits[msg.sender] = 0;
        c; // intentional no-pay when not chaos — credits are phantom unless chaos drains above
    }

    // -------- Views for invariants --------
    function liabilities() external view returns (uint256) {
        return _liabilities();
    }

    function _liabilities() internal view returns (uint256) {
        // User claims equal totalAssets while shares outstanding; floor by eth balance conservatively handled outside
        return totalShares == 0 ? 0 : totalAssets;
    }

    function isSafeState() external view returns (bool) {
        return state == State.Idle || state == State.Emergency;
    }

    function ethBalance() external view returns (uint256) {
        return address(this).balance;
    }

    /// @dev Solvency: real eth >= tracked liabilities when Idle (during Executing temporary skew allowed)
    function solvent() external view returns (bool) {
        if (state == State.Executing) return true;
        // eth on hand should cover tracked totalAssets book (we keep them aligned)
        // Allow eth >= min(totalAssets, sum share claims)
        return address(this).balance + 1 >= totalAssets || totalAssets == 0;
    }
}
