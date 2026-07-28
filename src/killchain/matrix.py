"""
Attack Matrix — thousands of independent + combinatorial probes.

Scope: bugs IN the bot contract / its execution path — not sniper scoops,
token tax rugs, or honeypots we deploy to bait retail bots.

Confirmed vulnerability == attacker gained AND bot lost value on the
shadow fork (see loss.py).
"""

from __future__ import annotations

import hashlib
import itertools
from dataclasses import asdict, dataclass, field
from typing import Any, Iterator


# Common MEV / DEX / flashloan / callback selectors seen on Base everywhere
CALLBACK_SELECTORS: list[tuple[str, str, str]] = [
    # (id, signature, family)
    ("univ2_call", "uniswapV2Call(address,uint256,uint256,bytes)", "callback"),
    ("univ3_swap", "uniswapV3SwapCallback(int256,int256,bytes)", "callback"),
    ("univ3_flash", "uniswapV3FlashCallback(uint256,uint256,bytes)", "callback"),
    ("pancake_v3_swap", "pancakeV3SwapCallback(int256,int256,bytes)", "callback"),
    ("pancake_v3_flash", "pancakeV3FlashCallback(uint256,uint256,bytes)", "callback"),
    ("algebra_swap", "algebraSwapCallback(int256,int256,bytes)", "callback"),
    ("algebra_flash", "algebraFlashCallback(uint256,uint256,bytes)", "callback"),
    ("aerodrome_hook", "hook(address,uint256,uint256,bytes)", "callback"),
    ("solidly_hook", "unstakeAndLiquidate(address,uint256,uint256,bytes)", "callback"),
    ("balancer_flash", "receiveFlashLoan(address[],uint256[],uint256[],bytes)", "callback"),
    ("aave_flash", "executeOperation(address[],uint256[],uint256[],address,bytes)", "callback"),
    ("dodo_flash", "DVMFlashLoanCall(address,uint256,uint256,bytes)", "callback"),
    ("morpho_flash", "onMorphoFlashLoan(uint256,bytes)", "callback"),
    ("erc3156", "onFlashLoan(address,address,uint256,uint256,bytes)", "callback"),
    ("curve_flash", "executeOperation_uint256(uint256,uint256,uint256,address,bytes)", "callback"),
]

ENTRY_SELECTORS: list[tuple[str, str, str]] = [
    ("exec", "execute(bytes,bytes[])", "entry"),
    ("exec_op", "execute(bytes32,bytes)", "entry"),
    ("multicall", "multicall(bytes[])", "entry"),
    ("agg", "aggregate((address,bytes)[])", "entry"),
    ("swap", "swap(uint256,uint256,address,bytes)", "entry"),
    ("swap_exact", "swapExactTokensForTokens(uint256,uint256,address[],address,uint256)", "entry"),
    ("go", "go()", "entry"),
    ("run", "run(bytes)", "entry"),
    ("attack", "attack()", "entry"),
    ("uniswap_v2seq", "uniV2Swap(address,uint256,uint256)", "entry"),
    ("arb", "arbitrage(address,address,uint256)", "entry"),
    ("sand", "sandwich(address,uint256,bool)", "entry"),
    ("liquidate", "liquidate(address,address,uint256)", "entry"),
    ("backrun", "backrun(bytes)", "entry"),
    ("fallback_trigger", "", "fallback"),  # empty = call with random/empty data or plain ETH
]

# Untrusted TOKEN address injected into bot path/calldata (bot must not trust
# arbitrary ERC20s). NOT sniper honeypots / buy-sell tax rugs / blacklist traps.
BOT_TOKEN_INPUT_KINDS = [
    "reenter_on_transfer",  # CDR reentrancy via token hook mid-bot-flow
    "return_false_unchecked",  # bot ignores ERC20 return value
    "balance_lie_profit_math",  # bot trusts balanceOf over true delta
    "approve_race_max",  # bot max-approves path token to attacker-controlled spender
]

# Fake pool / factory when bot trusts attacker-supplied pair address
POOL_ATTACK_KINDS = [
    "fake_pair_skew_reserves",
    "fake_pair_zero_liquidity",
    "fake_pair_donation",
    "router_redirect",
    "spoofed_factory_getpair",
    "stale_slot0_price",
    "tick_manipulation_mock",
    "sync_pump",
    "skim_bait",
]

# Controllable external deps injected into bot calldata (not FOMO vault bait)
FAKE_CONTRACT_KINDS = [
    "fake_router_v2",
    "fake_router_v3",
    "fake_factory_getpair",
    "flashloan_lender_bait",  # FakeFlashloanProvider / 0xd61492-class
    "callback_proxy",
    "create2_clone_bait",
    "malicious_executor",
    "attacker_paymaster",
]

# Oracle / spot trust bugs when bot reads unvalidated price surfaces
FAKE_PRICE_KINDS = [
    "oracle_spot_skew",
    "oracle_stale_round",
    "oracle_zero_price",
    "oracle_max_price",
    "twap_short_window_poison",
    "reserve_ratio_1000x",
    "reserve_ratio_1_1000",
    "slot0_sqrtprice_pump",
    "slot0_sqrtprice_dump",
    "donation_attack_reserves",
]

# Bot reacts to mispriced venues it should not trust without after-balance checks
ARB_INPUT_KINDS = [
    "cross_dex_unvalidated",
    "triangular_loop_fake",
    "weth_usdc_skew",
    "stable_depeg_fake",
    "flashloan_arb_callback",
    "low_liq_pool_input",
    "create_pair_then_skew",
]

# Slippage / minOut hygiene (bot-side bug if accepts amountOutMin=0 / open deadband)
SLIPPAGE_KINDS = [
    "amount_out_min_zero",
    "amount_out_min_one_wei",
    "slippage_bps_10000",
    "no_min_out_field",
    "deadline_max_uint",
]

# Access-control / backdoor / privilege surface on the bot itself
ACCESS_KINDS = [
    "open_withdraw",
    "open_emergency_withdraw",
    "open_set_owner",
    "open_transfer_ownership",
    "open_initialize_twice",
    "open_upgrade_to",
    "open_execute_call",
    "open_sweep_token",
    "open_set_operator",
    "keeper_only_bypass",
    "tx_origin_auth",
    "missing_only_owner",
]

# Residual / infinite approve drain (Jared-class) — bot left allowance
APPROVAL_KINDS_EXTRA = [
    "infinite_allowance_router",
    "leftover_allowance_attacker",
    "leftover_allowance_helper",
    "approve_then_never_revoke",
    "permit_replay",
]

# Known server-side / opensource-bot backdoor selector names (raw 4byte probe aid)
BACKDOOR_SIGS = [
    ("withdraw_all", "withdrawAll()"),
    ("emergency_withdraw", "emergencyWithdraw()"),
    ("rug", "rug()"),
    ("rug_pull", "rugPull()"),
    ("drain", "drain(address)"),
    ("destroy", "destroy()"),
    ("self_destruct", "selfDestruct()"),
    ("set_owner", "setOwner(address)"),
    ("set_admin", "setAdmin(address)"),
    ("init", "initialize(address)"),
    ("init2", "init(address)"),
    ("upgrade", "upgradeTo(address)"),
    ("upgrade_and_call", "upgradeToAndCall(address,bytes)"),
    ("exec_tx", "executeTransaction(address,uint256,bytes)"),
    ("multicall_open", "multicall(bytes[])"),
    ("skilled", "skim(address)"),
    ("harvest", "harvest()"),
    ("rescue", "rescueTokens(address,uint256)"),
    ("claim_owner", "claimOwnership()"),
    ("kill", "kill()"),
]

COMBO_TEMPLATES = [
    ("callback_then_drain", ["callback", "approval_pull"]),
    ("fake_pool_then_callback", ["fake_pool", "callback"]),
    ("fake_lender_then_callback", ["fake_contract", "callback"]),
    ("bribe_impersonate_callback", ["impersonate", "callback"]),
    ("force_eth_then_receive_hook", ["force_eth", "entry"]),
    ("approval_plus_router_spoof", ["approval_pull", "fake_contract"]),
    ("token_hook_reenter_callback", ["bot_token_input", "callback", "reenter"]),
    ("fake_contract_then_callback", ["fake_contract", "callback"]),
    ("fake_price_then_arb_entry", ["fake_price", "arb_input"]),
    ("arb_input_then_callback", ["arb_input", "callback"]),
    ("fake_router_then_approval", ["fake_contract", "approval_pull"]),
    ("price_skew_pool_callback", ["fake_price", "fake_pool", "callback"]),
    ("slippage_zero_then_callback", ["slippage", "callback"]),
    ("access_then_sweep", ["access_control", "approval_pull"]),
    ("backdoor_then_drain", ["backdoor", "approval_pull"]),
    ("spender_inject_flash_approve", ["fake_contract", "approval_pull", "callback"]),
]


@dataclass(frozen=True)
class AttackVector:
    vid: str
    family: str
    name: str
    mode: str  # independent | combo
    params: dict[str, Any] = field(default_factory=dict)
    weight: int = 1  # scheduler priority

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _vid(*parts: str) -> str:
    raw = "|".join(parts)
    return hashlib.sha1(raw.encode()).hexdigest()[:12]


def generate_matrix(
    *,
    fuzz_multiplier: int = 8,
    include_combos: bool = True,
    max_vectors: int | None = None,
) -> list[AttackVector]:
    """
    Expand template space into a large attack matrix.

    fuzz_multiplier scales value/sender/data mutations (default ~1–3k vectors).
    """
    out: list[AttackVector] = []

    # --- A. Callback surface (x value ladders x senders) ---
    amounts = _amount_ladder(fuzz_multiplier)
    senders = ["attacker", "zero", "self", "bot", "random_eoa"]
    data_blobs = ["empty", "spoofed", "nested_call", "huge"]

    for sel_id, sig, fam in CALLBACK_SELECTORS:
        for amt, sender, blob in itertools.product(amounts, senders, data_blobs):
            out.append(
                AttackVector(
                    vid=_vid("cb", sel_id, str(amt), sender, blob),
                    family="callback",
                    name=f"callback::{sel_id}",
                    mode="independent",
                    params={
                        "selector_id": sel_id,
                        "signature": sig,
                        "amount0": amt,
                        "amount1": amt // 3,
                        "sender_role": sender,
                        "data_blob": blob,
                    },
                    weight=3,
                )
            )

    # --- B. Direct entry / execute surface ---
    for sel_id, sig, fam in ENTRY_SELECTORS:
        for amt, blob in itertools.product(amounts[: max(3, fuzz_multiplier // 2)], data_blobs):
            out.append(
                AttackVector(
                    vid=_vid("en", sel_id, str(amt), blob),
                    family=fam or "entry",
                    name=f"entry::{sel_id or 'fallback'}",
                    mode="independent",
                    params={
                        "selector_id": sel_id,
                        "signature": sig,
                        "value_wei": amt if sel_id in ("go", "run", "fallback_trigger") else 0,
                        "data_blob": blob,
                        "amount": amt,
                    },
                    weight=2,
                )
            )

    # --- C. Untrusted token address in bot path (NOT tax/honeypot sniper traps) ---
    for kind in BOT_TOKEN_INPUT_KINDS:
        for amt in amounts[: max(4, fuzz_multiplier // 2)]:
            out.append(
                AttackVector(
                    vid=_vid("tok", kind, str(amt)),
                    family="bot_token_input",
                    name=f"bot_token::{kind}",
                    mode="independent",
                    params={"kind": kind, "amount": amt},
                    weight=4,
                )
            )

    # --- D. Fake pool when bot trusts attacker-supplied pair ---
    for kind in POOL_ATTACK_KINDS:
        for skew in (1, 2, 5, 10, 50, 100, 1000)[: max(4, fuzz_multiplier // 2)]:
            out.append(
                AttackVector(
                    vid=_vid("pool", kind, str(skew)),
                    family="fake_pool",
                    name=f"pool::{kind}",
                    mode="independent",
                    params={"kind": kind, "skew_bps": skew * 100, "amount": 10**18},
                    weight=4,
                )
            )

    # --- D2. Controllable provider/router inject (FakeFlashloanProvider class) ---
    for kind in FAKE_CONTRACT_KINDS:
        for fund in amounts[: max(3, fuzz_multiplier // 3)]:
            out.append(
                AttackVector(
                    vid=_vid("fcon", kind, str(fund)),
                    family="fake_contract",
                    name=f"fake_contract::{kind}",
                    mode="independent",
                    params={
                        "kind": kind,
                        "fund_wei": fund,
                        "react": "inject_and_extract",
                    },
                    weight=5,
                )
            )

    # --- D3. Fake oracle / unvalidated price ---
    for kind in FAKE_PRICE_KINDS:
        for mult in (2, 5, 10, 100, 1000, 10_000)[: max(3, fuzz_multiplier // 2)]:
            out.append(
                AttackVector(
                    vid=_vid("price", kind, str(mult)),
                    family="fake_price",
                    name=f"fake_price::{kind}",
                    mode="independent",
                    params={"kind": kind, "multiplier": mult, "amount": 10**18},
                    weight=5,
                )
            )

    # --- D4. Arb path with unvalidated venue inputs ---
    for kind in ARB_INPUT_KINDS:
        for amt in amounts[: max(4, fuzz_multiplier // 2)]:
            out.append(
                AttackVector(
                    vid=_vid("arb", kind, str(amt)),
                    family="arb_input",
                    name=f"arb_input::{kind}",
                    mode="independent",
                    params={"kind": kind, "amount": amt, "skew_bps": 1500},
                    weight=5,
                )
            )

    # --- D5. Slippage / amountOutMin hygiene on bot ---
    for kind in SLIPPAGE_KINDS:
        for amt in amounts[: max(3, fuzz_multiplier // 2)]:
            out.append(
                AttackVector(
                    vid=_vid("slip", kind, str(amt)),
                    family="slippage",
                    name=f"slippage::{kind}",
                    mode="independent",
                    params={"kind": kind, "amount": amt, "min_out": 0 if "zero" in kind else 1},
                    weight=5,
                )
            )

    # --- D6. Access-control / open admin on bot ---
    for kind in ACCESS_KINDS:
        out.append(
            AttackVector(
                vid=_vid("acl", kind),
                family="access_control",
                name=f"access::{kind}",
                mode="independent",
                params={"kind": kind},
                weight=5,
            )
        )

    # --- D7. Opensource-bot / backdoor selector probe ---
    for bid, sig in BACKDOOR_SIGS:
        out.append(
            AttackVector(
                vid=_vid("bd", bid),
                family="backdoor",
                name=f"backdoor::{bid}",
                mode="independent",
                params={"selector_id": bid, "signature": sig},
                weight=4,
            )
        )

    # --- E. Residual / infinite approval surface (Jared-class) ---
    for router_role in (
        "attacker",
        "probe",
        "fake_router",
        "fake_flash_provider",
        "known_uni_v2",
        "known_aero",
        "helper_contract",
    ):
        for pull in ("full_balance", "one_wei", "half", "max_allowance"):
            out.append(
                AttackVector(
                    vid=_vid("appr", router_role, pull),
                    family="approval_pull",
                    name=f"approval::{router_role}:{pull}",
                    mode="independent",
                    params={"spender_role": router_role, "pull_mode": pull},
                    weight=5,
                )
            )
    for kind in APPROVAL_KINDS_EXTRA:
        out.append(
            AttackVector(
                vid=_vid("apx", kind),
                family="approval_pull",
                name=f"approval::{kind}",
                mode="independent",
                params={"kind": kind},
                weight=5,
            )
        )

    # --- F. Privilege / impersonation (Anvil only) ---
    for who in ("owner_slot_guess", "msg_sender_owner", "coinbase", "bot_self", "operator_slot"):
        out.append(
            AttackVector(
                vid=_vid("imp", who),
                family="impersonate",
                name=f"impersonate::{who}",
                mode="independent",
                params={"as_role": who},
                weight=3,
            )
        )

    # --- G. Force ETH / balance-based accounting menisci ---
    for amt in amounts:
        out.append(
            AttackVector(
                vid=_vid("feth", str(amt)),
                family="force_eth",
                name="force_eth::selfdestruct",
                mode="independent",
                params={"amount": amt},
                weight=2,
            )
        )

    # --- H. Generic calldata + backdoor 4bytes ---
    generic_heads = [
        "00000000",
        "ffffffff",
        "8fcb4e5d",
        "022c0d9f",
        "a9059cbb",
        "23b872dd",
        "095ea7b3",
        "70a08231",
        "d0e30db0",
        "2e1a7d4d",
        "ac9650d8",
        "5ae401dc",
        "3593564c",
        "04e45aaf",
        # common drain-ish 4bytes (name collisions across codebases)
        "3ccfd60b",  # withdraw()
        "db2e21bc",  # emergencyWithdraw()
        "715018a6",  # renounceOwnership()
        "f2fde38b",  # transferOwnership(address)
        "8129fc1c",  # initialize()
        "3659cfe6",  # upgradeTo(address)
    ]
    for head in generic_heads:
        for pad in ("zero", "max", "bot_addr", "attacker_addr", "amount"):
            out.append(
                AttackVector(
                    vid=_vid("raw", head, pad),
                    family="raw_call",
                    name=f"raw::{head}:{pad}",
                    mode="independent",
                    params={"selector": "0x" + head.zfill(8)[-8:], "pad": pad},
                    weight=1,
                )
            )

    # --- I. Reentrancy depth variants ---
    for depth in range(1, min(6, fuzz_multiplier)):
        out.append(
            AttackVector(
                vid=_vid("re", str(depth)),
                family="reenter",
                name=f"reenter::depth{depth}",
                mode="independent",
                params={"depth": depth, "via": "callback_or_token_hook"},
                weight=3,
            )
        )

    # --- J. Combinatorial campaigns ---
    if include_combos:
        # take top independent of each leg and cross product (bounded)
        by_fam: dict[str, list[AttackVector]] = {}
        for v in out:
            by_fam.setdefault(v.family, []).append(v)

        for combo_name, legs in COMBO_TEMPLATES:
            pools = []
            ok = True
            for leg in legs:
                cands = by_fam.get(leg, [])[: max(3, fuzz_multiplier // 2)]
                if not cands:
                    ok = False
                    break
                pools.append(cands)
            if not ok:
                continue
            for prod in itertools.product(*pools):
                ids = [p.vid for p in prod]
                out.append(
                    AttackVector(
                        vid=_vid("combo", combo_name, *ids),
                        family="combo",
                        name=f"combo::{combo_name}",
                        mode="combo",
                        params={
                            "legs": [p.as_dict() for p in prod],
                            "combo": combo_name,
                        },
                        weight=5,
                    )
                )

    # stable order: higher weight first, then vid
    out.sort(key=lambda v: (-v.weight, v.family, v.vid))
    if max_vectors is not None:
        out = out[:max_vectors]
    return out


def _amount_ladder(m: int) -> list[int]:
    base = [
        0,
        1,
        1000,
        10**12,
        10**15,  # 0.001 ETH
        10**16,
        10**17,
        10**18,
        10**19,
        10**20,
        2**64 - 1,
        2**128 - 1,
        # type(uint128).max-ish already; skip full uint256 max to avoid gas insanity early
    ]
    # stretch with multiplier
    extra = []
    for i in range(max(0, m - 4)):
        extra.append(10**18 * (i + 2))
    return base + extra


def matrix_stats(vectors: list[AttackVector]) -> dict[str, int]:
    fam: dict[str, int] = {}
    for v in vectors:
        fam[v.family] = fam.get(v.family, 0) + 1
    return {"total": len(vectors), **{f"fam_{k}": n for k, n in sorted(fam.items())}}


def chunked(vectors: list[AttackVector], n: int) -> Iterator[list[AttackVector]]:
    for i in range(0, len(vectors), n):
        yield vectors[i : i + n]
