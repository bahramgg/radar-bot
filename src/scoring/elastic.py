"""Elastic Scoring — Capital 40% + Sophistication 35% + Vuln Surface 25%."""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass, field
from typing import Any

# Common CREATE2 / proxy / multicall opcodes density markers (bytecode heuristics)
CREATE2_PUSH_PATTERN = re.compile(r"f5", re.IGNORECASE)  # CREATE2 opcode
DELEGATECALL_OP = re.compile(r"f4", re.IGNORECASE)
SLOAD_OP = re.compile(r"54", re.IGNORECASE)


@dataclass
class ScoreBreakdown:
    capital_score: float = 0.0
    sophistication_score: float = 0.0
    vuln_surface_score: float = 0.0
    elastic_score: float = 0.0
    tags: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "capital_score": round(self.capital_score, 2),
            "sophistication_score": round(self.sophistication_score, 2),
            "vuln_surface_score": round(self.vuln_surface_score, 2),
            "elastic_score": round(self.elastic_score, 2),
            "tags": self.tags,
            "details": self.details,
        }


class ElasticScorer:
    """
    Weights (architecture spec):
      Capital Score          40%
      Sophistication Score   35%
      Vulnerability Surface  25%
    """

    W_CAPITAL = 0.40
    W_SOPH = 0.35
    W_VULN = 0.25

    def score(
        self,
        *,
        balance_eth: float = 0.0,
        tx_volume_eth_24h: float = 0.0,
        tx_count_24h: int = 0,
        bytecode: str | bytes = b"",
        open_approvals: int = 0,
        max_allowance_usd_proxy: float = 0.0,
        avg_priority_gwei: float = 0.0,
        coinbase_bribe_ratio: float = 0.0,
        external_oracle_calls: int = 0,
        contract_age_days: float | None = None,
        chained_calls: int = 0,
        uses_create2: bool | None = None,
        selector_diversity: int = 0,
    ) -> ScoreBreakdown:
        tags: list[str] = []
        details: dict[str, Any] = {}

        capital = self._capital_score(balance_eth, tx_volume_eth_24h, tx_count_24h)
        details["balance_eth"] = balance_eth
        details["tx_volume_eth_24h"] = tx_volume_eth_24h
        details["tx_count_24h"] = tx_count_24h
        if balance_eth >= 10:
            tags.append("high-capital")
        if tx_count_24h >= 50:
            tags.append("high-frequency")

        soph = self._sophistication_score(
            bytecode=bytecode,
            chained_calls=chained_calls,
            uses_create2=uses_create2,
            selector_diversity=selector_diversity,
            avg_priority_gwei=avg_priority_gwei,
            coinbase_bribe_ratio=coinbase_bribe_ratio,
        )
        details["bytecode_len"] = _bytecode_len(bytecode)
        details["chained_calls"] = chained_calls
        details["selector_diversity"] = selector_diversity
        details["avg_priority_gwei"] = avg_priority_gwei
        details["coinbase_bribe_ratio"] = coinbase_bribe_ratio
        # The bribe signal is a best-effort calldata heuristic (see
        # radar.mempool._heuristic_coinbase_bribe); require a corroborating
        # non-trivial priority fee before tagging so mid-size calldata amounts
        # on zero-priority txs don't get mislabelled as builder bribes.
        if coinbase_bribe_ratio > 0 and avg_priority_gwei >= 0.05:
            tags.append("coinbase-bribe")
        if avg_priority_gwei >= 1.0:
            tags.append("gas-aggressive")
        if uses_create2 or (uses_create2 is None and _has_create2(bytecode)):
            tags.append("create2")

        vuln = self._vuln_surface_score(
            open_approvals=open_approvals,
            max_allowance_usd_proxy=max_allowance_usd_proxy,
            external_oracle_calls=external_oracle_calls,
            contract_age_days=contract_age_days,
            bytecode=bytecode,
        )
        details["open_approvals"] = open_approvals
        details["external_oracle_calls"] = external_oracle_calls
        details["contract_age_days"] = contract_age_days
        if open_approvals > 0:
            tags.append("phantom-approvals")
        if external_oracle_calls > 0:
            tags.append("oracle-dependent")

        elastic = (
            capital * self.W_CAPITAL
            + soph * self.W_SOPH
            + vuln * self.W_VULN
        )
        if elastic >= 80:
            tags.append("priority-target")
        elif elastic >= 60:
            tags.append("watchlist")

        return ScoreBreakdown(
            capital_score=capital,
            sophistication_score=soph,
            vuln_surface_score=vuln,
            elastic_score=min(100.0, elastic),
            tags=sorted(set(tags)),
            details=details,
        )

    def _capital_score(
        self, balance_eth: float, volume_eth: float, tx_count: int
    ) -> float:
        # log-scale so whales don't saturate only one dimension
        bal = _log_norm(balance_eth, mid=2.0, hi=50.0)  # 2 ETH mid, 50 ETH high
        vol = _log_norm(volume_eth, mid=5.0, hi=200.0)
        cnt = _log_norm(float(tx_count), mid=10.0, hi=200.0)
        return 100.0 * (0.45 * bal + 0.35 * vol + 0.20 * cnt)

    def _sophistication_score(
        self,
        *,
        bytecode: str | bytes,
        chained_calls: int,
        uses_create2: bool | None,
        selector_diversity: int,
        avg_priority_gwei: float,
        coinbase_bribe_ratio: float,
    ) -> float:
        blen = _bytecode_len(bytecode)
        # denser/longer contract ⇒ more sophisticated (capped)
        size_s = _log_norm(float(blen), mid=2_000, hi=24_000)
        chain_s = _log_norm(float(chained_calls), mid=3, hi=20)
        sel_s = _log_norm(float(selector_diversity), mid=3, hi=15)
        create2 = 1.0 if (
            uses_create2 if uses_create2 is not None else _has_create2(bytecode)
        ) else 0.0
        bribe_s = min(1.0, coinbase_bribe_ratio * 5.0 + (_log_norm(avg_priority_gwei, mid=0.1, hi=5.0) * 0.5))
        return 100.0 * (
            0.30 * size_s
            + 0.25 * chain_s
            + 0.15 * sel_s
            + 0.15 * create2
            + 0.15 * bribe_s
        )

    def _vuln_surface_score(
        self,
        *,
        open_approvals: int,
        max_allowance_usd_proxy: float,
        external_oracle_calls: int,
        contract_age_days: float | None,
        bytecode: str | bytes,
    ) -> float:
        appr = min(1.0, open_approvals / 8.0)
        allow = _log_norm(max_allowance_usd_proxy, mid=1_000, hi=1_000_000)
        oracle = min(1.0, external_oracle_calls / 5.0)
        # younger contracts often less battle-tested
        if contract_age_days is None:
            age_risk = 0.4
        else:
            age_risk = 1.0 - _log_norm(contract_age_days, mid=30, hi=365)
        # bare/minimal bytecode with approvals is higher risk surface
        blen = _bytecode_len(bytecode)
        thin = 1.0 - _log_norm(float(blen), mid=500, hi=8_000) if blen else 0.5
        return 100.0 * (
            0.35 * appr
            + 0.25 * allow
            + 0.15 * oracle
            + 0.15 * age_risk
            + 0.10 * thin
        )


def bot_signature(bytecode: str | bytes, selectors: list[str] | None = None) -> str:
    """Fingerprint bots by runtime code hash + sorted selector set."""
    raw = _as_hex(bytecode)
    # strip metadata swarm hash if present (cb... a164)
    if "a164736f6c6343" in raw:
        raw = raw[: raw.rfind("a164736f6c6343")]
    h = hashlib.sha256(bytes.fromhex(raw[2:] if raw.startswith("0x") else raw or "00")).hexdigest()[:16]
    sel = ",".join(sorted(set(selectors or [])))
    if sel:
        h2 = hashlib.sha256(sel.encode()).hexdigest()[:8]
        return f"{h}:{h2}"
    return h


def effective_gas_score(
    *,
    priority_fee_wei: int,
    base_fee_wei: int,
    coinbase_transfer_wei: int = 0,
    tx_value_wei: int = 0,
) -> float:
    """
    effective_gas_price proxy =
      (priority_fee + base_fee) * (1 + coinbase_transfer_ratio)
    Normalized loosely to a 0-100 interest score for ranking pending txs.
    """
    gas_component = priority_fee_wei + base_fee_wei
    denom = max(gas_component, 1)
    # bribe relative to gas economics; also consider absolute bribe vs tx value
    bribe_ratio = coinbase_transfer_wei / denom if denom else 0.0
    if tx_value_wei > 0:
        bribe_ratio = max(bribe_ratio, coinbase_transfer_wei / tx_value_wei)
    effective = gas_component * (1.0 + bribe_ratio)
    # map gwei-ish ranges onto score
    gwei = effective / 1e9
    return min(100.0, 100.0 * _log_norm(gwei, mid=0.05, hi=20.0))


def _bytecode_len(bytecode: str | bytes) -> int:
    if isinstance(bytecode, bytes):
        return len(bytecode)
    h = bytecode[2:] if isinstance(bytecode, str) and bytecode.startswith("0x") else (bytecode or "")
    return len(h) // 2


def _as_hex(bytecode: str | bytes) -> str:
    if isinstance(bytecode, bytes):
        return "0x" + bytecode.hex()
    if not bytecode:
        return "0x"
    return bytecode if bytecode.startswith("0x") else "0x" + bytecode


def _has_create2(bytecode: str | bytes) -> bool:
    h = _as_hex(bytecode).lower()
    # crude but useful: CREATE2 opcode 0xf5 present outside trivial patterns
    return "f5" in h[2:]


def _log_norm(x: float, mid: float, hi: float) -> float:
    """Map x to ~0..1 with soft shoulder around mid and near-1 at hi."""
    if x <= 0:
        return 0.0
    # logistic on log scale
    lx = math.log1p(x)
    lmid = math.log1p(mid)
    lhi = math.log1p(hi)
    if lhi <= lmid:
        return 1.0 if x >= mid else x / mid
    t = (lx - lmid) / (lhi - lmid)
    # sigmoid-ish stretch
    return max(0.0, min(1.0, 1.0 / (1.0 + math.exp(-3.0 * t)) if t < 2 else 1.0))
