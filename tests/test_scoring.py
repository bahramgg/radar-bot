"""Unit tests for Elastic Scoring (no network)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.scoring.elastic import ElasticScorer, bot_signature, effective_gas_score


def test_high_value_bot_scores_high():
    s = ElasticScorer()
    bd = s.score(
        balance_eth=25.0,
        tx_volume_eth_24h=100.0,
        tx_count_24h=80,
        bytecode=b"\x60" * 12_000 + b"\xf5\x00",
        open_approvals=3,
        avg_priority_gwei=2.0,
        coinbase_bribe_ratio=0.1,
        chained_calls=12,
        selector_diversity=10,
        contract_age_days=7,
        external_oracle_calls=2,
    )
    assert bd.elastic_score >= 60
    assert "priority-target" in bd.tags or "watchlist" in bd.tags
    assert bd.capital_score > 50


def test_empty_bot_scores_low():
    s = ElasticScorer()
    bd = s.score(balance_eth=0, tx_count_24h=0, bytecode=b"")
    assert bd.elastic_score < 40


def test_signature_stable():
    code = bytes.fromhex("6080604052")
    a = bot_signature(code, ["0x022c0d9f", "0x128acb08"])
    b = bot_signature(code, ["0x128acb08", "0x022c0d9f"])
    assert a == b
    assert ":" in a


def test_effective_gas_with_bribe_outranks_plain():
    plain = effective_gas_score(
        priority_fee_wei=10**8, base_fee_wei=10**7, coinbase_transfer_wei=0
    )
    bribed = effective_gas_score(
        priority_fee_wei=10**8,
        base_fee_wei=10**7,
        coinbase_transfer_wei=10**16,
    )
    assert bribed > plain
