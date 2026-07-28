"""Offline tests for LabRunner event->verdict wiring (no forge/anvil needed)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.killchain.lab_runner import LabRunner


def test_confirmed_harness_event_becomes_verdict():
    ev = {
        "confirmed": True,
        "bot": "0x000000000000000000000000000000000000dead",
        "vid": "canary_v2cb",
        "name": "callback::univ2_call",
        "bot_eth_lost": "10000000000000000",
        "atk_eth_gained": "10000000000000000",
        "token": "0x0000000000000000000000000000000000000000",
        "bot_token_lost": "0",
    }
    v = LabRunner()._event_to_verdict(ev, batch=[])
    assert v.confirmed is True
    assert v.bot_eth_lost_wei == 10_000_000_000_000_000
    assert v.attacker_eth_gained_wei == 10_000_000_000_000_000
    assert v.one_liner().startswith("VULN |")


def test_delta_event_without_extract_is_not_confirmed():
    # bot down, attacker flat -> verdict_from_delta path must reject
    ev = {
        "bot": "0xbot",
        "vid": "v",
        "name": "burn",
        "bot_eth_before": str(5 * 10**18),
        "bot_eth_after": str(4 * 10**18),
        "atk_eth_before": "0",
        "atk_eth_after": "0",
    }
    v = LabRunner()._event_to_verdict(ev, batch=[])
    assert v.confirmed is False
