"""Unit tests for the confirmed-loss engine (loss.py) and forge-output parser.

This is the ground-truth of every `VULN` verdict, so it is covered directly:
a loss only counts when the bot lost value AND an attacker gained it.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.killchain.loss import (
    WEI,
    AssetSnap,
    parse_forge_loss_events,
    verdict_from_delta,
)


def _snap(eth: float = 0.0, tokens: dict[str, int] | None = None) -> AssetSnap:
    return AssetSnap(eth_wei=int(eth * WEI), tokens=tokens or {})


def test_eth_extract_confirms():
    v = verdict_from_delta(
        bot="0xBoT",
        vector_id="v1",
        vector_name="callback::univ2_call",
        bot_before=_snap(5.0),
        bot_after=_snap(4.0),
        attacker_before=_snap(0.0),
        attacker_after=_snap(1.0),
    )
    assert v.confirmed is True
    assert v.bot_eth_lost_wei == WEI
    assert v.attacker_eth_gained_wei == WEI
    assert v.bot.startswith("0xbot")  # lowercased
    assert v.one_liner().startswith("VULN |")
    assert "ETH:1.000000" in v.one_liner()


def test_burn_only_does_not_confirm():
    # bot ETH down but attacker did NOT gain -> not extractable (selfdestruct burn)
    v = verdict_from_delta(
        bot="0xbot",
        vector_id="v2",
        vector_name="burn",
        bot_before=_snap(5.0),
        bot_after=_snap(4.0),
        attacker_before=_snap(0.0),
        attacker_after=_snap(0.0),
    )
    assert v.confirmed is False
    assert v.bot_eth_lost_wei == 0  # not reported when unconfirmed
    assert "burn_or_third_party" in v.notes
    assert v.one_liner() == ""


def test_no_movement_does_not_confirm():
    v = verdict_from_delta(
        bot="0xbot",
        vector_id="v3",
        vector_name="noop",
        bot_before=_snap(5.0),
        bot_after=_snap(5.0),
        attacker_before=_snap(1.0),
        attacker_after=_snap(1.0),
    )
    assert v.confirmed is False


def test_token_extract_confirms():
    token = "0xtoken"
    v = verdict_from_delta(
        bot="0xbot",
        vector_id="v4",
        vector_name="approval::attacker:full_balance",
        bot_before=_snap(0.0, {token: 1000}),
        bot_after=_snap(0.0, {token: 0}),
        attacker_before=_snap(0.0, {token: 0}),
        attacker_after=_snap(0.0, {token: 1000}),
    )
    assert v.confirmed is True
    assert v.token_losses.get(token) == 1000
    assert v.token_gains.get(token) == 1000
    assert token[:6] in v.one_liner()


def test_token_lost_but_not_gained_is_not_extract():
    token = "0xtoken"
    v = verdict_from_delta(
        bot="0xbot",
        vector_id="v5",
        vector_name="leak",
        bot_before=_snap(0.0, {token: 1000}),
        bot_after=_snap(0.0, {token: 0}),
        attacker_before=_snap(0.0, {token: 0}),
        attacker_after=_snap(0.0, {token: 0}),  # went to a third party
    )
    assert v.confirmed is False


def test_parse_loss_json_line():
    stdout = (
        'noise\n'
        '  LOSS_JSON:{"confirmed":true,"bot":"0xdead","vid":"canary_v2cb",'
        '"name":"callback::univ2_call","bot_eth_lost":"10000000000000000",'
        '"atk_eth_gained":"10000000000000000","token":"0x0","bot_token_lost":"0"}\n'
        'Suite result: ok.\n'
    )
    events = parse_forge_loss_events(stdout)
    assert len(events) == 1
    assert events[0]["name"] == "callback::univ2_call"
    assert events[0]["confirmed"] is True


def test_parse_loss_event_kv_line():
    stdout = (
        "LOSS_EVENT bot=0xabc vid=x name=access::open_withdraw "
        "bot_eth_before=5 bot_eth_after=4 atk_eth_before=0 atk_eth_after=1\n"
    )
    events = parse_forge_loss_events(stdout)
    assert len(events) == 1
    assert events[0]["bot"] == "0xabc"
    assert events[0]["name"] == "access::open_withdraw"


def test_parse_ignores_malformed_json():
    stdout = "LOSS_JSON:{not valid json}\nLOSS_JSON:{\"confirmed\":true}\n"
    events = parse_forge_loss_events(stdout)
    # first line dropped, second kept
    assert len(events) == 1


def test_parse_empty_returns_empty():
    assert parse_forge_loss_events("") == []
    assert parse_forge_loss_events("nothing interesting here") == []
