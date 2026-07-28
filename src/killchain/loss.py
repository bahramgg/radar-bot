"""Confirmed-loss accounting — only real asset deltas count."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Addresses are lowercase in snapshots
WEI = 10**18


@dataclass
class AssetSnap:
    eth_wei: int = 0
    tokens: dict[str, int] = field(default_factory=dict)  # token -> raw bal

    def total_eth_like(self, prices_eth: dict[str, float] | None = None) -> float:
        """Rough ETH-denominated score for ranking; ETH exact, tokens optional price."""
        prices_eth = prices_eth or {}
        total = self.eth_wei / WEI
        for t, bal in self.tokens.items():
            px = prices_eth.get(t, 0.0)
            # without decimal awareness treat 1e18 as 1 unit
            total += (bal / WEI) * px
        return total


@dataclass
class LossVerdict:
    confirmed: bool
    bot: str
    vector_id: str
    vector_name: str
    bot_eth_lost_wei: int = 0
    attacker_eth_gained_wei: int = 0
    token_losses: dict[str, int] = field(default_factory=dict)  # token -> amount bot lost
    token_gains: dict[str, int] = field(default_factory=dict)  # token -> amount attacker gained
    notes: str = ""

    def one_liner(self) -> str:
        """Path-3 only format."""
        if not self.confirmed:
            return ""
        parts = []
        if self.bot_eth_lost_wei > 0:
            parts.append(f"ETH:{self.bot_eth_lost_wei / WEI:.6f}")
        for t, amt in self.token_losses.items():
            if amt > 0:
                parts.append(f"{t[:6]}…:{amt}")
        loss_s = ",".join(parts) if parts else "value"
        return (
            f"VULN | {self.bot} | {self.vector_name} | -{loss_s} | vid={self.vector_id}"
        )


def verdict_from_delta(
    *,
    bot: str,
    vector_id: str,
    vector_name: str,
    bot_before: AssetSnap,
    bot_after: AssetSnap,
    attacker_before: AssetSnap,
    attacker_after: AssetSnap,
    min_eth_wei: int = 1,
    min_token_raw: int = 1,
) -> LossVerdict:
    """
    CONFIRMED only if:
      - bot lost ETH or some token, AND
      - attacker gained ETH or that token (proves extractability, not self-destruct burn)
    """
    bot_eth_lost = max(0, bot_before.eth_wei - bot_after.eth_wei)
    atk_eth_gain = max(0, attacker_after.eth_wei - attacker_before.eth_wei)

    token_losses: dict[str, int] = {}
    token_gains: dict[str, int] = {}
    all_tokens = set(bot_before.tokens) | set(bot_after.tokens) | set(
        attacker_before.tokens
    ) | set(attacker_after.tokens)
    for t in all_tokens:
        b0 = bot_before.tokens.get(t, 0)
        b1 = bot_after.tokens.get(t, 0)
        a0 = attacker_before.tokens.get(t, 0)
        a1 = attacker_after.tokens.get(t, 0)
        lost = max(0, b0 - b1)
        gained = max(0, a1 - a0)
        if lost >= min_token_raw:
            token_losses[t] = lost
        if gained >= min_token_raw:
            token_gains[t] = gained

    eth_extract = bot_eth_lost >= min_eth_wei and atk_eth_gain >= min_eth_wei
    # token extract: bot lost token T and attacker gained T
    tok_extract = False
    for t, lost in token_losses.items():
        if token_gains.get(t, 0) > 0:
            tok_extract = True
            break

    # also allow pure ETH extract with no token movement (classic callback drain)
    confirmed = eth_extract or tok_extract

    notes = []
    if bot_eth_lost and not atk_eth_gain:
        notes.append("bot_eth_down_no_attacker_gain(burn_or_third_party)")
    if confirmed and eth_extract:
        notes.append("eth_extract")
    if confirmed and tok_extract:
        notes.append("token_extract")

    return LossVerdict(
        confirmed=confirmed,
        bot=bot.lower(),
        vector_id=vector_id,
        vector_name=vector_name,
        bot_eth_lost_wei=bot_eth_lost if confirmed else 0,
        attacker_eth_gained_wei=atk_eth_gain if confirmed else 0,
        token_losses={k: v for k, v in token_losses.items() if confirmed and k in token_gains},
        token_gains={k: v for k, v in token_gains.items() if confirmed},
        notes=",".join(notes),
    )


def parse_forge_loss_events(stdout: str) -> list[dict[str, Any]]:
    """
    Parse forge -vv logs emitted as:
      LOSS_EVENT bot=0x.. vid=.. name=.. bot_eth_before=.. bot_eth_after=..
      atk_eth_before=.. atk_eth_after=.. token=0x.. bot_t0=.. bot_t1=.. atk_t0=.. atk_t1=..
    Or JSON lines prefixed with LOSS_JSON:
    """
    events: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        line = line.strip()
        if line.startswith("LOSS_JSON:"):
            import json

            try:
                events.append(json.loads(line[len("LOSS_JSON:") :]))
            except Exception:
                continue
        elif "LOSS_EVENT" in line:
            # key=value parse
            payload = line.split("LOSS_EVENT", 1)[-1].strip()
            kv: dict[str, Any] = {}
            for part in payload.split():
                if "=" in part:
                    k, v = part.split("=", 1)
                    kv[k] = v
            if kv:
                events.append(kv)
    return events
