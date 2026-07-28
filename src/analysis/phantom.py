"""Phantom Approvals — residual ERC20 allowances left on routers after arb."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any

from web3 import Web3
from web3.contract.contract import Contract

from src.config import BASE_ROUTERS, BASE_TOKENS, Settings, get_settings
from src.db import BotDB

logger = logging.getLogger("analysis.phantom")

ERC20_ABI = [
    {
        "name": "allowance",
        "type": "function",
        "stateMutability": "view",
        "inputs": [
            {"name": "owner", "type": "address"},
            {"name": "spender", "type": "address"},
        ],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "name": "balanceOf",
        "type": "function",
        "stateMutability": "view",
        "inputs": [{"name": "account", "type": "address"}],
        "outputs": [{"name": "", "type": "uint256"}],
    },
    {
        "name": "decimals",
        "type": "function",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "uint8"}],
    },
    {
        "name": "symbol",
        "type": "function",
        "stateMutability": "view",
        "inputs": [],
        "outputs": [{"name": "", "type": "string"}],
    },
]


@dataclass
class ApprovalHit:
    owner: str
    token: str
    token_symbol: str
    spender: str
    spender_name: str
    allowance: int
    balance: int
    exploitable: bool

    def as_dict(self) -> dict[str, Any]:
        return {
            "owner": self.owner,
            "token": self.token,
            "token_symbol": self.token_symbol,
            "spender": self.spender,
            "spender_name": self.spender_name,
            "allowance": str(self.allowance),
            "balance": str(self.balance),
            "exploitable": self.exploitable,
        }


class PhantomApprovalScanner:
    """
    For a bot (EOA or contract), check allowance(token, router) across
    known Base routers. Non-zero allowance + non-zero balance = classic
    residual-approval drain surface (requires attacker to route a swap/transferFrom
    via the approved spender if the spender is fully attacker-controllable —
    standard routers need a separate callback/spoof chain).

    Marked exploitable when allowance > 0 and balance > 0 against known routers
    for further Shadow-Fork validation (impersonation tests in Foundry).
    """

    def __init__(
        self,
        settings: Settings | None = None,
        db: BotDB | None = None,
        w3: Web3 | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db = db or BotDB(self.settings.db_path)
        self.w3 = w3 or Web3(Web3.HTTPProvider(self.settings.base_http_rpc))
        if not self.w3.is_connected():
            raise ConnectionError(f"RPC not reachable: {self.settings.base_http_rpc}")

    def _token(self, address: str) -> Contract:
        return self.w3.eth.contract(
            address=Web3.to_checksum_address(address), abi=ERC20_ABI
        )

    def scan_owner(
        self,
        owner: str,
        tokens: dict[str, str] | None = None,
        routers: dict[str, str] | None = None,
    ) -> list[ApprovalHit]:
        tokens = tokens or BASE_TOKENS
        routers = routers or BASE_ROUTERS
        owner_cs = Web3.to_checksum_address(owner)
        hits: list[ApprovalHit] = []
        block = self.w3.eth.block_number

        for token_addr, default_sym in tokens.items():
            token = self._token(token_addr)
            try:
                bal = int(token.functions.balanceOf(owner_cs).call())
            except Exception as exc:  # noqa: BLE001
                logger.debug("balanceOf failed %s: %s", token_addr, exc)
                continue
            try:
                sym = token.functions.symbol().call()
            except Exception:  # noqa: BLE001
                sym = default_sym

            for router_addr, router_name in routers.items():
                try:
                    allow = int(
                        token.functions.allowance(
                            owner_cs, Web3.to_checksum_address(router_addr)
                        ).call()
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.debug(
                        "allowance failed %s/%s: %s", token_addr, router_addr, exc
                    )
                    continue

                self.db.upsert_approval(
                    owner=owner_cs,
                    token=token_addr,
                    spender=router_addr,
                    allowance=str(allow),
                    block_number=block,
                )

                if allow <= 0:
                    continue

                exploitable = bal > 0 and allow > 0
                hit = ApprovalHit(
                    owner=owner_cs.lower(),
                    token=token_addr.lower(),
                    token_symbol=sym,
                    spender=router_addr.lower(),
                    spender_name=router_name,
                    allowance=allow,
                    balance=bal,
                    exploitable=exploitable,
                )
                hits.append(hit)

                if exploitable:
                    self.db.add_finding(
                        bot_address=owner_cs,
                        vector="phantom-approval",
                        severity="high" if bal > 0 else "medium",
                        title=f"Residual {sym} allowance → {router_name}",
                        description=(
                            f"Owner {owner_cs} has allowance={allow} of {sym} "
                            f"({token_addr}) to {router_name} ({router_addr}) with "
                            f"balance={bal}. Validate drain path in Shadow Fork "
                            f"(impersonate + router pull / callback chain)."
                        ),
                        evidence=hit.as_dict(),
                        status="needs-verification",
                    )
                    logger.info(
                        "PHANTOM %s %s allow=%s bal=%s → %s",
                        owner_cs[:10],
                        sym,
                        allow,
                        bal,
                        router_name,
                    )
        return hits

    def scan_many(self, owners: list[str]) -> dict[str, list[ApprovalHit]]:
        out: dict[str, list[ApprovalHit]] = {}
        for o in owners:
            try:
                out[o.lower()] = self.scan_owner(o)
            except Exception as exc:  # noqa: BLE001
                logger.warning("scan_owner %s failed: %s", o, exc)
                out[o.lower()] = []
        return out
