"""Path 1 — Find bots (no claims, just addresses + light features)."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass, field
from typing import Any

from web3 import Web3

from src.config import BASE_TOKENS, get_settings
from src.db import BotDB, BotRecord
from src.radar.mempool import MempoolRadar
from src.scoring.elastic import ElasticScorer, bot_signature

logger = logging.getLogger("killchain.discover")


@dataclass
class Target:
    address: str
    source: str
    eth_balance: float = 0.0
    is_contract: bool = False
    bytecode_len: int = 0
    signature: str = ""
    score: float = 0.0
    meta: dict[str, Any] = field(default_factory=dict)


class Discoverer:
    """
    Collect candidate bot addresses from:
      - live radar (block/pending poll)
      - optional seed list
      - optional 'pending' flashblock-style poll
    """

    def __init__(self, db: BotDB | None = None) -> None:
        self.settings = get_settings()
        self.db = db or BotDB(self.settings.db_path)
        self.w3 = Web3(
            Web3.HTTPProvider(
                self.settings.base_http_rpc, request_kwargs={"timeout": 25}
            )
        )
        self.scorer = ElasticScorer()

    def from_radar(self, duration_sec: float = 20.0) -> list[Target]:
        import asyncio

        async def _run() -> dict:
            return await MempoolRadar(settings=self.settings, db=self.db).run(
                duration_sec=duration_sec
            )

        stats = asyncio.run(_run())
        logger.info("radar stats %s", stats)
        return self.from_db(min_score=0, limit=500)

    def from_pending_poll(self, rounds: int = 40, sleep_s: float = 0.25) -> list[Target]:
        """Flashblock-ish: eth_getBlockByNumber('pending') delta addresses."""
        seen_tx: set[str] = set()
        hit_addrs: dict[str, int] = {}
        for _ in range(rounds):
            try:
                block = self.w3.eth.get_block("pending", full_transactions=True)
            except Exception as exc:  # noqa: BLE001
                logger.debug("pending poll fail: %s", exc)
                time.sleep(sleep_s)
                continue
            for tx in block.transactions or []:
                h = tx.hash.hex() if hasattr(tx.hash, "hex") else tx["hash"]
                if isinstance(h, bytes):
                    h = "0x" + h.hex()
                if h in seen_tx:
                    continue
                seen_tx.add(h)
                frm = (tx["from"] or "").lower()
                to = (tx["to"] or "").lower() if tx.get("to") else ""
                for a in (frm, to):
                    if a and a.startswith("0x"):
                        hit_addrs[a] = hit_addrs.get(a, 0) + 1
            time.sleep(sleep_s)

        targets = []
        for addr, n in sorted(hit_addrs.items(), key=lambda x: -x[1])[:300]:
            targets.append(self._enrich(addr, source="pending_poll", meta={"hits": n}))
        return [t for t in targets if t is not None]

    def from_seeds(self, addresses: list[str]) -> list[Target]:
        out = []
        for a in addresses:
            t = self._enrich(a, source="seed")
            if t:
                out.append(t)
        return out

    def from_db(self, min_score: float = 0, limit: int = 200) -> list[Target]:
        rows = self.db.top_bots(limit=limit, min_score=min_score)
        out: list[Target] = []
        for r in rows:
            out.append(
                Target(
                    address=r["address"],
                    source="db",
                    eth_balance=float(r.get("capital_eth") or 0),
                    is_contract=bool(r.get("is_contract")),
                    bytecode_len=int(r.get("bytecode_len") or 0),
                    signature=str(r.get("signature") or ""),
                    score=float(r.get("elastic_score") or 0),
                )
            )
        return out

    def collect(
        self,
        *,
        radar_sec: float = 0,
        pending_rounds: int = 0,
        seeds: list[str] | None = None,
        db_limit: int = 200,
        min_eth: float = 0.0,
        contracts_only: bool = False,
    ) -> list[Target]:
        found: dict[str, Target] = {}

        def add_all(items: list[Target]) -> None:
            for t in items:
                prev = found.get(t.address)
                if not prev or t.score > prev.score:
                    found[t.address] = t

        if seeds:
            add_all(self.from_seeds(seeds))
        if radar_sec > 0:
            add_all(self.from_radar(radar_sec))
        if pending_rounds > 0:
            add_all(self.from_pending_poll(rounds=pending_rounds))
        add_all(self.from_db(limit=db_limit))

        out = list(found.values())
        if min_eth > 0:
            out = [t for t in out if t.eth_balance >= min_eth]
        if contracts_only:
            out = [t for t in out if t.is_contract]
        out.sort(key=lambda t: (-t.score, -t.eth_balance))
        return out

    def _enrich(self, address: str, source: str, meta: dict | None = None) -> Target | None:
        try:
            addr = Web3.to_checksum_address(address)
        except Exception:  # noqa: BLE001
            return None
        try:
            code = bytes(self.w3.eth.get_code(addr) or b"")
            bal = float(Web3.from_wei(self.w3.eth.get_balance(addr), "ether"))
        except Exception as exc:  # noqa: BLE001
            logger.debug("enrich fail %s: %s", address, exc)
            return None
        sig = bot_signature(code)
        bd = self.scorer.score(
            balance_eth=bal,
            bytecode=code,
            tx_count_24h=int((meta or {}).get("hits") or 1),
        )
        rec = BotRecord(
            address=addr,
            first_seen=time.time(),
            last_seen=time.time(),
            bytecode_hash=sig.split(":")[0],
            bytecode_len=len(code),
            is_contract=len(code) > 2,
            capital_eth=bal,
            tx_count_24h=int((meta or {}).get("hits") or 0),
            capital_score=bd.capital_score,
            sophistication_score=bd.sophistication_score,
            vuln_surface_score=bd.vuln_surface_score,
            elastic_score=bd.elastic_score,
            signature=sig,
            tags=bd.tags,
            meta=meta or {},
        )
        self.db.upsert_bot(rec)
        return Target(
            address=addr.lower(),
            source=source,
            eth_balance=bal,
            is_contract=len(code) > 2,
            bytecode_len=len(code),
            signature=sig,
            score=bd.elastic_score,
            meta=meta or {},
        )


# Famous Base infra addresses often wrongfully ranked as "bots" — filter optional
DEFAULT_DENYLIST = {
    x.lower()
    for x in list(BASE_TOKENS.keys())
    + [
        "0x4200000000000000000000000000000000000006",
        "0x4752ba5dbc23f44d87826276bf6fd6b1c372ad24",
        "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
    ]
}
