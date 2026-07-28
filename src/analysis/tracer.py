"""Historical tracing of candidate bots — recent txs, funding, selectors."""

from __future__ import annotations

import logging
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import httpx
from web3 import Web3

from src.config import SWAP_SELECTORS, Settings, get_settings
from src.db import BotDB, BotRecord
from src.scoring.elastic import ElasticScorer, bot_signature

logger = logging.getLogger("analysis.tracer")


@dataclass
class TraceReport:
    address: str
    is_contract: bool
    bytecode_len: int
    signature: str
    balance_eth: float
    tx_count_sampled: int
    selectors: list[str] = field(default_factory=list)
    counterparties: list[str] = field(default_factory=list)
    volume_eth_approx: float = 0.0
    first_tx_ts: float | None = None
    age_days: float | None = None
    meta: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "address": self.address,
            "is_contract": self.is_contract,
            "bytecode_len": self.bytecode_len,
            "signature": self.signature,
            "balance_eth": self.balance_eth,
            "tx_count_sampled": self.tx_count_sampled,
            "selectors": self.selectors,
            "counterparties": self.counterparties[:20],
            "volume_eth_approx": self.volume_eth_approx,
            "first_tx_ts": self.first_tx_ts,
            "age_days": self.age_days,
            "meta": self.meta,
        }


class HistoricalTracer:
    """
    Pull recent history for a bot:
      1) on-chain via eth_getCode / balance / optional eth_getLogs
      2) Basescan/Etherscan-style account txlist when API key present
    Updates Elastic Score with richer features.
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
        self.scorer = ElasticScorer()

    def trace(self, address: str, sample_blocks: int = 2_000) -> TraceReport:
        addr = Web3.to_checksum_address(address)
        code = self.w3.eth.get_code(addr)
        bytecode = bytes(code) if code else b""
        is_contract = len(bytecode) > 2
        bal = float(Web3.from_wei(self.w3.eth.get_balance(addr), "ether"))

        selectors: list[str] = []
        counterparties: list[str] = []
        volume = 0.0
        first_ts: float | None = None
        api_meta: dict[str, Any] = {}

        api_txs = self._basescan_txs(addr)
        if api_txs:
            api_meta["source"] = "basescan"
            sel_counter: Counter[str] = Counter()
            for tx in api_txs:
                inp = tx.get("input") or "0x"
                if len(inp) >= 10:
                    sel_counter[inp[:10].lower()] += 1
                to = (tx.get("to") or "").lower()
                frm = (tx.get("from") or "").lower()
                other = to if frm == addr.lower() else frm
                if other:
                    counterparties.append(other)
                try:
                    volume += float(Web3.from_wei(int(tx.get("value") or 0), "ether"))
                except Exception:  # noqa: BLE001
                    pass
                try:
                    ts = float(tx.get("timeStamp") or 0)
                    if ts and (first_ts is None or ts < first_ts):
                        first_ts = ts
                except Exception:  # noqa: BLE001
                    pass
            selectors = [s for s, _ in sel_counter.most_common(20)]
            api_meta["tx_total_api"] = len(api_txs)
            api_meta["selector_counts"] = dict(sel_counter.most_common(10))
        else:
            # Lightweight block walk for recent interaction breadcrumb
            api_meta["source"] = "block-sample"
            head = self.w3.eth.block_number
            start = max(0, head - sample_blocks)
            # sample stride to stay fast
            stride = max(1, sample_blocks // 40)
            found = 0
            sel_counter = Counter()
            for bn in range(head, start, -stride):
                try:
                    block = self.w3.eth.get_block(bn, full_transactions=True)
                except Exception:  # noqa: BLE001
                    continue
                for tx in block.transactions:
                    frm = (tx["from"] or "").lower()
                    to = (tx["to"] or "").lower() if tx["to"] else ""
                    if frm != addr.lower() and to != addr.lower():
                        continue
                    found += 1
                    inp = tx.get("input") or "0x"
                    if hasattr(inp, "hex"):
                        inp = inp.hex()
                        if not inp.startswith("0x"):
                            inp = "0x" + inp
                    if len(inp) >= 10:
                        sel_counter[inp[:10].lower()] += 1
                    other = to if frm == addr.lower() else frm
                    if other:
                        counterparties.append(other)
                    volume += float(Web3.from_wei(int(tx.get("value") or 0), "ether"))
                    if found >= 30:
                        break
                if found >= 30:
                    break
            selectors = [s for s, _ in sel_counter.most_common(20)]
            api_meta["sampled_hits"] = found

        age_days = None
        if first_ts:
            age_days = max(0.0, (time.time() - first_ts) / 86400.0)

        sig = bot_signature(bytecode, selectors)
        # duplicate-signature check
        twins = [b for b in self.db.get_bots_by_signature(sig) if b["address"] != addr.lower()]
        if twins:
            api_meta["signature_twins"] = [t["address"] for t in twins[:10]]

        known_swaps = [s for s in selectors if s in SWAP_SELECTORS]
        api_meta["known_swap_selectors"] = {
            s: SWAP_SELECTORS[s] for s in known_swaps
        }

        report = TraceReport(
            address=addr.lower(),
            is_contract=is_contract,
            bytecode_len=len(bytecode),
            signature=sig,
            balance_eth=bal,
            tx_count_sampled=int(api_meta.get("tx_total_api") or api_meta.get("sampled_hits") or 0),
            selectors=selectors,
            counterparties=list(dict.fromkeys(counterparties)),
            volume_eth_approx=volume,
            first_tx_ts=first_ts,
            age_days=age_days,
            meta=api_meta,
        )

        open_appr = len(self.db.open_approvals(addr))
        breakdown = self.scorer.score(
            balance_eth=bal,
            tx_volume_eth_24h=volume,
            tx_count_24h=report.tx_count_sampled,
            bytecode=bytecode,
            open_approvals=open_appr,
            selector_diversity=len(selectors),
            chained_calls=len(known_swaps) + max(0, len(selectors) // 3),
            contract_age_days=age_days,
            uses_create2=None,
        )
        self.db.upsert_bot(
            BotRecord(
                address=addr,
                first_seen=first_ts or time.time(),
                last_seen=time.time(),
                bytecode_hash=sig.split(":")[0],
                bytecode_len=len(bytecode),
                is_contract=is_contract,
                capital_eth=bal,
                tx_count_24h=report.tx_count_sampled,
                capital_score=breakdown.capital_score,
                sophistication_score=breakdown.sophistication_score,
                vuln_surface_score=breakdown.vuln_surface_score,
                elastic_score=breakdown.elastic_score,
                signature=sig,
                tags=breakdown.tags,
                meta={**breakdown.details, **api_meta},
            )
        )
        logger.info(
            "traced %s score=%.1f sel=%d bal=%.4f ETH",
            addr,
            breakdown.elastic_score,
            len(selectors),
            bal,
        )
        return report

    def _basescan_txs(self, address: str, page_size: int = 100) -> list[dict]:
        key = self.settings.basescan_api_key or self.settings.etherscan_api_key
        # Etherscan v2 multichain endpoint (Base chainid 8453)
        urls = []
        if key:
            urls.append(
                "https://api.etherscan.io/v2/api"
                f"?chainid=8453&module=account&action=txlist&address={address}"
                f"&startblock=0&endblock=99999999&page=1&offset={page_size}"
                f"&sort=desc&apikey={key}"
            )
            urls.append(
                "https://api.basescan.org/api"
                f"?module=account&action=txlist&address={address}"
                f"&startblock=0&endblock=99999999&page=1&offset={page_size}"
                f"&sort=desc&apikey={key}"
            )
        # public tries (rate limited / may fail)
        urls.append(
            "https://api.basescan.org/api"
            f"?module=account&action=txlist&address={address}"
            f"&startblock=0&endblock=99999999&page=1&offset=20&sort=desc"
        )
        for url in urls:
            try:
                with httpx.Client(timeout=15.0) as client:
                    r = client.get(url)
                    data = r.json()
                result = data.get("result")
                if data.get("status") == "1" and isinstance(result, list):
                    return result
            except Exception as exc:  # noqa: BLE001
                logger.debug("explorer API fail: %s", exc)
        return []

    def backfill_bytecode(self, address: str) -> dict[str, Any]:
        """Pull bytecode on-chain (Basescan source optional)."""
        addr = Web3.to_checksum_address(address)
        code = bytes(self.w3.eth.get_code(addr) or b"")
        sig = bot_signature(code)
        out: dict[str, Any] = {
            "address": addr.lower(),
            "bytecode_len": len(code),
            "signature": sig,
            "bytecode_hash": sig.split(":")[0],
        }
        key = self.settings.basescan_api_key or self.settings.etherscan_api_key
        if key:
            # Etherscan API V2 (Basescan V1 deprecated). getsourcecode returns name+ABI+source.
            urls = [
                (
                    "https://api.etherscan.io/v2/api"
                    f"?chainid=8453&module=contract&action=getsourcecode"
                    f"&address={addr}&apikey={key}"
                ),
                (
                    "https://api.etherscan.io/v2/api"
                    f"?chainid=8453&module=contract&action=getabi"
                    f"&address={addr}&apikey={key}"
                ),
            ]
            try:
                with httpx.Client(timeout=15.0) as client:
                    for url in urls:
                        data = client.get(url).json()
                        if data.get("status") != "1":
                            out["abi_message"] = data.get("result") or data.get("message")
                            continue
                        result = data.get("result")
                        if isinstance(result, list) and result:
                            src = result[0] if isinstance(result[0], dict) else {}
                            out["contract_name"] = src.get("ContractName") or ""
                            abi = src.get("ABI") or ""
                            out["abi_available"] = (
                                bool(abi) and abi not in ("", "Contract source code not verified")
                            )
                            source = src.get("SourceCode") or ""
                            out["source_available"] = bool(source) and source not in ("", "0")
                            break
                        if isinstance(result, str) and result.startswith("["):
                            out["abi_available"] = True
                            out.setdefault("source_available", False)
                            break
                    else:
                        out.setdefault("abi_available", False)
                        out.setdefault("source_available", False)
            except Exception as exc:  # noqa: BLE001
                out["abi_error"] = str(exc)
        # persist light update
        existing = self.db.get_bot(addr) or {}
        self.db.upsert_bot(
            BotRecord(
                address=addr,
                first_seen=float(existing.get("first_seen") or time.time()),
                last_seen=time.time(),
                bytecode_hash=out["bytecode_hash"],
                bytecode_len=len(code),
                is_contract=len(code) > 2,
                capital_eth=float(existing.get("capital_eth") or 0),
                tx_count_24h=int(existing.get("tx_count_24h") or 0),
                capital_score=float(existing.get("capital_score") or 0),
                sophistication_score=float(existing.get("sophistication_score") or 0),
                vuln_surface_score=float(existing.get("vuln_surface_score") or 0),
                elastic_score=float(existing.get("elastic_score") or 0),
                signature=sig,
                tags=list(
                    __import__("json").loads(existing["tags"])
                    if isinstance(existing.get("tags"), str)
                    else (existing.get("tags") or [])
                ),
                meta={},
            )
        )
        return out
