"""Mempool Radar — Flashblocks (preferred) + WebSocket + HTTP polling fallback for Base."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Optional

from web3 import AsyncWeb3, Web3
from web3.providers import AsyncHTTPProvider

from src.config import SWAP_SELECTORS, Settings, get_settings
from src.db import BotDB, BotRecord
from src.scoring.elastic import ElasticScorer, bot_signature, effective_gas_score

logger = logging.getLogger("radar.mempool")

OnCandidate = Callable[[dict[str, Any]], Awaitable[None] | None]


@dataclass
class PendingTx:
    hash: str
    from_addr: str
    to_addr: Optional[str]
    value: int
    input: str
    gas: int
    gas_price: int = 0
    max_fee: int = 0
    max_priority: int = 0
    nonce: int = 0
    type: int = 0
    raw: dict = field(default_factory=dict)

    @property
    def selector(self) -> str:
        if self.input and len(self.input) >= 10:
            return self.input[:10].lower()
        return ""

    @property
    def looks_mev_like(self) -> bool:
        if self.selector in SWAP_SELECTORS:
            return True
        # contract creation or heavy calldata often bot-related
        if self.to_addr is None and len(self.input) > 10:
            return True
        if len(self.input) >= 10 + 64 * 4:
            return True
        return False


class MempoolRadar:
    """
    Live mempool watcher.
    Prefer Base Flashblocks: poll eth_getBlockByNumber('pending', true) at ~200ms
    to capture preconfirmed transactions before block sealing.
    Falls back to WebSocket `newPendingTransactions`, then HTTP block-delta polling.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        db: BotDB | None = None,
        on_candidate: OnCandidate | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self.db = db or BotDB(self.settings.db_path)
        self.scorer = ElasticScorer()
        self.on_candidate = on_candidate
        # insertion-ordered dict used as a FIFO set for O(1) membership
        self._seen: dict[str, None] = {}
        self._seen_max = 50_000
        self._running = False
        self.w3: AsyncWeb3 | None = None
        self._base_fee: int = 0

    async def connect(self) -> AsyncWeb3:
        # Async HTTP is always available as baseline
        self.w3 = AsyncWeb3(AsyncHTTPProvider(self.settings.base_http_rpc))
        try:
            ok = await self.w3.is_connected()
        except Exception as exc:  # noqa: BLE001
            logger.error("HTTP RPC connect failed: %s", exc)
            raise
        if not ok:
            raise ConnectionError(f"Cannot reach RPC {self.settings.base_http_rpc}")
        block = await self.w3.eth.get_block("latest")
        self._base_fee = int(block.get("baseFeePerGas") or 0)
        logger.info(
            "Connected to Base RPC — block=%s base_fee=%.4f gwei",
            block["number"],
            self._base_fee / 1e9,
        )
        return self.w3

    async def run(self, duration_sec: float | None = None) -> dict[str, int]:
        """
        Run radar. Tries WS subscription first; auto-falls back to polling.
        """
        await self.connect()
        assert self.w3 is not None
        self._running = True
        started = time.time()
        stats = {"pending_seen": 0, "candidates": 0, "errors": 0}

        mode = await self._detect_mode()
        logger.info("Mempool mode: %s", mode)

        try:
            if mode == "flashblocks":
                try:
                    await self._run_flashblocks(stats, duration_sec, started)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "Flashblocks failed (%s) — falling back to WS", exc,
                    )
                    await self.connect()
                    mode = await self._detect_mode(skip_flashblocks=True)
                    if mode == "ws":
                        try:
                            await self._run_ws(stats, duration_sec, started)
                        except Exception as exc2:  # noqa: BLE001
                            logger.warning(
                                "WS mempool failed (%s) — falling back to HTTP block poll",
                                exc2,
                            )
                            await self.connect()
                            remaining = None
                            if duration_sec is not None:
                                remaining = max(8.0, duration_sec - (time.time() - started))
                            await self._run_poll(stats, remaining, time.time())
                    else:
                        remaining = None
                        if duration_sec is not None:
                            remaining = max(8.0, duration_sec - (time.time() - started))
                        await self._run_poll(stats, remaining, time.time())
            elif mode == "ws":
                try:
                    await self._run_ws(stats, duration_sec, started)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "WS mempool failed (%s) — falling back to HTTP block poll",
                        exc,
                    )
                    # restore HTTP provider after WS mess; restart timer for remaining window
                    await self.connect()
                    remaining = None
                    if duration_sec is not None:
                        remaining = max(8.0, duration_sec - (time.time() - started))
                    await self._run_poll(stats, remaining, time.time())
            else:
                await self._run_poll(stats, duration_sec, started)
        finally:
            self._running = False
        return stats

    async def _detect_mode(self, skip_flashblocks: bool = False) -> str:
        # Flashblocks: probe eth_getBlockByNumber('pending') via HTTP.
        # On Base, this returns the current preconfirmed Flashblock.
        if not skip_flashblocks:
            try:
                assert self.w3 is not None
                block = await asyncio.wait_for(
                    self.w3.eth.get_block("pending"), timeout=5
                )
                if block and block.get("number") is not None:
                    # NOTE: the `pending` tag returns the sequencer's in-flight
                    # block. On Flashblocks-capable providers this reflects ~200ms
                    # preconfirmations; on a plain RPC it is the ordinary pending
                    # block. We poll it either way and label the mode accordingly.
                    logger.info(
                        "Pending-block poll OK (Flashblocks when supported) — "
                        "pending #%s, %d txs",
                        block["number"],
                        len(block.get("transactions", [])),
                    )
                    return "flashblocks"
            except Exception as exc:  # noqa: BLE001
                logger.debug("Flashblocks probe failed (%s)", exc)

        ws = self.settings.base_ws_rpc
        if not ws or not ws.startswith("ws"):
            return "poll"
        # Quick probe: many public WS endpoints reject pending txs; we still try.
        try:
            from web3 import WebSocketProvider

            # web3 v7 async websocket
            provider = WebSocketProvider(ws)
            w3s = AsyncWeb3(provider)
            await asyncio.wait_for(w3s.provider.connect(), timeout=5)  # type: ignore[attr-defined]
            await w3s.provider.disconnect()  # type: ignore[attr-defined]
            return "ws"
        except Exception as exc:  # noqa: BLE001
            logger.warning("WS probe failed (%s) — using HTTP poll", exc)
            return "poll"

    async def _run_flashblocks(
        self, stats: dict[str, int], duration_sec: float | None, started: float
    ) -> None:
        """
        Base Flashblocks: poll eth_getBlockByNumber('pending', true) every ~200ms.
        Each poll returns the current preconfirmed block-in-progress with full txs.
        We diff against previously seen hashes to find new preconfirmations.
        When the pending block number advances, a new block was sealed — we update
        base_fee and continue polling the new pending block.
        """
        assert self.w3 is not None
        poll_interval = 0.2  # 200ms — Flashblocks update cadence on Base
        seen_in_block: set[str] = set()
        current_pending_num: int | None = None
        latest_sealed: int = await self.w3.eth.block_number

        logger.info(
            "Flashblocks polling started (200ms cadence) — sealed block #%d",
            latest_sealed,
        )

        while self._running:
            if duration_sec and (time.time() - started) >= duration_sec:
                break
            try:
                block = await asyncio.wait_for(
                    self.w3.eth.get_block("pending", full_transactions=True),
                    timeout=5,
                )
                if not block or block.get("number") is None:
                    # pending tag not supported or null — bail to fallback
                    raise RuntimeError("pending block returned null number")

                pending_num = int(block["number"])
                self._base_fee = int(block.get("baseFeePerGas") or self._base_fee)

                # New block sealed? Reset per-block seen set.
                if pending_num != current_pending_num:
                    if current_pending_num is not None and pending_num > current_pending_num:
                        logger.debug(
                            "Flashblocks: pending block advanced %d -> %d",
                            current_pending_num,
                            pending_num,
                        )
                    current_pending_num = pending_num
                    seen_in_block = set()

                # Process new transactions in this pending block
                for tx in block.get("transactions", []):
                    ptx = self._tx_to_pending(tx)
                    if ptx.hash in seen_in_block:
                        continue
                    seen_in_block.add(ptx.hash)
                    stats["pending_seen"] += 1
                    try:
                        if await self._ingest_pending(ptx, block_number=pending_num):
                            stats["candidates"] += 1
                    except Exception as exc:  # noqa: BLE001
                        stats["errors"] += 1
                        logger.debug("Flashblocks ingest error: %s", exc)

                # Periodically sync sealed block for base_fee accuracy
                head = await self.w3.eth.block_number
                if head > latest_sealed:
                    latest_sealed = head
                    sealed_block = await self.w3.eth.get_block("latest")
                    self._base_fee = int(sealed_block.get("baseFeePerGas") or self._base_fee)

            except asyncio.TimeoutError:
                logger.debug("Flashblocks poll timeout — retrying")
            except Exception as exc:  # noqa: BLE001
                if "null" in str(exc).lower() or "pending" in str(exc).lower():
                    raise  # bubble up to trigger fallback
                stats["errors"] += 1
                logger.debug("Flashblocks poll error: %s", exc)

            # Sleep for the remaining time until next 200ms tick
            elapsed = time.time() - started
            if duration_sec and elapsed >= duration_sec:
                break
            sleep_dur = poll_interval
            if duration_sec is not None:
                sleep_dur = max(0.01, min(poll_interval, duration_sec - elapsed))
            await asyncio.sleep(sleep_dur)

    async def _run_ws(
        self, stats: dict[str, int], duration_sec: float | None, started: float
    ) -> None:
        """Subscribe to newPendingTransactions via websocket."""
        try:
            from web3 import WebSocketProvider
        except ImportError as exc:
            raise RuntimeError("WebSocketProvider unavailable") from exc

        provider = WebSocketProvider(self.settings.base_ws_rpc)
        w3 = AsyncWeb3(provider)
        await w3.provider.connect()  # type: ignore[attr-defined]
        self.w3 = w3

        try:
            try:
                subscription_id = await asyncio.wait_for(
                    w3.eth.subscribe("newPendingTransactions"),
                    timeout=12,
                )
            except Exception as exc:  # noqa: BLE001
                raise RuntimeError(
                    f"newPendingTransactions unsupported/timeout: {exc}"
                ) from exc
            logger.info("Subscribed to pending txs: %s", subscription_id)

            # Duration must end even if no pending txs arrive (idle stream).
            # Base L2 often accepts the subscribe but never pushes (private/sequencer
            # mempool). After a short idle window with zero hits, bubble up so run()
            # falls back to HTTP block polling.
            stream = w3.socket.process_subscriptions()  # type: ignore[attr-defined]
            idle_deadline = time.time() + 5.0
            while self._running:
                if duration_sec and (time.time() - started) >= duration_sec:
                    break
                if stats["pending_seen"] == 0 and time.time() >= idle_deadline:
                    raise RuntimeError(
                        "newPendingTransactions idle (0 txs in 5s) — Base public mempool empty"
                    )
                wait = 1.0
                if duration_sec is not None:
                    wait = max(0.05, min(1.0, duration_sec - (time.time() - started)))
                if stats["pending_seen"] == 0:
                    wait = max(0.05, min(wait, idle_deadline - time.time()))
                try:
                    message = await asyncio.wait_for(stream.__anext__(), timeout=wait)
                except asyncio.TimeoutError:
                    continue
                except StopAsyncIteration:
                    break
                tx_hash = message.get("result") if isinstance(message, dict) else None
                if not isinstance(tx_hash, str):
                    # web3 v7 may wrap differently
                    if isinstance(message, dict):
                        tx_hash = message.get("result") or message.get("data")
                    if not isinstance(tx_hash, str):
                        continue
                stats["pending_seen"] += 1
                try:
                    hit = await self._handle_hash(tx_hash)
                    if hit:
                        stats["candidates"] += 1
                except Exception as exc:  # noqa: BLE001
                    stats["errors"] += 1
                    logger.debug("handle tx error: %s", exc)
                if stats["pending_seen"] % 200 == 0:
                    block = await w3.eth.get_block("latest")
                    self._base_fee = int(block.get("baseFeePerGas") or 0)
        finally:
            try:
                await w3.provider.disconnect()  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                pass

    async def _run_poll(
        self, stats: dict[str, int], duration_sec: float | None, started: float
    ) -> None:
        """
        HTTP fallback: watch latest blocks and extract bot-like txs.
        Also attempts txpool_content when the node supports it.
        """
        assert self.w3 is not None
        last_block = await self.w3.eth.block_number

        while self._running:
            if duration_sec and (time.time() - started) >= duration_sec:
                break
            try:
                # Prefer txpool if exposed (most public RPCs disable it)
                pooled = await self._try_txpool()
                for ptx in pooled:
                    stats["pending_seen"] += 1
                    if await self._ingest_pending(ptx):
                        stats["candidates"] += 1

                head = await self.w3.eth.block_number
                if head > last_block:
                    for bn in range(last_block + 1, head + 1):
                        block = await self.w3.eth.get_block(bn, full_transactions=True)
                        self._base_fee = int(block.get("baseFeePerGas") or 0)
                        for tx in block["transactions"]:
                            stats["pending_seen"] += 1
                            ptx = self._tx_to_pending(tx)
                            if await self._ingest_pending(ptx, block_number=bn):
                                stats["candidates"] += 1
                    last_block = head
            except Exception as exc:  # noqa: BLE001
                stats["errors"] += 1
                logger.warning("poll loop error: %s", exc)
            await asyncio.sleep(self.settings.poll_interval_sec)

    async def _try_txpool(self) -> list[PendingTx]:
        assert self.w3 is not None
        out: list[PendingTx] = []
        try:
            content = await self.w3.provider.make_request("txpool_content", [])  # type: ignore[attr-defined]
            result = content.get("result") if isinstance(content, dict) else None
            if not result:
                return out
            for side in ("pending", "queued"):
                bucket = result.get(side) or {}
                for _from, nonces in bucket.items():
                    for _nonce, tx in nonces.items():
                        out.append(self._raw_to_pending(tx))
        except Exception:  # noqa: BLE001
            return out
        return out

    async def _handle_hash(self, tx_hash: str) -> bool:
        assert self.w3 is not None
        if tx_hash in self._seen:
            return False
        tx = await self.w3.eth.get_transaction(tx_hash)
        if not tx:
            return False
        return await self._ingest_pending(self._tx_to_pending(tx))

    async def _ingest_pending(
        self, ptx: PendingTx, block_number: int | None = None
    ) -> bool:
        if ptx.hash in self._seen:
            return False
        self._mark_seen(ptx.hash)

        priority = ptx.max_priority or 0
        if ptx.gas_price and not priority:
            priority = max(0, ptx.gas_price - self._base_fee)

        min_prio = int(self.settings.min_priority_fee_gwei * 1e9)
        interesting = (
            ptx.looks_mev_like
            or priority >= min_prio
            or ptx.value >= int(self.settings.min_value_eth * 1e18)
        )
        if not interesting:
            return False

        # Estimate coinbase bribe from calldata patterns (to == coinbase transfers handled in lab)
        bribe = _heuristic_coinbase_bribe(ptx.input)
        gas_score = effective_gas_score(
            priority_fee_wei=priority,
            base_fee_wei=self._base_fee,
            coinbase_transfer_wei=bribe,
            tx_value_wei=ptx.value,
        )

        bot_addr = (ptx.to_addr or ptx.from_addr or "").lower()
        if not bot_addr:
            return False

        # Enrich contract bytecode once
        bytecode = b""
        is_contract = False
        if self.w3 and ptx.to_addr:
            try:
                code = await self.w3.eth.get_code(Web3.to_checksum_address(ptx.to_addr))
                bytecode = bytes(code) if code else b""
                is_contract = len(bytecode) > 2
            except Exception:  # noqa: BLE001
                pass

        balance_eth = 0.0
        try:
            if self.w3:
                bal = await self.w3.eth.get_balance(Web3.to_checksum_address(bot_addr))
                balance_eth = float(Web3.from_wei(bal, "ether"))
        except Exception:  # noqa: BLE001
            pass

        selectors = [ptx.selector] if ptx.selector else []
        sig = bot_signature(bytecode, selectors) if bytecode else bot_signature(b"", selectors)
        breakdown = self.scorer.score(
            balance_eth=balance_eth,
            tx_count_24h=1,
            bytecode=bytecode,
            avg_priority_gwei=priority / 1e9,
            coinbase_bribe_ratio=min(1.0, bribe / max(priority + self._base_fee, 10**15)),
            chained_calls=max(0, (len(ptx.input) - 10) // 64 // 4),
            selector_diversity=1,
        )

        rec = BotRecord(
            address=bot_addr,
            first_seen=time.time(),
            last_seen=time.time(),
            bytecode_hash=sig.split(":")[0],
            bytecode_len=len(bytecode),
            is_contract=is_contract,
            capital_eth=balance_eth,
            tx_count_24h=1,
            capital_score=breakdown.capital_score,
            sophistication_score=breakdown.sophistication_score,
            vuln_surface_score=breakdown.vuln_surface_score,
            elastic_score=breakdown.elastic_score,
            signature=sig,
            tags=breakdown.tags,
            meta=breakdown.details,
        )
        # Merge prior sightings mildly into score (tx_count)
        prior = self.db.get_bot(bot_addr)
        if prior:
            rec.tx_count_24h = int(prior.get("tx_count_24h") or 0) + 1
            rec.first_seen = float(prior.get("first_seen") or rec.first_seen)
            # re-score with updated count
            breakdown = self.scorer.score(
                balance_eth=balance_eth,
                tx_count_24h=rec.tx_count_24h,
                bytecode=bytecode,
                avg_priority_gwei=priority / 1e9,
                coinbase_bribe_ratio=min(1.0, bribe / max(priority + self._base_fee, 10**15)),
                chained_calls=max(0, (len(ptx.input) - 10) // 64 // 4),
                selector_diversity=1,
                open_approvals=len(self.db.open_approvals(bot_addr)),
            )
            rec.capital_score = breakdown.capital_score
            rec.sophistication_score = breakdown.sophistication_score
            rec.vuln_surface_score = breakdown.vuln_surface_score
            rec.elastic_score = breakdown.elastic_score
            rec.tags = breakdown.tags
            rec.meta = breakdown.details

        self.db.upsert_bot(rec)
        self.db.add_sighting(
            {
                "bot_address": bot_addr,
                "tx_hash": ptx.hash,
                "block_number": block_number,
                "from_addr": ptx.from_addr,
                "to_addr": ptx.to_addr,
                "value_wei": ptx.value,
                "gas_price_wei": ptx.gas_price,
                "max_fee_wei": ptx.max_fee,
                "max_priority_wei": priority,
                "effective_gas_score": gas_score,
                "coinbase_bribe_wei": bribe,
                "selector": ptx.selector,
                "input_len": max(0, (len(ptx.input) - 2) // 2),
                "seen_at": time.time(),
                "raw_json": {
                    "swap": SWAP_SELECTORS.get(ptx.selector, ""),
                    "gas_score": gas_score,
                },
            }
        )

        candidate = {
            "address": bot_addr,
            "tx_hash": ptx.hash,
            "selector": ptx.selector,
            "elastic_score": rec.elastic_score,
            "gas_score": gas_score,
            "priority_gwei": priority / 1e9,
            "balance_eth": balance_eth,
            "is_contract": is_contract,
            "signature": sig,
            "tags": rec.tags,
            "block_number": block_number,
        }
        if self.on_candidate:
            result = self.on_candidate(candidate)
            if asyncio.iscoroutine(result):
                await result

        if rec.elastic_score >= self.settings.score_threshold:
            logger.info(
                "PRIORITY bot=%s score=%.1f tx=%s tags=%s",
                bot_addr,
                rec.elastic_score,
                ptx.hash[:12],
                ",".join(rec.tags),
            )
        return True

    def _mark_seen(self, h: str) -> None:
        self._seen[h] = None
        if len(self._seen) > self._seen_max:
            # FIFO evict the oldest half (dict preserves insertion order) so we
            # never re-process a just-seen hash while keeping stale ones around.
            drop = len(self._seen) - self._seen_max // 2
            for k in list(self._seen)[:drop]:
                del self._seen[k]

    def _tx_to_pending(self, tx: Any) -> PendingTx:
        if isinstance(tx, dict):
            return self._raw_to_pending(tx)
        # AttributeDict / tx object
        d = dict(tx) if not hasattr(tx, "hash") else {
            "hash": tx.hash.hex() if hasattr(tx.hash, "hex") else tx["hash"],
            "from": tx["from"],
            "to": tx.get("to"),
            "value": tx.get("value", 0),
            "input": tx.get("input") or tx.get("data") or "0x",
            "gas": tx.get("gas", 0),
            "gasPrice": tx.get("gasPrice", 0),
            "maxFeePerGas": tx.get("maxFeePerGas", 0),
            "maxPriorityFeePerGas": tx.get("maxPriorityFeePerGas", 0),
            "nonce": tx.get("nonce", 0),
            "type": tx.get("type", 0),
        }
        return self._raw_to_pending(d)

    def _raw_to_pending(self, tx: dict) -> PendingTx:
        h = tx.get("hash") or tx.get("transactionHash") or ""
        if isinstance(h, bytes):
            h = "0x" + h.hex()
        inp = tx.get("input") or tx.get("data") or "0x"
        if isinstance(inp, bytes):
            inp = "0x" + inp.hex()

        def _int(v: Any) -> int:
            if v is None:
                return 0
            if isinstance(v, str):
                return int(v, 16) if v.startswith("0x") else int(v)
            return int(v)

        to = tx.get("to")
        if isinstance(to, bytes):
            to = "0x" + to.hex()
        frm = tx.get("from")
        if isinstance(frm, bytes):
            frm = "0x" + frm.hex()

        return PendingTx(
            hash=h if isinstance(h, str) else str(h),
            from_addr=(frm or "").lower(),
            to_addr=to.lower() if isinstance(to, str) else None,
            value=_int(tx.get("value")),
            input=inp,
            gas=_int(tx.get("gas")),
            gas_price=_int(tx.get("gasPrice")),
            max_fee=_int(tx.get("maxFeePerGas")),
            max_priority=_int(tx.get("maxPriorityFeePerGas")),
            nonce=_int(tx.get("nonce")),
            type=_int(tx.get("type") or 0),
            raw=tx,
        )


def _heuristic_coinbase_bribe(data: str) -> int:
    """
    Best-effort detection of coinbase bribe patterns in calldata.
    Real bribes are often eth transfers inside the bid contract; full decode
    requires known builder ABIs. Here we flag suspicious value-sized words.
    """
    if not data or len(data) < 10 + 64:
        return 0
    payload = data[10:]
    # Low-confidence: flag words that look like mid-size wei bribes (0.01–5 ETH).
    # Floor raised to 0.01 ETH to cut false positives from routine swap amounts;
    # real builder bribes are internal coinbase transfers we cannot decode here,
    # so the caller corroborates this against priority fee before tagging.
    bribes = 0
    for i in range(0, min(len(payload), 64 * 32), 64):
        word = payload[i : i + 64]
        try:
            val = int(word, 16)
        except ValueError:
            continue
        if 10**16 <= val <= 5 * 10**18:  # 0.01 .. 5 ETH
            bribes = max(bribes, val)
    return bribes


async def run_radar_once(duration_sec: float = 30.0) -> dict[str, int]:
    settings = get_settings()
    db = BotDB(settings.db_path)

    async def _print(c: dict[str, Any]) -> None:
        if c.get("elastic_score", 0) >= settings.score_threshold * 0.6:
            logger.info("candidate %s", json.dumps(c, default=str))

    radar = MempoolRadar(settings=settings, db=db, on_candidate=_print)
    return await radar.run(duration_sec=duration_sec)
