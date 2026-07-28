"""SQLite persistence for bot signatures, scores, and findings."""

from __future__ import annotations

import json
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterator, Optional


SCHEMA = """
CREATE TABLE IF NOT EXISTS bots (
    address TEXT PRIMARY KEY,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    bytecode_hash TEXT,
    bytecode_len INTEGER DEFAULT 0,
    is_contract INTEGER DEFAULT 0,
    capital_eth REAL DEFAULT 0,
    tx_count_24h INTEGER DEFAULT 0,
    capital_score REAL DEFAULT 0,
    sophistication_score REAL DEFAULT 0,
    vuln_surface_score REAL DEFAULT 0,
    elastic_score REAL DEFAULT 0,
    signature TEXT,
    tags TEXT DEFAULT '[]',
    meta TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS sightings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bot_address TEXT NOT NULL,
    tx_hash TEXT,
    block_number INTEGER,
    from_addr TEXT,
    to_addr TEXT,
    value_wei TEXT,
    gas_price_wei TEXT,
    max_fee_wei TEXT,
    max_priority_wei TEXT,
    effective_gas_score REAL DEFAULT 0,
    coinbase_bribe_wei TEXT DEFAULT '0',
    selector TEXT,
    input_len INTEGER DEFAULT 0,
    seen_at REAL NOT NULL,
    raw_json TEXT DEFAULT '{}',
    FOREIGN KEY (bot_address) REFERENCES bots(address)
);

CREATE TABLE IF NOT EXISTS approvals (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner TEXT NOT NULL,
    token TEXT NOT NULL,
    spender TEXT NOT NULL,
    allowance TEXT NOT NULL,
    checked_at REAL NOT NULL,
    block_number INTEGER,
    UNIQUE(owner, token, spender)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    bot_address TEXT NOT NULL,
    vector TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT,
    evidence TEXT DEFAULT '{}',
    status TEXT DEFAULT 'needs-verification',
    created_at REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sightings_bot ON sightings(bot_address);
CREATE INDEX IF NOT EXISTS idx_bots_score ON bots(elastic_score DESC);
CREATE INDEX IF NOT EXISTS idx_findings_bot ON findings(bot_address);
"""


@dataclass
class BotRecord:
    address: str
    first_seen: float
    last_seen: float
    bytecode_hash: str = ""
    bytecode_len: int = 0
    is_contract: bool = False
    capital_eth: float = 0.0
    tx_count_24h: int = 0
    capital_score: float = 0.0
    sophistication_score: float = 0.0
    vuln_surface_score: float = 0.0
    elastic_score: float = 0.0
    signature: str = ""
    tags: list[str] = field(default_factory=list)
    meta: dict[str, Any] = field(default_factory=dict)


class BotDB:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init()

    def _init(self) -> None:
        with self._conn() as conn:
            conn.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def upsert_bot(self, bot: BotRecord) -> None:
        now = time.time()
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT address, first_seen FROM bots WHERE address = ?",
                (bot.address.lower(),),
            ).fetchone()
            first = existing["first_seen"] if existing else (bot.first_seen or now)
            conn.execute(
                """
                INSERT INTO bots (
                    address, first_seen, last_seen, bytecode_hash, bytecode_len,
                    is_contract, capital_eth, tx_count_24h, capital_score,
                    sophistication_score, vuln_surface_score, elastic_score,
                    signature, tags, meta
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(address) DO UPDATE SET
                    last_seen=excluded.last_seen,
                    bytecode_hash=COALESCE(NULLIF(excluded.bytecode_hash,''), bots.bytecode_hash),
                    bytecode_len=CASE WHEN excluded.bytecode_len>0 THEN excluded.bytecode_len ELSE bots.bytecode_len END,
                    is_contract=MAX(bots.is_contract, excluded.is_contract),
                    capital_eth=excluded.capital_eth,
                    tx_count_24h=excluded.tx_count_24h,
                    capital_score=excluded.capital_score,
                    sophistication_score=excluded.sophistication_score,
                    vuln_surface_score=excluded.vuln_surface_score,
                    elastic_score=excluded.elastic_score,
                    signature=COALESCE(NULLIF(excluded.signature,''), bots.signature),
                    tags=excluded.tags,
                    meta=excluded.meta
                """,
                (
                    bot.address.lower(),
                    first,
                    bot.last_seen or now,
                    bot.bytecode_hash,
                    bot.bytecode_len,
                    1 if bot.is_contract else 0,
                    bot.capital_eth,
                    bot.tx_count_24h,
                    bot.capital_score,
                    bot.sophistication_score,
                    bot.vuln_surface_score,
                    bot.elastic_score,
                    bot.signature,
                    json.dumps(bot.tags),
                    json.dumps(bot.meta),
                ),
            )

    def add_sighting(self, row: dict[str, Any]) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO sightings (
                    bot_address, tx_hash, block_number, from_addr, to_addr,
                    value_wei, gas_price_wei, max_fee_wei, max_priority_wei,
                    effective_gas_score, coinbase_bribe_wei, selector,
                    input_len, seen_at, raw_json
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    row.get("bot_address", "").lower(),
                    row.get("tx_hash"),
                    row.get("block_number"),
                    row.get("from_addr"),
                    row.get("to_addr"),
                    str(row.get("value_wei", "0")),
                    str(row.get("gas_price_wei", "0")),
                    str(row.get("max_fee_wei", "0")),
                    str(row.get("max_priority_wei", "0")),
                    float(row.get("effective_gas_score", 0)),
                    str(row.get("coinbase_bribe_wei", "0")),
                    row.get("selector"),
                    int(row.get("input_len", 0)),
                    float(row.get("seen_at", time.time())),
                    json.dumps(row.get("raw_json", {})),
                ),
            )

    def upsert_approval(
        self,
        owner: str,
        token: str,
        spender: str,
        allowance: str,
        block_number: int | None = None,
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO approvals (owner, token, spender, allowance, checked_at, block_number)
                VALUES (?,?,?,?,?,?)
                ON CONFLICT(owner, token, spender) DO UPDATE SET
                    allowance=excluded.allowance,
                    checked_at=excluded.checked_at,
                    block_number=excluded.block_number
                """,
                (
                    owner.lower(),
                    token.lower(),
                    spender.lower(),
                    str(allowance),
                    time.time(),
                    block_number,
                ),
            )

    def add_finding(
        self,
        bot_address: str,
        vector: str,
        severity: str,
        title: str,
        description: str = "",
        evidence: dict | None = None,
        status: str = "needs-verification",
    ) -> int:
        with self._conn() as conn:
            cur = conn.execute(
                """
                INSERT INTO findings
                (bot_address, vector, severity, title, description, evidence, status, created_at)
                VALUES (?,?,?,?,?,?,?,?)
                """,
                (
                    bot_address.lower(),
                    vector,
                    severity,
                    title,
                    description,
                    json.dumps(evidence or {}),
                    status,
                    time.time(),
                ),
            )
            return int(cur.lastrowid)

    def get_bot(self, address: str) -> Optional[dict]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM bots WHERE address = ?", (address.lower(),)
            ).fetchone()
            return dict(row) if row else None

    def get_bots_by_signature(self, signature: str) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM bots WHERE signature = ? ORDER BY last_seen DESC",
                (signature,),
            ).fetchall()
            return [dict(r) for r in rows]

    def top_bots(self, limit: int = 50, min_score: float = 0) -> list[dict]:
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT * FROM bots
                WHERE elastic_score >= ?
                ORDER BY elastic_score DESC, last_seen DESC
                LIMIT ?
                """,
                (min_score, limit),
            ).fetchall()
            return [dict(r) for r in rows]

    def open_approvals(self, owner: str | None = None) -> list[dict]:
        q = "SELECT * FROM approvals WHERE CAST(allowance AS REAL) > 0 OR length(allowance) > 10"
        args: tuple = ()
        if owner:
            q += " AND owner = ?"
            args = (owner.lower(),)
        with self._conn() as conn:
            rows = conn.execute(q, args).fetchall()
            return [dict(r) for r in rows]

    def findings(self, bot: str | None = None) -> list[dict]:
        with self._conn() as conn:
            if bot:
                rows = conn.execute(
                    "SELECT * FROM findings WHERE bot_address = ? ORDER BY created_at DESC",
                    (bot.lower(),),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM findings ORDER BY created_at DESC"
                ).fetchall()
            return [dict(r) for r in rows]

    def stats(self) -> dict[str, int]:
        with self._conn() as conn:
            bots = conn.execute("SELECT COUNT(*) c FROM bots").fetchone()["c"]
            sightings = conn.execute("SELECT COUNT(*) c FROM sightings").fetchone()["c"]
            findings = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
            approvals = conn.execute(
                "SELECT COUNT(*) c FROM approvals WHERE allowance != '0'"
            ).fetchone()["c"]
            return {
                "bots": bots,
                "sightings": sightings,
                "findings": findings,
                "open_approvals": approvals,
            }
