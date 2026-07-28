"""Unit tests for the SQLite persistence layer (db.py) — no network."""

from __future__ import annotations

import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest

from src.db import BotDB, BotRecord


@pytest.fixture()
def db(tmp_path: Path) -> BotDB:
    return BotDB(tmp_path / "test.db")


def _rec(addr: str, **kw) -> BotRecord:
    now = time.time()
    base = dict(address=addr, first_seen=now, last_seen=now)
    base.update(kw)
    return BotRecord(**base)


def test_upsert_is_idempotent_on_address(db: BotDB):
    db.upsert_bot(_rec("0xAbC", elastic_score=50.0))
    db.upsert_bot(_rec("0xabc", elastic_score=70.0))  # same addr, different case
    assert db.stats()["bots"] == 1
    bot = db.get_bot("0xABC")
    assert bot is not None
    assert bot["elastic_score"] == 70.0  # last write wins on score


def test_upsert_preserves_first_seen(db: BotDB):
    db.upsert_bot(_rec("0xa", first_seen=1000.0, last_seen=1000.0))
    db.upsert_bot(_rec("0xa", first_seen=9999.0, last_seen=2000.0))
    bot = db.get_bot("0xa")
    assert bot["first_seen"] == 1000.0  # earliest retained
    assert bot["last_seen"] == 2000.0


def test_top_bots_orders_and_filters_by_score(db: BotDB):
    db.upsert_bot(_rec("0x1", elastic_score=10.0))
    db.upsert_bot(_rec("0x2", elastic_score=90.0))
    db.upsert_bot(_rec("0x3", elastic_score=50.0))
    top = db.top_bots(limit=10, min_score=0)
    assert [b["address"] for b in top] == ["0x2", "0x3", "0x1"]
    above = db.top_bots(limit=10, min_score=60)
    assert [b["address"] for b in above] == ["0x2"]


def test_sighting_and_stats(db: BotDB):
    db.upsert_bot(_rec("0xbot"))
    db.add_sighting({"bot_address": "0xBOT", "tx_hash": "0xdead", "selector": "0x022c0d9f"})
    s = db.stats()
    assert s["bots"] == 1
    assert s["sightings"] == 1


def test_approval_upsert_conflict_updates(db: BotDB):
    db.upsert_approval("0xowner", "0xtoken", "0xspender", "100")
    db.upsert_approval("0xowner", "0xtoken", "0xspender", "500")
    rows = db.open_approvals("0xowner")
    assert len(rows) == 1
    assert rows[0]["allowance"] == "500"


def test_open_approvals_excludes_zero(db: BotDB):
    db.upsert_approval("0xo", "0xt", "0xs1", "0")
    db.upsert_approval("0xo", "0xt", "0xs2", "42")
    rows = db.open_approvals("0xo")
    spenders = {r["spender"] for r in rows}
    assert "0xs2" in spenders
    assert "0xs1" not in spenders


def test_findings_roundtrip(db: BotDB):
    fid = db.add_finding(
        bot_address="0xBot",
        vector="phantom-approval",
        severity="high",
        title="Residual allowance",
        evidence={"k": "v"},
    )
    assert isinstance(fid, int)
    found = db.findings("0xbot")
    assert len(found) == 1
    assert found[0]["title"] == "Residual allowance"
    assert db.stats()["findings"] == 1
