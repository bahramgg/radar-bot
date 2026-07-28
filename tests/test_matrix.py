"""Unit tests for the attack-matrix generator (matrix.py)."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.killchain.matrix import (
    chunked,
    generate_matrix,
    matrix_stats,
)


def test_matrix_is_deterministic():
    a = generate_matrix(fuzz_multiplier=6, max_vectors=500)
    b = generate_matrix(fuzz_multiplier=6, max_vectors=500)
    assert [v.vid for v in a] == [v.vid for v in b]


def test_max_vectors_caps_output():
    vecs = generate_matrix(fuzz_multiplier=8, max_vectors=250)
    assert len(vecs) == 250


def test_vids_are_unique():
    vecs = generate_matrix(fuzz_multiplier=6, max_vectors=1000)
    vids = [v.vid for v in vecs]
    assert len(vids) == len(set(vids))


def test_families_present_and_scoped():
    vecs = generate_matrix(fuzz_multiplier=6, max_vectors=2000)
    fams = {v.family for v in vecs}
    # core in-scope bot-bug families should exist
    for expected in ("callback", "approval_pull", "access_control", "slippage"):
        assert expected in fams
    # out-of-scope sniper/honeypot families must NOT be generated
    for banned in ("honeypot", "tax", "blacklist"):
        assert banned not in fams


def test_combos_toggle():
    with_combos = generate_matrix(fuzz_multiplier=6, include_combos=True, max_vectors=5000)
    without = generate_matrix(fuzz_multiplier=6, include_combos=False, max_vectors=5000)
    assert any(v.family == "combo" for v in with_combos)
    assert not any(v.family == "combo" for v in without)


def test_matrix_stats_totals_match():
    vecs = generate_matrix(fuzz_multiplier=6, max_vectors=400)
    stats = matrix_stats(vecs)
    assert stats["total"] == 400
    fam_sum = sum(v for k, v in stats.items() if k.startswith("fam_"))
    assert fam_sum == 400


def test_chunked_partitions_exactly():
    vecs = generate_matrix(fuzz_multiplier=4, max_vectors=130)
    chunks = list(chunked(vecs, 64))
    assert len(chunks) == 3
    assert sum(len(c) for c in chunks) == 130
    assert [len(c) for c in chunks] == [64, 64, 2]


def test_weight_ordering_is_descending():
    vecs = generate_matrix(fuzz_multiplier=6, max_vectors=300)
    weights = [v.weight for v in vecs]
    assert weights == sorted(weights, reverse=True)
