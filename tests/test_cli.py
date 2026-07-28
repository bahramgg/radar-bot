"""Tests for CLI helpers that don't need the network."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import pytest

from src.cli import _parse_bytecode_arg


def test_empty_bytecode_fills_zero_bytes():
    assert _parse_bytecode_arg("", 8) == b"\x00" * 8


def test_0x_prefix_is_stripped():
    assert _parse_bytecode_arg("0x6080", 0) == bytes.fromhex("6080")


def test_odd_length_hex_is_padded_not_crashing():
    # regression: bytes.fromhex used to raise ValueError on odd-length input
    assert _parse_bytecode_arg("0xabc", 0) == bytes.fromhex("0abc")


def test_invalid_hex_raises_systemexit():
    with pytest.raises(SystemExit):
        _parse_bytecode_arg("0xZZ", 0)
