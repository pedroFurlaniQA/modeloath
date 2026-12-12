"""The fast scans must find exactly what the plain ones find.

Each fast path is compared with the plain version it replaces, on inputs built
to sit right at the edges of every pattern, so a speed-up can never become a
missed secret or a missed import.
"""

from __future__ import annotations

import os

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from modeloath.content import _CARD, _CARD_START, _CPF, _CPF_START, _SECRET_STARTS, SECRET_PATTERNS, _matches, check_secrets

# Pieces of real matches and of near misses, so random joins hit the edges.
_PIECES = [
    b"AKIA", b"ASIA", b"AKIASIA", b"gh", b"ghp_", b"gho_", b"ghx_", b"github_pat_", b"sk-", b"sk-proj-", b"sk-ant-api03-",
    b"AIza", b"hf_", b"xox", b"xoxb-", b"xoxz-", b"k_live_", b"rk_live_", b"sk_live_", b"-----BEGIN ", b"-----BEGIN RSA ",
    b"PRIVATE KEY-----", b"PRIVATE KEY BLOCK-----", b"ABCDEFGHIJKLMNOP", b"abcdefghijklmnopqrstuvwxyz0123456789",
    b"0123", b"4567", b"123.456.789-09", b"529.982.247-25", b"4111111111111111", b"4111 1111 1111 1111", b"3782-822463-10005",
    b"0.", b".5", b"e5", b"-", b"_", b".", b" ", b"\n", b"A", b"Z", b"9", b"x", b"\x00", b"\xff",
]  # fmt: skip
_TEXT = st.lists(st.sampled_from(_PIECES), max_size=40).map(b"".join)

_ALL = [(kind, pattern, *_SECRET_STARTS[kind]) for kind, pattern in SECRET_PATTERNS.items()] + [
    ("CPF", _CPF, _CPF_START, 0),
    ("card", _CARD, _CARD_START, 0),
]


def _spans(found) -> list[tuple[tuple[int, int], bytes]]:
    return [(m.span(), m.group(0)) for m in found]


def _same(block: bytes) -> None:
    for kind, pattern, start, shift in _ALL:
        assert _spans(_matches(pattern, start, block, shift)) == _spans(pattern.finditer(block)), (kind, block)


def test_every_secret_pattern_has_a_fast_start():
    assert set(_SECRET_STARTS) == set(SECRET_PATTERNS)


def test_findall_gives_the_whole_match():
    # The plain scan used findall, which returns groups when a pattern has any.
    assert all(pattern.groups == 0 for pattern in SECRET_PATTERNS.values())


@settings(max_examples=3000, deadline=None)
@given(_TEXT)
def test_fast_matches_equal_finditer_on_edge_text(block):
    _same(block)


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=4096))
def test_fast_matches_equal_finditer_on_random_bytes(block):
    _same(block)


@pytest.mark.parametrize(
    "block",
    [
        b"",
        b"AKIASIAABCDEFGHIJKLMNOP",  # the second key starts inside the first's prefix
        b"xAKIAABCDEFGHIJKLMNOP AKIAABCDEFGHIJKLMNOP",  # lookbehind fails, then succeeds
        b"rk_live_" + b"a" * 24 + b" sk_live_" + b"b" * 24,
        b"k_live_" + b"a" * 24,  # no r/s before: no match, and no read before the block
        b"-----BEGIN PRIVATE KEY-----BEGIN RSA PRIVATE KEY-----",
        b"4111111111111111 4111-1111-1111-1111 4111 1111-1111 1111 123.456.789-09.",
        os.urandom(1 << 16),
    ],
)
def test_fast_matches_equal_finditer_on_known_edges(block):
    _same(block)


def test_check_secrets_still_reports_every_kind(tmp_path):
    keys = [
        b"-----BEGIN OPENSSH PRIVATE KEY-----",
        b"AKIA" + b"A" * 16,
        b"ghp_" + b"a" * 36,
        b"sk-proj-" + b"a" * 40,
        b"AIza" + b"a" * 35,
        b"hf_" + b"a" * 34,
        b"xoxb-" + b"1" * 12,
        b"sk_live_" + b"a" * 24,
    ]
    path = tmp_path / "notes.txt"
    path.write_bytes(b"\n".join(keys) + b"\n529.982.247-25\n4111 1111 1111 1111\n")
    messages = " ".join(f.message for f in check_secrets(path))
    for kind in SECRET_PATTERNS:
        assert kind in messages
    assert "1 CPF" in messages and "1 payment card" in messages


def test_a_key_split_across_two_reads_is_still_found(tmp_path):
    from modeloath.content import READ_BLOCK

    path = tmp_path / "big.txt"
    key = b"ghp_" + b"a" * 36
    path.write_bytes(b"x" * (READ_BLOCK - 10) + b" " + key + b" ")
    assert any("GitHub token" in f.message for f in check_secrets(path))


def test_the_fast_scan_is_faster(tmp_path):
    # Not a benchmark: a guard against losing the fast path to a later edit.
    import time

    block = os.urandom(4 << 20)
    began = time.perf_counter()
    for kind, pattern, start, shift in _ALL[:-2]:
        list(_matches(pattern, start, block, shift))
    fast = time.perf_counter() - began
    began = time.perf_counter()
    for _kind, pattern, _start, _shift in _ALL[:-2]:
        list(pattern.finditer(block))
    plain = time.perf_counter() - began
    assert fast < plain / 2, (fast, plain)
