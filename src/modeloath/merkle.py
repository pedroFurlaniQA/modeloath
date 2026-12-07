"""Merkle tree over (path, file hash) leaves.

Follows the RFC 6962 (Certificate Transparency) construction: leaves and
internal nodes get different one-byte prefixes, so a leaf can never be
passed off as an internal node (second-preimage protection).
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"


def leaf_hash(path: str, sha256_hex: str) -> bytes:
    # NUL cannot appear in a file path, so the encoding is unambiguous.
    return hashlib.sha256(LEAF_PREFIX + path.encode("utf-8") + b"\x00" + bytes.fromhex(sha256_hex)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def _root(leaves: Sequence[bytes]) -> bytes:
    n = len(leaves)
    if n == 1:
        return leaves[0]
    # Split at the largest power of two strictly smaller than n.
    k = 1 << ((n - 1).bit_length() - 1)
    return _node(_root(leaves[:k]), _root(leaves[k:]))


def merkle_root(leaves: Sequence[bytes]) -> str:
    if not leaves:
        return hashlib.sha256(b"").hexdigest()
    return _root(leaves).hex()
