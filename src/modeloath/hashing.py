"""Streaming SHA-256, per-chunk hashes and keyed (HMAC) hashes.

Files are read in fixed-size blocks so multi-gigabyte model weights never
have to fit in memory. One pass yields both the whole-file digest and, when
asked, a digest per chunk, which lets verification say *where* a large file
changed.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from .errors import KeyLoadError

CHUNK_SIZE = 1024 * 1024  # read size for plain hashing (1 MiB)
HMAC_KEY_BYTES = 32


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk_size: int = CHUNK_SIZE) -> str:
    if chunk_size <= 0:
        raise ValueError("chunk_size must be positive")
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while chunk := fh.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


@dataclass(frozen=True)
class FileDigest:
    digest: str  # SHA-256, or HMAC-SHA256 when a key was given
    chunks: list[str] | None  # SHA-256 of each chunk, when chunking was asked


def digest_file(path: str | Path, chunk_size: int = 0, hmac_key: bytes | None = None) -> FileDigest:
    """Whole-file digest plus optional per-chunk SHA-256, in a single read.

    Chunk hashes are plain SHA-256 and therefore never computed for keyed
    (sensitive) files: they would leak what the HMAC protects.
    """
    if chunk_size < 0:
        raise ValueError("chunk_size must be >= 0")
    if hmac_key is not None and chunk_size:
        raise ValueError("chunk hashes are not allowed for HMAC-protected files")
    whole = hmac.new(hmac_key, digestmod=hashlib.sha256) if hmac_key is not None else hashlib.sha256()
    chunks: list[str] | None = [] if chunk_size else None
    block = chunk_size or CHUNK_SIZE
    with open(path, "rb") as fh:
        while data := fh.read(block):
            whole.update(data)
            if chunks is not None:
                chunks.append(hashlib.sha256(data).hexdigest())
    return FileDigest(whole.hexdigest(), chunks)


def digest_regions(path: str | Path, regions: Sequence[tuple[str, int, int]]) -> tuple[str, dict[str, str]]:
    """Whole-file SHA-256 plus one SHA-256 per named byte region, in a single read.

    regions are (name, start, end) with end exclusive, e.g. the tensors of a
    safetensors file. Bytes outside every region still count in the whole
    digest, so nothing can hide between regions.
    """
    ordered = sorted(regions, key=lambda r: (r[1], r[2]))
    hashers = {name: hashlib.sha256() for name, _, _ in ordered}
    if len(hashers) != len(ordered):
        raise ValueError("region names must be unique")
    whole = hashlib.sha256()
    first = 0  # first region that may still receive bytes
    offset = 0
    with open(path, "rb") as fh:
        while data := fh.read(CHUNK_SIZE):
            end = offset + len(data)
            whole.update(data)
            i = first
            while i < len(ordered) and ordered[i][1] < end:
                name, start, stop = ordered[i]
                lo, hi = max(start, offset), min(stop, end)
                if lo < hi:
                    hashers[name].update(data[lo - offset : hi - offset])
                i += 1
            while first < len(ordered) and ordered[first][2] <= end:
                first += 1
            offset = end
    return whole.hexdigest(), {name: h.hexdigest() for name, h in hashers.items()}


# --------------------------------------------------------------------------
# HMAC keys for sensitive files
# --------------------------------------------------------------------------


def generate_hmac_key() -> bytes:
    return secrets.token_bytes(HMAC_KEY_BYTES)


def hmac_key_id(key: bytes) -> str:
    """Public fingerprint of a secret HMAC key: tells keys apart without revealing them."""
    # Frozen domain tag from before the project was renamed (modelseal -> modeloath):
    # changing it would make every existing hmac_key_id look like a different key.
    return hmac.new(key, b"modelseal/hmac-key-id", hashlib.sha256).hexdigest()[:16]


def save_hmac_key(key: bytes, path: str | Path) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(key.hex() + "\n")


def load_hmac_key(path: str | Path) -> bytes:
    try:
        key = bytes.fromhex(Path(path).read_text(encoding="ascii").strip())
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        raise KeyLoadError(f"cannot load HMAC key {path}: {exc}") from exc
    if len(key) < 16:
        raise KeyLoadError(f"HMAC key {path} is too short (need at least 16 bytes)")
    return key
