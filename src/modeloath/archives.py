"""Reading archives inside archives without extracting them, within fixed limits.

content.py decides what is suspicious; this module only hands it bytes. An
archive inside another one is read in memory or by going over its compressed
stream again, never written to disk. Each file being checked gets one Budget
for everything nested in it, so an archive built to expand without end stops
the reading instead of the machine. Whoever hits a limit must report the file
as not checked.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import tarfile
from collections import deque
from collections.abc import Callable
from typing import Any, BinaryIO

MAX_DEPTH = 5  # archives inside the file being checked: zip > zip > docx > xlsx is four levels
MAX_ENTRIES = 200_000  # in the file and everything nested in it
MIN_BYTES = 4 * 1024 * 1024 * 1024  # decompressed bytes always allowed ...
MAX_RATIO = 100  # ... and beyond that, this many times the size of the file
REMOTE_BYTES = 64 * 1024 * 1024  # for a file on the Hub that is read in parts
IN_MEMORY = 32 * 1024 * 1024  # a nested archive up to this size is held whole
MAX_READ = 256 * 1024 * 1024  # one read: a header claiming more is hostile
CHUNK = 1024 * 1024


class LimitReached(Exception):
    """The archive needs more reading than the limits allow; the rest is not checked."""


class Budget:
    """How many entries and decompressed bytes may still be read for one checked file."""

    def __init__(self, size: int, local: bool = True) -> None:
        self.entries = MAX_ENTRIES
        self.bytes = max(MIN_BYTES, MAX_RATIO * size) if local else REMOTE_BYTES

    def spend(self, count: int) -> None:
        self.bytes -= count
        if self.bytes < 0:
            raise LimitReached

    @property
    def exhausted(self) -> bool:
        return self.bytes < 0


class Rewindable:
    """A forward-only stream made seekable: going back past what is kept starts it again.

    zipfile reads the end of an archive first and then its entries. The last
    few chunks are kept, so that costs two passes over the stream, not one per
    seek. Every byte read, repeated ones included, comes out of the budget.
    """

    def __init__(self, reopen: Callable[[], Any], size: int | None, budget: Budget) -> None:
        self._reopen, self._size, self._budget = reopen, size, budget
        self._stream = reopen()
        self._pos = self._read_to = 0
        self._kept: deque[tuple[int, bytes]] = deque(maxlen=3)

    def _chunk(self) -> tuple[int, bytes]:
        """The chunk holding the current position; empty at the end of the stream."""
        for start, data in self._kept:
            if start <= self._pos < start + len(data):
                return start, data
        if self._pos < self._read_to:
            self._stream = self._reopen()
            self._read_to = 0
            self._kept.clear()
        while True:
            data = self._stream.read(CHUNK)
            if not data:
                return self._pos, b""
            self._budget.spend(len(data))
            start = self._read_to
            self._kept.append((start, data))
            self._read_to += len(data)
            if self._pos < self._read_to:
                return start, data

    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = MAX_READ + 1 if self._size is None else max(0, self._size - self._pos)
        parts: list[bytes] = []
        total = 0
        while n > 0:
            start, data = self._chunk()
            piece = data[self._pos - start : self._pos - start + n]
            if not piece:
                break
            parts.append(piece)
            self._pos += len(piece)
            n -= len(piece)
            total += len(piece)
            if total > MAX_READ:
                raise LimitReached
        return b"".join(parts)

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 2 and self._size is None:
            raise io.UnsupportedOperation("the size of this stream is not known")
        position = offset + {0: 0, 1: self._pos, 2: self._size or 0}[whence]
        if position < 0:
            raise OSError("negative seek position")
        self._pos = position
        return position

    def tell(self) -> int:
        return self._pos

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def close(self) -> None:
        self._kept.clear()


# What tarfile itself opens: gzip, bzip2, xz and the older .lzma.
_COMPRESSIONS: tuple[tuple[bytes, Callable[..., Any]], ...] = (
    (b"\x1f\x8b", gzip.open),
    (b"BZh", bz2.open),
    (b"\xfd7zXZ\x00", lzma.open),
    (b"\x5d\x00\x00", lzma.open),
)


def decompressor(head: bytes) -> Callable[..., Any] | None:
    return next((opener for magic, opener in _COMPRESSIONS if head.startswith(magic)), None)


def decompressed(source: BinaryIO, opener: Callable[..., Any], budget: Budget) -> Rewindable:
    """source, a seekable file, as the seekable stream of what it decompresses to."""

    def reopen():
        source.seek(0)
        return opener(source, "rb")

    return Rewindable(reopen, None, budget)


def is_tar_header(block: bytes) -> bool:
    """True when block starts with a tar header. Old tars have no magic number, only a checksum."""
    if block[257:262] == b"ustar":
        return True
    if len(block) < 512 or not block[0]:
        return False
    try:
        tarfile.TarInfo.frombuf(block[:512], "utf-8", "surrogateescape")
    except (tarfile.HeaderError, ValueError):
        return False
    return True
