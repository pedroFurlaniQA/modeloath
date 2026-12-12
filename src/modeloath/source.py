"""Where a checked file's bytes come from.

Most checks take a local path. The few that matter for large model files
(safetensors headers, pickles inside PyTorch zips, GGUF metadata) also take a
remote file that is read in small ranges, so a 10 GB checkpoint on the
Hugging Face Hub can be checked without downloading its weights.
"""

from __future__ import annotations

from pathlib import Path, PurePosixPath
from typing import BinaryIO


def open_binary(source) -> BinaryIO:
    """A seekable binary file object for a path or a remote file."""
    opener = getattr(source, "open_binary", None)
    return opener() if opener else open(source, "rb")


def is_local(source) -> bool:
    """True for a file on this machine; False for one read in ranges from elsewhere."""
    return not hasattr(source, "remote_size") or isinstance(source, NamedPath)


def size_of(source) -> int:
    size = getattr(source, "remote_size", None)
    return size if size is not None else Path(source).stat().st_size


class NamedPath:
    """A local file checked as if it had another name.

    torch.load("checkpoint") reads a zip checkpoint whatever the file is
    called, so the checks must treat it as a .pt file even without the suffix.
    """

    def __init__(self, path: str | Path, name: str) -> None:
        self.path, self.name = Path(path), name
        self.remote_size = self.path.stat().st_size

    @property
    def suffix(self) -> str:
        return PurePosixPath(self.name).suffix

    @property
    def suffixes(self) -> list[str]:
        return PurePosixPath(self.name).suffixes

    def open_binary(self) -> BinaryIO:
        return open(self.path, "rb")


class FileObjectSource(NamedPath):
    """An open, seekable file object (an open file, BytesIO), checked from where it stands now.

    Every read seeks first, so the checks never disturb the position the
    loader will start from; restore() puts it back afterwards.
    """

    def __init__(self, fh: BinaryIO, name: str) -> None:
        self.fh, self.name = fh, name
        self.start = fh.tell()
        self.remote_size = fh.seek(0, 2) - self.start
        fh.seek(self.start)

    def open_binary(self) -> _View:
        return _View(self)

    def restore(self) -> None:
        self.fh.seek(self.start)


class _View:
    def __init__(self, source: FileObjectSource) -> None:
        self._source, self._pos = source, 0

    def __enter__(self) -> _View:
        return self

    def __exit__(self, *exc: object) -> None:
        return None

    def close(self) -> None:
        return None

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = 0) -> int:
        base = {0: 0, 1: self._pos, 2: self._source.remote_size}[whence]
        if base + offset < 0:
            raise OSError("negative seek position")
        self._pos = base + offset
        return self._pos

    def read(self, n: int = -1) -> bytes:
        remaining = max(0, self._source.remote_size - self._pos)
        n = remaining if n is None or n < 0 else min(n, remaining)
        self._source.fh.seek(self._source.start + self._pos)
        data = self._source.fh.read(n)
        self._pos += len(data)
        return data

    def readline(self, size: int = -1) -> bytes:
        remaining = max(0, self._source.remote_size - self._pos)
        size = remaining if size is None or size < 0 else min(size, remaining)
        self._source.fh.seek(self._source.start + self._pos)
        data = self._source.fh.readline(size)
        self._pos += len(data)
        return data
