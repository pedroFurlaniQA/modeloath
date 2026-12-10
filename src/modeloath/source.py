"""Where a checked file's bytes come from.

Most checks take a local path. The few that matter for large model files
(safetensors headers, pickles inside PyTorch zips, GGUF metadata) also take a
remote file that is read in small ranges, so a 10 GB checkpoint on the
Hugging Face Hub can be checked without downloading its weights.
"""

from __future__ import annotations

from pathlib import Path
from typing import BinaryIO


def open_binary(source) -> BinaryIO:
    """A seekable binary file object for a path or a remote file."""
    opener = getattr(source, "open_binary", None)
    return opener() if opener else open(source, "rb")


def size_of(source) -> int:
    size = getattr(source, "remote_size", None)
    return size if size is not None else Path(source).stat().st_size
