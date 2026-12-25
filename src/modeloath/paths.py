"""Asking the system what a path is, without mistaking a refusal for "nothing there".

Path.exists, is_file and is_dir raise when the system refuses to tell up to
Python 3.13 and answer False from 3.14 on. These raise on every version, so
that a seal or a file out of reach never passes for a missing one.
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import Path

# Missing, below a file, a link to itself, not a possible name. Anything else (a permission, a disk error) is a refusal.
_NOT_THERE = (errno.ENOENT, errno.ENOTDIR, errno.ELOOP, errno.EINVAL, errno.EBADF)


def _mode(path: str | Path) -> int:
    """st_mode of what path leads to, or 0 when nothing is there."""
    try:
        return os.stat(path).st_mode
    except ValueError:  # not a possible name
        return 0
    except OSError as exc:
        if exc.errno in _NOT_THERE:
            return 0
        raise


def exists(path: str | Path) -> bool:
    return _mode(path) != 0


def is_file(path: str | Path) -> bool:
    return stat.S_ISREG(_mode(path))


def is_dir(path: str | Path) -> bool:
    return stat.S_ISDIR(_mode(path))
