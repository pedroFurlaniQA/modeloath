"""Remember what checking a file found, by the file's SHA-256, so unchanged files are not checked again.

Checking reads a file closely; hashing only reads it once, from 6 to over 200
times faster. A result is reused only when all of these are the same:

- the file's bytes (SHA-256, taken before and after the check: a file that
  changed while being checked is not remembered),
- its name and the name it is shown under (some checks look at them),
- this exact modeloath code and Python version: any change to the checks,
  even an unreleased one, starts from an empty cache.

Each entry is signed (HMAC-SHA256) with a key kept apart from the cache, in
the user's config folder. A cache folder copied, restored or shared from
somewhere else cannot plant a clean result: an entry that does not verify is
ignored and the file is checked again. Entries are also bound to their file:
a clean entry copied over another file's entry does not verify.

Only complete checks are remembered: a result that says a file could not be
read or fully checked is never stored, unless it found DANGER anyway. Every failure here falls back to
checking the file, so the cache can make a check faster, never weaker.
Something running as the same user can forge entries, but it could also
replace modeloath itself; for a check that trusts nothing on this machine,
use --no-cache.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from pathlib import Path

from . import __version__
from .findings import DANGEROUS, INFO, WARNING, Finding
from .hashing import sha256_file

ENV_DIR = "MODELOATH_CACHE_DIR"
ENV_KEY = "MODELOATH_CACHE_KEY"
ENV_OFF = "MODELOATH_NO_CACHE"
LAYOUT = "v1"
KEEP_DAYS = 30  # results of other modeloath versions unused this long are deleted
_SEVERITIES = frozenset({DANGEROUS, WARNING, INFO})

_lock = threading.Lock()
_state: dict[str, object] = {"off": False, "fingerprint": None, "key": None, "pruned": False}
_hashes: dict[tuple[str, int, int], str] = {}
stats = {"hits": 0, "stored": 0}


def begin(off: bool = False) -> None:
    """Start one command: count from zero; off (--no-cache) checks every file."""
    _state["off"] = off
    stats.update(hits=0, stored=0)
    with _lock:
        _hashes.clear()  # a file can change between commands without changing its size or time


def enabled() -> bool:
    return not _state["off"] and os.environ.get(ENV_OFF, "") in ("", "0")


def home_dir(kind: str) -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA" if kind == "cache" else "APPDATA")
        if base:
            return Path(base) / "modeloath" / ("Cache" if kind == "cache" else "")
    elif sys.platform == "darwin":
        sub = "Caches" if kind == "cache" else "Application Support"
        return Path.home() / "Library" / sub / "modeloath"
    xdg = os.environ.get("XDG_CACHE_HOME" if kind == "cache" else "XDG_CONFIG_HOME")
    return Path(xdg or Path.home() / (".cache" if kind == "cache" else ".config")) / "modeloath"


def cache_dir() -> Path:
    return Path(os.environ.get(ENV_DIR) or home_dir("cache")) / LAYOUT


def key_path() -> Path:
    return Path(os.environ.get(ENV_KEY) or home_dir("config") / "cache.key")


def fingerprint() -> str:
    """This modeloath's code and Python version: results are only reused by the same checks."""
    if _state["fingerprint"] is None:
        digest = hashlib.sha256(f"{__version__}\0{sys.version_info[0]}.{sys.version_info[1]}\0".encode())
        package = Path(__file__).parent
        for source in sorted(package.rglob("*.py")):
            digest.update(source.relative_to(package).as_posix().encode() + b"\0")
            digest.update(source.read_bytes() + b"\0")
        _state["fingerprint"] = digest.hexdigest()
    return str(_state["fingerprint"])


def local_key(path: Path) -> bytes:
    """The 32-byte secret at path, made the first time (readable by this user only)."""
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(secrets.token_bytes(32))
        except FileExistsError:
            pass  # another process made it first
        data = path.read_bytes()
    if len(data) != 32:
        raise ValueError(f"key {path} has the wrong size")
    return data


def _key() -> bytes:
    path = key_path()
    held = _state["key"]
    if not (isinstance(held, tuple) and held[0] == path):
        _state["key"] = held = (path, local_key(path))
    return held[1]  # type: ignore[index]


def file_sha256(path: str | Path) -> str:
    """SHA-256 of a file, remembered for this process while its size and time stay the same."""
    st = os.stat(path)
    memo = (os.path.abspath(path), st.st_size, st.st_mtime_ns)
    with _lock:
        known = _hashes.get(memo)
    if known is None:
        known = sha256_file(path)
        with _lock:
            _hashes[memo] = known
    return known


def _entry_id(path: Path, name: str, sha256: str, kind: str = "scan") -> str:
    # kind keeps apart checks that look at the same file differently (a full scan, the load guard).
    parts = (fingerprint(), kind, path.name, name, sha256)
    return hashlib.sha256("\0".join(parts).encode("utf-8", "surrogateescape")).hexdigest()


def _entry_file(entry: str) -> Path:
    return cache_dir() / fingerprint()[:16] / entry[:2] / f"{entry}.json"


def _mac(entry: str, findings: list[list[str]]) -> str:
    body = json.dumps([entry, findings], ensure_ascii=True, separators=(",", ":"))
    return hmac.new(_key(), body.encode(), hashlib.sha256).hexdigest()


def _load(entry: str) -> list[Finding] | None:
    try:
        data = json.loads(_entry_file(entry).read_text(encoding="utf-8"))
        raw = data["findings"]
        if not (
            isinstance(raw, list)
            and all(isinstance(f, list) and len(f) == 2 and all(isinstance(x, str) for x in f) for f in raw)
            and all(f[0] in _SEVERITIES for f in raw)
            and isinstance(data.get("mac"), str)
            and hmac.compare_digest(data["mac"], _mac(entry, raw))
        ):
            return None
        return [Finding(sev, msg) for sev, msg in raw]
    except Exception:  # noqa: BLE001 - a missing, broken or unverifiable entry means: check the file
        return None


_INCOMPLETE = ("could not", "not checked", "unverified")


def _worth_keeping(findings: list[Finding]) -> bool:
    """A check that ended early may have hit a passing failure (memory, disk): check it again next time.

    Unless it already found DANGER: remembering that can only ever warn, never let a file through.
    What an entry holds does not say that part of the file was not checked, so such a result is never kept.
    """
    if any(f.unchecked for f in findings):
        return False
    if any(f.severity == DANGEROUS for f in findings):
        return True
    return not any(word in f.message for f in findings for word in _INCOMPLETE)


def _store(entry: str, findings: list[Finding]) -> None:
    try:
        raw = [[f.severity, f.message] for f in findings]
        target = _entry_file(entry)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=".tmp-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"findings": raw, "mac": _mac(entry, raw)}, fh)
        os.replace(tmp, target)
        with _lock:
            stats["stored"] += 1
        _prune_once()
    except Exception:  # noqa: BLE001, S110 - not remembering a result is always safe
        pass


def _prune_once() -> None:
    """Delete results of other modeloath versions that nothing used for KEEP_DAYS."""
    if _state["pruned"]:
        return
    _state["pruned"] = True
    mine = cache_dir() / fingerprint()[:16]
    os.utime(mine)
    cutoff = time.time() - KEEP_DAYS * 86400
    for other in cache_dir().iterdir():
        if other != mine and other.is_dir() and other.stat().st_mtime < cutoff:
            shutil.rmtree(other, ignore_errors=True)


def scan_file(path: str | Path, name: str | None = None) -> list[Finding]:
    """ai.scan_file, reusing an earlier result for the same bytes, name and checks."""
    from .ai import scan_file as check
    from .programs import ask_windows

    path = Path(path)
    name = name or path.name
    return ask_windows(path, cached(path, name, "scan", lambda: check(path, name)))


def cached(path: Path, name: str, kind: str, check: Callable[[], list[Finding]]) -> list[Finding]:
    """check(), or its earlier result for the same bytes of path, name, kind of check and modeloath code."""
    if not enabled() or os.path.islink(path) or not os.path.isfile(path):
        return check()
    try:
        before = file_sha256(path)
    except OSError:
        return check()
    return cached_digest(path.name, name, kind, check, before, lambda: sha256_file(path))


def cached_digest(
    where: str, name: str, kind: str, check: Callable[[], list[Finding]], before: str, after: Callable[[], str]
) -> list[Finding]:
    """check(), or its earlier result for bytes whose SHA-256 is before.

    after() hashes the bytes again once check() is done; the result is kept
    only if they did not change in the meantime.
    """
    if not enabled():
        return check()
    try:
        entry = _entry_id(Path(where), name, before, kind)
        _key()
    except Exception:  # noqa: BLE001 - no key: check without the cache
        return check()
    found = _load(entry)
    if found is not None:
        with _lock:
            stats["hits"] += 1
        return found
    found = check()
    try:
        unchanged = after() == before
    except OSError:
        unchanged = False
    if unchanged and _worth_keeping(found):
        _store(entry, found)
    return found


def summary() -> tuple[int, int]:
    """(number of entries, bytes) in the cache, for `modeloath cache`."""
    count = size = 0
    root = cache_dir()
    if root.is_dir():
        for entry in root.rglob("*.json"):
            count += 1
            size += entry.stat().st_size
    return count, size


def clear() -> int:
    """Delete every remembered result; returns how many there were."""
    count, _ = summary()
    shutil.rmtree(cache_dir(), ignore_errors=True)
    return count
