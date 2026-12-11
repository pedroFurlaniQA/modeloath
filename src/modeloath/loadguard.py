"""Check every model file right before a library loads it.

    import modeloath
    modeloath.guard()

From then on torch.load, joblib.load, pandas.read_pickle and
numpy.load(allow_pickle=True) check the file first and raise
ModelOathBlocked instead of loading it when it would run code. This covers
code that loads through them, such as transformers' from_pretrained for
PyTorch checkpoints. Libraries imported later are covered too: an import
hook patches them as soon as they load.

``modeloath guard -- python train.py`` turns it on for a whole program
without changing its code.

What it does not cover: a function bound before guard() ran
(``from torch import load`` executed earlier), code that unpickles through
its own Unpickler, and custom model code that trust_remote_code imports
(``modeloath check`` reports auto_map before you download).
"""

from __future__ import annotations

import contextlib
import functools
import importlib.abc
import importlib.machinery
import io
import os
import sys
import threading
import warnings
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from .errors import ModelOathError
from .findings import DANGEROUS, WARNING, Finding

__all__ = ["ModelOathBlocked", "ModelOathWarning", "guard", "unguard", "unguarded"]


class ModelOathBlocked(ModelOathError):
    """A load was refused before anything in the file ran."""

    def __init__(self, loader: str, target: str, findings: list[Finding]) -> None:
        self.loader, self.target, self.findings = loader, target, findings
        reasons = "; ".join(f.message for f in findings if f.severity in (DANGEROUS, WARNING)) or "unverified"
        super().__init__(
            f"modeloath blocked {loader}({target}): {reasons}. Nothing from the file was run. "
            "If you trust this file, load it inside `with modeloath.unguarded():`."
        )


class ModelOathWarning(UserWarning):
    """Something worth a look in a file that was loaded anyway (strict=False)."""


@dataclass(frozen=True)
class _Loader:
    module: str  # top-level module that, once imported, gets patched
    attrs: tuple[str, ...]  # dotted paths of the same function under the module
    arg: str  # name of the argument holding the file
    family: str  # "pickle" (runs code through pickle) or "numpy"
    hint: str  # suffix used when the file's own name says nothing


LOADERS = (
    _Loader("torch", ("load", "serialization.load"), "f", "pickle", ".pt"),
    _Loader("joblib", ("load", "numpy_pickle.load"), "filename", "pickle", ".joblib"),
    _Loader("pandas", ("read_pickle", "io.pickle.read_pickle"), "filepath_or_buffer", "pickle", ".pkl"),
    _Loader("numpy", ("load",), "file", "numpy", ".npy"),
)
PICKLE_LOADERS = (
    _Loader("pickle", ("load",), "file", "pickle", ".pkl"),
    _Loader("pickle", ("loads",), "data", "pickle", ".pkl"),
)

_PICKLE_SUFFIXES = frozenset({".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib"})

_lock = threading.RLock()
_state: dict[str, Any] = {"on": False, "strict": False, "loaders": (), "patched": [], "finder": None, "rules": []}
_local = threading.local()  # .depth: guarded calls in progress; .off: inside unguarded()
_cache: dict[tuple, list[Finding]] = {}
_hashes: dict[tuple, str] = {}


# ----------------------------------------------------------------- public API


def guard(strict: bool = False, pickle: bool = False, exceptions: str | os.PathLike[str] | None = None) -> None:
    """Check model files before torch, joblib, pandas and numpy load them.

    strict: also refuse files with warnings, not only dangerous ones.
    pickle: also guard pickle.load and pickle.loads. Off by default because
    many libraries pickle their own data all the time (multiprocessing, caches).
    exceptions: a file of findings your team accepted (default: MODELOATH_EXCEPTIONS).
    Accepted findings do not block the load but are still reported as warnings.
    """
    from . import exceptions as accepted

    rules = accepted.from_args(os.fspath(exceptions) if exceptions is not None else None)
    with _lock:
        if _state["on"]:
            unguard()
        loaders = LOADERS + (PICKLE_LOADERS if pickle else ())
        _state.update(on=True, strict=strict, loaders=loaders, patched=[], rules=rules)
        for module in {loader.module for loader in loaders}:
            if module in sys.modules:
                _patch_module(module, sys.modules[module])
        finder = _PatchOnImport({loader.module for loader in loaders})
        sys.meta_path.insert(0, finder)
        _state["finder"] = finder


def unguard() -> None:
    """Put every patched function back."""
    with _lock:
        for owner, attr, original in reversed(_state["patched"]):
            setattr(owner, attr, original)
        if _state["finder"] in sys.meta_path:
            sys.meta_path.remove(_state["finder"])
        _state.update(on=False, patched=[], finder=None, rules=[])
        _cache.clear()
        _hashes.clear()


def is_guarded() -> bool:
    return bool(_state["on"])


@contextlib.contextmanager
def unguarded() -> Iterator[None]:
    """Load files you trust without checks, in this thread, for the duration of the block."""
    previous = getattr(_local, "off", False)
    _local.off = True
    try:
        yield
    finally:
        _local.off = previous


def install_from_env() -> None:
    """Used by `modeloath guard -- COMMAND`: MODELOATH_GUARD=1 or =strict, MODELOATH_GUARD_PICKLE=1."""
    mode = os.environ.get("MODELOATH_GUARD", "")
    if mode:
        guard(strict=mode == "strict", pickle=os.environ.get("MODELOATH_GUARD_PICKLE") == "1")


# ----------------------------------------------------------------- patching


def _patch_module(name: str, module: Any) -> None:
    for loader in _state["loaders"]:
        if loader.module != name:
            continue
        wrapped: dict[int, Callable] = {}
        for dotted in loader.attrs:
            *path, attr = dotted.split(".")
            owner = module
            try:
                for part in path:
                    owner = getattr(owner, part)
                original = getattr(owner, attr)
            except AttributeError:
                continue
            if getattr(original, "__modeloath_guard__", False):
                continue
            # torch.load and torch.serialization.load are one function: wrap it once.
            if id(original) not in wrapped:
                wrapped[id(original)] = _wrap(original, loader, f"{name}.{dotted}")
            setattr(owner, attr, wrapped[id(original)])
            _state["patched"].append((owner, attr, original))


class _PatchOnImport(importlib.abc.MetaPathFinder):
    """Patches a guarded library right after it is imported for the first time."""

    def __init__(self, modules: set[str]) -> None:
        self.modules = modules
        self._finding: set[str] = set()

    def find_spec(self, fullname: str, path: Any = None, target: Any = None) -> importlib.machinery.ModuleSpec | None:
        if fullname not in self.modules or fullname in self._finding:
            return None
        self._finding.add(fullname)
        try:
            spec = importlib.machinery.PathFinder.find_spec(fullname, path)
            if spec is None:
                for finder in sys.meta_path:
                    if finder is self or not hasattr(finder, "find_spec"):
                        continue
                    spec = finder.find_spec(fullname, path, target)
                    if spec is not None:
                        break
        finally:
            self._finding.discard(fullname)
        if spec is None or spec.loader is None or not hasattr(spec.loader, "exec_module"):
            return None
        spec.loader = _PatchingLoader(spec.loader, fullname)
        return spec


class _PatchingLoader(importlib.abc.Loader):
    def __init__(self, inner: Any, name: str) -> None:
        self._inner, self._name = inner, name

    def create_module(self, spec: Any) -> Any:
        return self._inner.create_module(spec)

    def exec_module(self, module: Any) -> None:
        self._inner.exec_module(module)
        with _lock:
            if _state["on"]:
                _patch_module(self._name, module)

    def __getattr__(self, name: str) -> Any:  # resource readers, get_data, is_package...
        return getattr(self._inner, name)


def _wrap(original: Callable, loader: _Loader, label: str) -> Callable:
    @functools.wraps(original)
    def guarded(*args: Any, **kwargs: Any) -> Any:
        if getattr(_local, "off", False) or getattr(_local, "depth", 0) or not _state["on"]:
            return original(*args, **kwargs)
        if loader.family == "numpy" and not _numpy_allows_pickle(args, kwargs):
            return original(*args, **kwargs)  # numpy refuses pickles itself
        target = args[0] if args else kwargs.get(loader.arg)
        _check(target, loader, label)
        _local.depth = getattr(_local, "depth", 0) + 1
        try:
            return original(*args, **kwargs)
        finally:
            _local.depth -= 1

    guarded.__modeloath_guard__ = True  # type: ignore[attr-defined]
    return guarded


def _numpy_allows_pickle(args: tuple, kwargs: dict) -> bool:
    if "allow_pickle" in kwargs:
        return bool(kwargs["allow_pickle"])
    return len(args) > 2 and bool(args[2])


# ----------------------------------------------------------------- checking


def _describe(target: Any) -> str:
    if isinstance(target, (str, os.PathLike)):
        return repr(os.fspath(target))
    if isinstance(target, (bytes, bytearray, memoryview)):
        return f"<{len(target)} bytes>"
    name = getattr(target, "name", None)
    return repr(name) if isinstance(name, str) else f"<{type(target).__name__}>"


def _check_name(name: str, head: bytes, loader: _Loader) -> str:
    """The name the checks see: the file's own, plus the loader's suffix when it says nothing."""
    suffix = PurePosixPath(name).suffix.lower()
    if loader.family == "numpy":
        if suffix in (".npy", ".npz"):
            return name
        return name + (".npz" if head.startswith(b"PK") else ".npy")
    return name if suffix in _PICKLE_SUFFIXES else name + loader.hint


def _check(target: Any, loader: _Loader, label: str) -> None:
    from .source import FileObjectSource

    shown = _describe(target)
    unverified = None
    if isinstance(target, (bytes, bytearray, memoryview)):
        target = io.BytesIO(bytes(target))
    if isinstance(target, (str, os.PathLike)):
        text = os.fspath(target)
        if isinstance(text, bytes):
            text = os.fsdecode(text)
        if "://" in text:
            unverified = "a URL cannot be checked before loading; download it, then load the local file"
        else:
            path = Path(text)
            if not path.is_file():
                return  # let the library report the missing file itself
            stat = path.stat()
            with open(path, "rb") as fh:
                head = fh.read(4096)
            name = _check_name(path.name, head, loader)
            key = (str(path.resolve()), stat.st_size, stat.st_mtime_ns, name)
            findings = _cache.get(key)
            if findings is None:
                findings = _scan_path(path, name, head, loader, stat.st_size)
                _cache[key] = findings
            return _decide(_accept(findings, path.resolve().as_posix(), lambda: _file_sha256(path, key)), label, shown)
    elif unverified is None:
        seekable = getattr(target, "seekable", None)
        if callable(seekable) and seekable() and hasattr(target, "read"):
            source = FileObjectSource(target, "stream")
            try:
                with source.open_binary() as fh:
                    head = fh.read(4096)
                name = _check_name(getattr(target, "name", None) or "stream", head, loader)
                name = os.path.basename(name) if isinstance(name, str) else "stream"
                source.name = name
                findings = _scan_stream(source, name, head, loader)
                where = getattr(target, "name", None)
                where = Path(where).resolve().as_posix() if isinstance(where, str) else name
                # The hash is of the bytes the loader will read, never taken from the file name.
                findings = _accept(findings, where, lambda: _stream_sha256(source))
            finally:
                source.restore()
            return _decide(findings, label, shown)
        unverified = "a stream that cannot be read twice cannot be checked before loading"
    _decide([Finding(DANGEROUS, unverified)], label, shown)


# Containers a loader can open but modeloath cannot: pandas reads zstd and tar,
# and a pickle inside them would run unchecked.
_UNREADABLE = (
    (b"(\xb5/\xfd", "zstd"),
    (b"\x04\x22M\x18", "lz4"),
    (b"7z\xbc\xaf'\x1c", "7z"),
    (b"Rar!", "RAR"),
)


def _unreadable_container(head: bytes) -> str | None:
    for magic, kind in _UNREADABLE:
        if head.startswith(magic):
            return kind
    return "tar" if head[257:262] == b"ustar" else None


def _scan(source: Any, name: str, head: bytes, loader: _Loader) -> list[Finding]:
    from .ai import scan_in_parts

    kind = _unreadable_container(head) if loader.family == "pickle" else None
    if kind:
        what = f"{kind} container: the loader can open it but modeloath cannot, so what is inside is unchecked"
        return [Finding(DANGEROUS, what)]
    return _findings(scan_in_parts(source, name), loader)


# Below this, checking a pickle takes about as long as looking up an earlier result.
CACHE_FROM_BYTES = 1024 * 1024


def _scan_path(path: Path, name: str, head: bytes, loader: _Loader, size: int) -> list[Finding]:
    """_scan for a file on disk, reusing an earlier run's result where that saves time.

    Only files read whole are worth it: plain, joblib and compressed pickles.
    Zip checkpoints and .npy files are checked from their index and header in
    milliseconds, faster than hashing them, so they are always checked.
    """
    from . import scancache
    from .source import NamedPath

    def check() -> list[Finding]:
        return _scan(NamedPath(path, name), name, head, loader)

    if not _worth_caching(head, size):
        return check()
    return scancache.cached(path, name, f"guard-{loader.family}", check)


def _scan_stream(source: Any, name: str, head: bytes, loader: _Loader) -> list[Finding]:
    """_scan for an open file (pickle.load always gets one), keyed by the bytes the loader will read."""
    from . import scancache

    def check() -> list[Finding]:
        return _scan(source, name, head, loader)

    if not scancache.enabled() or not _worth_caching(head, source.remote_size):
        return check()
    sha256 = _stream_sha256(source)
    return scancache.cached_digest("<stream>", name, f"guard-{loader.family}", check, sha256, lambda: _stream_sha256(source))


def _worth_caching(head: bytes, size: int) -> bool:
    read_whole = not head.startswith((b"PK", b"\x93NUMPY")) and _unreadable_container(head) is None
    return read_whole and size >= CACHE_FROM_BYTES


def _findings(found: list[Finding] | None, loader: _Loader) -> list[Finding]:
    if found is not None:
        return found
    # Not a pickle, zip checkpoint or compressed pickle modeloath can read.
    # The loader may still find one inside (a tar or zstd container), so the
    # file cannot be called safe.
    return [Finding(DANGEROUS, "modeloath cannot read this file's format, so it cannot tell whether loading it runs code")]


def _file_sha256(path: Path, key: tuple) -> str:
    from .scancache import file_sha256

    if key not in _hashes:
        _hashes[key] = file_sha256(path)  # already taken when the cache was looked up
    return _hashes[key]


def _stream_sha256(source: Any) -> str:
    import hashlib

    digest = hashlib.sha256()
    with source.open_binary() as fh:
        while chunk := fh.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _accept(findings: list[Finding], shown: str, sha256: Any) -> list[Finding]:
    """Findings left after the team's exceptions; accepted ones come back as warnings, never silently."""
    rules = _state["rules"]
    if not rules or not findings:
        return findings
    from .exceptions import apply

    outcome = apply(rules, {shown: findings}, "", lambda _: sha256())
    left = list(outcome.findings.get(shown, []))
    for item in outcome.accepted.get(shown, []):
        until, reason = item.rule.until, item.rule.reason
        left.append(Finding(WARNING, f"accepted until {until} ({reason}): {item.finding.message}"))
    left += [Finding(WARNING, note) for note in outcome.notes if "matched nothing" not in note]
    return left


def _decide(findings: list[Finding], label: str, shown: str) -> None:
    blocking = [f for f in findings if f.severity == DANGEROUS or (_state["strict"] and f.severity == WARNING)]
    if blocking:
        raise ModelOathBlocked(label, shown, blocking)
    for finding in findings:
        if finding.severity == WARNING:
            warnings.warn(f"modeloath: {label}({shown}): {finding.message}", ModelOathWarning, stacklevel=4)
