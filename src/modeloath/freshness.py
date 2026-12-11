"""Freshness: refuse a signed manifest that is too old, or older than one already accepted.

A valid signature only says that the approver signed these files once. Whoever
serves the files (a mirror, a bucket, a shared folder) can serve an *earlier*
approved version with its own, still valid, signature: a model from before a
fix, or a dataset from before a bad row was removed. Two checks stop that:

- max age: the manifest's signed creation time must be recent enough;
- no rollback: modeloath remembers, on this machine, the newest manifest it
  accepted for each directory and signer, and refuses any older one.

The creation time is inside the signed manifest, so it cannot be changed
without breaking the signature. A manifest dated in the future (beyond a few
minutes of clock difference) is refused too: accepting it would make every
real, later manifest look older.

The records of what was accepted are signed (HMAC-SHA256) with a key kept
apart from them, so records copied or restored from elsewhere are refused.
A record that does not verify stops the check instead of being ignored.
Something running as the same user can still delete a record (the next
manifest is then accepted as the first one seen), but it could also replace
modeloath itself.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .errors import ModelOathError
from .scancache import home_dir, local_key

ENV_DIR = "MODELOATH_SEEN_DIR"
ENV_KEY = "MODELOATH_SEEN_KEY"
CLOCK_SKEW = timedelta(minutes=5)
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}
_AGE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhdw])\s*$")


def parse_age(text: str) -> timedelta:
    """'90m', '12h', '30d', '2w' (or seconds with 's') -> timedelta."""
    match = _AGE.match(text or "")
    if not match:
        raise ModelOathError(f"invalid age {text!r}: use a number and a unit, e.g. 30d, 12h, 90m (s, m, h, d, w)")
    seconds = float(match.group(1)) * _UNITS[match.group(2)]
    if seconds <= 0:
        raise ModelOathError(f"invalid age {text!r}: it must be more than zero")
    return timedelta(seconds=seconds)


def describe_age(age: timedelta) -> str:
    seconds = int(age.total_seconds())
    for unit, size in (("day", 86400), ("hour", 3600), ("minute", 60)):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''}"
    return f"{seconds} second{'s' if seconds != 1 else ''}"


@dataclass
class Freshness:
    """What to require of a manifest's age. Both checks are off by default.

    max_age: refuse manifests signed longer ago than this.
    no_rollback: refuse manifests older than the newest one accepted before
    for the same directory (or name) and signer, and remember accepted ones.
    name: what the record is kept under; the directory's full path if None.
    """

    max_age: timedelta | None = None
    no_rollback: bool = False
    name: str | None = None
    now: datetime | None = None  # for tests

    @property
    def active(self) -> bool:
        return self.max_age is not None or self.no_rollback


@dataclass
class FreshnessResult:
    created_at: str | None = None
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    record: Path | None = None  # where an accepted manifest is remembered


def seen_dir() -> Path:
    return Path(os.environ.get(ENV_DIR) or home_dir("config") / "seen")


def seen_key_path() -> Path:
    return Path(os.environ.get(ENV_KEY) or home_dir("config") / "seen.key")


def parse_created_at(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        when = datetime.fromisoformat(value)
    except ValueError:
        return None
    return when if when.tzinfo is not None else None


def _record_path(signer: str, name: str) -> Path:
    digest = hashlib.sha256(f"{signer}\0{name}".encode("utf-8", "surrogateescape")).hexdigest()
    return seen_dir() / f"{digest}.json"


def _mac(fields: list[str]) -> str:
    body = json.dumps(["modeloath-seen-v1", *fields], ensure_ascii=True, separators=(",", ":"))
    return hmac.new(local_key(seen_key_path()), body.encode(), hashlib.sha256).hexdigest()


def _read_record(path: Path, signer: str, name: str) -> tuple[datetime, str] | None:
    """(created_at, merkle_root) of the newest accepted manifest; None if there is none.

    Raises ModelOathError when the record exists but cannot be trusted.
    """
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise ModelOathError(f"cannot read the record of accepted manifests {path}: {type(exc).__name__}") from exc
    damaged = f"the record of accepted manifests {path} is damaged or was not written on this machine; delete it to start over"
    try:
        data = json.loads(raw)
        fields = [data["signer"], data["name"], data["created_at"], data["merkle_root"]]
        good = (
            all(isinstance(f, str) for f in fields)
            and isinstance(data.get("mac"), str)
            and hmac.compare_digest(data["mac"], _mac(fields))
            and fields[:2] == [signer, name]
        )
        when = parse_created_at(fields[2])
    except (ValueError, KeyError, TypeError) as exc:
        raise ModelOathError(damaged) from exc
    if not good or when is None:
        raise ModelOathError(damaged)
    return when, fields[3]


def check(manifest: dict[str, Any], policy: Freshness, signer: str | None, directory: Path) -> FreshnessResult:
    """Errors and notes for the manifest under policy. Remembers nothing: see remember()."""
    result = FreshnessResult()
    if not policy.active:
        return result
    created = parse_created_at(manifest.get("created_at"))
    result.created_at = manifest.get("created_at") if isinstance(manifest.get("created_at"), str) else None
    if created is None:
        result.errors.append(f"the manifest has no valid signed creation time ({manifest.get('created_at')!r})")
        return result
    now = policy.now or datetime.now(timezone.utc)
    if created - now > CLOCK_SKEW:
        result.errors.append(f"the manifest is dated in the future ({result.created_at}); check this machine's clock")
        return result
    age = max(now - created, timedelta(0))
    if policy.max_age is not None:
        if age > policy.max_age:
            result.errors.append(
                f"the manifest was signed {describe_age(age)} ago ({result.created_at}); "
                f"at most {describe_age(policy.max_age)} is allowed"
            )
        else:
            result.notes.append(f"signed {describe_age(age)} ago ({result.created_at}), within {describe_age(policy.max_age)}")
    if policy.no_rollback:
        if signer is None:
            return result  # the signature failed already; nothing to compare with
        name = policy.name or str(directory.resolve())
        path = _record_path(signer, name)
        try:
            seen = _read_record(path, signer, name)
        except (ModelOathError, ValueError) as exc:
            result.errors.append(str(exc))
            return result
        root = str(manifest.get("merkle_root"))
        if seen is None:
            result.notes.append("first manifest seen here for this directory and signer; later ones must be as new")
        elif created < seen[0]:
            result.errors.append(
                f"rollback: this manifest ({result.created_at}) is older than one already accepted ({seen[0].isoformat()})"
            )
            return result
        elif created == seen[0] and root != seen[1]:
            result.errors.append(f"rollback: a different manifest with the same time ({result.created_at}) was already accepted")
            return result
        elif created > seen[0]:
            result.notes.append(f"newer than the one accepted before ({seen[0].isoformat()})")
        else:
            result.notes.append("the same manifest as the one accepted before")
        result.record = path
    return result


def remember(manifest: dict[str, Any], result: FreshnessResult, policy: Freshness, signer: str, directory: Path) -> None:
    """Record an accepted manifest as the newest seen, unless a newer one was recorded meanwhile."""
    if result.record is None or result.errors:
        return
    name = policy.name or str(directory.resolve())
    created = parse_created_at(manifest.get("created_at"))
    if created is None:
        return
    try:
        seen = _read_record(result.record, signer, name)
    except ModelOathError:
        return  # leave the damaged record in place: the next check refuses
    if seen is not None and seen[0] >= created:
        return
    fields = [signer, name, str(manifest["created_at"]), str(manifest.get("merkle_root"))]
    data = dict(zip(("signer", "name", "created_at", "merkle_root"), fields, strict=True), mac=_mac(fields))
    result.record.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=result.record.parent, prefix=".tmp-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2)
    os.replace(tmp, result.record)
