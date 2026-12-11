"""Signed run reports, kept in an append-only, hash-chained ledger.

A run report is evidence of one test, training or evaluation run: which
sealed artifacts it used (by manifest hash and Merkle root), whether they
verified before and after the run, the test outcome, the machine and the
time. Each report is signed by the runner's key and stores the hash of the
previous ledger entry, so editing, deleting or reordering any past entry
breaks the chain from that point on.

The ledger is a JSON Lines file: one signed envelope per line.
"""

from __future__ import annotations

import hashlib
import json
import platform
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .errors import ManifestError
from .signing import Signer, Trust, as_signer, as_trust, canonical_json
from .verify import VerifyReport

REPORT_SCHEMA = 1
GENESIS = "0" * 64  # "previous" of the first ledger entry


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def envelope_hash(envelope: dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(envelope)).hexdigest()


def machine_info() -> dict[str, str]:
    return {
        "hostname": platform.node(),
        "os": platform.platform(),
        "python": platform.python_version(),
        "modeloath": __version__,
    }


def artifact_record(
    directory: str | Path,
    envelope: dict[str, Any],
    before: VerifyReport,
    after: VerifyReport | None,
) -> dict[str, Any]:
    """What a run report says about one sealed directory."""
    manifest = envelope["manifest"]
    changed = sorted(set(after.modified + after.added + after.removed)) if after else []
    return {
        "directory": str(directory),
        "manifest_sha256": hashlib.sha256(canonical_json(manifest)).hexdigest(),
        "merkle_root": manifest.get("merkle_root"),
        # The identity the trust check accepted, never the manifest's own claim.
        "signer_key_id": before.signer_key_id,
        "file_count": manifest.get("file_count"),
        "verified_before": before.ok,
        "verified_after": after.ok if after else None,
        "changed_during_run": changed,
    }


def build_run_report(
    artifacts: list[dict[str, Any]],
    tests: dict[str, int] | None,
    started_at: str,
    finished_at: str,
    status: str,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """status: "completed" when the run happened, "refused" when verification blocked it.

    extra carries run-specific evidence, e.g. the events seen by `modeloath watch`.
    """
    report = {
        "schema": REPORT_SCHEMA,
        "type": "modeloath.run-report",
        "status": status,
        "started_at": started_at,
        "finished_at": finished_at,
        "machine": machine_info(),
        "artifacts": artifacts,
        "tests": tests,
    }
    report.update(extra or {})
    return report


def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def append_to_ledger(path: str | Path, report: dict[str, Any], key: Signer | Any) -> dict[str, Any]:
    """Chain report to the last entry, sign it and append it. Returns the envelope."""
    path = Path(path)
    lines = _read_lines(path)
    if lines:
        try:
            previous = envelope_hash(json.loads(lines[-1]))
        except json.JSONDecodeError as exc:
            raise ManifestError(f"cannot append: last line of {path} is not valid JSON") from exc
    else:
        previous = GENESIS
    report = {**report, "sequence": len(lines), "previous": previous}
    envelope = {"report": report, "signature": as_signer(key).sign_block(report)}
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(canonical_json(envelope).decode("utf-8") + "\n")
    return envelope


@dataclass
class LedgerReport:
    entries: int = 0
    head: str | None = None  # hash of the last entry; store it elsewhere to detect truncation
    hashes: list[str | None] = field(default_factory=list)  # of every entry, in order (None: unreadable)
    signature_errors: list[str] = field(default_factory=list)
    chain_errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.signature_errors or self.chain_errors)


def verify_ledger(path: str | Path, public_key: Trust | Any, expected_head: str | None = None) -> LedgerReport:
    """Check every signature and every link of the chain."""
    path = Path(path)
    if not path.exists():
        raise ManifestError(f"ledger not found: {path}")
    trust = as_trust(public_key)
    result = LedgerReport()
    previous: str | None = GENESIS
    for index, line in enumerate(_read_lines(path)):
        result.entries += 1
        where = f"entry {index}"
        try:
            envelope = json.loads(line)
            report = envelope["report"]
            sequence, prev_field = report["sequence"], report["previous"]
        except (json.JSONDecodeError, KeyError, TypeError):
            result.chain_errors.append(f"{where}: not a valid run report")
            result.hashes.append(None)
            previous = None  # the next link cannot be checked
            continue

        error = trust.check(envelope.get("signature"), report)
        if error:
            result.signature_errors.append(f"{where}: {error}")
        if sequence != index:
            result.chain_errors.append(f"{where}: sequence is {sequence}, expected {index} (entry removed or reordered)")
        if previous is not None and prev_field != previous:
            result.chain_errors.append(f"{where}: does not link to the previous entry (history was edited)")
        previous = envelope_hash(envelope)
        result.head = previous
        result.hashes.append(previous)

    if expected_head and result.head != expected_head:
        result.chain_errors.append(
            f"head is {result.head}, expected {expected_head} (entries were added or the tail was removed)"
        )
    return result
