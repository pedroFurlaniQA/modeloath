"""Anchors: the ledger's head, signed with Sigstore at a time Sigstore vouches for.

A ledger can show that past entries were not edited, but not that its newest
entries were not cut off: a shorter chain is still a valid chain. An anchor
records "this ledger had N entries, and the last one hashed to H", signed
keylessly. Sigstore's transparency log (or a timestamp authority) gives the
anchor a signing time that nobody can backdate, the signer included.

`ledger verify --anchors` then requires:

- every anchor to be validly signed by the expected identity;
- the ledger to still hold every anchored entry, with the anchored hash
  (cutting off anchored entries, or rewriting them, is caught);
- no anchor to show fewer entries than an older anchor (a ledger that was
  cut and anchored again);
- the newest anchor to be recent (--anchor-max-age): cutting off the tail
  *and* the anchors that covered it leaves only older anchors, which fails.

What it cannot catch: entries cut off within the allowed age after the newest
anchor, and a ledger cut and anchored again by someone who can sign as the
anchoring identity (for example, the same CI workflow). Anchoring needs a
Sigstore identity; a key file could not prove when it signed.

The anchors file is JSON Lines next to the ledger, one signed anchor per line.
Only hashes and counts are published: Sigstore logs the anchor's digest and
the signer's identity, not the ledger's content.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .attest import envelope_hash
from .errors import ManifestError
from .freshness import CLOCK_SKEW, describe_age
from .signing import canonical_json

ANCHOR_TYPE = "modeloath-ledger-anchor/v1"


def default_anchors_path(ledger: str | Path) -> Path:
    """runs.jsonl -> runs.anchors.jsonl"""
    ledger = Path(ledger)
    return ledger.with_name(f"{ledger.stem if ledger.suffix else ledger.name}.anchors.jsonl")


def _lines(path: Path) -> list[str]:
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def ledger_head(ledger: str | Path) -> tuple[int, str]:
    """(number of entries, hash of the last one) of a ledger, as it is now."""
    path = Path(ledger)
    if not path.exists():
        raise ManifestError(f"ledger not found: {path}")
    lines = _lines(path)
    if not lines:
        raise ManifestError(f"ledger {path} is empty: nothing to anchor")
    try:
        return len(lines), envelope_hash(json.loads(lines[-1]))
    except (json.JSONDecodeError, TypeError) as exc:
        raise ManifestError(f"cannot anchor: the last line of {path} is not valid JSON") from exc


def anchor_ledger(ledger: str | Path, signer: Any, anchors: str | Path | None = None) -> dict[str, Any]:
    """Sign the ledger's current head and append it to the anchors file. Returns the anchor."""
    entries, head = ledger_head(ledger)
    statement = {"type": ANCHOR_TYPE, "entries": entries, "head": head}
    anchor = {"anchor": statement, "signature": signer.sign_block(statement)}
    path = Path(anchors) if anchors else default_anchors_path(ledger)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(canonical_json(anchor).decode("utf-8") + "\n")
    return anchor


@dataclass
class AnchorReport:
    anchors: int = 0
    newest_entries: int | None = None
    newest_time: datetime | None = None
    signature_errors: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not (self.signature_errors or self.errors)


def check_anchors(
    anchors: str | Path,
    entry_hashes: list[str | None],
    trust: Any,
    max_age: timedelta,
    now: datetime | None = None,
) -> AnchorReport:
    """Check the anchors file against the ledger's entries (their hashes, in order).

    trust must be a Sigstore identity (SigstoreTrust): only Sigstore can say
    when an anchor was signed.
    """
    report = AnchorReport()
    path = Path(anchors)
    if not path.exists():
        report.errors.append(f"anchors file not found: {path}")
        return report
    if not hasattr(trust, "check_timed"):
        report.signature_errors.append("anchors must be checked against a Sigstore identity (--anchor-identity)")
        return report
    now = now or datetime.now(timezone.utc)
    timed: list[tuple[datetime, int]] = []
    for index, line in enumerate(_lines(path)):
        report.anchors += 1
        where = f"anchor {index}"
        try:
            anchor = json.loads(line)
            statement = anchor["anchor"]
            entries, head = statement["entries"], statement["head"]
            valid = statement.get("type") == ANCHOR_TYPE and isinstance(head, str)
            valid = valid and isinstance(entries, int) and not isinstance(entries, bool) and entries > 0
        except (json.JSONDecodeError, KeyError, TypeError, AttributeError):
            valid = False
        if not valid:
            report.errors.append(f"{where}: not a valid ledger anchor")
            continue
        error, when = trust.check_timed(anchor.get("signature"), statement)
        if error:
            report.signature_errors.append(f"{where}: {error}")
            continue
        if when is None:
            report.signature_errors.append(f"{where}: Sigstore did not give a verified signing time")
            continue
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        if when - now > CLOCK_SKEW:
            report.errors.append(f"{where}: signed in the future ({when.isoformat()}); check this machine's clock")
            continue
        if entries > len(entry_hashes):
            report.errors.append(
                f"{where}: the ledger had {entries} entries at {when.isoformat()}, now only {len(entry_hashes)} "
                "(the tail was removed)"
            )
        elif entry_hashes[entries - 1] != head:
            report.errors.append(f"{where}: entry {entries - 1} is not the one anchored (history was rewritten)")
        timed.append((when, entries))

    if report.anchors == 0:
        report.errors.append(f"anchors file {path} has no anchors")
    timed.sort()
    for (earlier, before), (later, after) in zip(timed, timed[1:], strict=False):
        if after < before:
            report.errors.append(
                f"an anchor at {later.isoformat()} has {after} entries, fewer than the {before} anchored at "
                f"{earlier.isoformat()} (the ledger was cut and anchored again)"
            )
    if timed and report.ok:
        newest, count = timed[-1]
        report.newest_time, report.newest_entries = newest, count
        age = max(now - newest, timedelta(0))
        if age > max_age:
            report.errors.append(
                f"the newest anchor is {describe_age(age)} old ({newest.isoformat()}); at most "
                f"{describe_age(max_age)} is allowed, so entries after it may have been removed"
            )
        else:
            report.notes.append(f"newest anchor {describe_age(age)} old, covering {count} of {len(entry_hashes)} entries")
            if len(entry_hashes) > count:
                report.notes.append(f"{len(entry_hashes) - count} newer entries are not anchored yet")
    return report
