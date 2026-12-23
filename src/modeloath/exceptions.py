"""Exceptions: findings a team has looked at and accepted, each with a reason and an end date.

One exception per line, four or five fields separated by "|":

    # file                 | finding (part of its text)   | until      | why                          | sha256 (optional)
    person_yolov8n-seg.pt  | imports __builtin__.getattr  | 2027-03-31 | ultralytics checkpoint, ...  | sha256=4a3f...

Built to be hard to abuse:

- The file is never picked up on its own: only --exceptions FILE or
  MODELOATH_EXCEPTIONS name it, and one inside the folder being checked is
  refused, so files cannot ship their own pardon.
- Every field is required; a broken line stops the run instead of being skipped.
- What could not be checked (a password-protected archive, say) is never accepted.
- An exception ends at most a year from today, so every one gets looked at again.
- A DANGER finding is only accepted with the sha256 of the file: if the file
  changes, the exception no longer applies.
- Nothing is hidden: accepted findings are still shown, as are expired
  exceptions and ones that matched nothing.
"""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from .errors import ModelOathError
from .findings import DANGEROUS, Finding

ENV = "MODELOATH_EXCEPTIONS"
MAX_DAYS = 366
MIN_MATCH = 6  # the finding text to match: long enough that it names one problem, not all of them
_SHA = re.compile(r"sha256=([0-9a-f]{64})")


@dataclass(frozen=True)
class Rule:
    pattern: str
    match: str
    until: date
    reason: str
    sha256: str | None
    line: int

    def describe(self) -> str:
        return f"line {self.line} ({self.pattern} | {self.match})"


@dataclass
class Accepted:
    finding: Finding
    rule: Rule


@dataclass
class Outcome:
    findings: dict[str, list[Finding]]  # what is left after the exceptions
    accepted: dict[str, list[Accepted]] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)


def load(path: str | os.PathLike[str], today: date | None = None) -> list[Rule]:
    """Parse an exceptions file; any problem is an error, never a silently skipped line."""
    today = today or date.today()
    path = Path(path)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ModelOathError(f"cannot read the exceptions file {path}: {exc}") from exc
    rules: list[Rule] = []
    for number, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = [part.strip() for part in line.split("|")]
        where = f"{path.name} line {number}"
        if len(fields) not in (4, 5):
            raise ModelOathError(f"{where}: expected 'file | finding | until | why [| sha256=...]', got {len(fields)} field(s)")
        pattern, match, until_text, reason = fields[:4]
        if not pattern or not reason:
            raise ModelOathError(f"{where}: the file and the reason are required")
        if len(match) < MIN_MATCH or set(match) <= {"*", "?", " "}:
            raise ModelOathError(f"{where}: name the finding with at least {MIN_MATCH} characters of its text")
        try:
            until = date.fromisoformat(until_text)
        except ValueError as exc:
            raise ModelOathError(f"{where}: 'until' must be a date like 2027-03-31, got {until_text!r}") from exc
        if until > today + timedelta(days=MAX_DAYS):
            raise ModelOathError(f"{where}: an exception can last at most a year (until {today + timedelta(days=MAX_DAYS)})")
        sha256 = None
        if len(fields) == 5:
            found = _SHA.fullmatch(fields[4].lower())
            if not found:
                raise ModelOathError(f"{where}: the fifth field must be sha256=<64 hex digits>")
            sha256 = found.group(1)
        rules.append(Rule(pattern, match, until, reason, sha256, number))
    return rules


def from_args(explicit: str | None, checked: str | None = None, today: date | None = None) -> list[Rule]:
    """The rules named by --exceptions or MODELOATH_EXCEPTIONS; none when neither is set."""
    chosen = explicit or os.environ.get(ENV) or None
    if not chosen:
        return []
    if checked and "://" not in checked:
        target, rules_file = Path(checked).resolve(), Path(chosen).resolve()
        if target == rules_file or target in rules_file.parents:
            raise ModelOathError(
                f"the exceptions file {chosen} is inside {checked}: files being checked cannot carry their own exceptions"
            )
    return load(chosen, today)


def _matches(rule: Rule, path: str, label: str) -> bool:
    candidates = (path, path.rsplit("/", 1)[-1], f"{label.rstrip('/')}/{path}")
    return any(fnmatch.fnmatchcase(c, rule.pattern) for c in candidates)


def apply(
    rules: list[Rule],
    findings: dict[str, list[Finding]],
    label: str = "",
    sha256_of: Callable[[str], str | None] = lambda _: None,
    today: date | None = None,
) -> Outcome:
    """Split findings into what is still open and what an exception accepts."""
    today = today or date.today()
    if not rules:
        return Outcome(findings)
    outcome = Outcome({})
    used: set[int] = set()
    noted: set[tuple[int, str]] = set()
    hashes: dict[str, str | None] = {}

    def note(rule: Rule, path: str, text: str) -> None:
        if (rule.line, path) not in noted:
            noted.add((rule.line, path))
            outcome.notes.append(f"{path}: exception {rule.describe()} {text}")

    for path, items in findings.items():
        left: list[Finding] = []
        for finding in items:
            accepted = None
            for rule in rules:
                if rule.match not in finding.message or not _matches(rule, path, label):
                    continue
                used.add(rule.line)
                if finding.unchecked:
                    note(rule, path, "does not apply: what was not checked cannot be accepted")
                    continue
                if today > rule.until:
                    note(rule, path, f"ended on {rule.until}: look at the file again, then renew or remove it")
                    continue
                if rule.sha256 is None and finding.severity == DANGEROUS:
                    note(rule, path, "does not apply: accepting a DANGER finding needs sha256=<the file's hash>")
                    continue
                if rule.sha256 is not None:
                    if path not in hashes:
                        try:
                            hashes[path] = sha256_of(path)
                        except OSError:
                            hashes[path] = None
                    if hashes[path] != rule.sha256:
                        why = "the file's hash is unknown" if hashes[path] is None else "the file has changed"
                        note(rule, path, f"does not apply: {why} since the exception was written")
                        continue
                accepted = Accepted(finding, rule)
                break
            if accepted:
                outcome.accepted.setdefault(path, []).append(accepted)
            else:
                left.append(finding)
        if left:
            outcome.findings[path] = left
    for rule in rules:
        if rule.line not in used:
            outcome.notes.append(f"exception {rule.describe()} matched nothing: remove it if it is no longer needed")
    return outcome
