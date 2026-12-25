"""SARIF 2.1.0 output, so findings show up in pull requests and GitHub's Security tab.

Each finding becomes a result under a rule chosen from its text. Accepted
findings (see exceptions.py) are kept, marked as suppressed with their reason:
the decision stays visible in the report instead of disappearing.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path

from . import __version__
from .exceptions import Outcome
from .findings import DANGEROUS, INFO, WARNING, Finding
from .programs import without_facts

SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/pedroFurlaniQA/modeloath"
LEVELS = {DANGEROUS: "error", WARNING: "warning", INFO: "note"}
SECURITY_SEVERITY = {DANGEROUS: "9.0", WARNING: "5.0", INFO: "1.0"}

# (rule id, short description, help, pattern over the message). First match wins.
RULES: list[tuple[str, str, str, re.Pattern[str]]] = [
    (
        "malware-detected",
        "The antivirus reports malware",
        "Do not open or run it. If you are sure it is a mistake, report it to the maker of the antivirus.",
        re.compile(r"^(?:Microsoft Defender|ClamAV) reports malware: "),
    ),
    (
        "windows-program",
        "What a program or installer does, or a signature that is not right",
        "Get it again from its maker, or do not open it.",
        re.compile(r"^(?:changed after it was signed|signed with a certificate|\d+ bytes hidden next|the installer )"),
    ),
    (
        "runs-code-on-load",
        "Loading this file can run code",
        "Do not load it. Ask for a safetensors copy, or convert it with `modeloath convert`.",
        re.compile(
            r"which can run code|name is computed while loading|Lambda layer|runs code every time|"
            r"cannot tell whether loading it runs code|container: the loader can open it"
        ),
    ),
    (
        "unknown-import",
        "Pickle imports code outside the known-safe list",
        "Loading it imports this code. Check that the module is one you expect for this model.",
        re.compile(r"not on the allowlist"),
    ),
    (
        "remote-code",
        "Loading runs code from outside the weights",
        "Read the custom code before loading with trust_remote_code=True, or pin it by commit.",
        re.compile(r"auto_map|custom code|Python operator|PyOp|macros"),
    ),
    (
        "chat-template",
        "Chat template does something unusual",
        "Read the template: it runs on every prompt.",
        re.compile(r"chat template", re.IGNORECASE),
    ),
    (
        "secret",
        "Secret in a file",
        "Remove it and rotate it: anyone who gets the file can use it.",
        re.compile(r"anyone who gets this file can use it"),
    ),
    (
        "personal-data",
        "Personal data in a file",
        "Remove it, or seal the file with --sensitive before sharing.",
        re.compile(r"CPF number|payment card"),
    ),
    (
        "disguised-file",
        "File is not what its name says",
        "Treat it as the program it is.",
        re.compile(r"disguised|double extension|named like|a program that runs when opened|starts like a script"),
    ),
    (
        "escapes-folder",
        "Link or path points outside the folder",
        "Do not extract or follow it.",
        re.compile(r"escapes|outside th|symbolic link|junction|links to|is a link|device file|external data"),
    ),
    (
        "not-checked",
        "Part of the file could not be checked",
        "Treat what was not checked as unverified.",
        re.compile(
            r"could not|cannot be|not inspected|unverified|not checked|malformed|corrupt|too large|"
            r"not supported|password-protected|antivirus|only the first|were not"
        ),
    ),
]
FALLBACK = {
    DANGEROUS: ("dangerous", "Dangerous content", "Do not open, load, run or extract this file."),
    WARNING: ("look-first", "Look before using", "Read the finding before using or sharing this file."),
    INFO: ("note", "Worth knowing", "No action needed."),
}


def rule_for(finding: Finding) -> tuple[str, str, str]:
    if finding.unchecked and finding.severity != DANGEROUS:
        # Not by its text: it can hold the name of an archive entry, which the archive's author chose.
        return next((rule_id, short, help_text) for rule_id, short, help_text, _ in RULES if rule_id == "not-checked")
    for rule_id, short, help_text, pattern in RULES:
        if pattern.search(finding.message):
            return rule_id, short, help_text
    return FALLBACK.get(finding.severity, FALLBACK[WARNING])


def _uri(label: str, path: str, base: Path | None) -> str:
    """Where the file is, relative to the repository root when it is inside it."""
    if "://" in label:
        return f"{label.rstrip('/')}/{path}"
    target = Path(label)
    file = target / path if os.path.isdir(target) else target
    if base is not None:
        try:
            return Path(os.path.relpath(file.resolve(), base.resolve())).as_posix()  # / even on Windows
        except ValueError:  # another drive on Windows
            pass
    return file.as_posix()


def build(label: str, outcome: Outcome, include_info: bool = False, base: Path | None = None) -> dict:
    """A SARIF log of every open and accepted finding; base is the folder URIs are relative to."""
    base = Path.cwd() if base is None else base
    rules: dict[str, dict] = {}
    results: list[dict] = []

    def add(path: str, finding: Finding, accepted: tuple[str, str] | None = None) -> None:
        if finding.severity == INFO and not include_info:
            return
        rule_id, short, help_text = rule_for(finding)
        rules.setdefault(
            rule_id,
            {
                "id": rule_id,
                "name": rule_id.replace("-", " ").title().replace(" ", ""),
                "shortDescription": {"text": short},
                "help": {"text": help_text},
                "helpUri": INFO_URI,
                "properties": {"security-severity": SECURITY_SEVERITY[finding.severity], "tags": ["security"]},
            },
        )
        uri = _uri(label, path, base)
        result: dict = {
            "ruleId": rule_id,
            "level": LEVELS[finding.severity],
            "message": {"text": finding.message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}}}],
            # Stable across runs, so GitHub tracks one alert per file and finding.
            "partialFingerprints": {
                "modeloathFinding/v1": hashlib.sha256(f"{uri}\0{without_facts(finding.message)}".encode()).hexdigest()
            },
        }
        if accepted:
            reason, until = accepted
            result["suppressions"] = [{"kind": "external", "status": "accepted", "justification": f"{reason} (until {until})"}]
        results.append(result)

    for path, findings in outcome.findings.items():
        for finding in findings:
            add(path, finding)
    for path, items in outcome.accepted.items():
        for item in items:
            add(path, item.finding, (item.rule.reason, item.rule.until.isoformat()))
    return {
        "$schema": SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "modeloath",
                        "version": __version__,
                        "informationUri": INFO_URI,
                        "rules": sorted(rules.values(), key=lambda r: r["id"]),
                    }
                },
                "results": results,
            }
        ],
    }


def write(path: str | os.PathLike[str], log: dict) -> None:
    Path(path).write_text(json.dumps(log, indent=2) + "\n", encoding="utf-8")
