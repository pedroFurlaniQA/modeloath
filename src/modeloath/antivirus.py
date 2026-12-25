"""Ask the antivirus already installed on this machine about files (--antivirus).

modeloath has no malware signatures. This runs a program that does: Microsoft
Defender on Windows, ClamAV (clamscan) elsewhere. Nothing is installed, and
modeloath itself sends nothing anywhere.

Only an explicit "nothing found" counts as one. An error, a time limit, an
answer that is not understood or a file the antivirus skipped is reported as
not checked, and the run fails. "Nothing found" never removes a finding.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path

from .findings import DANGEROUS, WARNING, Finding, printable

TIMEOUT = 3600  # seconds, for one run of the antivirus
Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]

# Absolute paths only: a program found through PATH could be anyone's.
CLAMSCAN = ("/usr/bin/clamscan", "/usr/local/bin/clamscan", "/opt/homebrew/bin/clamscan", "/opt/local/bin/clamscan")
CLAMSCAN_OPTIONS = (
    "--stdout",
    "--no-summary",
    "--recursive",
    "--max-dir-recursion=1000",
    "--follow-file-symlinks=0",
    "--follow-dir-symlinks=0",
    # Without this, a file past the limits passes as OK.
    "--alert-exceeds-max=yes",
    "--max-filesize=2000M",
    "--max-scansize=4000M",
)
_LIMIT = "Heuristics.Limits.Exceeded"
_BATCH = 200  # files named in one clamscan command


@dataclass
class Report:
    """What the antivirus said. Paths are the ones it was given, resolved."""

    engine: str = ""
    version: str = ""
    database: str = ""
    findings: dict[str, list[Finding]] = field(default_factory=dict)
    # About the whole run: it failed, or it named a file that was not asked about.
    general: list[Finding] = field(default_factory=list)

    def add(self, path: str, finding: Finding) -> None:
        items = self.findings.setdefault(path, [])
        if finding not in items:
            items.append(finding)

    @property
    def status(self) -> str:
        found = [f for items in [*self.findings.values(), self.general] for f in items]
        if any(f.severity == DANGEROUS for f in found):
            return "detected"
        return "not-checked" if found else "nothing-found"

    def to_dict(self) -> dict[str, str]:
        return {"engine": self.engine, "version": self.version, "database": self.database, "status": self.status}

    def summary(self) -> str:
        name = self.engine or "The antivirus"
        details = ", ".join(x for x in (self.version, f"signatures {self.database}" if self.database else "") if x)
        said = {
            "detected": "reports malware",
            "not-checked": "did not check everything",
            "nothing-found": "found nothing it knows",
        }[self.status]
        return printable(f"{name}{f' ({details})' if details else ''} {said}.", keep_newlines=False)


def not_checked(why: str) -> Finding:
    return Finding(WARNING, f"not checked by the antivirus: {why}", unchecked=True)


def _malware(engine: str, name: str) -> Finding:
    return Finding(DANGEROUS, f"{engine} reports malware: {name}")


def scan(targets: Iterable[str | Path], files: Iterable[str | Path], runner: Runner = subprocess.run) -> Report:
    """Ask about targets (files or folders); files are those inside them that need an answer."""
    wanted = [os.path.realpath(t) for t in targets]
    expected = {os.path.normcase(p): p for p in (os.path.realpath(f) for f in files)}
    return _defender(wanted, expected, runner) if sys.platform == "win32" else _clamav(wanted, expected, runner)


def _run(runner: Runner, command: list[str]) -> tuple[int, str] | str:
    """(exit code, output), or why there is none."""
    try:
        done = runner(
            command,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=TIMEOUT,
            cwd=os.path.dirname(command[0]),  # never the folder being checked
        )
    except subprocess.TimeoutExpired:
        return f"it took more than {TIMEOUT // 60} minutes"
    except OSError as exc:
        return f"it could not be started ({type(exc).__name__})"
    output = done.stdout or b""
    return done.returncode, output.decode("utf-8", "replace") if sys.platform == "win32" else os.fsdecode(output)


# --------------------------------------------------------------------------
# Microsoft Defender
# --------------------------------------------------------------------------

_DEFENDER = "Microsoft Defender"
_NOTHING = re.compile(r"\bfound no threats\b")
_THREAT = re.compile(r"^\s*Threat\s*:\s*(\S.*?)\s*$")
_RESOURCE = re.compile(r"^\s*[A-Za-z]+\s*:\s*((?:\\\\\?\\)?[A-Za-z]:\\.*?|\\\\.*?)\s*$")


def _registry(key: str, value: str) -> object:
    """A value only an administrator can change, unlike an environment variable."""
    if sys.platform != "win32":
        return None
    import winreg

    try:
        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\Windows Defender{key}", 0, access) as opened:
            return winreg.QueryValueEx(opened, value)[0]
    except OSError:
        return None


def _defender_program() -> str | None:
    folder = _registry("", "InstallLocation")
    program = os.path.join(folder, "MpCmdRun.exe") if isinstance(folder, str) and os.path.isabs(folder) else ""
    return program if program and os.path.isfile(program) else None


def _defender_database() -> str:
    version = _registry(r"\Signature Updates", "AVSignatureVersion")
    updated = _registry(r"\Signature Updates", "SignaturesLastUpdated")
    if not isinstance(version, str):
        return ""
    if not isinstance(updated, bytes) or len(updated) != 8:
        return version
    try:
        # A FILETIME: tenths of a microsecond since 1601.
        when = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=int.from_bytes(updated, "little") // 10)
    except OverflowError:
        return version
    return f"{version} of {when.date().isoformat()}"


def _defender(targets: list[str], expected: dict[str, str], runner: Runner) -> Report:
    report = Report(_DEFENDER)
    program = _defender_program()
    if program is None:
        report.general.append(not_checked("Microsoft Defender was not found on this computer"))
        return report
    report.version = str(_registry(r"\Signature Updates", "EngineVersion") or "")
    report.database = _defender_database()
    for target in targets:
        # -DisableRemediation: report only, delete nothing, and look in excluded folders too.
        answer = _run(runner, [program, "-Scan", "-ScanType", "3", "-File", target, "-DisableRemediation", "-ReturnHR"])
        if isinstance(answer, str):
            _about(report, target, expected, not_checked(answer))
            continue
        code, output = answer
        detected = _defender_threats(report, target, expected, output)
        # The exit code alone cannot say it: 2 is both "malware found" and "the scan failed".
        if not detected and (code != 0 or not _NOTHING.search(output) or "skipped" in _after_paths(output, target)):
            _about(report, target, expected, not_checked(f"Microsoft Defender did not finish (code {code & 0xFFFFFFFF:#x})"))
    return report


def _after_paths(output: str, target: str) -> str:
    """The output without the path it repeats, whose name could hold any word."""
    return output.replace(target, "").lower()


def _defender_threats(report: Report, target: str, expected: dict[str, str], output: str) -> bool:
    """Add what the list of detected threats says; True when it names any."""
    name, placed, any_threat = "", True, False

    def close() -> None:
        if name and not placed:
            _about(report, target, expected, _malware(_DEFENDER, name))

    for line in output.splitlines():
        threat = _THREAT.match(line)
        if threat:
            close()
            name, placed, any_threat = threat.group(1), False, True
            continue
        resource = _RESOURCE.match(line)
        if name and resource:
            path = resource.group(1).removeprefix("\\\\?\\").split("->")[0]
            known = expected.get(os.path.normcase(path))
            if known is not None:
                report.add(known, _malware(_DEFENDER, name))
                placed = True
    close()
    counted = re.search(r"\bfound ([1-9]\d*) threats?\b", output.replace(target, ""))
    if counted and not any_threat:
        _about(report, target, expected, _malware(_DEFENDER, "it did not say which"))
        any_threat = True
    return any_threat


def _about(report: Report, target: str, expected: dict[str, str], finding: Finding) -> None:
    """Attach a finding to the target when it is one of the files, else to the whole run."""
    known = expected.get(os.path.normcase(target))
    if known is not None:
        report.add(known, finding)
    elif finding not in report.general:
        report.general.append(finding)


# --------------------------------------------------------------------------
# ClamAV
# --------------------------------------------------------------------------


def _clamav(targets: list[str], expected: dict[str, str], runner: Runner) -> Report:
    report = Report("ClamAV")
    program = next((p for p in CLAMSCAN if os.path.isfile(p)), None)
    if program is None:
        report.general.append(
            not_checked("ClamAV was not found on this computer (install it, then run freshclam to get its signatures)")
        )
        return report
    version = _run(runner, [program, "--version"])
    if not isinstance(version, str):
        # ClamAV 1.4.3/27800/Mon Dec 21 08:25:22 2026; without signatures, only the first part.
        parts = version[1].strip().split("/", 2)
        report.version = parts[0].removeprefix("ClamAV").strip()
        report.database = " of ".join(parts[1:])

    answers: dict[str, set[str]] = {}
    for start in range(0, len(targets), _BATCH):
        answer = _run(runner, [program, *CLAMSCAN_OPTIONS, "--", *targets[start : start + _BATCH]])
        if isinstance(answer, str):
            report.general.append(not_checked(answer))
            return report
        code, output = answer
        detected = False
        for line in output.split("\n"):
            path, colon, said = line.rpartition(": ")
            if not colon:
                continue
            answers.setdefault(path, set()).add(said)
            if said.endswith(" FOUND"):
                detected = True
                if not said.startswith(_LIMIT) and path not in expected:
                    report.general.append(_malware("ClamAV", f"{said.removesuffix(' FOUND')} in {path}"))
        if code not in (0, 1):
            report.general.append(not_checked(f"clamscan failed (code {code}); are its signatures installed? Run freshclam"))
        elif code == 1 and not detected:
            report.general.append(_malware("ClamAV", "it did not say which"))

    # The exit code does not mention a file that clamscan skipped: every file needs its own answer.
    for path in expected.values():
        said = answers.get(path, set())
        for one in sorted(said):
            if one.endswith(" FOUND") and not one.startswith(_LIMIT):
                report.add(path, _malware("ClamAV", one.removesuffix(" FOUND")))
        if any(one.startswith(_LIMIT) for one in said):
            report.add(path, not_checked("it is past the limits of ClamAV (2 GB for a file)"))
        elif (not said or not said <= {"OK", "Empty file"}) and path not in report.findings and not _failed(report):
            report.add(path, not_checked("ClamAV gave no result for this file"))
    return report


def _failed(report: Report) -> bool:
    """True when the whole run was already reported as not checked: no need to say it for each file."""
    return any(f.unchecked for f in report.general)
