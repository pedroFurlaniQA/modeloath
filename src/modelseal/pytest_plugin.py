"""pytest plugin: never run tests on AI artifacts that fail verification.

    pytest --modelseal-verify release/ --modelseal-pubkey keys/approver.pub \
           --modelseal-ledger evidence/runs.jsonl --modelseal-run-key keys/runner.key

1. Before any test is collected, every --modelseal-verify directory is checked
   against its signed manifest. If one fails, pytest stops and no test runs.
2. After the run, the directories are verified again. If a file changed
   while the tests were running, the session fails.
3. With --modelseal-ledger, a signed run report (artifacts, outcome, machine,
   time) is appended to a hash-chained ledger, including for refused runs.

The plugin does nothing unless --modelseal-verify (or the modelseal_verify ini
option) is given.
"""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from .attest import append_to_ledger, artifact_record, build_run_report, utc_now
from .cli import EXIT_AUTHENTICITY, EXIT_INTEGRITY, EXIT_USAGE, describe_report
from .errors import ModelSealError
from .hashing import load_hmac_key
from .keyless import SigstoreTrust
from .manifest import MANIFEST_NAME, read_envelope
from .signing import PASSPHRASE_ENV, Ed25519Trust, describe_signer, load_private_key, load_public_key
from .verify import VerifyReport, verify_directory

PLUGIN_NAME = "modelseal-session"


def pytest_addoption(parser: pytest.Parser) -> None:
    group = parser.getgroup("modelseal", "AI artifact integrity (modelseal)")
    group.addoption(
        "--modelseal-verify",
        action="append",
        default=[],
        metavar="DIR",
        help="verify DIR against its signed manifest before running tests (repeatable)",
    )
    group.addoption("--modelseal-pubkey", metavar="PATH", help="trusted public key of the approver")
    group.addoption(
        "--modelseal-cert-identity", metavar="ID", help="Sigstore keyless: identity that must have signed the manifests"
    )
    group.addoption("--modelseal-cert-oidc-issuer", metavar="URL", help="Sigstore keyless: OIDC issuer of that identity")
    group.addoption("--modelseal-ledger", metavar="PATH", help="append a signed run report to this ledger")
    group.addoption("--modelseal-run-key", metavar="PATH", help="private key that signs run reports")
    group.addoption("--modelseal-hmac-key", metavar="PATH", help="secret HMAC key, if the seal has sensitive files")
    parser.addini("modelseal_verify", "directories to verify before running tests", type="linelist", default=[])
    parser.addini("modelseal_pubkey", "trusted public key of the approver", default="")
    parser.addini("modelseal_cert_identity", "Sigstore identity that must have signed", default="")
    parser.addini("modelseal_cert_oidc_issuer", "OIDC issuer of the Sigstore identity", default="")
    parser.addini("modelseal_ledger", "ledger that receives signed run reports", default="")
    parser.addini("modelseal_run_key", "private key that signs run reports", default="")
    parser.addini("modelseal_hmac_key", "secret HMAC key for sensitive files", default="")


def _setting(config: pytest.Config, name: str, is_path: bool = True) -> Any:
    """Command-line option first, then ini value (paths resolved against the ini file)."""
    value = config.getoption(name)
    if value:
        return value
    value = config.getini(name)
    if not value or not is_path:
        return value
    base = config.inipath.parent if config.inipath else config.rootpath
    if isinstance(value, list):
        return [str(base / v) for v in value]
    return str(base / value)


def pytest_configure(config: pytest.Config) -> None:
    directories = _setting(config, "modelseal_verify")
    if not directories:
        return
    pubkey = _setting(config, "modelseal_pubkey")
    ledger = _setting(config, "modelseal_ledger")
    run_key = _setting(config, "modelseal_run_key")
    hmac_path = _setting(config, "modelseal_hmac_key")
    identity = _setting(config, "modelseal_cert_identity", is_path=False)
    issuer = _setting(config, "modelseal_cert_oidc_issuer", is_path=False)
    if pubkey and (identity or issuer):
        raise pytest.UsageError(
            "modelseal: use either --modelseal-pubkey or --modelseal-cert-identity/--modelseal-cert-oidc-issuer"
        )
    if not pubkey and not (identity and issuer):
        raise pytest.UsageError(
            "--modelseal-verify needs --modelseal-pubkey (the approver's public key), or "
            "--modelseal-cert-identity and --modelseal-cert-oidc-issuer (Sigstore keyless)"
        )
    if bool(ledger) != bool(run_key):
        raise pytest.UsageError("--modelseal-ledger and --modelseal-run-key must be used together")
    try:
        public_key = Ed25519Trust(load_public_key(pubkey)) if pubkey else SigstoreTrust(identity, issuer)
        passphrase = os.environ.get(PASSPHRASE_ENV)
        private_key = load_private_key(run_key, passphrase.encode() if passphrase else None) if run_key else None
        hmac_key = load_hmac_key(hmac_path) if hmac_path else None
    except ModelSealError as exc:
        raise pytest.UsageError(f"modelseal: {exc}") from exc
    config.pluginmanager.register(
        ModelSealSession([Path(d) for d in directories], public_key, ledger, private_key, hmac_key), PLUGIN_NAME
    )


def _describe_failure(directory: Path, report: VerifyReport) -> str:
    return "\n".join([f"  {directory}:"] + [f"    {line}" for line in describe_report(report)])


class ModelSealSession:
    def __init__(self, directories, public_key, ledger, run_key, hmac_key=None):
        self.directories: list[Path] = directories
        self.public_key = public_key
        self.ledger = ledger
        self.run_key = run_key
        self.hmac_key = hmac_key
        self.envelopes: dict[Path, dict[str, Any]] = {}
        self.before: dict[Path, VerifyReport] = {}
        self.after: dict[Path, VerifyReport] = {}
        self.counts: Counter[str] = Counter()
        self.refused = False
        self.started_at = utc_now()
        self.ledger_entry: dict[str, Any] | None = None

    # -- before the run --------------------------------------------------

    @pytest.hookimpl(tryfirst=True)
    def pytest_sessionstart(self, session: pytest.Session) -> None:
        self.started_at = utc_now()
        failures, exit_code = [], 0
        for directory in self.directories:
            try:
                envelope = read_envelope(directory / MANIFEST_NAME)
            except ModelSealError as exc:
                self._refuse(session, f"modelseal: {exc}", EXIT_USAGE)
            report = verify_directory(directory, envelope, self.public_key, self.hmac_key)
            self.envelopes[directory], self.before[directory] = envelope, report
            if not report.ok:
                failures.append(_describe_failure(directory, report))
                exit_code = max(exit_code, EXIT_AUTHENTICITY if not report.signature_valid else EXIT_INTEGRITY)
        if failures:
            self._refuse(session, "modelseal: refusing to run tests on unverified artifacts\n" + "\n".join(failures), exit_code)

    def _refuse(self, session: pytest.Session, message: str, code: int) -> None:
        # pytest skips sessionfinish when sessionstart aborts, so the evidence
        # of a refused run is written here, before exiting.
        self.refused = True
        self._append_run_report(session)
        pytest.exit(message, returncode=code)

    def pytest_report_header(self, config: pytest.Config) -> list[str]:
        lines = []
        for directory, envelope in self.envelopes.items():
            m = envelope["manifest"]
            lines.append(
                f"modelseal: {directory} verified ({m['file_count']} files, merkle "
                f"{m['merkle_root'][:16]}..., signed by {describe_signer(envelope['signature'])})"
            )
        return lines

    # -- during the run --------------------------------------------------

    def pytest_runtest_logreport(self, report: pytest.TestReport) -> None:
        if report.when == "call":
            self.counts[report.outcome] += 1
        elif report.failed:
            self.counts["errors"] += 1
        elif report.skipped and report.when == "setup":
            self.counts["skipped"] += 1

    # -- after the run ---------------------------------------------------

    def pytest_sessionfinish(self, session: pytest.Session, exitstatus: int) -> None:
        if not self.refused:
            for directory, envelope in self.envelopes.items():
                self.after[directory] = verify_directory(directory, envelope, self.public_key, self.hmac_key)
            if any(not r.ok for r in self.after.values()):
                session.exitstatus = pytest.ExitCode.TESTS_FAILED

        self._append_run_report(session)

    def _append_run_report(self, session: pytest.Session) -> None:
        if not self.ledger:
            return
        artifacts = [artifact_record(d, self.envelopes[d], self.before[d], self.after.get(d)) for d in self.envelopes]
        tests = (
            None
            if self.refused
            else {
                "passed": self.counts["passed"],
                "failed": self.counts["failed"],
                "skipped": self.counts["skipped"],
                "errors": self.counts["errors"],
                "exit_status": int(session.exitstatus),
            }
        )
        report = build_run_report(artifacts, tests, self.started_at, utc_now(), "refused" if self.refused else "completed")
        self.ledger_entry = append_to_ledger(self.ledger, report, self.run_key)

    def pytest_terminal_summary(self, terminalreporter) -> None:
        if not (self.after or self.ledger_entry):
            return
        terminalreporter.section("modelseal")
        for directory, report in self.after.items():
            if report.ok:
                terminalreporter.write_line(f"{directory}: unchanged during the run")
            else:
                terminalreporter.write_line(f"{directory}: CHANGED DURING THE RUN, session marked as failed", red=True)
                terminalreporter.write_line(_describe_failure(directory, report))
        if self.ledger_entry:
            r = self.ledger_entry["report"]
            terminalreporter.write_line(f"run report #{r['sequence']} ({r['status']}) appended to {self.ledger}")


@pytest.fixture
def modelseal_manifests(request: pytest.FixtureRequest) -> dict[str, dict[str, Any]]:
    """Signed manifests of the verified directories, keyed by directory.

    Lets a test record or assert exactly which artifacts it ran against.
    """
    session = request.config.pluginmanager.get_plugin(PLUGIN_NAME)
    if session is None:
        pytest.skip("modelseal verification is not enabled (--modelseal-verify)")
    return {str(d): env["manifest"] for d, env in session.envelopes.items()}
