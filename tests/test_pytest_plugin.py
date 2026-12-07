"""The pytest plugin, exercised by running inner pytest sessions with pytester."""

import json
from pathlib import Path

import pytest

from modelseal.attest import verify_ledger
from modelseal.cli import EXIT_AUTHENTICITY, EXIT_INTEGRITY
from modelseal.manifest import MANIFEST_NAME, seal_directory, write_envelope
from modelseal.signing import save_private_key, save_public_key

PASSING_TEST = """
def test_ok():
    assert True
"""


@pytest.fixture
def setup(tmp_path, model_dir, private_key, other_private_key, monkeypatch):
    """Sealed release + approver public key + runner key pair, as files."""
    monkeypatch.delenv("MODELSEAL_KEY_PASSPHRASE", raising=False)
    write_envelope(model_dir / MANIFEST_NAME, seal_directory(model_dir, private_key))
    keys = tmp_path / "keys"
    keys.mkdir()
    save_public_key(private_key.public_key(), keys / "approver.pub")
    save_private_key(other_private_key, keys / "runner.key", None)
    return {
        "release": model_dir,
        "approver_pub": keys / "approver.pub",
        "runner_key": keys / "runner.key",
        "runner_public": other_private_key.public_key(),
        "ledger": tmp_path / "evidence" / "runs.jsonl",
    }


def gate_args(s, ledger=False):
    args = ["--modelseal-verify", str(s["release"]), "--modelseal-pubkey", str(s["approver_pub"])]
    if ledger:
        args += ["--modelseal-ledger", str(s["ledger"]), "--modelseal-run-key", str(s["runner_key"])]
    return args


def ledger_reports(path: Path):
    return [json.loads(line)["report"] for line in path.read_text(encoding="utf-8").splitlines()]


def test_plugin_is_inert_without_options(pytester):
    pytester.makepyfile(PASSING_TEST)
    result = pytester.runpytest()
    result.assert_outcomes(passed=1)
    out = result.stdout.str()
    assert "modelseal:" not in out and "= modelseal =" not in out


def test_verified_release_runs_tests(pytester, setup):
    pytester.makepyfile(PASSING_TEST)
    result = pytester.runpytest(*gate_args(setup))
    result.assert_outcomes(passed=1)
    result.stdout.fnmatch_lines(["modelseal: * verified (5 files, merkle *, signed by *)", "*unchanged during the run*"])


def test_tampered_release_blocks_all_tests(pytester, setup):
    (setup["release"] / "data" / "train.csv").write_bytes(b"poisoned\n")
    pytester.makepyfile(PASSING_TEST)
    result = pytester.runpytest(*gate_args(setup))
    assert result.ret == EXIT_INTEGRITY
    result.stdout.fnmatch_lines(["*refusing to run tests on unverified artifacts*", "*modified: data/train.csv*"])
    assert "1 passed" not in result.stdout.str()


def test_untrusted_signer_blocks_tests(pytester, setup, other_private_key):
    write_envelope(setup["release"] / MANIFEST_NAME, seal_directory(setup["release"], other_private_key))
    pytester.makepyfile(PASSING_TEST)
    assert pytester.runpytest(*gate_args(setup)).ret == EXIT_AUTHENTICITY


def test_change_during_run_fails_session(pytester, setup):
    target = setup["release"] / "data" / "eval.jsonl"
    pytester.makepyfile(f"""
        def test_that_tampers():
            open(r"{target}", "ab").write(b"extra row\\n")
    """)
    result = pytester.runpytest(*gate_args(setup))
    result.assert_outcomes(passed=1)  # the test itself passed...
    assert result.ret == pytest.ExitCode.TESTS_FAILED  # ...but the session fails
    result.stdout.fnmatch_lines(["*CHANGED DURING THE RUN*", "*modified: data/eval.jsonl*"])


def test_ledger_records_completed_run(pytester, setup):
    pytester.makepyfile("""
        import pytest
        def test_a(): pass
        def test_b(): assert False
        @pytest.mark.skip
        def test_c(): pass
    """)
    pytester.runpytest(*gate_args(setup, ledger=True))
    (report,) = ledger_reports(setup["ledger"])
    assert report["status"] == "completed"
    assert report["tests"] == {"passed": 1, "failed": 1, "skipped": 1, "errors": 0, "exit_status": 1}
    (artifact,) = report["artifacts"]
    assert artifact["verified_before"] and artifact["verified_after"]
    assert artifact["file_count"] == 5 and len(artifact["merkle_root"]) == 64
    assert verify_ledger(setup["ledger"], setup["runner_public"]).ok


def test_ledger_records_refused_run(pytester, setup):
    (setup["release"] / "data" / "train.csv").write_bytes(b"poisoned\n")
    pytester.makepyfile(PASSING_TEST)
    pytester.runpytest(*gate_args(setup, ledger=True))
    (report,) = ledger_reports(setup["ledger"])
    assert report["status"] == "refused" and report["tests"] is None
    assert report["artifacts"][0]["verified_before"] is False


def test_ledger_chains_across_runs(pytester, setup):
    pytester.makepyfile(PASSING_TEST)
    for _ in range(3):
        pytester.runpytest(*gate_args(setup, ledger=True))
    assert [r["sequence"] for r in ledger_reports(setup["ledger"])] == [0, 1, 2]
    assert verify_ledger(setup["ledger"], setup["runner_public"]).ok


def test_fixture_exposes_manifests(pytester, setup):
    pytester.makepyfile("""
        def test_cite(modelseal_manifests):
            (m,) = modelseal_manifests.values()
            assert m["file_count"] == 5
    """)
    pytester.runpytest(*gate_args(setup)).assert_outcomes(passed=1)


def test_fixture_skips_without_gate(pytester):
    pytester.makepyfile("def test_cite(modelseal_manifests): pass")
    pytester.runpytest().assert_outcomes(skipped=1)


def test_ini_configuration(pytester, setup):
    pytester.makeini(f"""
        [pytest]
        modelseal_verify = {setup["release"]}
        modelseal_pubkey = {setup["approver_pub"]}
    """)
    pytester.makepyfile(PASSING_TEST)
    result = pytester.runpytest()
    result.assert_outcomes(passed=1)
    result.stdout.fnmatch_lines(["modelseal: * verified*"])


@pytest.mark.parametrize(
    "extra,message",
    [
        ([], "needs --modelseal-pubkey"),
        (["--modelseal-pubkey", "missing.pub"], "cannot load public key"),
    ],
)
def test_usage_errors(pytester, setup, extra, message):
    pytester.makepyfile(PASSING_TEST)
    result = pytester.runpytest("--modelseal-verify", str(setup["release"]), *extra)
    assert result.ret == pytest.ExitCode.USAGE_ERROR
    result.stderr.fnmatch_lines([f"*{message}*"])


def test_ledger_requires_run_key(pytester, setup):
    pytester.makepyfile(PASSING_TEST)
    result = pytester.runpytest(*gate_args(setup), "--modelseal-ledger", str(setup["ledger"]))
    assert result.ret == pytest.ExitCode.USAGE_ERROR


def test_demo_example_is_intact():
    """The committed, sealed demo must always verify (guards line endings, edits)."""
    from modelseal.manifest import read_envelope
    from modelseal.signing import load_public_key
    from modelseal.verify import verify_directory

    examples = Path(__file__).resolve().parent.parent / "examples"
    release = examples / "demo-release"
    report = verify_directory(release, read_envelope(release / MANIFEST_NAME), load_public_key(examples / "keys" / "demo.pub"))
    assert report.ok, report.to_dict()
