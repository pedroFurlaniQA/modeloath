"""Freshness: a valid but old signed manifest (max age), or one older than one already accepted (rollback)."""

import json
from datetime import datetime, timedelta, timezone

import pytest

from modeloath.cli import EXIT_AUTHENTICITY, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, main
from modeloath.errors import ModelOathError
from modeloath.freshness import Freshness, parse_age, seen_dir
from modeloath.manifest import MANIFEST_NAME, build_manifest, write_envelope
from modeloath.signing import as_signer, save_public_key
from modeloath.verify import verify_directory

NOW = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)


def seal_at(root, key, when, created_at=None):
    """Seal root as if signed at `when` (the time is part of what is signed)."""
    manifest = build_manifest(root)
    manifest["created_at"] = created_at if created_at is not None else when.isoformat()
    envelope = {"manifest": manifest, "signature": as_signer(key).sign_block(manifest)}
    write_envelope(root / MANIFEST_NAME, envelope)
    return envelope


def verify(root, envelope, key, **policy):
    return verify_directory(root, envelope, key.public_key(), freshness=Freshness(now=NOW, **policy))


@pytest.fixture
def pub(tmp_path, private_key):
    path = tmp_path / "approver.pub"
    save_public_key(private_key.public_key(), path)
    return path


# -- max age ---------------------------------------------------------------


def test_recent_manifest_passes_max_age(model_dir, private_key):
    report = verify(model_dir, seal_at(model_dir, private_key, NOW - timedelta(days=2)), private_key, max_age=timedelta(days=30))
    assert report.ok and report.freshness_checked
    assert "signed 2 days ago" in report.freshness_notes[0]


def test_old_manifest_is_refused_although_signature_and_files_are_good(model_dir, private_key):
    report = verify(model_dir, seal_at(model_dir, private_key, NOW - timedelta(days=31)), private_key, max_age=timedelta(days=30))
    assert report.signature_valid and report.integrity_ok
    assert not report.ok
    assert "signed 31 days ago" in report.freshness_errors[0]


def test_changing_the_date_breaks_the_signature(model_dir, private_key):
    envelope = seal_at(model_dir, private_key, NOW - timedelta(days=90))
    envelope["manifest"]["created_at"] = NOW.isoformat()
    report = verify(model_dir, envelope, private_key, max_age=timedelta(days=30))
    assert not report.signature_valid and not report.ok


def test_future_dated_manifest_is_refused(model_dir, private_key):
    report = verify(model_dir, seal_at(model_dir, private_key, NOW + timedelta(hours=1)), private_key, max_age=timedelta(days=30))
    assert not report.ok and "in the future" in report.freshness_errors[0]


def test_small_clock_difference_is_allowed(model_dir, private_key):
    report = verify(
        model_dir, seal_at(model_dir, private_key, NOW + timedelta(minutes=2)), private_key, max_age=timedelta(days=1)
    )
    assert report.ok


@pytest.mark.parametrize("bad", ["", "yesterday", "2026-12-01T00:00:00"])
def test_missing_or_naive_time_is_refused(model_dir, private_key, bad):
    report = verify(model_dir, seal_at(model_dir, private_key, NOW, created_at=bad), private_key, max_age=timedelta(days=30))
    assert not report.ok and "no valid signed creation time" in report.freshness_errors[0]


def test_without_a_policy_old_manifests_still_pass(model_dir, private_key):
    envelope = seal_at(model_dir, private_key, NOW - timedelta(days=3650))
    report = verify_directory(model_dir, envelope, private_key.public_key())
    assert report.ok and not report.freshness_checked


@pytest.mark.parametrize(("text", "seconds"), [("90m", 5400), ("12h", 43200), ("30d", 2592000), ("2w", 1209600), ("45s", 45)])
def test_parse_age(text, seconds):
    assert parse_age(text).total_seconds() == seconds


@pytest.mark.parametrize("text", ["30", "d", "-1d", "0d", "1y", "", "1 day"])
def test_parse_age_rejects(text):
    with pytest.raises(ModelOathError):
        parse_age(text)


# -- no rollback -----------------------------------------------------------


def test_older_manifest_is_refused_after_a_newer_one(model_dir, private_key):
    old = seal_at(model_dir, private_key, NOW - timedelta(days=10))
    new = seal_at(model_dir, private_key, NOW - timedelta(days=1))
    assert verify(model_dir, new, private_key, no_rollback=True).ok
    report = verify(model_dir, old, private_key, no_rollback=True)
    assert report.signature_valid and report.integrity_ok and not report.ok
    assert "rollback" in report.freshness_errors[0]


def test_first_manifest_is_accepted_and_said_so(model_dir, private_key):
    report = verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True)
    assert report.ok and "first manifest seen" in report.freshness_notes[0]


def test_same_and_newer_manifests_pass(model_dir, private_key):
    first = seal_at(model_dir, private_key, NOW - timedelta(days=5))
    assert verify(model_dir, first, private_key, no_rollback=True).ok
    again = verify(model_dir, first, private_key, no_rollback=True)
    assert again.ok and "same manifest" in again.freshness_notes[0]
    newer = verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True)
    assert newer.ok and "newer than" in newer.freshness_notes[0]


def test_a_different_manifest_with_the_same_time_is_refused(model_dir, private_key):
    when = NOW - timedelta(days=1)
    assert verify(model_dir, seal_at(model_dir, private_key, when), private_key, no_rollback=True).ok
    (model_dir / "data" / "train.csv").write_text("text,label\nother,0\n")
    report = verify(model_dir, seal_at(model_dir, private_key, when), private_key, no_rollback=True)
    assert not report.ok and "same time" in report.freshness_errors[0]


def test_a_failed_verification_is_not_remembered(model_dir, private_key):
    new = seal_at(model_dir, private_key, NOW)
    (model_dir / "data" / "train.csv").write_text("tampered\n")
    assert not verify(model_dir, new, private_key, no_rollback=True).ok
    assert not list(seen_dir().glob("*.json"))


def test_a_rejected_old_manifest_does_not_replace_the_record(model_dir, private_key):
    old = seal_at(model_dir, private_key, NOW - timedelta(days=10))
    new = seal_at(model_dir, private_key, NOW)
    assert verify(model_dir, new, private_key, no_rollback=True).ok
    assert not verify(model_dir, old, private_key, no_rollback=True).ok
    assert not verify(model_dir, old, private_key, no_rollback=True).ok


def test_records_are_kept_per_signer(model_dir, private_key, other_private_key):
    assert verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True).ok
    older_by_other = seal_at(model_dir, other_private_key, NOW - timedelta(days=3))
    assert verify(model_dir, older_by_other, other_private_key, no_rollback=True).ok


def test_records_are_kept_per_directory_unless_named(tmp_path, model_dir, private_key):
    import shutil

    copy = tmp_path / "copy"
    shutil.copytree(model_dir, copy)
    assert verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True).ok
    old = seal_at(copy, private_key, NOW - timedelta(days=3))
    assert verify(copy, old, private_key, no_rollback=True).ok  # another directory: its own record
    new = seal_at(model_dir, private_key, NOW)
    assert verify(model_dir, new, private_key, no_rollback=True, name="release").ok
    assert not verify(copy, old, private_key, no_rollback=True, name="release").ok


def test_forged_record_is_refused_not_ignored(model_dir, private_key):
    old = seal_at(model_dir, private_key, NOW - timedelta(days=10))
    assert verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True).ok
    (record,) = seen_dir().glob("*.json")
    data = json.loads(record.read_text(encoding="utf-8"))
    data["created_at"] = (NOW - timedelta(days=30)).isoformat()  # pretend only an older one was seen
    record.write_text(json.dumps(data), encoding="utf-8")
    report = verify(model_dir, old, private_key, no_rollback=True)
    assert not report.ok and "damaged or was not written on this machine" in report.freshness_errors[0]


def test_record_signed_with_another_key_is_refused(model_dir, private_key, tmp_path, monkeypatch):
    assert verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True).ok
    monkeypatch.setenv("MODELOATH_SEEN_KEY", str(tmp_path / "another.key"))
    report = verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True)
    assert not report.ok and "damaged" in report.freshness_errors[0]


@pytest.mark.parametrize("content", ["", "{", "[]", '{"signer": 1}'])
def test_broken_record_is_refused(model_dir, private_key, content):
    envelope = seal_at(model_dir, private_key, NOW)
    assert verify(model_dir, envelope, private_key, no_rollback=True).ok
    (record,) = seen_dir().glob("*.json")
    record.write_text(content, encoding="utf-8")
    assert not verify(model_dir, envelope, private_key, no_rollback=True).ok


def test_record_moved_to_another_directory_is_refused(tmp_path, model_dir, private_key):
    import shutil

    copy = tmp_path / "copy"
    shutil.copytree(model_dir, copy)
    assert verify(model_dir, seal_at(model_dir, private_key, NOW - timedelta(days=5)), private_key, no_rollback=True).ok
    assert verify(copy, seal_at(copy, private_key, NOW), private_key, no_rollback=True).ok
    records = sorted(seen_dir().glob("*.json"), key=lambda p: p.stat().st_mtime)
    shutil.copy(records[0], records[1])  # the copy's record now says only the older one was seen
    old = seal_at(copy, private_key, NOW - timedelta(days=5))
    assert not verify(copy, old, private_key, no_rollback=True).ok


# -- command line ----------------------------------------------------------


def test_cli_max_age(model_dir, private_key, pub, capsys):
    seal_at(model_dir, private_key, datetime.now(timezone.utc) - timedelta(days=40))
    assert main(["verify", str(model_dir), "--pubkey", str(pub)]) == EXIT_OK
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--max-age", "60d"]) == EXIT_OK
    assert "freshness : OK (signed 40 days ago" in capsys.readouterr().out
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--max-age", "30d"]) == EXIT_AUTHENTICITY
    out = capsys.readouterr().out
    assert "freshness : FAIL" in out and "at most 30 days is allowed" in out and "RESULT: FAIL" in out


def test_cli_no_rollback(model_dir, private_key, pub, capsys):
    now = datetime.now(timezone.utc)
    old = seal_at(model_dir, private_key, now - timedelta(days=3))
    seal_at(model_dir, private_key, now - timedelta(hours=1))
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--no-rollback"]) == EXIT_OK
    assert "first manifest seen" in capsys.readouterr().out
    write_envelope(model_dir / MANIFEST_NAME, old)
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--no-rollback", "--json"]) == EXIT_AUTHENTICITY
    report = json.loads(capsys.readouterr().out)
    assert report["signature_valid"] and report["integrity_ok"] and not report["ok"]
    assert "rollback" in report["freshness_errors"][0]


def test_cli_json_has_freshness(model_dir, private_key, pub, capsys):
    seal_at(model_dir, private_key, datetime.now(timezone.utc) - timedelta(days=40))
    capsys.readouterr()
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--max-age", "30d", "--json"]) == EXIT_AUTHENTICITY
    report = json.loads(capsys.readouterr().out)
    assert report["signature_valid"] and report["integrity_ok"]
    assert report["fresh_ok"] is False and report["ok"] is False and report["created_at"]


def test_cli_tampering_still_reports_integrity(model_dir, private_key, pub):
    seal_at(model_dir, private_key, datetime.now(timezone.utc))
    (model_dir / "data" / "train.csv").write_text("tampered\n")
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--max-age", "30d"]) == EXIT_INTEGRITY


def test_cli_summary_has_freshness_row(model_dir, private_key, pub, tmp_path):
    seal_at(model_dir, private_key, datetime.now(timezone.utc) - timedelta(days=40))
    summary = tmp_path / "summary.md"
    main(["verify", str(model_dir), "--pubkey", str(pub), "--max-age", "30d", "--summary-file", str(summary)])
    assert "| Freshness | `FAIL` |" in summary.read_text(encoding="utf-8")


@pytest.mark.parametrize("args", [["--max-age", "soon"], ["--rollback-name", "x"]])
def test_cli_bad_freshness_arguments(model_dir, private_key, pub, args):
    seal_at(model_dir, private_key, datetime.now(timezone.utc))
    assert main(["verify", str(model_dir), "--pubkey", str(pub), *args]) == EXIT_USAGE


def test_watch_refuses_a_stale_manifest(model_dir, private_key, pub, capsys):
    seal_at(model_dir, private_key, datetime.now(timezone.utc) - timedelta(days=40))
    code = main(["watch", str(model_dir), "--pubkey", str(pub), "--max-age", "30d", "--duration", "0.1"])
    assert code == EXIT_AUTHENTICITY
    assert "initial verification FAILED" in capsys.readouterr().out


def test_pytest_plugin_refuses_a_stale_manifest(pytester, model_dir, private_key, pub):
    seal_at(model_dir, private_key, datetime.now(timezone.utc) - timedelta(days=40))
    pytester.makepyfile("def test_ok():\n    assert True\n")
    base = ["--modeloath-verify", str(model_dir), "--modeloath-pubkey", str(pub)]
    assert pytester.runpytest(*base, "--modeloath-max-age", "60d").ret == 0
    result = pytester.runpytest(*base, "--modeloath-max-age", "30d")
    assert result.ret == EXIT_AUTHENTICITY
    result.stdout.fnmatch_lines(["*freshness: the manifest was signed 40 days ago*"])


def test_pytest_plugin_no_rollback(pytester, model_dir, private_key, pub):
    now = datetime.now(timezone.utc)
    old = seal_at(model_dir, private_key, now - timedelta(days=3))
    seal_at(model_dir, private_key, now)
    pytester.makepyfile("def test_ok():\n    assert True\n")
    base = ["--modeloath-verify", str(model_dir), "--modeloath-pubkey", str(pub), "--modeloath-no-rollback"]
    assert pytester.runpytest(*base).ret == 0
    write_envelope(model_dir / MANIFEST_NAME, old)
    result = pytester.runpytest(*base)
    assert result.ret == EXIT_AUTHENTICITY
    result.stdout.fnmatch_lines(["*rollback*"])


def test_two_runs_at_once_never_move_the_record_back(model_dir, private_key):
    """Run A checks an older manifest while run B accepts a newer one: A must not record its older one."""
    from modeloath import freshness

    policy = Freshness(no_rollback=True, now=NOW)
    signer = verify(model_dir, seal_at(model_dir, private_key, NOW - timedelta(days=20)), private_key).signer_key_id
    old = seal_at(model_dir, private_key, NOW - timedelta(days=10))["manifest"]
    pending = freshness.check(old, policy, signer, model_dir)  # A: nothing recorded yet, so it passes
    assert not pending.errors
    assert verify(model_dir, seal_at(model_dir, private_key, NOW), private_key, no_rollback=True).ok  # B
    freshness.remember(old, pending, policy, signer, model_dir)  # A finishes last
    assert not verify(
        model_dir, {"manifest": old, "signature": as_signer(private_key).sign_block(old)}, private_key, no_rollback=True
    ).ok
