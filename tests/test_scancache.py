"""The results cache: unchanged files are not checked again, and nothing can make it hide a finding."""

from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path

import pytest

from modeloath import ai, scancache
from modeloath.cli import main
from modeloath.findings import DANGEROUS, WARNING, Finding

PAYLOAD = b"\x80\x02cos\nsystem\nX\x06\x00\x00\x00echo x\x85R."
CLEAN = b"\x80\x02}q\x00X\x01\x00\x00\x00aK\x01s."  # {"a": 1}


@pytest.fixture
def models(tmp_path):
    folder = tmp_path / "models"
    folder.mkdir()
    (folder / "evil.pkl").write_bytes(PAYLOAD)
    (folder / "clean.pkl").write_bytes(CLEAN)
    return folder


@pytest.fixture
def checks(monkeypatch):
    """Counts the real checks, so a test can tell a reused result from a new check."""
    done: list[str] = []
    real = ai.scan_file

    def counting(path, name=None):
        done.append(Path(path).name)
        return real(path, name)

    monkeypatch.setattr(ai, "scan_file", counting)
    return done


def check_json(capsys, *args) -> dict:
    capsys.readouterr()
    main(["check", "--json", *args])
    return json.loads(capsys.readouterr().out)


def entries() -> list[Path]:
    return sorted(scancache.cache_dir().rglob("*.json"))


# ------------------------------------------------------------------ reuse


def test_an_unchanged_folder_is_not_checked_again(models, checks, capsys):
    first = check_json(capsys, str(models))
    assert sorted(checks) == ["clean.pkl", "evil.pkl"] and first["from_cache"] == 0
    second = check_json(capsys, str(models))
    assert sorted(checks) == ["clean.pkl", "evil.pkl"], "nothing was checked the second time"
    assert second["from_cache"] == 2
    assert {k: v for k, v in second.items() if k != "from_cache"} == {k: v for k, v in first.items() if k != "from_cache"}
    assert second["verdict"] == "do-not-use" and "evil.pkl" in second["danger"]


def test_the_report_says_results_were_reused(models, capsys):
    main(["check", str(models)])
    assert "CACHE" not in capsys.readouterr().out
    main(["check", str(models)])
    out = capsys.readouterr().out
    assert "CACHE" in out and "2 files unchanged" in out and "--no-cache" in out
    main(["scan", str(models)])
    assert "cache     : 2 files unchanged" in capsys.readouterr().out


def test_a_changed_file_is_checked_again(models, checks, capsys):
    """The attack the cache must never allow: a file checked clean, then swapped for a harmful one."""
    check_json(capsys, str(models))
    (models / "clean.pkl").write_bytes(PAYLOAD)  # same name, new bytes
    second = check_json(capsys, str(models))
    assert checks.count("clean.pkl") == 2
    assert "clean.pkl" in second["danger"]


def test_a_change_that_keeps_the_size_and_time_is_still_seen(models, checks, capsys):
    target = models / "clean.pkl"
    check_json(capsys, str(models))
    st = target.stat()
    swapped = bytearray(CLEAN)
    swapped[-3] = ord("b")  # {"b": 1}: same size
    target.write_bytes(bytes(swapped))
    os.utime(target, ns=(st.st_atime_ns, st.st_mtime_ns))  # and the same modification time
    check_json(capsys, str(models))
    assert checks.count("clean.pkl") == 2


def test_the_same_bytes_under_another_name_are_checked_again(models, checks, capsys):
    """Some checks look at the name: a pickle called .txt is a disguised file."""
    check_json(capsys, str(models))
    shutil.copy(models / "evil.pkl", models / "notes.txt")
    result = check_json(capsys, str(models))
    assert "notes.txt" in checks
    assert "notes.txt" in result["danger"]


def test_another_version_of_the_checks_does_not_reuse_results(models, checks, capsys, monkeypatch):
    check_json(capsys, str(models))
    monkeypatch.setitem(scancache._state, "fingerprint", "0" * 64)  # as if modeloath's code had changed
    assert check_json(capsys, str(models))["from_cache"] == 0
    assert len(checks) == 4


def test_the_fingerprint_covers_the_checks_code():
    """Any change to modeloath's code, even unreleased, means a different fingerprint."""
    package = Path(scancache.__file__).parent
    assert (package / "ai.py").is_file() and (package / "content.py").is_file()
    assert len(scancache.fingerprint()) == 64


# ------------------------------------------------------------------ attacks on the cache


def _entry_for(models: Path, name: str) -> Path:
    file = models / name
    entry = scancache._entry_file(scancache._entry_id(file, name, scancache.sha256_file(file)))
    assert entry.is_file()
    return entry


def test_a_forged_clean_entry_is_ignored(models, checks, capsys):
    check_json(capsys, str(models))
    evil = _entry_for(models, "evil.pkl")
    data = json.loads(evil.read_text())
    evil.write_text(json.dumps({"findings": [], "mac": data["mac"]}))  # same signature, findings removed
    result = check_json(capsys, str(models))
    assert "evil.pkl" in result["danger"] and checks.count("evil.pkl") == 2


def test_a_clean_entry_copied_over_another_file_is_ignored(models, checks, capsys):
    """A valid entry is bound to its own file: moving the clean file's entry to the harmful one fails."""
    check_json(capsys, str(models))
    shutil.copy(_entry_for(models, "clean.pkl"), _entry_for(models, "evil.pkl"))
    result = check_json(capsys, str(models))
    assert "evil.pkl" in result["danger"] and checks.count("evil.pkl") == 2


def test_a_cache_signed_with_another_key_is_not_trusted(models, checks, capsys, monkeypatch, tmp_path):
    """A cache folder restored or shared from elsewhere: its entries do not verify here."""
    check_json(capsys, str(models))
    monkeypatch.setenv(scancache.ENV_KEY, str(tmp_path / "another-machine.key"))
    result = check_json(capsys, str(models))
    assert result["from_cache"] == 0 and len(checks) == 4
    assert "evil.pkl" in result["danger"]


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        '{"findings": [["dangerous"]], "mac": "x"}',
        '{"findings": [["fine", "x"]], "mac": "x"}',
        '{"findings": "nothing"}',
        "[]",
    ],
)
def test_a_broken_entry_means_the_file_is_checked(models, checks, capsys, content):
    check_json(capsys, str(models))
    _entry_for(models, "evil.pkl").write_text(content)
    assert "evil.pkl" in check_json(capsys, str(models))["danger"]
    assert checks.count("evil.pkl") == 2


def test_a_broken_key_turns_the_cache_off_not_the_check(models, checks, capsys):
    key = scancache.key_path()
    key.parent.mkdir(parents=True)
    key.write_bytes(b"short")
    for _ in range(2):
        assert "evil.pkl" in check_json(capsys, str(models))["danger"]
    assert len(checks) == 4 and not entries()


def test_the_key_is_kept_apart_from_the_cache(models, capsys):
    check_json(capsys, str(models))
    key = scancache.key_path()
    assert key.is_file() and len(key.read_bytes()) == 32
    assert scancache.cache_dir() not in key.parents and scancache.cache_dir().parent not in key.parents


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_only_the_user_can_read_the_key(models, capsys):
    check_json(capsys, str(models))
    assert scancache.key_path().stat().st_mode & 0o077 == 0


# ------------------------------------------------------------------ what is never remembered


def test_a_file_that_changes_while_being_checked_is_not_remembered(models, capsys, monkeypatch):
    real = ai.scan_file

    def check_while_changing(path, name=None):
        found = real(path, name)
        Path(path).write_bytes(Path(path).read_bytes() + b"\x00")
        return found

    monkeypatch.setattr(ai, "scan_file", check_while_changing)
    check_json(capsys, str(models))
    assert not entries()


def test_an_incomplete_check_is_not_remembered(models, capsys, monkeypatch):
    monkeypatch.setattr(ai, "scan_file", lambda path, name=None: [Finding(WARNING, "could not be fully checked (MemoryError)")])
    check_json(capsys, str(models / "clean.pkl"))
    assert not entries()


def test_an_incomplete_check_that_found_danger_is_remembered(models, capsys, monkeypatch):
    """Remembering DANGER can only ever warn."""
    found = [Finding(DANGEROUS, "stopped scanning (more than 5000000 opcodes); the rest is unverified")]
    monkeypatch.setattr(ai, "scan_file", lambda path, name=None: found)
    check_json(capsys, str(models / "clean.pkl"))
    assert len(entries()) == 1


def test_links_are_never_cached(tmp_path, capsys):
    target = tmp_path / "real.pkl"
    target.write_bytes(PAYLOAD)
    link = tmp_path / "link.pkl"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks not allowed here")
    check_json(capsys, str(link))
    assert not entries()


# ------------------------------------------------------------------ switching it off


def test_no_cache_checks_every_file_and_keeps_nothing(models, checks, capsys):
    for _ in range(2):
        assert check_json(capsys, str(models), "--no-cache")["from_cache"] == 0
    assert len(checks) == 4 and not entries()


def test_the_environment_variable_switches_it_off(models, checks, capsys, monkeypatch):
    monkeypatch.setenv(scancache.ENV_OFF, "1")
    for _ in range(2):
        check_json(capsys, str(models))
    assert len(checks) == 4 and not entries()


def test_no_cache_lasts_one_command_only(models, checks, capsys):
    check_json(capsys, str(models))
    check_json(capsys, str(models), "--no-cache")
    assert check_json(capsys, str(models))["from_cache"] == 2


# ------------------------------------------------------------------ everywhere files are checked


def test_the_hook_reuses_results(models, checks, monkeypatch, capsys):
    monkeypatch.chdir(models)
    assert main(["hook", "evil.pkl", "clean.pkl"]) == 1
    assert main(["hook", "evil.pkl", "clean.pkl"]) == 1
    assert len(checks) == 2
    assert "evil.pkl" in capsys.readouterr().out


def test_exceptions_still_work_with_reused_results(models, capsys, tmp_path):
    import hashlib
    from datetime import date, timedelta

    sha = hashlib.sha256(PAYLOAD).hexdigest()
    rules = tmp_path / "accepted.txt"
    rules.write_text(f"evil.pkl | os.system | {date.today() + timedelta(days=9)} | test | sha256={sha}\n")
    check_json(capsys, str(models))
    result = check_json(capsys, str(models), "--exceptions", str(rules))
    assert result["from_cache"] == 2 and not result["danger"] and "evil.pkl" in result["accepted"]


def test_the_hugging_face_cache_scan_reuses_results(tmp_path, checks, capsys):
    snap = tmp_path / "hub" / "models--org--m" / "snapshots" / ("a" * 40)
    snap.mkdir(parents=True)
    (tmp_path / "hub" / "models--org--m" / "blobs").mkdir()
    (snap / "model.pkl").write_bytes(PAYLOAD)
    for _ in range(2):
        capsys.readouterr()
        assert main(["check", "--json", "--hf-cache", str(tmp_path / "hub")]) == 1
    assert checks == ["model.pkl"]
    assert json.loads(capsys.readouterr().out)["from_cache"] == 1


# ------------------------------------------------------------------ housekeeping


def test_the_cache_command_shows_and_clears(models, capsys):
    check_json(capsys, str(models))
    capsys.readouterr()
    main(["cache"])
    out = capsys.readouterr().out
    assert "results  : 2" in out and str(scancache.key_path()) in out
    main(["cache", "clear"])
    assert "deleted 2" in capsys.readouterr().out
    assert not entries() and scancache.key_path().is_file()


def test_results_of_old_versions_are_deleted_after_a_while(models, capsys):
    old = scancache.cache_dir() / ("f" * 16)
    recent = scancache.cache_dir() / ("e" * 16)
    for folder in (old, recent):
        (folder / "ab").mkdir(parents=True)
        (folder / "ab" / "x.json").write_text("{}")
    month_ago = time.time() - (scancache.KEEP_DAYS + 1) * 86400
    os.utime(old, (month_ago, month_ago))
    scancache._state["pruned"] = False
    check_json(capsys, str(models))
    assert not old.exists() and recent.exists()
