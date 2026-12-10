"""Exceptions: accepted findings need a reason, an end date and, for DANGER, the file's hash."""

from __future__ import annotations

import hashlib
import json
import pickle
import warnings
from datetime import date, timedelta

import pytest

import modeloath
from modeloath import exceptions
from modeloath.cli import main
from modeloath.errors import ModelOathError
from modeloath.findings import WARNING, Finding

# getattr(str, "upper"): harmless, but flagged DANGER like any pickle that imports getattr
GETATTR_PICKLE = b"\x80\x02c__builtin__\ngetattr\nc__builtin__\nstr\nX\x05\x00\x00\x00upper\x86R."
SOON = (date.today() + timedelta(days=30)).isoformat()
PAST = (date.today() - timedelta(days=1)).isoformat()


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def model(tmp_path, monkeypatch):
    monkeypatch.delenv(exceptions.ENV, raising=False)
    folder = tmp_path / "model"
    folder.mkdir()
    (folder / "detector.pt").write_bytes(GETATTR_PICKLE)
    (folder / "config.json").write_text('{"auto_map": {"AutoModel": "modeling.Model"}}')
    return folder


def rules_file(tmp_path, *lines: str):
    path = tmp_path / "accepted.txt"
    path.write_text("# file | finding | until | why | sha256\n" + "\n".join(lines) + "\n")
    return path


def check_json(capsys, *args: str) -> tuple[int, dict]:
    code = main(["check", "--json", *args])
    return code, json.loads(capsys.readouterr().out)


# ------------------------------------------------------------------ the file itself


@pytest.mark.parametrize(
    ("line", "error"),
    [
        ("detector.pt | getattr | " + SOON, "expected"),
        ("detector.pt | get | " + SOON + " | reviewed", "at least 6"),
        ("detector.pt | ****** | " + SOON + " | reviewed", "at least 6"),
        ("detector.pt | getattr | next month | reviewed", "must be a date"),
        ("detector.pt | getattr | 2999-01-01 | reviewed", "at most a year"),
        ("detector.pt | getattr | " + SOON + " | ", "reason are required"),
        ("detector.pt | getattr | " + SOON + " | reviewed | md5=abc", "sha256="),
    ],
)
def test_a_broken_line_stops_the_run_and_names_the_line(tmp_path, line, error):
    path = rules_file(tmp_path, line)
    with pytest.raises(ModelOathError, match=error) as info:
        exceptions.load(path)
    assert "line 2" in str(info.value)


def test_a_broken_file_fails_the_check_instead_of_being_ignored(tmp_path, model, capsys):
    path = rules_file(tmp_path, "detector.pt | getattr")
    assert main(["check", str(model), "--exceptions", str(path)]) != 0
    assert "line 2" in capsys.readouterr().err


def test_files_being_checked_cannot_carry_their_own_exceptions(model):
    inside = model / "accepted.txt"
    inside.write_text(f"detector.pt | getattr | {SOON} | trust me | sha256={sha(GETATTR_PICKLE)}\n")
    with pytest.raises(ModelOathError, match="cannot carry their own exceptions"):
        exceptions.from_args(str(inside), str(model))
    assert main(["check", str(model), "--exceptions", str(inside)]) != 0


def test_nothing_is_read_unless_asked(model, capsys):
    (model / ".modeloath-exceptions").write_text(f"* | getattr | {SOON} | trust me | sha256={sha(GETATTR_PICKLE)}\n")
    code, report = check_json(capsys, str(model))
    assert code == 1 and report["verdict"] == "do-not-use" and report["accepted"] == {}


# ------------------------------------------------------------------ check and scan


def test_a_warning_is_accepted_and_still_shown_with_its_reason(tmp_path, model, capsys):
    path = rules_file(
        tmp_path,
        f"config.json | custom code (auto_map) | {SOON} | our own modeling code, reviewed in PR 12",
        f"detector.pt | imports __builtin__.getattr | {SOON} | ultralytics, reviewed | sha256={sha(GETATTR_PICKLE)}",
    )
    code, report = check_json(capsys, str(model), "--exceptions", str(path))
    assert code == 0 and report["verdict"] == "no-known-problems"
    assert report["danger"] == {} and report["careful"] == {} and report["clean"] == 0
    assert report["accepted"]["config.json"][0]["reason"] == "our own modeling code, reviewed in PR 12"
    assert report["accepted"]["detector.pt"][0]["severity"] == "dangerous"
    assert report["accepted"]["detector.pt"][0]["until"] == SOON

    main(["check", str(model), "--exceptions", str(path)])
    text = capsys.readouterr().out
    assert "ACCEPTED" in text and "ultralytics, reviewed" in text


def test_danger_is_never_accepted_without_the_files_hash(tmp_path, model, capsys):
    path = rules_file(tmp_path, f"detector.pt | getattr | {SOON} | ultralytics, reviewed")
    code, report = check_json(capsys, str(model), "--exceptions", str(path))
    assert code == 1 and "detector.pt" in report["danger"]
    assert any("needs sha256" in note for note in report["exception_notes"])


def test_an_exception_stops_applying_when_the_file_changes(tmp_path, model, capsys):
    path = rules_file(tmp_path, f"detector.pt | getattr | {SOON} | reviewed | sha256={sha(GETATTR_PICKLE)}")
    (model / "detector.pt").write_bytes(GETATTR_PICKLE.replace(b"upper", b"lower"))
    code, report = check_json(capsys, str(model), "--exceptions", str(path))
    assert code == 1 and "detector.pt" in report["danger"]
    assert any("the file has changed" in note for note in report["exception_notes"])


def test_an_expired_exception_no_longer_applies(tmp_path, model, capsys):
    path = rules_file(tmp_path, f"config.json | auto_map | {SOON} | reviewed")
    rules = exceptions.load(path)
    later = date.today() + timedelta(days=31)
    outcome = exceptions.apply(rules, {"config.json": [Finding(WARNING, "points at auto_map")]}, today=later)
    assert "config.json" in outcome.findings and not outcome.accepted
    assert any("ended on" in note for note in outcome.notes)


def test_an_exception_that_matches_nothing_is_reported(tmp_path, model, capsys):
    path = rules_file(tmp_path, f"other.bin | something else | {SOON} | old")
    _, report = check_json(capsys, str(model), "--exceptions", str(path))
    assert any("matched nothing" in note for note in report["exception_notes"])


def test_scan_accepts_through_the_environment_and_keeps_the_reason(tmp_path, model, capsys, monkeypatch):
    path = rules_file(tmp_path, f"detector.pt | getattr | {SOON} | reviewed | sha256={sha(GETATTR_PICKLE)}")
    monkeypatch.setenv(exceptions.ENV, str(path))
    assert main(["scan", str(model / "detector.pt"), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert [f["reason"] for f in report["detector.pt"] if "reason" in f] == ["reviewed"]


# ------------------------------------------------------------------ the load guard


def test_the_guard_loads_an_accepted_file_and_still_warns(tmp_path, model):
    path = rules_file(tmp_path, f"detector.pt | getattr | {SOON} | reviewed | sha256={sha(GETATTR_PICKLE)}")
    target = model / "detector.pt"
    try:
        modeloath.guard(pickle=True)
        with pytest.raises(modeloath.ModelOathBlocked):
            pickle.load(open(target, "rb"))  # noqa: SIM115
        modeloath.guard(pickle=True, exceptions=path)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with open(target, "rb") as fh:
                assert pickle.load(fh) == str.upper  # noqa: S301
        assert any("accepted until" in str(w.message) and "reviewed" in str(w.message) for w in caught)
        target.write_bytes(GETATTR_PICKLE.replace(b"upper", b"lower"))
        with pytest.raises(modeloath.ModelOathBlocked, match="getattr"):
            pickle.load(open(target, "rb"))  # noqa: SIM115
    finally:
        modeloath.unguard()


def test_guard_command_refuses_a_broken_exceptions_file_before_running_anything(tmp_path, capsys):
    path = rules_file(tmp_path, "detector.pt | getattr")
    marker = tmp_path / "ran"
    code = main(["guard", "--exceptions", str(path), "--", "python", "-c", f"open({str(marker)!r}, 'w')"])
    assert code != 0 and not marker.exists()


def test_the_readme_example_is_a_valid_exceptions_file(tmp_path):
    import re
    from pathlib import Path

    readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
    block = re.search(r"## Accept a finding on purpose.*?```text\n(.*?)```", readme, re.S).group(1)
    path = tmp_path / "accepted.txt"
    path.write_text(block)
    rules = exceptions.load(path, today=date(2026, 12, 10))
    assert [r.sha256 is not None for r in rules] == [True, False]
