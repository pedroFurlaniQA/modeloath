"""Watch mode: detecting changes while a long job runs."""

import json
import os
import sys
import time

import pytest

from modelseal.attest import verify_ledger
from modelseal.cli import EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, main
from modelseal.manifest import MANIFEST_NAME, seal_directory, write_envelope
from modelseal.signing import save_private_key, save_public_key
from modelseal.watch import ADDED, MODIFIED, REMOVED, RESTORED, TOUCHED, Watcher


def bump_mtime(path, seconds=5):
    """Make a change visible even on filesystems with coarse timestamps."""
    st = path.stat()
    os.utime(path, ns=(st.st_atime_ns, st.st_mtime_ns + seconds * 1_000_000_000))


@pytest.fixture
def watcher(model_dir, private_key):
    envelope = seal_directory(model_dir, private_key)
    return Watcher(model_dir, envelope["manifest"])


def kinds(events):
    return [(e.kind, e.path) for e in events]


def test_quiet_directory_has_no_events(watcher):
    assert watcher.poll() == [] and watcher.ok


def test_modification(watcher, model_dir):
    path = model_dir / "data" / "train.csv"
    path.write_bytes(b"text,label\nhello,0\nbye,0\n")
    bump_mtime(path)
    assert kinds(watcher.poll()) == [(MODIFIED, "data/train.csv")]
    assert not watcher.ok


def test_same_size_modification(watcher, model_dir):
    path = model_dir / "data" / "eval.jsonl"
    data = bytearray(path.read_bytes())
    data[8] ^= 1
    path.write_bytes(bytes(data))
    bump_mtime(path)
    assert kinds(watcher.poll()) == [(MODIFIED, "data/eval.jsonl")]


def test_change_then_restore_still_fails(watcher, model_dir):
    """The gap a before/after check cannot see: swap, then put back."""
    path = model_dir / "data" / "train.csv"
    original = path.read_bytes()
    path.write_bytes(b"poisoned\n")
    bump_mtime(path)
    watcher.poll()
    path.write_bytes(original)
    bump_mtime(path, 10)
    assert kinds(watcher.poll()) == [(RESTORED, "data/train.csv")]
    assert not watcher.ok  # it deviated once: the run stays failed
    assert watcher.ever_deviated == {"data/train.csv"}


def test_touch_without_content_change(watcher, model_dir):
    bump_mtime(model_dir / "data" / "train.csv")
    assert kinds(watcher.poll()) == [(TOUCHED, "data/train.csv")]
    assert watcher.ok


def test_added_and_removed(watcher, model_dir):
    (model_dir / "data" / "extra.csv").write_bytes(b"x\n")
    (model_dir / "data" / "eval.jsonl").unlink()
    assert sorted(kinds(watcher.poll())) == [(ADDED, "data/extra.csv"), (REMOVED, "data/eval.jsonl")]


def test_removed_then_restored(watcher, model_dir):
    path = model_dir / "data" / "eval.jsonl"
    original = path.read_bytes()
    path.unlink()
    watcher.poll()
    path.write_bytes(original)
    assert kinds(watcher.poll()) == [(RESTORED, "data/eval.jsonl")]
    assert not watcher.ok


def test_chunk_detail_in_event(model_dir, private_key):
    big = model_dir / "data" / "big.bin"
    big.write_bytes(bytes(8192))
    envelope = seal_directory(model_dir, private_key, chunk_size=1024)
    watcher = Watcher(model_dir, envelope["manifest"])
    data = bytearray(big.read_bytes())
    data[3000] = 1
    big.write_bytes(bytes(data))
    bump_mtime(big)
    (event,) = watcher.poll()
    assert event.kind == MODIFIED and event.detail["chunks"] == [2]


# --- CLI ------------------------------------------------------------------


@pytest.fixture
def sealed(model_dir, tmp_path, private_key, other_private_key, monkeypatch):
    monkeypatch.delenv("MODELSEAL_KEY_PASSPHRASE", raising=False)
    write_envelope(model_dir / MANIFEST_NAME, seal_directory(model_dir, private_key))
    save_public_key(private_key.public_key(), tmp_path / "a.pub")
    save_private_key(other_private_key, tmp_path / "runner.key", None)
    return {
        "dir": model_dir,
        "base": ["watch", str(model_dir), "--pubkey", str(tmp_path / "a.pub"), "--interval", "0.05"],
        "runner_key": tmp_path / "runner.key",
        "runner_pub": other_private_key.public_key(),
        "ledger": tmp_path / "runs.jsonl",
    }


def py(code):
    return ["--", sys.executable, "-c", code]


def test_cli_clean_command_passes(sealed, capsys):
    assert main(sealed["base"] + py("import time; time.sleep(0.2)")) == EXIT_OK
    assert "RESULT: PASS" in capsys.readouterr().out


def test_cli_propagates_command_exit_code(sealed):
    assert main(sealed["base"] + py("import sys; sys.exit(7)")) == 7


def test_cli_detects_change_during_command(sealed, capsys):
    target = sealed["dir"] / "data" / "train.csv"
    code = f"import time; open(r'{target}', 'ab').write(b'row\\n'); time.sleep(0.5)"
    assert main(sealed["base"] + py(code)) == EXIT_INTEGRITY
    out = capsys.readouterr().out
    assert "modified data/train.csv" in out and "RESULT: FAIL" in out


def test_cli_kill_on_change(sealed, capsys):
    target = sealed["dir"] / "data" / "train.csv"
    code = f"import time; open(r'{target}', 'ab').write(b'row\\n'); time.sleep(60)"
    start = time.monotonic()
    assert main(sealed["base"] + ["--kill-on-change"] + py(code)) == EXIT_INTEGRITY
    assert time.monotonic() - start < 30
    assert "terminated because the artifacts changed" in capsys.readouterr().out


def test_cli_refuses_to_start_on_bad_seal(sealed, tmp_path):
    (sealed["dir"] / "data" / "train.csv").write_bytes(b"poisoned\n")
    marker = tmp_path / "ran"
    code = f"open(r'{marker}', 'w').write('x')"
    assert main(sealed["base"] + py(code)) == EXIT_INTEGRITY
    assert not marker.exists()  # the command never started


def test_cli_duration_without_command(sealed):
    assert main(sealed["base"] + ["--duration", "0.2"]) == EXIT_OK


def test_cli_writes_watch_evidence(sealed):
    target = sealed["dir"] / "data" / "train.csv"
    code = f"import time; open(r'{target}', 'ab').write(b'row\\n'); time.sleep(0.4)"
    args = sealed["base"] + ["--ledger", str(sealed["ledger"]), "--run-key", str(sealed["runner_key"])]
    main(args + py(code))
    report = json.loads(sealed["ledger"].read_text(encoding="utf-8"))["report"]
    assert report["status"] == "completed"
    assert report["watch"]["deviated"] == ["data/train.csv"]
    assert any(e["kind"] == MODIFIED for e in report["watch"]["events"])
    assert report["artifacts"][0]["verified_after"] is False
    assert verify_ledger(sealed["ledger"], sealed["runner_pub"]).ok


def test_cli_usage_errors(sealed):
    assert main(sealed["base"] + ["--ledger", "x.jsonl"]) == EXIT_USAGE
    assert main(sealed["base"][:-1] + ["0"]) == EXIT_USAGE  # interval 0
