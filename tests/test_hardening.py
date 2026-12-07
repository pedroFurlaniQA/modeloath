"""Regression tests for gaps found in an adversarial review of verify/scan."""

import json
import os
import pickle
import subprocess
import sys

import pytest

from conftest import EvilPayload
from modeloath.cli import EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, main
from modeloath.errors import ManifestError
from modeloath.manifest import LEGACY_MANIFEST_NAMES, MANIFEST_NAME, list_files, read_envelope


@pytest.fixture
def keys(tmp_path, monkeypatch):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    out = tmp_path / "keys"
    assert main(["keygen", "--out-dir", str(out)]) == EXIT_OK
    return out / "modeloath.key", out / "modeloath.pub"


@pytest.mark.parametrize("planted", [*LEGACY_MANIFEST_NAMES, f"data/{MANIFEST_NAME}"])
def test_file_named_like_a_manifest_is_not_hidden(model_dir, keys, capsys, planted):
    key, pub = keys
    assert main(["seal", str(model_dir), "--key", str(key)]) == EXIT_OK
    (model_dir / planted).write_bytes(pickle.dumps(EvilPayload()))
    capsys.readouterr()
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--json"]) == EXIT_INTEGRITY
    assert planted in json.loads(capsys.readouterr().out)["added"]


def test_default_manifest_is_checked_when_another_one_is_used(model_dir, keys, tmp_path, capsys):
    # With --manifest outside the folder, a file inside it named like the
    # default manifest is just another file and must be reported.
    key, pub = keys
    external = tmp_path / "external.json"
    assert main(["seal", str(model_dir), "--key", str(key), "--out", str(external)]) == EXIT_OK
    (model_dir / MANIFEST_NAME).write_text('{"payload": true}')
    capsys.readouterr()
    code = main(["verify", str(model_dir), "--pubkey", str(pub), "--manifest", str(external), "--json"])
    assert code == EXIT_INTEGRITY
    assert MANIFEST_NAME in json.loads(capsys.readouterr().out)["added"]


def test_only_the_manifest_in_use_is_skipped(model_dir):
    (model_dir / MANIFEST_NAME).write_text("{}")
    assert MANIFEST_NAME not in list_files(model_dir).files
    assert MANIFEST_NAME in list_files(model_dir, manifest_path=model_dir / "elsewhere.json").files


def test_deeply_nested_manifest_is_an_error_not_a_crash(tmp_path):
    path = tmp_path / "m.json"
    path.write_text("[" * 100_000 + "]" * 100_000)
    with pytest.raises(ManifestError):
        read_envelope(path)


def test_scan_reports_links_without_following(tmp_path, capsys):
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "ok.txt").write_text("hello")
    try:
        os.symlink(tmp_path, folder / "escape", target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs extra rights on this system")
    main(["scan", str(folder)])
    assert "escape" in capsys.readouterr().out


@pytest.mark.skipif(sys.platform != "win32", reason="junctions are a Windows feature")
def test_windows_junction_is_treated_as_a_link(tmp_path):
    folder = tmp_path / "files"
    folder.mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(folder / "junction"), str(tmp_path)], check=True, capture_output=True)
    assert list_files(folder).symlinks == ["junction"]


def test_scan_of_a_missing_path_is_a_usage_error(tmp_path, capsys):
    assert main(["scan", str(tmp_path / "nope")]) == EXIT_USAGE
    assert "does not exist" in capsys.readouterr().err


def test_truncated_npy_v2_header_does_not_crash(tmp_path):
    folder = tmp_path / "files"
    folder.mkdir()
    (folder / "x.npy").write_bytes(b"\x93NUMPY\x02\x00\x10")
    assert main(["scan", str(folder)]) == EXIT_OK


def test_directory_starting_with_a_dash_works_like_the_action(model_dir, keys, capsys, monkeypatch):
    # action.yml passes options as --opt=value and the directory after "--".
    key, pub = keys
    dashed = model_dir.parent / "-release"
    model_dir.rename(dashed)
    monkeypatch.chdir(dashed.parent)
    assert main(["seal", f"--key={key}", "--", "-release"]) == EXIT_OK
    assert main(["verify", f"--pubkey={pub}", "--", "-release"]) == EXIT_OK
