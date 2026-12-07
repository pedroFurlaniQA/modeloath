"""CLI behaviour and exit codes."""

import json
import pickle

import pytest

from conftest import EvilPayload
from modeloath.cli import EXIT_AUTHENTICITY, EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, main
from modeloath.manifest import MANIFEST_NAME


@pytest.fixture
def keys(tmp_path, monkeypatch):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    out = tmp_path / "keys"
    assert main(["keygen", "--out-dir", str(out)]) == EXIT_OK
    return out / "modeloath.key", out / "modeloath.pub"


def test_full_flow(model_dir, keys, capsys):
    key, pub = keys
    assert main(["seal", str(model_dir), "--key", str(key)]) == EXIT_OK
    assert (model_dir / MANIFEST_NAME).exists()
    assert main(["verify", str(model_dir), "--pubkey", str(pub)]) == EXIT_OK
    assert "RESULT: PASS" in capsys.readouterr().out


def test_verify_exit_code_on_tampering(model_dir, keys, capsys):
    key, pub = keys
    main(["seal", str(model_dir), "--key", str(key)])
    capsys.readouterr()  # discard seal output
    (model_dir / "data" / "train.csv").write_text("tampered\n")
    assert main(["verify", str(model_dir), "--pubkey", str(pub), "--json"]) == EXIT_INTEGRITY
    report = json.loads(capsys.readouterr().out)
    assert report["modified"] == ["data/train.csv"] and report["ok"] is False


def test_verify_exit_code_on_wrong_key(model_dir, keys, tmp_path):
    key, _ = keys
    main(["seal", str(model_dir), "--key", str(key)])
    main(["keygen", "--out-dir", str(tmp_path / "other")])
    assert main(["verify", str(model_dir), "--pubkey", str(tmp_path / "other" / "modeloath.pub")]) == EXIT_AUTHENTICITY


def test_keygen_refuses_overwrite(keys, capsys):
    key, _ = keys
    assert main(["keygen", "--out-dir", str(key.parent)]) == EXIT_USAGE
    assert "refusing to overwrite" in capsys.readouterr().err


def test_encrypted_key_needs_passphrase(model_dir, tmp_path, monkeypatch):
    monkeypatch.setenv("MODELOATH_KEY_PASSPHRASE", "correct horse")
    main(["keygen", "--out-dir", str(tmp_path / "k")])
    assert b"ENCRYPTED" in (tmp_path / "k" / "modeloath.key").read_bytes()
    assert main(["seal", str(model_dir), "--key", str(tmp_path / "k" / "modeloath.key")]) == EXIT_OK
    monkeypatch.setenv("MODELOATH_KEY_PASSPHRASE", "wrong")
    assert main(["seal", str(model_dir), "--key", str(tmp_path / "k" / "modeloath.key")]) == EXIT_USAGE


def test_seal_refuses_dangerous(model_dir, keys, capsys):
    key, _ = keys
    (model_dir / "model" / "evil.pkl").write_bytes(pickle.dumps(EvilPayload()))
    assert main(["seal", str(model_dir), "--key", str(key)]) == EXIT_USAGE
    assert "evil.pkl" in capsys.readouterr().err


def test_manifest_inside_directory_rejected(model_dir, keys):
    key, _ = keys
    out = model_dir / "data" / "m.json"
    assert main(["seal", str(model_dir), "--key", str(key), "--out", str(out)]) == EXIT_USAGE


def test_scan_exit_codes(tmp_path):
    clean, evil = tmp_path / "clean", tmp_path / "evil"
    clean.mkdir(), evil.mkdir()
    (clean / "w.pkl").write_bytes(pickle.dumps({"a": 1}))
    (evil / "w.pkl").write_bytes(pickle.dumps(EvilPayload()))
    assert main(["scan", str(clean)]) == EXIT_OK
    assert main(["scan", str(evil)]) == EXIT_INTEGRITY
    assert main(["scan", str(evil / "w.pkl")]) == EXIT_INTEGRITY
