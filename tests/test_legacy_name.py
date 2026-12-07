"""Seals made before the rename (modelseal <= 0.2) keep verifying with modeloath.

tests/data/sealed-by-modelseal-0.2.0 was sealed by the real modelseal 0.2.0
from PyPI (pip install modelseal==0.2.0): a dataset file, a sensitive file
under an HMAC key, and modelseal.manifest.json signed by a throwaway key.
"""

import shutil

import pytest

from modeloath.cli import EXIT_INTEGRITY, EXIT_OK, main
from modeloath.hashing import hmac_key_id, load_hmac_key
from modeloath.manifest import MANIFEST_NAME, default_manifest_path, read_envelope

FIXTURE = __import__("pathlib").Path(__file__).parent / "data" / "sealed-by-modelseal-0.2.0"


@pytest.fixture
def legacy(tmp_path):
    shutil.copytree(FIXTURE, tmp_path / "legacy")
    return tmp_path / "legacy"


def verify(legacy, *extra):
    return main(
        [
            "verify",
            str(legacy / "release"),
            "--pubkey",
            str(legacy / "approver.pub"),
            "--hmac-key",
            str(legacy / "pii-hmac-key.bin"),
            *extra,
        ]
    )


def test_the_fixture_really_comes_from_modelseal_0_2_0():
    manifest = read_envelope(FIXTURE / "release" / "modelseal.manifest.json")["manifest"]
    assert manifest["tool"] == "modelseal 0.2.0"
    assert not (FIXTURE / "release" / MANIFEST_NAME).exists()


def test_old_manifest_is_found_and_verifies(legacy, capsys):
    assert default_manifest_path(legacy / "release").name == "modelseal.manifest.json"
    assert verify(legacy) == EXIT_OK
    out = capsys.readouterr().out
    assert "RESULT: PASS" in out
    assert "added" not in out, "the old manifest file must not count as an unexpected file"


def test_tampering_with_an_old_seal_is_still_caught(legacy, capsys):
    (legacy / "release" / "data" / "eval.jsonl").write_bytes(b'{"question": "2+2", "answer": "5"}\n')
    assert verify(legacy, "--json") == EXIT_INTEGRITY
    assert '"modified": [\n    "data/eval.jsonl"' in capsys.readouterr().out


def test_hmac_key_fingerprint_did_not_change_with_the_name(legacy):
    manifest = read_envelope(legacy / "release" / "modelseal.manifest.json")["manifest"]
    assert manifest["hmac_key_id"] == hmac_key_id(load_hmac_key(legacy / "pii-hmac-key.bin"))


def test_new_manifest_wins_over_an_old_one(legacy):
    (legacy / "release" / MANIFEST_NAME).write_text("{}")
    assert default_manifest_path(legacy / "release").name == MANIFEST_NAME


def test_old_passphrase_variable_still_unlocks_keys(tmp_path, monkeypatch, model_dir):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    monkeypatch.setenv("MODELSEAL_KEY_PASSPHRASE", "correct horse")
    assert main(["keygen", "--out-dir", str(tmp_path / "k")]) == EXIT_OK
    assert b"ENCRYPTED" in (tmp_path / "k" / "modeloath.key").read_bytes()
    assert main(["seal", str(model_dir), "--key", str(tmp_path / "k" / "modeloath.key")]) == EXIT_OK
