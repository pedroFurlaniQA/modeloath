"""Sensitive files: keyed HMAC digests instead of plain hashes."""

import hashlib
import json

import pytest

from modeloath.cli import EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, main
from modeloath.errors import KeyLoadError, ManifestError
from modeloath.hashing import generate_hmac_key, hmac_key_id, load_hmac_key, save_hmac_key
from modeloath.manifest import MANIFEST_NAME, seal_directory, write_envelope
from modeloath.signing import save_private_key, save_public_key
from modeloath.verify import verify_directory

CPF = b"123.456.789-09\n"  # a small, predictable sensitive value


@pytest.fixture
def hmac_key():
    return generate_hmac_key()


@pytest.fixture
def sensitive_dir(tmp_path):
    root = tmp_path / "release"
    (root / "pii").mkdir(parents=True)
    (root / "pii" / "customer_id.txt").write_bytes(CPF)
    (root / "train.csv").write_bytes(b"text,label\nhi,1\n")
    return root


def seal(root, key, hmac_key):
    return seal_directory(root, key, sensitive=["pii/*"], hmac_key=hmac_key)


def test_sensitive_entry_has_no_plain_hash(sensitive_dir, private_key, hmac_key):
    envelope = seal(sensitive_dir, private_key, hmac_key)
    entries = {e["path"]: e for e in envelope["manifest"]["files"]}
    assert "sha256" not in entries["pii/customer_id.txt"]
    assert "hmac_sha256" in entries["pii/customer_id.txt"]
    assert "sha256" in entries["train.csv"]
    # The plain SHA-256 of the sensitive content appears nowhere in the manifest.
    assert hashlib.sha256(CPF).hexdigest() not in json.dumps(envelope)
    assert envelope["manifest"]["hmac_key_id"] == hmac_key_id(hmac_key)


def test_why_hmac_brute_force(sensitive_dir, private_key, hmac_key):
    """A plain hash of a CPF falls to enumeration; the HMAC does not without the key."""
    candidates = [f"123.456.789-{n:02d}\n".encode() for n in range(100)]
    plain = hashlib.sha256(CPF).hexdigest()
    assert any(hashlib.sha256(c).hexdigest() == plain for c in candidates)  # recovered!

    keyed = next(e for e in seal(sensitive_dir, private_key, hmac_key)["manifest"]["files"] if "hmac_sha256" in e)["hmac_sha256"]
    assert not any(hashlib.sha256(c).hexdigest() == keyed for c in candidates)


def test_verify_with_key(sensitive_dir, private_key, hmac_key):
    envelope = seal(sensitive_dir, private_key, hmac_key)
    assert verify_directory(sensitive_dir, envelope, private_key.public_key(), hmac_key).ok


def test_modified_sensitive_file_detected(sensitive_dir, private_key, hmac_key):
    envelope = seal(sensitive_dir, private_key, hmac_key)
    (sensitive_dir / "pii" / "customer_id.txt").write_bytes(b"987.654.321-00\n")
    report = verify_directory(sensitive_dir, envelope, private_key.public_key(), hmac_key)
    assert report.modified == ["pii/customer_id.txt"]


def test_missing_key_fails_verification(sensitive_dir, private_key, hmac_key):
    envelope = seal(sensitive_dir, private_key, hmac_key)
    report = verify_directory(sensitive_dir, envelope, private_key.public_key())
    assert not report.ok and any("need the HMAC key" in e for e in report.errors)
    assert report.files_checked == 1  # the non-sensitive file is still checked


def test_wrong_key_fails_verification(sensitive_dir, private_key, hmac_key):
    envelope = seal(sensitive_dir, private_key, hmac_key)
    report = verify_directory(sensitive_dir, envelope, private_key.public_key(), generate_hmac_key())
    assert not report.ok and any("is not the one used to seal" in e for e in report.errors)


def test_sensitive_needs_key(sensitive_dir, private_key):
    with pytest.raises(ManifestError):
        seal_directory(sensitive_dir, private_key, sensitive=["pii/*"])


def test_sensitive_files_never_chunked(sensitive_dir, private_key, hmac_key):
    (sensitive_dir / "pii" / "big.bin").write_bytes(bytes(10_000))
    envelope = seal_directory(sensitive_dir, private_key, chunk_size=1024, sensitive=["pii/*"], hmac_key=hmac_key)
    big = next(e for e in envelope["manifest"]["files"] if e["path"] == "pii/big.bin")
    assert "chunks" not in big


def test_key_file_roundtrip(tmp_path, hmac_key):
    path = tmp_path / "k.hmac"
    save_hmac_key(hmac_key, path)
    assert load_hmac_key(path) == hmac_key
    (tmp_path / "short.hmac").write_text("abcd")
    with pytest.raises(KeyLoadError):
        load_hmac_key(tmp_path / "short.hmac")


def test_cli_flow(sensitive_dir, tmp_path, private_key, monkeypatch, capsys):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    save_private_key(private_key, tmp_path / "a.key", None)
    save_public_key(private_key.public_key(), tmp_path / "a.pub")
    hk = tmp_path / "secret.hmac"
    assert main(["hmac-keygen", str(hk)]) == EXIT_OK
    assert main(["hmac-keygen", str(hk)]) == EXIT_USAGE  # no overwrite
    assert main(["seal", str(sensitive_dir), "--key", str(tmp_path / "a.key"), "--sensitive", "pii/*"]) == EXIT_USAGE
    assert (
        main(["seal", str(sensitive_dir), "--key", str(tmp_path / "a.key"), "--sensitive", "pii/*", "--hmac-key", str(hk)])
        == EXIT_OK
    )
    assert "1 file(s) protected by HMAC" in capsys.readouterr().out
    verify = ["verify", str(sensitive_dir), "--pubkey", str(tmp_path / "a.pub")]
    assert main(verify + ["--hmac-key", str(hk)]) == EXIT_OK
    assert main(verify) == EXIT_INTEGRITY


def test_plugin_uses_hmac_key(pytester, sensitive_dir, tmp_path, private_key, hmac_key):
    write_envelope(sensitive_dir / MANIFEST_NAME, seal(sensitive_dir, private_key, hmac_key))
    save_public_key(private_key.public_key(), tmp_path / "a.pub")
    save_hmac_key(hmac_key, tmp_path / "k.hmac")
    pytester.makepyfile("def test_ok(): pass")
    base = ["--modeloath-verify", str(sensitive_dir), "--modeloath-pubkey", str(tmp_path / "a.pub")]
    pytester.runpytest(*base, "--modeloath-hmac-key", str(tmp_path / "k.hmac")).assert_outcomes(passed=1)
    result = pytester.runpytest(*base)
    assert result.ret == EXIT_INTEGRITY
    result.stdout.fnmatch_lines(["*need the HMAC key*"])
