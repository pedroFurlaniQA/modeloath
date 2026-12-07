"""End-to-end sealing and verification, including tampering scenarios."""

import base64
import hashlib
import os
import pickle
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from conftest import EvilPayload
from modeloath.errors import DangerousContentError, ManifestError
from modeloath.manifest import (
    MANIFEST_NAME,
    build_manifest,
    canonical_json,
    compute_merkle_root,
    read_envelope,
    seal_directory,
    write_envelope,
)
from modeloath.signing import generate_private_key, sign
from modeloath.verify import verify_directory


def seal_and_verify(root, key, verify_key=None, mutate=None, **seal_kwargs):
    envelope = seal_directory(root, key, **seal_kwargs)
    write_envelope(root / MANIFEST_NAME, envelope)
    if mutate:
        mutate(root)
    envelope = read_envelope(root / MANIFEST_NAME)
    return verify_directory(root, envelope, (verify_key or key).public_key())


def test_untouched_directory_passes(model_dir, private_key):
    report = seal_and_verify(model_dir, private_key)
    assert report.ok, report.to_dict()
    assert report.files_checked == 5


def test_manifest_records_kinds_and_findings(model_dir):
    manifest = build_manifest(model_dir)
    by_path = {e["path"]: e for e in manifest["files"]}
    assert by_path["model/model.safetensors"]["kind"] == "model"
    assert by_path["data/train.csv"]["kind"] == "dataset"
    assert by_path["model/optimizer.pt"]["findings"][0]["severity"] == "info"


def test_manifest_is_deterministic_except_timestamp(model_dir):
    a, b = build_manifest(model_dir), build_manifest(model_dir)
    a.pop("created_at"), b.pop("created_at")
    assert canonical_json(a) == canonical_json(b)


# --- integrity: changes to the files --------------------------------------


def test_modified_file_detected(model_dir, private_key):
    def mutate(root):
        (root / "data" / "train.csv").write_text("text,label\nhello,0\nbye,0\n")  # flipped label

    report = seal_and_verify(model_dir, private_key, mutate=mutate)
    assert report.signature_valid and not report.ok
    assert report.modified == ["data/train.csv"]


def test_same_size_modification_detected(model_dir, private_key):
    def mutate(root):
        p = root / "model" / "model.safetensors"
        data = bytearray(p.read_bytes())
        data[-1] ^= 0xFF  # same size, one weight byte changed
        p.write_bytes(bytes(data))

    report = seal_and_verify(model_dir, private_key, mutate=mutate)
    assert report.modified == ["model/model.safetensors"]


def test_added_file_detected(model_dir, private_key):
    report = seal_and_verify(model_dir, private_key, mutate=lambda r: (r / "data" / "extra.csv").write_text("x\n"))
    assert report.added == ["data/extra.csv"] and not report.ok


def test_removed_file_detected(model_dir, private_key):
    report = seal_and_verify(model_dir, private_key, mutate=lambda r: (r / "data" / "eval.jsonl").unlink())
    assert report.removed == ["data/eval.jsonl"] and not report.ok


def test_renamed_file_detected(model_dir, private_key):
    report = seal_and_verify(
        model_dir,
        private_key,
        mutate=lambda r: (r / "data" / "eval.jsonl").rename(r / "data" / "eval2.jsonl"),
    )
    assert report.removed == ["data/eval.jsonl"] and report.added == ["data/eval2.jsonl"]


# --- authenticity: changes to the manifest or the key ---------------------


def test_edited_manifest_breaks_signature(model_dir, private_key):
    """An attacker swaps a file AND updates its hash in the manifest."""
    envelope = seal_directory(model_dir, private_key)
    (model_dir / "data" / "train.csv").write_bytes(b"poisoned\n")
    for entry in envelope["manifest"]["files"]:
        if entry["path"] == "data/train.csv":
            entry["sha256"] = hashlib.sha256(b"poisoned\n").hexdigest()
            entry["size"] = len(b"poisoned\n")
    envelope["manifest"]["merkle_root"] = compute_merkle_root(envelope["manifest"]["files"])
    report = verify_directory(model_dir, envelope, private_key.public_key())
    assert report.integrity_ok  # files match the edited manifest...
    assert not report.signature_valid and not report.ok  # ...but the signature catches it


def test_untrusted_key_rejected(model_dir, private_key, other_private_key):
    report = seal_and_verify(model_dir, other_private_key, verify_key=private_key)
    assert not report.signature_valid
    assert "trusted key" in report.signature_error


def test_forged_key_id_rejected(model_dir, private_key, other_private_key):
    """Attacker signs with their own key but copies the trusted key id."""
    envelope = seal_directory(model_dir, other_private_key)
    envelope["signature"]["key_id"] = seal_directory(model_dir, private_key)["signature"]["key_id"]
    report = verify_directory(model_dir, envelope, private_key.public_key())
    assert not report.signature_valid


def test_garbage_signature_rejected(model_dir, private_key):
    envelope = seal_directory(model_dir, private_key)
    envelope["signature"]["value"] = "not base64!!"
    assert not verify_directory(model_dir, envelope, private_key.public_key()).signature_valid


def test_exclusions_cannot_be_widened_at_verify_time(model_dir, private_key):
    """Excludes live in the signed manifest; editing them breaks the signature."""
    envelope = seal_directory(model_dir, private_key, exclude=["*.log"])
    (model_dir / "data" / "backdoor.csv").write_text("x\n")
    envelope["manifest"]["exclude"].append("data/backdoor.csv")
    report = verify_directory(model_dir, envelope, private_key.public_key())
    assert not report.signature_valid


def test_excluded_files_are_ignored(model_dir, private_key):
    (model_dir / "run.log").write_text("first run\n")
    report = seal_and_verify(
        model_dir,
        private_key,
        exclude=["*.log"],
        mutate=lambda r: (r / "run.log").write_text("second run\n"),
    )
    assert report.ok


def test_path_traversal_in_signed_manifest_rejected(model_dir, private_key):
    """Even a validly signed manifest may not point outside the directory."""
    envelope = seal_directory(model_dir, private_key)
    manifest = envelope["manifest"]
    manifest["files"].append({"path": "../secrets.txt", "sha256": "0" * 64, "size": 0, "kind": "other", "findings": []})
    envelope["signature"]["value"] = base64.b64encode(sign(private_key, canonical_json(manifest))).decode()
    report = verify_directory(model_dir, envelope, private_key.public_key())
    assert report.signature_valid and not report.ok
    assert any("unsafe path" in e for e in report.errors)


# --- AI safety policy ------------------------------------------------------


def test_refuses_to_seal_malicious_checkpoint(model_dir, private_key):
    (model_dir / "model" / "evil.pkl").write_bytes(pickle.dumps(EvilPayload()))
    with pytest.raises(DangerousContentError, match="model/evil.pkl"):
        seal_directory(model_dir, private_key)


def test_allow_dangerous_records_finding(model_dir, private_key):
    (model_dir / "model" / "evil.pkl").write_bytes(pickle.dumps(EvilPayload()))
    report = seal_and_verify(model_dir, private_key, allow_dangerous=True)
    assert report.ok
    assert any(f["severity"] == "dangerous" for f in report.findings["model/evil.pkl"])


# --- edge cases --------------------------------------------------------------


def test_empty_directory(tmp_path, private_key):
    root = tmp_path / "empty"
    root.mkdir()
    assert seal_and_verify(root, private_key).ok


def test_not_a_directory(tmp_path, private_key):
    with pytest.raises(ManifestError):
        seal_directory(tmp_path / "missing", private_key)


def test_malformed_manifest_file(tmp_path):
    path = tmp_path / MANIFEST_NAME
    path.write_text('{"manifest": {"files": "nope"}, "signature": {}}')
    with pytest.raises(ManifestError):
        read_envelope(path)


def test_symlink_refused(model_dir, private_key):
    try:
        os.symlink(model_dir / "data" / "train.csv", model_dir / "link.csv")
    except (OSError, NotImplementedError):
        pytest.skip("creating symlinks needs extra privileges on this OS")
    with pytest.raises(ManifestError, match="symlink"):
        seal_directory(model_dir, private_key)


# --- property-based ----------------------------------------------------------

_KEY = generate_private_key()


@settings(max_examples=60, deadline=None)
@given(content=st.binary(min_size=1, max_size=4096), data=st.data())
def test_any_single_bit_flip_is_detected(content, data):
    """For any file content, flipping any one bit anywhere fails verification."""
    index = data.draw(st.integers(0, len(content) - 1))
    bit = data.draw(st.integers(0, 7))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "weights.bin").write_bytes(content)
        # Integrity only: random bytes can start with a magic number the scanner
        # refuses (lz4, zstd, Mach-O...), which is not what this test is about.
        envelope = seal_directory(root, _KEY, allow_dangerous=True)
        flipped = bytearray(content)
        flipped[index] ^= 1 << bit
        (root / "weights.bin").write_bytes(bytes(flipped))
        report = verify_directory(root, envelope, _KEY.public_key())
        assert report.modified == ["weights.bin"] and not report.ok


def test_schema_1_manifest_still_verifies(model_dir, private_key):
    """Manifests from 0.1 (no chunks, tensors or HMAC fields) keep verifying."""
    from modeloath.manifest import build_manifest
    from modeloath.signing import signature_block

    manifest = build_manifest(model_dir, chunk_size=0)
    manifest["schema"] = 1
    for field in ("sensitive", "hmac_key_id", "chunk_size"):
        del manifest[field]
    envelope = {"manifest": manifest, "signature": signature_block(private_key, manifest)}
    assert verify_directory(model_dir, envelope, private_key.public_key()).ok
    (model_dir / "data" / "train.csv").write_text("poisoned")
    assert verify_directory(model_dir, envelope, private_key.public_key()).modified == ["data/train.csv"]
