"""Per-tensor hashes: naming exactly which tensors of a safetensors file changed."""

import hashlib
import json
import os
import struct
import tempfile
from pathlib import Path

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from conftest import make_safetensors
from modeloath.ai import safetensors_layout
from modeloath.cli import describe_where
from modeloath.hashing import digest_regions, sha256_file
from modeloath.manifest import build_manifest, read_envelope, seal_directory, write_envelope
from modeloath.signing import generate_private_key
from modeloath.verify import verify_directory
from modeloath.watch import MODIFIED, Watcher

TENSORS = {
    "embed.weight": bytes(range(256)) * 4,
    "layers.0.attn.weight": b"\x01" * 300,
    "layers.0.mlp.weight": b"\x02" * 300,
    "lm_head.weight": b"\x03" * 500,
}


def flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0xFF
    path.write_bytes(bytes(data))


def offset_of(path: Path, tensor: str) -> int:
    return next(start for name, start, _ in safetensors_layout(path) if name == tensor)


@pytest.fixture
def model(tmp_path):
    (tmp_path / "model.safetensors").write_bytes(make_safetensors(TENSORS))
    return tmp_path


# -- hashing ------------------------------------------------------------------


def test_digest_regions_matches_slices(tmp_path):
    data = bytes(range(256)) * 10_000  # 2.5 MB: spans several read blocks
    path = tmp_path / "f.bin"
    path.write_bytes(data)
    regions = [("b", 1_000_000, 2_000_001), ("a", 0, 10), ("c", 2_000_001, len(data)), ("empty", 5, 5)]
    whole, parts = digest_regions(path, regions)
    assert whole == sha256_file(path)
    for name, start, end in regions:
        assert parts[name] == hashlib.sha256(data[start:end]).hexdigest()


def test_digest_regions_rejects_duplicate_names(tmp_path):
    (tmp_path / "f").write_bytes(b"abc")
    with pytest.raises(ValueError):
        digest_regions(tmp_path / "f", [("x", 0, 1), ("x", 1, 2)])


# -- sealing ------------------------------------------------------------------


def test_safetensors_gets_one_hash_per_tensor(model):
    entry = build_manifest(model)["files"][0]
    assert set(entry["tensors"]) == {"<header>", *TENSORS}
    assert "chunks" not in entry
    assert entry["tensors"]["lm_head.weight"] == hashlib.sha256(TENSORS["lm_head.weight"]).hexdigest()


def test_chunk_size_zero_disables_tensor_hashes(model):
    assert "tensors" not in build_manifest(model, chunk_size=0)["files"][0]


def test_invalid_safetensors_falls_back_to_chunks(tmp_path):
    (tmp_path / "bad.safetensors").write_bytes(b"\xff" * 5000)
    entry = build_manifest(tmp_path, chunk_size=1024)["files"][0]
    assert "tensors" not in entry and len(entry["chunks"]) == 5


def test_sensitive_safetensors_gets_no_tensor_hashes(model):
    entry = build_manifest(model, sensitive=["*.safetensors"], hmac_key=b"k" * 32)["files"][0]
    assert "tensors" not in entry and "sha256" not in entry


# -- verifying ----------------------------------------------------------------


def test_unchanged_model_passes(model, private_key):
    envelope = seal_directory(model, private_key)
    assert verify_directory(model, envelope, private_key.public_key()).ok


@pytest.mark.parametrize("tensor", list(TENSORS))
def test_exactly_the_changed_tensor_is_named(model, private_key, tensor):
    envelope = seal_directory(model, private_key)
    path = model / "model.safetensors"
    flip(path, offset_of(path, tensor) + 7)
    report = verify_directory(model, envelope, private_key.public_key())
    assert report.modified == ["model.safetensors"]
    where = report.chunk_changes["model.safetensors"]
    assert where["tensors"] == [tensor]
    assert where["exact"] and where["total_tensors"] == len(TENSORS) + 1


def test_two_changed_tensors(model, private_key):
    envelope = seal_directory(model, private_key)
    path = model / "model.safetensors"
    flip(path, offset_of(path, "embed.weight"))
    flip(path, offset_of(path, "lm_head.weight") + 499)
    where = verify_directory(model, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    assert sorted(where["tensors"]) == ["embed.weight", "lm_head.weight"]


def test_header_edit_is_named(model, private_key):
    envelope = seal_directory(model, private_key)
    path = model / "model.safetensors"
    # Same length, still valid: change a dtype in the JSON header.
    path.write_bytes(path.read_bytes().replace(b'"U8"', b'"I8"', 1))
    where = verify_directory(model, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    assert where["tensors"] == ["<header>"]


def test_renamed_tensor_shows_as_removed_and_new(model, private_key):
    envelope = seal_directory(model, private_key)
    renamed = {("layers.0.attn.wEight" if k == "layers.0.attn.weight" else k): v for k, v in TENSORS.items()}
    (model / "model.safetensors").write_bytes(make_safetensors(renamed))
    where = verify_directory(model, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    assert "layers.0.attn.weight (removed)" in where["tensors"]
    assert "layers.0.attn.wEight (new)" in where["tensors"]


def test_appended_tensor_reports_size_change(model, private_key):
    envelope = seal_directory(model, private_key)
    (model / "model.safetensors").write_bytes(make_safetensors({**TENSORS, "backdoor.weight": b"\x09" * 64}))
    where = verify_directory(model, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    assert "backdoor.weight (new)" in where["tensors"]
    assert where["size_changed"]["sealed"] < where["size_changed"]["current"]


def test_file_no_longer_safetensors(model, private_key):
    envelope = seal_directory(model, private_key)
    (model / "model.safetensors").write_bytes(b"\x00" * 100)
    where = verify_directory(model, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    assert where["tensors"] == ["<file is no longer valid safetensors>"]


def test_edited_tensor_hash_breaks_signature(model, private_key):
    envelope = seal_directory(model, private_key)
    envelope["manifest"]["files"][0]["tensors"]["lm_head.weight"] = "0" * 64
    assert not verify_directory(model, envelope, private_key.public_key()).signature_valid


def test_tensor_hashes_survive_a_round_trip(model, private_key, tmp_path_factory):
    out = tmp_path_factory.mktemp("m") / "m.json"
    write_envelope(out, seal_directory(model, private_key))
    assert verify_directory(model, read_envelope(out), private_key.public_key()).ok


def test_malformed_tensor_map_rejected(model, private_key, tmp_path_factory):
    envelope = seal_directory(model, private_key)
    envelope["manifest"]["files"][0]["tensors"] = ["not", "a", "map"]
    out = tmp_path_factory.mktemp("m") / "m.json"
    out.write_text(json.dumps(envelope))
    from modeloath.errors import ManifestError

    with pytest.raises(ManifestError):
        read_envelope(out)


def test_describe_where_exact():
    where = {"tensors": ["layers.2.q.weight"], "total_tensors": 291, "exact": True}
    assert describe_where(where) == " (1 of 291 tensors changed: layers.2.q.weight)"


def test_watch_names_the_tensor(model, private_key):
    envelope = seal_directory(model, private_key)
    watcher = Watcher(model, envelope["manifest"], None)
    path = model / "model.safetensors"
    before = path.stat().st_mtime_ns
    flip(path, offset_of(path, "layers.0.mlp.weight"))
    # Coarse filesystem clocks: make sure the watcher sees a new mtime.
    os.utime(path, ns=(before + 10**9, before + 10**9))
    modified = [e for e in watcher.poll() if e.kind == MODIFIED]
    assert modified and modified[0].detail["tensors"] == ["layers.0.mlp.weight"]


_KEY = generate_private_key()


@settings(max_examples=40, deadline=None)
@given(sizes=st.lists(st.integers(1, 700), min_size=1, max_size=6), data=st.data())
def test_flipped_byte_is_attributed_to_its_tensor(sizes, data):
    tensors = {f"t{i}": bytes(n) for i, n in enumerate(sizes)}
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        path = root / "m.safetensors"
        path.write_bytes(make_safetensors(tensors))
        envelope = seal_directory(root, _KEY)
        layout = safetensors_layout(path)
        name, start, end = data.draw(st.sampled_from([r for r in layout if r[0] != "<header>"]))
        flip(path, data.draw(st.integers(start, end - 1)))
        where = verify_directory(root, envelope, _KEY.public_key()).chunk_changes["m.safetensors"]
        assert where["tensors"] == [name]


def test_header_length_prefix_is_covered(model, private_key):
    """The 8-byte length prefix is part of <header>: changing it cannot go unnoticed."""
    envelope = seal_directory(model, private_key)
    path = model / "model.safetensors"
    raw = path.read_bytes()
    (n,) = struct.unpack("<Q", raw[:8])
    path.write_bytes(struct.pack("<Q", n + 1) + raw[8:])
    assert verify_directory(model, envelope, private_key.public_key()).modified == ["model.safetensors"]
