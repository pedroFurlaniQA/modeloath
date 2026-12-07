"""Per-chunk hashes: locating which bytes and which tensors changed."""

import tempfile
from pathlib import Path

from hypothesis import given, settings
from hypothesis import strategies as st

from conftest import make_safetensors
from modeloath.hashing import digest_file, sha256_file
from modeloath.manifest import build_manifest, seal_directory
from modeloath.signing import generate_private_key
from modeloath.verify import verify_directory

CHUNK = 1024


def flip(path: Path, offset: int) -> None:
    data = bytearray(path.read_bytes())
    data[offset] ^= 0xFF
    path.write_bytes(bytes(data))


def test_digest_file_single_pass_matches_plain_sha256(tmp_path):
    path = tmp_path / "w.bin"
    path.write_bytes(bytes(range(256)) * 40)  # 10240 bytes = 10 chunks
    result = digest_file(path, CHUNK)
    assert result.digest == sha256_file(path)
    assert len(result.chunks) == 10


def test_only_large_files_get_chunks(tmp_path):
    (tmp_path / "small.bin").write_bytes(b"x" * CHUNK)  # exactly one chunk: not chunked
    (tmp_path / "large.bin").write_bytes(b"x" * (CHUNK + 1))
    entries = {e["path"]: e for e in build_manifest(tmp_path, chunk_size=CHUNK)["files"]}
    assert "chunks" not in entries["small.bin"]
    assert len(entries["large.bin"]["chunks"]) == 2


def test_chunking_disabled(tmp_path):
    (tmp_path / "large.bin").write_bytes(b"x" * 10 * CHUNK)
    manifest = build_manifest(tmp_path, chunk_size=0)
    assert "chunks" not in manifest["files"][0] and manifest["chunk_size"] == 0


def test_changed_chunk_located(tmp_path, private_key):
    path = tmp_path / "weights.bin"
    path.write_bytes(bytes(10 * CHUNK))
    envelope = seal_directory(tmp_path, private_key, chunk_size=CHUNK)
    flip(path, 5 * CHUNK + 17)
    flip(path, 6 * CHUNK)  # adjacent chunk: ranges merge
    flip(path, 9 * CHUNK + 3)
    report = verify_directory(tmp_path, envelope, private_key.public_key())
    where = report.chunk_changes["weights.bin"]
    assert report.modified == ["weights.bin"]
    assert where["chunks"] == [5, 6, 9] and where["total_chunks"] == 10
    assert where["byte_ranges"] == [[5 * CHUNK, 7 * CHUNK], [9 * CHUNK, 10 * CHUNK]]


def test_truncated_file(tmp_path, private_key):
    path = tmp_path / "weights.bin"
    path.write_bytes(bytes(10 * CHUNK))
    envelope = seal_directory(tmp_path, private_key, chunk_size=CHUNK)
    path.write_bytes(bytes(7 * CHUNK + 10))
    where = verify_directory(tmp_path, envelope, private_key.public_key()).chunk_changes["weights.bin"]
    assert where["chunks"] == [7, 8, 9]
    assert where["size_changed"] == {"sealed": 10 * CHUNK, "current": 7 * CHUNK + 10}


def test_changed_tensor_named(tmp_path, private_key):
    path = tmp_path / "model.safetensors"
    path.write_bytes(
        make_safetensors(
            {
                "embed.weight": bytes(4 * CHUNK),
                "layers.0.attn.weight": bytes(4 * CHUNK),
                "lm_head.weight": bytes(4 * CHUNK),
            }
        )
    )
    envelope = seal_directory(tmp_path, private_key, chunk_size=CHUNK)
    header_len = int.from_bytes(path.read_bytes()[:8], "little")
    flip(path, 8 + header_len + 4 * CHUNK + 100)  # inside the second tensor
    where = verify_directory(tmp_path, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    # The changed chunk may straddle a tensor boundary; the edited tensor must be named.
    assert "layers.0.attn.weight" in where["tensors"]
    assert "lm_head.weight" not in where["tensors"]


def test_corrupted_safetensors_header_reported(tmp_path, private_key):
    path = tmp_path / "model.safetensors"
    path.write_bytes(make_safetensors({"w": bytes(4 * CHUNK)}))
    envelope = seal_directory(tmp_path, private_key, chunk_size=CHUNK)
    flip(path, 0)  # header length byte: file no longer parses
    where = verify_directory(tmp_path, envelope, private_key.public_key()).chunk_changes["model.safetensors"]
    assert where["tensors"] == ["<file is no longer valid safetensors>"]


def test_unchanged_chunked_file_passes(tmp_path, private_key):
    (tmp_path / "weights.bin").write_bytes(bytes(10 * CHUNK))
    envelope = seal_directory(tmp_path, private_key, chunk_size=CHUNK)
    report = verify_directory(tmp_path, envelope, private_key.public_key())
    assert report.ok and not report.chunk_changes


def test_edited_chunk_list_breaks_signature(tmp_path, private_key):
    (tmp_path / "weights.bin").write_bytes(bytes(10 * CHUNK))
    envelope = seal_directory(tmp_path, private_key, chunk_size=CHUNK)
    envelope["manifest"]["files"][0]["chunks"][3] = "0" * 64
    assert not verify_directory(tmp_path, envelope, private_key.public_key()).signature_valid


_KEY = generate_private_key()


@settings(max_examples=40, deadline=None)
@given(size=st.integers(CHUNK + 1, 8 * CHUNK), data=st.data())
def test_reported_chunk_contains_the_flipped_byte(size, data):
    offset = data.draw(st.integers(0, size - 1))
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "w.bin").write_bytes(bytes(size))
        envelope = seal_directory(root, _KEY, chunk_size=CHUNK)
        flip(root / "w.bin", offset)
        where = verify_directory(root, envelope, _KEY.public_key()).chunk_changes["w.bin"]
        assert where["chunks"] == [offset // CHUNK]
        ((start, end),) = where["byte_ranges"]
        assert start <= offset < end
