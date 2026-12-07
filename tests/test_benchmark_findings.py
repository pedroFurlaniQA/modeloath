"""Regressions for what the benchmark (benchmark/RESULTS.md) showed modeloath missing or getting wrong."""

from __future__ import annotations

import io
import pickle
import struct
import zipfile

from modeloath.ai import DANGEROUS, WARNING, scan_file

PAYLOAD = b"cos\nsystem\n(S'echo x'\ntR."


def npy(body: bytes, descr: str = "|O") -> bytes:
    header = f"{{'descr': '{descr}', 'fortran_order': False, 'shape': (1,), }}".encode()
    header += b" " * (-(10 + len(header) + 1) % 64) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header + body


def severities(path):
    return [f.severity for f in scan_file(path)]


def test_payload_inside_a_numpy_object_array_is_dangerous(tmp_path):
    path = tmp_path / "array.npy"
    path.write_bytes(npy(PAYLOAD))
    assert DANGEROUS in severities(path)


def test_ordinary_object_array_is_only_a_warning(tmp_path):
    path = tmp_path / "array.npy"
    path.write_bytes(npy(pickle.dumps(["a", "b"], protocol=2)))
    assert severities(path) == [WARNING]


def test_numeric_array_is_clean(tmp_path):
    path = tmp_path / "array.npy"
    path.write_bytes(npy(bytes(8), descr="<f8"))
    assert scan_file(path) == []


def test_payload_inside_an_npz_object_array_is_dangerous(tmp_path):
    path = tmp_path / "arrays.npz"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("weights.npy", npy(bytes(8), descr="<f8"))
        zf.writestr("extra.npy", npy(PAYLOAD))
    found = scan_file(path)
    assert DANGEROUS in [f.severity for f in found]
    assert any("extra.npy" in f.message for f in found)


def test_zip_checkpoint_with_a_wrong_checksum_is_still_scanned(tmp_path):
    """PyTorch loads it without checking the CRC, so the pickle inside must be read anyway."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("archive/data.pkl", PAYLOAD)
        zf.writestr("archive/version", "3\n")
    raw = bytearray(buffer.getvalue())
    raw[raw.index(b"PK\x03\x04") + 14] ^= 0xFF
    raw[raw.index(b"PK\x01\x02") + 16] ^= 0xFF
    path = tmp_path / "model.pt"
    path.write_bytes(bytes(raw))
    found = scan_file(path)
    assert any(f.severity == DANGEROUS and "os.system" in f.message for f in found)


def test_digit_runs_in_binary_files_are_not_card_numbers(tmp_path):
    card = b"4539578763621486"  # passes the Luhn check
    binary, text = tmp_path / "weights.bin", tmp_path / "customers.csv"
    binary.write_bytes(b"\x00\x01\x02" + card + b"\x00" * 8)
    text.write_bytes(b"name,card\nAna," + card + b"\n")
    assert scan_file(binary) == []
    assert any("payment card" in f.message for f in scan_file(text))
