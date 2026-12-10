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


# ----------------------------------------------------------------- found on the most downloaded Hub models


def test_decimals_in_model_cards_and_tokenizers_are_not_card_numbers(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("| accuracy | 0.4111111111111111 |\n| main_score | 92.41111111111111 |\n")
    tokenizer = tmp_path / "tokenizer.json"
    tokenizer.write_text('{"vocab": [["a", -12.4111111111111111], ["b", 1.4111111111111111e-05]]}')
    assert scan_file(readme) == [] and scan_file(tokenizer) == []


def test_number_lists_are_not_card_numbers(tmp_path):
    # SVG path coordinates and token ids that happen to pass the Luhn check
    for text in ("Q 225 1591 225 2325 \nQ 225 3069 495 3605", "220 201 669 720 1016 197 257 620 294 446 55 827 453 73"):
        path = tmp_path / "data.txt"
        path.write_text(text)
        assert scan_file(path) == [], text


def test_card_numbers_in_text_and_csv_are_still_found(tmp_path):
    for text in (
        "paid with 4111 1111 1111 1111.",
        "id,card\n7,4111111111111111\n",
        "card 4111-1111-1111-1111",
        "amex 3782 822463 10005",
    ):
        path = tmp_path / "data.csv"
        path.write_text(text)
        assert any("payment card" in f.message for f in scan_file(path)), text


def torch_zip(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps({"w": 1}, protocol=2))
        for name, data in members.items():
            zf.writestr(name, data)
    return buffer.getvalue()


def test_tensor_bytes_that_start_like_a_pickle_are_not_a_warning(tmp_path):
    path = tmp_path / "pytorch_model.bin"
    path.write_bytes(torch_zip({"archive/data/95": b"\x80\x02" + bytes(range(256)) * 4}))
    assert WARNING not in severities(path) and DANGEROUS not in severities(path)


def test_a_payload_hidden_in_a_tensor_member_is_still_dangerous(tmp_path):
    path = tmp_path / "pytorch_model.bin"
    path.write_bytes(torch_zip({"archive/data/0": b"\x80\x02" + PAYLOAD}))
    assert DANGEROUS in severities(path)


def test_svg_coordinates_are_not_card_numbers_but_secrets_in_svg_are_found(tmp_path):
    drawing = tmp_path / "chart.svg"
    drawing.write_text('<svg><path d="Q 3850 4084 4017 3804 L 3525 3184"/></svg>')
    assert scan_file(drawing) == []
    drawing.write_text('<svg><!-- AKIAIOSFODNN7EXAMPLE --><path d="Q 3850 4084 4017 3804"/></svg>')
    assert any("anyone who gets this file" in f.message for f in scan_file(drawing))
