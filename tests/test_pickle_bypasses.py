"""Regression tests for ways to sneak a payload past the pickle scanner.

Each test is a trick someone could try to hide code from a static scanner.
Nothing here ever unpickles: payloads are built by hand or pickled from an
object whose __reduce__ would only run on load.
"""

import bz2
import gzip
import lzma
import pickle
import struct
import zlib

import pytest

from conftest import EvilPayload, make_safetensors
from modeloath import ai
from modeloath.ai import DANGEROUS, WARNING, safetensors_layout, scan_file, scan_pickle_bytes

EVIL = pickle.dumps(EvilPayload(), protocol=2)


def su(text: str) -> bytes:
    """SHORT_BINUNICODE: push a short string."""
    raw = text.encode()
    return b"\x8c" + bytes([len(raw)]) + raw


def severities(findings):
    return {f.severity for f in findings}


def dangerous_names(findings):
    return " ".join(f.message for f in findings if f.severity == DANGEROUS)


def test_stack_global_decoy_strings_are_ignored():
    # Push builtins/eval, then two harmless strings, then POP them: the real
    # stack holds builtins.eval when STACK_GLOBAL runs.
    payload = (
        b"\x80\x04" + su("builtins") + su("eval") + su("collections") + su("OrderedDict") + b"00\x93" + su("1+1") + b"\x85R."
    )
    assert "builtins.eval" in dangerous_names(scan_pickle_bytes(payload))


def test_stack_global_from_memo_and_dup():
    # Module and name come back from the memo; DUP copies the top of the stack.
    payload = (
        b"\x80\x04" + su("os") + b"\x94" + su("system") + b"\x94" + b"0" + b"h\x00" + b"h\x01" + b"\x93" + su("id") + b"\x85R."
    )
    assert "os.system" in dangerous_names(scan_pickle_bytes(payload))
    dup = b"\x80\x04" + su("posix") + b"2" + b"0" + su("system") + b"\x93" + su("id") + b"\x85R."
    assert "posix.system" in dangerous_names(scan_pickle_bytes(dup))


def test_computed_callable_name_is_dangerous():
    # The name for STACK_GLOBAL is the result of a call, so it cannot be known statically.
    payload = b"\x80\x04" + su("os") + b"cbuiltins\nstr\n" + su("system") + b"\x85R\x93" + su("id") + b"\x85R."
    findings = scan_pickle_bytes(payload)
    assert "computed while loading" in dangerous_names(findings)


def test_dunder_attribute_chain_is_dangerous():
    payload = b"\x80\x04" + su("builtins") + su("dict.__class__.__base__.__subclasses__") + b"\x93)R."
    assert DANGEROUS in severities(scan_pickle_bytes(payload))


def test_payload_before_broken_bytes_is_still_reported():
    # The loader runs os.system before it reaches the junk, so the import must
    # not be lost when the stream fails to parse.
    payload = b"cos\nsystem\n(S'id'\ntR" + b"\xff\xff"
    findings = scan_pickle_bytes(payload)
    assert "os.system" in dangerous_names(findings)
    assert WARNING in severities(findings)


def test_second_pickle_without_protocol_header(tmp_path):
    # A loader calling pickle.load twice reads a protocol 0 pickle second.
    path = tmp_path / "legacy.pth"
    path.write_bytes(pickle.dumps(1, protocol=2) + b"cos\nsystem\n(S'id'\ntR.")
    assert "os.system" in dangerous_names(scan_file(path))


def test_huge_argument_is_skipped_not_loaded():
    # A 4 MiB BINBYTES8 blob before the payload: skipped, payload still found.
    blob = b"\x8e" + struct.pack("<Q", 4 << 20) + b"\x00" * (4 << 20)
    payload = b"\x80\x04" + blob + b"0" + EVIL[2:]
    assert "system" in dangerous_names(scan_pickle_bytes(payload))


def test_padding_past_the_scan_limit_is_dangerous(monkeypatch):
    # Hide the payload behind more opcodes than the scanner will walk.
    monkeypatch.setattr(ai, "MAX_PICKLE_OPS", 50)
    payload = b"\x80\x02" + b"N0" * 100 + EVIL[2:]
    findings = scan_pickle_bytes(payload)
    assert "stopped scanning" in dangerous_names(findings)


def test_endless_line_does_not_exhaust_memory():
    findings = scan_pickle_bytes(b"S'" + b"a" * (1 << 20))
    assert severities(findings) == {WARNING}


@pytest.mark.parametrize(
    "name,compress",
    [
        ("model.joblib", zlib.compress),
        ("model.pkl.gz", gzip.compress),
        ("model.pkl.bz2", bz2.compress),
        ("model.joblib.xz", lzma.compress),
        ("data.gz", gzip.compress),
    ],
)
def test_compressed_pickles_are_opened_and_scanned(tmp_path, name, compress):
    path = tmp_path / name
    path.write_bytes(compress(EVIL))
    assert "system" in dangerous_names(scan_file(path))


def test_compressed_clean_pickle_is_not_dangerous(tmp_path):
    path = tmp_path / "model.joblib"
    path.write_bytes(zlib.compress(pickle.dumps({"w": [1.0, 2.0]}, protocol=4)))
    assert DANGEROUS not in severities(scan_file(path))


def test_unopenable_compression_is_dangerous(tmp_path):
    path = tmp_path / "model.joblib"
    path.write_bytes(b"\x04\x22\x4d\x18" + b"\x00" * 32)  # lz4 frame
    assert "cannot open" in dangerous_names(scan_file(path))


def test_disguised_pickle_with_trailing_junk(tmp_path):
    path = tmp_path / "notes.txt"
    path.write_bytes(b"cos\nsystem\n(S'id'\ntR." + b"just some text afterwards")
    findings = scan_file(path)
    assert "os.system" in dangerous_names(findings)
    assert any("actually a pickle" in f.message for f in findings)


@pytest.mark.parametrize("text", [b"N. Smith wrote this", b"I1\n and more", b"(that is all)"])
def test_text_that_starts_like_a_pickle_is_quiet(tmp_path, text):
    path = tmp_path / "notes.txt"
    path.write_bytes(text)
    assert not any("pickle" in f.message for f in scan_file(path))


def npy(descr: str) -> bytes:
    header = f"{{'descr': {descr}, 'fortran_order': False, 'shape': (1,), }}".encode()
    header += b" " * (63 - len(header) % 64) + b"\n"
    return b"\x93NUMPY\x01\x00" + struct.pack("<H", len(header)) + header


@pytest.mark.parametrize("descr", ["'|O'", "'<O'", "'O'", "[('a', '<f8'), ('b', '|O')]", "[('a', [('x', '|O')])]"])
def test_npy_object_dtypes(tmp_path, descr):
    path = tmp_path / "x.npy"
    path.write_bytes(npy(descr))
    assert severities(scan_file(path)) == {WARNING}


def test_npy_plain_dtype_is_clean(tmp_path):
    path = tmp_path / "x.npy"
    path.write_bytes(npy("'<f8'") + b"\x00" * 8)
    assert scan_file(path) == []


def test_deeply_nested_safetensors_header_does_not_crash(tmp_path):
    header = b"[" * 200_000 + b"]" * 200_000
    path = tmp_path / "m.safetensors"
    path.write_bytes(struct.pack("<Q", len(header)) + header)
    assert severities(scan_file(path)) == {WARNING}
    assert safetensors_layout(path) is None


def test_tensor_named_like_the_header_is_rejected(tmp_path):
    path = tmp_path / "m.safetensors"
    path.write_bytes(make_safetensors({"<header>": b"\x00" * 4}))
    assert severities(scan_file(path)) == {WARNING}
    assert safetensors_layout(path) is None
