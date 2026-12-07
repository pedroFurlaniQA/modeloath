"""Static scanning of model files. Nothing in these tests ever unpickles."""

import pickle
import struct
from collections import OrderedDict

import pytest

from conftest import EvilPayload, make_safetensors, make_torch_zip
from modeloath.ai import DANGEROUS, INFO, WARNING, classify, scan_file, scan_pickle_bytes


def severities(findings):
    return {f.severity for f in findings}


@pytest.mark.parametrize("protocol", [0, 2, 4, 5])
def test_malicious_pickle_is_dangerous(protocol):
    # Protocol 0 uses GLOBAL; 4 and 5 use STACK_GLOBAL with memoized strings.
    findings = scan_pickle_bytes(pickle.dumps(EvilPayload(), protocol=protocol))
    assert DANGEROUS in severities(findings)
    assert any("system" in f.message for f in findings)


@pytest.mark.parametrize("protocol", [0, 2, 4, 5])
def test_plain_data_pickle_is_clean(protocol):
    data = pickle.dumps({"weights": [1.0, 2.0], "meta": OrderedDict(step=3)}, protocol=protocol)
    assert scan_pickle_bytes(data) == []


def test_dangerous_builtin_eval():
    # Hand-written protocol-0 pickle that would call builtins.eval("1+1").
    payload = b"cbuiltins\neval\n(S'1+1'\ntR."
    assert DANGEROUS in severities(scan_pickle_bytes(payload))


def test_unknown_callable_is_a_warning():
    payload = b"cmy_package.layers\nCustomLayer\n(tR."
    findings = scan_pickle_bytes(payload)
    assert severities(findings) == {WARNING}


def test_malformed_pickle_does_not_crash():
    findings = scan_pickle_bytes(b"\x80\x04\x95garbage")
    assert severities(findings) == {WARNING}


def test_pickle_file_on_disk(tmp_path):
    evil = tmp_path / "model.pkl"
    evil.write_bytes(pickle.dumps(EvilPayload()))
    findings = scan_file(evil)
    assert INFO in severities(findings) and DANGEROUS in severities(findings)


def test_torch_zip_checkpoint(tmp_path):
    safe, evil = tmp_path / "safe.pt", tmp_path / "evil.pt"
    safe.write_bytes(make_torch_zip(OrderedDict(step=1)))
    evil.write_bytes(make_torch_zip(EvilPayload()))
    assert severities(scan_file(safe)) == {INFO}
    assert DANGEROUS in severities(scan_file(evil))


def test_concatenated_legacy_pickles(tmp_path):
    # Legacy torch format: several pickles back to back; the evil one is last.
    path = tmp_path / "legacy.pth"
    path.write_bytes(pickle.dumps(1, protocol=2) + pickle.dumps(EvilPayload(), protocol=2))
    assert DANGEROUS in severities(scan_file(path))


def test_valid_safetensors(tmp_path):
    path = tmp_path / "m.safetensors"
    path.write_bytes(make_safetensors({"a": b"\x00" * 4, "b": b"\x01" * 2}))
    assert scan_file(path) == []


@pytest.mark.parametrize(
    "blob",
    [
        b"\x01",  # too small
        struct.pack("<Q", 10**12) + b"{}",  # header length out of bounds
        struct.pack("<Q", 5) + b"nope!",  # not JSON
        struct.pack("<Q", 2) + b"[]",  # not an object
    ],
    ids=["tiny", "huge-header", "not-json", "not-object"],
)
def test_malformed_safetensors(tmp_path, blob):
    path = tmp_path / "bad.safetensors"
    path.write_bytes(blob)
    assert severities(scan_file(path)) == {WARNING}


def test_safetensors_offsets_out_of_range(tmp_path):
    header = b'{"w":{"dtype":"U8","shape":[4],"data_offsets":[0,999]}}'
    path = tmp_path / "bad.safetensors"
    path.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00" * 4)
    assert severities(scan_file(path)) == {WARNING}


def test_safetensors_overlapping_tensors(tmp_path):
    header = b'{"a":{"dtype":"U8","shape":[4],"data_offsets":[0,4]},"b":{"dtype":"U8","shape":[4],"data_offsets":[2,6]}}'
    path = tmp_path / "bad.safetensors"
    path.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00" * 6)
    assert severities(scan_file(path)) == {WARNING}


def test_gguf_magic(tmp_path):
    good, bad = tmp_path / "a.gguf", tmp_path / "b.gguf"
    good.write_bytes(b"GGUF" + (3).to_bytes(4, "little") + bytes(16))  # version 3, no tensors, no metadata
    bad.write_bytes(b"XXXX")
    assert scan_file(good) == []
    assert severities(scan_file(bad)) == {WARNING}


def test_object_npy_needs_pickle(tmp_path):
    path = tmp_path / "x.npy"
    path.write_bytes(b"\x93NUMPY\x01\x00v\x00{'descr': '|O', 'fortran_order': False, 'shape': (1,), }")
    assert severities(scan_file(path)) == {WARNING}


@pytest.mark.parametrize(
    "path,kind",
    [
        ("m/model.safetensors", "model"),
        ("w.PT", "model"),
        ("d/train.parquet", "dataset"),
        ("eval.jsonl", "dataset"),
        ("README.md", "other"),
        ("config.json", "other"),
    ],
)
def test_classify(path, kind):
    assert classify(path) == kind
