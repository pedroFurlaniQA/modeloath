"""`modeloath convert`: torch checkpoint -> safetensors, read without ever being loaded.

The checkpoints are written by the real pickle module against stand-in
``torch`` modules, so they have the same structure torch.save produces
without needing torch installed.
"""

from __future__ import annotations

import contextlib
import io
import json
import pickle
import struct
import sys
import types
import warnings
import zipfile
from collections import OrderedDict

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from modeloath.ai import check_safetensors
from modeloath.cli import main
from modeloath.convert import convert, interpret
from modeloath.errors import ConversionRefused

ITEMSIZE = {"FloatStorage": 4, "LongStorage": 8, "ByteStorage": 1, "HalfStorage": 2}


class StorageRef:
    def __init__(self, kind: str, key: str, data: bytes) -> None:
        self.kind, self.key, self.data = kind, key, data
        self.numel = len(data) // ITEMSIZE[kind]


class FakeTensor:
    """Pickles exactly like a torch tensor: a call to _rebuild_tensor_v2 over a persistent storage id."""

    def __init__(self, storage: StorageRef, shape: tuple[int, ...], offset: int = 0, stride: tuple[int, ...] | None = None):
        self.storage, self.shape, self.offset = storage, shape, offset
        if stride is None:
            steps, step = [], 1
            for dim in reversed(shape):
                steps.append(step)
                step *= dim
            stride = tuple(reversed(steps))
        self.stride = stride

    def __reduce__(self):
        rebuild = sys.modules["torch._utils"]._rebuild_tensor_v2
        return rebuild, (self.storage, self.offset, self.shape, self.stride, False, OrderedDict())


@pytest.fixture
def torch_stub(monkeypatch):
    torch = types.ModuleType("torch")
    utils = types.ModuleType("torch._utils")
    for kind in ITEMSIZE:
        setattr(torch, kind, type(kind, (), {"__module__": "torch"}))

    def _rebuild_tensor_v2(*args):
        raise AssertionError("the converter must never call this")

    _rebuild_tensor_v2.__module__ = "torch._utils"
    _rebuild_tensor_v2.__qualname__ = "_rebuild_tensor_v2"
    utils._rebuild_tensor_v2 = _rebuild_tensor_v2
    torch._utils = utils
    monkeypatch.setitem(sys.modules, "torch", torch)
    monkeypatch.setitem(sys.modules, "torch._utils", utils)
    return torch


def save(path, obj, torch, prefix="archive/", byteorder=b"little", drop=(), extra=None, protocol=2):
    """Write obj the way torch.save does: data.pkl plus one zip entry per storage."""
    storages: dict[str, StorageRef] = {}

    class Pickler(pickle.Pickler):
        def persistent_id(self, value):
            if isinstance(value, StorageRef):
                storages[value.key] = value
                return ("storage", getattr(torch, value.kind), value.key, "cpu", value.numel)
            return None

    buffer = io.BytesIO()
    Pickler(buffer, protocol=protocol).dump(obj)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(prefix + "data.pkl", buffer.getvalue())
        if byteorder:
            zf.writestr(prefix + "byteorder", byteorder)
        for key, storage in storages.items():
            if key not in drop:
                zf.writestr(f"{prefix}data/{key}", storage.data)
        zf.writestr(prefix + "version", "3\n")
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return path


def read_safetensors(path):
    raw = path.read_bytes()
    (n,) = struct.unpack("<Q", raw[:8])
    header = json.loads(raw[8 : 8 + n])
    data = raw[8 + n :]
    tensors = {k: data[v["data_offsets"][0] : v["data_offsets"][1]] for k, v in header.items() if k != "__metadata__"}
    return header, tensors


def floats(*values: float) -> bytes:
    return struct.pack(f"<{len(values)}f", *values)


# ------------------------------------------------------------------ conversions


def test_state_dict_is_converted_byte_for_byte(tmp_path, torch_stub):
    w, b = floats(1, 2, 3, 4, 5, 6), floats(7, 8)
    state = OrderedDict(
        [
            ("layer.weight", FakeTensor(StorageRef("FloatStorage", "0", w), (2, 3))),
            ("layer.bias", FakeTensor(StorageRef("FloatStorage", "1", b), (2,))),
        ]
    )
    result = convert(save(tmp_path / "model.pt", state, torch_stub))
    assert result.output == tmp_path / "model.safetensors"
    assert check_safetensors(result.output) == []
    header, tensors = read_safetensors(result.output)
    assert tensors == {"layer.weight": w, "layer.bias": b}
    assert header["layer.weight"] == {"dtype": "F32", "shape": [2, 3], "data_offsets": [0, 24]}
    assert header["__metadata__"]["source_sha256"] == result.source_sha256
    assert (result.tensors, result.data_bytes, result.skipped) == (2, 32, 0)


def test_nested_checkpoint_names_tensors_by_path_and_counts_what_is_left_out(tmp_path, torch_stub):
    data = bytes(range(8))
    checkpoint = {
        "epoch": 3,
        "note": "best",
        "model": {"emb": FakeTensor(StorageRef("ByteStorage", "0", data), (8,))},
        "buffers": [FakeTensor(StorageRef("LongStorage", "1", bytes(16)), (2,))],
    }
    result = convert(save(tmp_path / "ckpt.pt", checkpoint, torch_stub, protocol=4))
    header, tensors = read_safetensors(result.output)
    assert set(tensors) == {"model.emb", "buffers.0"}
    assert header["buffers.0"]["dtype"] == "I64"
    assert result.skipped == 2


def test_tensors_sharing_one_storage_are_cut_at_their_offsets(tmp_path, torch_stub):
    storage = StorageRef("FloatStorage", "0", floats(*range(10)))
    state = {"head": FakeTensor(storage, (2, 2)), "tail": FakeTensor(storage, (3,), offset=7)}
    _, tensors = read_safetensors(convert(save(tmp_path / "m.pt", state, torch_stub)).output)
    assert tensors == {"head": floats(0, 1, 2, 3), "tail": floats(7, 8, 9)}


def test_any_archive_folder_name_is_accepted(tmp_path, torch_stub):
    state = {"w": FakeTensor(StorageRef("HalfStorage", "0", bytes(4)), (2,))}
    result = convert(save(tmp_path / "pytorch_model.bin", state, torch_stub, prefix="my_model/"))
    assert result.output.name == "pytorch_model.safetensors"


# ------------------------------------------------------------------ refusals


class Payload:
    def __init__(self, marker):
        self.marker = marker

    def __reduce__(self):
        import os

        return os.system, (f"echo pwned > {self.marker}",)


def refused(tmp_path, source, match):
    with pytest.raises(ConversionRefused, match=match):
        convert(source)
    assert not list(tmp_path.glob("*.safetensors")) and not list(tmp_path.glob("*.tmp"))


def test_payload_next_to_real_weights_is_refused_and_never_runs(tmp_path, torch_stub):
    marker = tmp_path / "pwned.txt"
    state = {"w": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,)), "x": Payload(marker)}
    refused(tmp_path, save(tmp_path / "m.pt", state, torch_stub), "scan found a problem")
    assert not marker.exists()


def test_python_objects_are_refused(tmp_path, torch_stub):
    state = {
        "w": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,)),
        "when": __import__("datetime").date(2026, 1, 1),
    }
    refused(tmp_path, save(tmp_path / "m.pt", state, torch_stub), "imports datetime.date")


def test_view_of_another_tensor_is_refused(tmp_path, torch_stub):
    storage = StorageRef("FloatStorage", "0", floats(*range(6)))
    state = {"t": FakeTensor(storage, (3, 2), stride=(1, 3))}  # a transposed 2x3
    refused(tmp_path, save(tmp_path / "m.pt", state, torch_stub), "non-contiguous")


def test_tensor_larger_than_its_storage_is_refused(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (3,))}
    refused(tmp_path, save(tmp_path / "m.pt", state, torch_stub), "more data than its storage")


def test_missing_storage_entry_is_refused(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,))}
    refused(tmp_path, save(tmp_path / "m.pt", state, torch_stub, drop=("0",)), "missing from the archive")


def test_storage_with_the_wrong_size_is_refused(tmp_path, torch_stub):
    storage = StorageRef("FloatStorage", "0", floats(1, 2))
    storage.numel = 4  # the pickle claims twice what the archive holds
    refused(tmp_path, save(tmp_path / "m.pt", {"t": FakeTensor(storage, (4,))}, torch_stub), "does not have the size")


def test_big_endian_checkpoint_is_refused(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,))}
    refused(tmp_path, save(tmp_path / "m.pt", state, torch_stub, byteorder=b"big"), "big-endian")


def test_archive_with_two_pickles_is_refused(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,))}
    source = save(tmp_path / "m.pt", state, torch_stub, extra={"other/data.pkl": b"N."})
    refused(tmp_path, source, "exactly one data.pkl")


def test_archive_with_duplicate_entries_is_refused(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,))}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        source = save(tmp_path / "m.pt", state, torch_stub, extra={"archive/data/0": floats(9, 9)})
    refused(tmp_path, source, "same name")


def test_checkpoint_without_tensors_is_refused(tmp_path, torch_stub):
    refused(tmp_path, save(tmp_path / "m.pt", {"epoch": 1}, torch_stub), "no tensors")


def test_plain_pickle_is_refused(tmp_path):
    source = tmp_path / "model.pkl"
    source.write_bytes(pickle.dumps({"a": 1}))
    refused(tmp_path, source, "zip checkpoints")


def test_truncated_checkpoint_is_refused_not_crashed(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(*range(64))), (64,))}
    source = save(tmp_path / "m.pt", state, torch_stub)
    source.write_bytes(source.read_bytes()[:120])
    with pytest.raises(ConversionRefused):
        convert(source)


def test_existing_output_needs_force(tmp_path, torch_stub):
    state = {"t": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,))}
    source = save(tmp_path / "m.pt", state, torch_stub)
    out = tmp_path / "m.safetensors"
    out.write_bytes(b"keep me")
    with pytest.raises(ConversionRefused, match="already exists"):
        convert(source)
    assert out.read_bytes() == b"keep me"
    convert(source, force=True)
    assert check_safetensors(out) == []


# ------------------------------------------------------------------ the interpreter on its own


@pytest.mark.parametrize(
    "stream",
    [
        b"cos\nsystem\n(S'id'\ntR.",  # the classic payload
        b"ccollections\nOrderedDict\n(I1\ntR.",  # an allowed name called in an unexpected way
        b"cbuiltins\ngetattr\n.",  # an import alone, never called
        b"\x80\x04\x95\x00\x00\x00\x00\x00\x00\x00\x00\x8c\x02os\x8c\x06system\x93.",  # STACK_GLOBAL
        b"}(S'a'\nI1\nd}b.",  # BUILD
        b"I1\nI2\n.",  # two values left at the end
        b"]",  # no STOP
        b"",
    ],
)
def test_interpreter_refuses(stream):
    with pytest.raises(ConversionRefused):
        interpret(io.BytesIO(stream))


def test_interpreter_reads_plain_values():
    value = {"a": [1, 2.5, "x", None, True], "b": (1, 2), 3: {"nested": []}}
    for protocol in range(0, 6):
        assert interpret(io.BytesIO(pickle.dumps(value, protocol=protocol))) == value


@settings(max_examples=300, deadline=None)
@given(st.binary(max_size=200))
def test_interpreter_never_raises_anything_but_a_refusal(data):
    with contextlib.suppress(ConversionRefused):
        interpret(io.BytesIO(data))


# ------------------------------------------------------------------ command line


def test_cli_reports_a_conversion(tmp_path, torch_stub, capsys):
    state = {"w": FakeTensor(StorageRef("FloatStorage", "0", floats(1, 2)), (2,))}
    source = save(tmp_path / "m.pt", state, torch_stub)
    assert main(["convert", str(source), "--json"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["converted"] and report["tensors"] == 1 and len(report["output_sha256"]) == 64


def test_cli_refusal_exits_1_and_writes_nothing(tmp_path, torch_stub, capsys):
    source = save(tmp_path / "m.pt", {"x": Payload(tmp_path / "pwned.txt")}, torch_stub)
    assert main(["convert", str(source)]) == 1
    out = capsys.readouterr().out
    assert "REFUSED" in out and "Nothing was written" in out
    assert not (tmp_path / "m.safetensors").exists() and not (tmp_path / "pwned.txt").exists()
