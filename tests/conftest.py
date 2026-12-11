from __future__ import annotations

import io
import json
import pickle
import struct
import zipfile
from collections import OrderedDict
from pathlib import Path

import pytest

from modeloath.signing import generate_private_key

pytest_plugins = ["pytester"]


class EvilPayload:
    """Pickling this is harmless; *unpickling* it would call os.system."""

    def __reduce__(self):
        import os

        return (os.system, ("echo pwned",))


def make_safetensors(tensors: dict[str, bytes]) -> bytes:
    header, offset, data = {}, 0, b""
    for name, blob in tensors.items():
        header[name] = {"dtype": "U8", "shape": [len(blob)], "data_offsets": [offset, offset + len(blob)]}
        offset += len(blob)
        data += blob
    raw = json.dumps(header).encode()
    return struct.pack("<Q", len(raw)) + raw + data


def make_torch_zip(obj) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps(obj, protocol=2))
        zf.writestr("archive/data/0", b"\x00" * 16)
    return buf.getvalue()


@pytest.fixture(autouse=True)
def own_scan_cache(tmp_path_factory, monkeypatch):
    """Each test gets an empty results cache and its own key: never the user's real ones."""
    base = tmp_path_factory.mktemp("scancache")
    monkeypatch.setenv("MODELOATH_CACHE_DIR", str(base / "cache"))
    monkeypatch.setenv("MODELOATH_CACHE_KEY", str(base / "config" / "cache.key"))
    monkeypatch.delenv("MODELOATH_NO_CACHE", raising=False)
    monkeypatch.setenv("MODELOATH_SEEN_DIR", str(base / "config" / "seen"))
    monkeypatch.setenv("MODELOATH_SEEN_KEY", str(base / "config" / "seen.key"))
    return base


@pytest.fixture(scope="session")
def private_key():
    return generate_private_key()


@pytest.fixture(scope="session")
def other_private_key():
    return generate_private_key()


@pytest.fixture
def model_dir(tmp_path: Path) -> Path:
    """A small, realistic model + dataset directory with only safe files."""
    root = tmp_path / "release"
    (root / "model").mkdir(parents=True)
    (root / "data").mkdir()
    (root / "model" / "model.safetensors").write_bytes(make_safetensors({"w": b"\x01" * 8, "b": b"\x02" * 4}))
    (root / "model" / "config.json").write_text('{"hidden_size": 8}')
    (root / "model" / "optimizer.pt").write_bytes(make_torch_zip(OrderedDict(step=1)))
    (root / "data" / "train.csv").write_text("text,label\nhello,1\nbye,0\n")
    (root / "data" / "eval.jsonl").write_text('{"q": "2+2", "a": "4"}\n')
    return root
