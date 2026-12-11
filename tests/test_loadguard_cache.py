"""The load guard reuses earlier runs' results for big pickles, and never for a file that changed."""

from __future__ import annotations

import contextlib
import io
import json
import os
import pickle
import subprocess
import sys
import textwrap
import zipfile

import pytest

import modeloath
from modeloath import loadguard, scancache

FAKELIB = textwrap.dedent(
    """
    import pickle

    def load(f, **kwargs):
        if hasattr(f, "read"):
            return pickle.load(f)
        with open(f, "rb") as fh:
            return pickle.load(fh)
    """
)
FAKE = loadguard._Loader("fakelib", ("load",), "f", "pickle", ".pkl")
BIG = pickle.dumps(list(range(300_000)), protocol=2)  # about 1.5 MB, read whole by the guard
EVIL = b"\x80\x02cos\nsystem\nX\x04\x00\x00\x00true\x85R."


@pytest.fixture
def fakelib(tmp_path, monkeypatch):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "fakelib.py").write_text(FAKELIB)
    monkeypatch.syspath_prepend(str(tmp_path / "lib"))
    monkeypatch.setattr(loadguard, "LOADERS", (FAKE,))
    sys.modules.pop("fakelib", None)
    modeloath.guard()
    import fakelib as lib

    yield lib
    modeloath.unguard()
    sys.modules.pop("fakelib", None)


@pytest.fixture
def checks(monkeypatch):
    done: list[str] = []
    real = loadguard._scan

    def counting(source, name, head, loader):
        done.append(name)
        return real(source, name, head, loader)

    monkeypatch.setattr(loadguard, "_scan", counting)
    return done


def new_run() -> None:
    """What a new Python process starts with: no results held in memory."""
    loadguard._cache.clear()
    loadguard._hashes.clear()
    scancache.begin()


def entries() -> list:
    return sorted(scancache.cache_dir().rglob("*.json"))


def test_a_big_pickle_is_not_checked_again_in_a_later_run(fakelib, checks, tmp_path):
    model = tmp_path / "model.pkl"
    model.write_bytes(BIG)
    assert len(BIG) >= loadguard.CACHE_FROM_BYTES
    for _ in range(3):
        new_run()
        assert fakelib.load(str(model))[-1] == 299_999
    assert checks == ["model.pkl"]


def test_an_open_file_is_not_checked_again_in_a_later_run(fakelib, checks, tmp_path):
    """pickle.load always gets an open file: its bytes are the key."""
    model = tmp_path / "model.pkl"
    model.write_bytes(BIG)
    for _ in range(3):
        new_run()
        with open(model, "rb") as fh:
            assert fakelib.load(fh)[-1] == 299_999
    assert checks == ["model.pkl"]


@pytest.mark.parametrize("opened", [False, True], ids=["path", "open file"])
def test_a_file_swapped_after_a_clean_load_is_blocked(fakelib, checks, tmp_path, opened):
    model = tmp_path / "model.pkl"

    def load():
        if not opened:
            return fakelib.load(str(model))
        with open(model, "rb") as fh:
            return fakelib.load(fh)

    model.write_bytes(BIG)
    new_run()
    load()
    new_run()
    load()
    assert len(checks) == 1, "the second clean load reused the result"
    model.write_bytes(EVIL + b" " * (len(BIG) - len(EVIL)))  # same name and size
    new_run()
    with pytest.raises(modeloath.ModelOathBlocked):
        load()
    assert len(checks) == 2


def test_a_forged_clean_result_does_not_let_a_harmful_file_load(fakelib, tmp_path):
    model = tmp_path / "model.pkl"
    model.write_bytes(EVIL + b" " * len(BIG))
    new_run()
    with pytest.raises(modeloath.ModelOathBlocked):
        fakelib.load(str(model))
    (entry,) = entries()  # DANGER is remembered
    data = json.loads(entry.read_text())
    entry.write_text(json.dumps({"findings": [], "mac": data["mac"]}))
    new_run()
    with pytest.raises(modeloath.ModelOathBlocked):
        fakelib.load(str(model))


def test_quick_files_are_always_checked_and_never_cached(fakelib, checks, tmp_path):
    """Small pickles, zip checkpoints and .npy files check faster than they hash."""
    small = tmp_path / "small.pkl"
    small.write_bytes(pickle.dumps([1, 2, 3], protocol=2))
    checkpoint = tmp_path / "ckpt.pt"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("archive/data.pkl", pickle.dumps({"w": 1}, protocol=2))
        zf.writestr("archive/data/0", b"\x00" * (2 * loadguard.CACHE_FROM_BYTES))
    checkpoint.write_bytes(buf.getvalue())
    for _ in range(2):
        new_run()
        fakelib.load(str(small))
        with contextlib.suppress(pickle.UnpicklingError):
            fakelib.load(str(checkpoint))  # fakelib cannot read a zip; only the check matters here
    assert sorted(checks) == ["ckpt.pt", "ckpt.pt", "small.pkl", "small.pkl"]
    assert not entries()


def test_guard_results_and_check_results_are_kept_apart(fakelib, checks, tmp_path, capsys):
    """The guard and `check` look at a file differently: one's result is never the other's."""
    from modeloath.cli import main

    model = tmp_path / "model.pkl"
    model.write_bytes(BIG)
    main(["check", str(model)])
    new_run()
    fakelib.load(str(model))
    assert checks == ["model.pkl"]
    assert len(entries()) == 2


def test_the_environment_variable_switches_it_off(fakelib, checks, tmp_path, monkeypatch):
    monkeypatch.setenv(scancache.ENV_OFF, "1")
    model = tmp_path / "model.pkl"
    model.write_bytes(BIG)
    for _ in range(2):
        new_run()
        fakelib.load(str(model))
    assert len(checks) == 2 and not entries()


def _guard_command(tmp_path, *flags):
    script = tmp_path / "load.py"
    script.write_text("import pickle, sys\npickle.load(open(sys.argv[1], 'rb'))\n")
    model = tmp_path / "model.pkl"
    model.write_bytes(BIG)
    cmd = [sys.executable, "-m", "modeloath", "guard", "--pickle", *flags, "--", sys.executable, str(script), str(model)]
    env = dict(os.environ)
    src = os.path.abspath(os.path.join(os.path.dirname(modeloath.__file__), os.pardir))
    env["PYTHONPATH"] = os.pathsep.join(p for p in (src, env.get("PYTHONPATH")) if p)
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)


def test_the_guard_command_keeps_results_for_the_next_run(tmp_path):
    assert _guard_command(tmp_path).returncode == 0
    assert len(entries()) == 1


def test_the_guard_command_no_cache_keeps_nothing(tmp_path):
    assert _guard_command(tmp_path, "--no-cache").returncode == 0
    assert not entries()
