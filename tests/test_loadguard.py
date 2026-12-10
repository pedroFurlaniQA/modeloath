"""modeloath.guard(): files are checked right before a library loads them.

torch, joblib and pandas are not installed in CI, so a stand-in library
("fakelib", loaded through pickle like they are) is guarded the same way.
The real libraries were checked by hand against the whole benchmark corpus.
"""

from __future__ import annotations

import io
import os
import pickle
import subprocess
import sys
import textwrap
import warnings

import pytest

import modeloath
from modeloath import loadguard
from modeloath.cli import main

FAKELIB = textwrap.dedent(
    """
    import pickle

    def load(f, **kwargs):
        if hasattr(f, "read"):
            return pickle.load(f)
        with open(f, "rb") as fh:
            return pickle.load(fh)

    def load_twice(f):
        return load(f)
    """
)


def payload(marker) -> bytes:
    """A pickle that creates the marker file when loaded."""
    code = f"open({str(marker)!r}, 'w').close()"
    raw = code.encode()
    return b"\x80\x02cbuiltins\nexec\nX" + len(raw).to_bytes(4, "little") + raw + b"\x85R."


WARNING_ONLY = b"\x80\x02cmylib.models\nThing\nq\x00)\x81q\x01."
FAKE = loadguard._Loader("fakelib", ("load",), "f", "pickle", ".pkl")


@pytest.fixture
def fakelib(tmp_path, monkeypatch):
    (tmp_path / "lib").mkdir()
    (tmp_path / "lib" / "fakelib.py").write_text(FAKELIB)
    monkeypatch.syspath_prepend(str(tmp_path / "lib"))
    monkeypatch.setattr(loadguard, "LOADERS", (FAKE,))
    sys.modules.pop("fakelib", None)
    yield
    modeloath.unguard()
    sys.modules.pop("fakelib", None)


def test_a_library_imported_after_guard_is_patched(fakelib, tmp_path):
    marker = tmp_path / "ran"
    evil = tmp_path / "model.pkl"
    evil.write_bytes(payload(marker))
    modeloath.guard()
    import fakelib as lib

    with pytest.raises(modeloath.ModelOathBlocked, match="builtins.exec") as info:
        lib.load(evil)
    assert not marker.exists()
    assert "Nothing from the file was run" in str(info.value)


def test_a_library_imported_before_guard_is_patched(fakelib, tmp_path):
    import fakelib as lib

    marker = tmp_path / "ran"
    evil = tmp_path / "model.pkl"
    evil.write_bytes(payload(marker))
    modeloath.guard()
    with pytest.raises(modeloath.ModelOathBlocked):
        lib.load(evil)
    assert not marker.exists()


def test_clean_files_load_normally(fakelib, tmp_path):
    good = tmp_path / "weights.pkl"
    good.write_bytes(pickle.dumps({"w": [1.0, 2.0]}))
    modeloath.guard()
    import fakelib as lib

    assert lib.load(good) == {"w": [1.0, 2.0]}


def test_a_file_without_a_pickle_suffix_is_still_checked(fakelib, tmp_path):
    marker = tmp_path / "ran"
    evil = tmp_path / "checkpoint"
    evil.write_bytes(payload(marker))
    modeloath.guard()
    import fakelib as lib

    with pytest.raises(modeloath.ModelOathBlocked):
        lib.load(evil)
    assert not marker.exists()


def test_open_file_objects_are_checked_and_left_where_they_were(fakelib, tmp_path):
    modeloath.guard()
    import fakelib as lib

    marker = tmp_path / "ran"
    with pytest.raises(modeloath.ModelOathBlocked):
        lib.load(io.BytesIO(payload(marker)))
    assert not marker.exists()

    stream = io.BytesIO(b"header" + pickle.dumps([1, 2, 3]))
    stream.seek(6)
    assert lib.load(stream) == [1, 2, 3]


def test_warnings_are_shown_and_strict_refuses_them(fakelib, tmp_path):
    odd = tmp_path / "odd.pkl"
    odd.write_bytes(WARNING_ONLY)
    modeloath.guard()
    import fakelib as lib

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(ModuleNotFoundError):
            lib.load(odd)  # mylib does not exist: the load itself fails after the warning
    assert any(issubclass(w.category, loadguard.ModelOathWarning) for w in caught)
    modeloath.guard(strict=True)
    with pytest.raises(modeloath.ModelOathBlocked, match="mylib.models.Thing"):
        lib.load(odd)


def test_unguarded_lets_a_trusted_file_through(fakelib, tmp_path):
    odd = tmp_path / "odd.pkl"
    odd.write_bytes(WARNING_ONLY)
    modeloath.guard(strict=True)
    import fakelib as lib

    with modeloath.unguarded(), pytest.raises(ModuleNotFoundError):
        lib.load(odd)  # reached the real loader: no check
    with pytest.raises(modeloath.ModelOathBlocked):
        lib.load(odd)


def test_unguard_restores_the_original_functions(fakelib):
    import fakelib as lib

    original = lib.load
    modeloath.guard()
    assert lib.load is not original and loadguard.is_guarded()
    modeloath.unguard()
    assert lib.load is original and not loadguard.is_guarded()


def test_what_cannot_be_checked_is_refused(fakelib, tmp_path):
    modeloath.guard()
    import fakelib as lib

    with pytest.raises(modeloath.ModelOathBlocked, match="URL"):
        lib.load("https://example.com/model.pkl")

    class Pipe:
        def read(self, n=-1):
            return b""

        def seekable(self):
            return False

    with pytest.raises(modeloath.ModelOathBlocked, match="cannot be read twice"):
        lib.load(Pipe())
    zstd = tmp_path / "frame.pkl.zst"
    zstd.write_bytes(b"\x28\xb5\x2f\xfd" + bytes(100))  # pandas opens zstd; modeloath cannot
    with pytest.raises(modeloath.ModelOathBlocked, match="zstd container"):
        lib.load(zstd)
    tar = tmp_path / "frame.pkl.tar"
    tar.write_bytes(bytes(257) + b"ustar" + bytes(250))
    with pytest.raises(modeloath.ModelOathBlocked, match="tar container"):
        lib.load(tar)
    unknown = tmp_path / "weights.bin"
    unknown.write_bytes(bytes(100))
    with pytest.raises(modeloath.ModelOathBlocked, match="cannot read this file's format"):
        lib.load(unknown)


def test_a_missing_file_is_left_to_the_library(fakelib, tmp_path):
    modeloath.guard()
    import fakelib as lib

    with pytest.raises(FileNotFoundError):
        lib.load(tmp_path / "nope.pkl")


def test_numpy_without_allow_pickle_is_not_checked():
    assert not loadguard._numpy_allows_pickle(("a.npy",), {})
    assert loadguard._numpy_allows_pickle(("a.npy",), {"allow_pickle": True})
    assert loadguard._numpy_allows_pickle(("a.npy", None, True), {})


def test_pickle_loads_is_guarded_only_when_asked():
    marker_free = payload("never-created")
    modeloath.guard()
    try:
        assert getattr(pickle.loads, "__modeloath_guard__", False) is False
        modeloath.guard(pickle=True)
        with pytest.raises(modeloath.ModelOathBlocked):
            pickle.loads(marker_free)
        assert pickle.loads(pickle.dumps({"ok": 1})) == {"ok": 1}
    finally:
        modeloath.unguard()
    assert getattr(pickle.loads, "__modeloath_guard__", False) is False


# ----------------------------------------------------------------- CLI


LOADER_SCRIPT = "import pickle, sys\nwith open(sys.argv[1], 'rb') as fh:\n    print('loaded', pickle.load(fh))\n"


def run_guard(tmp_path, target, *flags, extra_env=None):
    script = tmp_path / "load.py"
    script.write_text(LOADER_SCRIPT)
    env = {**os.environ, **(extra_env or {})}
    cmd = [sys.executable, "-m", "modeloath", "guard", *flags, "--", sys.executable, str(script), str(target)]
    src = os.path.join(os.path.dirname(modeloath.__file__), os.pardir)
    env["PYTHONPATH"] = os.pathsep.join(p for p in (os.path.abspath(src), env.get("PYTHONPATH")) if p)
    return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=120)


def test_guard_command_protects_a_program_that_knows_nothing_about_it(tmp_path):
    marker = tmp_path / "ran"
    evil = tmp_path / "model.pkl"
    evil.write_bytes(payload(marker))
    result = run_guard(tmp_path, evil, "--pickle")
    assert result.returncode != 0
    assert "ModelOathBlocked" in result.stderr and "builtins.exec" in result.stderr
    assert not marker.exists()


def test_guard_command_runs_clean_programs_and_returns_their_exit_code(tmp_path):
    good = tmp_path / "data.pkl"
    good.write_bytes(pickle.dumps({"ok": 1}))
    result = run_guard(tmp_path, good, "--pickle")
    assert result.returncode == 0, result.stderr
    assert "loaded {'ok': 1}" in result.stdout


def test_guard_command_still_runs_the_programs_own_sitecustomize(tmp_path):
    site = tmp_path / "usersite"
    site.mkdir()
    (site / "sitecustomize.py").write_text("print('own sitecustomize ran')\n")
    good = tmp_path / "data.pkl"
    good.write_bytes(pickle.dumps(1))
    result = run_guard(tmp_path, good, extra_env={"PYTHONPATH": str(site)})
    assert result.returncode == 0, result.stderr
    assert "own sitecustomize ran" in result.stdout


def test_guard_command_needs_a_command(capsys):
    assert main(["guard"]) != 0
    assert "give the command" in capsys.readouterr().err
