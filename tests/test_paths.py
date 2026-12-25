"""paths.py: a refusal by the system is never taken for "nothing there", on any Python version."""

import errno
import os

import pytest

from modeloath import paths
from modeloath.errors import ModelOathError
from modeloath.manifest import MANIFEST_NAME, default_manifest_path, read_envelope


def refuse(monkeypatch, path, code=errno.EACCES):
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(path):
            raise OSError(code, "simulated", str(path))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)


def test_what_is_there_and_what_is_not(tmp_path):
    file = tmp_path / "a.txt"
    file.write_text("a")
    assert (paths.exists(file), paths.is_file(file), paths.is_dir(file)) == (True, True, False)
    assert (paths.exists(tmp_path), paths.is_file(tmp_path), paths.is_dir(tmp_path)) == (True, False, True)
    for missing in (tmp_path / "none", file / "below", tmp_path / "a\0b"):
        assert not paths.exists(missing) and not paths.is_file(missing) and not paths.is_dir(missing)


@pytest.mark.parametrize("code", [errno.EACCES, errno.EPERM, errno.EIO])
def test_a_refusal_is_raised(tmp_path, monkeypatch, code):
    refuse(monkeypatch, tmp_path / "a", code)
    for ask in (paths.exists, paths.is_file, paths.is_dir):
        with pytest.raises(OSError) as caught:
            ask(tmp_path / "a")
        assert caught.value.errno == code


@pytest.mark.parametrize("name", [MANIFEST_NAME, "modelseal.manifest.json"])
def test_a_manifest_out_of_reach_is_not_a_missing_one(tmp_path, monkeypatch, name):
    refuse(monkeypatch, tmp_path / name)
    assert default_manifest_path(tmp_path) == tmp_path / name


def test_reading_a_manifest_out_of_reach_says_so(tmp_path, monkeypatch):
    path = tmp_path / MANIFEST_NAME

    def refused(self, *args, **kwargs):
        raise PermissionError(errno.EACCES, "simulated", str(self))

    monkeypatch.setattr(type(path), "read_text", refused)
    with pytest.raises(ModelOathError, match="PermissionError"):
        read_envelope(path)
