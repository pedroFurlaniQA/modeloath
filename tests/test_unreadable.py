"""A folder or file the system refuses to show is never vouched for: not by verify, seal, watch, compare or training."""

import builtins
import errno
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from modeloath import manifest as manifest_module
from modeloath.cli import EXIT_AUTHENTICITY, EXIT_INTEGRITY, EXIT_OK, main
from modeloath.errors import UnreadableError
from modeloath.manifest import MANIFEST_NAME, leaves_out, read_envelope
from modeloath.watch import RESTORED, UNREADABLE, Watcher


@pytest.fixture
def keys(tmp_path, monkeypatch):
    monkeypatch.delenv("MODELOATH_KEY_PASSPHRASE", raising=False)
    for name in ("keys", "other"):
        assert main(["keygen", "--out-dir", str(tmp_path / name)]) == EXIT_OK
    return tmp_path / "keys" / "modeloath.key", tmp_path / "keys" / "modeloath.pub", tmp_path / "other" / "modeloath.pub"


@pytest.fixture
def model(tmp_path):
    root = tmp_path / "m"
    (root / "sub").mkdir(parents=True)
    (root / "a.txt").write_text("a")
    (root / "sub" / "b.txt").write_text("b")
    return root


class System:
    """Refuses to list folders and open files, as the system would, for any user and on any system."""

    def __init__(self, monkeypatch):
        self.blocked: set[str] = set()
        scandir, opened = os.scandir, builtins.open

        def refuse(path):
            if isinstance(path, (str, os.PathLike)) and os.path.abspath(path) in self.blocked:
                raise PermissionError(errno.EACCES, "simulated", os.fspath(path))

        def fake_scandir(path="."):
            refuse(path)
            return scandir(path)

        def fake_open(file, *args, **kwargs):
            refuse(file)
            return opened(file, *args, **kwargs)

        monkeypatch.setattr(os, "scandir", fake_scandir)
        monkeypatch.setattr(builtins, "open", fake_open)

    def block(self, path):
        self.blocked.add(os.path.abspath(path))

    def allow(self, path):
        self.blocked.discard(os.path.abspath(path))


@pytest.fixture
def system(monkeypatch):
    return System(monkeypatch)


def seal(model, keys, *args):
    return main(["seal", str(model), "--key", str(keys[0]), *args])


def verify(capsys, model, pubkey, *args):
    capsys.readouterr()
    code = main(["verify", str(model), "--pubkey", str(pubkey), "--json", *args])
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is (code == EXIT_OK)
    return code, data


# ------------------------------------------------------------------ verify


def test_verify_fails_on_a_folder_that_cannot_be_listed(model, keys, system, capsys):
    assert seal(model, keys) == EXIT_OK
    assert verify(capsys, model, keys[1])[0] == EXIT_OK
    (model / "extra").mkdir()
    (model / "extra" / "new.txt").write_text("x")
    system.block(model / "extra")
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY
    assert len(data["errors"]) == 1 and "folder extra (PermissionError)" in data["errors"][0]
    assert main(["verify", str(model), "--pubkey", str(keys[1])]) == EXIT_INTEGRITY
    out = capsys.readouterr().out
    assert "RESULT: FAIL" in out and "extra" in out


def test_files_in_a_blocked_folder_are_not_called_removed(model, keys, system, capsys):
    seal(model, keys)
    system.block(model / "sub")
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY and data["removed"] == [] and "folder sub " in data["errors"][0]


def test_verify_fails_when_the_sealed_folder_itself_cannot_be_listed(model, keys, system, capsys):
    seal(model, keys)
    system.block(model)
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY and "folder . (PermissionError)" in data["errors"][0] and data["removed"] == []


def test_verify_names_a_file_that_cannot_be_read_and_checks_the_others(model, keys, system, capsys):
    seal(model, keys)
    (model / "sub" / "b.txt").write_text("B")
    system.block(model / "a.txt")
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY
    assert "file a.txt (PermissionError)" in data["errors"][0]
    assert data["modified"] == ["sub/b.txt"] and data["files_checked"] == 1


def test_a_safetensors_file_that_cannot_be_read_is_not_called_modified(model, keys, system, capsys):
    header = json.dumps({"w": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    (model / "w.safetensors").write_bytes(len(header).to_bytes(8, "little") + header + bytes(4))
    assert seal(model, keys) == EXIT_OK
    system.block(model / "w.safetensors")
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY and data["modified"] == [] and "file w.safetensors (PermissionError)" in data["errors"][0]


def test_a_file_that_disappears_during_the_check_is_removed(model, keys, monkeypatch, capsys):
    seal(model, keys)
    from modeloath import verify as verify_module

    def gone(path, *args):
        raise FileNotFoundError(errno.ENOENT, "simulated", str(path))

    monkeypatch.setattr(verify_module, "check_file", gone)
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY and data["removed"] == ["a.txt", "sub/b.txt"]


# ------------------------------------------------------------------ exclusions


@pytest.mark.parametrize(
    ("patterns", "folder", "expected"),
    [
        (["cache/*"], "cache", True),
        (["cache/*"], "cache/deep", True),
        (["cache*"], "cache", True),
        (["*"], "cache", True),
        (["*"], ".", False),
        (["*.tmp"], "cache", False),
        (["cache/*.tmp"], "cache", False),
        (["cache"], "cache", False),
        (["cache/"], "cache", False),
        (["cache?"], "cache", False),
        (["cache/a*"], "cache", False),
        (["other/*"], "cache", False),
        ([], "cache", False),
    ],
)
def test_a_folder_is_left_out_only_when_every_name_in_it_would_be(patterns, folder, expected):
    assert leaves_out(patterns, folder) is expected


def test_a_folder_left_out_by_a_signed_manifest_stays_left_out_and_is_shown(model, keys, system, capsys):
    (model / "cache").mkdir()
    (model / "cache" / "x.bin").write_text("x")
    system.block(model / "cache")
    assert seal(model, keys, "--exclude", "cache/*") == EXIT_OK
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_OK and data["excluded"] == ["cache/"] and data["errors"] == []
    assert main(["verify", str(model), "--pubkey", str(keys[1])]) == EXIT_OK
    assert "1 folder(s) that cannot be read" in capsys.readouterr().out


def test_a_partial_exclusion_does_not_hide_a_blocked_folder(model, keys, system, capsys):
    assert seal(model, keys, "--exclude", "*.tmp") == EXIT_OK
    system.block(model / "sub")
    assert verify(capsys, model, keys[1])[0] == EXIT_INTEGRITY


@pytest.mark.parametrize("how", ["changed after signing", "signed by someone else"])
def test_a_manifest_that_is_not_trusted_cannot_leave_a_folder_out(model, keys, system, capsys, how):
    seal(model, keys, *(["--exclude", "sub/*"] if how == "signed by someone else" else []))
    path = model / MANIFEST_NAME
    if how == "changed after signing":
        envelope = json.loads(path.read_text(encoding="utf-8"))
        envelope["manifest"]["exclude"] = ["sub/*"]
        path.write_text(json.dumps(envelope), encoding="utf-8")
    system.block(model / "sub")
    code, data = verify(capsys, model, keys[1] if how == "changed after signing" else keys[2])
    assert code == EXIT_AUTHENTICITY
    assert any("folder sub " in e for e in data["errors"]) and "sub/" not in data["excluded"]


# ------------------------------------------------------------------ seal


@pytest.mark.parametrize("blocked", ["sub", "a.txt", "."])
def test_seal_refuses_what_it_cannot_read_and_writes_nothing(model, keys, system, capsys, blocked):
    system.block(model / blocked)
    assert seal(model, keys) == EXIT_INTEGRITY
    assert blocked in capsys.readouterr().err
    assert not (model / MANIFEST_NAME).exists()


def test_seal_leaves_an_earlier_manifest_as_it_was(model, keys, system):
    seal(model, keys)
    before = (model / MANIFEST_NAME).read_bytes()
    system.block(model / "sub")
    assert seal(model, keys) == EXIT_INTEGRITY
    system.allow(model / "sub")
    assert (model / MANIFEST_NAME).read_bytes() == before


# ------------------------------------------------------------------ watch


@pytest.fixture
def watcher(model, keys):
    seal(model, keys)
    return Watcher(model, read_envelope(model / MANIFEST_NAME)["manifest"], manifest_path=model / MANIFEST_NAME)


def test_watch_reports_a_blocked_folder_once_and_stays_failed(model, watcher, system):
    assert watcher.poll() == [] and watcher.ok
    system.block(model / "sub")
    events = watcher.poll()
    assert [(e.kind, e.path, e.detail) for e in events] == [(UNREADABLE, "sub", {"reason": "PermissionError"})]
    assert watcher.poll() == [] and not watcher.ok
    system.allow(model / "sub")
    assert watcher.poll() == [] and not watcher.ok


def test_watch_keeps_quiet_about_a_folder_the_seal_leaves_out(model, keys, system):
    (model / "cache").mkdir()
    seal(model, keys, "--exclude", "cache/*")
    watcher = Watcher(model, read_envelope(model / MANIFEST_NAME)["manifest"], manifest_path=model / MANIFEST_NAME)
    system.block(model / "cache")
    assert watcher.poll() == [] and watcher.ok


def test_watch_sees_what_changed_while_a_folder_was_blocked(model, watcher, system):
    system.block(model / "sub")
    watcher.poll()
    (model / "sub" / "b.txt").write_text("changed")
    (model / "sub" / "new.txt").write_text("new")
    system.allow(model / "sub")
    assert [(e.kind, e.path) for e in watcher.poll()] == [("modified", "sub/b.txt"), ("added", "sub/new.txt")]


def test_watch_reads_a_blocked_file_again_when_it_can(model, watcher, system):
    system.block(model / "a.txt")
    os.utime(model / "a.txt", (1, 1))
    assert [(e.kind, e.path) for e in watcher.poll()] == [(UNREADABLE, "a.txt")]
    assert watcher.poll() == []
    system.allow(model / "a.txt")
    assert [(e.kind, e.path) for e in watcher.poll()] == [(RESTORED, "a.txt")]
    assert watcher.poll() == [] and not watcher.ok


def test_watch_reports_a_file_whose_details_are_refused(model, watcher, monkeypatch):
    real, refuse = Path.stat, [True]

    def stat(self, **kwargs):
        if self.name == "a.txt" and refuse[0]:
            raise PermissionError(errno.EACCES, "simulated", str(self))
        return real(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    assert [(e.kind, e.path) for e in watcher.poll()] == [(UNREADABLE, "a.txt")]
    refuse[0] = False
    assert watcher.poll() == [] and not watcher.ok


def test_watch_does_not_start_on_a_blocked_folder(model, keys, system, capsys):
    seal(model, keys)
    system.block(model / "sub")
    assert main(["watch", str(model), "--pubkey", str(keys[1]), "--duration", "1"]) == EXIT_INTEGRITY
    assert "not starting" in capsys.readouterr().out


# ------------------------------------------------------------------ the others that vouch for a folder


def test_check_does_not_call_the_seal_verified(model, keys, system, capsys):
    seal(model, keys)
    system.block(model / "sub")
    capsys.readouterr()
    assert main(["check", str(model), "--pubkey", str(keys[1]), "--json"]) == EXIT_INTEGRITY
    data = json.loads(capsys.readouterr().out)
    assert data["seal"]["status"] == "failed" and data["verdict"] == "do-not-use"


@pytest.mark.parametrize("trust", [False, True])
def test_check_does_not_take_a_seal_out_of_reach_for_a_missing_one(model, keys, tmp_path, monkeypatch, capsys, trust):
    away = tmp_path / "m.json"
    seal(model, keys, "--out", str(away))
    capsys.readouterr()
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(away):
            raise PermissionError(errno.EACCES, "simulated", str(away))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    args = ["check", str(model), "--manifest", str(away), "--json", *(["--pubkey", str(keys[1])] if trust else [])]
    assert main(args) == EXIT_INTEGRITY
    data = json.loads(capsys.readouterr().out)
    assert data["seal"]["status"] == "failed" and "PermissionError" in data["seal"]["lines"][0]


def test_pytest_plugin_refuses_to_run(model, keys, system):
    from modeloath.pytest_plugin import ModelOathSession, load_trust

    seal(model, keys)
    session = ModelOathSession([model], load_trust(str(keys[1])), None, None)
    system.block(model / "sub")
    with pytest.raises(pytest.exit.Exception, match="folder sub") as stopped:
        session.pytest_sessionstart(None)
    assert stopped.value.returncode == EXIT_INTEGRITY


def test_compare_refuses_a_model_it_cannot_list(model, tmp_path, system, capsys):
    base = tmp_path / "base"
    shutil.copytree(model, base)
    for blocked in (model / "sub", base / "sub"):
        system.block(blocked)
        assert main(["compare", str(model), "--base", str(base)]) == EXIT_INTEGRITY
        assert "cannot read the folder" in capsys.readouterr().err
        system.allow(blocked)


def test_compare_still_leaves_hidden_folders_and_broken_links_out(model, system, monkeypatch):
    from modeloath.weights import local_files

    (model / ".git").mkdir()
    (model / ".hidden").write_text("x")
    system.block(model / ".git")
    assert list(local_files(model)) == ["a.txt", "sub/b.txt"]
    real = Path.stat

    def stat(self, **kwargs):
        if self.name == "a.txt":
            raise FileNotFoundError(errno.ENOENT, "simulated")
        return real(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    assert list(local_files(model)) == ["sub/b.txt"]


def test_compare_names_a_file_whose_details_are_refused(model, monkeypatch):
    from modeloath.weights import local_files

    real = Path.stat

    def stat(self, **kwargs):
        if self.name == "a.txt":
            raise PermissionError(errno.EACCES, "simulated", str(self))
        return real(self, **kwargs)

    monkeypatch.setattr(Path, "stat", stat)
    with pytest.raises(UnreadableError, match="a.txt"):
        local_files(model)


@pytest.fixture
def attested(model, keys, tmp_path):
    data = tmp_path / "data"
    (data / "in").mkdir(parents=True)
    (data / "in" / "t.csv").write_text("a,b\n")
    (data / "u.csv").write_text("c,d\n")
    assert main(["training", "attest", str(model), "--data", str(data), "--key", str(keys[0])]) == EXIT_OK
    return data


def test_training_attest_refuses_what_it_cannot_list(attested, model, keys, system, tmp_path, capsys):
    system.block(attested / "in")
    out = tmp_path / "new.json"
    args = ["training", "attest", str(model), "--data", str(attested), "--key", str(keys[0]), "--out", str(out)]
    assert main(args) == EXIT_INTEGRITY
    assert "cannot read the folder" in capsys.readouterr().err and not out.exists()


@pytest.mark.parametrize("blocked", ["model folder", "model file", "data folder"])
def test_training_verify_fails_on_what_it_cannot_read(attested, model, keys, system, capsys, blocked):
    args = ["training", "verify", str(model), "--data", str(attested)]
    assert main([*args, "--pubkey", str(keys[1])]) == EXIT_OK
    capsys.readouterr()
    system.block({"model folder": model / "sub", "model file": model / "a.txt", "data folder": attested / "in"}[blocked])
    assert main([*args, "--pubkey", str(keys[1])]) == EXIT_INTEGRITY
    out = capsys.readouterr().out
    assert "cannot read the" in out and "RESULT: FAIL" in out
    assert ("the files are the ones that were trained" in out) is (blocked == "data folder")
    assert "missing" not in out
    assert main([*args, "--pubkey", str(keys[1]), "--json"]) == EXIT_INTEGRITY
    data = json.loads(capsys.readouterr().out)
    assert data["model_ok"] is (blocked == "data folder") and data["ok"] is False
    assert main([*args, "--pubkey", str(keys[2])]) == EXIT_AUTHENTICITY  # the signature still comes first


@pytest.mark.parametrize("code", [errno.EACCES, errno.EIO])
def test_training_verify_keeps_what_it_knows_when_the_data_is_out_of_reach(attested, model, keys, monkeypatch, capsys, code):
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(attested):
            raise OSError(code, "simulated", str(attested))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    capsys.readouterr()
    args = ["training", "verify", str(model), "--data", str(attested), "--pubkey", str(keys[1]), "--json"]
    assert main(args) == EXIT_INTEGRITY
    data = json.loads(capsys.readouterr().out)
    assert data["signature_ok"] and data["model_ok"] and "cannot read" in data["problems"][0]


# ------------------------------------------------------------------ for real


@pytest.fixture
def deny():
    """Take away the right to list a folder or read a file for real, and always give it back."""
    denied = []

    def run(path):
        denied.append(path)
        if os.name == "nt":
            subprocess.run(["icacls", str(path), "/deny", "*S-1-1-0:(RD)"], check=True, capture_output=True)
        else:
            path.chmod(0)
        try:
            os.listdir(path) if path.is_dir() else path.read_bytes()
        except PermissionError:
            return
        pytest.skip("this user can read everything (root)")

    def undo():
        while denied:
            path = denied.pop()
            if os.name == "nt":
                subprocess.run(["icacls", str(path), "/remove:d", "*S-1-1-0"], check=True, capture_output=True)
            else:
                path.chmod(0o700)

    run.undo = undo
    try:
        yield run
    finally:
        undo()


@pytest.mark.parametrize("blocked", ["extra", "a.txt"])
def test_with_a_real_permission(model, keys, deny, capsys, blocked):
    seal(model, keys)
    if blocked == "extra":
        (model / "extra").mkdir()
        (model / "extra" / "new.txt").write_text("x")
    deny(model / blocked)
    code, data = verify(capsys, model, keys[1])
    assert code == EXIT_INTEGRITY and f"{blocked} (PermissionError)" in data["errors"][0]
    before = (model / MANIFEST_NAME).read_bytes()
    assert seal(model, keys) == EXIT_INTEGRITY
    assert (model / MANIFEST_NAME).read_bytes() == before
    deny.undo()
    code, data = verify(capsys, model, keys[1])
    assert data["errors"] == [] and code == (EXIT_INTEGRITY if blocked == "extra" else EXIT_OK)


@pytest.fixture
def below(model, keys, tmp_path):
    """Make a folder that can be listed but not entered, or neither, for real. Windows has no such folder."""
    if os.name == "nt":
        pytest.skip("Windows lets a path below a blocked folder through")
    changed = []

    def run(path, mode):
        changed.append(path)
        path.chmod(mode)
        if os.access(path, os.X_OK):
            pytest.skip("this user can read everything (root)")

    yield run
    for path in reversed(changed):
        path.chmod(0o700)


@pytest.mark.parametrize("mode", [0, 0o400])
@pytest.mark.parametrize("where", ["root", "sub", "parent", "manifest"])
def test_really_blocked_folders(model, keys, below, tmp_path, capsys, where, mode):
    away = tmp_path / "away"
    away.mkdir()
    manifest = away / "m.json" if where == "manifest" else model / MANIFEST_NAME
    extra = ["--out", str(manifest)] if where == "manifest" else []
    assert seal(model, keys, *extra) == EXIT_OK
    before = manifest.read_bytes()
    base, attestation = tmp_path / "base", tmp_path / "t.json"
    shutil.copytree(model, base)
    signer = ["--key", str(keys[0])]
    assert main(["training", "attest", str(model), "--data", str(base), *signer, "--out", str(attestation)]) == EXIT_OK
    capsys.readouterr()
    blocked = {"root": model, "sub": model / "sub", "parent": tmp_path / "m", "manifest": away}[where]
    if where == "parent":  # everything below a folder of its own, so that the keys stay in reach
        box = tmp_path / "box"
        box.mkdir()
        model = model.rename(box / "m")
        manifest, blocked = model / MANIFEST_NAME, box
    below(blocked, mode)
    trust = ["--pubkey", str(keys[1])]
    given = ["--manifest", str(manifest)] if where == "manifest" else []
    commands = [
        ["verify", str(model), *trust, *given],
        ["watch", str(model), *trust, *given, "--duration", "0.1"],
        ["seal", str(model), *signer, *extra],
    ]
    if where != "manifest":
        commands += [
            ["seal", str(model), *signer, "--out", str(tmp_path / "new.json")],
            ["compare", str(model), "--base", str(base)],
            ["compare", str(base), "--base", str(model)],
            ["training", "attest", str(model), "--data", str(base), *signer, "--out", str(tmp_path / "new.json")],
            ["training", "verify", str(model), "--attestation", str(attestation), "--data", str(base), *trust],
        ]
    for command in commands:
        assert main(command) == EXIT_INTEGRITY, command
        said = capsys.readouterr()
        assert "PermissionError" in said.out + said.err and "RESULT: PASS" not in said.out, command
    assert not (tmp_path / "new.json").exists()
    blocked.chmod(0o700)
    assert manifest.read_bytes() == before


def test_the_error_is_a_manifest_error_for_code_that_catches_those(model, system):
    system.block(model / "sub")
    with pytest.raises(UnreadableError) as caught:
        manifest_module.build_manifest(model)
    assert isinstance(caught.value, manifest_module.ManifestError)
