"""Programs hidden where `check` did not look: inside archives, behind a far PE header, in a renamed installer.

Every file here is made by the test and does nothing: headers followed by zeros.
"""

import builtins
import bz2
import errno
import gzip
import io
import json
import lzma
import os
import pathlib
import pickle
import random
import struct
import subprocess
import tarfile
import zipfile
from datetime import date, timedelta

import pytest

from modeloath import archives, content, scancache
from modeloath.ai import DANGEROUS, WARNING, scan_file, scan_in_parts
from modeloath.cli import EXIT_INTEGRITY, EXIT_OK, main
from modeloath.source import FileObjectSource


def pe(offset=0x40):
    header = struct.pack("<HHIIIHHH", 0x8664, 0, 0, 0, 0, 240, 0x22, 0x20B) + bytes(238)
    return b"MZ" + bytes(0x3A) + struct.pack("<I", offset) + bytes(offset - 0x40) + b"PE\0\0" + header


def make_zip(*entries):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return buf.getvalue()


def make_tar(*entries, mode="w"):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as tf:
        for name, data in entries:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def locked_zip(name="secret.txt", data=b"hello"):
    """A zip whose only entry is marked as encrypted, in both of its headers."""
    raw = bytearray(make_zip((name, data)))
    raw[6] |= 1
    raw[raw.index(b"PK\x01\x02") + 8] |= 1
    return bytes(raw)


def ole(class_byte=None, shift=9, sector=0):
    """A compound file: a header and the root of its directory. class_byte 0x84 is an MSI, None an Office document."""
    head = bytearray(512)
    head[:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", head, 0x1E, shift)
    struct.pack_into("<I", head, 0x30, sector)
    root = bytearray(128)
    if class_byte is not None:
        root[0x50:0x60] = bytes([class_byte]) + bytes.fromhex("100c0000000000c000000000000046")
    return bytes(head).ljust((sector + 1) << shift, b"\0") + bytes(root) + bytes(512)


def scan(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return scan_file(path, name)


def dangers(findings):
    return [f.message for f in findings if f.severity == DANGEROUS]


def unchecked(findings):
    return [f.message for f in findings if f.unchecked]


# ------------------------------------------------------------------ inside archives


@pytest.mark.parametrize(
    ("name", "mode"), [("a.tar", "w"), ("a.tar.gz", "w:gz"), ("a.tgz", "w:gz"), ("a.tar.bz2", "w:bz2"), ("a.tar.xz", "w:xz")]
)
def test_a_program_disguised_inside_a_tar_is_dangerous(tmp_path, name, mode):
    found = dangers(scan(tmp_path, name, make_tar(("notes.txt", b"hi"), ("img/photo.jpg", pe()), mode=mode)))
    assert len(found) == 1 and found[0].startswith("img/photo.jpg: disguised program")


@pytest.mark.parametrize("compress", [gzip.compress, bz2.compress, lzma.compress, lambda d: lzma.compress(d, lzma.FORMAT_ALONE)])
def test_a_compressed_tar_is_recognized_whatever_its_name(tmp_path, compress):
    assert dangers(scan(tmp_path, "backup.dat", compress(make_tar(("photo.jpg", pe())))))


def test_an_old_tar_without_a_magic_number_is_read(tmp_path):
    raw = bytearray(make_tar(("photo.jpg", pe())))
    raw[257:265] = bytes(8)
    raw[148:156] = b" " * 8
    raw[148:156] = b"%06o\0 " % sum(raw[:512])
    assert dangers(scan(tmp_path, "backup.dat", bytes(raw)))


@pytest.mark.parametrize(
    "inner",
    [
        ("b.zip", make_zip(("photo.jpg", pe()))),
        ("b.dat", make_zip(("photo.jpg", pe()))),
        ("b.tar", make_tar(("photo.jpg", pe()))),
        ("b.tar.gz", make_tar(("photo.jpg", pe()), mode="w:gz")),
    ],
)
@pytest.mark.parametrize("outer", ["zip", "tar", "tar.gz"])
def test_an_archive_inside_an_archive_is_opened(tmp_path, inner, outer):
    data = {
        "zip": lambda: make_zip(inner),
        "tar": lambda: make_tar(inner),
        "tar.gz": lambda: make_tar(inner, mode="w:gz"),
    }[outer]()
    found = dangers(scan(tmp_path, f"a.{outer}", data))
    assert len(found) == 1 and found[0].startswith(f"{inner[0]}: photo.jpg: disguised program")


def test_a_double_extension_in_a_nested_zip_is_dangerous(tmp_path):
    assert any(
        "double extension" in m for m in dangers(scan(tmp_path, "a.zip", make_zip(("b.zip", make_zip(("cv.pdf.exe", pe()))))))
    )


def test_a_nested_archive_too_big_for_memory_is_read_as_a_stream(tmp_path, monkeypatch):
    monkeypatch.setattr(content, "IN_MEMORY", 100)
    monkeypatch.setattr(archives, "CHUNK", 1000)
    filler = random.Random(1).randbytes(20_000)  # does not compress: the stream must be gone over more than once
    inner = make_zip(("filler", filler), ("photo.jpg", pe(5000)), ("more", filler))
    findings = scan(tmp_path, "a.zip", make_zip(("b.zip", inner)))
    assert len(dangers(findings)) == 1 and not unchecked(findings)


def test_ordinary_nested_archives_stay_quiet(tmp_path):
    docx = make_zip(("word/document.xml", b"<w/>"), ("word/embeddings/t.xlsx", make_zip(("xl/workbook.xml", b"<x/>"))))
    data = make_zip(
        ("r.docx", docx), ("d.tar.gz", make_tar(("a.csv", b"a\n1\n"), mode="w:gz")), ("t.csv.gz", gzip.compress(b"a,b\n" * 900))
    )
    assert scan(tmp_path, "a.zip", data) == []
    assert scan(tmp_path, "a.tar", make_tar(("a.zip", data))) == []


def test_bytes_that_only_look_compressed_are_not_an_archive(tmp_path):
    entries = [("data/0", b"\x1f\x8b\x08\x00" + b"\x07" * 900), ("data/1", b"\x5d\x00\x00" + b"\x07" * 900), ("empty.zip", b"")]
    assert scan(tmp_path, "a.zip", make_zip(*entries)) == []
    assert scan(tmp_path, "empty.zip", b"") == []


# ------------------------------------------------------------------ limits


def nest(levels, data):
    for _ in range(levels):
        data = make_zip(("in.zip", data))
    return data


def test_the_depth_limit_is_reported_and_never_silent(tmp_path):
    inside = make_zip(("photo.jpg", pe()))
    assert dangers(scan(tmp_path, "ok.zip", nest(content.MAX_DEPTH, inside)))
    findings = scan(tmp_path, "deep.zip", nest(content.MAX_DEPTH + 1, inside))
    assert not dangers(findings)
    assert any("nested more than" in m for m in unchecked(findings))


@pytest.mark.parametrize("make", [make_zip, make_tar])
def test_the_entry_limit_covers_nested_archives_too(tmp_path, monkeypatch, make):
    monkeypatch.setattr(archives, "MAX_ENTRIES", 10)
    few = [(f"{n}.txt", b"x") for n in range(6)]
    assert not unchecked(scan(tmp_path, "ok.bin", make(*few)))
    findings = scan(tmp_path, "many.bin", make(("a.zip", make_zip(*few)), ("b.zip", make_zip(*few))))
    assert any("past the limit" in m for m in unchecked(findings))
    assert any(
        "past the limit" in m for m in unchecked(scan(tmp_path, "flat.bin", make(*[(f"{n}.txt", b"x") for n in range(12)])))
    )


@pytest.mark.parametrize("name", ["bomb.tar.gz", "bomb.zip"])
def test_the_byte_limit_stops_a_bomb(tmp_path, monkeypatch, name):
    monkeypatch.setattr(archives, "MIN_BYTES", 1024 * 1024)
    monkeypatch.setattr(content, "IN_MEMORY", 1024)
    bomb = make_tar(("zeros", bytes(8 * 1024 * 1024)), ("photo.jpg", pe()), mode="w:gz")
    findings = scan(tmp_path, name, bomb if name.endswith("gz") else make_zip(("b.tar.gz", bomb)))
    assert any("limits allow" in m for m in unchecked(findings))


# ------------------------------------------------------------------ what cannot be opened

BROKEN_TAR = make_tar(("a.txt", b"x" * 600), ("photo.jpg", pe()))
UNOPENABLE = {
    "locked.zip": locked_zip(),
    "outer.zip": make_zip(("locked.zip", locked_zip())),
    "outer.tar": make_tar(("locked.zip", locked_zip())),
    "broken.zip": make_zip(("a.txt", b"x"))[:-10],
    "garbage.zip": b"not a zip at all",
    "cut.tar.gz": make_tar(("a.txt", bytes(range(256)) * 90), mode="w:gz")[:-60],
    "damaged.tar": BROKEN_TAR[:1536] + b"\xff" * 512 + BROKEN_TAR[2048:],
    "data.7z": b"7z\xbc\xaf\x27\x1c" + bytes(50),
    "in7z.zip": make_zip(("data.7z", b"7z\xbc\xaf\x27\x1c" + bytes(50))),
    "data.tar.zst": b"\x28\xb5\x2f\xfd" + bytes(50),
}


@pytest.fixture(params=sorted(UNOPENABLE))
def unopenable(request, tmp_path):
    path = tmp_path / request.param
    path.write_bytes(UNOPENABLE[request.param])
    return path


def run_json(capsys, *args):
    capsys.readouterr()
    code = main([*map(str, args), "--json"])
    return code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize("strict", [[], ["--strict"]])
def test_check_fails_on_an_archive_it_cannot_open(unopenable, capsys, strict):
    code, data = run_json(capsys, "check", unopenable, *strict)
    assert code == EXIT_INTEGRITY
    assert data["not_checked"] == [unopenable.name]
    assert data["verdict"] == "look-first" and unopenable.name in data["careful"]
    assert main(["check", str(unopenable), *strict]) == EXIT_INTEGRITY
    out = " ".join(capsys.readouterr().out.split())
    assert "FAIL" in out and "could NOT be checked" in out and "SOURCE" not in out


def test_scan_and_hook_fail_on_an_archive_they_cannot_open(unopenable, tmp_path, capsys):
    sarif = tmp_path / "out.sarif"
    code, data = run_json(capsys, "scan", unopenable, f"--sarif={sarif}")
    assert code == EXIT_INTEGRITY
    assert set(data[unopenable.name][0]) == {"severity", "message"}  # the format has not changed
    assert [r["ruleId"] for r in json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]] == ["not-checked"]
    assert main(["scan", str(unopenable)]) == EXIT_INTEGRITY
    assert "could NOT be checked" in capsys.readouterr().out
    assert main(["hook", str(unopenable)]) == EXIT_INTEGRITY


@pytest.mark.parametrize("command", ["check", "scan"])
def test_no_exception_accepts_what_was_not_checked(tmp_path, capsys, command):
    path = tmp_path / "locked.zip"
    path.write_bytes(locked_zip())
    rules = tmp_path / "accepted.txt"
    until = (date.today() + timedelta(days=30)).isoformat()
    rules.write_text(f"locked.zip | protected by a password | {until} | we know | sha256={scancache.file_sha256(path)}\n")
    capsys.readouterr()
    assert main([command, str(path), "--exceptions", str(rules)]) == EXIT_INTEGRITY
    assert "cannot be accepted" in " ".join(capsys.readouterr().out.split())


def test_a_program_beside_a_locked_entry_is_still_reported(tmp_path, capsys):
    path = tmp_path / "a.zip"
    path.write_bytes(make_zip(("locked.zip", locked_zip()), ("photo.jpg", pe())))
    code, data = run_json(capsys, "check", path)
    assert code == EXIT_INTEGRITY and data["verdict"] == "do-not-use" and data["not_checked"] == ["a.zip"]


def test_the_name_of_an_entry_does_not_choose_the_sarif_rule(tmp_path, capsys):
    path, sarif = tmp_path / "a.zip", tmp_path / "out.sarif"
    path.write_bytes(locked_zip("CPF number.txt"))
    main(["scan", str(path), f"--sarif={sarif}"])
    assert json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"][0]["ruleId"] == "not-checked"


def test_an_unchecked_result_is_never_remembered(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(scancache.ENV_OFF, raising=False)
    path = tmp_path / "a.zip"
    path.write_bytes(make_zip(("locked.zip", locked_zip()), ("photo.jpg", pe())))
    for _ in range(2):
        code, data = run_json(capsys, "check", path)
        assert code == EXIT_INTEGRITY and data["not_checked"] == ["a.zip"] and data["from_cache"] == 0


def test_a_result_from_another_version_is_not_reused(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(scancache.ENV_OFF, raising=False)
    path = tmp_path / "a.tar"
    path.write_bytes(make_tar(("photo.jpg", pe())))
    monkeypatch.setitem(scancache._state, "fingerprint", "0" * 64)  # an older modeloath, which saw nothing
    scancache._store(scancache._entry_id(path, path.name, scancache.file_sha256(path)), [])
    assert run_json(capsys, "check", path)[0] == EXIT_OK  # the planted result is what that version reuses
    monkeypatch.setitem(scancache._state, "fingerprint", None)
    assert run_json(capsys, "check", path)[0] == EXIT_INTEGRITY


# ------------------------------------------------------------------ far PE headers


@pytest.mark.parametrize("offset", [0x40, 0xFF8, 0xFFE, 4096, 0x8000, 3 * 1024 * 1024])
def test_a_program_with_a_far_header_is_found(tmp_path, offset):
    data = pe(offset)
    for name, blob in (
        ("photo.jpg", data),
        ("a.zip", make_zip(("photo.jpg", data))),
        ("a.tgz", make_tar(("photo.jpg", data), mode="w:gz")),
    ):
        assert any("disguised program" in m for m in dangers(scan(tmp_path, name, blob))), name


@pytest.mark.parametrize("offset", [4096, 0xFFFFFFF0])
def test_a_header_offset_that_leads_nowhere_is_not_a_program(tmp_path, offset):
    data = b"MZ" + bytes(0x3A) + struct.pack("<I", offset) + bytes(9000)
    assert scan(tmp_path, "data.bin", data) == []
    assert scan(tmp_path, "a.zip", make_zip(("data.bin", data))) == []


def test_a_far_header_is_found_in_a_file_read_in_parts():
    source = FileObjectSource(io.BytesIO(pe(4096)), "weights.safetensors")
    assert any("disguised program" in m for m in dangers(scan_in_parts(source, "weights.safetensors")))


# ------------------------------------------------------------------ installers


@pytest.mark.parametrize("class_byte", [0x84, 0x86, 0x82])
@pytest.mark.parametrize(("shift", "sector"), [(9, 0), (12, 3)])
def test_a_renamed_installer_is_disguised(tmp_path, class_byte, shift, sector):
    data = ole(class_byte, shift, sector)
    found = dangers(scan(tmp_path, "report.doc", data))
    assert len(found) == 1 and "Windows installer" in found[0]
    assert dangers(scan(tmp_path, "a.zip", make_zip(("report.doc", data))))


def test_an_installer_by_its_right_name_is_not_disguised(tmp_path):
    program, unread = scan(tmp_path, "setup.msi", ole(0x84))
    assert program.severity == WARNING and "disguised" not in program.message
    assert unread.unchecked  # it has the class of an installer and no database inside
    assert scan(tmp_path, "part.msm", ole(0x84)) == []


@pytest.mark.parametrize("data", [ole(), ole(0x85), ole(0x84)[:560], ole(0x84)[:40], ole(0x84, shift=9)[:0x1E] + b"\xff" * 600])
def test_an_office_document_is_not_an_installer(tmp_path, data):
    assert dangers(scan(tmp_path, "report.doc", data)) == []


# ------------------------------------------------------------------ honest programs


@pytest.mark.parametrize("name", ["control.ocx", "addin.xll", "bootx64.efi"])
def test_an_honest_component_is_a_program_but_not_disguised(tmp_path, name):
    findings = scan(tmp_path, name, pe())
    assert [f.severity for f in findings] == [WARNING] and "disguised" not in findings[0].message
    assert dangers(scan(tmp_path, f"report.pdf{name[-4:]}", pe()))  # a double extension is still one


# ------------------------------------------------------------------ what the system does not let us read


@pytest.fixture
def deny():
    """Take away the right to read a file or list a folder, and give it back at the end."""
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

    yield run
    for path in denied:
        if os.name == "nt":
            subprocess.run(["icacls", str(path), "/remove:d", "*S-1-1-0"], check=True, capture_output=True)
        else:
            path.chmod(0o700)


@pytest.mark.parametrize("kind", ["file", "folder"])
def test_what_the_system_does_not_let_us_read_fails_the_run(tmp_path, capsys, deny, kind):
    root, sarif = tmp_path / "in", tmp_path / "out.sarif"
    (root / "sub").mkdir(parents=True)
    (root / "ok.txt").write_text("hello")
    (root / "sub" / "photo.jpg").write_bytes(pe())
    blocked = "sub" if kind == "folder" else "sub/photo.jpg"
    deny(root / blocked)
    code, data = run_json(capsys, "check", root)
    assert code == EXIT_INTEGRITY and data["not_checked"] == [blocked] and data["verdict"] == "look-first"
    assert f"let modeloath read this {kind} (PermissionError)" in data["careful"][blocked][0]
    code, data = run_json(capsys, "scan", root, f"--sarif={sarif}")
    assert code == EXIT_INTEGRITY and len(data[blocked]) == 1
    assert [r["ruleId"] for r in json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]] == ["not-checked"]
    rules = tmp_path / "accepted.txt"
    rules.write_text(f"{blocked} | did not let modeloath | {date.today() + timedelta(days=9)} | we know\n")
    assert main(["check", str(root), "--exceptions", str(rules)]) == EXIT_INTEGRITY
    if kind == "file":
        assert main(["check", str(root / blocked)]) == EXIT_INTEGRITY
        assert main(["hook", str(root / blocked)]) == EXIT_INTEGRITY
    else:
        assert main(["check", str(root / blocked)]) == EXIT_INTEGRITY  # the folder itself, with nothing else to show


@pytest.mark.skipif(os.name == "nt", reason="Windows lets a path below a blocked folder through")
@pytest.mark.parametrize("mode", [0, 0o400])
def test_a_real_path_below_a_blocked_folder_fails_the_run(tmp_path, capsys, mode):
    box, rules = tmp_path / "box", tmp_path / "accepted.txt"
    box.mkdir()
    path = box / "a.txt"
    path.write_text("hello")
    rules.write_text(f"a.txt | did not let modeloath | {date.today() + timedelta(days=9)} | we know\n")
    box.chmod(mode)
    try:
        if os.access(path, os.R_OK):
            pytest.skip("this user can read everything (root)")
        for command in ("check", "scan", "hook"):
            args = [f"--sarif={tmp_path / 'out.sarif'}", "--exceptions", str(rules), str(path)]
            assert main([command, *args]) == EXIT_INTEGRITY
            assert "did not let modeloath read" in " ".join(capsys.readouterr().out.split())
        for command in ("check", "scan"):
            assert main([command, str(box)]) == EXIT_INTEGRITY
    finally:
        box.chmod(0o700)


@pytest.mark.parametrize("trust", [False, True])
def test_a_seal_out_of_reach_is_not_a_missing_seal(tmp_path, monkeypatch, capsys, trust):
    folder, seal = tmp_path / "in", tmp_path / "seals" / "m.json"
    folder.mkdir()
    (folder / "a.txt").write_text("hello")
    assert main(["keygen", "--out-dir", str(tmp_path / "keys")]) == 0
    capsys.readouterr()
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(seal):
            raise PermissionError(errno.EACCES, "simulated", str(seal))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    args = [str(folder), "--manifest", str(seal), *(["--pubkey", str(tmp_path / "keys" / "modeloath.pub")] if trust else [])]
    code, data = run_json(capsys, "check", *args)
    assert code == EXIT_INTEGRITY and data["seal"]["status"] == "failed" and data["verdict"] == "do-not-use"
    assert "PermissionError" in data["seal"]["lines"][0]


@pytest.mark.parametrize("command", [["convert"], ["crosscheck"], ["compare", "--base", "."], ["training", "verify"]])
def test_a_command_the_system_refuses_ends_with_a_message(tmp_path, monkeypatch, capsys, command):
    path = tmp_path / "m.pt"
    path.write_bytes(b"x")
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(path):
            raise PermissionError(errno.EACCES, "simulated", str(path))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    if command[0] == "training":
        command = [*command, "--pubkey", "none.pub"]
    assert main([*command, str(path)]) == EXIT_INTEGRITY
    err = capsys.readouterr().err
    assert "did not let modeloath use" in err and "m.pt" in err


def test_a_snapshot_the_system_will_not_describe_is_not_skipped(tmp_path, monkeypatch):
    from modeloath import hf

    snap = tmp_path / "models--org--model" / "snapshots" / "abc"
    snap.mkdir(parents=True)
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(snap):
            raise PermissionError(errno.EACCES, "simulated", str(snap))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    assert unchecked(hf.scan_cache(str(tmp_path)).findings["org/model"])


@pytest.mark.parametrize("name", ["notes.txt", "model.pt", "package.json", "data.jsonl", "AGENTS.md"])
def test_a_file_blocked_after_it_was_opened_is_reported_once(tmp_path, monkeypatch, name):
    """An antivirus can take a file away between two reads."""
    path = tmp_path / name
    path.write_bytes(make_zip(("a", b"b")) if name == "model.pt" else b"{}")
    real, opened = open, []

    def flaky(file, *args, **kwargs):
        if str(file) == str(path):
            opened.append(1)
            if len(opened) > 1:
                raise PermissionError(13, "blocked", str(file))
        return real(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", flaky)
    findings = scan_file(path, name)
    assert len([m for m in unchecked(findings) if "did not let modeloath read" in m or "PermissionError" in m]) == 1


def test_a_blocked_folder_in_the_hub_cache_fails_the_run(tmp_path, capsys, deny):
    snapshot = tmp_path / "models--org--name" / "snapshots" / "0123456789abcdef"
    (snapshot / "sub").mkdir(parents=True)
    (snapshot / "config.json").write_text("{}")
    deny(snapshot / "sub")
    code, data = run_json(capsys, "check", "--hf-cache", tmp_path)
    assert code == EXIT_INTEGRITY and data["not_checked"] == ["org/name@0123456789/sub"]


def test_a_file_blocked_for_a_moment_is_not_checked(tmp_path, monkeypatch):
    from modeloath import ai

    def blocked(path, head):
        raise PermissionError(13, "blocked", str(path))

    monkeypatch.setattr(ai, "_model_format_findings", blocked)  # every other read works
    path = tmp_path / "model.pt"
    path.write_bytes(make_zip(("a", b"b")))
    assert any("did not let modeloath read" in m for m in unchecked(scan_file(path, "model.pt")))


GGUF = b"GGUF" + struct.pack("<IQQ", 3, 0, 1) + struct.pack("<Q", 1) + b"k" + struct.pack("<IQ", 8, 1) + b"v"
NPY = (
    b"\x93NUMPY\x01\x00"
    + struct.pack("<H", 118)
    + b"{'descr': '<f8', 'fortran_order': False, 'shape': (1,), }".ljust(118)
    + bytes(8)
)
PLAIN = pickle.dumps({"a": [1, 2, 3]}, protocol=2)
LONG = pickle.dumps(list(range(20_000)), protocol=2)  # takes several reads
READ_IN_MANY_WAYS = {
    "notes.txt": b"hello\n" * 50,
    "text.txt": b"cos\n" + b"x" * 50,
    "model.pkl": PLAIN,
    "two.pkl": PLAIN + PLAIN + b"\x00" * 9000,
    "model.joblib": gzip.compress(PLAIN),
    "table.csv.gz": gzip.compress(b"a,b\n1,2\n" * 90),
    "model.pt": make_zip(("m/data.pkl", PLAIN), ("m/data/0", LONG)),
    "arrays.npz": make_zip(("a.npy", NPY)),
    "model.keras": make_zip(("config.json", b"{}")),
    "model.gguf": GGUF,
    "model.safetensors": struct.pack("<Q", 2) + b"{}",
    "data.tar.bz2": make_tar(("a.txt", b"x" * 900), mode="w:bz2"),
    "deep.zip": make_zip(("b.zip", make_zip(("a.txt", b"x"))), ("c.txt", b"y")),
    "data.jsonl": b'{"prompt": "a", "completion": "b"}\n' * 9,
    "package.json": b"{}",
    "AGENTS.md": b"# hi\n",
    "photo.jpg": pe(9000),
    "report.doc": ole(),
    "report.pdf": b"%PDF-1.4\n" + b"x" * 90,
}


class Faults:
    """Opens files for real, and fails the open or read number `at`, once: a moment's lock, a bad sector."""

    def __init__(self, monkeypatch, path, code):
        self.path, self.code, self.at, self.count, self.real = str(path), code, -1, 0, open
        for module, name in ((builtins, "open"), (io, "open"), (bz2, "_builtin_open")):
            if hasattr(module, name):
                monkeypatch.setattr(module, name, self.open)

    def step(self):
        self.count += 1
        if self.count == self.at:
            raise OSError(self.code, "simulated", self.path)

    def open(self, file, mode="r", *args, **kwargs):
        if str(file) != self.path:
            return self.real(file, mode, *args, **kwargs)
        self.step()
        faults = self

        class Raw(io.FileIO):
            def readinto(self, buffer):
                faults.step()
                return super().readinto(buffer)

            def readall(self):
                faults.step()
                return super().readall()

        raw = io.BufferedReader(Raw(file, "rb"))
        return raw if "b" in mode else io.TextIOWrapper(raw, kwargs.get("encoding"), kwargs.get("errors"), kwargs.get("newline"))


@pytest.mark.parametrize("code", [errno.EACCES, errno.EIO, errno.ENOENT, errno.ENOSPC])
def test_every_kind_of_refusal_by_the_system_counts(tmp_path, monkeypatch, code):
    path = tmp_path / "a.txt"
    path.write_text("hello")
    Faults(monkeypatch, path, code).at = 1
    assert unchecked(scan_file(path, "a.txt"))


@pytest.mark.parametrize("name", sorted(READ_IN_MANY_WAYS))
def test_no_refused_read_is_ever_silent(tmp_path, monkeypatch, name):
    """Fail each open and each read of the file in turn: every time, the file must come out as not checked."""
    path = tmp_path / name
    path.write_bytes(READ_IN_MANY_WAYS[name])
    faults = Faults(monkeypatch, path, errno.EACCES)
    assert not unchecked(scan_file(path, name))
    reads = faults.count
    assert reads >= 2
    for at in range(1, reads + 1):
        faults.at, faults.count = at, 0
        assert unchecked(scan_file(path, name)), f"read {at} of {reads} was refused and nobody said so"


def test_what_was_found_before_the_refusal_still_counts(tmp_path, monkeypatch):
    path = tmp_path / "model.pkl"
    path.write_bytes(b"cos\nsystem\n(S'echo'\ntR0" + b"N0" * 60_000 + b"N.")
    faults = Faults(monkeypatch, path, errno.EIO)
    scan_file(path, path.name)
    kept = 0
    for at in range(1, faults.count + 1):
        faults.at, faults.count = at, 0
        found = scan_file(path, path.name)
        assert unchecked(found)
        kept += any("system" in m for m in dangers(found))
    assert kept


@pytest.mark.parametrize("command", ["check", "scan", "hook"])
def test_a_file_that_disappears_during_the_run_fails_it(tmp_path, monkeypatch, capsys, command):
    monkeypatch.delenv(scancache.ENV_OFF, raising=False)
    path = tmp_path / "a.txt"
    path.write_text("hello")
    Faults(monkeypatch, path, errno.ENOENT).at = 1
    monkeypatch.setattr(scancache, "file_sha256", lambda p: "0" * 64)
    stored = []
    monkeypatch.setattr(scancache, "_store", lambda *a: stored.append(a))
    assert main([command, str(path)]) == EXIT_INTEGRITY
    assert "FileNotFoundError" in capsys.readouterr().out and not stored


@pytest.mark.parametrize("command", ["check", "scan"])
def test_a_folder_that_cannot_be_listed_fails_the_run(tmp_path, monkeypatch, capsys, command):
    (tmp_path / "sub").mkdir()
    (tmp_path / "a.txt").write_text("hello")
    real = os.scandir

    def scandir(path="."):
        if os.path.basename(os.fspath(path)) == "sub":
            raise PermissionError(errno.EACCES, "simulated", os.fspath(path))
        return real(path)

    monkeypatch.setattr(os, "scandir", scandir)
    code, data = run_json(capsys, command, tmp_path)
    assert code == EXIT_INTEGRITY
    assert "sub" in (data["careful"] if command == "check" else data)


@pytest.mark.parametrize("command", ["check", "scan", "hook"])
def test_a_path_the_system_will_not_describe_fails_the_run(tmp_path, monkeypatch, capsys, command):
    path = tmp_path / "a.txt"
    path.write_text("hello")
    real = os.stat

    def stat(target, *args, **kwargs):
        if str(target) == str(path):
            raise PermissionError(errno.EACCES, "simulated", str(path))
        return real(target, *args, **kwargs)

    monkeypatch.setattr(os, "stat", stat)
    monkeypatch.setattr(os, "lstat", lambda target, **kw: stat(target, follow_symlinks=False, **kw))
    if hasattr(pathlib, "_normal_accessor"):  # Python 3.10: pathlib took its own reference to os.stat when imported
        monkeypatch.setattr(pathlib._normal_accessor, "stat", stat)
    assert main([command, str(path)]) == EXIT_INTEGRITY
    assert "did not let modeloath read" in " ".join(capsys.readouterr().out.split())


@pytest.mark.skipif(os.name != "nt", reason="Windows locks")
@pytest.mark.parametrize("command", ["check", "scan", "hook"])
def test_a_file_another_program_holds_open_fails_the_run(tmp_path, capsys, command):
    import ctypes

    path = tmp_path / "a.txt"
    path.write_text("hello")
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)  # read, shared with nobody
    assert handle != ctypes.c_void_p(-1).value
    try:
        assert main([command, str(path)]) == EXIT_INTEGRITY
        assert "PermissionError" in capsys.readouterr().out
    finally:
        kernel.CloseHandle(handle)
    assert main([command, str(path)]) == EXIT_OK


def test_a_file_the_hub_stops_sending_is_not_checked(tmp_path, monkeypatch):
    from modeloath import hf

    def broken(*args):
        raise hf.HubError("the connection was lost")

    monkeypatch.setattr(hf, "_download", broken)
    result = hf.RepoScan(None, "0" * 40)
    assert hf._check_one(None, "https://hub.invalid/x", "config.json", 10, 100, tmp_path, result) is None
    assert result.failed == [("config.json", "the connection was lost")]  # test_hf.py checks that this fails the run


def test_a_repository_folder_that_cannot_be_listed_fails_the_hub_cache_check(tmp_path, monkeypatch, capsys):
    from pathlib import Path

    snapshots = tmp_path / "models--org--name" / "snapshots"
    snapshots.mkdir(parents=True)
    real = Path.iterdir

    def iterdir(self):
        if self == snapshots:
            raise PermissionError(errno.EACCES, "simulated", str(self))
        return real(self)

    monkeypatch.setattr(Path, "iterdir", iterdir)
    code, data = run_json(capsys, "check", "--hf-cache", tmp_path)
    assert code == EXIT_INTEGRITY and data["not_checked"] == ["org/name"]


def test_a_refusal_in_a_second_pickle_is_reported():
    """What follows the first pickle may be tensor bytes, so a parse error there is normal. A refused read is not."""
    from modeloath import ai

    class Refused(io.BytesIO):
        def read(self, n=-1):
            data = super().read(n)
            if not data:
                raise OSError(errno.EIO, "simulated")
            return data

    assert unchecked(ai._scan_pickle_stream(Refused(PLAIN + PLAIN[:-1]), ""))
    assert not unchecked(ai._scan_pickle_stream(io.BytesIO(PLAIN + PLAIN[:-1]), ""))


@pytest.mark.parametrize("real_link", [True, False])
def test_a_broken_link_in_the_hub_cache_fails_the_run(tmp_path, monkeypatch, capsys, real_link):
    """The snapshot names a file whose contents are gone from the blobs folder: nothing was checked."""
    from pathlib import Path

    repo = tmp_path / "models--org--name"
    snapshot = repo / "snapshots" / "0123456789abcdef"
    snapshot.mkdir(parents=True)
    (repo / "blobs").mkdir()
    link, blob = snapshot / "model.pt", repo / "blobs" / "gone"
    if real_link:
        try:
            link.symlink_to(blob)
        except OSError:
            pytest.skip("this user cannot make links")
    else:
        link.write_bytes(b"")  # stands in for the link where the system does not allow one
        is_symlink, resolve = Path.is_symlink, Path.resolve
        monkeypatch.setattr(Path, "is_symlink", lambda self: self == link or is_symlink(self))
        monkeypatch.setattr(Path, "resolve", lambda self, *a, **kw: resolve(blob if self == link else self, *a, **kw))
    for strict in ([], ["--strict"]):
        code, data = run_json(capsys, "check", "--hf-cache", tmp_path, *strict)
        assert code == EXIT_INTEGRITY and data["not_checked"] == ["org/name@0123456789/model.pt"]
    assert run_json(capsys, "scan", "--hf-cache", tmp_path)[0] == EXIT_INTEGRITY
