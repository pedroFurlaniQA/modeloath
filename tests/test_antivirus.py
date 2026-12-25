"""--antivirus: what the installed antivirus says is reported, and no answer is never an all-clear."""

import json
import os
import re
import subprocess
import sys
from datetime import date, timedelta
from pathlib import Path

import pytest

from modeloath import antivirus, sarif
from modeloath.antivirus import Report, _clamav, _defender, not_checked
from modeloath.cli import EXIT_INTEGRITY, EXIT_OK, EXIT_USAGE, main
from modeloath.findings import DANGEROUS, Finding
from modeloath.hashing import sha256_file

MALWARE = Finding(DANGEROUS, "Microsoft Defender reports malware: Trojan:Win32/Test")


def answer(code, text=""):
    return lambda command, **_: subprocess.CompletedProcess(command, code, stdout=text.encode())


def raises(exc):
    def run(command, **_):
        raise exc

    return run


# Microsoft Defender ---------------------------------------------------------

FOLDER = r"C:\files"
FILES = {os.path.normcase(p): p for p in (r"C:\files\a.exe", r"C:\files\b.zip")}
CLEAN = f"Scan starting...\r\nScan finished.\r\nScanning {FOLDER} found no threats.\r\n"


def threats(*items):
    lines = [f"Scan starting...\r\nScan finished.\r\nScanning {FOLDER} found {len(items)} threats.\r\n"]
    lines.append("<===========================LIST OF DETECTED THREATS==========================>")
    for name, *resources in items:
        lines.append("----------------------------- Threat information ------------------------------")
        lines.append(f"Threat                  : {name}")
        lines.append(f"Resources               : {len(resources)} total")
        lines += [f"    {resource}" for resource in resources]
        lines.append("-" * 79)
    return "\r\n".join(lines)


@pytest.fixture
def defender(monkeypatch):
    monkeypatch.setattr(antivirus, "_defender_program", lambda: r"C:\defender\MpCmdRun.exe")

    def ask(runner, target=FOLDER):
        return _defender([target], FILES, runner)

    return ask


def test_defender_nothing_found(defender):
    report = defender(answer(0, CLEAN))
    assert (report.status, report.findings, report.general) == ("nothing-found", {}, [])


@pytest.mark.parametrize("code", [0, 2, 0x80508023])
def test_defender_detection_is_danger_whatever_the_exit_code(defender, code):
    text = threats(
        ("Trojan:Win32/One", r"file                : C:\files\a.exe"),
        ("Trojan:Win32/Two", r"containerfile       : C:\files\b.zip", r"file                : C:\files\b.zip->x\y.exe"),
    )
    report = defender(answer(code, text))
    assert report.status == "detected"
    assert {p: [f.message for f in fs] for p, fs in report.findings.items()} == {
        r"C:\files\a.exe": ["Microsoft Defender reports malware: Trojan:Win32/One"],
        r"C:\files\b.zip": ["Microsoft Defender reports malware: Trojan:Win32/Two"],
    }
    assert report.general == []


@pytest.mark.parametrize("text", [threats(("Virus:X", r"file : C:\elsewhere\c.exe")), threats(("Virus:X",)), "found 1 threats."])
def test_defender_detection_it_cannot_place_is_kept(defender, text):
    report = defender(answer(2, text))
    assert report.status == "detected" and report.general[0].severity == DANGEROUS


@pytest.mark.parametrize(
    "runner",
    [
        answer(2, "[Failed][0x80070002] O sistema"),
        answer(2, CLEAN),
        answer(0, ""),
        answer(0, "Something new"),
        answer(0, CLEAN + "1 item was skipped"),
        raises(subprocess.TimeoutExpired("x", 1)),
        raises(PermissionError(13, "no")),
    ],
)
def test_defender_without_a_clear_answer_is_not_checked(defender, runner):
    report = defender(runner)
    assert report.status == "not-checked" and all(f.unchecked for f in report.general)


def test_defender_folder_name_cannot_fake_an_answer(defender):
    named = r"C:\found no threats skipped found 3 threats"
    assert defender(answer(0, f"Scanning {named} found no threats."), named).status == "nothing-found"
    assert defender(answer(0, f"Scanning {named} was skipped."), named).status == "not-checked"


def test_no_defender_is_not_checked(monkeypatch):
    monkeypatch.setattr(antivirus, "_defender_program", lambda: None)
    assert _defender([FOLDER], FILES, answer(0, CLEAN)).status == "not-checked"


# ClamAV ---------------------------------------------------------------------

LOCAL = {p: p for p in ("/d/a.exe", "/d/b.zip")}


@pytest.fixture
def clam(monkeypatch):
    monkeypatch.setattr(antivirus, "CLAMSCAN", (sys.executable,))

    def ask(code, text, expected=LOCAL):
        def run(command, **_):
            version = command[1] == "--version"
            return subprocess.CompletedProcess(
                command, 0 if version else code, b"ClamAV 1.4.3/27800/Mon" if version else text.encode()
            )

        return _clamav(["/d"], expected, run)

    return ask


def test_clamav_nothing_found(clam):
    report = clam(0, "/d/a.exe: OK\n/d/b.zip: Empty file\n")
    assert report.status == "nothing-found"
    assert (report.version, report.database) == ("1.4.3", "27800 of Mon")


def test_clamav_file_it_skipped_is_not_checked_even_next_to_a_detection(clam):
    for said in ("", "/d/b.zip: Access denied\n", "/d/b.zip: OK\n/d/b.zip: Can't open file ERROR\n"):
        report = clam(1, "/d/a.exe: Win.Test FOUND\n" + said)
        assert report.findings["/d/a.exe"] == [Finding(DANGEROUS, "ClamAV reports malware: Win.Test")]
        assert [f.unchecked for f in report.findings["/d/b.zip"]] == [True], said


def test_clamav_limit_is_not_checked_and_not_malware(clam):
    report = clam(1, "/d/a.exe: OK\n/d/b.zip: Heuristics.Limits.Exceeded.MaxFileSize FOUND\n")
    assert report.status == "not-checked" and list(report.findings) == ["/d/b.zip"]


@pytest.mark.parametrize(
    "code,text,status",
    [
        (2, "", "not-checked"),
        (2, "/d/a.exe: OK\n/d/b.zip: OK\n", "not-checked"),
        (1, "", "detected"),
        (1, "/d/z: X FOUND\n", "detected"),
    ],
)
def test_clamav_problem_of_the_whole_run(clam, code, text, status):
    assert clam(code, text).status == status


def test_clamav_file_name_cannot_fake_an_answer(clam):
    odd = "/d/x: OK/evil"
    assert list(clam(1, f"{odd}: X FOUND\n", {odd: odd}).findings) == [odd]
    split = "/d/new\nline"
    assert clam(0, f"{split}: OK\n", {split: split}).status == "not-checked"


def test_no_clamav_is_not_checked(monkeypatch):
    monkeypatch.setattr(antivirus, "CLAMSCAN", ("/nowhere/clamscan",))
    assert _clamav(["/d"], LOCAL, answer(0)).status == "not-checked"


# Command line ---------------------------------------------------------------


@pytest.fixture
def folder(tmp_path):
    made = tmp_path / "files"
    made.mkdir()
    (made / "setup.exe").write_bytes(b"MZ" + bytes(100))
    (made / "notes.txt").write_text("hello\n")
    return made


@pytest.fixture
def says(monkeypatch):
    """Make the antivirus say something about the file with this name, or about the whole run."""

    def install(finding=None, name=None):
        def scan(targets, files, runner=None):
            report = Report("Microsoft Defender", "1", "2")
            for file in files:
                if finding and name == Path(file).name:
                    report.add(os.path.realpath(file), finding)
            if finding and name is None:
                report.general.append(finding)
            return report

        monkeypatch.setattr(antivirus, "scan", scan)

    return install


def test_check_reports_malware(folder, says, capsys, tmp_path):
    says(MALWARE, "setup.exe")
    assert main(["check", str(folder), "--antivirus", "--json", "--sarif", str(tmp_path / "s")]) == EXIT_INTEGRITY
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "do-not-use" and MALWARE.message in out["danger"]["setup.exe"]
    assert out["antivirus"]["status"] == "detected"
    results = json.loads((tmp_path / "s").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert "malware-detected" in {r["ruleId"] for r in results}


def test_nothing_found_removes_no_warning(folder, says, capsys):
    main(["check", str(folder), "--json"])
    before = json.loads(capsys.readouterr().out)
    assert before["antivirus"] is None
    says()
    assert main(["check", str(folder), "--antivirus", "--json"]) == EXIT_OK
    after = json.loads(capsys.readouterr().out)
    assert after["antivirus"]["status"] == "nothing-found"
    assert {k: after[k] for k in ("verdict", "careful", "danger")} == {k: before[k] for k in ("verdict", "careful", "danger")}
    assert main(["check", str(folder), "--antivirus", "--strict"]) == EXIT_INTEGRITY
    assert "no proof that they are safe" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("command", ["check", "scan", "hook"])
@pytest.mark.parametrize("name", [None, "notes.txt"])
def test_not_checked_fails_every_command(folder, says, command, name, capsys):
    says(not_checked("no answer"), name)
    target = str(folder / "notes.txt") if command == "hook" else str(folder)
    assert main([command, target]) == EXIT_OK
    assert main([command, target, "--antivirus"]) == EXIT_INTEGRITY
    assert "not checked by the antivirus: no answer" in " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("command", ["check", "scan", "hook"])
def test_one_file(folder, says, command):
    says(MALWARE, "notes.txt")
    assert main([command, str(folder / "notes.txt"), "--antivirus"]) == EXIT_INTEGRITY


def test_exception_needs_the_hash_and_never_covers_not_checked(folder, says, tmp_path):
    says(MALWARE, "notes.txt")
    until = (date.today() + timedelta(days=30)).isoformat()
    rules = tmp_path / "accepted.txt"
    run = ["check", str(folder), "--antivirus", "--exceptions", str(rules)]
    rules.write_text(f"notes.txt | reports malware | {until} | false alarm\n", encoding="utf-8")
    assert main(run) == EXIT_INTEGRITY
    digest = sha256_file(folder / "notes.txt")
    rules.write_text(f"notes.txt | reports malware | {until} | false alarm | sha256={digest}\n", encoding="utf-8")
    assert main(run) == EXIT_OK
    says(not_checked("reports malware"), "notes.txt")
    assert main(run) == EXIT_INTEGRITY


def test_hub_address_is_refused(capsys):
    assert main(["check", "hf://a/b", "--antivirus"]) == EXIT_USAGE
    assert "--antivirus needs the files on this computer" in capsys.readouterr().err


def test_hf_cache_names_every_file_that_shares_the_blob(tmp_path, monkeypatch, says, capsys):
    snapshot = tmp_path / "hub" / "models--a--b" / "snapshots" / "0123456789abcdef"
    snapshot.mkdir(parents=True)
    (tmp_path / "hub" / "models--a--b" / "blobs").mkdir()
    (snapshot / "notes.txt").write_text("x")
    says(MALWARE, "notes.txt")
    assert main(["scan", "--hf-cache", str(tmp_path / "hub"), "--antivirus", "--json"]) == EXIT_INTEGRITY
    assert MALWARE.message in capsys.readouterr().out


def test_symbolic_link_is_not_followed(folder, says, tmp_path, capsys):
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(folder / "notes.txt")
    except OSError:
        pytest.skip("this account cannot create links")
    says()
    assert main(["scan", str(link), "--antivirus"]) == EXIT_INTEGRITY


def test_threat_name_does_not_choose_another_rule():
    finding = Finding(DANGEROUS, "ClamAV reports malware: Pickle.secret.antivirus")
    assert sarif.rule_for(finding)[0] == "malware-detected"


# The real programs ----------------------------------------------------------


@pytest.mark.skipif(sys.platform != "win32" or not antivirus._defender_program(), reason="needs Microsoft Defender")
def test_real_defender_answers(folder):
    report = antivirus.scan([folder], folder.iterdir())
    if report.status == "not-checked":
        pytest.skip(f"Microsoft Defender is installed but not working here: {report.general}")
    assert report.status == "nothing-found"
    assert re.fullmatch(r"[\d.]+ of \d{4}-\d\d-\d\d", report.database)
    assert antivirus.scan([folder / "missing"], []).status == "not-checked"


@pytest.mark.skipif(
    sys.platform != "win32" or os.environ.get("GITHUB_ACTIONS") != "true",
    reason="writes the EICAR test file, which sets off the antivirus: only on a throwaway CI machine",
)
def test_real_defender_detects_the_eicar_test_file(folder):
    # Harmless by design, and in two pieces so that this source file sets nothing off.
    eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD" + "-ANTIVIRUS-TEST-FILE!$H+H*"
    target = folder / "eicar.com"
    try:
        target.write_text(eicar, encoding="ascii")
    except OSError as exc:
        pytest.skip(f"the antivirus blocked the file at once: {exc}")
    report = antivirus.scan([folder], [target])
    if report.status == "not-checked" or not target.exists():
        pytest.skip(f"Microsoft Defender did not scan here: {report}")
    assert report.status == "detected", report
    assert "EICAR" in report.findings[os.path.realpath(target)][0].message


@pytest.mark.skipif(os.environ.get("MODELOATH_TEST_CLAMAV") != "1", reason="needs ClamAV with only the test signature")
def test_real_clamav(folder):
    (folder / "bad.bin").write_bytes(b"xx modeloath-test sig")
    (folder / "locked").write_text("x")
    (folder / "locked").chmod(0)
    (folder / "-dash: OK").write_text("x")
    (folder / "ção").write_text("x")
    with (folder / "big").open("wb") as big:
        big.truncate(150 * 1024 * 1024)
    with (folder / "huge").open("wb") as huge:
        huge.truncate(2100 * 1024 * 1024)
    report = antivirus.scan([folder], folder.iterdir())
    found = {Path(p).name: [(f.severity, f.unchecked) for f in fs] for p, fs in report.findings.items()}
    assert found == {"bad.bin": [("dangerous", False)], "locked": [("warning", True)], "huge": [("warning", True)]}
    assert report.general == []
