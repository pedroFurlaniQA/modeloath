"""SARIF for GitHub code scanning, the pre-commit hook, and the scan Action."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, timedelta
from pathlib import Path

import pytest

from modeloath import exceptions, sarif
from modeloath.cli import main
from modeloath.findings import DANGEROUS, INFO, WARNING, Finding

ROOT = Path(__file__).resolve().parents[1]
PAYLOAD = b"\x80\x02cos\nsystem\nX\x06\x00\x00\x00echo x\x85R."
SOON = (date.today() + timedelta(days=30)).isoformat()


@pytest.fixture(autouse=True)
def no_env_exceptions(monkeypatch):
    monkeypatch.delenv(exceptions.ENV, raising=False)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A project folder, used as the current directory like pre-commit and CI do."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "models").mkdir()
    (tmp_path / "models" / "evil.pt").write_bytes(PAYLOAD)
    (tmp_path / "models" / "config.json").write_text('{"auto_map": {"AutoModel": "modeling.Model"}}')
    (tmp_path / "models" / "weights.npy").write_bytes(
        b"\x93NUMPY\x01\x00v\x00{'descr': '<f4', 'fortran_order': False, 'shape': (1,), }" + b" " * 60 + b"\n" + bytes(4)
    )
    return tmp_path


# ------------------------------------------------------------------ SARIF


@pytest.mark.parametrize(
    ("message", "rule"),
    [
        ("archive/data.pkl: imports os.system, which can run code or touch files/network when loaded", "runs-code-on-load"),
        ("imports mylib.Thing, not on the allowlist of known-safe ML callables", "unknown-import"),
        ("config points at custom code (auto_map): loading with trust_remote_code=True runs Python files", "remote-code"),
        ("contains 1 AWS access key: anyone who gets this file can use it", "secret"),
        ("contains 2 payment card number(s): personal data that must not be shared", "personal-data"),
        ("double extension: looks like a pdf file but is a exe", "disguised-file"),
        ("symbolic link: it may point anywhere; not followed", "escapes-folder"),
        ("GGUF metadata is malformed; its chat template could not be inspected", "chat-template"),
        ("could not read the file (PermissionError); contents unverified", "not-checked"),
    ],
)
def test_each_kind_of_finding_has_its_own_rule(message, rule):
    assert sarif.rule_for(Finding(WARNING, message))[0] == rule


def test_unknown_findings_fall_back_by_severity():
    assert sarif.rule_for(Finding(DANGEROUS, "something new"))[0] == "dangerous"
    assert sarif.rule_for(Finding(WARNING, "something new"))[0] == "look-first"


def test_scan_writes_sarif_that_github_can_read(repo, capsys):
    assert main(["scan", "models", "--sarif", "out.sarif"]) == 1
    log = json.loads((repo / "out.sarif").read_text(encoding="utf-8"))
    assert log["version"] == "2.1.0" and log["$schema"].endswith("sarif-2.1.0.json")
    run = log["runs"][0]
    assert run["tool"]["driver"]["name"] == "modeloath"
    rules = {r["id"]: r for r in run["tool"]["driver"]["rules"]}
    results = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]: r for r in run["results"]}
    assert set(results) == {"models/evil.pt", "models/config.json"}  # relative to the repository root; INFO left out
    assert results["models/evil.pt"]["level"] == "error" and results["models/evil.pt"]["ruleId"] == "runs-code-on-load"
    assert results["models/config.json"]["level"] == "warning"
    assert rules["runs-code-on-load"]["properties"]["security-severity"] == "9.0"
    for result in run["results"]:
        assert result["ruleId"] in rules and len(result["partialFingerprints"]["modeloathFinding/v1"]) == 64


def test_sarif_fingerprints_do_not_change_between_runs(repo):
    main(["scan", "models", "--sarif", "a.sarif"])
    main(["check", "models", "--sarif", "b.sarif"])
    a, b = (json.loads((repo / n).read_text(encoding="utf-8"))["runs"][0]["results"] for n in ("a.sarif", "b.sarif"))
    assert sorted(r["partialFingerprints"]["modeloathFinding/v1"] for r in a) == sorted(
        r["partialFingerprints"]["modeloathFinding/v1"] for r in b
    )


def test_accepted_findings_stay_in_the_sarif_as_suppressed_with_their_reason(repo, tmp_path_factory):
    rules = tmp_path_factory.mktemp("rules") / "accepted.txt"
    rules.write_text(f"evil.pt | os.system | {SOON} | test fixture | sha256={hashlib.sha256(PAYLOAD).hexdigest()}\n")
    assert main(["check", "models", "--exceptions", str(rules), "--sarif", "out.sarif"]) == 0
    results = json.loads((repo / "out.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    evil = next(r for r in results if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "models/evil.pt")
    assert evil["suppressions"] == [{"kind": "external", "status": "accepted", "justification": f"test fixture (until {SOON})"}]


def test_info_is_only_in_the_sarif_when_asked():
    outcome = exceptions.Outcome({"a.pt": [Finding(INFO, "pickle-based format: loading it can run code")]})
    assert sarif.build("x", outcome)["runs"][0]["results"] == []
    assert len(sarif.build("x", outcome, include_info=True)["runs"][0]["results"]) == 1


def test_hub_findings_point_at_the_hub():
    outcome = exceptions.Outcome({"model.pkl": [Finding(DANGEROUS, "imports os.system, which can run code")]})
    result = sarif.build("hf://org/model", outcome)["runs"][0]["results"][0]
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "hf://org/model/model.pkl"


# ------------------------------------------------------------------ pre-commit hook


def test_the_hook_fails_on_danger_and_names_the_file(repo, capsys):
    assert main(["hook", "models/evil.pt", "models/weights.npy"]) == 1
    out = capsys.readouterr().out
    assert "DANGER  models/evil.pt" in out and "weights.npy" not in out


def test_the_hook_passes_clean_files_and_warnings_unless_strict(repo, capsys):
    assert main(["hook", "models/weights.npy", "models/config.json"]) == 0
    assert "CAREFUL models/config.json" in capsys.readouterr().out
    assert main(["hook", "--strict", "models/config.json"]) == 1


def test_the_hook_skips_files_deleted_in_the_commit_and_runs_with_none(repo):
    assert main(["hook", "models/gone.pt"]) == 0
    assert main(["hook"]) == 0


def test_the_hook_honours_exceptions_and_writes_sarif(repo, capsys):
    rules = repo / "accepted.txt"
    rules.write_text(f"models/evil.pt | os.system | {SOON} | test fixture | sha256={hashlib.sha256(PAYLOAD).hexdigest()}\n")
    assert main(["hook", "--exceptions", "accepted.txt", "--sarif", "hook.sarif", "models/evil.pt"]) == 0
    assert "ACCEPTED models/evil.pt" in capsys.readouterr().out
    results = json.loads((repo / "hook.sarif").read_text(encoding="utf-8"))["runs"][0]["results"]
    assert results[0]["suppressions"][0]["justification"].startswith("test fixture")


def test_the_hook_definitions_point_at_the_hook_command():
    text = (ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8")
    assert text.count("entry: modeloath hook") == 2 and "id: modeloath\n" in text and "id: modeloath-all\n" in text
    pattern = re.search(r"files: (.+)", text).group(1)
    for name in ("model.pt", "W.SAFETENSORS", "a/b/model.gguf", "x.pkl", "data.npz", "m.onnx"):
        assert re.search(pattern, name), name
    for name in ("train.py", "README.md", "config.json"):
        assert not re.search(pattern, name), name


# ------------------------------------------------------------------ GitHub Actions


@pytest.mark.parametrize("action", ["action.yml", "scan/action.yml"])
def test_action_inputs_never_reach_a_shell_through_expressions(action):
    """`${{ }}` inside run: is pasted into the script before bash parses it: a crafted input becomes code."""
    lines = (ROOT / action).read_text(encoding="utf-8").splitlines()
    in_run, indent = False, 0
    for line in lines:
        stripped = line.lstrip()
        if stripped.startswith("run: |"):
            in_run, indent = True, len(line) - len(stripped)
            continue
        if in_run and stripped and len(line) - len(stripped) <= indent:
            in_run = False
        if in_run:
            assert "${{" not in line, line
        elif stripped.startswith("run: "):
            assert "${{" not in stripped, line


def test_the_scan_action_uploads_before_failing_and_reads_pr_exceptions_from_the_base_branch():
    text = (ROOT / "scan" / "action.yml").read_text(encoding="utf-8")
    upload, fail = text.index("upload-sarif@"), text.index("name: Fail on findings")
    assert upload < fail and "if: always()" in text[upload:]
    assert "github.base_ref" in text and 'git show "FETCH_HEAD:$MODELOATH_EXCEPTIONS_FILE"' in text
    yaml = pytest.importorskip("yaml")
    action = yaml.safe_load(text)
    assert action["runs"]["using"] == "composite"
    assert {"path", "exceptions", "strict", "sarif", "upload-sarif"} <= set(action["inputs"])


def test_the_readme_snippets_use_hooks_and_inputs_that_exist():
    yaml = pytest.importorskip("yaml")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme[readme.index("## Check every commit and pull request") :]
    precommit, workflow = (yaml.safe_load(b) for b in re.findall(r"```yaml\n(.*?)```", section, re.S)[:2])
    hooks = {h["id"] for h in yaml.safe_load((ROOT / ".pre-commit-hooks.yaml").read_text(encoding="utf-8"))}
    assert {h["id"] for h in precommit["repos"][0]["hooks"]} <= hooks
    step = next(s for s in workflow["jobs"]["scan"]["steps"] if "/scan@" in s.get("uses", ""))
    inputs = yaml.safe_load((ROOT / "scan" / "action.yml").read_text(encoding="utf-8"))["inputs"]
    assert set(step["with"]) <= set(inputs)
    assert workflow["permissions"]["security-events"] == "write"
