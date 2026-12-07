"""The CI workflow and the GitHub Action must stay valid YAML with the expected shape.

A YAML error in a workflow only shows up once it is pushed, so it is checked here.
"""

from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent


def load(rel: str) -> dict:
    return yaml.safe_load((ROOT / rel).read_text(encoding="utf-8"))


def test_ci_workflow_parses():
    jobs = load(".github/workflows/ci.yml")["jobs"]
    assert {"test", "action-verifies", "action-detects-tampering", "pytest-gate", "keyless"} <= set(jobs)
    for name, job in jobs.items():
        for step in job["steps"]:
            assert "run" in step or "uses" in step, f"{name}: step without run/uses"


def test_keyless_job_can_get_an_oidc_token():
    job = load(".github/workflows/ci.yml")["jobs"]["keyless"]
    assert job["permissions"]["id-token"] == "write"


def test_action_inputs_never_expanded_inside_scripts():
    """Inputs go through env vars; ${{ inputs.* }} inside `run` would allow shell injection."""
    action = load("action.yml")
    assert {"directory", "pubkey", "cert-identity", "cert-oidc-issuer"} <= set(action["inputs"])
    for step in action["runs"]["steps"]:
        assert "${{ inputs." not in step.get("run", "")


def test_ci_runs_lint():
    steps = load(".github/workflows/ci.yml")["jobs"]["lint"]["steps"]
    assert any("ruff check" in step.get("run", "") for step in steps)


def test_release_seals_its_own_files_keylessly():
    jobs = load(".github/workflows/release.yml")["jobs"]
    build = jobs["build"]
    assert build["permissions"]["id-token"] == "write"
    runs = " ".join(step.get("run", "") for step in build["steps"])
    assert "modelseal seal dist --sigstore" in runs
    assert "modelseal verify dist" in runs
    assert jobs["pypi"]["needs"] == "build"


def test_issue_templates_parse():
    for name in ("bug_report.yml", "feature_request.yml", "config.yml"):
        assert load(f".github/ISSUE_TEMPLATE/{name}")


def test_files_the_ci_needs_are_not_gitignored():
    """Local runs pass with untracked files; CI only sees what git tracks."""
    import shutil
    import subprocess

    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    needed = ["examples/keys/demo.pub", "examples/demo-release/modelseal.manifest.json"]
    ignored = subprocess.run([git, "check-ignore", *needed], cwd=ROOT, capture_output=True, text=True).stdout
    assert ignored.strip() == "", f"gitignored but needed by CI: {ignored}"


def test_private_keys_stay_ignored():
    import shutil
    import subprocess

    git = shutil.which("git")
    if git is None or not (ROOT / ".git").exists():
        pytest.skip("not a git checkout")
    for path in ("keys/approver.key", "examples/keys/demo.key", "secrets/pii.hmac"):
        result = subprocess.run([git, "check-ignore", "-q", path], cwd=ROOT)
        assert result.returncode == 0, f"{path} would be committed"
