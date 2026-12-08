"""The real container. Runs only where asked (MODELOATH_TEST_CONTAINER=1) and Docker or Podman exists.

CI builds the PyTorch image first with `modeloath sandbox build`.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest

from modeloath.convert import convert
from modeloath.errors import ConversionRefused
from modeloath.isolate import DEFAULT_IMAGE, container_command, convert_isolated, crosscheck, find_runtime
from test_convert import FakeTensor, Payload, StorageRef, floats, save, torch_stub  # noqa: F401 - torch_stub is a fixture

pytestmark = pytest.mark.skipif(
    os.environ.get("MODELOATH_TEST_CONTAINER") != "1" or not (shutil.which("docker") or shutil.which("podman")),
    reason="needs MODELOATH_TEST_CONTAINER=1 and a container runtime",
)


@pytest.fixture
def checkpoint(tmp_path, torch_stub):  # noqa: F811
    storage = StorageRef("FloatStorage", "0", floats(*range(10)))
    state = {"head": FakeTensor(storage, (2, 2)), "tail": FakeTensor(storage, (3,), offset=7), "epoch": 3}
    return save(tmp_path / "model.pt", state, torch_stub)


def run_python(tmp_path, code: str) -> subprocess.CompletedProcess:
    """Run a snippet under exactly the restrictions the worker gets. Each call gets its own folder."""
    work = Path(tempfile.mkdtemp(dir=tmp_path))
    source = work / "probe.pt"
    source.write_bytes(b"x")
    out = work / "out"
    out.mkdir()
    out.chmod(0o777)
    command = container_command(find_runtime(), DEFAULT_IMAGE, source, out, "convert", "modeloath-probe-" + os.urandom(4).hex())
    command = command[: command.index("python")] + ["python", "-I", "-c", code]
    return subprocess.run(command, capture_output=True, text=True, timeout=300, check=False)


def test_isolated_conversion_matches_the_plain_one(tmp_path, checkpoint):
    plain = convert(checkpoint, tmp_path / "plain.safetensors")
    result = convert_isolated(checkpoint, tmp_path / "isolated.safetensors")
    assert (tmp_path / "isolated.safetensors").read_bytes() == (tmp_path / "plain.safetensors").read_bytes()
    assert result.output_sha256 == plain.output_sha256


def test_malicious_checkpoint_is_refused_inside_the_container(tmp_path, torch_stub):  # noqa: F811
    source = save(tmp_path / "m.pt", {"x": Payload("/out/pwned.txt")}, torch_stub)
    with pytest.raises(ConversionRefused):
        convert_isolated(source)
    assert not (tmp_path / "m.safetensors").exists()


def test_crosscheck_agrees_with_real_pytorch(checkpoint):
    result = crosscheck(checkpoint)
    assert result.outcome == "match", (result.torch_error, result.different, result.only_static, result.only_torch)
    assert result.tensors == 2 and result.torch_version


def test_the_container_has_no_network(tmp_path):
    done = run_python(tmp_path, "import socket; socket.create_connection(('1.1.1.1', 53), timeout=5)")
    assert done.returncode != 0 and "Error" in done.stderr


def test_the_container_cannot_write_outside_out_and_tmp(tmp_path):
    for target in ("/in/model.pt", "/opt/modeloath/modeloath/x.py", "/usr/x", "/home/x"):
        done = run_python(tmp_path, f"open({target!r}, 'w').write('x')")
        assert done.returncode != 0, target
    assert run_python(tmp_path, "open('/out/ok', 'w').write('x')").returncode == 0


def test_the_container_is_not_root_and_has_no_capabilities(tmp_path):
    code = "import os; print(os.getuid()); print(open('/proc/self/status').read())"
    done = run_python(tmp_path, code)
    assert done.returncode == 0
    assert done.stdout.splitlines()[0] != "0"
    assert "CapEff:\t0000000000000000" in done.stdout
    assert "NoNewPrivs:\t1" in done.stdout
