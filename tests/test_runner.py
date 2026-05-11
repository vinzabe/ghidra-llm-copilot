"""Smoke tests for the headless runner. Real Ghidra invocation is gated
behind GHIDRA_LIVE=1."""
import json
import os
import shutil
import subprocess
from unittest.mock import patch, MagicMock

import pytest

from copilot.runner import GhidraRunner, _resolve_headless


def test_runner_export_calls_subprocess(tmp_path):
    r = GhidraRunner(scripts_dir="scripts")
    fake = MagicMock()
    fake.returncode = 0
    fake.stdout = b"ok"
    fake.stderr = b""
    bin_path = tmp_path / "x.bin"
    bin_path.write_bytes(b"\x7fELF" + b"\x00" * 20)
    out = tmp_path / "out.json"
    out.write_text("[]")
    with patch("copilot.runner.shutil.which", return_value="/fake/analyzeHeadless"), \
         patch("copilot.runner.subprocess.run", return_value=fake) as run_mock:
        result = r.export_functions(str(bin_path), output_path=str(out))
    assert result.success
    assert run_mock.called
    cmd = run_mock.call_args.args[0]
    assert "ExportFunctions" in cmd
    assert str(bin_path) in cmd


def test_runner_export_missing_binary():
    r = GhidraRunner(scripts_dir="scripts")
    with pytest.raises(FileNotFoundError):
        r.export_functions("/nope/does-not-exist")


def test_runner_returns_failure_on_timeout(tmp_path):
    r = GhidraRunner(scripts_dir="scripts", timeout_s=0.01)
    bin_path = tmp_path / "x.bin"
    bin_path.write_bytes(b"\x7fELF")
    with patch("copilot.runner.shutil.which", return_value="/fake/analyzeHeadless"), \
         patch("copilot.runner.subprocess.run",
               side_effect=subprocess.TimeoutExpired(cmd="x", timeout=0.01)):
        out = r.export_functions(str(bin_path), output_path=str(tmp_path / "out.json"))
    assert not out.success
    assert "timed out" in out.log


@pytest.mark.skipif(shutil.which("analyzeHeadless") is None,
                    reason="analyzeHeadless not in PATH")
def test_resolve_headless_finds_real_binary():
    assert os.path.basename(_resolve_headless()).startswith("analyzeHeadless")


@pytest.mark.skipif(os.environ.get("GHIDRA_LIVE", "0") != "1",
                    reason="set GHIDRA_LIVE=1 to run real Ghidra")
def test_runner_live_export_vuln_demo(tmp_path):
    here = os.path.dirname(os.path.abspath(__file__))
    proj_root = os.path.normpath(os.path.join(here, ".."))
    binary = os.path.join(proj_root, "binaries", "vuln_demo")
    if not os.path.exists(binary):
        pytest.skip("vuln_demo not built")
    r = GhidraRunner(scripts_dir=os.path.join(proj_root, "scripts"),
                     project_dir=str(tmp_path / "ghproj"),
                     timeout_s=300.0)
    out = str(tmp_path / "funcs.json")
    res = r.export_functions(binary, output_path=out)
    assert res.success, res.log[-2000:]
    with open(out) as f:
        data = json.load(f)
    names = {fn["name"] for fn in data}
    # the deliberate vulnerable functions should all show up
    assert {"parse_header", "log_user", "run_command",
            "read_password", "safe_compute"}.issubset(names)
