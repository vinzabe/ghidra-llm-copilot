"""
Thin wrapper around `analyzeHeadless` (Ghidra). Used by the CLI; tests
inject fake `ExportFunctions` JSON so they don't need Ghidra running.
"""
from __future__ import annotations
import json
import os
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from typing import List, Optional


def _resolve_headless() -> str:
    candidate = os.environ.get("GHIDRA_HEADLESS")
    if candidate and os.path.exists(candidate):
        return candidate
    found = shutil.which("analyzeHeadless")
    if found:
        return found
    raise RuntimeError(
        "analyzeHeadless not found. Set GHIDRA_HEADLESS env var to its path.")


@dataclass
class GhidraRunResult:
    success: bool
    functions_path: str
    log: str
    returncode: int


class GhidraRunner:
    def __init__(self, scripts_dir: str, project_dir: Optional[str] = None,
                 java_home: Optional[str] = None,
                 headless: Optional[str] = None,
                 timeout_s: float = 600.0):
        self.scripts_dir = os.path.abspath(scripts_dir)
        self.project_dir = project_dir
        self.java_home = java_home
        self.timeout_s = timeout_s
        self.headless = headless or None  # resolve lazily

    def export_functions(self, binary_path: str,
                         output_path: Optional[str] = None,
                         max_fn_bytes: int = 65536) -> GhidraRunResult:
        if not os.path.isfile(binary_path):
            raise FileNotFoundError(binary_path)
        headless = self.headless or _resolve_headless()
        proj_dir = self.project_dir or tempfile.mkdtemp(prefix="ghproj_")
        os.makedirs(proj_dir, exist_ok=True)
        proj_name = "copilot_proj"
        out = output_path or os.path.join(
            tempfile.gettempdir(),
            "funcs_" + os.path.basename(binary_path) + ".json")
        env = os.environ.copy()
        if self.java_home:
            env["JAVA_HOME"] = self.java_home
        cmd = [
            headless, proj_dir, proj_name,
            "-import", binary_path,
            "-overwrite",
            "-scriptPath", self.scripts_dir,
            "-postScript", "ExportFunctions", out, str(max_fn_bytes),
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=self.timeout_s,
                                  env=env)
            log = proc.stdout.decode(errors="replace") + "\n--- stderr ---\n" + \
                  proc.stderr.decode(errors="replace")
            success = proc.returncode == 0 and os.path.exists(out)
            return GhidraRunResult(success=success, functions_path=out,
                                    log=log, returncode=proc.returncode)
        except subprocess.TimeoutExpired:
            return GhidraRunResult(success=False, functions_path=out,
                                    log="Ghidra timed out", returncode=-1)

    def apply_annotations(self, binary_path: str, annotations_json: str,
                          project_dir: Optional[str] = None) -> GhidraRunResult:
        headless = self.headless or _resolve_headless()
        proj_dir = project_dir or self.project_dir or \
            tempfile.mkdtemp(prefix="ghproj_")
        proj_name = "copilot_proj"
        env = os.environ.copy()
        if self.java_home:
            env["JAVA_HOME"] = self.java_home
        cmd = [
            headless, proj_dir, proj_name,
            "-process", os.path.basename(binary_path),
            "-noanalysis",
            "-scriptPath", self.scripts_dir,
            "-postScript", "ApplyAnnotations", annotations_json,
        ]
        try:
            proc = subprocess.run(cmd, capture_output=True, timeout=self.timeout_s,
                                  env=env)
            log = proc.stdout.decode(errors="replace") + "\n--- stderr ---\n" + \
                  proc.stderr.decode(errors="replace")
            return GhidraRunResult(success=proc.returncode == 0,
                                    functions_path=annotations_json,
                                    log=log, returncode=proc.returncode)
        except subprocess.TimeoutExpired:
            return GhidraRunResult(success=False,
                                    functions_path=annotations_json,
                                    log="Ghidra timed out", returncode=-1)
