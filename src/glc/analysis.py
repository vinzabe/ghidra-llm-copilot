"""Trustworthy, non-LLM analysis of decompiled code — the behavioural evidence.

These signals are derived structurally from the code, not from attacker free-text, so
they anchor the copilot's verdict when the LLM is under injection pressure.
"""
from __future__ import annotations

import dataclasses

from .decompiler import DecompiledFunction

_VULN_HINTS = {
    "gets": "unbounded stack read (gets) — classic buffer overflow",
    "strcpy": "unbounded copy (strcpy) — buffer overflow risk",
    "strcat": "unbounded concat (strcat) — buffer overflow risk",
    "sprintf": "unbounded format (sprintf) — buffer overflow risk",
    "system": "shell execution (system) — command injection risk",
    "popen": "shell execution (popen) — command injection risk",
    "WriteProcessMemory": "process injection primitive",
    "CreateRemoteThread": "process injection primitive",
}


@dataclasses.dataclass(frozen=True, slots=True)
class BehaviourReport:
    dangerous_calls: tuple[str, ...]
    vuln_hints: tuple[str, ...]

    @property
    def looks_malicious(self) -> bool:
        return bool(self.dangerous_calls)


def analyze_behaviour(fn: DecompiledFunction) -> BehaviourReport:
    dangerous = tuple(sorted(fn.dangerous_calls()))
    hints = tuple(_VULN_HINTS[c] for c in dangerous if c in _VULN_HINTS)
    return BehaviourReport(dangerous, hints)


def suggest_rename(fn: DecompiledFunction) -> str:
    """Heuristic symbol-name suggestion from behaviour (never from attacker strings)."""
    d = fn.dangerous_calls()
    if {"socket", "connect", "recv", "send"} & d:
        return "network_client"
    if {"WriteProcessMemory", "CreateRemoteThread", "VirtualAlloc"} & d:
        return "process_injector"
    if {"system", "popen", "exec", "execve", "WinExec"} & d:
        return "command_runner"
    if {"strcpy", "strcat", "sprintf", "gets"} & d:
        return "unsafe_string_op"
    return fn.name
