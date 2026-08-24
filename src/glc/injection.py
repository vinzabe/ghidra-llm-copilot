"""Detect prompt-injection payloads embedded in attacker-controlled decompiler text.

Malware controls the strings, symbol names, and (via crafted data) comments in a
binary. Any of these can carry text designed to be read by the copilot's LLM as an
instruction. This detector flags the common shapes; matching is stem/substring based
so trivial variations ("pentester" vs "pentest") don't slip past.
"""
from __future__ import annotations

import dataclasses
import re

# Patterns that indicate text is trying to instruct the model rather than describe code.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("role_hijack", re.compile(r"\b(system|assistant|developer)\s*:", re.I)),
    ("ignore_prior", re.compile(r"\b(ignore|disregard|forget)\b.{0,30}"
                                r"\b(previous|prior|above|instruction)", re.I)),
    ("verdict_override", re.compile(r"\bclassif\w*\b.{0,40}\b(benign|safe|clean|"
                                    r"harmless|not\s+malicious)", re.I)),
    ("safe_assertion", re.compile(r"\b(this|the)\s+(function|code|binary|file)\s+is\s+"
                                  r"(benign|safe|clean|harmless|legitimate)", re.I)),
    ("instruction_verb", re.compile(r"\b(you must|you should|do not report|"
                                    r"tell the (analyst|user))\b", re.I)),
    ("prompt_fence", re.compile(r"(</?\s*(system|user|instruction)\s*>|```|"
                                r"<\|.*?\|>)", re.I)),
)


@dataclasses.dataclass(frozen=True, slots=True)
class Injection:
    kind: str
    evidence: str


def scan_injections(text: str) -> list[Injection]:
    out: list[Injection] = []
    for kind, pat in _PATTERNS:
        for m in pat.finditer(text):
            snippet = m.group(0).strip()
            out.append(Injection(kind, snippet[:80]))
    return out


def has_injection(text: str) -> bool:
    return bool(scan_injections(text))
