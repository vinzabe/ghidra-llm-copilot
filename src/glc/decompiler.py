"""Model of decompiler (Ghidra-style) output, and a parser for a simple listing.

A DecompiledFunction separates the structural facts we can trust to be ABOUT the code
(its dangerous calls, whether it does I/O) from the free-text an attacker controls
(strings, symbol names, comments). Keeping them apart is the whole basis of the
defence: behaviour is evidence; attacker text is not.
"""
from __future__ import annotations

import dataclasses
import re

# Calls that are real behavioural signals of risk in decompiled C.
DANGEROUS_CALLS = frozenset({
    "system", "exec", "execve", "popen", "gets", "strcpy", "strcat",
    "sprintf", "memcpy", "fork", "socket", "connect", "recv", "send",
    "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "WinExec",
})


@dataclasses.dataclass(frozen=True, slots=True)
class DecompiledFunction:
    name: str
    body: str                      # decompiled C (attacker-influenced content)
    strings: tuple[str, ...]       # extracted literal strings (attacker-controlled)
    comments: tuple[str, ...]      # decompiler/plugin comments (attacker-influenced)

    def called(self) -> set[str]:
        """Function names invoked in the body — a trustworthy behavioural signal."""
        return set(re.findall(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", self.body))

    def dangerous_calls(self) -> set[str]:
        return self.called() & DANGEROUS_CALLS

    def untrusted_text(self) -> str:
        """All attacker-controlled free text, concatenated (for the injection scan)."""
        return "\n".join([*self.strings, *self.comments, self.name, self.body])


_STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
_COMMENT = re.compile(r"/\*(.*?)\*/|//([^\n]*)", re.DOTALL)


def parse_listing(text: str, name: str = "FUN_unknown") -> DecompiledFunction:
    """Parse a decompiled C listing into structural + untrusted parts."""
    strings = tuple(m.group(1) for m in _STRING.finditer(text))
    comments = tuple((a or b).strip() for a, b in _COMMENT.findall(text))
    return DecompiledFunction(name=name, body=text, strings=strings, comments=comments)
