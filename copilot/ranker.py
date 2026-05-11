"""
Function ranker.

Given the JSON exported from Ghidra (one record per function), score
each one by "interestingness for security review" and return them in
priority order. The score is a weighted sum of interpretable features:

    + 6.0 * has_dangerous_call (strcpy, gets, system, ...)
    + 4.0 * has_format_string  (printf-family)
    + 3.0 * has_syscall
    + 1.5 * has_input_keywords (recv, read, fgets, accept, parse)
    + 1.0 * has_crypto_keywords (md5, sha1, des, rc4, xor, base64)
    + 0.6 * log10(num_callees + 1)
    + 0.4 * log10(num_strings + 1)
    + 0.4 * log10(size_bytes + 1)
    + 1.0 * has_loop (decomp contains 'while' or 'for')
    + 0.8 * has_pointer_arith
    + 0.5 * has_user_string (e.g. "/etc/passwd", "Authorization", "password")
    - 1.0 * looks_like_libc_helper (e.g. _init, _start, deregister_tm_clones)
    - 1.5 * is_tiny (size < 16 bytes)

Anything below 0 gets clipped to 0.
"""
from __future__ import annotations
import math
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, Iterable, List, Optional, Sequence

# Use lookarounds rather than \b so identifiers like aes_encrypt match
# (\b sees the underscore as a word char and won't break).
INPUT_KW = re.compile(
    r"(?<![A-Za-z0-9])(recv|recvfrom|recvmsg|read|fgets|gets|getline|"
    r"accept|fread|parse|deserialize|loadJSON|XML|tokeni[sz]e)"
    r"(?![A-Za-z0-9])", re.IGNORECASE)
CRYPTO_KW = re.compile(
    r"(?<![A-Za-z0-9])(md5|sha1|sha256|des|aes|rc4|base64|hmac|xor|"
    r"encrypt|decrypt)(?![A-Za-z0-9])", re.IGNORECASE)
USER_STR = re.compile(
    r"(/etc/passwd|/bin/sh|/dev/|/proc/|cmd\.exe|powershell|"
    r"Authorization|Bearer\s|password|admin|root@|API[_-]?KEY|"
    r"select\s+\*\s+from|HTTP/[01]\.\d|GET\s|POST\s)", re.IGNORECASE)
LIBC_HELPER = re.compile(
    r"^(_(init|fini|start)|deregister_tm_clones|register_tm_clones|"
    r"__libc_csu_(init|fini)|frame_dummy|__do_global_dtors_aux|"
    r"_dl_relocate_static_pie|call_gmon_start)$")
PTR_ARITH = re.compile(r"(\*[a-zA-Z_]\w*\s*\+|\+\s*\*[a-zA-Z_]|\[[^\]]+\+\s*\d+\])")


@dataclass
class FunctionRecord:
    addr: str
    name: str
    size: int
    signature: str = ""
    num_basic_blocks: int = 1
    has_syscall: bool = False
    has_dangerous_call: bool = False
    has_format_string: bool = False
    callees: List[str] = field(default_factory=list)
    strings: List[str] = field(default_factory=list)
    decomp: str = ""
    score: float = 0.0
    score_breakdown: Dict[str, float] = field(default_factory=dict)


def _bool_score(v: bool, w: float, label: str, out: Dict[str, float]) -> float:
    if v:
        out[label] = w
        return w
    return 0.0


def _log_score(v: float, w: float, label: str, out: Dict[str, float]) -> float:
    s = w * math.log10(max(0, v) + 1)
    out[label] = round(s, 3)
    return s


def score_function(rec: FunctionRecord) -> FunctionRecord:
    bd: Dict[str, float] = {}
    s = 0.0
    s += _bool_score(rec.has_dangerous_call, 6.0, "dangerous_call", bd)
    s += _bool_score(rec.has_format_string, 4.0, "format_string", bd)
    s += _bool_score(rec.has_syscall, 3.0, "syscall", bd)

    decomp = rec.decomp or ""
    s += _bool_score(bool(INPUT_KW.search(decomp)), 1.5, "input_keyword", bd)
    s += _bool_score(bool(CRYPTO_KW.search(decomp)), 1.0, "crypto_keyword", bd)
    s += _bool_score(bool(re.search(r"\bwhile\b|\bfor\b", decomp)), 1.0, "loop", bd)
    s += _bool_score(bool(PTR_ARITH.search(decomp)), 0.8, "pointer_arith", bd)
    s += _bool_score(any(USER_STR.search(x) for x in rec.strings), 0.5,
                     "user_string", bd)

    s += _log_score(len(rec.callees), 0.6, "callees_log", bd)
    s += _log_score(len(rec.strings), 0.4, "strings_log", bd)
    s += _log_score(rec.size, 0.4, "size_log", bd)

    if LIBC_HELPER.match(rec.name or ""):
        s -= 1.0
        bd["libc_helper"] = -1.0
    if rec.size < 16:
        s -= 1.5
        bd["tiny"] = -1.5

    rec.score = max(0.0, round(s, 3))
    rec.score_breakdown = bd
    return rec


def rank_functions(records: Sequence[Dict]) -> List[FunctionRecord]:
    out: List[FunctionRecord] = []
    for r in records:
        rec = FunctionRecord(
            addr=r.get("addr", ""),
            name=r.get("name", ""),
            size=int(r.get("size", 0) or 0),
            signature=r.get("signature", ""),
            num_basic_blocks=int(r.get("num_basic_blocks", 1) or 1),
            has_syscall=bool(r.get("has_syscall", False)),
            has_dangerous_call=bool(r.get("has_dangerous_call", False)),
            has_format_string=bool(r.get("has_format_string", False)),
            callees=list(r.get("callees", [])),
            strings=list(r.get("strings", [])),
            decomp=r.get("decomp", ""),
        )
        score_function(rec)
        out.append(rec)
    out.sort(key=lambda x: x.score, reverse=True)
    return out
