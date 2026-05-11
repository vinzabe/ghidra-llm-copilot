"""
LLM annotator: given a ranked list of functions, ask the LLM to produce
a JSON annotation with summary / suggested_name / bug tags.

Cached by AnalysisCache. Returns a list of AnnotationResult that's also
suitable for serialisation into the Ghidra ApplyAnnotations.java
format.
"""
from __future__ import annotations
import json
import os
import re
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Sequence

from llm_client import LLMClient

from .cache import AnalysisCache
from .ranker import FunctionRecord


PROMPT_VERSION = 2

SYSTEM_PROMPT = """\
You are a senior reverse engineer assisting a security audit. Given the
decompiled C of one function, output a JSON object with these fields:
  - summary    : <= 30 words, describe what the function DOES.
  - new_name   : a short snake_case identifier replacing the auto-generated
                 name. Must be a valid C identifier and not a duplicate
                 of common libc names. Use empty string if uncertain.
  - tags       : list of zero or more of these strings, ONLY when there
                 is real evidence in the code:
                   "buffer-overflow", "format-string", "command-injection",
                   "integer-overflow", "use-after-free", "double-free",
                   "race-condition", "auth-bypass", "weak-crypto",
                   "hardcoded-secret", "path-traversal", "ssrf",
                   "deserialization", "memory-leak", "null-deref"
  - confidence : float in [0,1].
Output ONLY the JSON object, no commentary.
"""


@dataclass
class AnnotationResult:
    addr: str
    name: str
    new_name: str = ""
    summary: str = ""
    tags: List[str] = field(default_factory=list)
    confidence: float = 0.0
    cached: bool = False
    error: Optional[str] = None
    raw: Optional[str] = None


class LLMAnnotator:
    def __init__(self, cache: Optional[AnalysisCache] = None,
                 model: str = "gemini-2.5-flash",
                 client: Optional[LLMClient] = None,
                 max_tokens: int = 512,
                 binary_path: str = ""):
        self.cache = cache
        self.model = model
        self.client = client or LLMClient()
        self.max_tokens = max_tokens
        self.binary_path = binary_path

    @staticmethod
    def _extract_json(s: str) -> Optional[dict]:
        # find first {...} block
        start = s.find("{")
        end = s.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            return json.loads(s[start:end + 1])
        except Exception:
            # Try replacing single quotes
            try:
                return json.loads(s[start:end + 1].replace("'", '"'))
            except Exception:
                return None

    @staticmethod
    def _sanitize_identifier(s: str) -> str:
        s = re.sub(r"\W", "_", s or "")
        s = re.sub(r"_+", "_", s).strip("_")
        if s and s[0].isdigit():
            s = "_" + s
        return s[:60]

    @staticmethod
    def _validate_payload(p: dict) -> dict:
        out = {}
        out["summary"] = str(p.get("summary", "") or "")[:500]
        out["new_name"] = LLMAnnotator._sanitize_identifier(
            p.get("new_name", "") or "")
        tags = p.get("tags", []) or []
        if isinstance(tags, str):
            tags = [tags]
        out["tags"] = [str(t)[:40] for t in tags if t][:10]
        try:
            c = float(p.get("confidence", 0))
        except Exception:
            c = 0.0
        out["confidence"] = max(0.0, min(1.0, c))
        return out

    def _annotate_one(self, rec: FunctionRecord) -> AnnotationResult:
        decomp = rec.decomp or ""
        if not decomp.strip():
            return AnnotationResult(addr=rec.addr, name=rec.name,
                                     error="empty decomp")
        # Cache lookup
        if self.cache is not None:
            key = AnalysisCache.make_key(decomp, rec.addr, self.model,
                                          PROMPT_VERSION)
            cached = self.cache.get(key)
            if cached:
                return AnnotationResult(
                    addr=rec.addr, name=rec.name,
                    new_name=cached.get("new_name", ""),
                    summary=cached.get("summary", ""),
                    tags=list(cached.get("tags", [])),
                    confidence=float(cached.get("confidence", 0.0)),
                    cached=True, raw=cached.get("raw"))
        else:
            key = None

        decomp_for_prompt = decomp if len(decomp) <= 8000 else \
            decomp[:4000] + "\n// ...truncated...\n" + decomp[-2000:]
        user = (
            f"Function {rec.name} @ {rec.addr}\n"
            f"Signature: {rec.signature}\n"
            f"Heuristics: dangerous_call={rec.has_dangerous_call} "
            f"format_string={rec.has_format_string} syscall={rec.has_syscall}\n"
            f"Strings referenced: {rec.strings[:8]}\n"
            f"Callees: {rec.callees[:16]}\n\n"
            f"Decompiled C:\n```c\n{decomp_for_prompt}\n```\n"
        )
        try:
            r = self.client.chat(
                [{"role": "system", "content": SYSTEM_PROMPT},
                 {"role": "user", "content": user}],
                model=self.model, max_tokens=self.max_tokens,
                temperature=0.0,
            )
            content = r.content
            obj = self._extract_json(content)
            if not obj:
                return AnnotationResult(addr=rec.addr, name=rec.name,
                                         error="no json", raw=content)
            payload = self._validate_payload(obj)
            payload["raw"] = content
            if self.cache and key:
                self.cache.put(key, binary_path=self.binary_path,
                               addr=rec.addr, model=self.model,
                               prompt_version=PROMPT_VERSION, payload=payload)
            return AnnotationResult(
                addr=rec.addr, name=rec.name,
                new_name=payload.get("new_name", ""),
                summary=payload.get("summary", ""),
                tags=list(payload.get("tags", [])),
                confidence=float(payload.get("confidence", 0.0)),
                raw=content)
        except Exception as e:
            return AnnotationResult(addr=rec.addr, name=rec.name,
                                     error=f"{type(e).__name__}: {e}")

    def annotate(self, records: Sequence[FunctionRecord],
                 limit: Optional[int] = None) -> List[AnnotationResult]:
        if limit is not None:
            records = list(records)[:limit]
        return [self._annotate_one(r) for r in records]

    @staticmethod
    def to_apply_format(results: Sequence[AnnotationResult]) -> List[Dict]:
        out = []
        for r in results:
            if r.error:
                continue
            entry = {"addr": r.addr, "name": r.name}
            if r.summary:
                entry["summary"] = r.summary
            if r.new_name and r.new_name != r.name:
                entry["new_name"] = r.new_name
            if r.tags:
                entry["tags"] = list(r.tags)
            out.append(entry)
        return out
