"""Live LLM smoke test: send one real decompilation through the
endpoint and verify the result fields are well-formed."""
import json
import os

import pytest

if os.environ.get("LLM_LIVE", "0") != "1":
    pytest.skip("set LLM_LIVE=1 to run live tests", allow_module_level=True)

from llm_client import LLMClient
from copilot.annotate import LLMAnnotator
from copilot.ranker import FunctionRecord


def test_llm_annotates_strcpy_decomp():
    rec = FunctionRecord(
        addr="0x401234", name="FUN_00401234", size=64,
        signature="void FUN_00401234(char *src)",
        has_dangerous_call=True, callees=["strcpy", "printf"],
        strings=['"parsed: %s\\n"'],
        decomp=(
            "void FUN_00401234(char *src) {\n"
            "    char buf[16];\n"
            "    strcpy(buf, src);\n"
            "    printf(\"parsed: %s\\n\", buf);\n"
            "    return;\n"
            "}\n"),
    )
    client = LLMClient(timeout=180.0)
    a = LLMAnnotator(client=client, model="gemini-2.5-flash")
    res = a._annotate_one(rec)
    assert res.error is None, f"unexpected error: {res.error} raw={res.raw!r}"
    assert res.summary, "summary should not be empty"
    # The model SHOULD recognise strcpy-into-fixed-buffer as buffer-overflow
    # (allow generic 'memory-corruption' too if returned)
    assert any("overflow" in t.lower() or "buffer" in t.lower() or
               "memory" in t.lower() for t in res.tags), \
        f"expected overflow tag, got tags={res.tags} summary={res.summary}"
    assert 0.0 <= res.confidence <= 1.0
