import json
from unittest.mock import MagicMock

import pytest

from copilot.annotate import LLMAnnotator, AnnotationResult
from copilot.cache import AnalysisCache
from copilot.ranker import FunctionRecord


def _good_response():
    return MagicMock(
        content=json.dumps({
            "summary": "Copies user-controlled buffer with strcpy.",
            "new_name": "parse_user_header",
            "tags": ["buffer-overflow"],
            "confidence": 0.92,
        }),
        model="m", prompt_tokens=1, completion_tokens=1, raw={}, latency_ms=1)


def _rec_with_decomp():
    return FunctionRecord(
        addr="0x401234", name="FUN_00401234", size=64,
        signature="void FUN_00401234(char *)",
        has_dangerous_call=True, callees=["strcpy"],
        strings=['"parsed: %s\\n"'],
        decomp="void FUN(char *src) { char b[16]; strcpy(b, src); }",
    )


def test_annotate_one_happy_path():
    fake = MagicMock()
    fake.chat.return_value = _good_response()
    a = LLMAnnotator(client=fake)
    res = a._annotate_one(_rec_with_decomp())
    assert res.error is None
    assert res.summary.startswith("Copies user-controlled")
    assert res.new_name == "parse_user_header"
    assert "buffer-overflow" in res.tags
    assert 0.0 <= res.confidence <= 1.0


def test_annotate_caches_result(tmp_path):
    fake = MagicMock()
    fake.chat.return_value = _good_response()
    cache = AnalysisCache(str(tmp_path / "c.sqlite"))
    a = LLMAnnotator(client=fake, cache=cache)
    rec = _rec_with_decomp()
    r1 = a._annotate_one(rec)
    r2 = a._annotate_one(rec)
    assert fake.chat.call_count == 1, "second call should hit cache"
    assert r2.cached is True
    assert r1.summary == r2.summary
    assert r1.new_name == r2.new_name


def test_annotate_handles_bad_json():
    fake = MagicMock()
    fake.chat.return_value = MagicMock(
        content="sorry I can't help with that",
        model="m", prompt_tokens=1, completion_tokens=1, raw={}, latency_ms=1)
    a = LLMAnnotator(client=fake)
    res = a._annotate_one(_rec_with_decomp())
    assert res.error == "no json"
    assert res.summary == ""


def test_annotate_recovers_from_extra_prose():
    # LLM wraps JSON in code fences and adds commentary
    content = (
        "Sure, here's my analysis:\n```json\n"
        '{"summary": "ok", "new_name": "foo", "tags": [], "confidence": 0.4}\n'
        "```\n"
        "Hope this helps!"
    )
    fake = MagicMock()
    fake.chat.return_value = MagicMock(
        content=content, model="m", prompt_tokens=1, completion_tokens=1,
        raw={}, latency_ms=1)
    a = LLMAnnotator(client=fake)
    res = a._annotate_one(_rec_with_decomp())
    assert res.error is None
    assert res.summary == "ok"
    assert res.new_name == "foo"


def test_sanitize_identifier():
    assert LLMAnnotator._sanitize_identifier("parse user header") == "parse_user_header"
    assert LLMAnnotator._sanitize_identifier("123abc") == "_123abc"
    assert LLMAnnotator._sanitize_identifier("ok!!") == "ok"
    assert LLMAnnotator._sanitize_identifier("") == ""


def test_validate_payload_clamps_confidence():
    p = LLMAnnotator._validate_payload({"summary": "x", "confidence": 1.5})
    assert p["confidence"] == 1.0
    p = LLMAnnotator._validate_payload({"summary": "x", "confidence": -3})
    assert p["confidence"] == 0.0
    p = LLMAnnotator._validate_payload({"summary": "x", "confidence": "nope"})
    assert p["confidence"] == 0.0


def test_validate_payload_caps_tags():
    p = LLMAnnotator._validate_payload({"tags": ["a"] * 50})
    assert len(p["tags"]) == 10


def test_to_apply_format():
    rs = [
        AnnotationResult(addr="1", name="a", new_name="renamed", summary="s",
                          tags=["x"], confidence=0.5),
        AnnotationResult(addr="2", name="b", error="boom"),
    ]
    out = LLMAnnotator.to_apply_format(rs)
    assert len(out) == 1
    assert out[0]["addr"] == "1"
    assert out[0]["new_name"] == "renamed"
    assert out[0]["summary"] == "s"
    assert out[0]["tags"] == ["x"]


def test_annotate_handles_llm_exception():
    fake = MagicMock()
    fake.chat.side_effect = RuntimeError("boom")
    a = LLMAnnotator(client=fake)
    res = a._annotate_one(_rec_with_decomp())
    assert "boom" in (res.error or "")
    assert res.summary == ""
