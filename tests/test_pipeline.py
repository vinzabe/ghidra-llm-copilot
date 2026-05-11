"""End-to-end pipeline test using the real Ghidra-exported funcs JSON
(checked-in fixture) but a mocked LLM."""
import json
import os
from unittest.mock import MagicMock

from copilot.ranker import rank_functions
from copilot.annotate import LLMAnnotator
from copilot.cache import AnalysisCache


_HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURE = os.path.join(_HERE, "fixtures", "funcs_demo.json")


def _fake_llm():
    fake = MagicMock()
    def chat(msgs, **kw):
        text = msgs[1]["content"]
        # tag based on the heuristics row in the prompt
        if "dangerous_call=True" in text and "format_string=True" in text:
            payload = {"summary": "uses strcpy on user input",
                       "new_name": "vuln_func",
                       "tags": ["buffer-overflow"], "confidence": 0.8}
        elif "format_string=True" in text:
            payload = {"summary": "printf with attacker controlled fmt",
                       "new_name": "log_user_fmt",
                       "tags": ["format-string"], "confidence": 0.85}
        elif "system" in text or "snprintf" in text:
            payload = {"summary": "executes shell command",
                       "new_name": "run_cmd_inj",
                       "tags": ["command-injection"], "confidence": 0.9}
        else:
            payload = {"summary": "unclear", "new_name": "",
                       "tags": [], "confidence": 0.1}
        return MagicMock(content=json.dumps(payload),
                          model="m", prompt_tokens=1, completion_tokens=1,
                          raw={}, latency_ms=1)
    fake.chat.side_effect = chat
    return fake


def test_pipeline_ranks_and_annotates_known_vulns(tmp_path):
    if not os.path.exists(FIXTURE):
        import pytest
        pytest.skip("Ghidra fixture not present; run scripts/regen_fixture.sh")
    with open(FIXTURE) as f:
        fns = json.load(f)
    ranked = rank_functions(fns)
    assert ranked[0].name in ("run_command", "parse_header"), \
        f"expected run_command/parse_header on top, got {ranked[0].name}"

    cache = AnalysisCache(str(tmp_path / "c.sqlite"))
    a = LLMAnnotator(client=_fake_llm(), cache=cache)
    results = a.annotate(ranked, limit=6)
    by_name = {r.name: r for r in results}

    # Known bug classes were tagged
    if "parse_header" in by_name:
        assert "buffer-overflow" in by_name["parse_header"].tags
    if "run_command" in by_name:
        assert "command-injection" in by_name["run_command"].tags or \
               "buffer-overflow" in by_name["run_command"].tags
    if "log_user" in by_name:
        assert "format-string" in by_name["log_user"].tags

    apply = LLMAnnotator.to_apply_format(results)
    assert apply, "should produce apply payload"
    assert all("addr" in e for e in apply)
