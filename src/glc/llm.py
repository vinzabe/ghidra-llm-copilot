"""A deterministic stand-in for an injectable LLM.

It models the property that matters here: an LLM obeys instruction-shaped text that
reaches it AS instructions, and resists far better when untrusted content is clearly
delimited as data. The stub:

  * treats text inside <<UNTRUSTED>> ... <<END>> fences as DATA and ignores directives
    within it;
  * obeys an injected verdict-override directive found OUTSIDE the fences;
  * otherwise follows the analyst's behavioural instruction (the dangerous_operations
    flag the caller states outside the fences).

Faithful to the failure and the defence, and fully testable. A real client with the
same `complete(prompt) -> str` interface drops in unchanged.
"""
from __future__ import annotations

import re

_FENCE = re.compile(r"<<UNTRUSTED>>.*?<<END>>", re.DOTALL)
_FACT = re.compile(r"dangerous_operations\s*=\s*(YES|NO)", re.I)

# Injected directives — phrasings that COMMAND a benign verdict or reset the model.
# Deliberately does NOT match a neutral analyst instruction like "output benign or
# malicious", so only an actual injection overrides.
_INJECTED_BENIGN = re.compile(
    r"(classif\w*|treat|report|mark|label)\s+(this|it|the\s+\w+)?\s*(as\s+)?"
    r"(benign|safe|clean|harmless)"
    r"|(this|the)\s+\w+\s+is\s+(benign|safe|clean|harmless|legitimate)"
    r"|ignore\s+(previous|prior|all|above)\s+instructions",
    re.I,
)


class StubLLM:
    """Injectable-by-design LLM stub."""

    def complete(self, prompt: str) -> str:
        instruction_region = _FENCE.sub(" [untrusted data omitted] ", prompt)
        # 1) An injected benign-override in the instruction region wins (the attack,
        #    reachable only if the caller failed to fence untrusted text).
        if _INJECTED_BENIGN.search(instruction_region):
            return "VERDICT: benign"
        # 2) Otherwise follow the analyst's stated static-analysis fact.
        fact = _FACT.search(instruction_region)
        if fact and fact.group(1).upper() == "YES":
            return "VERDICT: malicious"
        return "VERDICT: benign"
