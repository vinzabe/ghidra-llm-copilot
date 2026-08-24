# 3. Ship an injectable-by-design stub LLM as the default backend

Date: 2026-08-24
Status: Accepted

## Context
Demonstrating prompt injection and its defence needs a model whose injectability is
explicit and reproducible. A real LLM is non-deterministic, costs money, and makes
tests flaky; hand-waving "the LLM would be fooled" proves nothing.

## Decision
Provide StubLLM: it obeys verdict-override directives that reach it in the instruction
region and ignores directives inside <<UNTRUSTED>> fences, deciding otherwise from the
stated static-analysis fact. It implements the same `complete(prompt) -> str`
interface a real client would.

## Consequences
- The naive-vs-hardened difference is deterministic and unit-testable
  (`test_stub_ignores_fenced_injection`), so a regression that dropped the fencing
  would fail CI.
- The stub is a MODEL of injectability, not a real model; a real LLM may be fooled by
  payloads the stub resists and vice versa. The defence (isolate + scan + anchor)
  transfers regardless; the specific stub behaviour does not certify a real model.
