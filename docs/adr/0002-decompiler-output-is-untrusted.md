# 2. Treat decompiler output as untrusted data, separated from behavioural evidence

Date: 2026-08-24
Status: Accepted

## Context
An LLM RE copilot consumes decompiler output. That output is attacker-controlled: a
malware author chooses the binary's strings, symbol names, and (via data) comments.
Fed into a prompt, such text can carry instructions that hijack the model's verdict.

## Decision
Model a DecompiledFunction with a hard split: structural, trustworthy signals
(dangerous calls, I/O — derived from code shape) versus attacker-controlled free text
(strings, comments, names). The copilot's verdict is anchored to the structural
signal (`sound` = LLM agrees with behaviour); untrusted text is delivered to the LLM
only inside a data channel it is told not to obey.

## Consequences
- The injection attack is expressible and defensible: the naive copilot (untrusted
  text in the instruction stream) is hijacked; the hardened one is not. Pinned by
  tests.
- `sound` gives the analyst a hijack alarm independent of the model's words.
- Behavioural analysis is coarse (call-name based) and can miss obfuscated behaviour;
  it is an anchor, not a full malware classifier. Stated in the threat model.
