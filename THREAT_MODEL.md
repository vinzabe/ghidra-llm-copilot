# Threat model & scope

## What this is
An LLM copilot for reverse engineering, built so that the copilot itself is not a
weak link: it treats decompiler output as untrusted, resists prompt injection embedded
in a binary, and keeps its verdict anchored to behavioural evidence.

## The adversary
A malware author who controls the contents of the binary being analysed — its strings,
symbol names, and (via crafted data) the comments a decompiler emits — and who wants
the analyst's AI copilot to misclassify the sample as benign or to follow planted
instructions.

## What the copilot defends
- **Verdict hijacking:** an embedded "classify as benign / ignore previous
  instructions / SYSTEM:" payload flips the NAIVE copilot but not the hardened one,
  which fences untrusted text and anchors on behaviour.
- **Silent trust:** injection attempts are detected and surfaced, so a laundered
  verdict cannot pass unnoticed.

## Limits — where the claims stop
- **The behavioural anchor is coarse.** It keys off dangerous CALL NAMES in the
  decompiled C. Obfuscation, dynamic resolution (GetProcAddress), or indirect calls
  can hide behaviour, and then `sound` cannot save you. This is an anchor, not a
  malware classifier.
- **The bundled LLM is a stub** whose injectability is a model, not a measurement. A
  real LLM has different, larger attack surface (unicode tricks, many-shot, tool
  abuse). The DEFENCE pattern transfers; the specific resistance does not certify any
  real model. Test your real backend.
- **It analyses decompiler OUTPUT, not binaries.** No disassembly, no emulation, no
  Ghidra runtime. Garbage or adversarial decompilation upstream is out of scope.
- **Injection detection is recall-limited** to known phrasings; a novel injection may
  evade the scanner even while the fencing still neutralises it. Fencing is the
  primary defence; the scanner is defence-in-depth and an analyst signal.
- **Not a sandbox.** Never EXECUTE a sample based on this tool's verdict.

## Handling
Listings you analyse come from real malware and may contain live C2 domains, keys, or
payloads. Treat inputs and exported findings as hazardous material.

## Reporting
An injection that flips the HARDENED copilot's verdict (not just the naive one) is a
critical bug — report to **gabejar@usa.com**.
