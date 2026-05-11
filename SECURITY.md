# Security Policy

## Reporting

Report vulnerabilities responsibly to the repository owner by email to **g@abejar.net** -- do not open public issues.

## Scope

Reverse engineering tool for **authorized analysis only**. Do not use against software you do not own or have permission to analyze.

## Considerations

- Analyzes binaries by invoking Ghidra headless -- treat unknown binaries as potentially malicious and run inside a sandbox
- Function metadata (signatures, decompilation snippets) is sent to the LLM endpoint configured in `llm_client.py`
- Cache files may contain decompiled code -- review your `.gitignore` before committing
