# Ghidra LLM Copilot

LLM-powered reverse engineering copilot that runs Ghidra headless analysis, ranks functions by suspiciousness, and uses an LLM to generate annotations and likely behaviors per function.

## Features

- **Ghidra headless runner**: invokes `analyzeHeadless` with a custom GhidraScript that exports function metadata (signatures, decompilation, xrefs) to JSON
- **Function ranker**: scores functions by suspicious indicators (run_command, parse_header, log_user, eval, syscall names)
- **LLM annotator**: generates per-function annotations + likely-behavior labels using batch prompts
- **Analysis cache**: avoids re-analyzing the same binary, keyed by SHA-256
- **Pipeline**: end-to-end analyze -> rank -> annotate top-N

## Quick Start

```bash
pip install -r requirements.txt
export JAVA_HOME=/opt/jdk-21.0.11

python -m copilot.cli analyze /path/to/binary --top 10
```

## Testing

```bash
pytest tests/ -v
GHIDRA_LIVE=1 pytest tests/ -v  # requires Ghidra installed
LLM_LIVE=1 pytest tests/test_live_llm.py -v
```

## Architecture

```
copilot/
  runner.py    - GhidraRunner (headless analyzeHeadless wrapper)
  ranker.py    - score_function, rank_functions
  annotate.py  - LLMAnnotator
  cache.py     - AnalysisCache (sha256 keyed)
  pipeline.py  - end-to-end flow
  cli.py       - CLI entrypoint
scripts/
  ExtractFunctions.java - Ghidra script for function metadata export
```

## License

MIT
