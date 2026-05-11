"""Ghidra LLM Copilot CLI.

Usage:
  python -m copilot.cli analyze --binary path/to/bin --top 25 \
      --cache cache/copilot.sqlite --apply

Steps:
  1. Run Ghidra headless ExportFunctions -> funcs.json
  2. Rank with copilot.ranker
  3. Annotate with copilot.annotate (LLM, cached)
  4. Optionally apply back to the project via ApplyAnnotations.java
"""
from __future__ import annotations
import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, ".."))

from copilot.cache import AnalysisCache
from copilot.ranker import rank_functions
from copilot.annotate import LLMAnnotator
from copilot.runner import GhidraRunner


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="copilot",
                                description="Ghidra LLM Copilot")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("analyze", help="export, rank, annotate")
    a.add_argument("--binary", required=True)
    a.add_argument("--scripts-dir",
                   default=os.path.join(_HERE, "..", "scripts"))
    a.add_argument("--project-dir", default=None)
    a.add_argument("--functions-json", default=None,
                   help="reuse existing funcs.json (skip headless export)")
    a.add_argument("--top", type=int, default=25)
    a.add_argument("--cache", default="cache/copilot.sqlite")
    a.add_argument("--model", default="gemini-2.5-flash")
    a.add_argument("--apply", action="store_true",
                   help="run ApplyAnnotations.java after annotation")
    a.add_argument("--out", default="annotations.json")
    a.add_argument("--report", default="report.json")

    rk = sub.add_parser("rank", help="rank only, no LLM")
    rk.add_argument("--functions-json", required=True)
    rk.add_argument("--top", type=int, default=20)

    args = p.parse_args(argv)
    if args.cmd == "rank":
        with open(args.functions_json) as f:
            fns = json.load(f)
        ranked = rank_functions(fns)[:args.top]
        for r in ranked:
            print(f"{r.score:6.2f}  {r.addr:14s}  {r.name:32s}  "
                  f"size={r.size:5d}  tags={list(r.score_breakdown.keys())[:4]}")
        return 0

    runner = GhidraRunner(args.scripts_dir, project_dir=args.project_dir)
    funcs_path = args.functions_json
    if not funcs_path:
        result = runner.export_functions(args.binary)
        if not result.success:
            print("Ghidra export failed:", file=sys.stderr)
            print(result.log, file=sys.stderr)
            return 1
        funcs_path = result.functions_path
    with open(funcs_path) as f:
        fns = json.load(f)
    ranked = rank_functions(fns)
    cache = AnalysisCache(args.cache) if args.cache else None
    annot = LLMAnnotator(cache=cache, model=args.model,
                         binary_path=args.binary)
    results = annot.annotate(ranked, limit=args.top)
    apply_payload = LLMAnnotator.to_apply_format(results)
    with open(args.out, "w") as f:
        json.dump(apply_payload, f, indent=2)
    report = {
        "binary": args.binary,
        "model": args.model,
        "ranked_count": len(ranked),
        "annotated_count": len(results),
        "errors": [r.addr for r in results if r.error],
        "tags_summary": _tag_counts(results),
        "top": [
            {"addr": r.addr, "name": r.name, "score": r.score,
             "tags": _by_addr(results, r.addr).tags if _by_addr(results, r.addr) else []}
            for r in ranked[:args.top]
        ],
    }
    with open(args.report, "w") as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    if args.apply:
        ar = runner.apply_annotations(args.binary, args.out)
        print("Apply:", "ok" if ar.success else "FAILED")
        if not ar.success:
            print(ar.log)
    return 0


def _by_addr(results, addr):
    for r in results:
        if r.addr == addr:
            return r
    return None


def _tag_counts(results) -> dict:
    out = {}
    for r in results:
        for t in (r.tags or []):
            out[t] = out.get(t, 0) + 1
    return out


if __name__ == "__main__":
    sys.exit(main())
