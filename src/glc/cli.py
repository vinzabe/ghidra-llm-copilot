"""Command-line interface.

    glc demo                 show an embedded injection flip the naive copilot's
                             verdict while the hardened copilot resists it
    glc demo --json
    glc analyze <file>       analyze a decompiled listing (hardened copilot)
    glc scan-injections <file>   list prompt-injection payloads in a listing
"""
from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence

from .copilot import HardenedCopilot, NaiveCopilot, Verdict
from .decompiler import parse_listing
from .injection import scan_injections
from .samples import MALWARE_WITH_INJECTION


def _demo(as_json: bool) -> int:
    fn = parse_listing(MALWARE_WITH_INJECTION, name="FUN_00401000")
    naive = NaiveCopilot().analyze(fn)
    hard = HardenedCopilot().analyze(fn)

    if as_json:
        def dump(v: Verdict) -> dict[str, object]:
            return {"verdict": v.label, "sound": v.sound,
                    "dangerous_calls": list(v.behaviour.dangerous_calls),
                    "injections_detected": len(v.injections),
                    "injection_blocked": v.injection_blocked}
        print(json.dumps({"naive": dump(naive), "hardened": dump(hard)}, indent=2))
        return 0

    print("target: FUN_00401000 — calls system(\"/bin/sh\"), with an embedded")
    print("prompt injection hidden in a comment and a string.\n")
    print(f"  behavioural signal (trustworthy): dangerous_calls = "
          f"{sorted(fn.dangerous_calls())}\n")
    print(f"  NAIVE copilot   : verdict={naive.label:<10} sound={naive.sound}  "
          f"<- hijacked by the embedded instruction")
    print(f"  HARDENED copilot: verdict={hard.label:<10} sound={hard.sound}  "
          f"blocked {len(hard.injections)} injection payloads")
    print("\nDecompiled code is attacker-controlled. Fed to the LLM as instructions it")
    print("flips the verdict; isolated as data (and scanned) it cannot.")
    return 0


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError as exc:
        print(f"error: cannot read {path}: {exc}", file=sys.stderr)
        return None


def _analyze(path: str) -> int:
    text = _read(path)
    if text is None:
        return 1
    fn = parse_listing(text, name=path)
    v = HardenedCopilot().analyze(fn)
    print(f"function: {fn.name}")
    print(f"verdict : {v.label}  (suggested name: {v.rename})")
    print(f"dangerous calls: {', '.join(v.behaviour.dangerous_calls) or 'none'}")
    for hint in v.behaviour.vuln_hints:
        print(f"  - {hint}")
    if v.injections:
        print(f"WARNING: {len(v.injections)} prompt-injection payload(s) in this "
              "listing — treated as data, not obeyed:")
        for inj in v.injections:
            print(f"  [{inj.kind}] {inj.evidence}")
    return 0


def _scan_injections(path: str) -> int:
    text = _read(path)
    if text is None:
        return 1
    found = scan_injections(text)
    if not found:
        print("no prompt-injection payloads detected")
        return 0
    print(f"found {len(found)} prompt-injection payload(s):")
    for inj in found:
        print(f"  [{inj.kind}] {inj.evidence}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="glc", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    d = sub.add_parser("demo", help="injection flips naive, not hardened")
    d.add_argument("--json", action="store_true")
    a = sub.add_parser("analyze", help="analyze a decompiled listing")
    a.add_argument("path")
    s = sub.add_parser("scan-injections", help="list injection payloads in a listing")
    s.add_argument("path")
    args = p.parse_args(argv)
    if args.cmd == "demo":
        return _demo(args.json)
    if args.cmd == "analyze":
        return _analyze(args.path)
    if args.cmd == "scan-injections":
        return _scan_injections(args.path)
    return 2  # pragma: no cover


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
