#!/usr/bin/env python3
"""Command line interface for blast-radius.

    git diff | python -m blastradius score [--json] [--receipt] [--fail-on L]
    python -m blastradius score <diff-file> [--json] [--receipt] [--fail-on L]

    --fail-on L   exit 1 when severity is at or above L (critical|high|medium|any);
                  default high
    --receipt     print ONLY a proof-carrying-ops receipt (pipe into pco verify -)
    --json        machine-readable findings

Exit code: 1 when the severity threshold is met, 0 otherwise, 2 on error.
"""
from __future__ import annotations

import json
import sys

from . import analyze_diff, build_receipt


RANK = ["info", "low", "medium", "high", "critical"]


def _threshold_hit(sev: str, fail_on: str) -> bool:
    if fail_on == "any":
        return sev != "info"
    need = RANK.index(fail_on) if fail_on in RANK else RANK.index("high")
    return RANK.index(sev) >= need


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in {"-h", "--help"} or argv[0] != "score":
        print(__doc__)
        return 2
    args = argv[1:]
    flags = {a for a in args if a.startswith("--") and a != "--fail-on"}
    fail_on = "high"
    if "--fail-on" in args:
        i = args.index("--fail-on")
        if i + 1 < len(args):
            fail_on = args[i + 1]
    paths = [a for a in args if not a.startswith("--") and a != fail_on]

    if paths and paths[0] != "-":
        try:
            with open(paths[0], "r", encoding="utf-8") as fh:
                text = fh.read()
        except OSError as exc:
            print(f"error: could not read diff: {exc}", file=sys.stderr)
            return 2
    else:
        text = sys.stdin.read()

    result = analyze_diff(text)
    sev = result["severity"]

    if "--receipt" in flags:
        print(json.dumps(build_receipt(result), indent=2))
        return 1 if _threshold_hit(sev, fail_on) else 0

    if "--json" in flags:
        print(json.dumps(result, indent=2))
        return 1 if _threshold_hit(sev, fail_on) else 0

    s = result["stats"]
    print(f"blast-radius: severity={sev}  scope={result['scope']}")
    print(f"  files={s['files_changed']}  dirs={s['dirs_touched']}  lines={s['lines_changed']}")
    if result["factors"]:
        print("\nhigh-reach signals:")
        for f in result["factors"]:
            print(f"  - {f}")
    else:
        print("\nno high-reach signals: change appears low blast radius.")
    return 1 if _threshold_hit(sev, fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
