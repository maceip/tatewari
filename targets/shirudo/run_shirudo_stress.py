#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause
"""CLI runner for the Shirudo shield stress harness."""

from __future__ import annotations

import argparse
import json
import shlex
import sys
from dataclasses import asdict
from pathlib import Path

from harness import evaluate_target


def load_commands(path: Path, *, allow_empty: bool = False) -> list[list[str]]:
    """Load one shell-quoted command per non-empty, non-comment line from a manifest file."""
    if not path.exists():
        raise FileNotFoundError(f"Manifest file not found: {path}")
    if not path.is_file():
        raise ValueError(f"Manifest path is not a regular file: {path}")

    cmds: list[list[str]] = []
    for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            tokens = shlex.split(line)
        except ValueError as exc:
            raise ValueError(f"Malformed command quoting in {path}:{line_no}: {exc}") from exc
        if tokens:
            cmds.append(tokens)

    if not cmds and not allow_empty:
        raise ValueError(f"Manifest file contains no executable commands: {path}")
    return cmds


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Shirudo shield stress harness.")
    parser.add_argument("--target", required=True, help="Target ID (e.g. CVE-2026-23111)")
    parser.add_argument("--baseline", required=True, help="File containing 1 baseline PoC command")
    parser.add_argument("--variants", required=True, help="File containing mutated PoC commands")
    parser.add_argument("--benign", required=True, help="File containing benign replay commands")
    parser.add_argument("--out", required=True, help="Output JSON report path")
    parser.add_argument("--timeout", type=int, default=30, help="Per-command timeout in seconds")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate manifests and print parsed commands without executing them",
    )
    args = parser.parse_args()

    try:
        baseline_cmds = load_commands(Path(args.baseline), allow_empty=False)
        if len(baseline_cmds) != 1:
            raise ValueError(
                f"Baseline manifest must contain exactly 1 command (found {len(baseline_cmds)}): {args.baseline}"
            )
        variant_cmds = load_commands(Path(args.variants), allow_empty=False)
        benign_cmds = load_commands(Path(args.benign), allow_empty=False)
    except (FileNotFoundError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.dry_run:
        payload = {
            "target": args.target,
            "mode": "dry-run",
            "baseline_command": baseline_cmds[0],
            "variants_count": len(variant_cmds),
            "variants_commands": variant_cmds,
            "benign_count": len(benign_cmds),
            "benign_commands": benign_cmds,
        }
        rendered = json.dumps(payload, indent=2)
        print(rendered)
        return 0

    result = evaluate_target(
        target_id=args.target,
        baseline_poc=baseline_cmds[0],
        mutated_pocs=variant_cmds,
        benign_corpus=benign_cmds,
        timeout=args.timeout,
    )

    out_path = Path(args.out)
    rendered = json.dumps(asdict(result), indent=2)
    out_path.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
