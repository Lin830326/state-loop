#!/usr/bin/env python3
"""Drop-in zero-dependency Python bridge for google-research/harness2 libraries.

Place in a Harness² `scripts/` slot or invoke after `Library.add(...)` to quarantine
newly adopted EXPERIENCE.md entries inside State-Loop + A-Lang before any downstream
task treats them as primary prior knowledge.

Usage:
    python harness2_hook_snippet.py --library /path/to/runs/demo/agg/my-domain [--no-alang]
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def quarantine_domain_library(
    domain_dir: Path,
    *,
    validator_cli: Path,
    no_alang: bool = False,
) -> dict:
    cmd = ["node", str(validator_cli), "--library", str(domain_dir), "--json"]
    if no_alang:
        cmd.append("--no-alang")
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"External validator failed (exit {proc.returncode}): {proc.stderr or proc.stdout}"
        )
    return json.loads(proc.stdout)


def main() -> int:
    parser = argparse.ArgumentParser(description="Quarantine Harness² EXPERIENCE.md lessons externally.")
    parser.add_argument("--library", required=True, help="Path to Harness² <domain> library directory")
    parser.add_argument(
        "--validator-cli",
        default=str(Path(__file__).resolve().parent / "demo.ts"),
        help="Path to State-Loop external validator demo.ts",
    )
    parser.add_argument("--no-alang", action="store_true", help="Run pure Node >= 24 fallback without Z3")
    args = parser.parse_args()

    result = quarantine_domain_library(
        Path(args.library).resolve(),
        validator_cli=Path(args.validator_cli).resolve(),
        no_alang=args.no_alang,
    )
    print(json.dumps(result, indent=2))
    return 0 if result.get("ok") and not result.get("blockedOnIngestion") else 1


if __name__ == "__main__":
    sys.exit(main())
