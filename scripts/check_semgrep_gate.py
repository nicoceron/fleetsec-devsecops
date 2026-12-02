#!/usr/bin/env python3
"""Semgrep Quality Gate & Documented Suppression Enforcer.

Enforces Entregable 01.A:
1. Fails build if ANY CRITICAL or HIGH (ERROR) finding exists in Semgrep JSON output.
2. Audits all inline `nosemgrep` suppressions in source files to require explicit metadata:
   `razon=<...> fecha=YYYY-MM-DD responsable=<...>`
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

HIGH_SEVERITIES = {"ERROR", "HIGH", "CRITICAL"}
SUPPRESSION_RE = re.compile(
    r"nosemgrep:.*raz[oó]n=.+fecha=\d{4}-\d{2}-\d{2}.+responsable=\S+",
    re.IGNORECASE,
)


def audit_suppressions(source_root: Path) -> list[str]:
    violations: list[str] = []
    for py_file in source_root.rglob("*.py"):
        for lineno, line in enumerate(py_file.read_text(encoding="utf-8").splitlines(), start=1):
            if "nosemgrep" in line and not SUPPRESSION_RE.search(line):
                violations.append(
                    f"{py_file}:{lineno} -> Undocumented nosemgrep suppression "
                    "(required: razon=... fecha=YYYY-MM-DD responsable=...)"
                )
    return violations


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: check_semgrep_gate.py <semgrep-report.json> [source_dir]", file=sys.stderr)
        return 2

    report_path = Path(sys.argv[1])
    source_dir = Path(sys.argv[2]) if len(sys.argv) > 2 else Path("app")

    data = json.loads(report_path.read_text(encoding="utf-8"))
    results = data.get("results", [])
    blocking = []
    for finding in results:
        sev = str(finding.get("extra", {}).get("severity", "")).upper()
        meta_sev = str(finding.get("extra", {}).get("metadata", {}).get("impact", "")).upper()
        if sev in HIGH_SEVERITIES or meta_sev in {"HIGH", "CRITICAL"}:
            blocking.append(finding)

    suppression_errors = audit_suppressions(source_dir)

    print(f"Semgrep total findings: {len(results)} | Blocking (CRITICAL/HIGH): {len(blocking)}")
    print(f"Undocumented nosemgrep suppressions: {len(suppression_errors)}")

    for f in blocking:
        print(
            f"  [BLOCK] {f['check_id']} at {f['path']}:{f['start']['line']} "
            f"(severity={f['extra'].get('severity')}): {f['extra'].get('message')}"
        )
    for err in suppression_errors:
        print(f"  [BLOCK] {err}")

    if blocking or suppression_errors:
        return 1

    print("Semgrep quality gate PASSED (0 undocumented CRITICAL/HIGH findings).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
