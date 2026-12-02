#!/usr/bin/env python3
"""Trivy SCA Quality Gate — Direct vs. Indirect Dependency CVSSv3 Thresholds.

Enforces Entregable 01.A:
- Direct dependencies (declared in app/requirements.txt): BLOCK if CVSSv3 >= 8.0
- Indirect/transitive dependencies: BLOCK if CVSSv3 >= 9.0
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

DIRECT_THRESHOLD = 8.0
INDIRECT_THRESHOLD = 9.0


def load_direct_dependencies(req_file: Path) -> set[str]:
    direct: set[str] = set()
    for line in req_file.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        pkg = re.split(r"[=<>!~;\[]", clean, maxsplit=1)[0].strip().lower().replace("_", "-")
        if pkg:
            direct.add(pkg)
    return direct


def extract_max_cvss_v3(vuln: dict) -> float:
    scores: list[float] = []
    for source_data in (vuln.get("CVSS") or {}).values():
        if isinstance(source_data, dict) and "V3Score" in source_data:
            try:
                scores.append(float(source_data["V3Score"]))
            except (TypeError, ValueError):
                pass
    if scores:
        return max(scores)
    # Fallback mapping if CVSS object is absent
    sev = str(vuln.get("Severity", "")).upper()
    return {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}.get(sev, 0.0)


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: check_trivy_gate.py <trivy-fs.json> <requirements.txt>", file=sys.stderr)
        return 2

    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    direct_pkgs = load_direct_dependencies(Path(sys.argv[2]))

    total_vulns = 0
    violations: list[str] = []

    for result in report.get("Results") or []:
        for vuln in result.get("Vulnerabilities") or []:
            total_vulns += 1
            pkg = str(vuln.get("PkgName", "")).lower().replace("_", "-")
            is_direct = pkg in direct_pkgs
            score = extract_max_cvss_v3(vuln)
            threshold = DIRECT_THRESHOLD if is_direct else INDIRECT_THRESHOLD
            dep_type = "DIRECT" if is_direct else "INDIRECT"
            if score >= threshold:
                violations.append(
                    f"[{dep_type}] {vuln.get('VulnerabilityID')} in {pkg}@{vuln.get('InstalledVersion')} "
                    f"CVSSv3={score:.1f} >= {threshold:.1f} (fix: {vuln.get('FixedVersion', 'none')})"
                )

    print(f"Trivy SCA scanned {total_vulns} vulnerabilities | Blocking violations: {len(violations)}")
    for v in violations:
        print(f"  [BLOCK] {v}")

    if violations:
        return 1

    print(
        f"Trivy SCA quality gate PASSED (0 direct >= {DIRECT_THRESHOLD}, 0 indirect >= {INDIRECT_THRESHOLD})."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
