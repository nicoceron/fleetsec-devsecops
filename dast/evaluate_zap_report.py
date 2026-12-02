#!/usr/bin/env python3
"""Evaluate OWASP ZAP DAST report against FleetSec quality gates.

Enforces Entregable 01.B:
1. OpenAPI specification coverage >= 80%.
2. HIGH (riskcode=3) or CRITICAL alerts -> BLOCK pipeline (exit 1).
3. MEDIUM (riskcode=2) alerts -> Automatically create/deduplicate GitHub Issue
   with label `security/medium` when running in GitHub Actions.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse


def normalize_openapi_path(path: str) -> re.Pattern[str]:
    # Convert /api/v1/drivers/{driver_id} -> ^/api/v1/drivers/[^/]+$
    regex = re.sub(r"\{[^}]+\}", r"[^/]+", path)
    return re.compile(f"^{regex}$")


def compute_openapi_coverage(openapi_spec: dict, visited_urls: set[str]) -> tuple[float, list[str], list[str]]:
    spec_paths = [p for p in openapi_spec.get("paths", {}).keys() if p.startswith("/api/")]
    visited_paths = {urlparse(u).path.rstrip("/") or "/" for u in visited_urls}

    covered: list[str] = []
    missing: list[str] = []
    for sp in spec_paths:
        pat = normalize_openapi_path(sp.rstrip("/"))
        if any(pat.match(vp) for vp in visited_paths):
            covered.append(sp)
        else:
            missing.append(sp)

    pct = (len(covered) / len(spec_paths) * 100.0) if spec_paths else 100.0
    return pct, covered, missing


def ensure_github_medium_issue(medium_alerts: list[dict]) -> None:
    if not medium_alerts:
        return
    if os.environ.get("GITHUB_ACTIONS") != "true" or not os.environ.get("GH_TOKEN"):
        print("Skipping GitHub Issue creation outside GitHub Actions (GH_TOKEN not set).")
        return

    # Ensure label security/medium exists
    subprocess.run(
        ["gh", "label", "create", "security/medium", "--color", "FBCA04", "--description", "DAST Medium Security Finding", "--force"],
        check=False,
    )

    for alert in medium_alerts:
        title = f"[DAST MEDIUM] {alert['name']} (plugin {alert['pluginid']})"
        existing = subprocess.run(
            ["gh", "issue", "list", "--label", "security/medium", "--state", "open", "--search", title, "--json", "number"],
            capture_output=True,
            text=True,
            check=False,
        )
        if existing.returncode == 0 and existing.stdout.strip() not in ("", "[]"):
            print(f"Issue already open for medium alert: {title}")
            continue

        body = (
            f"### OWASP ZAP Authenticated DAST — Medium Finding\n\n"
            f"- **Alert:** {alert['name']}\n"
            f"- **Risk:** {alert.get('riskdesc', 'Medium')}\n"
            f"- **CWE:** CWE-{alert.get('cweid', 'N/A')}\n"
            f"- **Instances:** {alert.get('count', '1')}\n"
            f"- **Description:** {alert.get('desc', '')}\n"
            f"- **Solution:** {alert.get('solution', '')}\n"
            f"- **Workflow Run:** `{os.environ.get('GITHUB_RUN_ID', 'local')}`\n"
        )
        subprocess.run(
            ["gh", "issue", "create", "--title", title, "--body", body, "--label", "security/medium"],
            check=False,
        )
        print(f"Created GitHub Issue for medium alert: {title}")


def main() -> int:
    if len(sys.argv) < 3:
        print("Usage: evaluate_zap_report.py <zap-report.json> <openapi.json> [visited-urls.txt]", file=sys.stderr)
        return 2

    zap_data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    openapi_spec = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))

    visited_urls: set[str] = set()
    if len(sys.argv) > 3 and Path(sys.argv[3]).exists():
        for line in Path(sys.argv[3]).read_text(encoding="utf-8").splitlines():
            if line.strip():
                visited_urls.add(line.strip())

    high_or_critical: list[dict] = []
    medium: list[dict] = []

    for site in zap_data.get("site", []):
        for alert in site.get("alerts", []):
            for inst in alert.get("instances", []):
                uri = inst.get("uri")
                if uri:
                    visited_urls.add(uri)
            risk_code = int(str(alert.get("riskcode", "0")))
            if risk_code >= 3:
                high_or_critical.append(alert)
            elif risk_code == 2:
                medium.append(alert)

    coverage_pct, covered, missing = compute_openapi_coverage(openapi_spec, visited_urls)
    print(f"OpenAPI DAST Coverage: {coverage_pct:.1f}% ({len(covered)}/{len(covered) + len(missing)} endpoints)")
    if missing:
        print(f"  Uncovered endpoints: {missing}")
    print(f"ZAP Alerts -> HIGH/CRITICAL: {len(high_or_critical)} | MEDIUM: {len(medium)}")

    if medium:
        ensure_github_medium_issue(medium)

    failed = False
    if coverage_pct < 80.0:
        print(f"[BLOCK] OpenAPI coverage {coverage_pct:.1f}% is below mandatory 80% threshold!")
        failed = True

    if high_or_critical:
        for a in high_or_critical:
            print(f"[BLOCK] {a.get('riskdesc')} - {a.get('name')} (CWE-{a.get('cweid')})")
        failed = True

    if failed:
        return 1

    print("OWASP ZAP Authenticated DAST quality gate PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
