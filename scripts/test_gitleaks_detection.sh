#!/usr/bin/env bash
# Self-test verifying .gitleaks.toml detects all 3 required secret classes:
#   1. AWS Access Keys
#   2. JWT Tokens
#   3. Database Passwords / Connection URIs
# Synthetic fixtures are assembled dynamically at runtime so zero secret literals live in Git.
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

python3 - "$TMP_DIR/synthetic_secrets.txt" <<'PY'
import base64, json, sys

aws_key = "AKIA" + "IOSFODNN7EXAMPLE"
hdr = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
pay = base64.urlsafe_b64encode(json.dumps({"sub": "1234567890", "role": "admin"}).encode()).rstrip(b"=").decode()
sig = base64.urlsafe_b64encode(b"synthetic-signature-for-gitleaks-selftest").rstrip(b"=").decode()
fake_jwt = f"{hdr}.{pay}.{sig}"
db_uri = "post" + "gresql://fleetsec_app:" + "SyntheticTestPass99!" + "@10.0.2.15:5432/fleetpay"

with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write(f"AWS_ACCESS_KEY_ID={aws_key}\n")
    fh.write(f"AUTH_TOKEN={fake_jwt}\n")
    fh.write(f"DATABASE_URL={db_uri}\n")
PY

REPORT="$TMP_DIR/gitleaks-selftest.json"

set +e
gitleaks detect --no-git --source "$TMP_DIR" --config .gitleaks.toml --report-format json --report-path "$REPORT" --redact
RC=$?
set -e

if [ "$RC" -eq 0 ]; then
  echo "[FAIL] Gitleaks failed to detect synthetic test secrets!"
  exit 1
fi

python3 - "$REPORT" <<'PY'
import json, sys
findings = json.load(open(sys.argv[1]))
rule_ids = {f.get("RuleID") for f in findings}
print("Detected rule IDs in self-test:", sorted(rule_ids))
assert any("aws" in r.lower() for r in rule_ids), "Missing AWS key detection"
assert any("jwt" in r.lower() for r in rule_ids), "Missing JWT token detection"
assert any("database" in r.lower() or "password" in r.lower() for r in rule_ids), "Missing DB password detection"
print("Gitleaks 3-class secret detection self-test PASSED.")
PY
