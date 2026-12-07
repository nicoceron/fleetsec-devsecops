"""Automated security regression suite validating remediations V-01 through V-12.

For every finding, verifies BOTH:
  (1) Invalid / untrusted input -> strictly rejected (HTTP 4xx / exception / redaction)
  (2) Legitimate authorized flow -> accepted (HTTP 200 / 201)
"""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import ConfigurationError, Settings, load_settings
from app.main import create_app


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("FLEETSEC_SEED_DEMO_USERS", "true")
    monkeypatch.setenv("FLEETSEC_BOOTSTRAP_ADMIN_PW", "Admin!TestOnly2026#")
    monkeypatch.setenv("FLEETSEC_BOOTSTRAP_DRIVER1_PW", "Driver1!TestOnly2026#")
    monkeypatch.setenv("FLEETSEC_BOOTSTRAP_DRIVER2_PW", "Driver2!TestOnly2026#")
    settings = Settings(
        env="test",
        jwt_secret="unit-test-strong-hmac-signing-key-minimum-32-chars-fleetsec",
        jwt_issuer="fleetsec-api",
        jwt_audience="fleetsec-clients",
        jwt_ttl_minutes=30,
        db_path=str(tmp_path / "fleetsec_test.db"),
        allowed_origins=("https://app.fleetsec.co",),
        allowed_webhook_hosts=("hooks.fleetsec.co", "api.mapbox.com"),
        exports_dir=tmp_path / "exports",
        rate_limit_max_attempts=5,
        rate_limit_window_seconds=60,
    )
    app = create_app(settings)
    return TestClient(app)


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


# V-01: SQL Injection (CWE-89) -> parameterized queries & strict plate pattern
def test_v01_sqli_rejected_and_legitimate_search_ok(client: TestClient) -> None:
    token = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    headers = {"Authorization": f"Bearer {token}"}

    # Untrusted SQL metacharacters rejected by query validator & parameterized SQL
    bad = client.get("/api/v1/vehicles/search", params={"plate": "' OR '1'='1"}, headers=headers)
    assert bad.status_code == 422

    # Direct DB layer parameterized verification (defense-in-depth)
    rows = client.app.state.db.search_vehicles_by_plate("' OR 1=1 --")
    assert rows == []

    # Legitimate search succeeds
    ok = client.get("/api/v1/vehicles/search", params={"plate": "FLT-101"}, headers=headers)
    assert ok.status_code == 200
    assert len(ok.json()) == 1
    assert ok.json()[0]["plate"] == "FLT-101"


# V-02: Broken Auth / JWT alg:none (CWE-345) -> explicit HS256 allowlist & verified signature
def test_v02_jwt_alg_none_rejected_and_valid_jwt_ok(client: TestClient) -> None:
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
    body = base64.urlsafe_b64encode(
        json.dumps({"sub": "1", "username": "admin", "role": "admin", "iss": "fleetsec-api", "aud": "fleetsec-clients", "exp": 9999999999}).encode()
    ).rstrip(b"=").decode()
    unsigned_token = f"{header}.{body}."

    bad = client.get("/api/v1/drivers/1", headers={"Authorization": f"Bearer {unsigned_token}"})
    assert bad.status_code == 401

    token = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    ok = client.get("/api/v1/drivers/2", headers={"Authorization": f"Bearer {token}"})
    assert ok.status_code == 200
    assert ok.json()["username"] == "carlos.gomez"


# V-03: SSRF (CWE-918) -> scheme, allowlist, fail-closed DNS, and private/metadata IP blocking
def test_v03_ssrf_internal_blocked_and_allowlisted_host_ok(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    token = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    headers = {"Authorization": f"Bearer {token}"}

    # Cloud metadata endpoint, loopback, and non-allowlisted host blocked
    for blocked_url in (
        "http://169.254.169.254/latest/meta-data/",
        "https://169.254.169.254/latest/meta-data/",
        "https://127.0.0.1:8000/api/v1/health",
        "https://untrusted.example.org/hook",
    ):
        resp = client.post("/api/v1/integrations/webhook-preview", json={"url": blocked_url}, headers=headers)
        assert resp.status_code in (400, 403), f"Expected rejection for {blocked_url}, got {resp.status_code}"

    # Fail-closed when DNS resolution fails on an allowlisted host
    def _fail_dns(*_args, **_kwargs):
        raise socket.gaierror("DNS lookup failed")

    monkeypatch.setattr("app.security_utils.socket.getaddrinfo", _fail_dns)
    dns_fail = client.post(
        "/api/v1/integrations/webhook-preview",
        json={"url": "https://hooks.fleetsec.co/v1/events"},
        headers=headers,
    )
    assert dns_fail.status_code == 403

    # Fail-closed when allowlisted host resolves to a private/metadata IP (DNS rebinding)
    def _private_dns(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]

    monkeypatch.setattr("app.security_utils.socket.getaddrinfo", _private_dns)
    rebind = client.post(
        "/api/v1/integrations/webhook-preview",
        json={"url": "https://hooks.fleetsec.co/v1/events"},
        headers=headers,
    )
    assert rebind.status_code == 403

    # Approved HTTPS webhook host resolving to a public IP succeeds
    def _public_dns(*_args, **_kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr("app.security_utils.socket.getaddrinfo", _public_dns)
    ok = client.post(
        "/api/v1/integrations/webhook-preview",
        json={"url": "https://hooks.fleetsec.co/v1/events"},
        headers=headers,
    )
    assert ok.status_code == 200
    assert ok.json()["status"] == "validated"


# V-04: XXE (CWE-611) -> defusedxml forbids DTD and external entities
def test_v04_xxe_rejected_and_valid_xml_ok(client: TestClient) -> None:
    token = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/xml"}

    dtd_payload = (
        '<?xml version="1.0"?>'
        '<!DOCTYPE telemetry [<!ENTITY ext SYSTEM "file:///etc/hostname">]>'
        "<telemetry><plate>&ext;</plate><speed_kmh>55</speed_kmh></telemetry>"
    )
    bad = client.post("/api/v1/telemetry/xml", content=dtd_payload.encode(), headers=headers)
    assert bad.status_code == 400
    assert "forbidden" in bad.json()["detail"].lower()

    valid_xml = "<telemetry><plate>FLT-101</plate><speed_kmh>64.2</speed_kmh></telemetry>"
    ok = client.post("/api/v1/telemetry/xml", content=valid_xml.encode(), headers=headers)
    assert ok.status_code == 200
    assert ok.json()["telemetry"]["plate"] == "FLT-101"


# V-05: Mass Assignment (CWE-915) -> extra="forbid" rejects privilege fields
def test_v05_mass_assignment_rejected_and_valid_registration_ok(client: TestClient) -> None:
    bad_payload = {
        "username": "escalate.user",
        "email": "escalate@fleetsec.co",
        "full_name": "Test User",
        "cedula": "1099887766",
        "phone": "+57 315 555 0199",
        "password": "StrongPassword!2026",
        "role": "admin",
    }
    bad = client.post("/api/v1/users/register", json=bad_payload)
    assert bad.status_code == 422

    good_payload = {k: v for k, v in bad_payload.items() if k != "role"}
    ok = client.post("/api/v1/users/register", json=good_payload)
    assert ok.status_code == 201
    assert ok.json()["role"] == "driver"


# V-06: Path Traversal (CWE-22) -> strict filename regex + canonical path containment
def test_v06_path_traversal_rejected_and_valid_export_ok(client: TestClient) -> None:
    token = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    headers = {"Authorization": f"Bearer {token}"}

    for bad_name in ("../../etc/passwd", "../fleetsec_test.db", "/etc/hostname"):
        resp = client.get("/api/v1/reports/download", params={"file": bad_name}, headers=headers)
        assert resp.status_code in (400, 403), f"Expected rejection for {bad_name}"

    ok = client.get("/api/v1/reports/download", params={"file": "fleet_daily_summary.csv"}, headers=headers)
    assert ok.status_code == 200
    assert "FLT-101" in ok.json()["content"]


# V-07: Missing Rate Limiting (CWE-307) -> sliding window throttling returns 429
def test_v07_login_rate_limiting_blocks_burst_and_normal_login_ok(client: TestClient) -> None:
    # First legitimate login succeeds
    ok = client.post("/api/v1/auth/login", json={"username": "carlos.gomez", "password": "Driver1!TestOnly2026#"})
    assert ok.status_code == 200

    # Reset limiter window and test burst of failed logins
    client.app.state.rate_limiter.reset()
    statuses = []
    for _ in range(7):
        r = client.post("/api/v1/auth/login", json={"username": "carlos.gomez", "password": "WrongPassword!123"})
        statuses.append(r.status_code)

    assert 429 in statuses
    assert statuses[-1] == 429


# V-09: IDOR (CWE-639) -> driver cannot read another driver's profile
def test_v09_idor_blocked_and_owner_access_ok(client: TestClient) -> None:
    token_carlos = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    headers = {"Authorization": f"Bearer {token_carlos}"}

    # Driver 2 attempting to read Driver 3 profile -> 403 Forbidden
    bad = client.get("/api/v1/drivers/3", headers=headers)
    assert bad.status_code == 403

    # Driver 2 reading own profile -> 200 OK
    ok = client.get("/api/v1/drivers/2", headers=headers)
    assert ok.status_code == 200
    assert ok.json()["id"] == 2


# V-10: Hardcoded Credentials (CWE-798) -> fail-closed for missing/placeholder secrets & bootstrap passwords
def test_v10_missing_or_placeholder_secret_rejected_and_env_secret_ok(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from app.db import FleetDatabase

    monkeypatch.delenv("FLEETSEC_JWT_SECRET", raising=False)
    with pytest.raises(ConfigurationError):
        load_settings()

    monkeypatch.setenv("FLEETSEC_JWT_SECRET", "__SET_VIA_SECRETS_MANAGER_OR_LOCAL_ENV__")
    with pytest.raises(ConfigurationError):
        load_settings()

    # Enabling demo seeding without env bootstrap passwords must fail closed
    monkeypatch.setenv("FLEETSEC_SEED_DEMO_USERS", "true")
    monkeypatch.delenv("FLEETSEC_BOOTSTRAP_ADMIN_PW", raising=False)
    with pytest.raises(RuntimeError):
        FleetDatabase(str(tmp_path / "fail_closed_seed.db"))

    monkeypatch.setenv("FLEETSEC_JWT_SECRET", "env-injected-strong-secret-key-at-least-32-characters")
    cfg = load_settings()
    assert len(cfg.jwt_secret) >= 32


# V-11 (Bonus): Broken Function-Level Authorization (CWE-285) -> driver denied admin audit logs
def test_v11_bonus_bfla_blocked_for_driver_and_allowed_for_admin(client: TestClient) -> None:
    driver_token = _login(client, "carlos.gomez", "Driver1!TestOnly2026#")
    bad = client.get("/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {driver_token}"})
    assert bad.status_code == 403

    admin_token = _login(client, "admin", "Admin!TestOnly2026#")
    ok = client.get("/api/v1/admin/audit-logs", headers={"Authorization": f"Bearer {admin_token}"})
    assert ok.status_code == 200
    assert ok.json()["count"] >= 1


# V-12 (Bonus): Permissive CORS & Missing Security Headers (CWE-942 / CWE-693)
def test_v12_bonus_cors_and_security_headers_enforced(client: TestClient) -> None:
    # Untrusted origin does NOT receive Access-Control-Allow-Origin
    bad = client.get("/api/v1/health", headers={"Origin": "https://untrusted.attacker.invalid"})
    assert bad.status_code == 200
    assert "access-control-allow-origin" not in bad.headers

    # Allowlisted origin receives exact origin + strict security headers
    ok = client.get("/api/v1/health", headers={"Origin": "https://app.fleetsec.co"})
    assert ok.status_code == 200
    assert ok.headers.get("access-control-allow-origin") == "https://app.fleetsec.co"
    assert ok.headers.get("x-content-type-options") == "nosniff"
    assert ok.headers.get("x-frame-options") == "DENY"
    assert "max-age=31536000" in ok.headers.get("strict-transport-security", "")
    assert "default-src 'none'" in ok.headers.get("content-security-policy", "")
