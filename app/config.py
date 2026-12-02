"""Runtime configuration for FleetSec Telemetry API.

Remediation for V-10 (CWE-798 - Hardcoded Credentials):
Secrets are loaded strictly from environment variables (injected via AWS Secrets Manager
in ECS production). No default fallback secret is allowed in non-test environments.
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


class ConfigurationError(RuntimeError):
    """Raised when mandatory security configuration is missing or unsafe."""


def _require_secret(env_var: str, min_length: int = 32) -> str:
    value = os.environ.get(env_var, "").strip()
    if not value:
        raise ConfigurationError(
            f"Missing required secret environment variable: {env_var}. "
            "Configure via AWS Secrets Manager or local .env."
        )
    if value.startswith("__SET_VIA_") or len(value) < min_length:
        raise ConfigurationError(
            f"Secret {env_var} is weak or uses a placeholder value (min {min_length} chars)."
        )
    return value


@dataclass(frozen=True)
class Settings:
    env: str
    jwt_secret: str
    jwt_issuer: str
    jwt_audience: str
    jwt_ttl_minutes: int
    db_path: str
    allowed_origins: tuple[str, ...]
    allowed_webhook_hosts: tuple[str, ...]
    exports_dir: Path
    rate_limit_max_attempts: int
    rate_limit_window_seconds: int


def load_settings() -> Settings:
    env = os.environ.get("FLEETSEC_ENV", "production").strip().lower()
    jwt_secret = _require_secret("FLEETSEC_JWT_SECRET", min_length=32)

    raw_origins = os.environ.get("FLEETSEC_ALLOWED_ORIGINS", "https://app.fleetsec.co")
    allowed_origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip() and o.strip() != "*")

    raw_hosts = os.environ.get("FLEETSEC_ALLOWED_WEBHOOK_HOSTS", "hooks.fleetsec.co,api.mapbox.com")
    allowed_webhook_hosts = tuple(h.strip().lower() for h in raw_hosts.split(",") if h.strip())

    exports_dir = Path(os.environ.get("FLEETSEC_EXPORTS_DIR", "/tmp/fleetsec_exports")).resolve()
    exports_dir.mkdir(parents=True, exist_ok=True)

    return Settings(
        env=env,
        jwt_secret=jwt_secret,
        jwt_issuer=os.environ.get("FLEETSEC_JWT_ISSUER", "fleetsec-api"),
        jwt_audience=os.environ.get("FLEETSEC_JWT_AUDIENCE", "fleetsec-clients"),
        jwt_ttl_minutes=int(os.environ.get("FLEETSEC_JWT_TTL_MINUTES", "30")),
        db_path=os.environ.get("FLEETSEC_DB_PATH", "/tmp/fleetsec_prod.db"),
        allowed_origins=allowed_origins,
        allowed_webhook_hosts=allowed_webhook_hosts,
        exports_dir=exports_dir,
        rate_limit_max_attempts=int(os.environ.get("FLEETSEC_RATE_LIMIT_MAX_ATTEMPTS", "5")),
        rate_limit_window_seconds=int(os.environ.get("FLEETSEC_RATE_LIMIT_WINDOW_SECONDS", "60")),
    )
