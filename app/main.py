"""FleetSec Telemetry API — hardened FastAPI entrypoint.

Remediation for V-12 (Bonus - Permissive CORS & Missing Security Headers / CWE-942 & CWE-693):
Applies strict explicit origin allowlist and defensive HTTP security headers on every response.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request, Response
from fastapi.middleware.cors import CORSMiddleware

from app.auth import SlidingWindowRateLimiter
from app.config import Settings, load_settings
from app.db import FleetDatabase
from app.logging_sanitizer import configure_secure_logger
from app.routes import build_router

logger = configure_secure_logger("fleetsec.main")


def _seed_sample_export(exports_dir: Path) -> None:
    exports_dir.mkdir(parents=True, exist_ok=True)
    sample = exports_dir / "fleet_daily_summary.csv"
    if not sample.exists():
        sample.write_text(
            "plate,avg_speed_kmh,status\nFLT-101,62.5,active\nFLT-102,48.0,active\n",
            encoding="utf-8",
        )


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or load_settings()
    _seed_sample_export(cfg.exports_dir)
    db = FleetDatabase(cfg.db_path)
    limiter = SlidingWindowRateLimiter(
        max_attempts=cfg.rate_limit_max_attempts,
        window_seconds=cfg.rate_limit_window_seconds,
    )

    app = FastAPI(
        title="FleetSec Telemetry API (Hardened)",
        version="1.0.0",
        description="Hardened vehicle telemetry & fleet security API for FleetSec S.A.S.",
        docs_url="/docs",
        redoc_url=None,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(cfg.allowed_origins),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response: Response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
        )
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        response.headers["Cache-Control"] = "no-store"
        return response

    app.state.settings = cfg
    app.state.db = db
    app.state.rate_limiter = limiter
    app.include_router(build_router(cfg, db, limiter))
    return app


def get_asgi_app() -> FastAPI:
    return create_app()
