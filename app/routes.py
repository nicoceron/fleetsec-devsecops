"""Hardened API routes for FleetSec Telemetry Platform.

Implements object-level authorization (V-09 / IDOR), function-level authorization (V-11 / BFLA),
parameterized search (V-01), strict JWT verification (V-02), SSRF allowlist (V-03),
safe XML ingestion (V-04), strict DTO registration (V-05), safe file export (V-06),
login rate limiting (V-07), and Ley 1581 PII-sanitized logging (V-08).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth import SlidingWindowRateLimiter, issue_access_token, verify_access_token
from app.config import Settings
from app.db import FleetDatabase, verify_password
from app.logging_sanitizer import configure_secure_logger
from app.schemas import (
    LoginRequest,
    LoginResponse,
    RegisterUserRequest,
    UserPublicResponse,
    VehicleResponse,
    WebhookCheckRequest,
)
from app.security_utils import (
    parse_telemetry_xml_safe,
    resolve_safe_export_path,
    validate_outbound_url,
)

bearer_scheme = HTTPBearer(auto_error=False)
logger = configure_secure_logger("fleetsec.api")


def build_router(
    settings: Settings,
    db: FleetDatabase,
    rate_limiter: SlidingWindowRateLimiter,
) -> APIRouter:
    router = APIRouter(prefix="/api/v1", tags=["fleetsec"])

    def get_current_user(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    ) -> dict[str, Any]:
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Missing Bearer authorization token",
            )
        claims = verify_access_token(credentials.credentials, settings)
        user = db.get_user_by_id(int(claims["sub"]))
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Subject not found",
            )
        return user

    def require_admin(user: dict[str, Any] = Depends(get_current_user)) -> dict[str, Any]:
        # V-11 (Bonus - BFLA / CWE-285) remediation: enforce role check on admin operations
        if user.get("role") != "admin":
            logger.warning("Unauthorized admin endpoint access by user_id=%s", user["id"])
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Administrator privileges required",
            )
        return user

    @router.get("/health", tags=["health"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "fleetsec-api"}

    @router.post("/auth/login", response_model=LoginResponse, tags=["auth"])
    def login(payload: LoginRequest, request: Request, response: Response) -> LoginResponse:
        client_ip = request.client.host if request.client else "unknown"
        ip_ok, ip_retry = rate_limiter.check_and_record(f"ip:{client_ip}")
        user_ok, user_retry = rate_limiter.check_and_record(f"user:{payload.username.lower()}")
        if not ip_ok or not user_ok:
            retry_after = max(ip_retry, user_retry)
            response.headers["Retry-After"] = str(retry_after)
            logger.warning("Rate limit exceeded on login for client=%s", client_ip)
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many authentication attempts. Try again later.",
                headers={"Retry-After": str(retry_after)},
            )

        user = db.get_user_by_username(payload.username)
        if not user or not verify_password(payload.password, user["password_hash"]):
            logger.info("Failed login attempt for username=%s", payload.username)
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
            )

        token = issue_access_token(user, settings)
        # V-08 remediation: sanitized logger automatically redacts any accidental PII
        logger.info("Successful login user_id=%s role=%s email=%s", user["id"], user["role"], user["email"])
        return LoginResponse(access_token=token, role=user["role"])

    @router.post("/users/register", response_model=UserPublicResponse, status_code=201, tags=["users"])
    def register_user(payload: RegisterUserRequest) -> UserPublicResponse:
        if db.get_user_by_username(payload.username):
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists")
        created = db.create_user(
            username=payload.username,
            email=payload.email,
            full_name=payload.full_name,
            cedula=payload.cedula,
            phone=payload.phone,
            password=payload.password,
        )
        logger.info(
            "Registered driver user_id=%s email=%s cedula=%s phone=%s",
            created["id"],
            created["email"],
            created["cedula"],
            created["phone"],
        )
        return UserPublicResponse(**{k: created[k] for k in ("id", "username", "email", "full_name", "role")})

    @router.get("/vehicles/search", response_model=list[VehicleResponse], tags=["vehicles"])
    def search_vehicles(
        plate: str = Query(..., min_length=1, max_length=20, pattern=r"^[A-Za-z0-9\-]+$"),
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> list[VehicleResponse]:
        # Admins may search all vehicles; drivers only see their assigned fleet records
        scope_driver = None if current_user["role"] == "admin" else current_user["id"]
        rows = db.search_vehicles_by_plate(plate=plate, driver_id=scope_driver)
        return [VehicleResponse(**r) for r in rows]

    @router.get("/drivers/{driver_id}", response_model=UserPublicResponse, tags=["drivers"])
    def get_driver_profile(
        driver_id: int,
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> UserPublicResponse:
        # V-09 (IDOR / CWE-639) remediation: verify object ownership or admin role
        if current_user["role"] != "admin" and current_user["id"] != driver_id:
            logger.warning("IDOR attempt blocked: actor=%s target_driver=%s", current_user["id"], driver_id)
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Forbidden: you may only access your own driver profile",
            )
        target = db.get_user_by_id(driver_id)
        if not target:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Driver not found")
        return UserPublicResponse(**{k: target[k] for k in ("id", "username", "email", "full_name", "role")})

    @router.post("/integrations/webhook-preview", tags=["integrations"])
    def webhook_preview(
        payload: WebhookCheckRequest,
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        # V-03 (SSRF / CWE-918) remediation: validate scheme, allowlist host, and resolved IP
        validated_url = validate_outbound_url(payload.url, settings.allowed_webhook_hosts)
        logger.info("Validated outbound webhook url=%s by user_id=%s", validated_url, current_user["id"])
        return {"status": "validated", "url": validated_url, "policy": "allowlist-enforced"}

    @router.post("/telemetry/xml", tags=["telemetry"])
    async def ingest_telemetry_xml(
        request: Request,
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, Any]:
        # V-04 (XXE / CWE-611) remediation: defusedxml blocks DTD & external entities
        body = await request.body()
        parsed = parse_telemetry_xml_safe(body)
        logger.info("Ingested XML telemetry plate=%s by user_id=%s", parsed["plate"], current_user["id"])
        return {"status": "accepted", "telemetry": parsed}

    @router.get("/reports/download", tags=["reports"])
    def download_report(
        file: str = Query(..., min_length=1, max_length=68),
        current_user: dict[str, Any] = Depends(get_current_user),
    ) -> dict[str, str]:
        # V-06 (Path Traversal / CWE-22) remediation: strict basename + canonical root check
        safe_path = resolve_safe_export_path(file, settings.exports_dir)
        content = safe_path.read_text(encoding="utf-8")
        return {"filename": safe_path.name, "content": content}

    @router.get("/admin/audit-logs", tags=["admin"])
    def admin_audit_logs(
        admin_user: dict[str, Any] = Depends(require_admin),
    ) -> dict[str, Any]:
        # V-11 (Bonus - BFLA / CWE-285) remediation: strictly admin-gated
        events = db.list_audit_events()
        db.add_audit_event(
            actor=admin_user["username"],
            action="audit_read",
            detail="Administrator reviewed audit trail",
            created_at=datetime.now(timezone.utc).isoformat(),
        )
        return {"count": len(events), "events": events}

    return router
