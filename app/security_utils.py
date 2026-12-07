"""Security utility helpers for SSRF (V-03), XXE (V-04), and Path Traversal (V-06)."""

from __future__ import annotations

import ipaddress
import re
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from defusedxml import ElementTree as DefusedET
from defusedxml.common import DefusedXmlException
from fastapi import HTTPException, status

SAFE_FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(csv|txt|json)$")


def _is_forbidden_ip(ip_str: str) -> bool:
    ip_obj = ipaddress.ip_address(ip_str)
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    )


def validate_outbound_url(
    raw_url: str,
    allowed_hosts: tuple[str, ...],
    resolver=None,
) -> str:
    """Remediation for V-03 (CWE-918 - SSRF).

    Enforces fail-closed validation:
    1. HTTPS-only scheme (rejects file://, gopher://, http://).
    2. Strict hostname allowlist.
    3. Direct IP literal rejection (blocks 169.254.169.254, 127.0.0.1, 10.0.0.0/8).
    4. DNS resolution check failing closed on lookup errors and rejecting any resolved
       private/internal/link-local IP (prevents DNS rebinding & internal host access).
    """
    parsed = urlparse(raw_url.strip())
    if parsed.scheme != "https":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only HTTPS outbound webhook URLs are permitted",
        )
    hostname = (parsed.hostname or "").lower()
    if not hostname:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid webhook URL hostname",
        )

    # Reject raw IP literals
    try:
        ipaddress.ip_address(hostname)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Direct IP targets are blocked by SSRF policy",
        )
    except ValueError:
        pass

    if hostname not in allowed_hosts:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Webhook host is not in the approved allowlist",
        )

    # Resolve hostname and fail closed if DNS fails or returns a restricted IP
    resolve_fn = resolver or socket.getaddrinfo
    try:
        addr_info = resolve_fn(hostname, parsed.port or 443, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to verify outbound webhook hostname via DNS (fail-closed SSRF policy)",
        ) from exc

    if not addr_info:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Webhook hostname resolved to no routable IP addresses",
        )

    for _, _, _, _, sockaddr in addr_info:
        resolved_ip = sockaddr[0]
        if _is_forbidden_ip(resolved_ip):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Resolved IP belongs to a restricted internal or metadata network",
            )

    return raw_url.strip()


def parse_telemetry_xml_safe(xml_bytes: bytes) -> dict[str, Any]:
    """Remediation for V-04 (CWE-611 - XXE).

    Uses defusedxml with DTD, external entities, and entity expansion strictly forbidden.
    """
    if len(xml_bytes) > 65_536:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="XML payload exceeds 64 KB limit",
        )
    try:
        root = DefusedET.fromstring(
            xml_bytes,
            forbid_dtd=True,
            forbid_entities=True,
            forbid_external=True,
        )
    except DefusedXmlException as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="XML rejected: DTD or external entity declarations are forbidden",
        ) from exc
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed XML document",
        ) from exc

    plate = (root.findtext("plate") or "").strip()
    speed = (root.findtext("speed_kmh") or "").strip()
    if not plate:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing required <plate> element",
        )
    return {"plate": plate, "speed_kmh": speed}


def resolve_safe_export_path(filename: str, exports_dir: Path) -> Path:
    """Remediation for V-06 (CWE-22 - Path Traversal).

    Validates basename regex and verifies canonical resolved path stays inside exports_dir.
    """
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid filename: path separators and traversal sequences are forbidden",
        )
    if not SAFE_FILENAME_RE.match(filename):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Filename must match strict export naming pattern (*.csv, *.txt, *.json)",
        )
    base_resolved = exports_dir.resolve()
    target = (base_resolved / filename).resolve()
    if not target.is_relative_to(base_resolved):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access outside export directory is forbidden",
        )
    if not target.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Requested export file not found",
        )
    return target
