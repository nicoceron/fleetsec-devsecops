"""Centralized PII log sanitizer complying with Colombia Ley 1581 de 2012.

Remediation for V-08 (CWE-359 - Exposure of Private Personal Information in Logs):
Redacts emails, Colombian national IDs (cédula), phone numbers, bearer tokens,
passwords, and sensitive structured fields across ALL logging levels
(DEBUG, INFO, WARNING, ERROR, CRITICAL).
"""

from __future__ import annotations

import logging
import re
from typing import Any

REDACTED = "[REDACTED-PII]"

_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Bearer / JWT tokens
    (re.compile(r"Bearer\s+[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]*", re.IGNORECASE), "Bearer [REDACTED-TOKEN]"),
    (re.compile(r"\beyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]*\b"), "[REDACTED-JWT]"),
    # Email addresses
    (re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "[REDACTED-EMAIL]"),
    # Colombian mobile / international phones (+57 3xx xxx xxxx or 3xx-xxx-xxxx)
    (re.compile(r"(?:\+57[\s\-]?)?3\d{2}[\s\-]?\d{3}[\s\-]?\d{4}\b"), "[REDACTED-PHONE]"),
    # Explicit key=value or JSON fields for sensitive personal data or credentials
    (
        re.compile(
            r"(?i)\b(cedula|document_id|national_id|password|passwd|secret|token|phone|telefono|direccion|address|plate|placa|full_name|nombre_completo)\b(\s*[:=]\s*)([\"']?)(?!\[REDACTED-)([^,\"'}\s\]]+)\3"
        ),
        r"\1\2\3[REDACTED-PII]\3",
    ),
    # Standalone 8-10 digit Colombian cédula preceded by CC / C.C.
    (re.compile(r"(?i)\b(C\.?C\.?\s*#?\s*)\d{6,11}\b"), r"\1[REDACTED-CC]"),
)

_SENSITIVE_KEYS = frozenset({
    "cedula",
    "document_id",
    "national_id",
    "email",
    "phone",
    "telefono",
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "address",
    "direccion",
    "full_name",
    "nombre_completo",
})


def redact_text(value: str) -> str:
    """Apply all PII redaction patterns to a string."""
    result = value
    for pattern, replacement in _PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def redact_value(value: Any) -> Any:
    """Recursively redact strings, dicts, and lists before formatting."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        cleaned: dict[Any, Any] = {}
        for k, v in value.items():
            if str(k).lower() in _SENSITIVE_KEYS:
                cleaned[k] = REDACTED
            else:
                cleaned[k] = redact_value(v)
        return cleaned
    if isinstance(value, (list, tuple)):
        items = [redact_value(i) for i in value]
        return tuple(items) if isinstance(value, tuple) else items
    return value


class PIISanitizingFilter(logging.Filter):
    """Logging filter that strips PII from log messages and args at every level."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            if record.args:
                try:
                    rendered = record.msg % record.args
                except Exception:
                    rendered = f"{record.msg} {record.args}"
                record.msg = redact_text(rendered)
                record.args = ()
            else:
                record.msg = redact_text(record.msg)
        else:
            record.msg = redact_value(record.msg)
            if record.args:
                record.args = redact_value(record.args)
        return True


def configure_secure_logger(name: str = "fleetsec") -> logging.Logger:
    """Return a logger with PIISanitizingFilter enforced across all levels (DEBUG..CRITICAL)."""
    logger = logging.getLogger(name)
    logger.setLevel(logging.DEBUG)
    if not any(isinstance(f, PIISanitizingFilter) for f in logger.filters):
        logger.addFilter(PIISanitizingFilter())
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setLevel(logging.DEBUG)
        handler.addFilter(PIISanitizingFilter())
        formatter = logging.Formatter(
            "%(asctime)s %(levelname)s [%(name)s] %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    else:
        for h in logger.handlers:
            if not any(isinstance(f, PIISanitizingFilter) for f in h.filters):
                h.addFilter(PIISanitizingFilter())
    return logger
