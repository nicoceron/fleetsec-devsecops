"""Unit tests validating V-08 (CWE-359 / Ley 1581) PII redaction across ALL log levels."""

from __future__ import annotations

import io
import logging

import jwt
import pytest

from app.logging_sanitizer import PIISanitizingFilter, redact_text, redact_value


@pytest.mark.parametrize(
    "level",
    [logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL],
)
def test_pii_redacted_across_all_log_levels(level: int) -> None:
    stream = io.StringIO()
    logger = logging.getLogger(f"fleetsec.test.level.{level}")
    logger.handlers.clear()
    logger.filters.clear()
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    handler = logging.StreamHandler(stream)
    handler.setLevel(logging.DEBUG)
    handler.addFilter(PIISanitizingFilter())
    logger.addHandler(handler)

    sample_email = "conductor.prueba@fleetsec.co"
    sample_cc = "1020789456"
    sample_phone = "+57 311 555 0199"
    sample_jwt = jwt.encode({"sub": "2", "role": "driver"}, "ephemeral-unit-test-only-key-32ch", algorithm="HS256")

    logger.log(
        level,
        "Driver event email=%s cedula=%s phone=%s token=%s auth=Bearer %s",
        sample_email,
        sample_cc,
        sample_phone,
        sample_jwt,
        sample_jwt,
    )

    output = stream.getvalue()
    assert sample_email not in output
    assert sample_cc not in output
    assert "311 555 0199" not in output
    assert sample_jwt not in output
    assert "[REDACTED-EMAIL]" in output
    assert "[REDACTED-PII]" in output
    assert "[REDACTED-PHONE]" in output
    assert "[REDACTED-TOKEN]" in output


def test_legitimate_non_pii_telemetry_preserved() -> None:
    clean_msg = "Telemetry heartbeat accepted for vehicle_id=42 speed_kmh=62.5 status=active"
    assert redact_text(clean_msg) == clean_msg


def test_structured_dict_redaction() -> None:
    payload = {
        "vehicle_id": 101,
        "email": "driver@fleetsec.co",
        "cedula": "1015432100",
        "status": "active",
    }
    sanitized = redact_value(payload)
    assert sanitized["vehicle_id"] == 101
    assert sanitized["status"] == "active"
    assert sanitized["email"] == "[REDACTED-PII]"
    assert sanitized["cedula"] == "[REDACTED-PII]"
