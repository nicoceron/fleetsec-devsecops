"""Strict Pydantic DTO schemas preventing Mass Assignment (V-05 / CWE-915)."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=2, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    role: str


class RegisterUserRequest(BaseModel):
    """Explicit allowlist of self-registration fields.

    `extra="forbid"` ensures privilege fields like `role`, `is_admin`, or `permissions`
    are rejected with HTTP 422 rather than silently bound.
    """

    model_config = ConfigDict(extra="forbid")
    username: str = Field(min_length=3, max_length=40, pattern=r"^[a-zA-Z0-9._-]+$")
    email: str = Field(min_length=5, max_length=120, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(min_length=2, max_length=100)
    cedula: str = Field(min_length=6, max_length=15, pattern=r"^\d{6,15}$")
    phone: str = Field(min_length=7, max_length=20)
    password: str = Field(min_length=12, max_length=128)


class UserPublicResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str


class WebhookCheckRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    url: str = Field(min_length=8, max_length=512)


class VehicleResponse(BaseModel):
    id: int
    plate: str
    driver_id: int
    model: str
    lat: float
    lon: float
    speed_kmh: float
    status: str
