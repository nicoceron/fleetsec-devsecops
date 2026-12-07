"""SQLite data access layer using strictly parameterized queries.

Remediation for V-01 (CWE-89 - SQL Injection):
Every SQL query binds untrusted inputs via `?` placeholders, preventing query manipulation.
Passwords are stored using PBKDF2-HMAC-SHA256 with per-user random salts.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
from pathlib import Path
from typing import Any


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt_bytes = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 200_000)
    return f"{salt_bytes.hex()}:{dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, dk_hex = stored_hash.split(":", 1)
        salt_bytes = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(dk_hex)
    except ValueError:
        return False
    actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt_bytes, 200_000)
    return hmac.compare_digest(actual, expected)


class FleetDatabase:
    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self._seed_demo_data()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    full_name TEXT NOT NULL,
                    cedula TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'driver',
                    password_hash TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vehicles (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    plate TEXT UNIQUE NOT NULL,
                    driver_id INTEGER NOT NULL,
                    model TEXT NOT NULL,
                    lat REAL NOT NULL,
                    lon REAL NOT NULL,
                    speed_kmh REAL NOT NULL,
                    status TEXT NOT NULL,
                    FOREIGN KEY (driver_id) REFERENCES users(id)
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _seed_demo_data(self) -> None:
        # V-10 remediation: zero hardcoded bootstrap passwords in code.
        # Demo seeding runs ONLY when explicitly opted in via FLEETSEC_SEED_DEMO_USERS=true
        # and all bootstrap passwords are supplied via environment variables / Secrets Manager.
        if os.environ.get("FLEETSEC_SEED_DEMO_USERS", "").strip().lower() != "true":
            return

        with self._connect() as conn:
            existing = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if existing > 0:
                return

            admin_pw = os.environ.get("FLEETSEC_BOOTSTRAP_ADMIN_PW", "").strip()
            driver1_pw = os.environ.get("FLEETSEC_BOOTSTRAP_DRIVER1_PW", "").strip()
            driver2_pw = os.environ.get("FLEETSEC_BOOTSTRAP_DRIVER2_PW", "").strip()
            if not (admin_pw and driver1_pw and driver2_pw):
                raise RuntimeError(
                    "FLEETSEC_SEED_DEMO_USERS=true requires FLEETSEC_BOOTSTRAP_ADMIN_PW, "
                    "FLEETSEC_BOOTSTRAP_DRIVER1_PW, and FLEETSEC_BOOTSTRAP_DRIVER2_PW in environment."
                )

            users = [
                ("admin", "admin@fleetsec.co", "Camila Restrepo", "1015432100", "+57 310 555 0100", "admin", hash_password(admin_pw)),
                ("carlos.gomez", "carlos.gomez@fleetsec.co", "Carlos Gomez", "1020789456", "+57 311 555 0101", "driver", hash_password(driver1_pw)),
                ("maria.lopez", "maria.lopez@fleetsec.co", "Maria Lopez", "1032654321", "+57 312 555 0102", "driver", hash_password(driver2_pw)),
            ]
            conn.executemany(
                "INSERT INTO users (username, email, full_name, cedula, phone, role, password_hash) VALUES (?, ?, ?, ?, ?, ?, ?)",
                users,
            )

            vehicles = [
                ("FLT-101", 2, "Kenworth T880", 4.6533, -74.0836, 62.5, "active"),
                ("FLT-102", 2, "Hino FC9J", 4.7110, -74.0721, 48.0, "active"),
                ("FLT-205", 3, "Chevrolet FVR", 6.2442, -75.5812, 71.2, "active"),
            ]
            conn.executemany(
                "INSERT INTO vehicles (plate, driver_id, model, lat, lon, speed_kmh, status) VALUES (?, ?, ?, ?, ?, ?, ?)",
                vehicles,
            )

            conn.execute(
                "INSERT INTO audit_events (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
                ("system", "bootstrap", "Initial fleet database initialized", "2026-12-02T12:00:00Z"),
            )

    def get_user_by_username(self, username: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
            return dict(row) if row else None

    def get_user_by_id(self, user_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, email, full_name, cedula, phone, role FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row) if row else None

    def create_user(
        self,
        *,
        username: str,
        email: str,
        full_name: str,
        cedula: str,
        phone: str,
        password: str,
    ) -> dict[str, Any]:
        # V-05 remediation: role is ALWAYS hardcoded to 'driver' on self-registration
        pw_hash = hash_password(password)
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, email, full_name, cedula, phone, role, password_hash) "
                "VALUES (?, ?, ?, ?, ?, 'driver', ?)",
                (username, email, full_name, cedula, phone, pw_hash),
            )
            user_id = cur.lastrowid
            row = conn.execute(
                "SELECT id, username, email, full_name, cedula, phone, role FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
            return dict(row)

    def search_vehicles_by_plate(self, plate: str, driver_id: int | None = None) -> list[dict[str, Any]]:
        # V-01 remediation: strictly parameterized query with LIKE binding
        like_pattern = f"%{plate}%"
        with self._connect() as conn:
            if driver_id is not None:
                rows = conn.execute(
                    "SELECT id, plate, driver_id, model, lat, lon, speed_kmh, status "
                    "FROM vehicles WHERE plate LIKE ? AND driver_id = ?",
                    (like_pattern, driver_id),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT id, plate, driver_id, model, lat, lon, speed_kmh, status "
                    "FROM vehicles WHERE plate LIKE ?",
                    (like_pattern,),
                ).fetchall()
            return [dict(r) for r in rows]

    def get_vehicle_by_id(self, vehicle_id: int) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, plate, driver_id, model, lat, lon, speed_kmh, status FROM vehicles WHERE id = ?",
                (vehicle_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_audit_events(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, actor, action, detail, created_at FROM audit_events ORDER BY id DESC LIMIT 50"
            ).fetchall()
            return [dict(r) for r in rows]

    def add_audit_event(self, actor: str, action: str, detail: str, created_at: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_events (actor, action, detail, created_at) VALUES (?, ?, ?, ?)",
                (actor, action, detail, created_at),
            )
