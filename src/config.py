"""
config.py — Application configuration loader.

Reads settings from environment variables (via .env file for local dev).
All sensitive defaults are explicitly marked demo-only; callers that require
production-grade settings should validate the values after import.
"""

import os
import base64
from dotenv import load_dotenv

load_dotenv()


class Config:
    # ── Flask core ────────────────────────────────────────────────────────────
    # Must be replaced with a cryptographically random value in any non-demo use.
    SECRET_KEY: str = os.getenv(
        "FLASK_SECRET_KEY", "local-demo-only-change-this-secret"
    )

    # ── Storage ───────────────────────────────────────────────────────────────
    DATABASE_PATH: str = os.getenv("DATABASE_PATH", "instance/smartgrid.db")

    # ── Encryption key ────────────────────────────────────────────────────────
    # Provide a 32-byte URL-safe base64 value via APP_ENCRYPTION_KEY.
    # The demo fallback is intentionally weak and must never store real data.
    _raw: str = os.getenv("APP_ENCRYPTION_KEY", "")
    try:
        APP_ENCRYPTION_KEY: bytes = (
            base64.urlsafe_b64decode(_raw + "=" * (-len(_raw) % 4))
            if _raw
            else b"demo-only-key-material-32-bytes!"
        )
    except Exception:
        APP_ENCRYPTION_KEY = b"demo-only-key-material-32-bytes!"

    # ── Demo / operational flags ──────────────────────────────────────────────
    DEMO_MODE: bool = os.getenv("DEMO_MODE", "true").lower() == "true"
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO").upper()

    # ── Pagination / limits ───────────────────────────────────────────────────
    # Maximum number of events returned from /api/events in a single request.
    MAX_EVENTS_PER_PAGE: int = int(os.getenv("MAX_EVENTS_PER_PAGE", "200"))

    # ── Session lifetime ──────────────────────────────────────────────────────
    # Seconds of inactivity before the session is invalidated server-side.
    SESSION_IDLE_SECONDS: int = int(os.getenv("SESSION_IDLE_SECONDS", "3600"))
