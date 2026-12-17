"""
security.py — Cryptographic helpers: password hashing and AES-GCM encryption.

Design decisions:
- PBKDF2-HMAC-SHA256 at 310,000 iterations matches NIST SP 800-132 guidance for
  interactive logins (as of 2024).  Random 16-byte salt prevents rainbow tables.
- hmac.compare_digest provides constant-time comparison to resist timing attacks.
- AES-256-GCM (authenticated encryption) ensures both confidentiality and
  integrity for stored telemetry; the random 12-byte nonce prevents ciphertext
  reuse even when the same plaintext is encrypted twice.
- The raw key material is hashed through SHA-256 so callers can pass any length
  byte string as a key without AES key-size constraints.
"""

import base64
import hashlib
import hmac
import json
import os
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ── Password hashing ───────────────────────────────────────────────────────────

def hash_password(password: str, salt: bytes | None = None) -> str:
    """Hash *password* with PBKDF2-HMAC-SHA256 and return a base64-encoded blob.

    The blob format is: base64(salt || digest) where salt is 16 bytes and
    digest is 32 bytes (SHA-256 output size).
    """
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
    return base64.b64encode(salt + digest).decode("ascii")


def verify_password(password: str, encoded: str) -> bool:
    """Return True iff *password* matches the stored hash in *encoded*.

    Uses constant-time comparison to prevent timing side-channel leaks.
    """
    try:
        raw = base64.b64decode(encoded.encode("ascii"))
        salt, expected = raw[:16], raw[16:]
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 310_000)
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


# ── AES-256-GCM encryption ─────────────────────────────────────────────────────

def _derive_key(key: bytes | str) -> bytes:
    """Derive a 32-byte AES key from arbitrary key material via SHA-256."""
    if isinstance(key, str):
        key = key.encode("utf-8")
    return hashlib.sha256(key).digest()


def encrypt_value(value: dict | str | float, key: bytes | str) -> str:
    """Encrypt *value* (JSON-serialisable) with AES-256-GCM.

    Returns a base64-encoded blob: base64(nonce[12] || ciphertext+tag).
    The 16-byte authentication tag is appended by the AESGCM primitive.
    """
    nonce = os.urandom(12)  # 96-bit nonce; must never be reused with the same key.
    plaintext = json.dumps(value).encode("utf-8")
    ciphertext = AESGCM(_derive_key(key)).encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_value(encoded: str, key: bytes | str) -> dict | str | float | None:
    """Decrypt a blob produced by encrypt_value. Returns None on any failure."""
    try:
        raw = base64.b64decode(encoded.encode("ascii"))
        nonce, ciphertext = raw[:12], raw[12:]
        plaintext = AESGCM(_derive_key(key)).decrypt(nonce, ciphertext, None)
        return json.loads(plaintext.decode("utf-8"))
    except Exception:
        return None
