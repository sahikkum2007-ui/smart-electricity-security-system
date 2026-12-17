"""
test_security.py — Unit tests for cryptographic helper functions.

Tests cover:
- Password hashing and verification round-trip.
- Constant-time comparison (incorrect passwords must not verify).
- Encryption non-determinism (AES-GCM nonce randomness).
- Decryption correctness.
- Malformed encoded inputs handled without raising.
"""

import pytest
from src.security import hash_password, verify_password, encrypt_value, decrypt_value


class TestPasswordHashing:

    def test_hash_and_verify_correct_password(self):
        hashed = hash_password("CorrectHorseBattery")
        assert verify_password("CorrectHorseBattery", hashed), "Correct password must verify"

    def test_wrong_password_does_not_verify(self):
        hashed = hash_password("CorrectHorseBattery")
        assert not verify_password("WrongPassword", hashed), "Wrong password must not verify"

    def test_empty_password_hashes_and_verifies(self):
        hashed = hash_password("")
        assert verify_password("", hashed)
        assert not verify_password("notempty", hashed)

    def test_hash_is_deterministic_with_same_salt(self):
        """Given the same salt, two calls must produce identical hashes."""
        fixed_salt = b"\x00" * 16
        h1 = hash_password("password", salt=fixed_salt)
        h2 = hash_password("password", salt=fixed_salt)
        assert h1 == h2

    def test_hash_is_different_with_random_salt(self):
        """Without a fixed salt, two calls should produce different hashes."""
        h1 = hash_password("password")
        h2 = hash_password("password")
        # Probabilistically different (salt is os.urandom(16) = 2^128 possibilities).
        assert h1 != h2

    def test_verify_malformed_encoded_returns_false(self):
        """Malformed base64 or truncated hash must not raise — return False."""
        assert not verify_password("any", "not-valid-base64!!!")
        assert not verify_password("any", "")
        assert not verify_password("any", "dG9vc2hvcnQ=")  # too short to be a real hash

    def test_hash_returns_ascii_string(self):
        result = hash_password("test")
        assert isinstance(result, str)
        result.encode("ascii")  # Must be ASCII-safe for storage


class TestAesGcmEncryption:

    def test_encrypt_returns_string(self):
        result = encrypt_value({"kwh": 1.2}, b"test-key")
        assert isinstance(result, str)

    def test_encryption_is_non_deterministic(self):
        """Each call must produce a different ciphertext (random nonce)."""
        a = encrypt_value({"kwh": 1.2}, b"test-key")
        b = encrypt_value({"kwh": 1.2}, b"test-key")
        assert a != b, "AES-GCM must use a fresh nonce per encryption"

    def test_decrypt_round_trip(self):
        """Encrypted value must decrypt back to the original."""
        payload = {"meter_id": "meter-01", "kwh": 2.4}
        key     = b"test-32-byte-key-for-round-trip!!"
        encoded = encrypt_value(payload, key)
        decoded = decrypt_value(encoded, key)
        assert decoded == payload

    def test_decrypt_with_wrong_key_returns_none(self):
        """Decrypting with a different key must fail (GCM authentication tag check)."""
        encoded = encrypt_value({"kwh": 5.0}, b"correct-key")
        result  = decrypt_value(encoded, b"wrong-key")
        assert result is None

    def test_decrypt_malformed_input_returns_none(self):
        """Malformed base64 must not raise — return None."""
        assert decrypt_value("!!!not-valid-base64", b"key") is None
        assert decrypt_value("", b"key") is None

    def test_encrypt_accepts_string_key(self):
        """Key can be a str or bytes — both must work."""
        payload  = {"x": 1}
        enc_bytes = encrypt_value(payload, b"my-key")
        enc_str   = encrypt_value(payload, "my-key")
        # Both are valid; can be decrypted with either form.
        assert decrypt_value(enc_bytes, "my-key") == payload
        assert decrypt_value(enc_str,   b"my-key") == payload

    def test_encrypt_various_value_types(self):
        """Floats, strings, dicts — all JSON-serialisable types are accepted."""
        for val in [1.5, "text", {"a": 1, "b": [1, 2, 3]}]:
            enc  = encrypt_value(val, b"key")
            dec  = decrypt_value(enc, b"key")
            assert dec == val
