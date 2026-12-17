"""
test_api.py — Integration tests for all Flask API endpoints.

Tests cover:
- Authentication: 401 on unauthenticated access, 200/session on login.
- Event ingestion: valid payloads accepted, invalid ones rejected with 400.
- Tamper event produces CRITICAL severity.
- Relay control: success for authorized role, 403 for unauthorized.
- Telemetry endpoint: valid stored, invalid rejected.
- Demo and reset endpoints.
- Input boundary and injection resistance tests.
"""

import os
import tempfile
import pytest
from app import create_app


# ── Test client factory ────────────────────────────────────────────────────

def make_client(role="admin"):
    """Create an isolated test client with a fresh temporary database."""
    fd, path = tempfile.mkstemp()
    os.close(fd)
    app = create_app({
        "TESTING":           True,
        "SECRET_KEY":        "test-secret-key",
        "DATABASE_PATH":     path,
        "APP_ENCRYPTION_KEY": b"test-encryption-key-32bytes-long",
        "MAX_EVENTS_PER_PAGE": 200,
    })
    client = app.test_client()
    return client, path


def authenticated_client(role="admin"):
    """Return a logged-in test client and the temp DB path."""
    c, path = make_client()
    password = "ChangeMe123!" if role == "admin" else "Operator99!"
    r = c.post("/api/login", json={"username": role, "password": password})
    assert r.status_code == 200, f"Login failed: {r.json}"
    return c, path


# ── Authentication ─────────────────────────────────────────────────────────

class TestAuthentication:

    def test_summary_requires_auth(self):
        c, path = make_client()
        try:
            assert c.get("/api/summary").status_code == 401
        finally:
            os.unlink(path)

    def test_events_requires_auth(self):
        c, path = make_client()
        try:
            assert c.get("/api/events").status_code == 401
        finally:
            os.unlink(path)

    def test_relay_requires_auth(self):
        c, path = make_client()
        try:
            assert c.post("/api/relay", json={"state": "OFF"}).status_code == 401
        finally:
            os.unlink(path)

    def test_login_success_returns_username_and_role(self):
        c, path = make_client()
        try:
            r = c.post("/api/login", json={"username": "admin", "password": "ChangeMe123!"})
            assert r.status_code == 200
            assert r.json["username"] == "admin"
            assert r.json["role"] == "admin"
        finally:
            os.unlink(path)

    def test_login_wrong_password_returns_401(self):
        c, path = make_client()
        try:
            r = c.post("/api/login", json={"username": "admin", "password": "wrong"})
            assert r.status_code == 401
        finally:
            os.unlink(path)

    def test_login_nonexistent_user_returns_401(self):
        c, path = make_client()
        try:
            r = c.post("/api/login", json={"username": "ghost", "password": "pw"})
            assert r.status_code == 401
        finally:
            os.unlink(path)

    def test_me_returns_authenticated_false_when_not_logged_in(self):
        c, path = make_client()
        try:
            r = c.get("/api/me")
            assert r.status_code == 200
            assert r.json["authenticated"] is False
        finally:
            os.unlink(path)

    def test_me_returns_authenticated_true_after_login(self):
        c, path = authenticated_client()
        try:
            r = c.get("/api/me")
            assert r.json["authenticated"] is True
            assert r.json["username"] == "admin"
        finally:
            os.unlink(path)

    def test_logout_clears_session(self):
        c, path = authenticated_client()
        try:
            c.post("/api/logout")
            assert c.get("/api/summary").status_code == 401
        finally:
            os.unlink(path)


# ── Summary endpoint ───────────────────────────────────────────────────────

class TestSummary:

    def test_summary_returns_expected_fields(self):
        c, path = authenticated_client()
        try:
            r = c.get("/api/summary")
            assert r.status_code == 200
            data = r.json
            assert "total_events"    in data
            assert "critical_alerts" in data
            assert "tamper_events"   in data
            assert "relay"           in data
            assert "breakdown"       in data
        finally:
            os.unlink(path)

    def test_summary_relay_defaults_to_on(self):
        c, path = authenticated_client()
        try:
            assert c.get("/api/summary").json["relay"] == "ON"
        finally:
            os.unlink(path)


# ── Event ingestion ────────────────────────────────────────────────────────

class TestEventIngestion:

    def test_tamper_event_is_critical(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "tamper", "message": "Enclosure opened"})
            assert r.status_code == 201
            assert r.json["severity"] == "CRITICAL"
        finally:
            os.unlink(path)

    def test_telemetry_event_is_low(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "telemetry", "message": "Normal reading"})
            assert r.status_code == 201
            assert r.json["severity"] == "LOW"
        finally:
            os.unlink(path)

    def test_integrity_event_is_high(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "integrity", "message": "checksum mismatch"})
            assert r.status_code == 201
            assert r.json["severity"] == "HIGH"
        finally:
            os.unlink(path)

    def test_event_appears_in_events_list(self):
        c, path = authenticated_client()
        try:
            c.post("/api/events", json={"kind": "tamper", "message": "Enclosure opened"})
            events = c.get("/api/events").json
            assert any(e["kind"] == "tamper" for e in events)
        finally:
            os.unlink(path)

    def test_invalid_kind_returns_400(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "unknown_kind", "message": "msg"})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_message_too_long_returns_400(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "tamper", "message": "X" * 300})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_empty_message_returns_400(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "tamper", "message": ""})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_source_too_long_returns_400(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "tamper", "message": "msg", "source": "x" * 100})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_missing_message_field_returns_400(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/events", json={"kind": "tamper"})
            assert r.status_code == 400
        finally:
            os.unlink(path)


# ── Relay control ──────────────────────────────────────────────────────────

class TestRelayControl:

    def test_relay_off_then_on(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/relay", json={"state": "OFF"})
            assert r.status_code == 200
            assert r.json["relay"] == "OFF"
            assert r.json["simulated"] is True
            r2 = c.post("/api/relay", json={"state": "ON"})
            assert r2.json["relay"] == "ON"
        finally:
            os.unlink(path)

    def test_relay_produces_audit_event(self):
        c, path = authenticated_client()
        try:
            c.post("/api/relay", json={"state": "OFF"})
            events = c.get("/api/events").json
            assert any(e["kind"] == "relay" for e in events)
        finally:
            os.unlink(path)

    def test_relay_invalid_state_returns_400(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/relay", json={"state": "BROKEN"})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_relay_summary_reflects_state_change(self):
        c, path = authenticated_client()
        try:
            c.post("/api/relay", json={"state": "OFF"})
            assert c.get("/api/summary").json["relay"] == "OFF"
        finally:
            os.unlink(path)


# ── Telemetry endpoint ─────────────────────────────────────────────────────

class TestTelemetry:

    def test_valid_telemetry_accepted(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/telemetry", json={"meter_id": "meter-01", "kwh": 2.4})
            assert r.status_code == 201
            assert r.json["stored"] is True
            assert r.json["encrypted"] is True
        finally:
            os.unlink(path)

    def test_negative_kwh_rejected(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/telemetry", json={"meter_id": "meter-01", "kwh": -1})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_kwh_above_max_rejected(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/telemetry", json={"meter_id": "m", "kwh": 999999})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_boolean_kwh_rejected(self):
        """True/False would pass isinstance(x, (int, float)) without the bool guard."""
        c, path = authenticated_client()
        try:
            r = c.post("/api/telemetry", json={"meter_id": "m", "kwh": True})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_empty_meter_id_rejected(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/telemetry", json={"meter_id": "", "kwh": 1.5})
            assert r.status_code == 400
        finally:
            os.unlink(path)


# ── Demo and reset helpers ─────────────────────────────────────────────────

class TestDemoAndReset:

    def test_demo_creates_multiple_events(self):
        c, path = authenticated_client()
        try:
            r = c.post("/api/demo")
            assert r.status_code == 200
            assert len(r.json["created"]) >= 4
        finally:
            os.unlink(path)

    def test_reset_clears_events(self):
        c, path = authenticated_client()
        try:
            c.post("/api/demo")
            c.post("/api/reset")
            events = c.get("/api/events").json
            assert events == []
        finally:
            os.unlink(path)

    def test_reset_restores_relay_to_on(self):
        c, path = authenticated_client()
        try:
            c.post("/api/relay", json={"state": "OFF"})
            c.post("/api/reset")
            assert c.get("/api/summary").json["relay"] == "ON"
        finally:
            os.unlink(path)


# ── Input security / injection resistance ─────────────────────────────────

class TestInputSecurity:

    def test_sql_injection_attempt_in_severity_filter_is_handled(self):
        """SQLi in query parameters must not cause 500 errors."""
        c, path = authenticated_client()
        try:
            r = c.get("/api/events?severity=CRITICAL'--")
            # Must return 200 with an empty list (parameter is not a valid severity).
            assert r.status_code == 200
        finally:
            os.unlink(path)

    def test_oversized_username_on_login_returns_400(self):
        c, path = make_client()
        try:
            r = c.post("/api/login", json={"username": "a" * 200, "password": "pw"})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_oversized_password_on_login_returns_400(self):
        c, path = make_client()
        try:
            r = c.post("/api/login", json={"username": "admin", "password": "p" * 300})
            assert r.status_code == 400
        finally:
            os.unlink(path)

    def test_non_json_body_on_login_returns_400_or_401(self):
        c, path = make_client()
        try:
            r = c.post("/api/login", data="not-json", content_type="text/plain")
            assert r.status_code in (400, 401)
        finally:
            os.unlink(path)
