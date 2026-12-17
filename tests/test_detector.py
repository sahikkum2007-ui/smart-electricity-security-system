"""
test_detector.py — Unit tests for the event classification engine.

Tests cover:
- Correct severity assignment for each known event kind.
- Keyword-driven HIGH classification for critical terms in any kind.
- Risk score ranges for each severity band.
- Edge cases: empty message, very long message, mixed case keywords.
"""

import pytest
from src.detector import classify_event


# ── Severity by kind ───────────────────────────────────────────────────────

class TestSeverityByKind:

    def test_tamper_is_critical(self):
        severity, _ = classify_event("tamper", "case opened")
        assert severity == "CRITICAL"

    def test_tamper_is_always_critical_regardless_of_message(self):
        # Even a benign-sounding message on a tamper kind must be CRITICAL.
        severity, _ = classify_event("tamper", "routine inspection complete")
        assert severity == "CRITICAL"

    def test_integrity_with_checksum_is_high(self):
        severity, _ = classify_event("integrity", "checksum mismatch detected")
        assert severity == "HIGH"

    def test_integrity_with_modified_is_high(self):
        severity, _ = classify_event("integrity", "modified packet received")
        assert severity == "HIGH"

    def test_integrity_with_hash_failure_is_high(self):
        severity, _ = classify_event("integrity", "hash failure on firmware")
        assert severity == "HIGH"

    def test_integrity_with_replay_is_high(self):
        severity, _ = classify_event("integrity", "replay detected in stream")
        assert severity == "HIGH"

    def test_login_anomaly_with_repeated_failed_is_high(self):
        severity, _ = classify_event("login_anomaly", "Repeated failed login attempts")
        assert severity == "HIGH"

    def test_login_anomaly_with_brute_force_is_high(self):
        severity, _ = classify_event("login_anomaly", "Brute force detected on gateway account")
        assert severity == "HIGH"

    def test_login_anomaly_with_unknown_login_is_high(self):
        severity, _ = classify_event("login_anomaly", "Unknown login source observed")
        assert severity == "HIGH"

    def test_login_anomaly_with_credential_stuffing_is_high(self):
        severity, _ = classify_event("login_anomaly", "Credential stuffing pattern")
        assert severity == "HIGH"

    def test_telemetry_is_low(self):
        severity, _ = classify_event("telemetry", "Normal reading 2.4 kWh")
        assert severity == "LOW"

    def test_relay_is_medium(self):
        severity, _ = classify_event("relay", "Relay switched ON")
        assert severity == "MEDIUM"


# ── Keyword-driven classification ──────────────────────────────────────────

class TestKeywordDrivenClassification:

    def test_attack_keyword_in_any_kind_is_high(self):
        severity, _ = classify_event("telemetry", "possible attack on meter bus")
        assert severity == "HIGH"

    def test_exploit_keyword_is_high(self):
        severity, _ = classify_event("telemetry", "exploit attempt on firmware interface")
        assert severity == "HIGH"

    def test_malware_keyword_is_high(self):
        severity, _ = classify_event("telemetry", "malware signature detected in packet")
        assert severity == "HIGH"

    def test_unauthorised_keyword_is_high(self):
        severity, _ = classify_event("telemetry", "unauthorised access attempt logged")
        assert severity == "HIGH"

    def test_unauthorized_us_spelling_is_high(self):
        severity, _ = classify_event("telemetry", "unauthorized command received")
        assert severity == "HIGH"


# ── Risk score ranges ──────────────────────────────────────────────────────

class TestRiskScoreRanges:

    def test_critical_risk_score_is_high(self):
        _, score = classify_event("tamper", "enclosure opened")
        assert score >= 90, f"CRITICAL score should be >= 90, got {score}"

    def test_high_integrity_risk_score(self):
        _, score = classify_event("integrity", "checksum mismatch")
        assert 70 <= score <= 100, f"HIGH integrity score out of range: {score}"

    def test_high_login_anomaly_risk_score(self):
        _, score = classify_event("login_anomaly", "repeated failed")
        assert 70 <= score <= 100, f"HIGH login_anomaly score out of range: {score}"

    def test_low_telemetry_risk_score(self):
        _, score = classify_event("telemetry", "normal reading")
        assert 0 <= score <= 20, f"LOW telemetry score should be <= 20, got {score}"

    def test_relay_medium_risk_score(self):
        _, score = classify_event("relay", "relay switched")
        assert 20 <= score <= 50, f"MEDIUM relay score out of range: {score}"

    def test_risk_score_always_in_valid_range(self):
        """All classifications must return a score in [0, 100]."""
        test_inputs = [
            ("tamper",       "opened"),
            ("integrity",    "mismatch"),
            ("login_anomaly","failed"),
            ("telemetry",    "reading"),
            ("relay",        "switched"),
            ("unknown_kind", "some message"),
        ]
        for kind, msg in test_inputs:
            _, score = classify_event(kind, msg)
            assert 0 <= score <= 100, f"Score {score} out of range for ({kind}, {msg!r})"


# ── Edge cases ─────────────────────────────────────────────────────────────

class TestEdgeCases:

    def test_empty_message_does_not_raise(self):
        # An empty message should not raise; it falls through to the catch-all.
        try:
            severity, score = classify_event("telemetry", "")
            assert severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
        except Exception as e:
            pytest.fail(f"classify_event raised unexpectedly: {e}")

    def test_very_long_message_does_not_raise(self):
        long_msg = "X" * 10000
        severity, score = classify_event("telemetry", long_msg)
        assert severity in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}

    def test_uppercase_keywords_are_matched(self):
        # The classifier must lowercase the message before matching.
        severity, _ = classify_event("integrity", "CHECKSUM MISMATCH IN PACKET")
        assert severity == "HIGH"

    def test_mixed_case_keywords_are_matched(self):
        severity, _ = classify_event("login_anomaly", "Repeated Failed Login Attempts")
        assert severity == "HIGH"

    def test_unknown_kind_returns_medium(self):
        severity, _ = classify_event("unknown_kind", "some unrecognised event")
        assert severity == "MEDIUM"

    def test_return_type_is_tuple_of_str_and_int(self):
        result = classify_event("tamper", "opened")
        assert isinstance(result, tuple) and len(result) == 2
        assert isinstance(result[0], str)
        assert isinstance(result[1], int)
