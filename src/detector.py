"""
detector.py — Rule-based security event classifier.

Classifies incoming events into severity bands and assigns a 0–100 risk score.

Design rationale:
- Rules are ordered from most to least severe so the first match wins, preventing
  a low-severity telemetry rule from obscuring a concurrent tamper signal.
- Keyword matching uses lowercased message text to tolerate case variation from
  different meter firmware versions.
- The scoring is intentionally transparent (not ML-based) so analysts can audit
  exactly why an event was flagged — important for operator trust in a demo.

Limitations (acknowledged in THREAT_MODEL.md):
- Keyword rules cannot detect novel, obfuscated, or zero-day attack patterns.
- No temporal correlation: a single classifier call has no memory of prior events.
- False-positive risk on integrity events if firmware generates legitimate
  checksum warnings during updates.
"""

from __future__ import annotations

# ── Classification rules ───────────────────────────────────────────────────────
# Each entry is (kind_match, keyword_list, severity, risk_score).
# kind_match=None means "match any kind" for keyword-driven rules.
_RULES: list[tuple[str | None, list[str], str, int]] = [
    # Physical access to the meter enclosure is always critical.
    ("tamper",        [],                                           "CRITICAL", 95),
    # Firmware / data integrity failures — authenticated encryption makes these
    # detectable even before physical inspection.
    ("integrity",     ["checksum mismatch", "modified", "unexpected signature",
                       "hash failure", "replay detected"],           "HIGH",    85),
    # Credential and access control anomalies.
    ("login_anomaly", ["repeated failed", "brute force", "unknown login",
                       "credential stuffing", "account locked"],    "HIGH",    80),
    # Keyword-driven HIGH regardless of kind (e.g., plain telemetry message
    # that embeds an attack indicator).
    (None,            ["attack", "intrusion", "exploit", "malware",
                       "ransomware", "unauthorised", "unauthorized"], "HIGH",   82),
    # Relay state changes are operationally significant but not by themselves an
    # attack; they produce a medium-severity audit event.
    ("relay",         [],                                           "MEDIUM",  35),
    # Normal telemetry is low risk.
    ("telemetry",     [],                                           "LOW",      5),
    # Catch-all for any event kind not explicitly listed above.
    (None,            [],                                           "MEDIUM",  40),
]


def classify_event(kind: str, message: str) -> tuple[str, int]:
    """Return (severity, risk_score) for an event described by *kind* and *message*.

    Args:
        kind:    Event category string (e.g. 'tamper', 'telemetry').
        message: Human-readable event description from the sensor or gateway.

    Returns:
        A tuple of (severity_label, risk_score) where severity_label is one of
        LOW | MEDIUM | HIGH | CRITICAL and risk_score is 0–100.
    """
    text = message.lower()
    for rule_kind, keywords, severity, score in _RULES:
        # Rule applies when kind matches (or rule_kind is None = wildcard).
        if rule_kind is not None and rule_kind != kind:
            continue
        # Keyword-free rules always match their kind; keyword rules need a hit.
        if keywords and not any(kw in text for kw in keywords):
            continue
        return severity, score
    # Defensive fallback — should never be reached given the catch-all rule above.
    return "MEDIUM", 40


def severity_color(severity: str) -> str:
    """Return the CSS class name for a severity badge (used by template helpers)."""
    return {
        "CRITICAL": "sev-critical",
        "HIGH":     "sev-high",
        "MEDIUM":   "sev-medium",
        "LOW":      "sev-low",
    }.get(severity, "sev-medium")
