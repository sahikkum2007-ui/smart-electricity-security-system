"""
app.py — Flask application factory and all API route handlers.

Security controls per route:
- Authentication: session cookie from /api/login required for all protected routes.
- Authorisation: relay endpoint requires admin or operator role.
- Input validation: all JSON inputs are type-checked and length-bounded before use.
- Parameterised queries: no string interpolation in SQL — prevents SQL injection.
- Structured logging: every security-relevant action is logged with contextual fields.
"""

import logging
from datetime import datetime
from flask import Flask, jsonify, request, session, send_from_directory
from src.config import Config
from src.database import init_db, get_db
from src.security import verify_password, hash_password, encrypt_value
from src.detector import classify_event

# ── Allowed values ─────────────────────────────────────────────────────────────
_VALID_KINDS = {"telemetry", "tamper", "login_anomaly", "integrity", "relay"}
_VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


def create_app(test_config: dict | None = None) -> Flask:
    """Application factory.

    Args:
        test_config: Optional dict of overrides injected by the test suite
                     (e.g. temporary DATABASE_PATH, TESTING flag).

    Returns:
        A configured Flask application instance.
    """
    app = Flask(__name__, static_folder="web", static_url_path="")
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    logging.basicConfig(
        level=getattr(logging, app.config.get("LOG_LEVEL", "INFO"), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    logger = logging.getLogger("gridshield")

    init_db(app.config["DATABASE_PATH"])

    # ── Helpers ────────────────────────────────────────────────────────────────

    def current_user() -> str | None:
        return session.get("username")

    def current_role() -> str | None:
        return session.get("role")

    def require_login():
        """Return a 401 response if no authenticated session exists, else None."""
        if not current_user():
            return jsonify({"error": "Authentication required"}), 401
        return None

    def require_role(*roles: str):
        """Return a 403 response if the session role is not in *roles*, else None."""
        if current_role() not in roles:
            return jsonify({"error": "Insufficient role"}), 403
        return None

    # ── Static / UI ────────────────────────────────────────────────────────────

    @app.get("/")
    def index():
        """Serve the single-page dashboard application."""
        return send_from_directory("web", "index.html")

    # ── Authentication ─────────────────────────────────────────────────────────

    @app.post("/api/login")
    def login():
        """Authenticate a user and establish a server-side session.

        Validates payload types and lengths before database lookup to prevent
        excessively long inputs from reaching the PBKDF2 hash function.
        """
        body = request.get_json(silent=True) or {}
        username = body.get("username")
        password = body.get("password")

        # Type and length guards — reject malformed payloads early.
        if (
            not isinstance(username, str) or not isinstance(password, str)
            or len(username) > 64 or len(password) > 256
        ):
            return jsonify({"error": "Invalid credentials"}), 400

        db = get_db(app.config["DATABASE_PATH"])
        row = db.execute(
            "SELECT username, password_hash, role FROM users WHERE username = ?",
            (username,),
        ).fetchone()
        db.close()

        if not row or not verify_password(password, row["password_hash"]):
            # Log the attempt without echoing the supplied password.
            logger.warning("login_failed username=%s ip=%s", username[:32],
                           request.remote_addr)
            return jsonify({"error": "Invalid username or password"}), 401

        # Regenerate session on successful login to prevent fixation.
        session.clear()
        session["username"] = row["username"]
        session["role"]     = row["role"]
        session["login_at"] = datetime.utcnow().isoformat()
        logger.info("login_success username=%s role=%s", row["username"], row["role"])
        return jsonify({"username": row["username"], "role": row["role"]})

    @app.post("/api/logout")
    def logout():
        """Invalidate the current session."""
        user = current_user()
        session.clear()
        logger.info("logout username=%s", user)
        return jsonify({"ok": True})

    @app.get("/api/me")
    def me():
        """Return the current session identity (unauthenticated is not an error)."""
        if not current_user():
            return jsonify({"authenticated": False}), 200
        return jsonify({
            "authenticated": True,
            "username": current_user(),
            "role":     current_role(),
        })

    # ── Dashboard summary ──────────────────────────────────────────────────────

    @app.get("/api/summary")
    def summary():
        """Return aggregate KPI counters and relay state for the overview cards."""
        denied = require_login()
        if denied:
            return denied
        db = get_db(app.config["DATABASE_PATH"])
        total    = db.execute("SELECT COUNT(*) n FROM events").fetchone()["n"]
        critical = db.execute(
            "SELECT COUNT(*) n FROM events WHERE severity = 'CRITICAL'"
        ).fetchone()["n"]
        high     = db.execute(
            "SELECT COUNT(*) n FROM events WHERE severity = 'HIGH'"
        ).fetchone()["n"]
        tamper   = db.execute(
            "SELECT COUNT(*) n FROM events WHERE kind = 'tamper'"
        ).fetchone()["n"]
        relay    = db.execute(
            "SELECT value FROM state WHERE key = 'relay'"
        ).fetchone()["value"]
        latest   = db.execute(
            "SELECT created_at FROM events ORDER BY id DESC LIMIT 1"
        ).fetchone()
        # Severity breakdown for the pie/bar chart on the dashboard.
        breakdown_rows = db.execute(
            "SELECT severity, COUNT(*) n FROM events GROUP BY severity"
        ).fetchall()
        db.close()

        breakdown = {row["severity"]: row["n"] for row in breakdown_rows}
        return jsonify({
            "total_events":    total,
            "critical_alerts": critical,
            "high_alerts":     high,
            "tamper_events":   tamper,
            "relay":           relay,
            "last_event":      latest["created_at"] if latest else None,
            "breakdown":       breakdown,
        })

    # ── Event stream ───────────────────────────────────────────────────────────

    @app.get("/api/events")
    def events():
        """Return up to MAX_EVENTS_PER_PAGE recent events, with optional filters."""
        denied = require_login()
        if denied:
            return denied

        severity = request.args.get("severity", "").upper()
        kind     = request.args.get("kind", "")
        limit    = min(
            int(request.args.get("limit", app.config.get("MAX_EVENTS_PER_PAGE", 200))),
            app.config.get("MAX_EVENTS_PER_PAGE", 200),
        )

        conditions: list[str] = []
        args: list = []

        if severity in _VALID_SEVERITIES:
            conditions.append("severity = ?")
            args.append(severity)
        if kind in _VALID_KINDS:
            conditions.append("kind = ?")
            args.append(kind)

        where_clause = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        query = (
            f"SELECT id, kind, severity, message, source, risk_score, created_at "
            f"FROM events {where_clause} ORDER BY id DESC LIMIT ?"
        )
        args.append(limit)

        db = get_db(app.config["DATABASE_PATH"])
        rows = [dict(r) for r in db.execute(query, args).fetchall()]
        db.close()
        return jsonify(rows)

    @app.post("/api/events")
    def create_event():
        """Ingest a new security event from a meter simulator or test script."""
        denied = require_login()
        if denied:
            return denied

        body    = request.get_json(silent=True) or {}
        kind    = body.get("kind")
        message = body.get("message")
        source  = body.get("source", "meter-simulator")

        # Reject any payload that doesn't meet structural requirements.
        if kind not in _VALID_KINDS:
            return jsonify({"error": "Invalid event kind"}), 400
        if not isinstance(message, str) or not 1 <= len(message) <= 240:
            return jsonify({"error": "message must be 1–240 characters"}), 400
        if not isinstance(source, str) or len(source) > 64:
            return jsonify({"error": "source must be ≤ 64 characters"}), 400

        severity, score = classify_event(kind, message)

        db = get_db(app.config["DATABASE_PATH"])
        db.execute(
            "INSERT INTO events(kind, severity, message, source, risk_score) VALUES(?,?,?,?,?)",
            (kind, severity, message, source, score),
        )
        db.commit()
        db.close()

        logger.info("event_created kind=%s severity=%s score=%s source=%s",
                    kind, severity, score, source)
        return jsonify({"accepted": True, "severity": severity, "risk_score": score}), 201

    # ── Relay control ──────────────────────────────────────────────────────────

    @app.post("/api/relay")
    def relay():
        """Toggle the simulated relay state.

        Only admin and operator roles are permitted.  Every change is written to
        the events table as a MEDIUM audit trail entry.
        """
        denied = require_login()
        if denied:
            return denied
        denied = require_role("admin", "operator")
        if denied:
            return denied

        body  = request.get_json(silent=True) or {}
        value = body.get("state")
        if value not in ("ON", "OFF"):
            return jsonify({"error": "state must be ON or OFF"}), 400

        db = get_db(app.config["DATABASE_PATH"])
        db.execute("UPDATE state SET value = ? WHERE key = 'relay'", (value,))
        db.execute(
            "INSERT INTO events(kind, severity, message, source, risk_score) VALUES(?,?,?,?,?)",
            ("relay", "MEDIUM",
             f"Simulated relay switched {value} by {current_user()}",
             current_user(), 35),
        )
        db.commit()
        db.close()

        logger.info("relay_changed state=%s user=%s", value, current_user())
        return jsonify({"relay": value, "simulated": True})

    # ── Encrypted telemetry storage ────────────────────────────────────────────

    @app.post("/api/telemetry")
    def telemetry():
        """Accept a meter reading, encrypt it with AES-GCM, and store the ciphertext.

        Plaintext kWh values are never written to the events table; only an
        anonymised 'stored' confirmation is logged.
        """
        denied = require_login()
        if denied:
            return denied

        body    = request.get_json(silent=True) or {}
        meter   = body.get("meter_id")
        reading = body.get("kwh")

        if (
            not isinstance(meter, str) or not 1 <= len(meter) <= 40
            or not isinstance(reading, (int, float)) or isinstance(reading, bool)
            or not 0 <= reading <= 100_000
        ):
            return jsonify({"error": "Invalid telemetry payload"}), 400

        encrypted = encrypt_value(
            {"meter_id": meter, "kwh": reading},
            app.config["APP_ENCRYPTION_KEY"],
        )
        db = get_db(app.config["DATABASE_PATH"])
        db.execute("INSERT INTO telemetry(ciphertext) VALUES(?)", (encrypted,))
        db.execute(
            "INSERT INTO events(kind, severity, message, source, risk_score) VALUES(?,?,?,?,?)",
            ("telemetry", "LOW", "Encrypted meter reading stored", meter, 5),
        )
        db.commit()
        db.close()
        return jsonify({"stored": True, "encrypted": True}), 201

    # ── Demo helpers ───────────────────────────────────────────────────────────

    @app.post("/api/demo")
    def demo():
        """Insert a representative cross-section of synthetic events for the demo."""
        denied = require_login()
        if denied:
            return denied

        samples = [
            ("telemetry",    "Routine meter reading received: 2.4 kWh",              "meter-01"),
            ("telemetry",    "Normal power consumption recorded: 1.9 kWh",           "meter-03"),
            ("integrity",    "Unexpected checksum mismatch in meter packet",          "meter-02"),
            ("tamper",       "Meter enclosure opened while service mode is inactive", "meter-01"),
            ("login_anomaly","Repeated failed authentication attempts observed",      "gateway-01"),
            ("integrity",    "Hash failure detected on firmware update package",      "meter-04"),
            ("login_anomaly","Credential stuffing pattern detected from gateway",     "gateway-02"),
            ("tamper",       "Enclosure seal broken on meter outside business hours", "meter-05"),
        ]

        db = get_db(app.config["DATABASE_PATH"])
        results = []
        for kind, message, source in samples:
            severity, score = classify_event(kind, message)
            db.execute(
                "INSERT INTO events(kind, severity, message, source, risk_score) VALUES(?,?,?,?,?)",
                (kind, severity, message, source, score),
            )
            results.append({"kind": kind, "severity": severity, "risk_score": score})
        db.commit()
        db.close()
        return jsonify({"created": results})

    @app.post("/api/reset")
    def reset():
        """Clear all events and reset relay state to ON (demo/lab cleanup)."""
        denied = require_login()
        if denied:
            return denied

        db = get_db(app.config["DATABASE_PATH"])
        db.execute("DELETE FROM events")
        db.execute("DELETE FROM telemetry")
        db.execute("UPDATE state SET value = 'ON' WHERE key = 'relay'")
        db.commit()
        db.close()
        logger.info("demo_reset user=%s", current_user())
        return jsonify({"reset": True})

    # ── Stats / analytics ──────────────────────────────────────────────────────

    @app.get("/api/stats/timeline")
    def timeline():
        """Return event counts grouped by hour for the past 24 hours (trend chart)."""
        denied = require_login()
        if denied:
            return denied

        db = get_db(app.config["DATABASE_PATH"])
        rows = db.execute(
            """SELECT strftime('%Y-%m-%dT%H:00', created_at) hour, COUNT(*) n
               FROM events
               WHERE created_at >= datetime('now', '-24 hours')
               GROUP BY hour ORDER BY hour"""
        ).fetchall()
        db.close()
        return jsonify([dict(r) for r in rows])

    @app.get("/api/stats/top_sources")
    def top_sources():
        """Return the top 10 event sources by event count."""
        denied = require_login()
        if denied:
            return denied

        db = get_db(app.config["DATABASE_PATH"])
        rows = db.execute(
            "SELECT source, COUNT(*) n FROM events GROUP BY source ORDER BY n DESC LIMIT 10"
        ).fetchall()
        db.close()
        return jsonify([dict(r) for r in rows])

    return app


app = create_app()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
