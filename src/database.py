"""
database.py — SQLite schema definition and connection helpers.

All queries in the application use parameterised statements (db.execute("?"))
to prevent SQL injection. The schema is intentionally minimal for the v1 scope.
"""

import sqlite3
from pathlib import Path

# ── Schema ─────────────────────────────────────────────────────────────────────
# Tables are created idempotently (IF NOT EXISTS) so init_db is safe to call
# on an already-initialised database without data loss.
SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    username      TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK(role IN ('admin', 'operator', 'viewer'))
);

CREATE TABLE IF NOT EXISTS events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    kind       TEXT    NOT NULL,
    severity   TEXT    NOT NULL CHECK(severity IN ('LOW','MEDIUM','HIGH','CRITICAL')),
    message    TEXT    NOT NULL,
    source     TEXT    NOT NULL,
    risk_score INTEGER NOT NULL CHECK(risk_score BETWEEN 0 AND 100),
    created_at TEXT    NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS telemetry (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    ciphertext TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_severity   ON events(severity);
CREATE INDEX IF NOT EXISTS idx_events_kind       ON events(kind);
CREATE INDEX IF NOT EXISTS idx_events_created_at ON events(created_at DESC);
"""


def get_db(path: str) -> sqlite3.Connection:
    """Open (or create) the SQLite database at *path* and return a connection.

    Row factory is set to sqlite3.Row so columns are accessible by name.
    Foreign key enforcement is enabled for each new connection.
    """
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    # Write-ahead log gives better read concurrency for the dashboard poll loop.
    db.execute("PRAGMA journal_mode = WAL")
    return db


def init_db(path: str) -> None:
    """Initialise the database schema and seed the default admin account.

    Safe to call on first run and on subsequent restarts — idempotent.
    """
    db = get_db(path)
    db.executescript(SCHEMA)

    # Seed admin account only if the users table is completely empty.
    if not db.execute("SELECT 1 FROM users WHERE username = 'admin'").fetchone():
        from src.security import hash_password  # Imported here to avoid circular deps

        db.execute(
            "INSERT INTO users(username, password_hash, role) VALUES (?, ?, ?)",
            ("admin", hash_password("ChangeMe123!"), "admin"),
        )

    # Seed an operator account for role-based demo scenarios.
    if not db.execute("SELECT 1 FROM users WHERE username = 'operator'").fetchone():
        from src.security import hash_password

        db.execute(
            "INSERT INTO users(username, password_hash, role) VALUES (?, ?, ?)",
            ("operator", hash_password("Operator99!"), "operator"),
        )

    # Relay state defaults to ON (simulated supply active).
    db.execute("INSERT OR IGNORE INTO state(key, value) VALUES ('relay', 'ON')")
    db.commit()
    db.close()
