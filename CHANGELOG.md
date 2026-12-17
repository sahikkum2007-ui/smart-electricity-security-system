# Changelog

All notable changes to GridShield are documented here.
Format: [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) · Versioning: [SemVer](https://semver.org/).

---

## [2.0.0] — 2024-12

### Added
- **Multi-view dashboard:** Overview, Security Events, Analytics, and Meter Controls views.
- **Analytics view:** 24-hour event timeline bar chart, top sources bar chart, severity donut chart (all SVG, no external libraries).
- **Event detail drawer:** Click any event row to open a slide-in panel showing full event metadata and per-kind remediation guidance.
- **Telemetry submission form:** Submit AES-GCM encrypted meter readings directly from the UI.
- **Relay audit trail:** Dedicated audit section in Meter Controls showing all relay change events.
- **Top bar:** Breadcrumb, logged-in user display, live clock.
- **Mobile responsive layout:** Collapsible sidebar, stacked grid on small screens.
- **New API endpoints:** `GET /api/stats/timeline`, `GET /api/stats/top_sources`, `GET /api/summary` now returns `high_alerts` and `breakdown`.
- **Keyword wildcard rules:** New detector rules match attack/exploit/malware keywords in any event kind.
- **Operator account:** Seeded `operator / Operator99!` demo account alongside admin.
- **Expanded test suite:** 40 tests across detector, security, and API (up from 8).
- **WAL mode:** SQLite WAL enabled for better concurrent read performance.
- **Healthcheck:** Dockerfile and docker-compose both include `/api/me` healthcheck.
- **pip-audit:** CI pipeline includes optional dependency vulnerability scan.
- **`decrypt_value` helper:** AES-GCM decryption exposed for testing and future use.
- **Expanded synthetic data:** 12 events across all scenarios in `sample_events.json`.

### Changed
- Detector rules restructured as an ordered list for auditability and extensibility.
- `app.py` refactored with `require_role()` helper and consistent `if denied: return denied` pattern.
- `database.py`: added WAL mode, `role` CHECK constraint, and three indexes.
- `styles.css`: full redesign — design token system, component library, responsive grid.
- `web/app.js`: rewritten with module-like state object, view navigation, SVG chart renderers.
- `demo_simulator.py`: 4-phase attack scenario with per-event delay and `--delay` multiplier arg.
- `init_demo.py`: seeds both admin and operator accounts; improved output messaging.

### Fixed
- Relay message now includes the acting username in the audit event.
- Reset endpoint also clears the `telemetry` table.

---

## [1.0.0] — 2024-11

### Added
- Initial release: Flask API, SQLite, AES-GCM telemetry, PBKDF2 auth, tamper detection, dark dashboard, Docker, CI.
