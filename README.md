# GridShield — Smart Electricity Security System

[![CI](https://github.com/YOUR-USERNAME/smart-electricity-security-system/actions/workflows/ci.yml/badge.svg)](https://github.com/YOUR-USERNAME/smart-electricity-security-system/actions)
[![Python](https://img.shields.io/badge/Python-3.11-blue?logo=python)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.1-lightgrey?logo=flask)](https://flask.palletsprojects.com)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![NIST CSF](https://img.shields.io/badge/NIST%20CSF-2.0-orange)](https://www.nist.gov/cyberframework)

> **Educational defensive prototype.** Relay operations are simulated in software; this project must not be connected to mains electricity or used to control a real power supply.

---

## Tagline

**"Detect. Respond. Protect."** — A complete smart-meter security monitoring system with encrypted telemetry, tamper detection, role-based access control, and a live security dashboard.

## Elevator Pitch (30 seconds)

GridShield is a defensive cybersecurity prototype that simulates the security layer of a smart electricity meter deployment. It demonstrates AES-256-GCM encrypted telemetry storage, PBKDF2 password hashing, real-time tamper and anomaly detection, an auditable simulated relay, and a live security dashboard — all running locally without any external paid services or real infrastructure.

---

## Problem Statement

Smart electricity meters are deployed at scale across residential and industrial sites, creating a large IoT attack surface. Threat actors can tamper with meter hardware, intercept unencrypted telemetry, exploit default credentials on gateways, or inject false readings. GridShield demonstrates the security controls that defend against these threats in an educational, out-of-the-box lab environment.

## Target Users

- **Students & researchers** learning applied cybersecurity / IoT security
- **Security engineers** evaluating detection rules and audit trail patterns
- **SOC analysts** looking for a demo-ready detection dashboard
- **Developers** prototyping secure IoT ingestion pipelines

## Scope (v2.0 MVP)

**Included:** Authentication, RBAC, AES-GCM encryption, event ingestion, tamper/anomaly detection, relay audit trail, analytics charts, responsive dashboard, Docker deployment, automated tests, CI pipeline.

**Out of scope (future):** TLS/HTTPS, CSRF tokens, rate limiting, MFA, ML-based anomaly detection, real device attestation, production SIEM integration, key rotation/KMS.

---

## Architecture

```mermaid
flowchart LR
    A[Meter simulator\ndemo_simulator.py] --> B[Flask REST API\napp.py]
    B --> C[Auth + Input Validation]
    C --> D[Event Classifier\ndetector.py]
    D --> E[(SQLite\nevents / users / state)]
    D --> F[AES-GCM Encryption\nsecurity.py]
    F --> E
    E --> G[Dashboard / API]
    G --> H[Live Web UI\nweb/]
```

```mermaid
sequenceDiagram
    participant M as Meter Simulator
    participant A as Flask API
    participant D as Detector
    participant DB as SQLite
    participant U as Dashboard

    M->>A: POST /api/events {kind: tamper, message: ...}
    A->>A: Authenticate session cookie
    A->>A: Validate payload (kind, length, type)
    A->>D: classify_event(kind, message)
    D-->>A: (severity="CRITICAL", risk_score=95)
    A->>DB: INSERT INTO events (...)
    U->>A: GET /api/summary (3s poll)
    A-->>U: {total: 1, critical: 1, ...}
    U->>U: Render severity badge + KPI counters
```

---

## Tech Stack

| Component | Technology | Rationale |
|---|---|---|
| Backend | Python 3.11 + Flask 3.1 | Zero-config, runs locally without Docker |
| Cryptography | `cryptography` 44.0 (AES-GCM, PBKDF2) | Hazmat primitives — no custom crypto |
| Storage | SQLite + WAL mode | No external database needed for demo |
| Config | `python-dotenv` | Twelve-factor app: env vars for secrets |
| Frontend | Vanilla JS + CSS (no framework) | No build step — open in any browser |
| Charts | Inline SVG (no chart library) | Zero extra dependencies |
| Testing | pytest 8.3 | Standard Python test runner |
| CI | GitHub Actions | Free for public repos |
| Containers | Docker + Compose | One-command deployment |

---

## Repository Structure

```
smart-electricity-security-system/
├── app.py                      # Flask app factory + all API routes
├── requirements.txt            # Python dependencies (4 packages)
├── Dockerfile                  # Non-root slim Python image
├── docker-compose.yml          # Single-service compose config
├── .env.example                # Environment variable template
├── LICENSE                     # MIT License
├── README.md                   # This file
├── SECURITY.md                 # Responsible disclosure policy
├── CONTRIBUTING.md             # How to contribute
├── CHANGELOG.md                # Version history
├── src/
│   ├── __init__.py
│   ├── config.py               # Config loader (env vars)
│   ├── database.py             # SQLite schema + helpers
│   ├── security.py             # PBKDF2 hashing + AES-GCM encryption
│   └── detector.py             # Rule-based event classifier
├── web/
│   ├── index.html              # Single-page dashboard app
│   ├── styles.css              # Dark security console theme
│   └── app.js                  # Vanilla JS: views, charts, API client
├── tests/
│   ├── test_detector.py        # Unit tests for classifier
│   ├── test_security.py        # Unit tests for crypto helpers
│   └── test_api.py             # Integration tests for all endpoints
├── data/
│   └── sample_events.json      # Synthetic event dataset (normal/suspicious/attack)
├── scripts/
│   ├── init_demo.py            # Initialize DB + seed accounts
│   └── demo_simulator.py       # Live 4-phase attack replay script
├── docs/
│   ├── ARCHITECTURE.md         # Architecture + sequence diagrams
│   ├── THREAT_MODEL.md         # STRIDE threat model
│   ├── SETUP.md                # Setup guide (Linux/macOS/Windows/Docker)
│   ├── DEMO_RUNBOOK.md         # 7-minute live demo script
│   └── UI_UX.md                # UI/UX design rationale
└── .github/
    └── workflows/
        └── ci.yml              # GitHub Actions CI pipeline
```

---

## Quickstart (Local)

**Prerequisites:** Python 3.10+

```bash
# 1. Clone
git clone https://github.com/YOUR-USERNAME/smart-electricity-security-system.git
cd smart-electricity-security-system

# 2. Create virtual environment
python -m venv .venv
# Windows: .venv\Scripts\activate
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Initialize database
python scripts/init_demo.py

# 5. Start server
python app.py
```

Open **http://127.0.0.1:5000**

Demo credentials: `admin / ChangeMe123!` or `operator / Operator99!`

In a second terminal, run the live attack simulator:

```bash
python scripts/demo_simulator.py
```

---

## Quickstart (Docker)

```bash
docker compose up --build
```

Open **http://127.0.0.1:5000**

---

## API Usage Examples

**Login:**
```bash
curl -c cookies.txt -X POST http://127.0.0.1:5000/api/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"ChangeMe123!"}'
```

**Get summary:**
```bash
curl -b cookies.txt http://127.0.0.1:5000/api/summary
```

**Inject a tamper event:**
```bash
curl -b cookies.txt -X POST http://127.0.0.1:5000/api/events \
  -H "Content-Type: application/json" \
  -d '{"kind":"tamper","message":"Enclosure opened outside maintenance window","source":"meter-01"}'
```

**Store encrypted telemetry:**
```bash
curl -b cookies.txt -X POST http://127.0.0.1:5000/api/telemetry \
  -H "Content-Type: application/json" \
  -d '{"meter_id":"meter-01","kwh":2.4}'
```

**Switch relay:**
```bash
curl -b cookies.txt -X POST http://127.0.0.1:5000/api/relay \
  -H "Content-Type: application/json" \
  -d '{"state":"OFF"}'
```

---

## Web UI Features

| View | Features |
|---|---|
| **Overview** | 6 KPI cards, severity breakdown chart, top critical alerts list, demo/reset controls |
| **Security Events** | Full event table with severity badge, kind, monospace message, source, risk score bar, timestamp; click any row for detail drawer with remediation guidance |
| **Analytics** | 24-hour event timeline bar chart, top sources bar chart, severity donut chart |
| **Meter Controls** | Relay ON/OFF with live indicator, AES-GCM telemetry submission form, relay audit trail |

---

## Screenshots

> Save screenshots to `docs/screenshots/` for the GitHub README:
>
> 1. `overview-dashboard.png` — Overview with KPI cards populated
> 2. `events-table-critical.png` — Events table filtered to CRITICAL
> 3. `event-detail-drawer.png` — Event drawer with remediation box open
> 4. `analytics-charts.png` — Analytics view with all three charts
> 5. `relay-controls.png` — Controls view, relay switched OFF

---

## Running Tests

```bash
pytest -q
```

Expected output:
```
........................................  40 passed in ~3s
```

---

## Roadmap

**v2.1:**
- CSRF protection (Flask-WTF or custom double-submit cookie)
- Login rate limiting per IP (sliding window counter)
- Password change endpoint for operator accounts

**v3.0:**
- TLS/HTTPS configuration guide (self-signed cert for lab)
- ML-based anomaly scoring alongside rule engine
- Syslog/SIEM forwarding connector
- Device attestation with signed messages

---

## Ethical Use & Legal Disclaimer

This project is provided **for educational and authorized defensive lab use only**.

- Use only on systems you own or have explicit written permission to test.
- Do not connect the simulated relay to mains power or any real electrical equipment.
- Do not use this software to access, disrupt, or test third-party systems.
- The synthetic attack scenarios demonstrate defensive concepts only.

---

## License

MIT © 2024. See [LICENSE](LICENSE) for details.
