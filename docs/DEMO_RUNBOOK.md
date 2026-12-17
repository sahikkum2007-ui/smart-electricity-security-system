# GridShield — 8-Minute Live Demo Runbook

---

## Pre-Demo Checklist (10 minutes before)

- [ ] `python scripts/init_demo.py` — fresh DB, default credentials ready
- [ ] `python app.py` — server running, no error in terminal
- [ ] `POST /api/reset` or click **Reset Demo** in UI — events table cleared, relay ON
- [ ] Browser at http://127.0.0.1:5000 — login screen visible
- [ ] Second terminal open, `cd` to project root, demo_simulator.py ready to run
- [ ] Browser zoom set to 100%–110% (legible without scrolling on 13–15" screen)
- [ ] Close unrelated browser tabs and notifications
- [ ] Save `data/sample_events.json` and test output screenshot as offline backup

---

## Demo Script

### Act 1: Introduction (0:00–1:00)

**Show:** Login screen  
**Say:** "Smart electricity meters are everywhere — they communicate usage data back to utilities over networks. GridShield is a defensive prototype that shows what a security layer for such a system looks like. Everything here is simulated software. No real hardware, no mains power."  
**Do:** Briefly show the login page, point out the demo credentials shown.

---

### Act 2: Authentication (1:00–2:00)

**Show:** Login screen → Overview dashboard  
**Do:** Log in as `admin / ChangeMe123!`  
**Say:** "Credentials are hashed with PBKDF2-HMAC-SHA256 at 310,000 iterations — NIST-recommended for 2024. The session uses a server-side cookie. Notice the top bar shows the logged-in user and role."  
**Highlight:** KPI cards show zeroes — clean state.

---

### Act 3: Run Demo Events (2:00–3:30)

**Show:** Overview → KPI cards updating  
**Do:** Click **▶ Run Demo Events**  
**Say:** "I'm now injecting 8 synthetic events that represent a realistic attack progression. Watch the KPI cards update live."  
**Highlight:** Critical Alerts counter goes to 2, Tamper Events to 2. Severity breakdown chart populates.

**Do:** Click **Security Events** in sidebar  
**Say:** "Here's the full event stream. Notice the severity badges — red for CRITICAL, amber for HIGH. The detector uses ordered rules: tamper events are always CRITICAL regardless of message content."

---

### Act 4: Event Detail & Remediation (3:30–5:00)

**Show:** Events table → drawer  
**Do:** Click a CRITICAL tamper event row  
**Say:** "Every event has a detail view. Notice the risk score of 95/100. And this — recommended actions tailored to the event kind. For a physical tamper event, that means dispatch a field technician, isolate the meter, and preserve evidence."  
**Highlight:** Remediation box in drawer.

**Do:** Click an integrity HIGH event  
**Say:** "For a firmware checksum failure, the guidance is to verify against the vendor-signed manifest and potentially re-flash from a trusted image."

**Do:** Close drawer. Use severity filter, select CRITICAL  
**Say:** "The filter passes the kind and severity to the backend — it's a server-side filter, not just a client-side hide."

---

### Act 5: Live Simulator (5:00–6:00)

**Show:** Terminal side by side with dashboard  
**Do:** Run `python scripts/demo_simulator.py` in terminal while browser is visible  
**Say:** "This is the attack replay script. It injects events in four phases: baseline telemetry, credential probing, integrity failures, then physical tamper. The dashboard auto-refreshes every 3 seconds so you can watch the detection pipeline respond in real time."  
**Highlight:** Terminal shows each severity level as events land; dashboard KPIs count up.

---

### Act 6: Relay & Encrypted Telemetry (6:00–7:30)

**Show:** Meter Controls view  
**Do:** Click **Switch OFF**  
**Say:** "The relay is software-only — it updates a database row and writes an audit event with the acting user. This is RBAC in action: viewer accounts cannot reach this endpoint."

**Do:** Show Relay Audit Trail — relay event appears with username  
**Do:** Enter `meter-01` and `2.4` in the telemetry form, submit  
**Say:** "This kWh value is encrypted with AES-256-GCM before it hits the database. The nonce is randomly generated per encryption so the same plaintext always produces a different ciphertext — that's authenticated encryption. The event log only gets 'Encrypted meter reading stored' — plaintext never touches it."

---

### Act 7: Analytics (7:30–8:00)

**Show:** Analytics view  
**Say:** "Three visualisations: 24-hour event timeline, top sources showing which meters are most active, and a severity donut. All built with inline SVG — no chart library dependency."

**Do:** Final: show `pytest -q` output — 40 tests pass  
**Say:** "40 automated tests cover the classifier rules, the crypto round-trip, API auth, input validation and injection resistance. GitHub Actions runs them on every push."

---

## Backup Plan (if something fails)

| Problem | Action |
|---|---|
| Server crashes | Show `data/sample_events.json` and walk through the event fields; show architecture diagram from `docs/ARCHITECTURE.md` |
| Login fails | Delete `instance/smartgrid.db`, re-run `python scripts/init_demo.py` (< 5 seconds) |
| Browser issue | Switch to `curl` demo from `docs/SETUP.md` API examples |
| Docker only scenario | `docker compose up --build` from a pre-built image if network is available |

**Always have:** a screenshot of the populated dashboard saved locally as backup.

---

## Evaluator / Interviewer Q&A

**Q: Why AES-GCM instead of AES-CBC?**  
A: GCM is authenticated encryption — it provides both confidentiality and integrity with a 16-byte authentication tag. CBC only provides confidentiality; an attacker can flip bits in a CBC ciphertext and the recipient won't detect it without a separate MAC. GCM is NIST SP 800-38D recommended and hardware-accelerated on modern CPUs.

**Q: How does PBKDF2 protect against offline attacks?**  
A: By performing 310,000 SHA-256 iterations per verification, an attacker brute-forcing the database dump must pay that computational cost per guess. With a 16-byte random salt, pre-computed rainbow tables are useless. The tradeoff is ~100ms per login, which is acceptable for interactive use.

**Q: Can an attacker bypass the event classifier?**  
A: Yes — the keyword rules are transparent and an attacker who knows the rule set can craft messages that avoid all keywords. This is a known limitation of rule-based detection. Production systems pair rules with ML anomaly scoring, behavioral baselines, and threat intelligence feeds. The tamper kind is an exception — it's always CRITICAL regardless of message content.

**Q: How would you handle false positives in production?**  
A: Add temporal correlation (e.g., require 3 integrity events within 60s from the same source before paging). Enrich events with maintenance schedule context so a planned enclosure opening doesn't fire CRITICAL. Build a feedback loop where analysts label events as FP and those labels tune the thresholds.

**Q: How does this scale to thousands of meters?**  
A: Replace SQLite with PostgreSQL or TimescaleDB (time-series data), put event ingestion behind a message queue (Kafka or Redis Streams), horizontally scale Flask workers behind a load balancer, and use a proper key management service (AWS KMS or HashiCorp Vault) for the encryption key. The domain logic in `detector.py` and `security.py` is stateless and scales linearly.

**Q: What CSRF protection is missing, and why does it matter?**  
A: A CSRF attack would trick a logged-in operator's browser into making a relay change without their knowledge. The fix is to add a synchronizer token (via Flask-WTF) or a double-submit cookie pattern. It's intentionally deferred from this demo scope but documented as a production requirement.

**Q: What would you add for MFA?**  
A: A TOTP second factor (using `pyotp`): after PBKDF2 verification, require a 6-digit time-based OTP from an authenticator app before establishing the session. For operators controlling relay state, hardware security keys (WebAuthn) would be appropriate.

**Q: How does this align with NIST CSF 2.0?**  
A: Identify — asset inventory in THREAT_MODEL.md. Protect — authentication, encryption, role-based access. Detect — tamper rules, integrity checks, login anomaly detection. Respond — alert severity triage, simulated relay isolation. Recover — reset/replay capability for lab recovery. Each function maps to specific code components.

**Q: Why vanilla JS and no React/Vue?**  
A: Zero build toolchain dependency means the project runs directly in a browser without npm, webpack, or any other tool. For a demo prototype evaluated in a lab, this removes an entire class of setup failures. The state management pattern in `app.js` is intentionally modular so it could be migrated to a framework without architecture changes.

**Q: What would a production deployment need beyond this?**  
A: TLS (reverse proxy with Let's Encrypt), rate limiting on the login endpoint (3 attempts/minute per IP), CSRF tokens on all state-changing endpoints, MFA for relay operators, encrypted SQLite WAL + regular backups, key rotation via KMS, structured JSON logging to a SIEM, container image hardening (distroless), and network segmentation so the Flask process cannot reach the internet directly.

---

## Slide Deck Outline (8–10 Slides)

**Slide 1: Title**
- GridShield — Smart Electricity Security System
- Defensive prototype · Python · Flask · AES-GCM · SQLite
- Your name + date

**Slide 2: Problem & Motivation**
- Smart meters = IoT attack surface at scale
- Threats: telemetry interception, credential attacks, physical tampering, replay
- Impact: energy theft, false billing, grid disruption

**Slide 3: Project Objectives & Scope**
- Demonstrate: encryption at rest, auth, RBAC, detection, audit trail, live dashboard
- Out of scope (v1): TLS, CSRF, rate limiting, ML, real hardware

**Slide 4: Architecture**
- Mermaid flowchart: Simulator → Flask API → Detector → SQLite → Dashboard
- Key design decision: stateless detector, all state in SQLite

**Slide 5: Security Controls**
- Table: PBKDF2 / AES-GCM / RBAC / parameterised SQL / XSS escaping
- STRIDE mapping summary (one line per threat)

**Slide 6: Detection Engine**
- Rule table: tamper → CRITICAL/95, integrity/login_anomaly → HIGH/80-85
- Limitations honestly stated: no temporal correlation, no ML

**Slide 7: Live Dashboard Demo**
- Screenshot: Overview with KPI cards
- Screenshot: Event detail drawer with remediation

**Slide 8: Testing & CI**
- 40 automated tests: unit (detector, crypto), integration (API), edge cases
- GitHub Actions: compile check + pytest + pip-audit on every push

**Slide 9: Framework Alignment**
- NIST CSF 2.0 five functions → mapped to code components
- MITRE ATT&CK conceptual: T1078, T1565, T1190
- OWASP Top 10: A01, A02, A03, A05, A07

**Slide 10: Conclusion & Roadmap**
- Summary: 350 lines Python, 4 dependencies, full security layer
- v2.1: CSRF, rate limiting, password change
- v3.0: TLS guide, ML anomaly, SIEM connector, device attestation

---

## GitHub Publishing Checklist

```bash
git init
git add .
git commit -m "feat: GridShield v2.0 — smart meter security system with encrypted telemetry, detection engine, and live dashboard"
git branch -M main
git remote add origin https://github.com/YOUR-USERNAME/smart-electricity-security-system.git
git push -u origin main
```

**GitHub repo settings:**
- Description: `Defensive smart-meter security prototype with AES-GCM encryption, tamper detection, RBAC, and live security dashboard`
- Topics: `cybersecurity`, `smart-grid`, `iot-security`, `flask`, `aes-gcm`, `encryption`, `tamper-detection`, `security-dashboard`, `nist-csf`

**Resume bullets (3 options):**
1. Built a defensive smart-meter security system with AES-256-GCM encrypted telemetry storage, PBKDF2 password hashing, and role-based access control using Python and Flask.
2. Implemented a real-time tamper and anomaly detection pipeline with rule-based severity classification, an auditable simulated relay, and a live security dashboard with 4 views and SVG analytics charts.
3. Delivered a full DevSecOps stack: 40-test automated suite (pytest), GitHub Actions CI with dependency scanning, Docker deployment with healthchecks, and complete threat model documentation mapped to NIST CSF 2.0 and MITRE ATT&CK.

**LinkedIn post draft:**
> Just published GridShield — a full-stack smart electricity security system built from scratch. It demonstrates AES-256-GCM encrypted telemetry, PBKDF2 auth, tamper/anomaly detection, RBAC, and a live security dashboard — all running locally without any paid APIs. Built with Python, Flask, and vanilla JS. 40 automated tests, GitHub Actions CI, and Docker deployment included. Full threat model mapped to NIST CSF 2.0 and MITRE ATT&CK. Check it out 👇 [link]
> #cybersecurity #iotsecurity #smartgrid #python #devsecops
