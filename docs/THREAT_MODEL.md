# Threat Model

## Assets

| Asset | Sensitivity |
|---|---|
| Meter readings (kWh values) | Medium — pricing + usage patterns |
| User credentials | High — authentication gateway |
| Relay state | High — operational continuity |
| Tamper records | High — physical security evidence |
| Encryption key (APP_ENCRYPTION_KEY) | Critical — protects all telemetry |
| Audit event log | Medium — forensic chain of custody |

## Trust Boundaries and Entry Points

| Boundary | Entry Points |
|---|---|
| Browser ↔ Flask API | /api/login, /api/events, /api/relay, /api/telemetry |
| Flask API ↔ SQLite | All database reads/writes |
| Meter simulator ↔ Event ingestion | /api/events (authenticated POST) |
| Environment ↔ Crypto config | APP_ENCRYPTION_KEY, FLASK_SECRET_KEY |

## STRIDE Analysis

| Threat | Example | Mitigation in prototype |
|---|---|---|
| **Spoofing** | Stolen operator password | PBKDF2 (310k iterations), constant-time compare, session auth |
| **Tampering** | Modified meter telemetry packet | AES-256-GCM authenticated encryption; integrity event rule |
| **Repudiation** | Deny relay state change | Relay event written to audit log with acting username |
| **Information Disclosure** | SQLite file copied from disk | Telemetry stored as ciphertext only; secrets in env vars |
| **Denial of Service** | Event flood | Input length bounds; local-only demo deployment |
| **Elevation of Privilege** | Viewer toggling relay | Role check on relay endpoint (admin/operator only) |

## MITRE ATT&CK Conceptual Mapping

| Technique | ID | GridShield defence |
|---|---|---|
| Valid Accounts | T1078 | PBKDF2 hashing, session auth, brute-force event detection |
| Data Manipulation | T1565 | AES-GCM authenticated encryption, integrity event rules |
| Exploit Public-Facing Application | T1190 | Input validation, parameterised SQL |

*These are design-level conceptual mappings, not claims of ATT&CK detection coverage.*

## OWASP Top 10 Mapping

| Risk | Mitigation |
|---|---|
| A01 Broken Access Control | RBAC roles, `require_login()` / `require_role()` guards |
| A02 Cryptographic Failures | AES-256-GCM for data at rest; PBKDF2 for passwords |
| A03 Injection | Parameterised queries, input validation, HTML escaping |
| A05 Security Misconfiguration | Secrets via env vars; demo-only flag for defaults |
| A07 Identification & Authentication | Strong hashing, session fixation prevention |

## False Positive / Negative Analysis

**False Positives (FP):**
- Legitimate firmware updates may generate `integrity` HIGH alerts if the OTA process produces transient checksum mismatches.
- Scheduled maintenance that opens meter enclosures without updating the service-mode flag will generate CRITICAL tamper alerts.

**False Negatives (FN):**
- Novel attack patterns with no keyword match will fall to the MEDIUM catch-all — below the threshold that might trigger incident response.
- Slow-and-low credential attacks spaced more than 60 seconds apart may not accumulate enough signal.
- Insider threats with valid credentials are not detectable by this rule engine.

**Reduction strategies:**
- Tune keyword lists based on labelled events from the lab environment.
- Add temporal correlation (N events in T seconds from same source = escalate).
- Enrich events with contextual metadata (time-of-day, maintenance schedules).

## Assumptions and Limitations

All meter inputs are synthetic. Physical sensors are not cryptographically attested.  
Rule-based detection cannot replace a production SIEM, ML anomaly model, or certified utility control plane.  
Production deployment requires: TLS, rate limiting, CSRF protection, MFA, KMS key management, hardened deployment, signed firmware updates, and independent safety engineering by qualified personnel.
