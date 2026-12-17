# Security Policy

## Supported Versions

| Version | Status         |
|---------|----------------|
| v2.0.x  | ✅ Supported    |
| v1.0.x  | ⚠️ Demo only    |

## Reporting a Vulnerability

If you discover a security issue in this project:

1. **Do not** open a public GitHub issue.
2. Email **security@your-domain.example** with subject: `[GridShield] Security Report`.
3. Include: description, reproduction steps, potential impact, and your contact.
4. You will receive an acknowledgement within 48 hours and a resolution timeline within 7 days.

## Security Controls Implemented in This Project

| Control | Implementation |
|---|---|
| Password hashing | PBKDF2-HMAC-SHA256, 310 000 iterations, 16-byte random salt |
| Timing attacks | `hmac.compare_digest` for password verification |
| Telemetry encryption | AES-256-GCM with random 12-byte nonce per encryption |
| Input validation | Type checking + length bounds on all API inputs |
| SQL injection | Parameterised queries only — no string interpolation in SQL |
| XSS | All server-supplied strings escaped via `escHtml()` before DOM insertion |
| Session security | `session.clear()` on login (session fixation prevention) |
| Authorisation | Role check on relay endpoint (admin/operator only) |
| Secrets | All sensitive values via environment variables; no hardcoded secrets |
| Structured logging | All auth events and state changes logged with structured fields |

## Known Limitations (Demo Scope)

- **No TLS:** Runs on plain HTTP. In production, place behind HTTPS reverse proxy.
- **No CSRF protection:** State-changing POST endpoints are not CSRF-protected.
- **No rate limiting:** Login endpoint has no brute-force throttle.
- **No MFA:** Single-factor authentication only.
- **Demo credentials:** Default `admin / ChangeMe123!` must be changed before any real use.
- **Demo encryption key:** The fallback AES key is not secret. Set `APP_ENCRYPTION_KEY` via env.
- **SQLite:** Not suitable for multi-instance or high-concurrency production deployment.

## Ethical Use

This project is for authorized, educational, and defensive use only. See README for the full disclaimer.
