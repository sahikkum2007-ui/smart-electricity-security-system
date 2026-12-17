# Setup and Verification Guide

## Prerequisites

- Python 3.10 or higher
- pip (comes with Python)
- Optional: Docker Desktop (for Docker deployment)

---

## Linux / macOS

```bash
# 1. Clone
git clone https://github.com/YOUR-USERNAME/smart-electricity-security-system.git
cd smart-electricity-security-system

# 2. Create and activate virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Initialize database (creates instance/smartgrid.db)
python scripts/init_demo.py

# 5. Start server
python app.py
```

Open: http://127.0.0.1:5000

Demo credentials:
- `admin / ChangeMe123!` (full access)
- `operator / Operator99!` (relay + telemetry access)

---

## Windows (PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python scripts/init_demo.py
python app.py
```

Open: http://127.0.0.1:5000

---

## Docker

```bash
docker compose up --build
```

Open: http://127.0.0.1:5000

The database is persisted in a named Docker volume (`gridshield-data`). To reset: `docker compose down -v && docker compose up --build`.

---

## Running the Demo Simulator

In a second terminal (with the server already running):

```bash
python scripts/demo_simulator.py
```

Expected output:
```
GridShield Demo Simulator
Target: http://127.0.0.1:5000
──────────────────────────────────────────────────
Authenticating…  OK  (admin / admin)

  [Phase 1 — Baseline telemetry]
  → [LOW     ] score=  5  telemetry      meter-01     Routine meter reading received: 1.8 kWh
  ...
  [Phase 4 — Physical tamper (CRITICAL)]
  → [CRITICAL ] score= 95  tamper         meter-01     Meter enclosure opened while service mode is inactive
```

---

## Running Tests

```bash
pytest -q
```

Expected: all 40 tests pass in ~3 seconds.

---

## Verification Checklist

Before demo day, verify:

- [ ] `python scripts/init_demo.py` completes without errors
- [ ] `python app.py` starts and shows `* Running on http://0.0.0.0:5000`
- [ ] Browser opens and shows the login screen
- [ ] Login with `admin / ChangeMe123!` succeeds
- [ ] "Run Demo Events" button populates the KPI cards
- [ ] Tamper events appear as CRITICAL (red badge)
- [ ] Event row click opens the detail drawer
- [ ] Analytics view shows all three charts
- [ ] Relay OFF/ON toggle works and appears in audit trail
- [ ] `pytest -q` all pass

---

## Troubleshooting

| Problem | Solution |
|---|---|
| `Port 5000 already in use` | Kill the other process: `lsof -i :5000` (Linux/Mac) or `netstat -ano` (Windows), then terminate the PID. Or change the port in `app.py`. |
| `ModuleNotFoundError: flask` | Activate your virtual environment first: `source .venv/bin/activate` |
| Login fails | Delete `instance/smartgrid.db` and re-run `python scripts/init_demo.py` |
| `APP_ENCRYPTION_KEY` warning | Acceptable for demo. Set the env var before storing real data. |
| Docker build fails | Ensure Docker Desktop is running and you have internet access for `pip install`. |
| Tests fail on Windows | Use `py -m pytest -q` instead of `pytest -q` if the pytest executable is not on PATH. |
