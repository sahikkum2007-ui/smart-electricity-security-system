"""
demo_simulator.py — Live event replay simulator for GridShield.

Connects to a running GridShield server and replays a staged attack scenario
in real time, allowing a presenter to show the detection pipeline respond to
events as they are injected.

Usage:
    python scripts/demo_simulator.py [--host HOST] [--port PORT] [--delay SECONDS]

The script authenticates as admin and injects the full scenario over ~30 seconds.
The dashboard auto-refreshes every 3 seconds so observers see alerts appear live.
"""

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
import http.cookiejar
from pathlib import Path

# ── Staged scenario ────────────────────────────────────────────────────────
# Events are played in order, simulating a realistic attack progression:
# Phase 1 — Normal baseline (establishes LOW events)
# Phase 2 — Reconnaissance (credential probing)
# Phase 3 — Firmware tampering (integrity failures)
# Phase 4 — Physical access (CRITICAL tamper events)
SCENARIO = [
    # Phase 1: Baseline telemetry
    {"phase": "BASELINE",      "kind": "telemetry",    "message": "Routine meter reading received: 1.8 kWh",                             "source": "meter-01", "delay": 0.5},
    {"phase": "BASELINE",      "kind": "telemetry",    "message": "Normal power consumption recorded: 2.4 kWh",                          "source": "meter-02", "delay": 0.5},
    {"phase": "BASELINE",      "kind": "telemetry",    "message": "Off-peak consumption: 0.3 kWh (night rate window)",                   "source": "meter-03", "delay": 0.5},
    # Phase 2: Credential probing
    {"phase": "RECON",         "kind": "login_anomaly","message": "Repeated failed authentication attempts observed on operator account", "source": "gateway-01","delay": 2.0},
    {"phase": "RECON",         "kind": "login_anomaly","message": "Credential stuffing pattern detected: 47 attempts in 60 seconds",     "source": "gateway-02","delay": 2.0},
    # Phase 3: Integrity failures
    {"phase": "INTEGRITY",     "kind": "integrity",    "message": "Unexpected checksum mismatch in meter packet from device",            "source": "meter-02", "delay": 2.0},
    {"phase": "INTEGRITY",     "kind": "integrity",    "message": "Hash failure detected on firmware update package (v3.2.1)",          "source": "meter-04", "delay": 1.5},
    {"phase": "INTEGRITY",     "kind": "integrity",    "message": "Modified packet: sequence counter mismatch — possible replay detected","source": "gateway-01","delay": 1.5},
    # Phase 4: Physical tamper (CRITICAL)
    {"phase": "TAMPER",        "kind": "tamper",       "message": "Meter enclosure opened while service mode is inactive",               "source": "meter-01", "delay": 3.0},
    {"phase": "TAMPER",        "kind": "tamper",       "message": "Enclosure seal broken on meter outside business hours (02:17 local)", "source": "meter-05", "delay": 2.0},
    {"phase": "TAMPER",        "kind": "tamper",       "message": "Physical tamper sensor triggered: magnetic field anomaly on case",    "source": "meter-06", "delay": 1.0},
]


def build_opener(base_url: str):
    """Create a urllib opener that persists session cookies."""
    jar    = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    return opener


def post(opener, base_url: str, path: str, payload: dict) -> dict:
    """POST JSON payload to base_url+path, return parsed JSON response."""
    data = json.dumps(payload).encode("utf-8")
    req  = urllib.request.Request(
        base_url + path,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with opener.open(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description="GridShield demo event simulator")
    parser.add_argument("--host",  default="127.0.0.1")
    parser.add_argument("--port",  default=5000, type=int)
    parser.add_argument("--delay", default=1.0, type=float,
                        help="Multiplier applied to per-event delay (default 1.0 = real time)")
    parser.add_argument("--user",  default="admin")
    parser.add_argument("--pass",  default="ChangeMe123!", dest="password")
    args = parser.parse_args()

    base_url = f"http://{args.host}:{args.port}"
    opener   = build_opener(base_url)

    print(f"GridShield Demo Simulator")
    print(f"Target: {base_url}")
    print(f"─" * 50)

    # Authenticate.
    print("Authenticating… ", end="", flush=True)
    try:
        auth = post(opener, base_url, "/api/login", {"username": args.user, "password": args.password})
        print(f"OK  ({auth.get('username')} / {auth.get('role')})")
    except urllib.error.URLError as e:
        print(f"\nFAIL: {e}")
        print("Is the server running? Try: python app.py")
        sys.exit(1)

    print()
    current_phase = None
    for event in SCENARIO:
        phase = event["phase"]
        if phase != current_phase:
            current_phase = phase
            labels = {
                "BASELINE":  "Phase 1 — Baseline telemetry",
                "RECON":     "Phase 2 — Credential probing",
                "INTEGRITY": "Phase 3 — Integrity failures",
                "TAMPER":    "Phase 4 — Physical tamper (CRITICAL)",
            }
            print(f"\n  [{labels.get(phase, phase)}]")

        # Inject the event.
        result = post(opener, base_url, "/api/events", {
            "kind":    event["kind"],
            "message": event["message"],
            "source":  event["source"],
        })
        sev   = result.get("severity", "?")
        score = result.get("risk_score", "?")
        print(f"  → [{sev:8}] score={score:3}  {event['kind']:14}  {event['source']:12}  {event['message'][:60]}")

        time.sleep(event["delay"] * args.delay)

    print()
    print(f"─" * 50)
    print(f"Simulation complete. {len(SCENARIO)} events injected.")
    print("Refresh the dashboard to inspect all alerts.")
    print(f"Dashboard: {base_url}/")


if __name__ == "__main__":
    main()
