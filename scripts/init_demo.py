"""
init_demo.py — Initialize the GridShield database with demo schema and seed data.

Run once before starting the application for the first time, or after deleting
the database file to get a clean state. Safe to run again (idempotent).
"""

import sys
from pathlib import Path

# Add the project root to the import path so we can import src packages
# regardless of the current working directory.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.database import init_db
from src.config import Config

def main():
    db_path = Config.DATABASE_PATH
    print(f"Initializing GridShield database at: {db_path}")
    init_db(db_path)
    print("Database initialized successfully.")
    print()
    print("Demo credentials:")
    print("  admin    / ChangeMe123!   (role: admin)")
    print("  operator / Operator99!    (role: operator)")
    print()
    print("Next steps:")
    print("  python app.py                    # Start the server")
    print("  python scripts/demo_simulator.py # Inject sample events")
    print("  Open http://127.0.0.1:5000")

if __name__ == "__main__":
    main()
