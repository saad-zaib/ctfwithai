"""
Shared dependencies for CTFWithAI API

Database system:

  db   → MySQL (DatabaseManager)  — users, sessions, campaigns,
                                     progress, submissions, leaderboard

Machine generation is handled by the CTF Engine (remote service).
"""
import sys
from .config import (
    CORE_PATH,
    DOCKER_PATH,
    DATABASE_PATH,
    GENERATED_MACHINES_DIR,
    logger
)

# ── Ensure all required paths are on sys.path ─────────────────────────────────
for path in (CORE_PATH, DOCKER_PATH, DATABASE_PATH):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))


# ── 1. MySQL DatabaseManager (primary application database) ──────────────────
#       Handles: users, sessions, campaigns, progress, submissions, leaderboard
try:
    from database import get_db
    db = get_db()
    logger.info("✓ MySQL DatabaseManager (db) initialized")
except ImportError as e:
    logger.error(f"✗ Failed to import database (MySQL): {e}")
    logger.error("  Make sure database.py exists and DATABASE_PATH is correct")
    logger.error("  Install dependencies: pip install sqlalchemy pymysql")
    raise
except Exception as e:
    logger.error(f"✗ Failed to initialize MySQL DatabaseManager: {e}")
    raise


logger.info(f"Machines directory: {GENERATED_MACHINES_DIR}")
logger.info("✓ All dependencies initialized")
logger.info("  • db   → MySQL  (users, campaigns, progress, sessions, submissions)")
logger.info("  • CTF Engine → Remote (machine generation via API)")

# ── 2. Legacy orchestrator stub ───────────────────────────────────────────────
#       The old Orchestrator class has been replaced by the CTF Engine.
#       docker.py and flags.py import this name; setting to None keeps them
#       loading without crashing. Any endpoint that calls orchestrator.*
#       will gracefully fail at runtime (not at startup).
orchestrator = None

