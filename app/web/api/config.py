# forge/web/api/config.py
"""
Configuration for CTFWithAI API
"""
import os
from pathlib import Path
import logging
from dotenv import load_dotenv

# Load .env from project root (two levels up from web/api/)
load_dotenv(dotenv_path=Path(__file__).resolve().parents[2] / ".env")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# ── Path Layout ───────────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).parent.parent.parent  # → project root
CORE_PATH = PROJECT_ROOT / "core"
DOCKER_PATH = PROJECT_ROOT / "docker" / "orchestrator"
DATABASE_PATH = Path(__file__).parent.parent / "database"
GENERATED_MACHINES_DIR = CORE_PATH / "generated_machines"

# ── Environment ───────────────────────────────────────────────────────────────
FRONTEND_URL = os.environ.get("FRONTEND_URL", "http://localhost:3000")
DEBUG        = os.environ.get("DEBUG", "True").lower() in ("true", "1", "yes")

# ── CORS ──────────────────────────────────────────────────────────────────────
_origins = {FRONTEND_URL.rstrip("/")}

# Always allow both www and non-www variants of the production domain
_base = FRONTEND_URL.rstrip("/")
if _base.startswith("https://www."):
    _origins.add(_base.replace("https://www.", "https://", 1))
elif _base.startswith("https://"):
    _origins.add(_base.replace("https://", "https://www.", 1))

if DEBUG:
    _origins.update([
        "http://localhost:3000",
        "http://127.0.0.1:3000",
        "http://0.0.0.0:3000",
    ])

# Always allow local dev tunnels on common ports
_origins.update([
    "http://localhost:3001",
    "http://localhost:3002",
    "http://localhost:3003",
    "http://127.0.0.1:3001",
    "http://127.0.0.1:3002",
    "http://127.0.0.1:3003",
])

CORS_ORIGINS = list(_origins)

# ── Log on import ─────────────────────────────────────────────────────────────
logger.info(f"Project root: {PROJECT_ROOT}")
logger.info(f"Core path:    {CORE_PATH}")
logger.info(f"Docker path:  {DOCKER_PATH}")
logger.info(f"CORS origins: {CORS_ORIGINS}")

if DEBUG:
    logger.warning("WARNING: DEBUG=True is set. CORS is expanded to localhost origins.")

