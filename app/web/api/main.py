"""
CTFWithAI API Server - VulnForge Edition
==========================================
Main FastAPI application with VulnForge Lab Chat integration.
"""

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from importlib import import_module
import asyncio
import os
import sys
from pathlib import Path

# ── FIX: limiter is now created in limiter.py to avoid circular import ────────
# Previously created here: limiter = Limiter(key_func=get_remote_address)
# auth.py imports limiter — if it was defined here that caused a circular crash
from web.api.limiter import limiter
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

# ── Add core/ to sys.path BEFORE any router imports ──────────────────────────
# vfdb.py lives in PROJECT_ROOT/core/ — lab.py and bridge.py do bare
# `import vfdb` so the core directory must be on the path at import time.
CORE_PATH = PROJECT_ROOT / "core"
if str(CORE_PATH) not in sys.path:
    sys.path.insert(0, str(CORE_PATH))
# ─────────────────────────────────────────────────────────────────────────────

from web.api.config import logger, CORS_ORIGINS, DEBUG
from web.api.cleanup import start_cleanup_task

# ══════════════════════════════════════════════════════════════════════════════
# Initialize FastAPI app
# ══════════════════════════════════════════════════════════════════════════════

# Docs are served only when DEBUG=True (local dev). In production they are
# disabled entirely — /api/docs, /api/redoc, and /openapi.json all return 404.
_docs_url   = "/api/docs"   if DEBUG else None
_redoc_url  = "/api/redoc"  if DEBUG else None
_openapi_url = "/openapi.json" if DEBUG else None

app = FastAPI(
    title="CTFWithAI API",
    description="VulnForge Lab - AI-Powered Vulnerable Machine Generation",
    version="3.0.0",
    docs_url=_docs_url,
    redoc_url=_redoc_url,
    openapi_url=_openapi_url,
)
cleanup_task: asyncio.Task | None = None

# Wire up rate limiter
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# ══════════════════════════════════════════════════════════════════════════════
# CORS Configuration
# ══════════════════════════════════════════════════════════════════════════════

# ── TrustedHost — reject requests with forged Host headers ───────────────────
# Set ALLOWED_HOSTS in .env as a comma-separated list of valid hostnames.
# Example: ALLOWED_HOSTS=api.ctfwithai.com,ctfwithai.com,localhost
# Defaults to wildcard ("*") so nothing breaks if the variable is not set.
_raw_hosts = os.getenv("ALLOWED_HOSTS", "*")
_allowed_hosts = [h.strip() for h in _raw_hosts.split(",") if h.strip()] or ["*"]
app.add_middleware(TrustedHostMiddleware, allowed_hosts=_allowed_hosts)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ══════════════════════════════════════════════════════════════════════════════
# Import Routers (Fail Fast)
# ══════════════════════════════════════════════════════════════════════════════
#
# IMPORTANT:
# Do not start the API with half-loaded routers. If a critical router fails,
# the process should fail at startup instead of returning confusing 404s.

def _include_router(module_path: str, label: str) -> None:
    try:
        module = import_module(module_path)
        router = getattr(module, "router")
        app.include_router(router)
        logger.info(f"✓ {label} routes loaded")
    except Exception as e:
        logger.error(f"Failed to load {label} routes from {module_path}: {e}", exc_info=True)
        raise RuntimeError(f"Startup aborted: required router '{label}' failed to load.") from e


_include_router("web.api.routes.lab", "VulnForge Lab")
_include_router("web.api.routes.auth", "Auth")
_include_router("web.api.routes.users", "User")
_include_router("web.api.routes.machines", "Machines")
_include_router("web.api.routes.stats", "Stats")
_include_router("web.api.routes.docker", "Docker")
_include_router("web.api.routes.leaderboard", "Leaderboard")
_include_router("web.api.routes.campaigns", "Campaigns")
_include_router("web.api.routes.students", "Students")
_include_router("web.api.routes.flags", "Flags")
_include_router("web.api.routes.admin", "Admin")
_include_router("web.api.routes.vpn", "VPN")
_include_router("web.api.routes.billing", "Billing")
_include_router("recommendation_engine.api.routes", "Recommendations")
_include_router("web.api.routes.social", "Social")
_include_router("web.api.routes.coop", "CoopRace")
_include_router("web.api.routes.signal", "Signal")

# Serve uploaded Signal images
_UPLOADS = Path(__file__).resolve().parents[2] / "uploads"
_UPLOADS.mkdir(parents=True, exist_ok=True)
app.mount("/uploads", StaticFiles(directory=str(_UPLOADS)), name="uploads")


# ══════════════════════════════════════════════════════════════════════════════
# Health Check
# ══════════════════════════════════════════════════════════════════════════════

@app.get("/api/health")
async def health_check():
    return {
        "status": "healthy",
        "message": "CTFWithAI VulnForge API is running",
        "version": "3.0.0"
    }

@app.get("/api/status")
async def system_status():
    """Extended status with CTF Engine info"""
    import requests as _req
    engine_url = os.getenv("CTF_ENGINE_URL", "http://127.0.0.1:9001")
    engine_ok = False
    try:
        r = _req.get(f"{engine_url}/health", timeout=5)
        engine_ok = r.status_code == 200
    except Exception:
        pass

    return {
        "status": "operational",
        "version": "3.0.0",
        "vulnforge": {
            "enabled": True,
            "engine_healthy": engine_ok,
            "chat_url": "/vuln-ai"
        }
    }

# ══════════════════════════════════════════════════════════════════════════════
# Global Exception Handler
# ══════════════════════════════════════════════════════════════════════════════

@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    origin = request.headers.get("origin", "")
    headers = {}
    if origin in CORS_ORIGINS:
        headers["Access-Control-Allow-Origin"] = origin
        headers["Access-Control-Allow-Credentials"] = "true"
    return JSONResponse(
        status_code=500,
        content={"error": "Internal server error", "message": "An unexpected error occurred. Please try again later."},
        headers=headers,
    )

# ══════════════════════════════════════════════════════════════════════════════
# Startup Event
# ══════════════════════════════════════════════════════════════════════════════

@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Permitted-Cross-Domain-Policies"] = "none"
    # Remove server fingerprint headers so the stack isn't advertised
    if "server" in response.headers:
        del response.headers["server"]
    if "x-powered-by" in response.headers:
        del response.headers["x-powered-by"]
    return response


@app.on_event("startup")
async def startup_event():
    global cleanup_task
    # Strip any accidental port from SERVER_HOST so we never get "http://ip:3000:8000"
    import re as _re
    _raw    = os.getenv("SERVER_HOST", "http://localhost").rstrip("/")
    _server = _re.sub(r':\d+$', '', _raw)   # remove trailing ":port" if present
    _port   = os.getenv("APP_PORT", "8000")
    logger.info("=" * 60)
    logger.info("CTFWithAI VulnForge API Starting")
    logger.info("=" * 60)
    logger.info(f"Frontend:      {os.getenv('FRONTEND_URL', 'http://localhost:3000')}")
    if DEBUG:
        logger.info(f"API Docs:      {_server}:{_port}/api/docs")
    else:
        logger.info("API Docs:      disabled (DEBUG=False)")
    logger.info(f"Lab Status:    {_server}:{_port}/api/lab/status")
    logger.info(f"VulnAI Chat:   /vuln-ai")
    logger.info("=" * 60)
    # Ensure all ORM models (including those defined in routers) are reflected
    # into the DB. Safe to call repeatedly — create_all is a no-op for existing tables.
    from web.database.database import Base, engine
    import web.api.routes.signal  # noqa: ensure signal models are registered
    Base.metadata.create_all(bind=engine)
    logger.info("✓ DB schema sync complete")

    if cleanup_task is None or cleanup_task.done():
        cleanup_task = asyncio.create_task(start_cleanup_task())
        logger.info("✓ Background cleanup task started")


@app.on_event("shutdown")
async def shutdown_event():
    global cleanup_task
    if cleanup_task is not None:
        cleanup_task.cancel()
        try:
            await cleanup_task
        except asyncio.CancelledError:
            pass
        cleanup_task = None

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
