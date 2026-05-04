"""
main.py — FastAPI server for the CTF Generation Engine

Endpoints:
  POST /generate                    — Generate a new lab from spec JSON
  GET  /jobs/{job_id}              — Poll job status
  GET  /lab/{lab_id}               — Get lab details
  POST /lab/{lab_id}/flag          — Submit a flag
  GET  /lab/{lab_id}/hints         — Get hints
  GET  /workspace/{lab_id}/download — Download generated lab as zip (for remote backend)
  GET  /health                     — Health check + LLM connectivity check
"""

import io
import logging
import asyncio
import os
import signal
import sys
import uuid
import zipfile
import shutil
import threading
from collections import deque
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Optional, Any

def _handle_sigterm(signum, frame):
    # Background generation threads are daemon threads and may be blocked on
    # LLM I/O. Force-exit so systemd stop doesn't hang indefinitely.
    sys.stderr.write("engine: SIGTERM received — forcing exit\n")
    os._exit(0)

signal.signal(signal.SIGTERM, _handle_sigterm)

import uvicorn
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, model_validator


from config import (
    ENGINE_HOST,
    ENGINE_PORT,
    WORKSPACE_DIR,
    VALIDATOR_ENABLED,
    LLM_MODEL,
    VALIDATOR_MODEL,
    MODEL_RESEARCHER,
    MODEL_ARCHITECT,
    MODEL_CODER,
    MODEL_CRITIC,
    MODEL_DEVOPS,
    MODEL_VALIDATOR,
)
from orchestrator import Orchestrator
from tools.register_lab import RegisterLabTool
from llm.client import probe_llm, get_stats, get_usage_events
from sandbox import check_docker_access
from skills.catalog import get_vuln_catalog, list_vuln_types

# ── Logging setup ──
import os
DEBUG_MODE = os.getenv("DEBUG_MODE", "false").lower() == "true"
log_level = logging.DEBUG if DEBUG_MODE else logging.INFO

logging.basicConfig(
    level=log_level,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)

# Also write to a debug log file when debug is enabled
if DEBUG_MODE:
    file_handler = logging.FileHandler(
        os.path.join(WORKSPACE_DIR, "ctf_engine_debug.log"), mode='a'
    )
    file_handler.setLevel(logging.DEBUG)
    file_handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(name)s: %(message)s"))
    logging.getLogger().addHandler(file_handler)

logger = logging.getLogger(__name__)
if DEBUG_MODE:
    logger.info("🔍 DEBUG MODE ENABLED — verbose logging active, writing to ctf_engine_debug.log")

# Suppress noisy HTTP library logs even in debug mode (they drown out useful output)
for noisy_logger in ("httpcore", "httpx", "httpcore.connection", "httpcore.http11",
                      "urllib3", "urllib3.connectionpool", "hpack",
                      "LiteLLM", "litellm"):
    logging.getLogger(noisy_logger).setLevel(logging.WARNING)

# Suppress repetitive uvicorn access logs for job-polling endpoints
# (the backend polls GET /jobs/{id} every few seconds — extremely noisy)
class _SuppressPollingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        # Drop ALL job-polling access logs (200, 404, etc.)
        if "GET /jobs/" in msg:
            return False
        return True

logging.getLogger("uvicorn.access").addFilter(_SuppressPollingFilter())

# ── In-memory job tracker ──
# Key: job_id → Value: {"status": "pending/running/done/failed", "result": {...}}
jobs: dict = {}

# ── Generation serialization lock ──
# The Qwen LLM can only serve one generation at a time without context
# contamination. This lock ensures jobs execute sequentially, with
# later jobs queued until the current one finishes.
_generation_lock = threading.Lock()
_generation_queue: deque = deque()  # track queue order for status reporting

orchestrator = Orchestrator()
registry = RegisterLabTool()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Run on startup"""
    logger.info("CTF Generation Engine starting...")
    logger.info(f"Workspace: {WORKSPACE_DIR}")
    logger.info(f"Phase 4 White-box validation: {'ENABLED' if VALIDATOR_ENABLED else 'DISABLED'}")
    try:
        connected = probe_llm()
        logger.info("✅ Qwen model connected") if connected else logger.warning("⚠️  Qwen not ready yet — will retry on first request")
    except Exception as e:
        logger.warning(f"⚠️  Could not connect to Qwen model: {e}")
        logger.warning("Start the engine anyway — will retry on first request")
    yield
    logger.info("CTF Generation Engine shutting down")


app = FastAPI(
    title="CTF Lab Generation Engine",
    description=(
        "On-demand Dockerized CTF lab generation powered by LLM agents.\n\n"
        "**Phases:**\n"
        "1. Research\n2. Build\n3. Deploy\n"
        "4. Validate (White-box pentest)"
    ),
    version="3.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Tighten this when connecting to your frontend
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Request/Response models ──

class LabSpec(BaseModel):
    """
    The spec sent to POST /generate.

    Two modes:
      1. Skill-based:    vuln_type is set → loads a skill blueprint
      2. Generalist:     context is set   → injects writeup context into AI prompt

    At least one of vuln_type or context must be provided.
    """
    # ── Core (vuln_type is now optional for generalist mode) ──
    vuln_type: Optional[str] = None     # e.g., "sqli_union", "xss_reflected"
    difficulty: str = "medium"
    flag: str                           # e.g., "CTF{your_flag_here}"
    solution_payload: Optional[str] = None

    # ── Language / Framework (optional — defaults to best-fit) ──
    language: Optional[str] = None       # "python", "javascript", "php", etc.
    framework: Optional[str] = None      # "flask", "express", "fastapi", etc.

    # ── Optional metadata ──
    title: Optional[str] = None
    description: Optional[str] = None
    category: Optional[str] = "web"
    cve: Optional[str] = None
    learning_objectives: Optional[list] = None
    user_id: Optional[str] = "anonymous"

    # ── Auto-assigned ──
    lab_id: Optional[str] = None

    # ── NEW: Opaque generalist context blob ──
    # AI 1 packs all extracted info here (vuln_summary, attack_vector,
    # tech_stack, source_content, etc.). The engine doesn't care about
    # key names — it serializes the entire dict and injects it into
    # the AI 2 system prompt as-is.
    context: Optional[Any] = None

    model_config = {
        "extra": "allow"
    }


class FlagSubmission(BaseModel):
    flag: str


# ── Endpoints ──

@app.get("/health")
def health_check():
    """Check engine and LLM connectivity"""
    connected = probe_llm()
    docker_ok, docker_msg = check_docker_access()
    overall_healthy = connected and docker_ok
    return {
        "status": "healthy" if overall_healthy else "degraded",
        "llm_connected": connected,
        "docker_connected": docker_ok,
        "docker_message": docker_msg[:300],
        "model": LLM_MODEL,
        "validator_model": VALIDATOR_MODEL or LLM_MODEL,
        "agent_models": {
            "researcher": MODEL_RESEARCHER,
            "architect": MODEL_ARCHITECT,
            "coder": MODEL_CODER,
            "critic": MODEL_CRITIC,
            "devops": MODEL_DEVOPS,
            "validator": MODEL_VALIDATOR,
        },
        "engine": "CTF Generation Engine v3.0",
        "phase4_validation": "enabled" if VALIDATOR_ENABLED else "disabled",
        "total_vuln_types": len(list_vuln_types()),
    }


@app.get("/usage")
def usage_report(limit: int = 200):
    """
    Return token usage events and aggregate totals.
    limit controls how many latest per-response events are returned.
    """
    events = get_usage_events()
    if limit > 0:
        events = events[-limit:]

    per_agent = {}
    totals = {"responses": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0}

    for e in events:
        agent = e.get("agent", "unknown")
        if agent not in per_agent:
            per_agent[agent] = {
                "responses": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
            }
        per_agent[agent]["responses"] += 1
        per_agent[agent]["input_tokens"] += int(e.get("input_tokens", 0) or 0)
        per_agent[agent]["output_tokens"] += int(e.get("output_tokens", 0) or 0)
        per_agent[agent]["total_tokens"] += int(e.get("total_tokens", 0) or 0)

        totals["responses"] += 1
        totals["input_tokens"] += int(e.get("input_tokens", 0) or 0)
        totals["output_tokens"] += int(e.get("output_tokens", 0) or 0)
        totals["total_tokens"] += int(e.get("total_tokens", 0) or 0)

    return {
        "stats": get_stats(),
        "totals_window": totals,
        "per_agent_window": per_agent,
        "events": events,
    }


@app.get("/capabilities")
def get_capabilities():
    """
    Return all available vulnerability types, supported languages, and frameworks.
    Use this to discover what the engine can generate.
    """
    catalog = get_vuln_catalog()
    all_languages = sorted({lang for v in catalog.values() for lang in v["supported_languages"]})
    all_categories = sorted({v["category"] for v in catalog.values()})
    return {
        "total_vulnerability_types": len(catalog),
        "vulnerability_types": catalog,
        "supported_languages": all_languages,
        "categories": all_categories,
    }


@app.post("/generate")
async def generate_lab(spec: LabSpec, background_tasks: BackgroundTasks):
    """
    Start lab generation. Returns a job_id immediately.
    Poll GET /jobs/{job_id} for status.

    This is async because lab generation takes 2-10 minutes.
    You don't want the HTTP connection to hang open that long.
    """
    if not spec.lab_id:
        spec.lab_id = f"lab_{uuid.uuid4().hex[:8]}"

    job_id = f"job_{uuid.uuid4().hex[:8]}"

    # Register job as pending
    jobs[job_id] = {
        "status": "pending",
        "lab_id": spec.lab_id,
        "result": None,
    }

    # Run generation in background
    background_tasks.add_task(
        _run_generation,
        job_id=job_id,
        spec=spec.model_dump(),
    )

    logger.info(f"Job {job_id} queued for lab {spec.lab_id}")

    return {
        "job_id": job_id,
        "lab_id": spec.lab_id,
        "status": "pending",
        "message": "Lab generation started. Poll /jobs/{job_id} for status.",
        "poll_url": f"/jobs/{job_id}",
    }


@app.post("/generate/sync")
def generate_lab_sync(spec: LabSpec):
    """
    Synchronous version of /generate.
    Blocks until lab is ready or fails.
    Use this for testing — not for production with a frontend.
    """
    if not spec.lab_id:
        spec.lab_id = f"lab_{uuid.uuid4().hex[:8]}"

    logger.info(f"Starting SYNC generation for {spec.lab_id}")
    result = orchestrator.generate_lab(
        spec=spec.model_dump(),
        user_id=spec.user_id or "anonymous",
    )
    return result


@app.get("/jobs/{job_id}")
def get_job_status(job_id: str):
    """Poll this to check if your lab is ready"""
    if job_id not in jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    return jobs[job_id]


@app.get("/lab/{lab_id}")
def get_lab(lab_id: str):
    """Get details for a registered lab"""
    lab = registry.get_lab(lab_id)
    if not lab:
        raise HTTPException(status_code=404, detail="Lab not found")
    # Don't expose the flag in this endpoint
    lab_safe = {k: v for k, v in lab.items() if k != "challenge" or True}
    challenge_safe = {
        k: v
        for k, v in lab.get("challenge", {}).items()
        if k != "flag"  # Never expose flag via GET
    }
    return {**lab, "challenge": challenge_safe}


@app.get("/lab/{lab_id}/hints")
def get_hints(lab_id: str):
    """Get progressive hints for a lab"""
    hints = registry.get_hints(lab_id)
    if not hints:
        raise HTTPException(status_code=404, detail="Hints not found for this lab")
    return {"lab_id": lab_id, "hints": hints}


@app.post("/lab/{lab_id}/flag")
def submit_flag(lab_id: str, submission: FlagSubmission):
    """Submit a flag attempt"""
    result = registry.submit_flag(lab_id, submission.flag)
    return {"lab_id": lab_id, **result}

@app.get("/lab/{lab_id}/validation")
def get_validation(lab_id: str):
    """
    Get the Phase 4 validation result for a lab.
    Returns the validation status, flag confirmation, and path to the full debug log.
    """
    # Look through all completed jobs for this lab_id
    for job_id, job in jobs.items():
        if job.get("lab_id") == lab_id and job.get("result"):
            result = job["result"]
            return {
                "lab_id": lab_id,
                "validation_status":  result.get("validation_status", "unknown"),
                "validation_passed":  result.get("validation_passed", False),
                "flag_confirmed":     result.get("flag_confirmed", False),
                "vuln_confirmed":     result.get("vuln_confirmed", False),
                "validation_elapsed": result.get("validation_elapsed", 0),
                "validation_details": result.get("validation_details", ""),
                "validation_log_path":     result.get("validation_log_path", ""),
            }
    raise HTTPException(status_code=404, detail="Lab not found or validation not run yet")



@app.get("/lab/{lab_id}/solution")
def get_solution(lab_id: str):
    """
    Get the full solution walkthrough.
    In production: require authentication / solve-first verification.
    """
    solution = registry.get_solution(lab_id)
    if not solution:
        raise HTTPException(status_code=404, detail="Solution not found")
    return {"lab_id": lab_id, "solution": solution}


@app.get("/jobs")
def list_jobs():
    """List all jobs (useful for debugging)"""
    return {
        "total": len(jobs),
        "jobs": [
            {"job_id": jid, "status": j["status"], "lab_id": j["lab_id"]}
            for jid, j in jobs.items()
        ],
    }


@app.get("/workspace/{lab_id}/download")
def download_lab_workspace(lab_id: str, background_tasks: BackgroundTasks):
    """
    Download the generated lab workspace as a zip file.

    The remote backend (test-ctf-backend) calls this after polling /jobs/{job_id}
    returns 'done', to pull the full lab source tree onto its own filesystem so
    it can start Docker containers locally.

    Returns a streaming zip of WORKSPACE_DIR/{lab_id}/
    Then safely deletes the local workspace on the engine server to save disk space.
    """
    lab_path = Path(WORKSPACE_DIR) / lab_id
    if not lab_path.exists() or not lab_path.is_dir():
        raise HTTPException(
            status_code=404,
            detail=f"Lab workspace '{lab_id}' not found on engine server."
        )

    def _zip_stream():
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for file_path in lab_path.rglob("*"):
                if file_path.is_file():
                    arcname = file_path.relative_to(lab_path)
                    zf.write(file_path, arcname=arcname)
        buf.seek(0)
        yield buf.read()

    logger.info(f"[Download] Streaming workspace zip for lab {lab_id}")
    
    # Clean up the workspace directory AFTER the download successfully finishes
    background_tasks.add_task(shutil.rmtree, lab_path, ignore_errors=True)
    
    return StreamingResponse(
        _zip_stream(),
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename={lab_id}.zip"},
    )




# ── Background task ──

def _run_generation_sync(job_id: str, spec: dict):
    """
    Synchronous generation wrapped with the serialization lock.
    Only one generation runs at a time — subsequent jobs wait in queue.
    This prevents LLM context contamination when multiple labs are
    requested simultaneously.
    """
    _generation_queue.append(job_id)
    queue_pos = len(_generation_queue)
    if queue_pos > 1:
        logger.info(
            f"Job {job_id} queued at position {queue_pos}. "
            f"Waiting for {queue_pos - 1} job(s) to complete..."
        )
        jobs[job_id]["status"] = "queued"
        jobs[job_id]["queue_position"] = queue_pos

    with _generation_lock:
        # We now hold the lock — this job is actively running
        if job_id in _generation_queue:
            _generation_queue.remove(job_id)
        jobs[job_id]["status"] = "running"
        jobs[job_id]["phase"] = "starting"
        jobs[job_id]["queue_position"] = 0
        logger.info(f"Job {job_id} acquired generation lock — starting now")

        def update_phase(phase: str):
            jobs[job_id]["phase"] = phase

        try:
            result = orchestrator.generate_lab(
                spec=spec,
                user_id=spec.get("user_id", "anonymous"),
                status_callback=update_phase,
            )
            jobs[job_id]["status"] = "done" if result["status"] == "success" else "failed"
            jobs[job_id]["result"] = result
        except Exception as e:
            logger.error(f"Generation job {job_id} crashed: {e}", exc_info=True)
            jobs[job_id]["status"] = "failed"
            jobs[job_id]["result"] = {"error": str(e)}


async def _run_generation(job_id: str, spec: dict):
    """Async wrapper that delegates to the lock-protected sync function."""
    try:
        await asyncio.get_event_loop().run_in_executor(
            None, _run_generation_sync, job_id, spec,
        )
    except asyncio.CancelledError:
        logger.warning(f"Generation job {job_id} was cancelled (server shutting down)")
        if job_id in jobs:
            jobs[job_id]["status"] = "failed"
            jobs[job_id]["result"] = {"error": "Generation cancelled — server shutting down"}


# ── Entry point ──

if __name__ == "__main__":
    # Windows asyncio compatibility: use SelectorEventLoop to avoid
    # ProactorEventLoop issues with subprocess + signal handling.
    # On Linux this is a no-op (already uses SelectorEventLoop).
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())
    uvicorn.run(
        "main:app",
        host=ENGINE_HOST,
        port=ENGINE_PORT,
        reload=False,
        log_level="info",
    )
