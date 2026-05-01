"""
orchestrator.py

The Orchestrator manages the full generation pipeline:
1. Spin up sandbox
2. Run ReAct agent (multi-phase: research → build → deploy → exploit)
4. Register the lab
"""

import uuid
import logging
import json
import time
from pathlib import Path

import shutil

from config import MAX_RETRIES, WORKSPACE_DIR, VALIDATOR_ENABLED, MAX_GENERATION_RETRIES
from tools.register_lab import RegisterLabTool
from sandbox import DockerSandbox
from agent import ReActAgent
from hacker_agent import run_validation, _classify_validation_strategy
from llm.client import unload_ollama_model, wait_for_ollama, _is_ollama, get_usage_events


logger = logging.getLogger(__name__)


class Orchestrator:

    def __init__(self):
        self.register_tool = RegisterLabTool()

    def generate_lab(self, spec: dict, user_id: str = "anonymous", status_callback=None) -> dict:
        """
        Main entry point. Receives spec from frontend.
        Spins up sandbox, runs agent, validates, registers.
        """
        if "lab_id" not in spec:
            spec["lab_id"] = f"lab_{uuid.uuid4().hex[:8]}"

        lab_id = spec["lab_id"]
        logger.info(f"[Orchestrator] Starting generation for lab {lab_id}")
        if spec.get("vuln_type"):
            logger.info(f"[Orchestrator] Skill-based: {spec['vuln_type']} / {spec.get('difficulty')}")
        else:
            ctx = spec.get("context", {})
            ctx_preview = str(ctx)[:200] if ctx else "empty"
            logger.info(f"[Orchestrator] Generalist: {ctx_preview}")

        # Extract generation tier from context (code_gen, pre_built, hybrid)
        generation_tier = "code_gen"
        target_software = None
        if isinstance(spec.get("context"), dict):
            generation_tier = spec["context"].get("generation_tier", "code_gen")
            target_software = spec["context"].get("target_software")
        logger.info(f"[Orchestrator] Generation tier: {generation_tier}")
        if target_software:
            logger.info(f"[Orchestrator] Target software: {target_software}")

        start_time = time.time()
        sandbox = DockerSandbox()
        usage_start_idx = len(get_usage_events())

        try:
            # ── 1. Start Sandbox ────────────────────────────────────────
            if status_callback: status_callback("starting")
            sandbox.start(lab_id)

            # ── 2. Generation + Validation Retry Loop ──────────────────
            workspace_path = str(sandbox.host_workspace_dir)
            assigned_port = sandbox.assigned_port
            spec["assigned_port"] = assigned_port
            service_url = f"http://localhost:{assigned_port}"

            result = {}
            validation = {}
            generation_succeeded = False

            for attempt in range(1, MAX_GENERATION_RETRIES + 1):
                logger.info(f"[Orchestrator] Generation attempt {attempt}/{MAX_GENERATION_RETRIES}")

                # Clean workspace for retry (skip on first attempt)
                if attempt > 1:
                    logger.info(f"[Orchestrator] Cleaning workspace for retry attempt {attempt}")
                    self._clean_workspace(sandbox.host_workspace_dir)
                    if _is_ollama():
                        unload_ollama_model()
                        time.sleep(2)
                        wait_for_ollama(max_wait=30)

                # ── Run ReAct Agent (Phase 1-3) ────────────────────────
                agent = ReActAgent(spec=spec, sandbox=sandbox, workspace=workspace_path, status_callback=status_callback)
                result = agent.run()

                if result.get("status") != "success":
                    logger.warning(
                        f"[Orchestrator] Attempt {attempt}: Agent failed — "
                        f"{result.get('reason', result.get('error'))}"
                    )
                    continue  # retry generation

                elapsed_gen = time.time() - start_time
                logger.info(
                    f"[Orchestrator] Agent completed in {elapsed_gen:.0f}s, "
                    f"{result.get('iterations', '?')} iterations"
                )

                # ── Phase 4 — Lightweight White-Box Validation ─────────
                if VALIDATOR_ENABLED:
                    logger.info(
                        "[Orchestrator] 🧹 Agent phase complete. "
                        "Preparing for validation..."
                    )
                    if _is_ollama():
                        logger.info("[Orchestrator] Dumping agent VRAM context before validation...")
                        unload_ollama_model()
                        time.sleep(2)
                        wait_for_ollama(max_wait=30)

                    logger.info(
                        f"[Orchestrator] 🔍 Phase 4: Lightweight validation "
                        f"starting for lab {lab_id} (attempt {attempt})"
                    )
                    # Log the validation strategy
                    from hacker_agent import _classify_validation_strategy
                    v_strategy = _classify_validation_strategy(spec)
                    logger.info(f"[Orchestrator] Validation strategy: {v_strategy.upper()}")
                    if status_callback: status_callback("validation")
                    validation = run_validation(
                        spec=spec,
                        workspace_dir=str(sandbox.host_workspace_dir),
                        service_url=service_url,
                        sandbox=sandbox,
                    )
                    v_status = validation.get("validation_status", "unknown")
                    v_flag = validation.get("found_flag", False)
                    v_elapsed = validation.get("elapsed", 0)
                    v_log = validation.get("log_path", "")
                    logger.info(
                        f"[Orchestrator] Phase 4 result: status={v_status} "
                        f"flag_found={v_flag} elapsed={v_elapsed}s"
                    )
                    if v_log:
                        logger.info(f"[Orchestrator] Validation debug log: {v_log}")

                    if validation.get("validated"):
                        logger.info(
                            f"[Orchestrator] ✅ Validation passed on attempt {attempt}"
                        )
                        generation_succeeded = True
                        break  # Success!
                    else:
                        logger.warning(
                            f"[Orchestrator] ⚠️ Validation failed on attempt {attempt} — "
                            f"{validation.get('details', 'unknown reason')}"
                        )
                        if attempt < MAX_GENERATION_RETRIES:
                            logger.info("[Orchestrator] Retrying generation due to validation failure...")
                            continue  # Retry
                        else:
                            logger.info(
                                "[Orchestrator] Accepting lab with validation_failed status "
                                "(all retries exhausted)"
                            )
                            # Mark as succeeded so lab is registered and returned to frontend.
                            # The validation_status field will carry "validation_failed" so
                            # the backend can surface this to the user.
                            generation_succeeded = True
                            break
                else:
                    logger.info(
                        "[Orchestrator] Phase 4 skipped — VALIDATOR_ENABLED=false"
                    )
                    validation = {
                        "validation_status": "skipped",
                        "found_flag": False,
                        "elapsed": 0,
                    }
                    generation_succeeded = True
                    break  # No validation, accept the lab

            # ── Check if all attempts failed ───────────────────────────
            if not generation_succeeded:
                logger.error(
                    f"[Orchestrator] All {MAX_GENERATION_RETRIES} generation "
                    f"attempts failed for lab {lab_id}"
                )
                return {
                    "status": "failed",
                    "lab_id": lab_id,
                    "error_history": [
                        f"All {MAX_GENERATION_RETRIES} generation attempts failed"
                    ],
                    "message": (
                        f"Lab generation failed after {MAX_GENERATION_RETRIES} attempts. "
                        f"Last failure: {validation.get('details', result.get('reason', 'unknown'))}"
                    ),
                    "iterations": result.get("iterations", 0),
                    "phase": result.get("phase", "unknown"),
                    "token_usage": self._build_token_usage_report(usage_start_idx),
                }

            # ── 4. Create metadata ──────────────────────────────────────────
            if status_callback: status_callback("registering")
            meta_dir = sandbox.host_workspace_dir / "meta"
            meta_dir.mkdir(parents=True, exist_ok=True)

            challenge_data = {
                "title": spec.get("title") or f"{spec.get('vuln_type') or 'Custom'} Lab",
                "description": spec.get("description", "Generated by VulnForge CTF Engine"),
                "category": spec.get("category", "web"),
                "difficulty": spec.get("difficulty", "medium"),
                "flag": spec.get("flag", "CTF{flag_not_found}"),
                "vuln_type": spec.get("vuln_type") or "custom",
                "ports": {"web_service": assigned_port},
                "generation_tier": generation_tier,
                "target_software": target_software,
            }
            (meta_dir / "challenge.json").write_text(json.dumps(challenge_data, indent=2))

            par_time = round(time.time() - start_time, 2)
            service_urls = {"app": f"http://localhost:{assigned_port}"}

            # ── 5. Register Lab ─────────────────────────────────────────
            logger.info("[Orchestrator] Registering lab...")
            try:
                reg_result = self.register_tool.register(
                    lab_dir=str(sandbox.host_workspace_dir),
                    service_urls=service_urls,
                    par_time=par_time,
                    user_id=user_id,
                )
            except Exception as e:
                logger.warning(f"[Orchestrator] Registration failed (non-blocking): {e}")
                reg_result = {
                    "session_token": "none",
                    "expires_at": "none",
                    "challenge_title": challenge_data["title"],
                    "challenge_description": challenge_data["description"],
                }

            logger.info(f"[Orchestrator] ✅ Lab {lab_id} ready in {par_time}s!")

            return {
                "status": "success",
                "lab_id": lab_id,
                "service_urls": service_urls,
                "par_time": par_time,
                "iterations": result.get("iterations", 0),
                "session_token": reg_result.get("session_token"),
                "expires_at": reg_result.get("expires_at"),
                "challenge_title": reg_result.get("challenge_title"),
                "challenge_description": reg_result.get("challenge_description"),
                # ── Phase 4 validation ──
                "validation_status":   validation.get("validation_status", "skipped"),
                "validation_passed":   validation.get("validated", False),
                "flag_confirmed":      validation.get("found_flag", False),
                "vuln_confirmed":      validation.get("vuln_confirmed", False),
                "validation_elapsed":  validation.get("elapsed", 0),
                "validation_details":  validation.get("details", ""),
                "validation_log_path": validation.get("log_path", ""),
                "generation_tier":     generation_tier,
                "target_software":     target_software,
                "message": (
                    f"Lab ready! Target: {service_urls.get('app')} | "
                    f"Time: {par_time}s | Iterations: {result.get('iterations', '?')} | "
                    f"Tier: {generation_tier} | "
                    f"Validation: {validation.get('validation_status', 'skipped')}"
                ),
                "token_usage": self._build_token_usage_report(usage_start_idx),
            }

        except Exception as e:
            logger.error(f"[Orchestrator] Unhandled error: {e}", exc_info=True)
            return {
                "status": "failed",
                "lab_id": lab_id,
                "error_history": [str(e)],
                "message": f"Lab generation failed: {e}",
                "token_usage": self._build_token_usage_report(usage_start_idx),
            }

        finally:
            # We now run labs on the backend server, so we can clean up the
            # local Docker sandbox on the engine server immediately to save resources.
            logger.info(f"[Orchestrator] Cleaning up docker sandbox for {lab_id}")
            sandbox.cleanup()

    @staticmethod
    def _build_token_usage_report(start_idx: int) -> dict:
        events = get_usage_events()[start_idx:]

        per_agent = {
            "builder_ai": {"responses": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            "validation_ai": {"responses": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
            "unknown": {"responses": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0},
        }

        for e in events:
            agent = e.get("agent", "unknown")
            if agent not in per_agent:
                per_agent[agent] = {"responses": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
            per_agent[agent]["responses"] += 1
            per_agent[agent]["input_tokens"] += int(e.get("input_tokens", 0) or 0)
            per_agent[agent]["output_tokens"] += int(e.get("output_tokens", 0) or 0)
            per_agent[agent]["total_tokens"] += int(e.get("total_tokens", 0) or 0)

        totals = {"responses": 0, "input_tokens": 0, "output_tokens": 0, "total_tokens": 0}
        for stats in per_agent.values():
            totals["responses"] += stats["responses"]
            totals["input_tokens"] += stats["input_tokens"]
            totals["output_tokens"] += stats["output_tokens"]
            totals["total_tokens"] += stats["total_tokens"]

        return {
            "per_response": events,
            "per_agent": per_agent,
            "totals": totals,
        }

    def _clean_workspace(self, workspace_dir: Path):
        """Wipe generated files for a fresh retry, preserving meta/logs."""
        try:
            for item in workspace_dir.iterdir():
                if item.name in ('.git', 'meta', 'validation_debug.log', 'chat_history.log'):
                    continue
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)
            logger.info(f"[Orchestrator] Workspace cleaned: {workspace_dir}")
        except Exception as e:
            logger.warning(f"[Orchestrator] Workspace cleanup error: {e}")
