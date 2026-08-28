"""
orchestrator.py

VulnForge 2026 orchestrator:
- Runs the LangGraph multi-agent pipeline
- Handles retries via graph state routing
- Registers labs and returns API-compatible response payloads
"""

from __future__ import annotations

import json
import logging
import shutil
import time
import uuid
from pathlib import Path

from agents.writeup_agent import generate_solution_artifacts
from config import (
    MAX_GENERATION_RETRIES,
    PIPELINE_MAX_ROUTING_STEPS,
    VALIDATION_MAX_ATTEMPTS,
    VALIDATOR_ENABLED,
)
from graph import PipelineGraph
from llm.client import get_usage_events
from llm.client import LLMCooldownError
from sandbox import DockerSandbox, check_docker_access
from tools.register_lab import RegisterLabTool
from tools.filesystem import set_workspace as fs_set_workspace
from tools.docker_tools import set_workspace as docker_set_workspace, set_flag as docker_set_flag
from tools.reporting import set_workspace as reporting_set_workspace
from tools.analysis import set_workspace as analysis_set_workspace
from tools.memory import set_spec as memory_set_spec

logger = logging.getLogger(__name__)


class Orchestrator:
    def __init__(self):
        self.register_tool = RegisterLabTool()
        self.pipeline = PipelineGraph()

    def generate_lab(self, spec: dict, user_id: str = "anonymous", status_callback=None) -> dict:
        if "lab_id" not in spec:
            spec["lab_id"] = f"lab_{uuid.uuid4().hex[:8]}"

        lab_id = spec["lab_id"]
        logger.info("[Orchestrator] Starting multi-agent generation for lab %s", lab_id)
        start_time = time.time()
        usage_start_idx = len(get_usage_events())
        sandbox = DockerSandbox()

        try:
            docker_ok, docker_msg = check_docker_access()
            if not docker_ok:
                return {
                    "status": "failed",
                    "lab_id": lab_id,
                    "error_history": [docker_msg],
                    "message": (
                        "Lab generation failed: Docker daemon is not accessible from this process. "
                        "Ensure Docker Desktop is running and your user has permission to the Docker named pipe "
                        "(typically membership in docker-users group), then restart the API server."
                    ),
                    "token_usage": self._build_token_usage_report(usage_start_idx),
                }

            if status_callback:
                status_callback("starting")
            sandbox.start(lab_id)

            workspace_path = str(sandbox.host_workspace_dir)
            assigned_port = sandbox.assigned_port
            spec["assigned_port"] = assigned_port
            service_url = f"http://localhost:{assigned_port}"

            # Bind all tool workspaces/spec to this lab before graph execution.
            fs_set_workspace(workspace_path)
            docker_set_workspace(workspace_path)
            docker_set_flag(spec.get("flag", ""))
            reporting_set_workspace(workspace_path)
            analysis_set_workspace(workspace_path)
            memory_set_spec(spec)

            if status_callback:
                status_callback("pipeline")

            initial_state = {
                "spec": spec,
                "status_callback": status_callback,
                "workspace_dir": workspace_path,
                "service_url": service_url,
                "sandbox": sandbox,
                "research_report": None,
                "build_plan": None,
                "written_files": [],
                "critic_review": None,
                "deploy_result": None,
                "validation_result": None,
                "current_node": "researcher",
                "retry_count": 0,
                "max_retries": MAX_GENERATION_RETRIES,
                "route_history": [],
                "error_history": [],
                "pending_feedback": [],
                "last_handoff": {},
                "handoff_history": [],
                "final_status": "running",
                "validator_enabled": VALIDATOR_ENABLED,
                "critic_fail_streak": 0,
                "critic_total_failures": 0,
                "critic_last_issue_fingerprint": "",
                "critic_same_issue_streak": 0,
                "coder_made_changes": True,
                "coder_no_change_streak": 0,
                "validation_failure_streak": 0,
                "validation_attempts_used": 0,
                "validation_max_attempts": VALIDATION_MAX_ATTEMPTS,
                "max_routing_steps": PIPELINE_MAX_ROUTING_STEPS,
            }
            final_state = self.pipeline.run(initial_state)
            logger.info(
                "[Orchestrator] pipeline_done | final_status=%s | retries=%s | validation_attempts=%s/%s | route=%s",
                final_state.get("final_status"),
                final_state.get("retry_count", 0),
                final_state.get("validation_attempts_used", 0),
                final_state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS),
                " -> ".join(final_state.get("route_history", [])),
            )

            if final_state.get("final_status") == "critic_stalled":
                return {
                    "status": "failed",
                    "lab_id": lab_id,
                    "error_history": final_state.get("error_history", []),
                    "message": (
                        "Lab generation failed: critic review loop stalled after repeated blocking issues. "
                        "Please adjust the prompt/spec and retry."
                    ),
                    "pipeline_route_history": final_state.get("route_history", []),
                    "pipeline_error_history": final_state.get("error_history", []),
                    "pipeline_retry_count": final_state.get("retry_count", 0),
                    "pipeline_handoff_history": final_state.get("handoff_history", []),
                    "pipeline_handoff_last": final_state.get("last_handoff", {}),
                    "token_usage": self._build_token_usage_report(usage_start_idx),
                }

            if final_state.get("final_status") == "coder_no_change_limit":
                return {
                    "status": "failed",
                    "lab_id": lab_id,
                    "error_history": final_state.get("error_history", []),
                    "message": (
                        "Lab generation failed: coder made zero file changes 3 times in a row. "
                        "The model planned but never implemented. Please retry."
                    ),
                    "pipeline_route_history": final_state.get("route_history", []),
                    "pipeline_error_history": final_state.get("error_history", []),
                    "pipeline_retry_count": final_state.get("retry_count", 0),
                    "pipeline_handoff_history": final_state.get("handoff_history", []),
                    "pipeline_handoff_last": final_state.get("last_handoff", {}),
                    "token_usage": self._build_token_usage_report(usage_start_idx),
                }

            validation = final_state.get("validation_result") or {}
            validation_passed = bool(validation.get("passed", False))
            validation_status = validation.get("status", "skipped")

            if not VALIDATOR_ENABLED:
                validation_status = "skipped"
                validation_passed = False

            # Policy: allow registration with warning if validation failed.
            if not validation_passed and validation_status == "failed":
                validation_status = "validation_failed"

            if status_callback:
                status_callback("registering")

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
            }
            (meta_dir / "challenge.json").write_text(json.dumps(challenge_data, indent=2), encoding="utf-8")

            writeup_result = generate_solution_artifacts(
                spec=spec,
                workspace_dir=workspace_path,
                validation_summary=validation.get("details", ""),
                validation_result=validation,
            )

            par_time = round(time.time() - start_time, 2)
            service_urls = {"app": service_url}

            reg_result = self.register_tool.register(
                lab_dir=str(sandbox.host_workspace_dir),
                service_urls=service_urls,
                par_time=par_time,
                user_id=user_id,
                writeup_md=writeup_result.get("writeup_md", ""),
            )

            return {
                "status": "success",
                "lab_id": lab_id,
                "service_urls": service_urls,
                "par_time": par_time,
                "iterations": len(final_state.get("route_history", [])),
                "session_token": reg_result.get("session_token"),
                "expires_at": reg_result.get("expires_at"),
                "challenge_title": reg_result.get("challenge_title"),
                "challenge_description": reg_result.get("challenge_description"),
                "validation_status": validation_status,
                "validation_passed": validation_passed,
                "flag_confirmed": validation.get("found_flag", False),
                "vuln_confirmed": validation_passed,
                "validation_elapsed": 0,
                "validation_details": validation.get("details", ""),
                "validation_log_path": "",
                "validation_attempts_used": final_state.get("validation_attempts_used", 0),
                "validation_max_attempts": final_state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS),
                "message": (
                    f"Lab ready: {service_url} | Time: {par_time}s | "
                    f"Validation: {validation_status}"
                ),
                "pipeline_route_history": final_state.get("route_history", []),
                "pipeline_error_history": final_state.get("error_history", []),
                "pipeline_retry_count": final_state.get("retry_count", 0),
                "pipeline_handoff_history": final_state.get("handoff_history", []),
                "pipeline_handoff_last": final_state.get("last_handoff", {}),
                "writeup_status": writeup_result.get("status", "unknown"),
                "writeup_path": writeup_result.get("writeup_md_path", ""),
                "solution_path": writeup_result.get("solution_path", ""),
                "hints_path": writeup_result.get("hints_path", ""),
                "token_usage": self._build_token_usage_report(usage_start_idx),
            }
        except LLMCooldownError as e:
            logger.warning("[Orchestrator] LLM cooldown: %s", e)
            return {
                "status": "cooldown",
                "lab_id": lab_id,
                "error_history": [str(e)],
                "message": (
                    "Lab generation is temporarily paused because the LLM provider is in a cooldown period "
                    "due to excessive usage (Too Many Requests). Please retry shortly."
                ),
                "token_usage": self._build_token_usage_report(usage_start_idx),
            }
        except Exception as e:
            logger.error("[Orchestrator] Unhandled error: %s", e, exc_info=True)
            return {
                "status": "failed",
                "lab_id": lab_id,
                "error_history": [str(e)],
                "message": f"Lab generation failed: {e}",
                "token_usage": self._build_token_usage_report(usage_start_idx),
            }
        finally:
            logger.info("[Orchestrator] Cleaning up docker sandbox for %s", lab_id)
            sandbox.cleanup()

    @staticmethod
    def _build_token_usage_report(start_idx: int) -> dict:
        events = get_usage_events()[start_idx:]
        per_agent: dict[str, dict] = {}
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

        for stats in per_agent.values():
            totals["responses"] += stats["responses"]
            totals["input_tokens"] += stats["input_tokens"]
            totals["output_tokens"] += stats["output_tokens"]
            totals["total_tokens"] += stats["total_tokens"]

        return {"per_response": events, "per_agent": per_agent, "totals": totals}

    def _clean_workspace(self, workspace_dir: Path):
        try:
            for item in workspace_dir.iterdir():
                if item.name in (".git", "meta", "validation_debug.log", "chat_history.log"):
                    continue
                if item.is_dir():
                    shutil.rmtree(item, ignore_errors=True)
                else:
                    item.unlink(missing_ok=True)
            logger.info("[Orchestrator] Workspace cleaned: %s", workspace_dir)
        except Exception as e:
            logger.warning("[Orchestrator] Workspace cleanup error: %s", e)
