from __future__ import annotations

import logging
from pathlib import Path
from typing import Any, Literal, TypedDict

try:
    from langgraph.graph import END, START, StateGraph
    LANGGRAPH_AVAILABLE = True
except Exception:  # pragma: no cover - fallback for environments without langgraph installed
    END = "__end__"
    START = "__start__"
    StateGraph = None
    LANGGRAPH_AVAILABLE = False

from agents import ArchitectAgent, CoderAgent, CriticAgent, DevOpsAgent, ResearcherAgent, ValidatorAgent
from config import CRITIC_MAX_TOTAL_FAILURES, PIPELINE_MAX_ROUTING_STEPS, VALIDATION_MAX_ATTEMPTS

logger = logging.getLogger(__name__)


class GraphState(TypedDict, total=False):
    spec: dict[str, Any]
    workspace_dir: str
    service_url: str
    sandbox: Any
    research_report: dict[str, Any] | None
    build_plan: dict[str, Any] | None
    written_files: list[str]
    critic_review: dict[str, Any] | None
    deploy_result: dict[str, Any] | None
    validation_result: dict[str, Any] | None
    current_node: str
    retry_count: int
    max_retries: int
    route_history: list[str]
    error_history: list[str]
    pending_feedback: list[str]
    last_handoff: dict[str, Any]
    handoff_history: list[dict[str, Any]]
    final_status: str
    validator_enabled: bool
    critic_fail_streak: int
    critic_total_failures: int
    critic_last_issue_fingerprint: str
    critic_same_issue_streak: int
    coder_made_changes: bool
    coder_no_change_streak: int
    validation_failure_streak: int
    validation_attempts_used: int
    validation_max_attempts: int
    max_routing_steps: int


def _collect_written_files(workspace_dir: str) -> list[str]:
    paths = []
    root = Path(workspace_dir)
    for p in root.rglob("*"):
        if p.is_file() and "__pycache__" not in p.parts:
            try:
                paths.append(str(p.relative_to(root)))
            except Exception:
                paths.append(str(p))
    return paths


def _workspace_fingerprint(workspace_dir: str) -> str:
    """Hash of (path, size, mtime) for all non-cache files — detects zero-change coder passes."""
    import hashlib
    root = Path(workspace_dir)
    parts = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and "__pycache__" not in p.parts:
            try:
                stat = p.stat()
                parts.append(f"{p.relative_to(root)}:{stat.st_size}:{stat.st_mtime_ns}")
            except Exception:
                pass
    digest = hashlib.md5("\n".join(parts).encode(), usedforsecurity=False).hexdigest()
    return digest


class PipelineGraph:
    @staticmethod
    def _dedupe_issues(issues: list[str]) -> list[str]:
        out: list[str] = []
        seen: set[str] = set()
        for issue in issues or []:
            text = " ".join(str(issue).split()).strip()
            key = text.lower()
            if not key or key in seen:
                continue
            seen.add(key)
            out.append(text)
        return out

    @staticmethod
    def _issue_fingerprint(issues: list[str]) -> str:
        normalized = sorted({" ".join(str(i).split()).strip().lower() for i in (issues or []) if str(i).strip()})
        return "||".join(normalized)[:1200]

    def __init__(self):
        self.app = None
        if LANGGRAPH_AVAILABLE:
            graph = StateGraph(GraphState)
            graph.add_node("researcher", self._run_researcher)
            graph.add_node("architect", self._run_architect)
            graph.add_node("coder", self._run_coder)
            graph.add_node("critic", self._run_critic)
            graph.add_node("devops", self._run_devops)
            graph.add_node("validator", self._run_validator)

            graph.add_edge(START, "researcher")
            graph.add_edge("researcher", "architect")
            graph.add_edge("architect", "coder")
            graph.add_edge("coder", "critic")

            graph.add_conditional_edges(
                "critic",
                self._route_after_critic,
                {"coder": "coder", "devops": "devops", "architect": "architect", "done": END},
            )
            graph.add_conditional_edges(
                "devops",
                self._route_after_devops,
                {"coder": "coder", "devops": "devops", "architect": "architect", "validator": "validator", "done": END},
            )
            graph.add_conditional_edges(
                "validator",
                self._route_after_validator,
                {"architect": "architect", "done": END},
            )

            self.app = graph.compile()
        else:
            logger.warning("langgraph not installed; using internal fallback loop.")

    def run(self, initial_state: GraphState) -> GraphState:
        if self.app is not None:
            invoke_config = {"recursion_limit": int(initial_state.get("max_routing_steps", PIPELINE_MAX_ROUTING_STEPS))}
            return self.app.invoke(initial_state, config=invoke_config)

        # Fallback deterministic state-machine runner (keeps same routing contract)
        state = dict(initial_state)
        node = "researcher"
        for _ in range(int(state.get("max_routing_steps", PIPELINE_MAX_ROUTING_STEPS))):
            if node == "researcher":
                state = self._run_researcher(state)
                node = "architect"
            elif node == "architect":
                state = self._run_architect(state)
                node = "coder"
            elif node == "coder":
                state = self._run_coder(state)
                node = "critic"
            elif node == "critic":
                state = self._run_critic(state)
                node = self._route_after_critic(state)
            elif node == "devops":
                state = self._run_devops(state)
                node = self._route_after_devops(state)
            elif node == "validator":
                state = self._run_validator(state)
                route = self._route_after_validator(state)
                if route == "done":
                    break
                node = route
            elif node == "done":
                break
            else:
                raise RuntimeError(f"Unknown graph node: {node}")
            if node == "done":
                break
        return state

    @staticmethod
    def _classify_issue_type(reason: str, details: str = "") -> str:
        text = f"{reason} {details}".lower()
        if any(k in text for k in ("syntax", "import", "module", "typeerror", "nameerror")):
            return "syntax"
        if any(k in text for k in ("docker", "compose", "image", "build", "container")):
            return "deploy"
        if any(k in text for k in ("timeout", "connection", "refused", "runtime", "startup")):
            return "runtime"
        if any(k in text for k in ("validation", "exploit", "flag", "vuln", "payload")):
            return "exploitability"
        return "design"

    def _set_handoff(
        self,
        state: GraphState,
        *,
        reason: str,
        details: str,
        suggested_scope: str,
        change_budget_hint: str = "small",
    ) -> None:
        handoff = {
            "reason": reason,
            "issue_type": self._classify_issue_type(reason, details),
            "evidence": (details or "")[:600],
            "suggested_scope": suggested_scope,
            "change_budget_hint": change_budget_hint,
        }
        state["last_handoff"] = handoff
        state.setdefault("handoff_history", []).append(handoff)

    def _run_researcher(self, state: GraphState) -> GraphState:
        if cb := state.get("status_callback"): cb("researcher")
        logger.info("[GRAPH] step=researcher | intent=collect_research | retry=%s/%s", state.get("retry_count", 0), state.get("max_retries", 3))
        agent = ResearcherAgent(
            state["spec"],
            sandbox=state.get("sandbox"),
            handoff=state.get("last_handoff") or {},
        )
        report = agent.run()
        state["research_report"] = report.__dict__
        state.setdefault("route_history", []).append("researcher")
        state["current_node"] = "researcher"
        return state

    def _run_architect(self, state: GraphState) -> GraphState:
        if cb := state.get("status_callback"): cb("architect")
        logger.info("[GRAPH] step=architect | intent=build_plan | feedback_items=%s", len(state.get("pending_feedback") or []))
        from agents.contracts import ResearchReport

        rr = state.get("research_report") or {}
        report = ResearchReport(**rr) if isinstance(rr, dict) else rr
        # On retries, pass current workspace files so Architect knows what exists on disk.
        workspace_files = state.get("written_files") or []
        agent = ArchitectAgent(
            state["spec"],
            research_report=report,
            feedback=state.get("pending_feedback") or [],
            handoff=state.get("last_handoff") or {},
            previous_plan=state.get("build_plan") or {},
            workspace_files=workspace_files,
        )
        plan = agent.run()
        state["build_plan"] = plan.__dict__
        state.setdefault("route_history", []).append("architect")
        state["current_node"] = "architect"
        return state

    def _run_coder(self, state: GraphState) -> GraphState:
        if cb := state.get("status_callback"): cb("coder")
        logger.info("[GRAPH] step=coder | intent=implement_plan | feedback_items=%s", len(state.get("pending_feedback") or []))
        from agents.contracts import BuildPlan

        bp = state.get("build_plan") or {}
        plan = BuildPlan(**bp) if isinstance(bp, dict) else bp

        # Snapshot workspace before coder runs so we can detect zero-change passes
        pre_fingerprint = _workspace_fingerprint(state["workspace_dir"])

        agent = CoderAgent(
            plan=plan,
            sandbox=state.get("sandbox"),
            feedback=state.get("pending_feedback") or [],
            handoff=state.get("last_handoff") or {},
            workspace_dir=state.get("workspace_dir"),
            spec=state.get("spec") or {},
        )
        _ = agent.run()
        # Coder consumed the currently queued feedback for this pass.
        state["pending_feedback"] = []
        state["written_files"] = _collect_written_files(state["workspace_dir"])

        post_fingerprint = _workspace_fingerprint(state["workspace_dir"])
        changed = (pre_fingerprint != post_fingerprint)
        state["coder_made_changes"] = changed

        if not changed:
            streak = int(state.get("coder_no_change_streak", 0)) + 1
            state["coder_no_change_streak"] = streak
            state["pending_feedback"] = [
                "You made no file changes. You must call write_file or patch_file to implement your plan that you just created before finishing."
            ]
            logger.info(
                "[GRAPH] node=coder | files_written=%s | changed=False | no_change_streak=%s",
                len(state["written_files"]),
                streak,
            )
        else:
            state["coder_no_change_streak"] = 0
            logger.info(
                "[GRAPH] node=coder | files_written=%s | changed=True",
                len(state["written_files"]),
            )

        state.setdefault("route_history", []).append("coder")
        state["current_node"] = "coder"
        return state

    def _run_critic(self, state: GraphState) -> GraphState:
        if cb := state.get("status_callback"): cb("critic")
        logger.info("[GRAPH] step=critic | intent=pre_deploy_review")
        from agents.contracts import BuildPlan

        bp = state.get("build_plan") or {}
        plan = BuildPlan(**bp) if isinstance(bp, dict) else bp
        agent = CriticAgent(workspace_dir=state["workspace_dir"], plan=plan)
        review = agent.run()
        state["critic_review"] = review.__dict__
        if not review.passed:
            unique_issues = self._dedupe_issues(review.issues)
            state["pending_feedback"] = unique_issues
            state.setdefault("error_history", []).extend(unique_issues[:5])
            state["critic_fail_streak"] = int(state.get("critic_fail_streak", 0)) + 1
            state["critic_total_failures"] = int(state.get("critic_total_failures", 0)) + 1
            top_issues = unique_issues[:3]

            fingerprint = self._issue_fingerprint(unique_issues)
            if fingerprint and fingerprint == state.get("critic_last_issue_fingerprint", ""):
                state["critic_same_issue_streak"] = int(state.get("critic_same_issue_streak", 0)) + 1
            else:
                state["critic_same_issue_streak"] = 1 if fingerprint else 0
                state["critic_last_issue_fingerprint"] = fingerprint
            if int(state.get("critic_total_failures", 0)) >= CRITIC_MAX_TOTAL_FAILURES:
                details = (
                    f"Critic stalled after {state.get('critic_total_failures', 0)} failed review cycles.\n"
                    f"Top blockers:\n{chr(10).join(top_issues)}"
                )
                state["final_status"] = "critic_stalled"
                state.setdefault("error_history", []).append(
                    f"critic_stalled_after_{state.get('critic_total_failures', 0)}_failures"
                )
                self._set_handoff(
                    state,
                    reason="critic_stalled",
                    details=details,
                    suggested_scope="targeted_patch",
                    change_budget_hint="small",
                )
                logger.warning(
                    "[GRAPH] node=critic | stalled=true | total_failures=%s | max_total_failures=%s",
                    state.get("critic_total_failures", 0),
                    CRITIC_MAX_TOTAL_FAILURES,
                )
            else:
                self._set_handoff(
                    state,
                    reason="critic_blocking_issues",
                    details="\n".join(top_issues),
                    suggested_scope="targeted_patch",
                    change_budget_hint="small",
                )
            logger.info("[GRAPH] node=critic | passed=false | issues=%s", len(review.issues))
        else:
            state["critic_fail_streak"] = 0
            state["critic_same_issue_streak"] = 0
            state["critic_last_issue_fingerprint"] = ""
            state["pending_feedback"] = []
            state["last_handoff"] = {}
            logger.info("[GRAPH] node=critic | passed=true")
        state.setdefault("route_history", []).append("critic")
        state["current_node"] = "critic"
        return state

    def _run_devops(self, state: GraphState) -> GraphState:
        if cb := state.get("status_callback"): cb("devops")
        logger.info("[GRAPH] step=devops | intent=build_and_deploy")
        agent = DevOpsAgent(
            spec=state["spec"],
            service_url=state["service_url"],
            sandbox=state.get("sandbox"),
            handoff=state.get("last_handoff") or {},
        )
        result = agent.run()
        state["deploy_result"] = result.__dict__
        if not result.success:
            err = result.error or result.details
            state.setdefault("error_history", []).append(err)
            state["pending_feedback"] = [err]
            self._set_handoff(
                state,
                reason="devops_deploy_failure",
                details=err,
                suggested_scope="targeted_patch",
                change_budget_hint="small",
            )
            logger.info("[GRAPH] node=devops | success=false | error=%s", err[:220])
        else:
            state["last_handoff"] = {}
            logger.info("[GRAPH] node=devops | success=true | service_url=%s", result.service_url)
        state.setdefault("route_history", []).append("devops")
        state["current_node"] = "devops"
        return state

    def _run_validator(self, state: GraphState) -> GraphState:
        if cb := state.get("status_callback"): cb("validator")
        used = int(state.get("validation_attempts_used", 0)) + 1
        max_attempts = int(state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS))
        state["validation_attempts_used"] = used
        state["validation_max_attempts"] = max_attempts
        logger.info(
            "[GRAPH] step=validator | intent=validate_exploitability | attempt=%s/%s",
            used,
            max_attempts,
        )
        agent = ValidatorAgent(
            spec=state["spec"],
            workspace_dir=state["workspace_dir"],
            service_url=state["service_url"],
            sandbox=state.get("sandbox"),
            handoff=state.get("last_handoff") or {},
        )
        result = agent.run()
        state["validation_result"] = result.__dict__
        if not result.passed:
            state.setdefault("error_history", []).append(result.details)
            state["pending_feedback"] = [result.fix_report or result.details]
            state["retry_count"] = int(state.get("retry_count", 0)) + 1
            state["validation_failure_streak"] = int(state.get("validation_failure_streak", 0)) + 1
            self._set_handoff(
                state,
                reason="validation_failed",
                details=result.fix_report or result.details,
                suggested_scope="targeted_patch",
                change_budget_hint="small",
            )
            logger.info(
                "[GRAPH] node=validator | passed=false | attempt=%s/%s | retry_count=%s/%s",
                state.get("validation_attempts_used", 0),
                state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS),
                state.get("retry_count", 0),
                state.get("max_retries", 3),
            )
        else:
            state["validation_failure_streak"] = 0
            state["last_handoff"] = {}
            logger.info(
                "[GRAPH] node=validator | passed=true | found_flag=%s | attempt=%s/%s",
                result.found_flag,
                state.get("validation_attempts_used", 0),
                state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS),
            )
        state.setdefault("route_history", []).append("validator")
        state["current_node"] = "validator"
        return state

    def _route_after_critic(self, state: GraphState) -> Literal["coder", "devops", "architect", "done"]:
        if state.get("final_status") == "critic_stalled":
            logger.info("[GRAPH] route=critic->done (critic stalled)")
            return "done"

        review = state.get("critic_review") or {}
        passed = bool(review.get("passed", False))

        if not passed:
            # ── flag_unreachable blocker filter ───────────────────────────────
            # The LLM critic classifies each blocker with a type. "flag_unreachable"
            # blockers are only valid for direct-response labs. For blind/oracle labs
            # the flag is intentionally never in a response. The critic's prompt tells
            # it not to use this type for those labs, but if it does anyway we drop it
            # here using the structured type field — no keyword matching needed.
            review_data = state.get("critic_review") or {}
            llm_issues = review_data.get("llm_issues") or []
            llm_blocker_types = review_data.get("llm_blocker_types") or []
            workspace_dir = state.get("workspace_dir", "")
            has_solve_script = any(
                Path(workspace_dir, name).exists()
                for name in ("solve.py", "exploit.py", "solve.sh", "exploit.sh", "pwn.py")
            ) if workspace_dir else False
            if has_solve_script and llm_issues and llm_blocker_types and len(llm_issues) == len(llm_blocker_types):
                filtered_pairs = [
                    (issue, btype)
                    for issue, btype in zip(llm_issues, llm_blocker_types)
                    if btype != "flag_unreachable"
                ]
                if len(filtered_pairs) < len(llm_issues):
                    dropped = len(llm_issues) - len(filtered_pairs)
                    logger.info("[GRAPH] route=critic: dropped %s flag_unreachable blocker(s) (solve script proves exploitability)", dropped)
                    det_issues = review_data.get("deterministic_issues") or []
                    kept_llm = [i for i, _ in filtered_pairs]
                    state["pending_feedback"] = [*det_issues, *kept_llm]
                    if not state["pending_feedback"]:
                        logger.info("[GRAPH] route=critic->devops (all blockers dropped — solve script proves exploitability)")
                        return "devops"
            # ─────────────────────────────────────────────────────────────────

            # Structural issues the Coder cannot fix — route straight to Architect.
            # These indicate the BuildPlan itself is wrong, not the implementation.
            issues_text = " ".join(state.get("pending_feedback") or []).lower()
            _DESIGN_SIGNALS = (
                "vulnerability sink not present",
                "sink not present",
                "no exploit path",
                "flag is completely unreachable",
                "flag unreachable",
                "no code path",
                "vulnerability is not present",
                "vulnerability described in the plan is provably not present",
            )
            if any(sig in issues_text for sig in _DESIGN_SIGNALS):
                self._set_handoff(
                    state,
                    reason="critic_design_issue",
                    details="\n".join((state.get("pending_feedback") or [])[:3]),
                    suggested_scope="plan_refresh",
                    change_budget_hint="medium",
                )
                logger.info("[GRAPH] route=critic->architect (design-level issue detected, skipping coder retries)")
                return "architect"

            # Zero-change detection: bounce coder up to 3 times, then give up
            if state.get("coder_made_changes") is False:
                streak = int(state.get("coder_no_change_streak", 0))
                if streak >= 3:
                    state["final_status"] = "coder_no_change_limit"
                    state.setdefault("error_history", []).append(
                        f"coder_no_change_limit: coder made zero file changes {streak} times in a row"
                    )
                    self._set_handoff(
                        state,
                        reason="coder_no_change_limit",
                        details=f"Coder made zero file changes {streak} times in a row. Giving up.",
                        suggested_scope="plan_refresh",
                        change_budget_hint="medium",
                    )
                    logger.info("[GRAPH] route=critic->done (coder no-change limit reached, streak=%s)", streak)
                    return "done"
                logger.info("[GRAPH] route=critic->coder (bounce: no changes made, streak=%s/3)", streak)
                return "coder"

            # Repeated same issue streak → architect for plan redesign
            if int(state.get("critic_same_issue_streak", 0)) >= 3:
                self._set_handoff(
                    state,
                    reason="critic_repeated_same_issues",
                    details="\n".join((state.get("pending_feedback") or [])[:3]),
                    suggested_scope="plan_refresh",
                    change_budget_hint="medium",
                )
                logger.info(
                    "[GRAPH] route=critic->architect (repeated same issues) | streak=%s",
                    state.get("critic_same_issue_streak", 0),
                )
                return "architect"

        route = "devops" if passed else "coder"
        logger.info("[GRAPH] route=critic->%s", route)
        return route

    def _route_after_devops(self, state: GraphState) -> Literal["coder", "devops", "architect", "validator", "done"]:
        result = state.get("deploy_result") or {}
        if result.get("success"):
            if not state.get("validator_enabled", True):
                state["final_status"] = "success"
                logger.info("[GRAPH] route=devops->done (validator disabled)")
                return "done"
            logger.info("[GRAPH] route=devops->validator")
            return "validator"
        error = (result.get("error") or result.get("details") or "").lower()
        _CODE_ERROR_SIGNALS = (
            # Missing dependency / import errors (any language)
            "cannot find module", "no module named", "modulenotfounderror",
            "importerror", "unresolved import", "undefined:", "no such file",
            # General code/syntax errors
            "syntax", "import", "module",
            # Runtime crashes surfaced from docker logs
            "referenceerror", "typeerror", "nameerror",
            "panic:", "traceback", "exception in thread",
            "container crash",
        )
        if any(sig in error for sig in _CODE_ERROR_SIGNALS):
            self._set_handoff(
                state,
                reason="devops_detected_code_error",
                details=result.get("error") or result.get("details") or "",
                suggested_scope="targeted_patch",
                change_budget_hint="small",
            )
            logger.info("[GRAPH] route=devops->coder")
            return "coder"
        if "dockerfile" in error or "build" in error or "image" in error:
            self._set_handoff(
                state,
                reason="devops_detected_build_error",
                details=result.get("error") or result.get("details") or "",
                suggested_scope="targeted_patch",
                change_budget_hint="small",
            )
            # Build failures usually require source/config edits, which DevOps
            # cannot perform with its tool set. Route back to Coder for fixes.
            logger.info("[GRAPH] route=devops->coder")
            return "coder"
        self._set_handoff(
            state,
            reason="devops_detected_design_mismatch",
            details=result.get("error") or result.get("details") or "",
            suggested_scope="plan_refresh",
            change_budget_hint="medium",
        )
        logger.info("[GRAPH] route=devops->architect")
        return "architect"

    def _route_after_validator(self, state: GraphState) -> Literal["architect", "done"]:
        result = state.get("validation_result") or {}
        if result.get("passed"):
            state["final_status"] = "success"
            logger.info(
                "[GRAPH] route=validator->done (passed) | terminal_reason=passed | attempts=%s/%s",
                state.get("validation_attempts_used", 0),
                state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS),
            )
            return "done"

        attempts_used = int(state.get("validation_attempts_used", 0))
        max_attempts = int(state.get("validation_max_attempts", VALIDATION_MAX_ATTEMPTS))
        if attempts_used >= max_attempts:
            state["final_status"] = "validation_failed"
            logger.info(
                "[GRAPH] route=validator->done (max validation attempts reached) | terminal_reason=failed_after_max_attempts | attempts=%s/%s",
                attempts_used,
                max_attempts,
            )
            return "done"

        self._set_handoff(
            state,
            reason="validation_plan_refresh_recommended",
            details=(
                "Validation failed on the current build. Apply a targeted structural fix and retry one more time. "
                "Details: " + result.get("details", "")
            ),
            suggested_scope="plan_refresh",
            change_budget_hint="medium",
        )
        logger.info(
            "[GRAPH] route=validator->architect (retry available) | attempts=%s/%s",
            attempts_used,
            max_attempts,
        )
        return "architect"
