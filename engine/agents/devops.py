from __future__ import annotations

from agents.contracts import DeployResult
from agents.runtime import ToolAgentRunner
from config import DEVOPS_MAX_ITERATIONS, MODEL_DEVOPS


def _is_tcp_lab(spec: dict) -> bool:
    """Return True if this lab uses a raw TCP server (not HTTP)."""
    framework = (spec.get("framework") or "").lower()
    vuln_type = (spec.get("vuln_type") or "").lower()
    category = (spec.get("category") or "").lower()
    return (
        framework == "python_script"
        or category in ("crypto", "network")
        or vuln_type.startswith("crypto_")
        or vuln_type.startswith("network_tcp")
        or vuln_type.startswith("network_protocol")
    )


def _summarize_deploy_evidence(tool_events: list[dict], tcp_lab: bool = False) -> tuple[bool, str]:
    if tcp_lab:
        # TCP/crypto labs: require docker_build + docker_up + (wait_for_service OR http_request)
        # The coder may generate a Flask/HTTP crypto lab instead of raw TCP; either is acceptable.
        required_tools = ("docker_build", "docker_up")
        optional_any = ("wait_for_service", "http_request")
    else:
        required_tools = ("docker_build", "docker_up", "wait_for_service", "http_request")
        optional_any = ()

    success_by_tool = {
        name: any(
            str(event.get("tool")) == name and not bool(event.get("is_error"))
            for event in tool_events
        )
        for name in required_tools
    }

    if not all(success_by_tool.values()):
        missing = [name for name, ok in success_by_tool.items() if not ok]
        return False, f"Missing successful deploy checks: {', '.join(missing)}"

    # For TCP/crypto labs, at least one of wait_for_service, http_request, or docker_exec must succeed
    if optional_any:
        # Also accept docker_exec with TCP_OK in output as proof of connectivity
        docker_exec_tcp_ok = any(
            str(event.get("tool")) == "docker_exec"
            and not bool(event.get("is_error"))
            and "TCP_OK" in str(event.get("output", ""))
            for event in tool_events
        )
        any_service_check = docker_exec_tcp_ok or any(
            any(
                str(event.get("tool")) == name and not bool(event.get("is_error"))
                for event in tool_events
            )
            for name in optional_any
        )
        if not any_service_check:
            return False, "Missing successful deploy checks: wait_for_service, http_request, or docker_exec TCP_OK (at least one required)"

    # Guard against late failures after all checks appeared successful.
    last_required_success_idx = -1
    for idx, event in enumerate(tool_events):
        name = str(event.get("tool"))
        if name in required_tools and not bool(event.get("is_error")):
            last_required_success_idx = idx

    if last_required_success_idx >= 0:
        later_errors = [
            event for event in tool_events[last_required_success_idx + 1 :]
            if bool(event.get("is_error"))
        ]
        if later_errors:
            # For TCP labs, a wait_for_service timeout is acceptable if http_request or docker_exec TCP_OK succeeded
            if tcp_lab:
                blocking_errors = [
                    e for e in later_errors
                    if str(e.get("tool")) != "wait_for_service"
                ]
            else:
                blocking_errors = later_errors
            if blocking_errors:
                tool = blocking_errors[0].get("tool")
                snippet = str(blocking_errors[0].get("output", ""))[:200]
                return False, f"Post-check failure after readiness: {tool}: {snippet}"

    return True, "Evidence checks passed (build/up/wait/http)."


class DevOpsAgent:
    def __init__(self, spec: dict, service_url: str, sandbox=None, handoff: dict | None = None):
        self.spec = spec
        self.service_url = service_url
        self.sandbox = sandbox
        self.handoff = handoff or {}

    def run(self) -> DeployResult:
        tcp_lab = _is_tcp_lab(self.spec)
        if tcp_lab:
            system_prompt = (
                "You are the DevOps agent. Build and run the lab containers. "
                "This lab uses a RAW TCP socket server (crypto or network challenge) — NOT HTTP. "
                "Mandatory sequence: docker_build → docker_up → wait_for_service → docker_logs. "
                "For wait_for_service: use 'tcp://localhost:PORT' with timeout=60 (gmpy2 startup is slow). "
                "Do NOT call http_request — the service speaks raw TCP, not HTTP. "
                "After wait_for_service succeeds, check docker_logs for startup errors. "
                "If wait_for_service times out but docker_logs shows the server is running (e.g. 'Server bound successfully'), "
                "use docker_exec to verify TCP directly: "
                "  docker_exec(container='lab_ID-app-1', cmd='python3 -c \"import socket; s=socket.create_connection((\\\\\"localhost\\\\\", PORT)); s.close(); print(\\\\\"TCP_OK\\\\\")\"') "
                "If docker_exec shows TCP_OK, the service is up and you may declare deployment complete."
            )
        else:
            system_prompt = (
                "You are the DevOps agent. Build and run the lab containers. "
                "Use docker_build, docker_up, wait_for_service, docker_logs, http_request. "
                "Mandatory sequence: docker_build → docker_up → wait_for_service → http_request. "
                "You MUST call http_request to verify a real HTTP response after wait_for_service — "
                "wait_for_service alone is NOT sufficient to declare deployment complete. "
                "Only after http_request returns a valid response may you return your summary."
            )
        runner = ToolAgentRunner(
            system_prompt=system_prompt,
            model=MODEL_DEVOPS,
            agent_label="devops_ai",
            tool_names=["docker_build", "docker_up", "wait_for_service", "docker_logs", "http_request", "docker_exec"],
            sandbox=self.sandbox,
            max_iterations=DEVOPS_MAX_ITERATIONS,
        )
        deploy_verb = "TCP connectivity" if tcp_lab else "HTTP responsiveness"
        result = runner.run(
            user_message=(
                f"Spec: {self.spec}\n"
                f"Service URL: {self.service_url}\n"
                f"Handoff envelope (advisory): {self.handoff}\n"
                f"Deploy now and validate {deploy_verb}."
            )
        )

        content = (result.get("content") or "").strip()
        tool_events = result.get("tool_events") or []
        runner_status = str(result.get("status") or "")

        evidence_ok, evidence_summary = _summarize_deploy_evidence(tool_events, tcp_lab=tcp_lab)
        success = evidence_ok and runner_status == "completed"

        details = content or "No deployment summary returned."
        if success:
            details = f"{details}\n\nDeploy evidence: {evidence_summary}"
            return DeployResult(
                success=True,
                service_url=self.service_url,
                details=details,
                error="",
            )

        # Extract the most informative error for routing.
        # docker_logs returns status=ok (it fetched logs successfully) but its
        # output may contain a fatal runtime crash — scan content too.
        last_error = next(
            (
                f"{event.get('tool')}: {str(event.get('output', ''))[:300]}"
                for event in reversed(tool_events)
                if bool(event.get("is_error"))
            ),
            "",
        )
        _CRASH_MARKERS = (
            "cannot find module", "error: cannot find", "no such file",
            "syntaxerror", "referenceerror", "typeerror",
            "importerror", "modulenotfounderror", "no module named",
            "error: failed to", "fatal error", "traceback (most recent",
            "exception in thread", "panic:", "undefined: ", "unresolved import",
        )
        crash_snippet = ""
        for event in reversed(tool_events):
            if str(event.get("tool")) == "docker_logs":
                log_out = str(event.get("output", ""))
                low = log_out.lower()
                if any(m in low for m in _CRASH_MARKERS):
                    for line in log_out.splitlines():
                        if any(m in line.lower() for m in _CRASH_MARKERS):
                            crash_snippet = line.strip()[:300]
                            break
                break
        error_detail = evidence_summary
        if crash_snippet:
            error_detail = f"{error_detail} | Container crash: {crash_snippet}"
        elif last_error:
            error_detail = f"{error_detail} | Last error: {last_error}"

        return DeployResult(
            success=False,
            service_url=self.service_url,
            details=details,
            error=error_detail,
        )
