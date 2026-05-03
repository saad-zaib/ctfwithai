"""
tools/docker_tools.py — Docker Tools.

Uses the `docker` Python SDK (docker-py) for container management.
Falls back to subprocess for compose operations (docker-py doesn't support compose v2).

All paths are resolved relative to the lab workspace (same as filesystem.py).
"""

import logging
import re
import subprocess
from pathlib import Path

import docker as docker_sdk
import docker.errors

logger = logging.getLogger(__name__)
_client: docker_sdk.DockerClient | None = None

# Workspace — mirrors filesystem.py; set via set_workspace() in agent init
_WORKSPACE: Path = Path("/tmp/ctf_workspace")

# Flag — injected into compose env so every lab container gets the real flag
_FLAG: str = ""


def set_workspace(path: str):
    """Called by the agent to set the active lab workspace directory."""
    global _WORKSPACE
    _WORKSPACE = Path(path)


def set_flag(flag: str):
    """Called by orchestrator to inject the real flag into compose environment."""
    global _FLAG
    _FLAG = flag


def _resolve(path: str) -> Path:
    """Resolve a relative path against the lab workspace."""
    p = Path(path)
    if not p.is_absolute():
        ws_parts = list(_WORKSPACE.parts)
        p_parts = list(p.parts)
        max_n = min(len(ws_parts), len(p_parts))
        strip_n = 0
        for n in range(max_n, 0, -1):
            left = tuple(part.lower() for part in p_parts[:n])
            right = tuple(part.lower() for part in ws_parts[-n:])
            if left == right:
                strip_n = n
                break
        if strip_n:
            p = Path(*p_parts[strip_n:]) if len(p_parts) > strip_n else Path(".")
        p = _WORKSPACE / p
    return p.resolve()


def _get_client() -> docker_sdk.DockerClient:
    global _client
    if _client is None:
        _client = docker_sdk.from_env()
    return _client


def _strip_docker_warnings(output: str) -> str:
    """Remove non-critical Docker/compose warnings that waste LLM iterations."""
    if not output:
        return output
    ignore_patterns = [
        "the attribute `version` is obsolete",
        "the attribute 'version' is obsolete",
        "version is obsolete",
        "WARN[",
        'level=warning msg=',
    ]
    lines = output.splitlines()
    filtered = []
    for line in lines:
        lower = line.lower().strip()
        if any(pat.lower() in lower for pat in ignore_patterns):
            continue
        if 'level=warning' in lower:
            continue
        filtered.append(line)
    result = "\n".join(filtered).strip()
    return result if result else "(no output)"


# ── Build log noise patterns (progress lines, not errors) ──────────────────
_BUILD_NOISE_RE = re.compile(
    r'^#\d+\s+\['
    r'|^#\d+\s+DONE'
    r'|^#\d+\s+CACHED'
    r'|^#\d+\s+exporting'
    r'|^#\d+\s+transferring'
    r'|^#\d+\s+resolving'
    r'|^#\d+\s+sha256:'
    r'|^\s*=>'
    r'|^---'
)

# Error signal keywords for build logs
_BUILD_ERROR_KEYWORDS = [
    'error', 'failed', 'cannot', 'not found', 'no such',
    'npm err', 'err!', 'etarget', 'eresolve', 'enoent',
    'modulenotfounderror', 'no module named', 'could not find',
    'syntaxerror', 'syntax error', 'permission denied',
    'copy failed', 'add failed', 'run failed',
]


def _extract_build_errors(log_lines: list[str]) -> str:
    """
    Extract only meaningful error lines from Docker build output.
    Strips layer progress noise, keeps errors + last few context lines.
    Falls back to last 15 lines if no error patterns match.
    """
    # Filter out pure noise lines
    meaningful = [l for l in log_lines if not _BUILD_NOISE_RE.match(l.strip())]

    # Find lines with error signals
    error_lines = [
        l for l in meaningful
        if any(kw in l.lower() for kw in _BUILD_ERROR_KEYWORDS)
    ]

    if error_lines:
        # Return error lines + last 5 meaningful lines for context
        tail = meaningful[-5:] if len(meaningful) > 5 else meaningful
        combined = error_lines[:15] + [l for l in tail if l not in error_lines]
        return "\n".join(combined[:20])

    # No error patterns matched — return last 15 meaningful lines as fallback
    return "\n".join(meaningful[-15:]) if meaningful else "\n".join(log_lines[-15:])


def _diagnose_failed_container(lab_id_hint: str = "") -> str:
    """
    Auto-diagnose a failed container after docker_up fails.
    Runs docker ps -a to find the failed container, then pulls its logs.
    Returns a structured diagnostic string.
    """
    try:
        client = _get_client()

        # Find recently exited or created containers matching the lab
        filters = {}
        if lab_id_hint:
            filters["name"] = lab_id_hint

        containers = client.containers.list(
            all=True,
            filters=filters,
            limit=5,
        )

        if not containers:
            # Fallback: get any recently stopped containers
            containers = client.containers.list(all=True, limit=5)

        if not containers:
            return "(no containers found to diagnose)"

        diagnostics = []
        for c in containers:
            status = c.status  # "exited", "running", "created", etc.
            exit_code = c.attrs.get("State", {}).get("ExitCode", "?")
            name = c.name

            try:
                logs = c.logs(tail=30, timestamps=False).decode("utf-8", errors="replace")
                # Extract meaningful log lines (skip empty, timestamps)
                log_lines = [l.strip() for l in logs.splitlines() if l.strip()]
                error_log_lines = [
                    l for l in log_lines
                    if any(kw in l.lower() for kw in _BUILD_ERROR_KEYWORDS)
                ] or log_lines[-10:]  # fallback to last 10 lines
                log_summary = "\n  ".join(error_log_lines[-10:])
            except Exception:
                log_summary = "(could not retrieve logs)"

            diagnostics.append(
                f"Container: {name} | Status: {status} | Exit code: {exit_code}\n"
                f"Last log output:\n  {log_summary}"
            )

        return "\n\n".join(diagnostics)

    except Exception as e:
        return f"(auto-diagnosis failed: {e})"


def _run_compose(cmd: list[str], cwd: str, lab_id_hint: str = "") -> str:
    resolved_cwd = _resolve(cwd)
    if resolved_cwd.is_file():
        resolved_cwd = resolved_cwd.parent

    import os
    env = os.environ.copy()
    env["BUILDKIT_PROGRESS"] = "plain"
    if _FLAG:
        env["FLAG"] = _FLAG

    is_up_cmd = "up" in cmd

    for binary in [["docker", "compose"], ["docker-compose"]]:
        try:
            current_cmd = list(cmd)
            if binary == ["docker", "compose"]:
                current_cmd = ["--progress=plain"] + current_cmd

            # Use a longer timeout for 'up' — first run must pull images from Docker Hub
            compose_timeout = 400 if "up" in cmd else 120
            result = subprocess.run(
                binary + current_cmd,
                cwd=str(resolved_cwd),
                capture_output=True, text=True, timeout=compose_timeout,
                encoding="utf-8", errors="replace",
                env=env
            )
            if result.returncode != 0 and "unknown command" in result.stderr:
                continue

            if result.returncode != 0:
                raw_output = (result.stdout + result.stderr).strip()
                all_lines = raw_output.splitlines()

                # Smart-extract the actual error from build noise
                extracted = _extract_build_errors(all_lines)

                error_msg = (
                    f"[docker_up FAILED] Exit code: {result.returncode}\n"
                    f"Root cause:\n{extracted}"
                )

                # If this was a `up` command, auto-diagnose the container
                if is_up_cmd:
                    container_diag = _diagnose_failed_container(lab_id_hint)
                    if container_diag and "(no containers" not in container_diag:
                        error_msg += f"\n\nContainer diagnosis:\n{container_diag}"

                return f"ERROR: {error_msg}"

            output = (result.stdout + result.stderr).strip()
            return _strip_docker_warnings(output) or "(no output)"

        except FileNotFoundError:
            continue

    return "ERROR: Neither 'docker compose' nor 'docker-compose' found in PATH"


def docker_build(context_path: str = ".") -> str:
    """Build a Docker image from the lab workspace directory."""
    try:
        client = _get_client()
        abs_path = str(_resolve(context_path))
        logger.info(f"[docker_build] Building from: {abs_path}")
        image, logs = client.images.build(
            path=abs_path,
            dockerfile="Dockerfile",
            rm=True,
            forcerm=True,
        )
        log_list = list(logs)
        last_lines = [l.get("stream", "") for l in log_list if l.get("stream")][-5:]
        return f"OK: Image built successfully: {image.id[:12]}\nFinal steps:\n{''.join(last_lines)}"

    except docker.errors.BuildError as e:
        all_log_lines = []
        if hasattr(e, 'build_log') and e.build_log:
            all_log_lines = [l.get('stream', '') for l in e.build_log if l.get('stream')]

        extracted = _extract_build_errors(all_log_lines) if all_log_lines else str(e)

        return (
            f"ERROR: [docker_build FAILED]\n"
            f"Root cause:\n{extracted}\n\n"
            f"Fix the file causing this error, then re-run docker_build."
        )

    except Exception as e:
        return f"ERROR: [docker_build FAILED] Unexpected error: {type(e).__name__}: {e}"


def docker_up(compose_file: str = ".", lab_id: str = "") -> str:
    """Run docker compose up -d --build. Includes auto-diagnosis if startup fails."""
    # Tear down stale containers first (idempotent)
    teardown = _run_compose(["down", "--remove-orphans"], cwd=compose_file)
    logger.info(f"[docker_up] Pre-teardown: {teardown[:120]}")

    return _run_compose(
        ["up", "-d", "--build"],
        cwd=compose_file,
        lab_id_hint=lab_id,
    )


def docker_down(compose_file: str = ".") -> str:
    """Stop and remove containers defined in docker-compose.yml."""
    return _run_compose(["down", "--remove-orphans"], cwd=compose_file)


def docker_ps(filter_name: str = "") -> str:
    """List running Docker containers (optionally filtered by name)."""
    try:
        client = _get_client()
        filters = {"name": filter_name} if filter_name else {}
        containers = client.containers.list(filters=filters)
        if not containers:
            return "No running containers."
        rows = ["NAME                    STATUS      PORTS"]
        for c in containers:
            ports = ", ".join(
                f"{v[0]['HostPort']}->{k}" for k, v in (c.ports or {}).items() if v
            )
            rows.append(f"{c.name:<24} {c.status:<10} {ports}")
        return "\n".join(rows)
    except Exception as e:
        return f"ERROR: docker ps failed: {e}"


def docker_logs(container: str, tail: int = 50) -> str:
    """Fetch the last N lines of a container's logs."""
    try:
        client = _get_client()
        c = client.containers.get(container)
        logs = c.logs(tail=tail, timestamps=False).decode("utf-8", errors="replace")
        return logs.strip() if logs.strip() else "(no log output)"
    except docker_sdk.errors.NotFound:
        return f"ERROR: Container '{container}' not found"
    except Exception as e:
        return f"ERROR: docker logs failed: {e}"


def docker_exec(container: str, cmd: str) -> str:
    """Run a shell command inside a running container."""
    try:
        client = _get_client()
        c = client.containers.get(container)
        exit_code, output = c.exec_run(
            cmd=["sh", "-c", cmd],
            stdout=True,
            stderr=True,
        )
        text = output.decode("utf-8", errors="replace").strip()
        return f"Exit {exit_code}:\n{text}" if text else f"Exit {exit_code}: (no output)"
    except docker_sdk.errors.NotFound:
        return f"ERROR: Container '{container}' not found"
    except Exception as e:
        return f"ERROR: docker exec failed: {e}"


def docker_inspect(container: str) -> str:
    """Get the IP address and exposed ports of a container."""
    try:
        client = _get_client()
        c = client.containers.get(container)
        networks = c.attrs.get("NetworkSettings", {}).get("Networks", {})
        ip = next(
            (v["IPAddress"] for v in networks.values() if v.get("IPAddress")), "N/A"
        )
        ports = c.ports
        return f"Container: {c.name}\nStatus: {c.status}\nIP: {ip}\nPorts: {ports}"
    except docker_sdk.errors.NotFound:
        return f"ERROR: Container '{container}' not found"
    except Exception as e:
        return f"ERROR: docker inspect failed: {e}"
