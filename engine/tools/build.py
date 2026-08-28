"""
tools/build.py — Build & Package Tools.

Runs npm/pip installs and arbitrary bash commands inside the Docker sandbox.
"""

import logging
import re
import subprocess
from typing import Optional

logger = logging.getLogger(__name__)

# npm lines that are noise, not errors
_NPM_NOISE_RE = re.compile(
    r'^npm warn'
    r'|^npm notice'
    r'|^\s*deprecated'
    r'|^added \d+ package'
    r'|^found \d+ vulnerabilit'
    r'|^up to date'
    r'|^audited \d+'
    r'|^Run `npm audit',
    re.IGNORECASE,
)

_NPM_ERROR_KEYWORDS = ['npm err', 'err!', 'error', 'failed', 'etarget', 'eresolve', 'enoent']


def _filter_npm_output(raw: str) -> str:
    """
    Strip npm warning/notice noise, keep errors and final status.
    Falls back to last 15 lines if no errors found.
    """
    lines = raw.splitlines()
    clean = [l for l in lines if not _NPM_NOISE_RE.match(l.strip())]

    error_lines = [l for l in clean if any(kw in l.lower() for kw in _NPM_ERROR_KEYWORDS)]

    if error_lines:
        tail = clean[-5:] if len(clean) > 5 else clean
        combined = error_lines[:15] + [l for l in tail if l not in error_lines]
        return "\n".join(combined[:20])

    # No errors — return last few clean lines (summary)
    return "\n".join(clean[-10:]) if clean else raw[-500:]


def _run_in_sandbox(cmd: str, sandbox, timeout: int = 60) -> str:
    """Execute a command in the DockerSandbox and return output."""
    try:
        return sandbox.execute_bash(cmd)
    except Exception as e:
        return f"ERROR: sandbox execution failed: {e}"


def run_bash(command: str, sandbox=None) -> str:
    """Run a bash command inside the sandbox."""
    if sandbox is None:
        return "ERROR: run_bash requires a sandbox. Use write_file/docker_up instead."
    return _run_in_sandbox(command, sandbox)


def npm_install(packages: str, cwd: str = ".", sandbox=None) -> str:
    """Install npm package(s). packages can be a space-separated list."""
    cmd = f"cd {cwd} && npm install {packages} --no-audit --no-fund 2>&1"
    raw = run_bash(cmd, sandbox)
    if raw.startswith("ERROR:"):
        return raw
    filtered = _filter_npm_output(raw)
    # Prefix success/failure clearly
    has_error = any(kw in filtered.lower() for kw in _NPM_ERROR_KEYWORDS)
    prefix = "[npm_install FAILED]\n" if has_error else "OK: npm install complete\n"
    return prefix + filtered


def npm_init(cwd: str = ".", sandbox=None) -> str:
    """Run npm init -y in the given directory."""
    cmd = f"cd {cwd} && npm init -y 2>&1"
    return run_bash(cmd, sandbox)


def pip_install(packages: str, sandbox=None) -> str:
    """Install Python package(s) via pip. packages can be space-separated."""
    cmd = f"pip install {packages} --quiet 2>&1"
    raw = run_bash(cmd, sandbox)
    if raw.startswith("ERROR:"):
        return raw
    # pip is already quiet; just flag failures clearly
    error_lines = [l for l in raw.splitlines() if 'error' in l.lower() or 'failed' in l.lower()]
    if error_lines:
        return f"[pip_install FAILED]\n" + "\n".join(error_lines[:10])
    return f"OK: pip install complete\n{raw[-300:]}"


def check_installed(package: str, tool: str = "npm", sandbox=None) -> str:
    """Check whether an npm or pip package is already installed."""
    if tool == "npm":
        cmd = f"npm list {package} --depth=0 2>&1"
    elif tool == "pip":
        cmd = f"pip show {package} 2>&1"
    else:
        return f"ERROR: Unknown tool '{tool}'. Use 'npm' or 'pip'."
    return run_bash(cmd, sandbox)
