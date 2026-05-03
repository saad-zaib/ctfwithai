"""
tools/network.py — Network & Health Tools.

Provides HTTP client with session persistence, multipart file uploads,
port scanning, and HTML noise stripping for token-efficient responses.
"""

import hashlib
import html as html_module
import json
import re
import socket
import time
import logging

import requests

logger = logging.getLogger(__name__)

_DEFAULT_TIMEOUT = 10  # seconds

# ── Session Persistence (ported from hacker_agent.py) ────────────────────────
# Cookies persist across http_request calls within one agent run.

_session: requests.Session | None = None


def reset_session():
    """Reset the HTTP session. Called at the start of each agent run."""
    global _session
    _session = requests.Session()


def _get_session() -> requests.Session:
    global _session
    if _session is None:
        _session = requests.Session()
    return _session


# ── HTML Noise Stripping (ported from hacker_agent.py) ───────────────────────

def _strip_response_noise(body: str) -> str:
    """Strip CSS, scripts, <head>, SVGs, and HTML boilerplate to save tokens.
    
    Much more thorough than a simple tag stripper — handles React bundles,
    framework output, and embedded assets.
    """
    # Remove <style>...</style> blocks
    body = re.sub(r'<style[^>]*>.*?</style>', '', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove <script>...</script> blocks
    body = re.sub(r'<script[^>]*>.*?</script>', '', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove <head>...</head> (meta tags, link tags, etc.)
    body = re.sub(r'<head[^>]*>.*?</head>', '', body, flags=re.DOTALL | re.IGNORECASE)
    # Remove HTML comments
    body = re.sub(r'<!--.*?-->', '', body, flags=re.DOTALL)
    # Remove SVG blocks (React/Next.js icons)
    body = re.sub(r'<svg[^>]*>.*?</svg>', '[SVG]', body, flags=re.DOTALL | re.IGNORECASE)
    # Strip ALL HTML tags but keep inner text
    body = re.sub(r'<[^>]+>', ' ', body)
    # Decode common HTML entities
    body = html_module.unescape(body)
    # Collapse excessive whitespace / newlines
    body = re.sub(r'\n\s*\n', '\n', body)
    body = re.sub(r'  +', ' ', body)
    return body.strip()


# ── HTTP Client ──────────────────────────────────────────────────────────────

def http_request(
    url: str,
    method: str = "GET",
    payload: dict | str | None = None,
    headers: dict | str | None = None,
    raw_body: str | None = None,
    file_content: str | None = None,
    file_name: str | None = None,
) -> str:
    """Make an HTTP request with session persistence and return status + body.

    Supports:
    - JSON payloads (dict)
    - Form-encoded bodies (raw_body string)
    - Multipart file uploads (file_content + file_name)
    - Persistent cookies across calls via requests.Session
    - Headers as dict or JSON string
    """
    method = method.upper()

    # Normalize headers: accept dict, JSON string, or "Key: Val | Key2: Val2"
    if isinstance(headers, str) and headers.strip():
        try:
            headers = json.loads(headers)
        except (json.JSONDecodeError, ValueError):
            parsed = {}
            for part in headers.split("|"):
                part = part.strip()
                if ": " in part:
                    k, v = part.split(": ", 1)
                    parsed[k.strip()] = v.strip()
            headers = parsed if parsed else {}
    elif not isinstance(headers, dict):
        headers = {}

    # Normalize payload: accept dict or form-encoded string
    if isinstance(payload, str) and payload.strip():
        # Treat string payload as raw form body
        if not raw_body:
            raw_body = payload
            payload = None

    session = _get_session()

    try:
        kwargs: dict = {
            "method": method,
            "url": url,
            "headers": headers,
            "timeout": _DEFAULT_TIMEOUT,
            "allow_redirects": True,
        }

        # Multipart file upload
        if file_content and file_name:
            kwargs["files"] = {"file": (file_name, file_content.encode("utf-8"))}
            if isinstance(payload, dict):
                kwargs["data"] = payload
        elif raw_body:
            kwargs["data"] = raw_body
        elif isinstance(payload, dict):
            kwargs["json"] = payload

        # Force identity encoding so server skips gzip — prevents empty body on Apache/PHP
        if "Accept-Encoding" not in headers:
            headers["Accept-Encoding"] = "identity"

        response = session.request(**kwargs)
        response.encoding = response.apparent_encoding or "utf-8"
        body = response.text[:3000]
        if '<html' in body.lower() or '<script' in body.lower() or '<style' in body.lower():
            body = _strip_response_noise(body)

        # Include cookie info for multi-step flow debugging
        cookie_info = ""
        if session.cookies:
            cookie_names = list(session.cookies.keys())[:5]
            cookie_info = f"\nCookies: {', '.join(cookie_names)}"

        return (
            f"HTTP {response.status_code}\n"
            f"Headers: {dict(response.headers)}\n"
            f"Body:\n{body}"
            f"{cookie_info}"
        )
    except requests.exceptions.ConnectionError:
        return f"ERROR: Could not connect to {url}"
    except requests.exceptions.Timeout:
        return f"ERROR: Request timed out after {_DEFAULT_TIMEOUT}s — {url}"
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


# ── Service Health Check ─────────────────────────────────────────────────────

def wait_for_service(url: str = "http://localhost:3000", timeout: int = 30) -> str:
    """Poll a URL until it returns HTTP 200, or until the timeout expires."""
    deadline = time.time() + timeout
    interval = 2
    attempt = 0
    while time.time() < deadline:
        attempt += 1
        try:
            r = requests.get(url, timeout=3)
            if r.status_code < 500:
                return f"OK: Service is up at {url} (HTTP {r.status_code}) after {attempt} attempts"
        except requests.exceptions.RequestException:
            pass
        time.sleep(interval)
    return f"TIMEOUT: Service did not become available at {url} within {timeout}s"


# ── TCP Connectivity Check ───────────────────────────────────────────────────

def check_connectivity(host: str, port: int) -> str:
    """Check if a TCP connection can be made to host:port."""
    try:
        with socket.create_connection((host, port), timeout=5):
            return f"OK: {host}:{port} is reachable"
    except (ConnectionRefusedError, socket.timeout, OSError) as e:
        return f"FAIL: {host}:{port} is NOT reachable — {e}"


# ── Port Scanning (ported from security_scanner.py) ──────────────────────────

def scan_ports(host: str = "localhost", ports: str = "") -> str:
    """Scan common ports on a host to find running services.

    Args:
        host: Hostname or IP to scan (default: localhost)
        ports: Comma-separated port list (default: common web/db ports)

    Returns:
        List of open ports.
    """
    if not ports:
        port_list = [22, 80, 443, 3000, 3306, 5000, 5432, 6379, 8000, 8080, 8443, 9000, 27017]
    else:
        try:
            port_list = [int(p.strip()) for p in ports.split(",") if p.strip().isdigit()]
        except ValueError:
            return "ERROR: Invalid port list format. Use comma-separated integers."

    open_ports = []
    for port in port_list:
        try:
            with socket.create_connection((host, port), timeout=1):
                open_ports.append(port)
        except (ConnectionRefusedError, socket.timeout, OSError):
            pass

    if not open_ports:
        return f"No open ports found on {host} in range {port_list}"

    lines = [f"Port {p}: OPEN" for p in open_ports]
    return f"Open ports on {host}:\n" + "\n".join(lines)
