"""
hacker_agent.py — Phase 4: Lightweight White-Box Validation Agent

A drop-in replacement for strix_validator.py. This agent:
  1. Reads ALL source files in the lab workspace to understand the code
  2. Identifies the vulnerability mechanism from the code itself
  3. Crafts a targeted exploit against the live service
  4. Confirms the flag can be retrieved

Loop-protection:
  - Hard ceiling of MAX_VALIDATOR_ITERATIONS (default 15) tool steps
  - Max 3 exploit attempts before graceful abort
  - Overall wall-clock timeout (default 120s)

Returns the same dict format as strix_validator so orchestrator.py is unaffected.
"""

import json
import logging
import os
import re
import time
import subprocess
from pathlib import Path
from typing import Optional

from llm.client import call_llm, wait_for_ollama, unload_ollama_model, probe_llm, _is_ollama
from config import VALIDATOR_MODEL

logger = logging.getLogger(__name__)

# ── Configuration ────────────────────────────────────────────────────────────

MAX_VALIDATOR_ITERATIONS = int(os.getenv("VALIDATOR_MAX_ITERATIONS", "20"))
VALIDATOR_TIMEOUT = int(os.getenv("VALIDATOR_TIMEOUT", "600"))
MAX_EXPLOIT_ATTEMPTS = 12


# ── Validation Strategy Categories ──────────────────────────────────────────
# Maps vulnerability types/patterns to validation strategies:
#   standard  – current HackerAgent loop (generic exploit cheatsheet works)
#   guided    – current loop + category-specific exploitation hints
#   auto_pass – sanity check only (CVE / version-based, validator can't PoC)

VALIDATION_STRATEGY = {
    "standard": [
        "sqli_union", "sqli_auth_bypass", "sqli_blind",
        "xss_reflected", "xss_stored",
        "cmdi", "ssti", "ssti_nunjucks",
        "ssrf", "idor", "idor_profile_access",
        "lfi", "path_traversal", "directory_listing",
        "nosqli_auth_bypass", "open_redirect",
        "xxe", "crlf_injection", "file_upload",
        "xpath_injection",
    ],
    "guided": [
        "deserialization", "prototype_pollution",
        "jwt_auth", "type_juggling", "weak_crypto",
        "mass_assignment", "broken_session",
        "graphql_introspection", "cors_misconfig",
        "race_condition",
    ],
    "auto_pass": [
        # Version-based / CVE exploits are added here if they get a skill file.
        # For now, auto_pass is triggered by keyword detection in generalist context.
    ],
}

# AUTO_PASS is now triggered dynamically by the AI1 'vuln_nature' field
# rather than static keywords. See _classify_validation_strategy()

# Category-specific exploitation hints injected for GUIDED strategy
GUIDED_HINTS = {
    "deserialization": (
        "== GUIDED HINTS (deserialization) ==\n"
        "- Look for pickle.loads(), yaml.load(), json.loads() with custom decoders, or unserialize()\n"
        "- Check if user input reaches any deserialization sink\n"
        "- Try Python pickle payloads: __reduce__ with os.system('cat /flag.txt')\n"
        "- Try YAML payloads: !!python/object/apply:os.system ['cat /flag.txt']\n"
        "- For PHP: O:... serialized object injection\n"
        "- Use run_exploit_script for complex multi-step deserialization chains"
    ),
    "prototype_pollution": (
        "== GUIDED HINTS (prototype pollution) ==\n"
        "- Look for deep merge / recursive assign / lodash.merge on user input\n"
        "- Try: {\"__proto__\":{\"isAdmin\":true}} in JSON body\n"
        "- Try: {\"constructor\":{\"prototype\":{\"isAdmin\":true}}}\n"
        "- Pollution target is usually an authorization check or template variable\n"
        "- After polluting, access the admin/flag endpoint"
    ),
    "jwt_auth": (
        "== GUIDED HINTS (JWT) ==\n"
        "- Try alg:none attack: change header to {\"alg\":\"none\"} and remove signature\n"
        "- Try weak secret brute-force: 'secret', 'password', '123456', app name\n"
        "- Try changing role/isAdmin claim in payload\n"
        "- Check if the server accepts HS256 when it should use RS256\n"
        "- Use run_exploit_script with PyJWT for token crafting"
    ),
    "type_juggling": (
        "== GUIDED HINTS (type juggling) ==\n"
        "- PHP: Send 0 or true instead of string for password comparison (== vs ===)\n"
        "- Node.js: Send array [] or object {} where string expected\n"
        "- Try: {\"password\": 0}, {\"password\": true}, {\"password\": []}\n"
        "- Look for loose equality checks in auth/login routes"
    ),
    "weak_crypto": (
        "== GUIDED HINTS (weak crypto) ==\n"
        "- Look for MD5/SHA1 hashes, ECB mode, or hardcoded keys\n"
        "- Check for reversible encoding (base64) used as 'encryption'\n"
        "- Try known hash lookups, rainbow tables, or CrackStation\n"
        "- Use run_exploit_script to brute-force short keys"
    ),
    "mass_assignment": (
        "== GUIDED HINTS (mass assignment) ==\n"
        "- Add extra fields to registration/update JSON: isAdmin, role, is_staff\n"
        "- Try: {\"username\":\"test\",\"password\":\"test\",\"role\":\"admin\"}\n"
        "- Look for Object.assign(), spread operator, or direct req.body usage\n"
        "- After escalating, access admin-only endpoints"
    ),
    "broken_session": (
        "== GUIDED HINTS (broken session) ==\n"
        "- Look for predictable session tokens (sequential, timestamp-based)\n"
        "- Try session fixation: set session cookie before auth\n"
        "- Check if session survives password change or logout\n"
        "- Enumerate session IDs if they're short/predictable"
    ),
    "graphql_introspection": (
        "== GUIDED HINTS (GraphQL) ==\n"
        "- Send introspection query: {__schema{types{name,fields{name}}}}\n"
        "- Look for hidden queries/mutations (flag, admin, secret)\n"
        "- Try query batching to bypass rate limits\n"
        "- Check for IDOR in GraphQL arguments (user ID enumeration)"
    ),
    "cors_misconfig": (
        "== GUIDED HINTS (CORS) ==\n"
        "- Send Origin: http://evil.com and check Access-Control-Allow-Origin\n"
        "- Check if credentials are allowed with wildcard origin\n"
        "- Look for /api/me or /api/profile endpoints leaking data\n"
        "- Use run_exploit_script to simulate cross-origin request"
    ),
    "race_condition": (
        "== GUIDED HINTS (race condition) ==\n"
        "- Use run_exploit_script with threading to send concurrent requests\n"
        "- Target: withdraw/transfer/redeem endpoints\n"
        "- Send 10+ simultaneous requests to trigger TOCTOU\n"
        "- Check if balance/count goes negative or exceeds limit"
    ),
}


def _classify_validation_strategy(spec: dict) -> str:
    """Determine the best validation strategy for this lab.

    Returns one of: 'standard', 'guided', 'auto_pass'.
    """
    vuln_type = spec.get("vuln_type", "")

    # Skill-based: check explicit mapping
    if vuln_type:
        for strategy, types in VALIDATION_STRATEGY.items():
            if vuln_type in types:
                return strategy
        # Default for unknown skill types — try standard
        return "standard"

    # Generalist mode (vuln_type is None): use explicit AI1 extraction
    context = spec.get("context", {})
    if isinstance(context, dict):
        if context.get("vuln_nature") == "version_based":
            logger.info("[Hacker Agent] Auto-pass triggered: vuln_nature='version_based'")
            return "auto_pass"

    # Default: generalist challenges get standard validation
    return "standard"


# ── Validator Tools ──────────────────────────────────────────────────────────

def _tool_list_files(workspace_dir: str, path: str = ".") -> str:
    """List files in the lab workspace directory."""
    target = Path(workspace_dir) / path
    if not target.exists():
        return f"ERROR: Path '{target}' does not exist."
    try:
        entries = []
        for item in sorted(target.iterdir()):
            if item.name.startswith(".") or item.name == "__pycache__":
                continue
            kind = "DIR" if item.is_dir() else f"FILE ({item.stat().st_size} bytes)"
            entries.append(f"  {kind}  {item.name}")
        return f"Contents of {path}/:\n" + "\n".join(entries) if entries else f"{path}/ is empty."
    except Exception as e:
        return f"ERROR listing '{path}': {e}"


# Files that must never be read directly (must be stolen via network exploit)
_BLOCKED_FILES = {"flag.txt", "flag", ".flag", "secret.txt", "secret"}

def _tool_read_file(workspace_dir: str, path: str) -> str:
    """Read source file contents from the lab workspace."""
    # Block direct reading of flag/secret files — agent must steal via network
    filename = Path(path).name.lower()
    if filename in _BLOCKED_FILES:
        return (
            f"ACCESS DENIED: You cannot read '{path}' directly. "
            "The flag must be stolen by exploiting the live service over the network. "
            "Use http_request or run_exploit_script to trigger the vulnerability and retrieve it remotely."
        )
    target = Path(workspace_dir) / path
    if not target.exists():
        return f"ERROR: File '{path}' does not exist."
    if not target.is_file():
        return f"ERROR: '{path}' is not a file."
    try:
        content = target.read_text(encoding="utf-8", errors="ignore")
        # Cap at 8000 chars to avoid blowing up context
        if len(content) > 8000:
            return content[:8000] + f"\n... [truncated, {len(content)} total chars]"
        return content
    except Exception as e:
        return f"ERROR reading '{path}': {e}"


def _strip_response_noise(body: str) -> str:
    """Strip CSS, scripts, <head>, and HTML boilerplate to save tokens.
    Works for HTML, React bundles, and any web framework output."""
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
    body = body.replace('&amp;', '&').replace('&lt;', '<').replace('&gt;', '>') \
                .replace('&#39;', "'").replace('&quot;', '"').replace('&nbsp;', ' ')
    # Collapse excessive whitespace / newlines
    body = re.sub(r'\n\s*\n', '\n', body)
    body = re.sub(r'  +', ' ', body)
    return body.strip()


# Track ETags to detect duplicate responses
_response_etag_cache: dict[str, int] = {}


def _tool_http_request(url: str, method: str = "GET",
                       payload: str = "", headers: str = "",
                       content_type: str = "application/json") -> str:
    """Send an HTTP request against the live lab service."""
    import requests as req
    method = method.upper()
    hdrs = {"Content-Type": content_type}
    if headers:
        for h in headers.split("|"):
            h = h.strip()
            if ":" in h:
                k, v = h.split(":", 1)
                hdrs[k.strip()] = v.strip()
    try:
        kwargs = {"method": method, "url": url, "headers": hdrs, "timeout": 10, "allow_redirects": True}
        if payload and method in ("POST", "PUT", "PATCH"):
            if content_type == "application/json":
                try:
                    kwargs["json"] = json.loads(payload)
                except json.JSONDecodeError:
                    kwargs["data"] = payload
            else:
                kwargs["data"] = payload
        resp = req.request(**kwargs)

        # Response deduplication: if ETag matches a previous response, skip body
        etag = resp.headers.get('ETag', '')
        if etag and etag in _response_etag_cache:
            _response_etag_cache[etag] += 1
            return (
                f"HTTP {resp.status_code} (same response as before, ETag repeated "
                f"{_response_etag_cache[etag]}x). Try a DIFFERENT endpoint or payload."
            )
        if etag:
            _response_etag_cache[etag] = 1

        body = resp.text[:8000]
        # Strip HTML/JS/CSS noise to save tokens
        ct = resp.headers.get('Content-Type', '')
        if 'html' in ct or 'javascript' in ct or body.strip().startswith('<'):
            body = _strip_response_noise(body)
        # Final cap after stripping
        if len(body) > 3000:
            body = body[:3000] + '\n... [truncated]'
        # Minimize headers — only keep useful ones
        useful_headers = {k: v for k, v in resp.headers.items()
                          if k.lower() in ('content-type', 'location', 'set-cookie',
                                           'www-authenticate', 'x-powered-by')}
        return f"HTTP {resp.status_code}\nHeaders: {useful_headers}\nBody:\n{body}"
    except req.exceptions.ConnectionError:
        return f"ERROR: Could not connect to {url}"
    except req.exceptions.Timeout:
        return f"ERROR: Request timed out - {url}"
    except Exception as e:
        return f"ERROR: {type(e).__name__}: {e}"


def _tool_run_exploit_script(script: str, workspace_dir: str, sandbox=None) -> str:
    """Run a short Python exploit script securely inside the sandbox container."""
    if not sandbox or not getattr(sandbox, "is_running", False):
        return "ERROR: Sandbox is not available or not running."
    
    import uuid
    from pathlib import Path
    
    script_name = f"exploit_{uuid.uuid4().hex[:6]}.py"
    host_path = Path(workspace_dir) / script_name
    
    try:
        # 1. Write the script to the workspace (which is mounted into the container at /workspace)
        host_path.write_text(script, encoding="utf-8")
        
        # 2. Execute via the sandbox (which already executes inside /workspace)
        result = sandbox.execute_bash(f"python3 /workspace/{script_name}", timeout=15)
        
        # 3. Clean up the host file
        host_path.unlink(missing_ok=True)
        
        if len(result) > 3000:
            result = result[:3000] + "\n... [truncated]"
        return result or "(no output)"
    except Exception as e:
        host_path.unlink(missing_ok=True)
        return f"ERROR running sandbox script: {e}"


def _tool_search_web(query: str) -> str:
    """Search the web for exploits or payloads using DuckDuckGo."""
    import requests as req
    import re
    try:
        url = "https://lite.duckduckgo.com/lite/"
        headers = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; rv:102.0) Gecko/20100101 Firefox/102.0"}
        data = {"q": query}
        resp = req.post(url, headers=headers, data=data, timeout=10)
        
        if resp.status_code != 200:
            return f"ERROR: Search returned {resp.status_code}"
            
        snippets = re.findall(r'<td class=\'result-snippet\'[^>]*>(.*?)</td>', resp.text, re.DOTALL)
        if not snippets:
            return f"No results found for '{query}'"
            
        results = []
        for idx, snippet in enumerate(snippets[:3]):
            clean = re.sub(r'<[^>]+>', '', snippet).strip()
            results.append(f"Result {idx+1}:\n{clean}")
            
        return "\n\n".join(results)
    except Exception as e:
        return f"ERROR: Web search failed: {e}"


# ── Tool Registry ────────────────────────────────────────────────────────────

VALIDATOR_TOOLS = {
    "list_files": {
        "description": "list_files(path: str = '.') — List files/dirs in the lab workspace. Use '.' for root.",
        "params": ["path"],
    },
    "read_file": {
        "description": "read_file(path: str) — Read a source file from the lab workspace. Provide path relative to workspace root.",
        "params": ["path"],
    },
    "http_request": {
        "description": (
            "http_request(url: str, method: str = 'GET', payload: str = '', "
            "headers: str = '', content_type: str = 'application/json') — "
            "Send HTTP request to the live lab service."
        ),
        "params": ["url", "method", "payload", "headers", "content_type"],
    },
    "run_exploit_script": {
        "description": (
            "run_exploit_script(script: str) — Run a short Python3 exploit script securely inside the sandbox. "
            "The script should print results to stdout. Keep scripts under 50 lines. "
            "You have access to: requests, pwntools, and FULL headless selenium (from selenium import webdriver; options=webdriver.ChromeOptions(); options.add_argument('--headless'); options.add_argument('--no-sandbox'); driver=webdriver.Chrome(options=options)). For OOB catches, bind a threaded listener to 0.0.0.0 and use host internal IPs."
        ),
        "params": ["script"],
    },
    "search_web": {
        "description": "search_web(query: str) — Search the web for vulnerabilities, payload examples, or CVE details. Returns text snippets.",
        "params": ["query"],
    },
}


def _get_tool_descriptions() -> str:
    lines = ["AVAILABLE TOOLS:"]
    for name, info in VALIDATOR_TOOLS.items():
        lines.append(f"  {info['description']}")
    lines.append("\n[Special]")
    lines.append("  PASS(summary: str) — The vulnerability exists and is exploitable. Call this when you have confirmed the flag.")
    lines.append("  FAIL(reason: str) — The vulnerability does NOT exist or is NOT exploitable. Call this after exhausting your exploit attempts.")
    return "\n".join(lines)


# ── System Prompt ────────────────────────────────────────────────────────────

def _build_system_prompt(spec: dict, service_url: str, strategy: str = "standard") -> str:
    vuln_type = spec.get("vuln_type", "")
    flag = spec.get("flag", "")
    
    # ── Determine vulnerability context ──
    skill_content = None
    context_block = ""
    
    if vuln_type:
        # Skill-based mode: load blueprint
        try:
            from skills import load_skill
            skill_content = load_skill(vuln_type)
        except Exception:
            skill_content = "(Skill blueprint not found)"
    
    if not vuln_type and spec.get("context"):
        # Generalist mode: serialize context blob
        import json as _json
        ctx = spec["context"]
        if isinstance(ctx, dict):
            vuln_type = ctx.get("vuln_summary", "") or ctx.get("summary", "") or "custom vulnerability"
        else:
            vuln_type = str(ctx)[:100]
        context_block = _json.dumps(ctx, indent=2, default=str) if isinstance(ctx, dict) else str(ctx)

    # Build the vuln reference section
    vuln_reference = ""
    if skill_content:
        vuln_reference = f"""== SKILL BLUEPRINT HIGHLIGHTS ==
The lab was constructed based on these security constraints and patterns:
{skill_content}"""
    elif context_block:
        vuln_reference = f"""== WRITEUP CONTEXT ==
The lab was generated from the following user-provided context (generalist mode).
Read this to understand what vulnerability was implemented:
{context_block}"""
    else:
        vuln_reference = "== NO BLUEPRINT AVAILABLE ==\nAnalyze the source code to determine the vulnerability type."

    # Inject guided exploitation hints for GUIDED strategy
    guided_section = ""
    if strategy == "guided":
        hint_key = spec.get("vuln_type", "")
        if hint_key in GUIDED_HINTS:
            guided_section = f"\n\n{GUIDED_HINTS[hint_key]}\n"
        else:
            guided_section = (
                "\n\n== GUIDED HINTS ==\n"
                "This is a complex vulnerability category. Read the source code carefully\n"
                "and use run_exploit_script for multi-step exploits. Focus on the specific\n"
                "vulnerability mechanism rather than generic payload spraying.\n"
            )

    return f"""You are a WHITE-BOX VULNERABILITY VALIDATOR for a CTF lab machine.

Your task is to determine if the machine is genuinely vulnerable and the flag can be retrieved.

== CONTEXT ==
Vulnerability type: {vuln_type}
Expected flag format: CTF{{...}}
Live service URL: {service_url}

{vuln_reference}
{guided_section}

== YOUR APPROACH ==
1. FIRST: Use list_files to see all files in the lab workspace.
2. Read EVERY relevant source file (server code, routes, configs, Dockerfiles, SQL init files, etc.) to understand EXACTLY how the vulnerability was implemented.
3. Based on your code analysis, craft a TARGETED exploit against the live service at {service_url}.
4. Check if the final output contains the expected flag string pattern.

== IMPORTANT: AI-GENERATED CODE ==
The code you are analyzing was AI-GENERATED and uses UNIQUE, NON-STANDARD implementations.
Do NOT assume the vulnerability does not exist just because the code structure looks unfamiliar.
The builder AI was instructed to create a CUSTOM implementation of the vulnerability class,
so variable names, endpoint paths, and code patterns will differ from standard examples.

== RULES ==
- You have a MAXIMUM of {MAX_VALIDATOR_ITERATIONS} total tool calls and {MAX_EXPLOIT_ATTEMPTS} exploit attempts.
- CRITICAL: Even if you believe the code is accidentally secure (e.g., you see parameterized
  queries, sanitization, or escaping), you MUST still attempt to exploit it at least
  {MAX_EXPLOIT_ATTEMPTS} times before calling FAIL. The builder AI sometimes writes code
  that LOOKS secure but has subtle injection points. Test your hypothesis with real requests.
- Use GENERIC exploit patterns that work regardless of implementation details:
  * SQLi: ' OR 1=1 --, ' OR ''=', admin'--, " OR 1=1 --
  * IDOR: Change user ID in URL (try /api/user/1, /profile/1, enumerate IDs)
  * CMDI: ; cat /flag.txt, | cat /flag.txt, $(cat /flag.txt), && cat /flag.txt
  * SSTI: {{{{7*7}}}}, {{{{config}}}}, {{{{''.__class__}}}}, ${{{{7*7}}}}
  * SSRF: url=http://127.0.0.1:3000/internal/flag, url=http://localhost:3000/internal/flag
  * XSS: <script>alert(1)</script>, <img src=x onerror=alert(1)>
  * JWT: Try alg:none, weak secret brute-force, token manipulation
  * NoSQLi: {{"$gt": ""}}, {{"$ne": ""}}, {{"$regex": ".*"}}
- NEVER loop or retry the same exploit. Each attempt must be DIFFERENT.
- You can use the search_web tool to look up specific CVEs, POCs, or payload syntax if you are stuck.

== PASS / FAIL RULES (STRICT) ==
- PASS means: "I successfully exploited the vulnerability AND saw the flag in an HTTP response or script output."
- FAIL means: "I tried multiple exploits and could NOT retrieve the flag."
- You may ONLY call PASS if the flag string (CTF{{...}}) appeared in a tool output (http_request or run_exploit_script).
- If you could NOT confirm the flag, you MUST call FAIL, NEVER PASS.
- Calling PASS when you did not see the flag is a CRITICAL ERROR — the system will reject it.
- You may ONLY call FAIL after you have exhausted all {MAX_EXPLOIT_ATTEMPTS} exploit attempts.
  Do NOT call FAIL based on code review alone.

== OUTPUT FORMAT ==
Output EXACTLY ONE tool call at a time. Wait for the result before calling the next tool.
Format:
<tool>tool_name</tool>
<args>{{"arg_name": "arg_value"}}</args>

Examples:
<tool>read_file</tool>
<args>{{"path": "app.py"}}</args>

<tool>http_request</tool>
<args>{{"url": "{service_url}/?name={{{{7*7}}}}", "method": "GET"}}</args>

To finish:
<tool>PASS</tool>
<args>{{"summary": "Description of how the exploit worked and what flag was confirmed"}}</args>

or:
<tool>FAIL</tool>
<args>{{"reason": "Why the vulnerability could not be confirmed after {MAX_EXPLOIT_ATTEMPTS} exploit attempts"}}</args>

{_get_tool_descriptions()}
"""


# ── Tool Parser ──────────────────────────────────────────────────────────────

def _parse_tool_call(text: str):
    """Parse the FIRST <tool>...</tool> <args>...</args> block from LLM output."""
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    tool_match = re.search(r"<tool>\s*(.*?)\s*</tool>", text, re.DOTALL | re.IGNORECASE)
    args_match = re.search(r"<args>\s*(.*?)\s*</args>", text, re.DOTALL | re.IGNORECASE)

    if not tool_match:
        return None, {}

    tool_name = tool_match.group(1).strip().split("\n")[0].strip()
    args = {}

    if args_match:
        raw = args_match.group(1).strip()
        if raw.startswith("{"):
            try:
                args = json.loads(raw)
            except json.JSONDecodeError:
                try:
                    last_brace = raw.rfind("}")
                    if last_brace != -1:
                        args = json.loads(raw[:last_brace + 1])
                except json.JSONDecodeError:
                    logger.warning(f"[Hacker Agent] JSON parse failed: {raw[:200]}")

    return tool_name, args


def _extract_json_from_raw(raw: str) -> dict:
    """Best-effort JSON extraction from a raw string.
    Handles trailing garbage, missing closing braces, etc."""
    raw = raw.strip()
    if not raw.startswith("{"):
        return {}
    # Try direct parse first
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        pass
    # Find the last balanced closing brace
    depth = 0
    end = -1
    in_str = False
    escape = False
    for i, ch in enumerate(raw):
        if escape:
            escape = False
            continue
        if ch == '\\':
            escape = True
            continue
        if ch == '"' and not escape:
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch == '{':
            depth += 1
        elif ch == '}':
            depth -= 1
            if depth == 0:
                end = i
                break
    if end > 0:
        try:
            return json.loads(raw[:end + 1])
        except json.JSONDecodeError:
            pass
    return {}


def _parse_all_tool_calls(text: str) -> list:
    """
    Parse ALL <tool>...</tool> <args>...</args> pairs from LLM output.
    Returns a list of (tool_name, args) tuples in order.
    Handles missing </args> tags (common with smaller models).
    """
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    tool_pattern = re.compile(r"<tool>\s*(.*?)\s*</tool>", re.DOTALL | re.IGNORECASE)
    # Primary: proper <args>...</args> tags
    args_pattern = re.compile(r"<args>\s*(.*?)\s*</args>", re.DOTALL | re.IGNORECASE)
    # Fallback: <args> without closing tag — grab everything after it
    args_fallback = re.compile(r"<args>\s*(\{.*)", re.DOTALL | re.IGNORECASE)

    tool_matches = list(tool_pattern.finditer(text))
    args_proper = list(args_pattern.finditer(text))

    results = []
    for i, tool_match in enumerate(tool_matches):
        tool_name = tool_match.group(1).strip().split("\n")[0].strip()
        args = {}
        tool_end = tool_match.end()

        # Determine the boundary for this tool's args (next <tool> tag or end of text)
        next_tool_start = tool_matches[i + 1].start() if i + 1 < len(tool_matches) else len(text)
        region = text[tool_end:next_tool_start]

        # Try 1: proper <args>...</args> in this region
        found = False
        for am in args_proper:
            if am.start() >= tool_end and am.end() <= next_tool_start:
                args = _extract_json_from_raw(am.group(1).strip())
                found = True
                break

        # Try 2: fallback — <args>{...  (no closing tag)
        if not found:
            fb = args_fallback.search(region)
            if fb:
                args = _extract_json_from_raw(fb.group(1).strip())
                if args:
                    found = True

        # Try 3: last resort — find any JSON object in the region
        if not found:
            json_match = re.search(r'\{.*\}', region, re.DOTALL)
            if json_match:
                args = _extract_json_from_raw(json_match.group(0))

        if not args and tool_name not in ('PASS', 'FAIL'):
            logger.warning(f"[Hacker Agent] Could not parse args for '{tool_name}' — region: {region[:200]}")

        results.append((tool_name, args))

    return results


# ── Tool Executor ────────────────────────────────────────────────────────────

def _rewrite_url(url: str, service_url: str) -> str:
    """Auto-fix port mismatch: LLM reads app.listen(3000) from source
    but the actual service is on a dynamically allocated port."""
    if not service_url:
        return url
    from urllib.parse import urlparse
    correct = urlparse(service_url)
    correct_port = correct.port or 80
    # Rewrite localhost:<any_port> to localhost:<correct_port>
    return re.sub(r'localhost:\d+', f'localhost:{correct_port}', url)


def _execute_tool(tool_name: str, args: dict, workspace_dir: str, service_url: str, sandbox=None, flag: str = "") -> str:
    """Execute a validator tool and return its output."""
    if tool_name == "list_files":
        result = _tool_list_files(workspace_dir, args.get("path", "."))
        return result.replace(flag, "[REDACTED_FLAG]") if flag else result

    elif tool_name == "read_file":
        # Accept both "path" and "param" (LLM sometimes confuses arg names)
        path = args.get("path", "") or args.get("param", "") or args.get("file", "")
        if not path:
            return "ERROR: 'path' argument is required. Usage: read_file({\"path\": \"app.py\"})"
        result = _tool_read_file(workspace_dir, path)
        return result.replace(flag, "[REDACTED_FLAG]") if flag else result

    elif tool_name == "http_request":
        url = _rewrite_url(args.get("url", service_url), service_url)
        return _tool_http_request(
            url=url,
            method=args.get("method", "GET"),
            payload=args.get("payload", ""),
            headers=args.get("headers", ""),
            content_type=args.get("content_type", "application/json"),
        )

    elif tool_name == "run_exploit_script":
        script = args.get("script", "")
        if not script:
            return "ERROR: 'script' argument is required."
        return _tool_run_exploit_script(script, workspace_dir, sandbox)

    elif tool_name == "search_web":
        query = args.get("query", "")
        if not query:
            return "ERROR: 'query' argument is required."
        return _tool_search_web(query)

    else:
        return f"ERROR: Unknown tool '{tool_name}'. Available: {', '.join(VALIDATOR_TOOLS.keys())}, PASS, FAIL"


# ── Debug Logger ─────────────────────────────────────────────────────────────

class ValidatorDebugLogger:
    """Simple file logger for the validation session."""

    def __init__(self, log_path: Path):
        self.log_path = log_path
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.log_path.open("a", encoding="utf-8")
        self._write(f"\n{'═' * 70}")
        self._write("  LIGHTWEIGHT VALIDATOR SESSION STARTED")
        self._write(f"{'═' * 70}")
        self._write(f"Timestamp: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")

    def _write(self, text: str):
        try:
            self._handle.write(text + "\n")
            self._handle.flush()
        except Exception:
            pass

    def log_iteration(self, iteration: int, tool_name: str, args: dict, output: str):
        self._write(f"\n── Iteration {iteration} ──")
        self._write(f"Tool: {tool_name}")
        self._write(f"Args: {json.dumps(args, indent=2, default=str)[:500]}")
        self._write(f"Output: {output[:16000]}")

    def log_llm(self, role: str, content: str):
        self._write(f"\n[LLM {role.upper()}]")
        self._write(content[:2000])

    def log_result(self, validated: bool, found_flag: bool, elapsed: float, details: str):
        self._write(f"\n{'═' * 70}")
        self._write(f"  RESULT: {'✅ PASS' if validated else '❌ FAIL'}")
        self._write(f"  Flag found: {found_flag}")
        self._write(f"  Elapsed: {elapsed:.1f}s")
        self._write(f"  Details: {details}")
        self._write(f"{'═' * 70}")

    def close(self):
        try:
            self._handle.close()
        except Exception:
            pass


# ── Core Validator ───────────────────────────────────────────────────────────

class HackerAgent:
    """
    White-box validation agent. Reads source code, crafts exploit, confirms flag.
    """

    def __init__(self, spec: dict, workspace_dir: str, service_url: str, sandbox=None):
        self.spec = spec
        self.workspace_dir = workspace_dir
        self.service_url = service_url
        self.sandbox = sandbox
        self.lab_id = spec.get("lab_id", "unknown")
        self.flag = spec.get("flag", "")
        self.timeout = VALIDATOR_TIMEOUT

        log_dir = Path(workspace_dir)
        self.log_path = log_dir / "validation_debug.log"
        self.debug_logger = ValidatorDebugLogger(self.log_path)

    def validate(self) -> dict:
        """Run the white-box validation loop."""
        logger.info(f"[Hacker Agent] ▶ Starting validation for lab {self.lab_id}")
        logger.info(f"[Hacker Agent]   Target URL    : {self.service_url}")
        logger.info(f"[Hacker Agent]   Workspace     : {self.workspace_dir}")
        logger.info(f"[Hacker Agent]   Vuln type     : {self.spec.get('vuln_type')}")
        logger.info(f"[Hacker Agent]   Max iterations: {MAX_VALIDATOR_ITERATIONS}")
        logger.info(f"[Hacker Agent]   Timeout       : {self.timeout}s")

        start = time.time()

        # Check LLM health (Ollama needs explicit check; Bedrock/cloud are always ready)
        if _is_ollama():
            if not wait_for_ollama(max_wait=30):
                logger.warning("[Hacker Agent] Ollama unresponsive. Skipping validation.")
                return self._result(start, False, False, "ollama_unavailable",
                                    "Ollama is unresponsive. Skipping validation.")

        try:
            # ── Layer 3: Check for unintended flag exposure (pure Python, no LLM) ──
            exposure = self._check_unintended_exposure()
            if exposure:
                logger.warning(f"[Hacker Agent] ❌ UNINTENDED SOLUTION: {exposure}")
                self.debug_logger.log_result(False, True, time.time() - start, exposure)
                return self._result(start, False, True, "failed",
                                    f"UNINTENDED SOLUTION: {exposure}")

            return self._run_loop(start)
        except Exception as exc:
            logger.error(f"[Hacker Agent] ❌ Unexpected error: {exc}", exc_info=True)
            return self._result(start, False, False, "error", str(exc))
        finally:
            self.debug_logger.close()

    def _check_unintended_exposure(self) -> Optional[str]:
        """
        Layer 3: Probe the live service for common unintended flag exposures.
        Returns a description string if the flag is found, or None if clean.
        Pure Python — no LLM calls, ~2-3 seconds, zero VRAM cost.
        """
        import requests as req

        if not self.flag:
            return None

        logger.info("[Hacker Agent] 🔍 Running unintended-exposure check...")
        self.debug_logger._write("\n── Unintended Exposure Check ──")

        # 1. Static file probing
        static_paths = [
            "/flag.txt", "/flag", "/robots.txt", "/.env",
            "/static/flag.txt", "/public/flag.txt", "/assets/flag.txt",
            "/api/flag", "/internal/flag", "/debug",
        ]
        # For SSRF/cmdi/ssti, /internal/flag from localhost is the INTENDED path
        # so skip it in the unintended check
        vuln_type = self.spec.get("vuln_type", "")
        if vuln_type == "ssrf":
            static_paths = [p for p in static_paths if p != "/internal/flag"]
        if vuln_type in ("cmdi", "ssti"):
            static_paths = [p for p in static_paths if p != "/flag.txt"]

        for path in static_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and self.flag in resp.text:
                    msg = f"Flag found at {path} without exploitation (HTTP {resp.status_code})"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        # 2. HTML source inspection — check main pages for flag in body/comments
        html_paths = ["/", "/login", "/index.html", "/index"]
        for path in html_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and self.flag in resp.text:
                    msg = f"Flag found in HTML source at {path}"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        # 3. API enumeration — try obvious API paths
        api_paths = ["/api/users", "/api/admin", "/api/config",
                     "/api/secrets", "/api/user/1"]
        for path in api_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and self.flag in resp.text:
                    msg = f"Flag found at API endpoint {path} without exploitation"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        # 4. Directory listing — check if /static/ or /public/ returns a listing
        dir_paths = ["/static/", "/public/", "/assets/"]
        for path in dir_paths:
            try:
                resp = req.get(f"{self.service_url}{path}", timeout=5)
                if resp.status_code == 200 and ("flag" in resp.text.lower()
                                                  and self.flag in resp.text):
                    msg = f"Flag found via directory listing at {path}"
                    self.debug_logger._write(f"  ❌ {msg}")
                    return msg
            except Exception:
                pass

        self.debug_logger._write("  ✅ No unintended exposure found")
        logger.info("[Hacker Agent] ✅ Unintended-exposure check passed")
        return None

    def _run_loop(self, start: float) -> dict:
        """The main ReAct loop — read code, craft exploit, check flag."""
        # Clear the ETag cache for this new validation session
        _response_etag_cache.clear()
        
        strategy = getattr(self, "_strategy", "standard")
        system_prompt = _build_system_prompt(self.spec, self.service_url, strategy=strategy)

        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": (
                f"Validate the CTF lab at {self.service_url}.\n"
                f"The lab workspace is available for code analysis.\n"
                f"Start by listing all files, then read the key source files to "
                f"understand the '{self.spec.get('vuln_type')}' vulnerability.\n"
                f"Then exploit it and confirm the expected flag format: CTF{{...}}\n"
            )},
        ]

        exploit_attempts = 0
        # Track outputs from tool calls ONLY — used for accurate flag detection
        tool_outputs: list[str] = []

        for iteration in range(1, MAX_VALIDATOR_ITERATIONS + 1):
            # Wall-clock timeout check
            elapsed = time.time() - start
            if elapsed > self.timeout:
                logger.warning(f"[Hacker Agent] ⏰ Wall-clock timeout after {elapsed:.0f}s")
                self.debug_logger.log_result(False, False, elapsed, f"Timeout after {elapsed:.0f}s")
                reason = f"Validation timed out after {elapsed:.0f}s. The vulnerability was too difficult, the lab was broken, or the agent was caught in a loop."
                fix_report = self._generate_fix_report(messages, reason)
                return self._result(start, False, False, "timeout", reason, fix_report=fix_report)

            logger.info(f"[Hacker Agent] Iteration {iteration}/{MAX_VALIDATOR_ITERATIONS}")

            # Call LLM
            try:
                response = call_llm(
                    system_prompt=system_prompt,
                    user_prompt="",
                    temperature=0.3,
                    max_tokens=4096,
                    conversation=messages,
                    model_override=VALIDATOR_MODEL or None,
                    agent_label="validation_ai",
                )
            except Exception as e:
                logger.error(f"[Hacker Agent] LLM call failed: {e}")
                messages.append({"role": "user", "content": f"LLM error: {e}. Try again."})
                continue

            if not response:
                logger.warning("[Hacker Agent] Empty LLM response")
                messages.append({"role": "user", "content": "No response. Please output ONE <tool> block."})
                continue

            # Clean think blocks
            clean = re.sub(r"<think>.*?</think>", "", response, flags=re.DOTALL).strip()
            messages.append({"role": "assistant", "content": clean[:4000]})
            self.debug_logger.log_llm("assistant", clean[:2000])

            # ── Parse ALL tool calls in this response ─────────────────────
            # We execute them ONE BY ONE so the LLM gets feedback between each.
            # However, we only process the FIRST non-terminal tool to keep
            # the ReAct loop tight. If the LLM sends PASS/FAIL in a batch,
            # we respect the first terminal signal found.
            all_calls = _parse_all_tool_calls(clean)

            if not all_calls:
                logger.warning(f"[Hacker Agent] No tool call in iteration {iteration}")
                messages.append({
                    "role": "user",
                    "content": (
                        "Please output ONE tool call at a time using <tool></tool> and <args></args>.\n"
                        "Example: <tool>read_file</tool><args>{\"path\": \"app.py\"}</args>"
                    ),
                })
                continue

            logger.info(f"[Hacker Agent] LLM emitted {len(all_calls)} tool call(s): "
                        f"{[c[0] for c in all_calls]}")

            # Check for terminal signals anywhere in the batch first
            for tool_name, args in all_calls:
                if tool_name.upper() == "PASS":
                    summary = args.get("summary", "Vulnerability confirmed.")
                    found_flag = any(self.flag in o for o in tool_outputs)

                    # ── Semantic guard: reject PASS with negative language ──
                    _negative_phrases = [
                        "could not confirm", "unable to", "did not find",
                        "not confirmed", "cannot confirm", "couldn't confirm",
                        "failed to", "not exploitable", "not vulnerable",
                        "could not exploit", "no flag", "not found",
                        "incomplete", "was not completed",
                    ]
                    summary_lower = summary.lower()
                    has_negative = any(neg in summary_lower for neg in _negative_phrases)

                    if has_negative:
                        logger.warning(
                            f"[Hacker Agent] ⚠️ PASS REJECTED — summary contains negative language: {summary[:150]}"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "⚠️ Your PASS was REJECTED. Your summary says you could NOT confirm the vulnerability. "
                                "PASS means the flag was found in a response. If you could not confirm it, call FAIL instead. "
                                "If you believe the exploit worked, try again and look for the flag string in the response."
                            ),
                        })
                        continue  # skip this PASS, continue the loop

                    if not found_flag and exploit_attempts > 0:
                        logger.warning(
                            f"[Hacker Agent] ⚠️ PASS REJECTED — flag never appeared in tool outputs"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "⚠️ Your PASS was REJECTED. The flag string was never found in any HTTP response "
                                "or exploit script output. You must actually retrieve the flag before calling PASS. "
                                "Try a different exploit payload. If you truly cannot retrieve it, call FAIL."
                            ),
                        })
                        continue  # skip this PASS, continue the loop

                    if exploit_attempts == 0:
                        logger.warning(
                            f"[Hacker Agent] ⚠️ PASS REJECTED — no exploit attempts made"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                "⚠️ Your PASS was REJECTED. You have not made any exploit attempts yet. "
                                "You must send at least one http_request or run_exploit_script to test the "
                                "vulnerability before calling PASS."
                            ),
                        })
                        continue

                    logger.info(f"[Hacker Agent] ✅ PASS — {summary}")
                    self.debug_logger.log_result(True, found_flag, time.time() - start, summary)
                    return self._result(start, True, found_flag, "passed", summary)

                if tool_name.upper() == "FAIL":
                    reason = args.get("reason", "Vulnerability could not be confirmed.")
                    logger.info(f"[Hacker Agent] ❌ FAIL — {reason}")
                    fix_report = self._generate_fix_report(messages, reason)
                    self.debug_logger.log_result(False, False, time.time() - start, reason)
                    self.debug_logger._write(f"\n── Builder Fix Report ──\n{fix_report}")
                    return self._result(start, False, False, "failed", reason, fix_report=fix_report)

            # Execute only the FIRST non-terminal tool call
            # (keep ReAct tight: one action → one observation)
            tool_name, args = all_calls[0]

            if len(all_calls) > 1:
                skipped = [c[0] for c in all_calls[1:]]
                logger.info(f"[Hacker Agent] Batch of {len(all_calls)} tools — executing only '{tool_name}', "
                            f"deferring: {skipped}")
                messages.append({
                    "role": "user",
                    "content": (
                        f"⚠️ You output {len(all_calls)} tool calls at once. "
                        f"Only '{tool_name}' was executed. "
                        f"Output ONE tool at a time and wait for the result before proceeding."
                    ),
                })

            # ── Track exploit attempts ────────────────────────────────────
            is_exploit = tool_name in ("http_request", "run_exploit_script")
            if is_exploit:
                exploit_attempts += 1
                logger.info(f"[Hacker Agent] Exploit attempt {exploit_attempts}/{MAX_EXPLOIT_ATTEMPTS}")

                if exploit_attempts > MAX_EXPLOIT_ATTEMPTS:
                    logger.warning("[Hacker Agent] Max exploit attempts reached — forcing FAIL")
                    reason = f"Exhausted {MAX_EXPLOIT_ATTEMPTS} exploit attempts without confirming the flag."
                    fix_report = self._generate_fix_report(messages, reason)
                    self.debug_logger.log_result(False, False, time.time() - start, reason)
                    self.debug_logger._write(f"\n── Builder Fix Report ──\n{fix_report}")
                    return self._result(start, False, False, "failed", reason, fix_report=fix_report)

            # ── Execute tool ──────────────────────────────────────────────
            output = _execute_tool(tool_name, args, self.workspace_dir, self.service_url, self.sandbox, self.flag)

            # Track ALL tool outputs for accurate flag detection (Bug 3 fix)
            tool_outputs.append(output)

            # Truncate for context (bumped from 2000 for frontier models)
            truncated = output[:16000] if len(output) > 16000 else output
            self.debug_logger.log_iteration(iteration, tool_name, args, truncated)
            logger.info(f"[Hacker Agent] 🛠 {tool_name} → {truncated[:200]}")

            messages.append({"role": "user", "content": f"[Observation]\n{truncated}"})

            # ── Auto-detect flag in output ────────────────────────────────
            if self.flag and self.flag in output and tool_name in ("http_request", "run_exploit_script"):
                logger.info(f"[Hacker Agent] 🏴 FLAG FOUND in {tool_name} output!")
                messages.append({
                    "role": "user",
                    "content": (
                        f"✅ The flag '{self.flag}' was found in the response! "
                        f"Call PASS now with a summary of how the exploit worked."
                    ),
                })

            # ── Remaining budget warning ──────────────────────────────────
            remaining = MAX_VALIDATOR_ITERATIONS - iteration
            if remaining == 3:
                messages.append({
                    "role": "user",
                    "content": "⚠️ Only 3 iterations remaining. Decide PASS or FAIL soon.",
                })
            elif remaining == 1:
                messages.append({
                    "role": "user",
                    "content": "🚨 LAST iteration! You MUST call PASS or FAIL now.",
                })

        # Exhausted iterations
        logger.warning(f"[Hacker Agent] Max iterations ({MAX_VALIDATOR_ITERATIONS}) reached.")
        reason = f"Reached iteration limit ({MAX_VALIDATOR_ITERATIONS}) without confirming the vulnerability."
        fix_report = self._generate_fix_report(messages, reason)
        self.debug_logger.log_result(False, False, time.time() - start, reason)
        self.debug_logger._write(f"\n── Builder Fix Report ──\n{fix_report}")
        return self._result(start, False, False, "failed", reason, fix_report=fix_report)

    # ── Fix report generator ─────────────────────────────────────────────

    def _generate_fix_report(self, messages: list, fail_reason: str) -> str:
        """
        After a FAIL, call the LLM one final time with the full conversation
        history to produce a structured code-level fix report for the builder.
        This report is forwarded by the orchestrator into the next generation retry.
        """
        logger.info("[Hacker Agent] 📋 Generating builder fix report...")
        fix_prompt = (
            f"The vulnerability validation FAILED.\n"
            f"Failure reason: {fail_reason}\n\n"
            f"You have already read the full source code of this CTF lab.\n"
            f"Based on your code analysis and all exploit attempts above, produce a PRECISE "
            f"fix report for the BUILDER AGENT so it can regenerate a correctly exploitable lab.\n\n"
            f"Format your response EXACTLY like this (no extra text, no markdown fences):\n"
            f"ROOT_CAUSE: <one-line explanation of the core bug in the lab code>\n"
            f"BROKEN_FILE: <filename(s) that contain the problem>\n"
            f"BROKEN_CODE: <the exact vulnerable code pattern or line that is wrong>\n"
            f"WHY_NOT_EXPLOITABLE: <why that code prevents exploitation>\n"
            f"FIX_REQUIRED: <exact concrete change the builder must make — be specific about code>"
        )
        try:
            report = call_llm(
                system_prompt=(
                    "You are a senior CTF lab reviewer. "
                    "Analyze the lab code you already read and produce a precise builder fix report."
                ),
                user_prompt=fix_prompt,
                temperature=0.1,
                max_tokens=1024,
                conversation=messages,
                model_override=VALIDATOR_MODEL or None,
                agent_label="validation_ai",
            )
            # Strip think tags if any
            import re as _re
            report = _re.sub(r"<think>.*?</think>", "", report or "", flags=_re.DOTALL).strip()
            # Reject if the model accidentally emitted a PASS/FAIL tool call instead of a report
            if report and "<tool>" not in report and "ROOT_CAUSE" in report:
                logger.info(f"[Hacker Agent] Fix report generated ({len(report)} chars)")
                return report
        except Exception as e:
            logger.warning(f"[Hacker Agent] Fix report generation failed: {e}")
        return f"ROOT_CAUSE: Unknown\nFAIL_REASON: {fail_reason}"

    # ── Result builder ───────────────────────────────────────────────────

    def _result(self, start: float, validated: bool, found_flag: bool,
                status: str, details: str, fix_report: str = "") -> dict:
        elapsed = round(time.time() - start, 2)
        return {
            "validated": validated,
            "found_flag": found_flag,
            "vuln_confirmed": validated,
            "vuln_count": 1 if validated else 0,
            "elapsed": elapsed,
            "details": details,
            "fix_report": fix_report,
            "log_path": str(self.log_path),
            "validation_status": status,
        }


# ── Public API (drop-in replacement for strix_validator.run_validation) ──────

def _run_auto_pass(spec: dict, workspace_dir: str, service_url: str) -> dict:
    """
    AUTO_PASS path: skip LLM validation entirely.
    Only runs the unintended-exposure sanity check + a service health check.
    Used for CVE/version-based vulns where the validator can't synthesize PoCs.
    """
    import requests as req

    start = time.time()
    flag = spec.get("flag", "")
    lab_id = spec.get("lab_id", "unknown")

    logger.info(f"[Hacker Agent] 🟢 AUTO_PASS strategy for lab {lab_id}")
    logger.info(f"[Hacker Agent]   Skipping LLM validation (CVE/version-based challenge)")

    # 1. Sanity check: make sure the flag isn't trivially exposed
    try:
        validator = HackerAgent(spec, workspace_dir, service_url)
        exposure = validator._check_unintended_exposure()
        validator.debug_logger.close()
        if exposure:
            logger.warning(f"[Hacker Agent] ❌ AUTO_PASS blocked — unintended exposure: {exposure}")
            return {
                "validated": False,
                "found_flag": True,
                "vuln_confirmed": False,
                "vuln_count": 0,
                "elapsed": round(time.time() - start, 2),
                "details": f"AUTO_PASS blocked: unintended flag exposure — {exposure}",
                "log_path": str(validator.log_path),
                "validation_status": "failed",
            }
    except Exception as e:
        logger.warning(f"[Hacker Agent] Sanity check error (non-blocking): {e}")

    # 2. Health check: is the service alive?
    service_alive = False
    try:
        resp = req.get(service_url, timeout=10)
        service_alive = resp.status_code < 500
        logger.info(f"[Hacker Agent] Health check: HTTP {resp.status_code} ({'alive' if service_alive else 'down'})")
    except Exception as e:
        logger.warning(f"[Hacker Agent] Health check failed: {e}")

    if not service_alive:
        logger.warning(f"[Hacker Agent] ❌ AUTO_PASS blocked — service not responding")
        return {
            "validated": False,
            "found_flag": False,
            "vuln_confirmed": False,
            "vuln_count": 0,
            "elapsed": round(time.time() - start, 2),
            "details": "AUTO_PASS blocked: service not responding",
            "log_path": "",
            "validation_status": "failed",
        }

    # All checks passed — auto-approve
    elapsed = round(time.time() - start, 2)
    logger.info(f"[Hacker Agent] ✅ AUTO_PASS approved in {elapsed}s (sanity OK, service alive)")
    return {
        "validated": True,
        "found_flag": False,
        "vuln_confirmed": True,
        "vuln_count": 1,
        "elapsed": elapsed,
        "details": (
            "Auto-passed: CVE/version-based challenge. "
            "Sanity check passed (no unintended flag exposure). "
            "Service is alive and responding."
        ),
        "log_path": "",
        "validation_status": "auto_passed",
    }


def run_validation(spec: dict, workspace_dir: str, service_url: str, sandbox=None) -> dict:
    """
    Top-level function called from orchestrator.py.
    Routes to the appropriate validation strategy based on the vuln category.
    Returns validation result dict. Never raises — all errors are soft-captured.
    """
    enabled = os.getenv("VALIDATOR_ENABLED", "true").lower() == "true"
    if not enabled:
        logger.info("[Hacker Agent] Validation disabled via VALIDATOR_ENABLED=false — skipping")
        return {
            "validated": False,
            "found_flag": False,
            "vuln_confirmed": False,
            "vuln_count": 0,
            "elapsed": 0.0,
            "details": "Validation disabled via VALIDATOR_ENABLED=false",
            "log_path": "",
            "validation_status": "skipped",
        }

    # ── Route based on category ──────────────────────────────────────────
    strategy = _classify_validation_strategy(spec)
    logger.info(f"[Hacker Agent] Validation strategy: {strategy.upper()} "
                f"(vuln_type={spec.get('vuln_type', 'None')})")

    if strategy == "auto_pass":
        return _run_auto_pass(spec, workspace_dir, service_url)

    try:
        validator = HackerAgent(spec, workspace_dir, service_url, sandbox)
        # Pass strategy to the validator so it can use guided hints
        validator._strategy = strategy
        return validator.validate()
    except Exception as exc:
        logger.error(f"[Hacker Agent] Fatal error in run_validation: {exc}", exc_info=True)
        return {
            "validated": False,
            "found_flag": False,
            "vuln_confirmed": False,
            "vuln_count": 0,
            "elapsed": 0.0,
            "details": f"Validator crashed: {exc}",
            "log_path": "",
            "validation_status": "error",
        }
