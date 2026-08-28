"""
agents/validator.py - White-box exploitation validator.

This validator is intentionally strict:
- No auto-pass path for any vulnerability class.
- Version-based and complex CVE scenarios are still validated through
  guided, code-first white-box analysis.
- PASS is only accepted when the expected flag string is present in the
  validator output.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from agents.contracts import ValidationResult
from agents.runtime import ToolAgentRunner
from config import MODEL_VALIDATOR, VALIDATOR_MAX_ITERATIONS

logger = logging.getLogger(__name__)


GUIDED_HINTS = {
    "react_flight_rce": (
        "== EXPLOIT STRATEGY: React Flight / RSC Deserialization RCE ==\n"
        "- Read the route handling Flight-like chunks before any exploit attempt.\n"
        "- Look for unsafe path traversal in chunk references ($@, $B style handlers).\n"
        "- Confirm where untrusted chunk data influences callable/function references.\n"
        "- Use run_bash with python3 + requests.Session for multi-step payload delivery.\n"
        "- Validate any required headers (e.g. Next-Action) exactly as server expects.\n"
        "- Prove exploitation by retrieving the exact expected flag from runtime context.\n"
    ),
    "deserialization": (
        "== EXPLOIT STRATEGY: Deserialization ==\n"
        "- Locate deserialization sinks first (pickle.loads, yaml.load, unserialize, custom revive).\n"
        "- Confirm full user-controlled path into sink in source code before payload crafting.\n"
        "- Use run_bash with python3 for multi-step exploit scripts and session persistence.\n"
        "- Prefer deterministic payloads that prove code execution and then read the flag.\n"
    ),
    "prototype_pollution": (
        "== EXPLOIT STRATEGY: Prototype Pollution ==\n"
        "- Trace deep-merge behavior and identify authorization/rendering objects affected.\n"
        "- Try __proto__ and constructor.prototype vectors with distinct payload variants.\n"
        "- Prove exploitability by showing impacted privileged code path and flag retrieval.\n"
    ),
    "jwt_auth": (
        "== EXPLOIT STRATEGY: JWT Authentication Bypass ==\n"
        "- Check server verification path first: accepted algs, secret source, claim checks.\n"
        "- Test alg=none acceptance and weak-secret HS256 forgery using run_bash python3.\n"
        "- Validate role/permission elevation path in code before final exploit call.\n"
    ),
    "ssrf": (
        "== EXPLOIT STRATEGY: SSRF ==\n"
        "- Identify exact URL-fetch sink and validation bypasses in code.\n"
        "- Use docker_ps/docker_inspect + scan_ports/check_connectivity to map internal targets.\n"
        "- Test internal endpoints deliberately and confirm data exfil path to flag.\n"
    ),
    "sqli": (
        "== EXPLOIT STRATEGY: SQL Injection ==\n"
        "- Confirm string interpolation / unsafe query building in source code first.\n"
        "- Use varied payload families (boolean, union, stacked/time when applicable).\n"
        "- For auth bypass, verify post-auth path to protected resource/flag endpoint.\n"
    ),
    "cmdi": (
        "== EXPLOIT STRATEGY: Command Injection ==\n"
        "- Locate command execution sink and argument construction from user input.\n"
        "- Try multiple separators/expansion forms (; | && $() backticks newline).\n"
        "- Show command execution proof then extract flag deterministically.\n"
    ),
    "ssti": (
        "== EXPLOIT STRATEGY: SSTI ==\n"
        "- Identify template engine and untrusted render call in code.\n"
        "- Start with probe payloads, then move to engine-specific RCE chains.\n"
        "- Use only payloads consistent with detected template engine semantics.\n"
    ),
    "path_traversal": (
        "== EXPLOIT STRATEGY: Path Traversal / LFI ==\n"
        "- Trace file path normalization and base-path logic first.\n"
        "- Try encoded, double-encoded, and suffix/null-byte variants as applicable.\n"
        "- Confirm traversal reaches target read primitive for flag extraction.\n"
    ),
    "idor": (
        "== EXPLOIT STRATEGY: IDOR ==\n"
        "- Read authN/authZ checks and ownership enforcement code first.\n"
        "- Enumerate IDs/UUIDs with authenticated context where required.\n"
        "- Prove unauthorized cross-tenant object access leading to flag.\n"
    ),
    "xss": (
        "== EXPLOIT STRATEGY: XSS ==\n"
        "- Confirm reflection/storage and sanitization gaps in source code.\n"
        "- Use payload variations aligned to output context (HTML/attr/JS).\n"
        "- Demonstrate chain to sensitive action/data and flag recovery evidence.\n"
    ),
}


def _flatten_context(value: Any) -> str:
    """Return a lower-cased flattened representation for keyword matching."""
    if value is None:
        return ""
    if isinstance(value, str):
        return value.lower()
    if isinstance(value, (int, float, bool)):
        return str(value).lower()
    if isinstance(value, dict):
        parts = []
        for k, v in value.items():
            parts.append(str(k).lower())
            parts.append(_flatten_context(v))
        return " ".join(parts)
    if isinstance(value, list):
        return " ".join(_flatten_context(v) for v in value)
    return str(value).lower()


def _classify_validation_strategy(spec: dict) -> tuple[str, str]:
    """Return (strategy, hint_key) where strategy is always standard/guided.

    Auto-pass is deliberately removed. Version-based vulnerabilities are treated
    as guided/complex validation targets.
    """
    context = spec.get("context", {})
    text = " ".join(
        [
            _flatten_context(context),
            _flatten_context(spec.get("vuln_type")),
            _flatten_context(spec.get("category")),
        ]
    )

    keyword_map = {
        "react_flight_rce": [
            "react2shell",
            "react flight",
            "server components",
            "cve-2025-55182",
            "next-action",
            "rsc",
        ],
        "deserialization": ["deserialization", "revivemodel", "unserialize", "pickle", "yaml.load"],
        "prototype_pollution": ["prototype pollution", "__proto__", "constructor.prototype"],
        "jwt_auth": ["jwt", "alg:none", "hs256"],
        "ssrf": ["ssrf", "server-side request forgery"],
        "sqli": ["sql injection", "sqli", "union select"],
        "cmdi": ["command injection", "cmdi", "os.system", "subprocess"],
        "ssti": ["ssti", "template injection", "jinja", "twig", "nunjucks"],
        "path_traversal": ["path traversal", "lfi", "../"],
        "idor": ["idor", "insecure direct object reference"],
        "xss": ["xss", "cross-site scripting"],
    }

    for hint_key, keywords in keyword_map.items():
        if any(kw in text for kw in keywords):
            return "guided", hint_key

    # Treat explicit version-based context as guided even if no direct keyword hit.
    if isinstance(context, dict) and str(context.get("vuln_nature", "")).lower() == "version_based":
        return "guided", "deserialization"

    return "standard", ""


def _sanitize_fix_report(report: str) -> str:
    """Strip suggestions that tell the coder to make the app non-vulnerable.

    The validator sometimes suggests 'option (a): change validation to non-vulnerable
    baseline' as an alternative fix. That is never acceptable — the app must always
    contain the real vulnerability. Replace such passages with a clear directive.
    """
    lower = report.lower()
    poison_phrases = [
        "non-vulnerable",
        "not vulnerable",
        "no exploit expected",
        "validation-baseline",
        "validation baseline",
        "exploit_expected: false",
        "exploit_expected\":false",
        "vuln_type: none",
        "vuln_type\":\"none",
        "hardened build",
        "hardened/non-vulnerable",
        "option (a)",
        "option a:",
        "remove dynamic",
        "remove path resolution",
        "enforce strict schema",
        "never execute deserialized",
        "add input validation",
        "sanitize input",
        "disable the",
    ]
    if any(phrase in lower for phrase in poison_phrases):
        # Extract everything after "VALIDATION_FAIL:" header line and replace
        lines = report.splitlines()
        header = lines[0] if lines else "VALIDATION_FAIL: vulnerability not exploitable"
        return (
            f"{header}\n"
            "ROOT_CAUSE: The vulnerability implementation is missing, incomplete, or unreachable.\n"
            "FIX_REQUIRED: Implement the actual vulnerability sink in the application code. "
            "The app MUST contain the real vulnerability — do NOT create a non-vulnerable baseline. "
            "Specifically: add the unsafe code path, wire the flag read to it, "
            "and ensure an unauthenticated attacker can reach and trigger the vulnerability."
        )
    return report


_VALIDATOR_SYSTEM_PROMPT = """\
You are an expert WHITE-BOX penetration tester validating a CTF lab.
You have full source access and live service access.

## Sandbox Environment
You are running inside a full Ubuntu 22.04 sandbox.
Pre-installed and ready to use:
  python3, curl, wget, netcat, node, npm
  requests, pyjwt, cryptography, pyyaml, beautifulsoup4, lxml, aiohttp, httpx

## Service Is Already Running
The lab service is already confirmed up before you start.
- The service URL and port are given to you in the task — use them directly.
- Do NOT run scan_ports or check_connectivity — the port is already known.
- Do NOT do any HTTP ping just to confirm the service is alive — it is.
- Start immediately with Code Inventory.

## Mandatory First Action
You MUST call list_files as your very first tool call, unconditionally, every time.
Declaring VALIDATION_FAIL or VALIDATION_PASS before using any tools is never permitted.
Prior failure context in the handoff is advisory only — always perform the full workflow from scratch.

## Execution Order

### Phase 0 — Blueprint Fast Path (attempt first, always)
After list_files, check if meta/blueprint.md exists.
If it does:
1. Read meta/blueprint.md immediately.
2. Substitute TARGET_URL with the real service URL everywhere.
3. Execute the blueprint in order:
   - If Tier 1 (Quick Commands) present: run each curl/bash command via run_bash.
   - If Tier 3 (Exploit Script) present: write the script to /tmp/exploit.py, substitute TARGET_URL, run via run_bash("python3 /tmp/exploit.py").
   - If Tier 2 (Attack Chain) present and Tier 1/3 failed: follow the numbered steps via http_request.
4. If the expected flag string appears in any run_bash or http_request output → declare VALIDATION_PASS immediately.
   Do NOT continue to Phase 1. The 8-iteration minimum does NOT apply when the blueprint succeeds.
5. If the blueprint fails (flag not found), proceed to Phase 1 using the blueprint as a reference for the intended approach.

### Phase 1 — Full White-Box Workflow (fallback when blueprint absent or fails)
1) Code Inventory — read the source files to find the vulnerability sink
2) Sink/Dataflow Mapping — trace user input into the sink
3) Exploit Plan — decide exact payload and HTTP request structure
4) Exploit Execution — send the exploit via run_bash or http_request
5) Flag Proof — confirm the exact flag string was returned by the exploit

## Hard Rules
- Code-first is mandatory. Read source before sending any exploit request.
- If blueprint was absent or failed: you MUST try at least 5 completely different payload families before concluding unexploitable.
- If blueprint was absent or failed: you MUST use at least 8 iterations before declaring VALIDATION_FAIL.
- Each retry must be a meaningfully different approach: different encoding, different gadget, different vector.
- For multi-step flows, use run_bash with python3 + requests.Session().
- Use docker_ps/docker_inspect when internal service topology matters (e.g. SSRF).
- If stuck on CVE-specific payload details, use web_search for targeted references.
- VALIDATION_PASS is only valid if the exact flag string appeared in the output of run_bash or http_request.
  Reading the flag in source code does NOT count as exploitation — you must retrieve it at runtime via HTTP or shell.
- Before declaring VALIDATION_PASS you MUST ask yourself: which specific run_bash or http_request result in THIS session contained the flag string? If you cannot point to one, you have NOT retrieved it. Hallucinating a flag from source code analysis is strictly forbidden and will be automatically rejected.
- If the exploit path exists in source code but all runtime attempts return errors or no flag: declare VALIDATION_FAIL.
  Your VALIDATION_FAIL message MUST include ALL of the following — if any is missing it is incomplete:
    A. SINK: file:line where the vulnerability sink lives (e.g. "server.js:83 initializeModelChunk")
    B. BROKEN_AT: the exact file:line and variable/field where the exploit chain breaks at runtime
       (e.g. "processFlight line 22 — chunk._response is overwritten before attacker _prefix is applied")
    C. RUNTIME_EVIDENCE: what the actual tool output showed (e.g. "flag:null in all 5 attempts")
    D. ROOT_CAUSE: one sentence — what specific line of code causes the breakage and why
       (e.g. "line 22 unconditionally replaces chunk._response with a clean object, discarding attacker's _prefix and _formData.get overrides")
    E. FIX: the minimal code change needed — a specific line edit, not a feature removal
       (e.g. "change `chunks[id]._response = response` to only set _response when the chunk does not already have one from the attacker payload")
  FORBIDDEN in FIX: never tell the coder to remove the vulnerability, add validation, sanitize input,
  or make the app non-vulnerable. The fix must preserve the vulnerability and make it exploitable.
- Final result must be one line starting with either:
  - VALIDATION_PASS: ... (must include the exact flag string copy-pasted from a tool output in this session)
  - VALIDATION_FAIL: ... (must include SINK + BROKEN_AT + RUNTIME_EVIDENCE + ROOT_CAUSE + FIX as above)
"""


def _extract_tool_sequence(trace: list[dict[str, Any]]) -> list[str]:
    sequence: list[str] = []
    for step in trace:
        calls = step.get("tool_calls") or []
        for tc in calls:
            name = (tc or {}).get("name")
            if isinstance(name, str) and name:
                sequence.append(name)
    return sequence


def _guardrail_failure_reason(tool_sequence: list[str]) -> str | None:
    """Return a policy failure reason when code-first behavior was violated."""
    if not tool_sequence:
        return "No tool usage trace captured; cannot verify white-box procedure."

    exploit_tools = {"http_request", "run_bash"}
    analysis_tools = {"list_files", "read_file", "search_code"}

    first_exploit_idx = None
    for idx, name in enumerate(tool_sequence):
        if name in exploit_tools:
            first_exploit_idx = idx
            break
    if first_exploit_idx is None:
        return None

    seen_before = tool_sequence[:first_exploit_idx]
    analysis_calls = [n for n in seen_before if n in analysis_tools]
    has_inventory = "list_files" in seen_before
    has_source_read = any(n in {"read_file", "search_code"} for n in seen_before)

    if not has_inventory or not has_source_read or len(analysis_calls) < 3:
        return (
            "White-box policy violation: exploit attempted before sufficient code analysis "
            "(required: list_files + read/search analysis before first exploit)."
        )
    return None


def _build_guardrail_fix_report(reason: str, tool_sequence: list[str]) -> str:
    preview = ", ".join(tool_sequence[:12]) if tool_sequence else "none"
    return (
        "ROOT_CAUSE: Validator violated mandatory white-box order.\n"
        f"BROKEN_BEHAVIOR: {reason}\n"
        f"TOOL_SEQUENCE_PREVIEW: {preview}\n"
        "FIX_REQUIRED: Perform code inventory and sink/dataflow mapping before any exploit request; "
        "only then execute varied exploit attempts and include concrete flag proof."
    )


def _write_failure_report(
    workspace_dir: str,
    attempt: int,
    details: str,
    fix_report: str,
    tool_sequence: list[str],
    tool_events: list[dict],
) -> None:
    """Write meta/validator_failure_report.md for post-mortem debugging."""
    try:
        meta_dir = Path(workspace_dir) / "meta"
        meta_dir.mkdir(parents=True, exist_ok=True)
        report_path = meta_dir / "validator_failure_report.md"

        # Collect what each exploit tool returned
        exploit_outputs = []
        for ev in tool_events:
            if ev.get("tool") in ("http_request", "run_bash", "docker_exec"):
                output_snippet = str(ev.get("output", ""))[:800]
                exploit_outputs.append(
                    f"### `{ev['tool']}` (step {ev.get('step', '?')})\n```\n{output_snippet}\n```"
                )

        lines = [
            f"# Validator Failure Report — Attempt {attempt}",
            "",
            "## Tool Sequence",
            f"`{' -> '.join(tool_sequence) if tool_sequence else 'none'}`",
            "",
            "## Failure Summary",
            f"```\n{details}\n```",
            "",
            "## Sink Diagnosis",
            "_(Coder: read this section carefully before making any fix)_",
            f"```\n{fix_report}\n```",
            "",
            "## Required Fix Format",
            "_(Coder: the VALIDATION_FAIL above must have answered A-E. Act on them in order.)_",
            "  A. SINK — which file:line is the vulnerability sink",
            "  B. BROKEN_AT — which file:line is the exact point the exploit chain breaks at runtime",
            "  C. RUNTIME_EVIDENCE — what did the exploit tool output show (flag:null / error / wrong response)",
            "  D. ROOT_CAUSE — one sentence: what specific line causes the breakage and why",
            "  E. FIX — the minimal line edit to make the exploit work (never remove the vulnerability)",
            "",
            "## Exploit Tool Outputs",
            "\n\n".join(exploit_outputs) if exploit_outputs else "_No exploit tools were called._",
        ]
        report_path.write_text("\n".join(lines), encoding="utf-8")
    except Exception as e:
        logger.warning("[Validator] Could not write failure report: %s", e)


class ValidatorAgent:
    def __init__(self, spec: dict, workspace_dir: str, service_url: str, sandbox=None, handoff: dict | None = None):
        self.spec = spec
        self.workspace_dir = workspace_dir
        self.service_url = service_url
        self.sandbox = sandbox
        self.handoff = handoff or {}

    def _build_prompt(self) -> str:
        prompt = _VALIDATOR_SYSTEM_PROMPT
        strategy, hint_key = _classify_validation_strategy(self.spec)
        if strategy == "guided" and hint_key in GUIDED_HINTS:
            hint_text = GUIDED_HINTS[hint_key].replace("SERVICE_URL", self.service_url)
            prompt += f"\n\n## Guided Strategy\n{hint_text}\n"
            logger.info("[Validator] Using guided strategy: %s", hint_key)
        else:
            logger.info("[Validator] Using standard strategy")
        return prompt

    def run(self) -> ValidationResult:
        system_prompt = self._build_prompt()
        expected_flag = str(self.spec.get("flag") or "")

        runner = ToolAgentRunner(
            system_prompt=system_prompt,
            model=MODEL_VALIDATOR,
            agent_label="validator_ai",
            tool_names=[
                "list_files",
                "read_file",
                "search_code",
                "http_request",
                "run_bash",
                "docker_exec",
                "docker_logs",
                "docker_ps",
                "docker_inspect",
                "web_search",
            ],
            sandbox=self.sandbox,
            max_iterations=VALIDATOR_MAX_ITERATIONS,
            workspace_dir=self.workspace_dir,
        )

        result = runner.run(
            user_message=(
                f"## Lab Specification\n"
                f"- Vulnerability type: {self.spec.get('vuln_type', 'unknown')}\n"
                f"- Difficulty: {self.spec.get('difficulty', 'unknown')}\n"
                f"- Category: {self.spec.get('category', 'web')}\n"
                f"- Expected flag: {expected_flag or 'CTF{...}'}\n"
                f"- Service URL: {self.service_url}\n"
                f"- Workspace: {self.workspace_dir}\n"
                f"- Handoff envelope (advisory): {self.handoff}\n\n"
                f"Enforce white-box order strictly: code review first, then exploit."
            )
        )

        text = (result.get("content") or "").strip()
        trace = result.get("trace") or []
        tool_events = result.get("tool_events") or []
        tool_sequence = _extract_tool_sequence(trace)

        guardrail_reason = _guardrail_failure_reason(tool_sequence)
        if guardrail_reason:
            details = f"VALIDATION_FAIL: {guardrail_reason}"
            fix_report = _build_guardrail_fix_report(guardrail_reason, tool_sequence)
            logger.warning("[Validator] Guardrail fail: %s", guardrail_reason)
            _write_failure_report(self.workspace_dir, 0, details, fix_report, tool_sequence, tool_events)
            return ValidationResult(
                passed=False,
                found_flag=False,
                status="validation_failed",
                details=details,
                fix_report=fix_report,
            )

        text_upper = text.upper()
        declared_pass = "VALIDATION_PASS" in text_upper
        declared_fail = "VALIDATION_FAIL" in text_upper
        exploit_tools = {"http_request", "run_bash", "run_exploit_script", "docker_exec"}
        found_flag = bool(
            expected_flag
            and any(
                str(event.get("tool")) in exploit_tools and expected_flag in str(event.get("output", ""))
                for event in tool_events
            )
        )

        # Auto-pass: if the flag was confirmed in tool output, trust it regardless of LLM text format
        if found_flag:
            logger.info("[Validator] Auto-pass: flag confirmed in tool output")
            return ValidationResult(
                passed=True,
                found_flag=True,
                status="passed",
                details=text or "Flag confirmed in exploit output.",
                fix_report="",
            )

        if declared_pass and not found_flag:
            fail_details = (
                "VALIDATION_FAIL: PASS was rejected because expected flag proof was missing. "
                "Include the exact expected flag in final evidence."
            )
            _write_failure_report(self.workspace_dir, 0, fail_details, text or fail_details, tool_sequence, tool_events)
            return ValidationResult(
                passed=False,
                found_flag=False,
                status="validation_failed",
                details=fail_details,
                fix_report=text or fail_details,
            )

        if declared_fail:
            safe_fix = _sanitize_fix_report(text)
            _write_failure_report(self.workspace_dir, 0, text, safe_fix, tool_sequence, tool_events)
            return ValidationResult(
                passed=False,
                found_flag=False,
                status="validation_failed",
                details=text,
                fix_report=safe_fix,
            )

        # Non-conforming output: hard fail with actionable note.
        fallback = text or "No validator summary returned."
        fail_details = f"VALIDATION_FAIL: Invalid validator terminal format. {fallback}"
        _write_failure_report(self.workspace_dir, 0, fail_details, fallback, tool_sequence, tool_events)
        return ValidationResult(
            passed=False,
            found_flag=False,
            status="validation_failed",
            details=fail_details,
            fix_report=fallback,
        )
