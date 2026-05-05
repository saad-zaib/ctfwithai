"""
writeup_agent.py

Generates a step-by-step walkthrough for solving a CTF lab.
Uses the validator's actual exploit trace so the guide reflects
exactly how the vulnerability was confirmed — tools, commands,
HTTP requests — with the flag value redacted.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from config import VALIDATOR_MODEL
from llm.client import call_llm

logger = logging.getLogger(__name__)


SYSTEM_PROMPT = """You are a CTF mentor writing a walkthrough guide for a security lab.

Your goal is to help a student work through the lab step by step.
Write clearly and concisely. Use markdown headers and code blocks.

RULES:
- Do NOT reveal the flag value. Replace it with CTFWITHAI{...} everywhere.
- DO include exact tools, commands, and HTTP requests the student should use.
- DO explain what each step does and why it works.
- Write for someone who is stuck and needs clear, actionable guidance.
- Keep it practical: show the commands, explain the thinking behind them.

Structure your response with these exact sections:
## Overview
## Reconnaissance
## Identifying the Vulnerability
## Exploitation
## Tools & Commands
## What to Look For
"""


_FLAG_RE = re.compile(r"CTFWITHAI\{[^}]*\}|CTF\{[^}]*\}", re.IGNORECASE)


def _redact_flag(text: str, expected_flag: str = "") -> str:
    out = _FLAG_RE.sub("CTFWITHAI{...}", text or "")
    if expected_flag and expected_flag in out:
        out = out.replace(expected_flag, "CTFWITHAI{...}")
    return out


def _extract_validator_trace(validation_result: dict) -> str:
    """
    Pull the useful parts of the HackerAgent result into a readable trace
    that the writeup LLM can learn from.
    """
    if not validation_result:
        return ""

    parts: list[str] = []

    details = validation_result.get("details", "")
    if details:
        parts.append(f"Validator summary:\n{details}")

    conversation = validation_result.get("conversation", [])
    if conversation:
        trace_lines: list[str] = []
        for msg in conversation:
            role = msg.get("role", "")
            content = msg.get("content", "")
            if not content:
                continue
            if role == "assistant":
                trace_lines.append(f"[Agent]: {content[:2000]}")
            elif role == "tool" or role == "observation":
                trace_lines.append(f"[Tool output]: {content[:1000]}")
        if trace_lines:
            parts.append("Validator exploit trace:\n" + "\n".join(trace_lines[:40]))

    tool_calls = validation_result.get("tool_calls", [])
    if tool_calls:
        tc_lines: list[str] = []
        for tc in tool_calls[:20]:
            name = tc.get("tool") or tc.get("name", "")
            args = tc.get("args") or tc.get("arguments") or {}
            result = tc.get("result", "")
            tc_lines.append(f"Tool: {name}\nArgs: {json.dumps(args, default=str)[:400]}\nResult: {str(result)[:600]}")
        if tc_lines:
            parts.append("Tool calls used during exploitation:\n" + "\n\n".join(tc_lines))

    exploit_script = validation_result.get("exploit_script", "")
    if exploit_script:
        parts.append(f"Exploit script used:\n```python\n{exploit_script[:2000]}\n```")

    return "\n\n---\n\n".join(parts)


def _fallback_writeup(vuln_info: str) -> str:
    return f"""## Overview
This lab demonstrates a **{vuln_info}** vulnerability. Your goal is to exploit it and retrieve the flag.

## Reconnaissance
- Browse the application and map all routes and parameters.
- Look for user-controlled inputs that interact with backend systems.
- Check page source, error messages, and HTTP response headers for clues.

## Identifying the Vulnerability
- Test boundary-breaking inputs on suspicious parameters.
- Observe how the application responds differently to unexpected input.
- Trace which input reaches the vulnerable code path.

## Exploitation
- Once confirmed, craft a payload that reaches the vulnerable sink.
- Chain requests as needed to escalate access and retrieve the flag.

## Tools & Commands
- Browser DevTools — inspect requests and responses
- `curl` — craft and repeat HTTP requests manually
- Burp Suite or a proxy — intercept and modify requests

## What to Look For
- The flag is in the format `CTFWITHAI{{...}}`
- Focus on what makes the vulnerability exploitable, not just that it exists.
"""


def generate_solution_artifacts(
    *,
    spec: dict[str, Any],
    workspace_dir: str,
    validation_summary: str = "",
    validation_result: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Create the walkthrough guide for the lab:
      - writeup.md       (markdown, stored in DB and served to frontend)
      - meta/solution.json  (structured metadata)

    Uses the HackerAgent's exploit trace when available so the guide
    reflects the actual exploitation path.
    """
    workspace = Path(workspace_dir)
    meta_dir = workspace / "meta"
    meta_dir.mkdir(parents=True, exist_ok=True)

    vuln_info = spec.get("vuln_type") or str(spec.get("context", "custom vulnerability"))
    expected_flag = str(spec.get("flag", ""))

    trace = _extract_validator_trace(validation_result or {})

    user_prompt = f"""Lab vulnerability: {vuln_info}
Difficulty: {spec.get("difficulty", "medium")}
Category: {spec.get("category", "web")}
Framework/language: {spec.get("language", "unknown")} / {spec.get("framework", "unknown")}

{f"Validator trace (how the lab was confirmed exploitable):{chr(10)}{trace[:6000]}" if trace else f"Validator summary:{chr(10)}{validation_summary[:3000]}"}

Write a complete step-by-step walkthrough guide for this lab.
A student who is stuck should be able to follow this and successfully exploit the vulnerability.
Do not reveal the actual flag — use CTFWITHAI{{...}} as placeholder.
"""

    try:
        raw_md = call_llm(
            system_prompt=SYSTEM_PROMPT,
            user_prompt=user_prompt,
            temperature=0.3,
            max_tokens=2800,
            model_override=VALIDATOR_MODEL,
            agent_label="writeup_ai",
        ).strip()
    except Exception as e:
        logger.warning("[Writeup Agent] LLM call failed: %s", e)
        raw_md = ""

    if not raw_md:
        raw_md = _fallback_writeup(vuln_info)

    writeup_md = _redact_flag(raw_md, expected_flag)
    if not writeup_md.strip():
        writeup_md = _fallback_writeup(vuln_info)

    hints = [
        f"Start by mapping all routes and parameters in the application.",
        f"Look for inputs that influence backend behavior related to {vuln_info.replace('_', ' ')}.",
        "Test boundary-breaking inputs and observe how the response changes.",
        "Once you confirm the vulnerability, chain the minimum steps to reach the flag.",
    ]

    solution_payload = {
        "title": f"Walkthrough: {vuln_info}",
        "vuln_type": vuln_info,
        "difficulty": spec.get("difficulty", "medium"),
        "sections_markdown": writeup_md,
        "hints": hints,
        "generated_by": "writeup_agent",
    }

    solution_path = meta_dir / "solution.json"
    hints_path = meta_dir / "hints.json"
    writeup_md_path = workspace / "writeup.md"

    solution_path.write_text(json.dumps(solution_payload, indent=2), encoding="utf-8")
    hints_path.write_text(json.dumps({"hints": hints}, indent=2), encoding="utf-8")
    writeup_md_path.write_text(writeup_md, encoding="utf-8")

    logger.info("[Writeup Agent] Walkthrough written to %s", writeup_md_path)
    return {
        "status": "success",
        "solution_path": str(solution_path),
        "hints_path": str(hints_path),
        "writeup_md_path": str(writeup_md_path),
        "writeup_md": writeup_md,
    }
