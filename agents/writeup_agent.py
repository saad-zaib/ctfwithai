"""
writeup_agent.py

Generates student-facing blueprint guidance after lab generation.
Output is intentionally educational and non-exploit-specific.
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


SYSTEM_PROMPT = """You are an expert CTF mentor and technical writer.
Write a concise educational blueprint for solving a security lab.

STRICT OUTPUT SAFETY RULES:
- Do NOT include exact exploit payload strings.
- Do NOT include exact command lines that directly extract the flag.
- Do NOT include copy-paste curl/bash/python exploit scripts.
- Do NOT include the actual flag value.

ALLOWED DETAIL LEVEL (MODERATE BLUEPRINT):
- Mention likely vulnerable endpoints/parameter families.
- Explain recon strategy and testing approach conceptually.
- Explain why exploitation should work in principle.
- Provide defensive learning takeaways at the end.

Return markdown only.
"""


_FLAG_RE = re.compile(r"CTF\{[^}]+\}", re.IGNORECASE)
_DIRECT_EXPLOIT_PATTERNS = [
    re.compile(r"(?i)\bunion\s+select\b"),
    re.compile(r"(?i)<script>.*?</script>", re.DOTALL),
    re.compile(r"(?i)\bgopher://"),
    re.compile(r"(?i)\b(cat|less|more)\s+/flag"),
    re.compile(r"(?i)\bcurl\s+http"),
    re.compile(r"(?i)\bwget\s+http"),
    re.compile(r"(?i)python3?\s+-c\s+"),
    re.compile(r"(?i)\$\(.+\)"),
    re.compile(r"(?i)\b;\s*cat\b"),
]


def _sanitize_writeup(text: str, expected_flag: str = "") -> str:
    out = text or ""
    out = _FLAG_RE.sub("[REDACTED_FLAG]", out)
    if expected_flag:
        out = out.replace(expected_flag, "[REDACTED_FLAG]")

    cleaned_lines: list[str] = []
    for line in out.splitlines():
        if any(p.search(line) for p in _DIRECT_EXPLOIT_PATTERNS):
            continue
        cleaned_lines.append(line)
    out = "\n".join(cleaned_lines).strip()
    return out


def _derive_default_hints(spec: dict[str, Any]) -> list[str]:
    vuln = (spec.get("vuln_type") or spec.get("category") or "web vulnerability").replace("_", " ")
    return [
        f"Map the application routes and identify where user input influences server behavior related to {vuln}.",
        "Focus on one suspicious endpoint/parameter family and test boundary-breaking inputs safely.",
        "Track how backend state changes after each request to understand the exploitable path.",
        "Once behavior is confirmed, chain the minimum required steps to reach sensitive data exposure.",
    ]


def generate_solution_artifacts(
    *,
    spec: dict[str, Any],
    workspace_dir: str,
    validation_summary: str = "",
) -> dict[str, Any]:
    """
    Create immediate-access solution artifacts:
      - meta/solution.json (structured blueprint)
      - writeup.md (renderable markdown)
    Returns status metadata for orchestrator response.
    """
    workspace = Path(workspace_dir)
    meta_dir = workspace / "meta"
    meta_dir.mkdir(parents=True, exist_ok=True)

    vuln_info = spec.get("vuln_type") or str(spec.get("context", "custom vulnerability"))
    user_prompt = f"""Lab vulnerability target: {vuln_info}
Difficulty: {spec.get("difficulty", "medium")}
Category: {spec.get("category", "web")}

Validator summary (for context only):
{(validation_summary or "")[:7000]}

Write a moderate-detail blueprint with sections:
1) Recon Blueprint
2) Vulnerability Confirmation Blueprint
3) Exploit Path Blueprint (conceptual only)
4) Common Pitfalls
5) Learning Takeaways
"""

    try:
        raw_md = call_llm(
            system_prompt=SYSTEM_PROMPT,
            user_prompt=user_prompt,
            temperature=0.2,
            max_tokens=2200,
            model_override=VALIDATOR_MODEL,
            agent_label="writeup_ai",
        ).strip()
    except Exception as e:
        logger.warning("[Writeup Agent] LLM generation failed: %s", e)
        raw_md = ""

    if not raw_md:
        raw_md = (
            f"# Blueprint Guide: {vuln_info}\n\n"
            "## Recon Blueprint\n"
            "- Enumerate routes and inputs.\n"
            "- Identify suspicious trust boundaries.\n\n"
            "## Vulnerability Confirmation Blueprint\n"
            "- Validate that user-controlled input reaches a risky sink.\n\n"
            "## Exploit Path Blueprint\n"
            "- Chain requests conceptually from input control to sensitive exposure.\n\n"
            "## Learning Takeaways\n"
            "- Understand why input handling and trust boundaries matter.\n"
        )

    sanitized_md = _sanitize_writeup(raw_md, expected_flag=str(spec.get("flag", "")))
    if not sanitized_md:
        sanitized_md = "# Blueprint Guide\n\nUse route mapping and sink tracing to derive the exploit path conceptually."

    hints = _derive_default_hints(spec)
    solution_payload = {
        "title": f"Blueprint Guide: {spec.get('vuln_type') or spec.get('category') or 'lab'}",
        "access_policy": "immediate",
        "detail_level": "moderate_blueprint",
        "safe_mode": True,
        "sections_markdown": sanitized_md,
        "hints": hints,
        "generated_by": "writeup_agent",
    }

    solution_path = meta_dir / "solution.json"
    hints_path = meta_dir / "hints.json"
    writeup_md_path = workspace / "writeup.md"

    solution_path.write_text(json.dumps(solution_payload, indent=2), encoding="utf-8")
    hints_path.write_text(json.dumps({"hints": hints}, indent=2), encoding="utf-8")
    writeup_md_path.write_text(sanitized_md, encoding="utf-8")

    logger.info("[Writeup Agent] Solution artifacts generated at %s", solution_path)
    return {
        "status": "success",
        "solution_path": str(solution_path),
        "hints_path": str(hints_path),
        "writeup_md_path": str(writeup_md_path),
    }

