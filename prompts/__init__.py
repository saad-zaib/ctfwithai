"""
prompts/__init__.py — Prompt loading and rendering.

Uses Jinja2 to render the system prompt with dynamic skill injection.
Resolves language/framework from spec or catalog defaults.
Supports generalist mode via opaque context blob.
"""

import json
from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape

from tools import get_tool_descriptions as _get_tool_descriptions


_PROMPTS_DIR = Path(__file__).parent
_SKILLS_DIR = Path(__file__).parent.parent / "skills"


def _fuzzy_get(d: dict, *candidates, default=None):
    """Try multiple key name variations, return the first match."""
    if not isinstance(d, dict):
        return default
    for key in candidates:
        if key in d:
            return d[key]
    return default


def render_system_prompt(
    spec: dict,
    skill_content: str | None = None,
) -> str:
    """
    Render the Jinja2 system prompt with spec and skill injection.

    Two modes:
      1. Skill-based: vuln_type is set → loads skill blueprint, injects it
      2. Generalist:  context is set   → serializes context as writeup_context

    Args:
        spec: Lab specification dict.
        skill_content: Optional skill markdown to inject. If None, auto-loads from skills/.

    Returns:
        Fully rendered system prompt string.
    """
    # Auto-load skill if not provided (only when vuln_type exists)
    if skill_content is None and spec.get("vuln_type"):
        from skills import load_skill
        skill_content = load_skill(spec.get("vuln_type", ""))

    # Resolve language/framework: user-specified > context > catalog default > None
    language = spec.get("language")
    framework = spec.get("framework")

    # ── Extract from context blob (generalist mode) ──
    writeup_context = ""
    ctx = spec.get("context")
    if ctx and isinstance(ctx, dict):
        # Try to extract language/framework from context if not already set
        ts = _fuzzy_get(ctx, "tech_stack", "techstack", "stack", "technology", default={})
        if isinstance(ts, dict):
            if not language:
                language = _fuzzy_get(ts, "language", "lang", "programming_language")
            if not framework:
                framework = _fuzzy_get(ts, "framework", "fw", "web_framework")

        # Build a clean context for the AI prompt — strip raw article text
        clean_ctx = {k: v for k, v in ctx.items() if k != "source_content"}

        # If condensed_context exists, promote it to top-level visibility
        cc = clean_ctx.get("condensed_context")
        if cc and isinstance(cc, dict):
            # Build a human-readable header from condensed_context
            cc_lines = [
                "=== BUILD INSTRUCTIONS (from writeup analysis) ===",
                f"Vulnerability: {cc.get('what_the_vuln_is', 'N/A')}",
                f"Setup: {cc.get('how_to_set_it_up', 'N/A')}",
                f"Affected versions: {cc.get('affected_versions', 'N/A')}",
                f"Exploitation: {cc.get('exploitation_steps', 'N/A')}",
                "=== END BUILD INSTRUCTIONS ===",
                "",
            ]
            writeup_context = "\n".join(cc_lines) + "\n" + json.dumps(clean_ctx, indent=2, default=str)
        else:
            writeup_context = json.dumps(clean_ctx, indent=2, default=str)

    # ── Catalog defaults (only for skill-based mode) ──
    if not language and spec.get("vuln_type"):
        try:
            from skills.catalog import get_best_language
            language, default_framework = get_best_language(spec.get("vuln_type", ""))
            if not framework:
                framework = default_framework
        except ImportError:
            pass

    env = Environment(
        loader=FileSystemLoader([str(_PROMPTS_DIR), str(_SKILLS_DIR)]),
        autoescape=select_autoescape(enabled_extensions=(), default_for_string=False),
    )

    template = env.get_template("system_prompt.jinja")

    return template.render(
        vuln_type=spec.get("vuln_type", ""),
        flag=spec.get("flag", "CTF{flag_here}"),
        description=spec.get("description", ""),
        language=language,
        framework=framework,
        skill_content=skill_content or "",
        writeup_context=writeup_context,
        tool_descriptions=_get_tool_descriptions(),
    )

