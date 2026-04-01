"""
prompts/__init__.py — Prompt loading and rendering.

Uses Jinja2 to render the system prompt with dynamic skill injection.
Resolves language/framework from spec or catalog defaults.
"""

from pathlib import Path
from jinja2 import Environment, FileSystemLoader, select_autoescape

from tools import get_tool_descriptions as _get_tool_descriptions


_PROMPTS_DIR = Path(__file__).parent
_SKILLS_DIR = Path(__file__).parent.parent / "skills"


def render_system_prompt(
    spec: dict,
    skill_content: str | None = None,
) -> str:
    """
    Render the Jinja2 system prompt with spec and skill injection.

    Args:
        spec: Lab specification dict with vuln_type, flag, description, language, framework.
        skill_content: Optional skill markdown to inject. If None, auto-loads from skills/.

    Returns:
        Fully rendered system prompt string.
    """
    # Auto-load skill if not provided
    if skill_content is None:
        from skills import load_skill
        skill_content = load_skill(spec.get("vuln_type", ""))

    # Resolve language/framework: user-specified > catalog default > None
    language = spec.get("language")
    framework = spec.get("framework")
    if not language:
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
        vuln_type=spec.get("vuln_type", "unknown"),
        flag=spec.get("flag", "CTF{flag_here}"),
        description=spec.get("description", ""),
        language=language,
        framework=framework,
        skill_content=skill_content or "",
        tool_descriptions=_get_tool_descriptions(),
    )
