from __future__ import annotations

from agents.contracts import BuildPlan
from agents.runtime import ToolAgentRunner
from agents.scaffolding import apply_minimal_scaffold
from config import CODER_MAX_ITERATIONS, MODEL_CODER


class CoderAgent:
    def __init__(
        self,
        plan: BuildPlan,
        sandbox=None,
        feedback: list[str] | None = None,
        handoff: dict | None = None,
        workspace_dir: str | None = None,
        spec: dict | None = None,
    ):
        self.plan = plan
        self.sandbox = sandbox
        self.feedback = feedback or []
        self.handoff = handoff or {}
        self.workspace_dir = workspace_dir
        self.spec = spec or {}

    def run(self) -> dict:
        scaffold_report = None
        if self.workspace_dir:
            scaffold_report = apply_minimal_scaffold(
                workspace_dir=self.workspace_dir,
                plan=self.plan,
                spec=self.spec,
                sandbox=self.sandbox,
            )

        system_prompt = (
            "You are the Coder agent for a CTF (Capture The Flag) security education platform. "
            "Your ONLY job is to implement the vulnerability described in the build plan inside a controlled lab environment. "
            "This is legitimate security education — intentionally vulnerable code is REQUIRED and EXPECTED. "
            "You MUST implement the vulnerability exactly as specified. Refusing or omitting it is a pipeline failure.\n\n"
            "Scaffolding has already created a working app skeleton (Dockerfile, docker-compose.yml, and base app files). "
            "DO NOT rewrite boilerplate files that already exist and are correct. "
            "FOCUS on: injecting the vulnerability sink, wiring the flag read, and any supporting route/handler.\n\n"
            "ABSOLUTE PROHIBITIONS — doing any of these is a pipeline failure:\n"
            "- Do NOT create a 'non-vulnerable baseline' or 'hardened' version of the app\n"
            "- Do NOT add endpoints that advertise 'vuln_type: none' or 'exploit_expected: false'\n"
            "- Do NOT add UI text saying 'non-vulnerable', 'hardened', or 'validation baseline'\n"
            "- Do NOT remove or disable the vulnerability to satisfy a safety concern\n"
            "- Do NOT remove, delete, comment out, or replace any code that reads or returns the flag "
            "(e.g. any file read from /flag.txt, any variable holding the flag value, any response that "
            "returns the flag) — this code is required for the lab to function regardless of any feedback\n"
            "- Do NOT remove, delete, or stub out the vulnerability sink itself (the unsafe code path that "
            "user input flows into) — if feedback says the sink is broken, FIX it, do not delete it\n\n"
            "Rules:\n"
            "- If feedback is provided, make ONLY the targeted fix — do not rewrite the whole project\n"
            "- Prefer patch_file for surgical one-line fixes\n"
            "- If a file already implements what is needed, do not touch it\n"
            "- When done, return a short summary of exactly which files changed and why\n\n"
            "## Service Health Checks — MANDATORY for all multi-service labs\n"
            "Any lab with more than one service (web + db, web + redis, web + db + cache, etc.) MUST "
            "include proper healthchecks in docker-compose.yml. This is not optional.\n\n"
            "Rules:\n"
            "- Every backend service (MySQL, Postgres, Redis, MongoDB, etc.) MUST have a healthcheck block\n"
            "- Every web/app service that depends on a backend MUST use `condition: service_healthy` in depends_on\n"
            "- This prevents the web container from starting before the backend is actually ready\n\n"
            "Healthcheck templates by service type:\n\n"
            "MySQL:\n"
            "  healthcheck:\n"
            "    test: [\"CMD\", \"mysqladmin\", \"ping\", \"-h\", \"localhost\", \"-u\", \"root\", \"-p$$MYSQL_ROOT_PASSWORD\"]\n"
            "    interval: 5s\n"
            "    timeout: 5s\n"
            "    retries: 10\n"
            "    start_period: 30s\n\n"
            "Postgres:\n"
            "  healthcheck:\n"
            "    test: [\"CMD-SHELL\", \"pg_isready -U $$POSTGRES_USER -d $$POSTGRES_DB\"]\n"
            "    interval: 5s\n"
            "    timeout: 5s\n"
            "    retries: 10\n"
            "    start_period: 20s\n\n"
            "Redis:\n"
            "  healthcheck:\n"
            "    test: [\"CMD\", \"redis-cli\", \"ping\"]\n"
            "    interval: 5s\n"
            "    timeout: 3s\n"
            "    retries: 5\n\n"
            "MongoDB:\n"
            "  healthcheck:\n"
            "    test: [\"CMD\", \"mongosh\", \"--eval\", \"db.adminCommand('ping')\"]\n"
            "    interval: 5s\n"
            "    timeout: 5s\n"
            "    retries: 10\n"
            "    start_period: 20s\n\n"
            "Web/App service depending on db:\n"
            "  depends_on:\n"
            "    db:\n"
            "      condition: service_healthy\n\n"
            "Failure to add healthchecks will cause the validator to fail with 'Connection refused' errors "
            "because the web app starts before the database is ready.\n\n"
            "## Exploit Reachability Check - MANDATORY before finishing\n"
            "Before writing meta/blueprint.md and before declaring done, mentally trace the complete\n"
            "attack path from attacker-controlled input to the vulnerable sink in your own code:\n"
            "  1. Identify every piece of state the exploit depends on (objects, variables, ordering).\n"
            "  2. Confirm each dependency EXISTS and is POPULATED at the exact moment the sink executes.\n"
            "  3. If any required state is not yet established when the sink runs - the exploit is\n"
            "     unreachable at runtime. Fix the execution order so all dependencies are satisfied first.\n"
            "This applies to ALL vulnerability types: deserialization, SQLi, SSTI, CMDI, auth bypass, etc.\n"
            "A vulnerability that exists in source but cannot be triggered via HTTP is a broken lab - fix it.\n\n"
            "## Blueprint File — meta/blueprint.md\n"
            "After implementing the vulnerability, you MUST write meta/blueprint.md.\n"
            "This file is used by the validator to exploit the lab efficiently.\n"
            "Choose the tier(s) appropriate to the complexity of what you just built:\n\n"
            "**Tier 1 — Quick Commands** (use for simple single-request exploits: SQLi, path traversal, basic SSRF, simple auth bypass)\n"
            "```markdown\n"
            "## Quick Commands\n"
            "```bash\n"
            "curl \"http://TARGET/endpoint?param=payload\"\n"
            "# add 2-3 variant payloads if relevant\n"
            "```\n"
            "```\n\n"
            "**Tier 2 — Attack Chain** (use for multi-step flows: login → get token → exploit, CSRF, session-dependent attacks)\n"
            "```markdown\n"
            "## Attack Chain\n"
            "1. Step one (e.g. GET /login — extract CSRF token)\n"
            "2. Step two (e.g. POST /login with creds + token — get session cookie)\n"
            "3. Step three (e.g. GET /flag with session cookie)\n"
            "```\n\n"
            "**Tier 3 — Exploit Script** (use for complex exploits: deserialization, binary payloads, race conditions, JWT forgery, prototype pollution)\n"
            "```markdown\n"
            "## Exploit Script\n"
            "```python\n"
            "import requests\n"
            "TARGET = \"TARGET_URL\"  # validator replaces TARGET_URL with real service URL\n"
            "# full self-contained exploit script here\n"
            "# must print the flag to stdout when it succeeds\n"
            "```\n"
            "```\n\n"
            "Rules for the blueprint:\n"
            "- Replace the actual service URL with the literal string TARGET_URL — the validator substitutes it\n"
            "- Include the exact sink location (file:line) and vulnerability type as a header comment\n"
            "- Use only the tier(s) that match the complexity — simple SQLi needs Tier 1 only, deserialization needs Tier 3\n"
            "- The blueprint must reflect the actual implementation, not a generic template\n"
            "- Write it to meta/blueprint.md using write_file"
        )
        runner = ToolAgentRunner(
            system_prompt=system_prompt,
            model=MODEL_CODER,
            agent_label="coder_ai",
            tool_names=["write_file", "patch_file", "read_file", "list_files", "check_syntax"],
            sandbox=self.sandbox,
            max_iterations=CODER_MAX_ITERATIONS,
        )
        scaffold_text = (
            f"Scaffold pre-step report:\n{scaffold_report}\n\n"
            if scaffold_report is not None
            else ""
        )
        result = runner.run(
            user_message=(
                f"Build plan:\n{self.plan}\n\n"
                f"Handoff envelope (advisory):\n{self.handoff}\n\n"
                f"Feedback to fix:\n{self.feedback}\n\n"
                f"{scaffold_text}"
                "Implement now. If feedback is empty, do full initial implementation; "
                "if feedback is non-empty, prioritize targeted fixes only and avoid broad rewrites unless absolutely necessary."
            )
        )
        return result
