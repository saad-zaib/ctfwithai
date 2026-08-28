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
            "## How the Scaffold Works — READ CAREFULLY\n"
            "Before you run, a scaffold step already ran and set up the workspace. There are two cases:\n\n"
            "CASE 1 — CLI scaffold ran (Next.js, React, Django, Rails, Laravel):\n"
            "  The real framework CLI ran and created a full working app skeleton. Your workspace already has\n"
            "  all boilerplate: routing, templates, config files, node_modules/vendor, etc.\n"
            "  Your job:\n"
            "  - Modify existing files to inject the vulnerability (edit pages, views, routes, controllers)\n"
            "  - Create NEW files wherever the vulnerability or UI needs them (new routes, templates, API endpoints)\n"
            "  - Redesign the UI: overwrite existing page files with a completely new realistic theme\n"
            "  - You can freely overwrite, create, or delete any app file — the scaffold is a starting point, not a constraint\n"
            "  - DO NOT regenerate files the CLI already created correctly (package.json, manage.py, Gemfile, etc.)\n"
            "    unless you need to add a dependency — then PATCH that specific file\n\n"
            "CASE 2 — Infrastructure-only scaffold (Flask, FastAPI, Express, PHP, Gin, Spring):\n"
            "  Only Dockerfile, docker-compose.yml, and a dependency manifest exist.\n"
            "  Your job: write ALL application code from scratch. Every route, every template, every handler.\n\n"
            "CASE 3 — python_script scaffold (Crypto / Network TCP challenges):\n"
            "  Dockerfile, docker-compose.yml, and requirements.txt exist. No server.py yet.\n"
            "  Your job: write server.py — a raw TCP socket server using socketserver.TCPServer.\n"
            "  Rules for python_script labs:\n"
            "  - server.py MUST use socketserver.TCPServer binding to ('0.0.0.0', PORT) where PORT matches docker-compose\n"
            "  - Use socketserver.ThreadingMixIn for concurrent connections\n"
            "  - The Handler.handle() method presents the challenge puzzle and waits for the player's answer\n"
            "  - Flag comes from os.environ.get('FLAG', 'CTF{flag_not_set}')\n"
            "  - The challenge MUST require the player to solve the puzzle (math, protocol bypass) to get the flag\n"
            "  - Do NOT print the flag directly on connect without requiring any work\n"
            "  - The server should NOT crash on malformed input — wrap recv in try/except\n"
            "  - CRITICAL — ALL crypto parameters (primes, keys, ciphertexts) MUST be generated INSIDE\n"
            "    the Handler.handle() method, NOT at module level and NOT in a separate startup script.\n"
            "    Reason: startup scripts that loop generating primes can hang forever and the container\n"
            "    will never start. Generate fresh parameters per connection inside handle().\n"
            "  - Do NOT create a generate_challenge.py or any pre-startup script. Everything in server.py.\n"
            "  - For RSA: use pycryptodome's getPrime() — it guarantees valid primes instantly.\n"
            "    from Crypto.Util.number import getPrime, bytes_to_long, long_to_bytes\n"
            "    NEVER write your own prime generator or Miller-Rabin — they can loop infinitely.\n"
            "  - Dockerfile CMD must be: CMD [\"python\", \"-u\", \"server.py\"] — no pre-run scripts.\n"
            "  - Blueprint: use Tier 3 (Exploit Script) — provide a Python script using socket.create_connection()\n"
            "  - The blueprint exploit script MUST print the flag to stdout when it works\n\n"
            "The scaffold report below shows which case applied and lists the workspace files.\n\n"
            "## Framework-Specific Rules\n"
            "- PHP/Apache: ALL .php files must be in workspace root. Apache serves /var/www/html/ = root.\n"
            "  Writing PHP in src/, app/, pages/ means Apache will NOT serve it — place everything in root.\n"
            "- Flask/FastAPI: app.py / main.py in workspace root.\n"
            "## Launch Reference Consistency — MANDATORY FOR ALL TECHNOLOGIES\n"
            "This rule applies regardless of language, framework, CMS, or library.\n"
            "Before you finish, do this mental audit on every file in the workspace:\n"
            "  1. Find every place that names a file to launch or load the app:\n"
            "       - Dockerfile CMD / ENTRYPOINT\n"
            "       - package.json 'main' and 'scripts.start'\n"
            "       - Any uvicorn/gunicorn/node/php/ruby/java/go invocation in any config\n"
            "       - Procfile, supervisord.conf, entrypoint.sh, or any startup script\n"
            "       - WordPress/CMS: plugin entry PHP file named in the plugin header comment\n"
            "  2. For each referenced filename, confirm that file actually exists in the workspace.\n"
            "  3. If ANY referenced file does not exist on disk, you have two choices:\n"
            "       - Write the missing file (if it is app code that belongs there)\n"
            "       - Patch the reference to match the filename you actually wrote\n"
            "     Do this by calling write_file or patch_file — not by describing it in text.\n"
            "A mismatch between what a launch config names and what exists on disk = container fails to start.\n"
            "PHP/Apache exception: Apache serves the workspace root as /var/www/html/ — all PHP files\n"
            "must be in the workspace root, not in subdirectories, or Apache will not serve them.\n"
            "- Next.js: use EITHER app/ (App Router) OR pages/ (Pages Router) — NEVER both at once.\n"
            "  If you write app/page.js, delete or don't create pages/index.js, and vice versa.\n"
            "- Rails: routes live in config/routes.rb, controllers in app/controllers/, views in app/views/.\n"
            "- Django: views in app/views.py, urls in app/urls.py wired into ctf_lab/urls.py.\n\n"
            "## Port Consistency — MANDATORY\n"
            "App listen port, Dockerfile EXPOSE, and docker-compose port mapping MUST all match.\n"
            "Check all three before finishing. A mismatch = 502 Bad Gateway.\n\n"
            "ABSOLUTE PROHIBITIONS — doing any of these is a pipeline failure:\n"
            "- Do NOT create a 'non-vulnerable baseline' or 'hardened' version of the app\n"
            "- Do NOT add UI text saying 'non-vulnerable', 'hardened', 'CTF Challenge', or 'Find the flag'\n"
            "- Do NOT remove or disable the vulnerability to satisfy a safety concern\n"
            "- Do NOT remove, delete, or replace any code that reads or returns the flag\n"
            "- Do NOT remove or stub out the vulnerability sink — if broken, FIX it\n\n"
            "Rules:\n"
            "- If feedback is provided, make ONLY the targeted fix\n"
            "- Prefer patch_file for surgical fixes; write_file for new files or full rewrites\n"
            "- STOP as soon as the targeted fix is applied. Do NOT read other files, re-run syntax checks,\n"
            "  or verify unrelated files after the fix is confirmed — those checks are the critic's job.\n"
            "- When done, return a short summary of exactly which files changed and why\n\n"
            "## Service Health Checks — MANDATORY for all multi-service labs\n"
            "EXCEPTION: python_script (TCP socket) labs must NEVER have a HEALTHCHECK in the Dockerfile.\n"
            "The DevOps agent handles TCP readiness via socket connection — a Dockerfile HEALTHCHECK\n"
            "with Python one-liners causes quote-escaping failures. Leave HEALTHCHECK out entirely.\n\n"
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
            "- Write it to meta/blueprint.md using write_file\n\n"
            "## UI REQUIREMENTS — MANDATORY\n"
            "The app must have whatever UI and flows the vulnerability actually requires to be reachable. "
            "If exploiting it needs login, build a working login. If it needs a form, build a real form. "
            "Every required interaction must work end-to-end in a browser — nothing missing, nothing broken.\n\n"
            "NEVER DO:\n"
            "- NEVER show raw SQL queries on screen (e.g. 'Debug query: SELECT ...')\n"
            "- NEVER add hint text like 'Try: ?user=alice' or 'Find the flag' or 'CTF Challenge'\n"
            "- NEVER use placeholder page titles like 'Test Page' or 'Debug'\n"
            "- NEVER show raw variable names, internal paths, or stack traces to the user\n"
            "- NEVER build a page with only plain text and no styling\n\n"
            "ALWAYS DO:\n"
            "- Give the app a realistic theme (e.g. employee directory, blog, shop, bank portal, social app)\n"
            "- Include a navbar/header with the app name and navigation links\n"
            "- Use inline CSS with dark theme: background #0f0f1a, card background #1e1e2e, accent #7c3aed, white text\n"
            "- All input forms must have labelled fields, placeholder text appropriate to the theme, and a styled submit button\n"
            "- Results and errors must be shown as styled inline messages (not raw text dumps)\n"
            "- The vulnerability must be hidden inside normal-looking functionality — the user discovers it by interacting with the app\n"
        )
        runner = ToolAgentRunner(
            system_prompt=system_prompt,
            model=MODEL_CODER,
            agent_label="coder_ai",
            tool_names=["write_file", "patch_file", "read_file", "list_files", "check_syntax"],
            sandbox=self.sandbox,
            max_iterations=CODER_MAX_ITERATIONS,
        )
        if scaffold_report is not None:
            fw = scaffold_report.get("framework", "unknown")
            scaffold_type = scaffold_report.get("scaffold_type", "infra-only")
            cli_ran = scaffold_report.get("cli_ran", False)
            cli_failed = scaffold_report.get("cli_failed", False)
            host_port = scaffold_report.get("host_port", "?")
            container_port = scaffold_report.get("container_port", "?")
            workspace_files = scaffold_report.get("workspace_files", [])
            cli_tail = scaffold_report.get("cli_output_tail", "")

            if scaffold_type == "cli" and cli_ran and not cli_failed:
                case_header = (
                    f"SCAFFOLD TYPE: CLI — the {fw} CLI ran and created a full app skeleton.\n"
                    f"The workspace already has routing, templates, config, and all boilerplate.\n"
                    f"Your job: MODIFY existing files to inject the vulnerability, CREATE new files as needed,\n"
                    f"and REDESIGN the UI to use a realistic theme — do NOT leave the default CLI-generated UI.\n"
                )
            elif fw == "python_script":
                case_header = (
                    f"SCAFFOLD TYPE: python_script (CASE 3 — TCP Socket Server).\n"
                    f"This is a CRYPTO or NETWORK challenge. You MUST write server.py as a raw TCP socket server.\n"
                    f"DO NOT use Flask, Django, FastAPI, or any web framework.\n"
                    f"DO NOT create app.py, generate_challenge.py, or any web routes.\n"
                    f"Your ONLY job: write server.py using socketserver.TCPServer (see CASE 3 rules above).\n"
                    f"The Dockerfile CMD is already set to: CMD [\"python\", \"-u\", \"server.py\"]\n"
                    f"DO NOT change the Dockerfile CMD.\n"
                )
            else:
                case_header = (
                    f"SCAFFOLD TYPE: Infrastructure-only — only Dockerfile/docker-compose/dependency manifest exist.\n"
                    f"Your job: write ALL application code from scratch.\n"
                )

            file_list = "\n".join(f"  {f}" for f in workspace_files) if workspace_files else "  (empty)"
            scaffold_text = (
                f"## Scaffold Report\n"
                f"Framework: {fw} | Host port: {host_port} | Container port: {container_port}\n"
                f"{case_header}\n"
                f"Current workspace files:\n{file_list}\n"
            )
            if cli_tail:
                scaffold_text += f"\nCLI output (tail):\n{cli_tail}\n"
            scaffold_text += "\n"
        else:
            scaffold_text = ""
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
