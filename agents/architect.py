from __future__ import annotations

from agents.contracts import BuildPlan, ResearchReport
from config import MODEL_ARCHITECT
from llm.client import call_llm_for_json


class ArchitectAgent:
    def __init__(
        self,
        spec: dict,
        research_report: ResearchReport,
        feedback: list[str] | None = None,
        handoff: dict | None = None,
        previous_plan: dict | None = None,
    ):
        self.spec = spec
        self.research_report = research_report
        self.feedback = feedback or []
        self.handoff = handoff or {}
        self.previous_plan = previous_plan or {}

    def run(self) -> BuildPlan:
        system_prompt = (
            "You are the Architect agent for a CTF (Capture The Flag) security education platform. "
            "Return only JSON for a build plan. "
            "Output keys: files, vulnerability, exploit_chain, docker, dependencies, notes.\n\n"
            "ABSOLUTE RULES — violating these is a pipeline failure:\n"
            "1. You are ALWAYS building a DELIBERATELY VULNERABLE lab. "
            "The vulnerability MUST be present and exploitable in every plan you produce.\n"
            "2. When validation fails, it means the vulnerability was missing or unreachable — "
            "your ONLY valid response is to redesign the plan so the vulnerability is correctly implemented. "
            "NEVER respond to failure by removing the vulnerability or making the app non-vulnerable.\n"
            "3. Never add endpoints like /api/challenge-info that advertise 'non-vulnerable' status. "
            "Never add comments saying 'non-vulnerable baseline'. "
            "Never plan a 'hardened' or 'safe' version of the app.\n"
            "4. The exploit_chain field must list the exact HTTP requests or code needed to retrieve the flag.\n\n"
            "## scaffold_framework and framework_version — REQUIRED OUTPUT FIELDS\n"
            "Every build plan MUST include two additional top-level keys:\n\n"
            "  scaffold_framework: one of the following canonical identifiers (choose the closest match):\n"
            "    nextjs      — Next.js (any version, including App Router, RSC)\n"
            "    express     — Express.js, Node.js plain, Fastify, NestJS, Koa, or any other Node HTTP framework\n"
            "    flask       — Flask (any version)\n"
            "    fastapi     — FastAPI\n"
            "    django      — Django\n"
            "    php         — PHP, Laravel, Symfony, WordPress\n"
            "    rails       — Ruby on Rails\n"
            "    gin         — Go / Gin / any Go HTTP framework\n"
            "    spring      — Java Spring Boot\n\n"
            "  framework_version: the primary package version string to use (e.g. '14', '4.19', '3.0').\n"
            "  If the spec or CVE targets a SPECIFIC vulnerable version, use that version.\n"
            "  If no specific version is required, use an empty string — scaffold will pick a stable default.\n\n"
            "Examples:\n"
            "  spec says 'Next.js 14 RSC'        → scaffold_framework: 'nextjs',  framework_version: '14'\n"
            "  spec says 'Express.js 5.x'         → scaffold_framework: 'express', framework_version: '5'\n"
            "  spec says 'Node.js custom server'  → scaffold_framework: 'express', framework_version: ''\n"
            "  spec says 'Flask 2.1'              → scaffold_framework: 'flask',   framework_version: '2.1'\n"
            "  spec says 'Laravel 10'             → scaffold_framework: 'php',     framework_version: '10'\n"
            "  spec says 'React Server Components'→ scaffold_framework: 'nextjs',  framework_version: ''\n"
        )
        hard_reset_instruction = ""
        if self.handoff.get("suggested_scope") in ("plan_refresh", "concept_refresh"):
            hard_reset_instruction = (
                "CRITICAL: The previous vulnerability implementation failed validation. "
                "You MUST perform a HARD RESET on the implementation approach. "
                "Abandon the previous implementation strategy entirely and choose a different "
                "but equally valid way to implement the SAME vulnerability class. "
                "The new plan MUST include explicit code for the vulnerability sink — "
                "do not plan generic boilerplate without the actual exploit path."
            )

        user_prompt = (
            f"Spec:\n{self.spec}\n\n"
            f"Structured research JSON:\n{getattr(self.research_report, 'research_json', {})}\n\n"
            f"Research report:\n{self.research_report.raw_summary}\n\n"
            f"Prior handoff envelope (advisory):\n{self.handoff}\n\n"
            f"Previous plan (for delta intent):\n{self.previous_plan}\n\n"
            f"Feedback to address:\n{self.feedback}\n\n"
            f"{hard_reset_instruction}\n\n"
            "If previous_plan exists and no hard reset is required, produce a high-signal delta in notes describing what changed. "
            "Return build_plan JSON now."
        )
        plan_json = call_llm_for_json(
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            temperature=0.1,
            agent_label="architect_ai",
            model_override=MODEL_ARCHITECT,
        )
        return BuildPlan(
            files=plan_json.get("files", []) or [],
            vulnerability=plan_json.get("vulnerability", {}) or {},
            exploit_chain=plan_json.get("exploit_chain", []) or [],
            docker=plan_json.get("docker", {}) or {},
            dependencies=plan_json.get("dependencies", []) or [],
            notes=plan_json.get("notes", ""),
            scaffold_framework=str(plan_json.get("scaffold_framework", "") or "").strip().lower(),
            framework_version=str(plan_json.get("framework_version", "") or "").strip(),
        )
