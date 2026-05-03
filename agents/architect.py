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
            "4. The exploit_chain field must list the exact HTTP requests or code needed to retrieve the flag."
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
        )
