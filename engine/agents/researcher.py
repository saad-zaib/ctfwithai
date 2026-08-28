from __future__ import annotations

import json
from typing import Any

from agents.contracts import ResearchReport
from agents.runtime import ToolAgentRunner
from config import MODEL_RESEARCHER, RESEARCHER_MAX_ITERATIONS
from llm.client import call_llm_for_json


def _empty_research_payload() -> dict[str, Any]:
    return {
        "query_plan": [],
        "compatibility_matrix": [],
        "exact_versions": [],
        "runtime_constraints": [],
        "exploit_feasibility": {
            "verdict": "unknown",
            "rationale": "",
            "required_conditions": [],
        },
        "known_blockers": [],
        "recommended_stack": {
            "language": "",
            "framework": "",
            "runtime": "",
            "notes": "",
        },
        "evidence": [],
        "analysis_notes": "",
        "confidence": 0.0,
    }


def _normalize_research_payload(payload: Any) -> dict[str, Any]:
    base = _empty_research_payload()
    if not isinstance(payload, dict):
        return base

    normalized = dict(base)

    def _list_of_strings(value: Any, limit: int = 20) -> list[str]:
        if isinstance(value, list):
            return [str(v).strip() for v in value if str(v).strip()][:limit]
        return []

    normalized["query_plan"] = _list_of_strings(payload.get("query_plan"), limit=12)
    normalized["runtime_constraints"] = _list_of_strings(payload.get("runtime_constraints"))
    normalized["known_blockers"] = _list_of_strings(payload.get("known_blockers"))

    compatibility_matrix = payload.get("compatibility_matrix")
    if isinstance(compatibility_matrix, list):
        normalized["compatibility_matrix"] = [
            row for row in compatibility_matrix if isinstance(row, dict)
        ][:20]

    exact_versions = payload.get("exact_versions")
    if isinstance(exact_versions, list):
        normalized["exact_versions"] = [
            row for row in exact_versions if isinstance(row, dict)
        ][:20]

    exploit_feasibility = payload.get("exploit_feasibility")
    if isinstance(exploit_feasibility, dict):
        normalized["exploit_feasibility"] = {
            "verdict": str(exploit_feasibility.get("verdict", "unknown")).strip(),
            "rationale": str(exploit_feasibility.get("rationale", "")).strip(),
            "required_conditions": _list_of_strings(
                exploit_feasibility.get("required_conditions"),
                limit=20,
            ),
        }

    recommended_stack = payload.get("recommended_stack")
    if isinstance(recommended_stack, dict):
        normalized["recommended_stack"] = {
            "language": str(recommended_stack.get("language", "")).strip(),
            "framework": str(recommended_stack.get("framework", "")).strip(),
            "runtime": str(recommended_stack.get("runtime", "")).strip(),
            "notes": str(recommended_stack.get("notes", "")).strip(),
        }

    evidence = payload.get("evidence")
    if isinstance(evidence, list):
        normalized["evidence"] = [row for row in evidence if isinstance(row, dict)][:30]

    normalized["analysis_notes"] = str(payload.get("analysis_notes", "")).strip()
    try:
        confidence = float(payload.get("confidence", 0.0))
    except Exception:
        confidence = 0.0
    normalized["confidence"] = max(0.0, min(1.0, confidence))

    return normalized


def _repair_research_json(raw_content: str, spec: dict, handoff: dict) -> dict[str, Any]:
    system_prompt = (
        "You repair malformed researcher output into strict JSON. "
        "Return only valid JSON with keys: "
        "query_plan, compatibility_matrix, exact_versions, runtime_constraints, "
        "exploit_feasibility, known_blockers, recommended_stack, evidence, "
        "analysis_notes, confidence."
    )
    user_prompt = (
        f"Spec:\n{spec}\n\n"
        f"Handoff:\n{handoff}\n\n"
        f"Malformed researcher output:\n{raw_content}\n\n"
        "Repair this into valid JSON now."
    )
    return call_llm_for_json(
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        temperature=0.0,
        agent_label="researcher_ai",
        model_override=MODEL_RESEARCHER,
    )


class ResearcherAgent:
    def __init__(self, spec: dict, sandbox=None, handoff: dict | None = None):
        self.spec = spec
        self.sandbox = sandbox
        self.handoff = handoff or {}

    def run(self) -> ResearchReport:
        system_prompt = (
            "You are the Researcher agent for CTF generation. "
            "Use web_search with output_format='json' to gather evidence. "
            "Return ONLY strict JSON with keys: "
            "query_plan, compatibility_matrix, exact_versions, runtime_constraints, "
            "exploit_feasibility, known_blockers, recommended_stack, evidence, "
            "analysis_notes, confidence. "
            "Keep analysis_notes concise but include nuanced caveats."
        )
        runner = ToolAgentRunner(
            system_prompt=system_prompt,
            model=MODEL_RESEARCHER,
            agent_label="researcher_ai",
            tool_names=["web_search"],
            sandbox=self.sandbox,
            max_iterations=RESEARCHER_MAX_ITERATIONS,
        )
        user_msg = (
            f"Lab spec:\n{self.spec}\n\n"
            f"Prior handoff context (advisory):\n{self.handoff}\n\n"
            "Research exact package/runtime compatibility and exploit feasibility pitfalls."
        )
        result = runner.run(user_message=user_msg)
        raw_content = (result.get("content") or "").strip()

        parsed: dict[str, Any] | None = None
        try:
            maybe = json.loads(raw_content) if raw_content else {}
            if isinstance(maybe, dict):
                parsed = maybe
        except Exception:
            parsed = None

        if parsed is None:
            try:
                parsed = _repair_research_json(raw_content, self.spec, self.handoff)
            except Exception:
                parsed = _empty_research_payload()

        structured = _normalize_research_payload(parsed)

        findings: list[str] = []
        findings.extend(structured.get("known_blockers", [])[:8])
        findings.extend(structured.get("runtime_constraints", [])[:8])
        if not findings:
            findings.extend(structured.get("query_plan", [])[:6])

        compatibility_notes: list[str] = []
        for row in structured.get("compatibility_matrix", [])[:10]:
            if isinstance(row, dict):
                framework = str(row.get("framework", "")).strip()
                version = str(row.get("version", "")).strip()
                runtime = str(row.get("runtime", "")).strip()
                note = str(row.get("note", "")).strip()
                summary = " | ".join(x for x in (framework, version, runtime, note) if x)
                if summary:
                    compatibility_notes.append(summary)

        feasibility = structured.get("exploit_feasibility", {})
        verdict = str(feasibility.get("verdict", "unknown")).strip()
        rationale = str(feasibility.get("rationale", "")).strip()
        exploit_feasibility = f"{verdict}: {rationale}".strip(": ").strip()

        return ResearchReport(
            findings=findings[:20],
            compatibility_notes=compatibility_notes[:10],
            exploit_feasibility=exploit_feasibility[:1000],
            raw_summary=json.dumps(structured, ensure_ascii=False),
            research_json=structured,
        )
