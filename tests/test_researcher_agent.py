import agents.researcher as researcher_module


def test_researcher_parses_strict_json_content(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "status": "completed",
                "content": (
                    "{"
                    "\"query_plan\":[\"check next/react compatibility\"],"
                    "\"compatibility_matrix\":[{\"framework\":\"next\",\"version\":\"14.2.0\",\"runtime\":\"node20\",\"note\":\"ok\"}],"
                    "\"exact_versions\":[{\"name\":\"next\",\"version\":\"14.2.0\"}],"
                    "\"runtime_constraints\":[\"node>=20\"],"
                    "\"exploit_feasibility\":{\"verdict\":\"feasible\",\"rationale\":\"sink present\",\"required_conditions\":[\"unsafe deserialize\"]},"
                    "\"known_blockers\":[\"missing root layout\"],"
                    "\"recommended_stack\":{\"language\":\"javascript\",\"framework\":\"next\",\"runtime\":\"node20\",\"notes\":\"use app router\"},"
                    "\"evidence\":[{\"title\":\"Next docs\",\"url\":\"https://example.com\",\"snippet\":\"...\"}],"
                    "\"analysis_notes\":\"Need app/layout for app router.\","
                    "\"confidence\":0.82"
                    "}"
                ),
            }

    monkeypatch.setattr(researcher_module, "ToolAgentRunner", _FakeRunner)
    agent = researcher_module.ResearcherAgent(spec={"title": "x"})
    report = agent.run()
    assert isinstance(report.research_json, dict)
    assert report.research_json.get("confidence") == 0.82
    assert "missing root layout" in report.findings


def test_researcher_repairs_malformed_output(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {"status": "completed", "content": "not json at all"}

    def _fake_repair(**kwargs):
        return {
            "query_plan": ["q1"],
            "compatibility_matrix": [],
            "exact_versions": [],
            "runtime_constraints": ["node>=18"],
            "exploit_feasibility": {
                "verdict": "unknown",
                "rationale": "insufficient data",
                "required_conditions": [],
            },
            "known_blockers": [],
            "recommended_stack": {"language": "js", "framework": "next", "runtime": "node20", "notes": ""},
            "evidence": [],
            "analysis_notes": "repair pass",
            "confidence": 0.5,
        }

    monkeypatch.setattr(researcher_module, "ToolAgentRunner", _FakeRunner)
    monkeypatch.setattr(researcher_module, "call_llm_for_json", _fake_repair)
    agent = researcher_module.ResearcherAgent(spec={"title": "x"})
    report = agent.run()
    assert report.research_json.get("analysis_notes") == "repair pass"
    assert report.research_json.get("confidence") == 0.5
