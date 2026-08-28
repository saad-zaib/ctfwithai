from graph.engine import PipelineGraph


def test_route_after_critic_fail_goes_to_coder():
    g = PipelineGraph()
    nxt = g._route_after_critic({"critic_review": {"passed": False}})
    assert nxt == "coder"


def test_route_after_critic_pass_goes_to_devops():
    g = PipelineGraph()
    nxt = g._route_after_critic({"critic_review": {"passed": True}})
    assert nxt == "devops"


def test_route_after_critic_repeated_same_issues_goes_architect():
    g = PipelineGraph()
    nxt = g._route_after_critic(
        {
            "critic_review": {"passed": False},
            "critic_same_issue_streak": 3,
            "pending_feedback": ["same blocker"],
        }
    )
    assert nxt == "architect"


def test_route_after_critic_stalled_goes_done():
    g = PipelineGraph()
    nxt = g._route_after_critic(
        {"critic_review": {"passed": False}, "final_status": "critic_stalled"}
    )
    assert nxt == "done"


def test_run_critic_marks_stalled_after_max_total_failures(monkeypatch, tmp_path):
    g = PipelineGraph()

    monkeypatch.setattr("graph.engine.CRITIC_MAX_TOTAL_FAILURES", 2)

    class _FakeReview:
        passed = False
        issues = ["missing vuln sink", "route mismatch", "flag unreachable"]
        deterministic_issues = []
        llm_issues = issues
        llm_recommendations = []
        summary = "failed"

    class _FakeCriticAgent:
        def __init__(self, workspace_dir, plan):
            self.workspace_dir = workspace_dir
            self.plan = plan

        def run(self):
            return _FakeReview()

    monkeypatch.setattr("graph.engine.CriticAgent", _FakeCriticAgent)

    state = {
        "workspace_dir": str(tmp_path),
        "build_plan": {},
        "error_history": [],
        "pending_feedback": [],
        "handoff_history": [],
        "route_history": [],
        "critic_fail_streak": 0,
        "critic_total_failures": 0,
        "final_status": "running",
    }

    state = g._run_critic(state)
    assert state["final_status"] == "running"
    assert state["critic_total_failures"] == 1

    state = g._run_critic(state)
    assert state["final_status"] == "critic_stalled"
    assert state["critic_total_failures"] == 2
    assert g._route_after_critic(state) == "done"


def test_route_after_devops_success_goes_to_validator_when_enabled():
    g = PipelineGraph()
    nxt = g._route_after_devops(
        {"deploy_result": {"success": True}, "validator_enabled": True}
    )
    assert nxt == "validator"


def test_route_after_validator_pass_goes_done():
    g = PipelineGraph()
    state = {
        "validation_result": {"passed": True},
        "validation_attempts_used": 1,
        "validation_max_attempts": 2,
    }
    nxt = g._route_after_validator(state)
    assert nxt == "done"
    assert state["final_status"] == "success"


def test_route_after_validator_first_failure_goes_architect():
    g = PipelineGraph()
    state = {
        "validation_result": {"passed": False, "details": "endpoint mismatch"},
        "validation_attempts_used": 1,
        "validation_max_attempts": 2,
    }
    nxt = g._route_after_validator(state)
    assert nxt == "architect"
    assert state.get("last_handoff", {}).get("suggested_scope") == "plan_refresh"


def test_route_after_validator_second_failure_goes_done():
    g = PipelineGraph()
    state = {
        "validation_result": {"passed": False, "details": "still not exploitable"},
        "validation_attempts_used": 2,
        "validation_max_attempts": 2,
    }
    nxt = g._route_after_validator(state)
    assert nxt == "done"
    assert state["final_status"] == "validation_failed"
