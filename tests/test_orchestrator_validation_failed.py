import orchestrator as orchestrator_module


def test_generate_lab_returns_success_with_validation_failed_after_max_attempts(monkeypatch, tmp_path):
    monkeypatch.setattr(orchestrator_module, "check_docker_access", lambda: (True, "ok"))
    monkeypatch.setattr(orchestrator_module, "get_usage_events", lambda: [])
    monkeypatch.setattr(orchestrator_module, "fs_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "docker_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "reporting_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "analysis_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "memory_set_spec", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "VALIDATOR_ENABLED", True)

    class _FakeSandbox:
        last_instance = None

        def __init__(self):
            type(self).last_instance = self
            self.host_workspace_dir = tmp_path / "lab_workspace"
            self.assigned_port = 3012
            self.cleanup_called = False

        def start(self, lab_id):
            self.host_workspace_dir.mkdir(parents=True, exist_ok=True)

        def cleanup(self):
            self.cleanup_called = True

    monkeypatch.setattr(orchestrator_module, "DockerSandbox", _FakeSandbox)
    monkeypatch.setattr(
        orchestrator_module,
        "generate_solution_artifacts",
        lambda **kwargs: {"status": "ok", "writeup_md_path": "", "solution_path": "", "hints_path": ""},
    )

    orch = orchestrator_module.Orchestrator()
    monkeypatch.setattr(
        orch.pipeline,
        "run",
        lambda initial_state: {
            "final_status": "validation_failed",
            "route_history": ["researcher", "architect", "coder", "critic", "devops", "validator", "architect", "coder", "critic", "devops", "validator"],
            "error_history": ["VALIDATION_FAIL: exploit not reproducible"],
            "retry_count": 1,
            "validation_attempts_used": 2,
            "validation_max_attempts": 2,
            "validation_result": {
                "passed": False,
                "found_flag": False,
                "status": "validation_failed",
                "details": "VALIDATION_FAIL: exploit not reproducible",
            },
            "handoff_history": [],
            "last_handoff": {},
        },
    )

    monkeypatch.setattr(
        orch.register_tool,
        "register",
        lambda **kwargs: {
            "session_token": "tok",
            "expires_at": "2099-01-01T00:00:00Z",
            "challenge_title": "challenge",
            "challenge_description": "desc",
        },
    )

    result = orch.generate_lab({"lab_id": "lab_validation_failed", "title": "test"})

    assert result["status"] == "success"
    assert result["validation_status"] == "validation_failed"
    assert result["validation_passed"] is False
    assert result["validation_attempts_used"] == 2
    assert result["validation_max_attempts"] == 2
    assert _FakeSandbox.last_instance is not None
    assert _FakeSandbox.last_instance.cleanup_called is True

