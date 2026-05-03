import orchestrator as orchestrator_module


def test_generate_lab_returns_failed_on_critic_stalled(monkeypatch, tmp_path):
    calls = {"register": 0, "writeup": 0}

    monkeypatch.setattr(orchestrator_module, "check_docker_access", lambda: (True, "ok"))
    monkeypatch.setattr(orchestrator_module, "get_usage_events", lambda: [])
    monkeypatch.setattr(orchestrator_module, "fs_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "docker_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "reporting_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "analysis_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "memory_set_spec", lambda _: None)

    class _FakeSandbox:
        last_instance = None

        def __init__(self):
            type(self).last_instance = self
            self.host_workspace_dir = tmp_path / "lab_workspace"
            self.assigned_port = 3011
            self.cleanup_called = False

        def start(self, lab_id):
            self.host_workspace_dir.mkdir(parents=True, exist_ok=True)

        def cleanup(self):
            self.cleanup_called = True

    monkeypatch.setattr(orchestrator_module, "DockerSandbox", _FakeSandbox)

    def _fake_writeup(*args, **kwargs):
        calls["writeup"] += 1
        return {}

    monkeypatch.setattr(orchestrator_module, "generate_solution_artifacts", _fake_writeup)

    orch = orchestrator_module.Orchestrator()

    def _fake_pipeline_run(initial_state):
        return {
            "final_status": "critic_stalled",
            "route_history": ["researcher", "architect", "coder", "critic"],
            "error_history": ["missing vuln sink"],
            "retry_count": 0,
            "handoff_history": [{"reason": "critic_stalled"}],
            "last_handoff": {"reason": "critic_stalled"},
        }

    monkeypatch.setattr(orch.pipeline, "run", _fake_pipeline_run)

    def _fake_register(*args, **kwargs):
        calls["register"] += 1
        return {}

    monkeypatch.setattr(orch.register_tool, "register", _fake_register)

    result = orch.generate_lab({"lab_id": "lab_test_critic_stall", "title": "test"})

    assert result["status"] == "failed"
    assert "critic review loop stalled" in result["message"].lower()
    assert result["pipeline_handoff_last"]["reason"] == "critic_stalled"
    assert calls["register"] == 0
    assert calls["writeup"] == 0
    assert _FakeSandbox.last_instance is not None
    assert _FakeSandbox.last_instance.cleanup_called is True
