import llm.client as llm_client
import orchestrator as orchestrator_module


def test_call_llm_with_tools_raises_cooldown_on_rate_limit(monkeypatch):
    class _AlwaysRateLimit:
        def __call__(self, **kwargs):
            raise Exception("RateLimitError: Too Many Requests")

    monkeypatch.setattr("litellm.completion", _AlwaysRateLimit())

    try:
        llm_client.call_llm_with_tools(
            system_prompt="x",
            conversation=[{"role": "user", "content": "y"}],
            tools=[],
            tool_choice="auto",
            model_override="azure/gpt-5.3-codex",
            agent_label="test",
        )
        assert False, "Expected LLMCooldownError"
    except llm_client.LLMCooldownError:
        assert True


def test_orchestrator_returns_cooldown_status(monkeypatch, tmp_path):
    monkeypatch.setattr(orchestrator_module, "check_docker_access", lambda: (True, "ok"))
    monkeypatch.setattr(orchestrator_module, "get_usage_events", lambda: [])
    monkeypatch.setattr(orchestrator_module, "fs_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "docker_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "reporting_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "analysis_set_workspace", lambda _: None)
    monkeypatch.setattr(orchestrator_module, "memory_set_spec", lambda _: None)

    class _FakeSandbox:
        def __init__(self):
            self.host_workspace_dir = tmp_path / "lab_workspace"
            self.assigned_port = 3011

        def start(self, lab_id):
            self.host_workspace_dir.mkdir(parents=True, exist_ok=True)

        def cleanup(self):
            pass

    monkeypatch.setattr(orchestrator_module, "DockerSandbox", _FakeSandbox)

    orch = orchestrator_module.Orchestrator()

    def _raise_cooldown(initial_state):
        raise orchestrator_module.LLMCooldownError("Too Many Requests")

    monkeypatch.setattr(orch.pipeline, "run", _raise_cooldown)

    result = orch.generate_lab({"lab_id": "lab_test_cooldown", "title": "test"})
    assert result["status"] == "cooldown"
    assert "cooldown period" in result["message"].lower()
