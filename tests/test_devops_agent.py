import agents.devops as devops_module


def test_devops_success_requires_tool_evidence(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "status": "completed",
                "content": "Deployment summary without magic keywords.",
                "tool_events": [
                    {"tool": "docker_build", "is_error": False, "output": "OK"},
                    {"tool": "docker_up", "is_error": False, "output": "OK"},
                    {"tool": "wait_for_service", "is_error": False, "output": "OK"},
                    {"tool": "http_request", "is_error": False, "output": "HTTP 200"},
                ],
            }

    monkeypatch.setattr(devops_module, "ToolAgentRunner", _FakeRunner)
    agent = devops_module.DevOpsAgent(spec={}, service_url="http://localhost:3000")
    result = agent.run()
    assert result.success is True
    assert "Deploy evidence" in result.details


def test_devops_fails_when_required_step_missing(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "status": "completed",
                "content": "service is healthy",
                "tool_events": [
                    {"tool": "docker_build", "is_error": False, "output": "OK"},
                    {"tool": "docker_up", "is_error": False, "output": "OK"},
                    # wait_for_service intentionally missing
                    {"tool": "http_request", "is_error": False, "output": "HTTP 200"},
                ],
            }

    monkeypatch.setattr(devops_module, "ToolAgentRunner", _FakeRunner)
    agent = devops_module.DevOpsAgent(spec={}, service_url="http://localhost:3000")
    result = agent.run()
    assert result.success is False
    assert "Missing successful deploy checks" in result.error


def test_devops_fails_on_post_check_error(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "status": "completed",
                "content": "DEPLOY_OK: claimed",
                "tool_events": [
                    {"tool": "docker_build", "is_error": False, "output": "OK"},
                    {"tool": "docker_up", "is_error": False, "output": "OK"},
                    {"tool": "wait_for_service", "is_error": False, "output": "OK"},
                    {"tool": "http_request", "is_error": False, "output": "HTTP 200"},
                    {"tool": "docker_logs", "is_error": True, "output": "ERROR: crash loop"},
                ],
            }

    monkeypatch.setattr(devops_module, "ToolAgentRunner", _FakeRunner)
    agent = devops_module.DevOpsAgent(spec={}, service_url="http://localhost:3000")
    result = agent.run()
    assert result.success is False
    assert "Post-check failure" in result.error
