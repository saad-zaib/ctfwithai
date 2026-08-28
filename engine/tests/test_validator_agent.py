from agents.validator import ValidatorAgent
import agents.validator as validator_module


def test_version_based_strategy_is_guided_not_autopass():
    spec = {
        "context": {
            "vuln_nature": "version_based",
            "vuln_summary": "CVE-2025-55182 React Flight RCE",
        }
    }
    strategy, hint_key = validator_module._classify_validation_strategy(spec)
    assert strategy == "guided"
    assert hint_key != ""


def test_validator_toolset_is_expanded(monkeypatch):
    captured = {}

    class _FakeRunner:
        def __init__(self, **kwargs):
            captured["kwargs"] = kwargs

        def run(self, user_message: str):
            captured["user_message"] = user_message
            return {"content": "VALIDATION_FAIL: no exploit", "trace": []}

    monkeypatch.setattr(validator_module, "ToolAgentRunner", _FakeRunner)

    agent = ValidatorAgent(
        spec={"flag": "CTF{TEST}", "context": {"vuln_summary": "sql injection"}},
        workspace_dir="workspace/lab_x",
        service_url="http://localhost:3000",
    )
    _ = agent.run()

    tools = set(captured["kwargs"]["tool_names"])
    expected = {
        "list_files",
        "read_file",
        "search_code",
        "http_request",
        "run_bash",
        "docker_exec",
        "docker_logs",
        "docker_ps",
        "docker_inspect",
        "scan_ports",
        "check_connectivity",
        "web_search",
    }
    assert expected.issubset(tools)


def test_guardrail_fails_if_exploit_runs_before_code_analysis(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "content": "VALIDATION_PASS: confirmed CTF{FLAG}",
                "trace": [{"tool_calls": [{"name": "http_request", "arguments": {}}]}],
                "tool_events": [{"tool": "http_request", "output": "CTF{FLAG}"}],
            }

    monkeypatch.setattr(validator_module, "ToolAgentRunner", _FakeRunner)

    agent = ValidatorAgent(
        spec={"flag": "CTF{FLAG}", "context": {}},
        workspace_dir="workspace/lab_x",
        service_url="http://localhost:3000",
    )
    result = agent.run()
    assert result.passed is False
    assert "White-box policy violation" in result.details


def test_pass_requires_expected_flag_evidence(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "content": "VALIDATION_PASS: exploit chain worked",
                "trace": [
                    {"tool_calls": [{"name": "list_files", "arguments": {"path": "."}}]},
                    {"tool_calls": [{"name": "read_file", "arguments": {"path": "app.py"}}]},
                    {"tool_calls": [{"name": "http_request", "arguments": {"url": "http://localhost:3000"}}]},
                ],
                "tool_events": [{"tool": "http_request", "output": "HTTP 200 without flag"}],
            }

    monkeypatch.setattr(validator_module, "ToolAgentRunner", _FakeRunner)

    agent = ValidatorAgent(
        spec={"flag": "CTF{FLAG}", "context": {}},
        workspace_dir="workspace/lab_x",
        service_url="http://localhost:3000",
    )
    result = agent.run()
    assert result.passed is False
    assert result.status == "validation_failed"
    assert "PASS was rejected" in result.details


def test_pass_succeeds_with_flag_and_code_first_trace(monkeypatch):
    class _FakeRunner:
        def __init__(self, **kwargs):
            pass

        def run(self, user_message: str):
            return {
                "content": "VALIDATION_PASS: exploit proved CTF{FLAG}",
                "trace": [
                    {"tool_calls": [{"name": "list_files", "arguments": {"path": "."}}]},
                    {"tool_calls": [{"name": "search_code", "arguments": {"pattern": "eval"}}]},
                    {"tool_calls": [{"name": "http_request", "arguments": {"url": "http://localhost:3000"}}]},
                ],
                "tool_events": [{"tool": "http_request", "output": "HTTP 200 ... CTF{FLAG} ..."}],
            }

    monkeypatch.setattr(validator_module, "ToolAgentRunner", _FakeRunner)

    agent = ValidatorAgent(
        spec={"flag": "CTF{FLAG}", "context": {}},
        workspace_dir="workspace/lab_x",
        service_url="http://localhost:3000",
    )
    result = agent.run()
    assert result.passed is True
    assert result.found_flag is True
    assert result.status == "passed"
