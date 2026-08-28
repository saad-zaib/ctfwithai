import config


def test_agent_model_config_exists():
    assert hasattr(config, "MODEL_RESEARCHER")
    assert hasattr(config, "MODEL_ARCHITECT")
    assert hasattr(config, "MODEL_CODER")
    assert hasattr(config, "MODEL_CRITIC")
    assert hasattr(config, "MODEL_DEVOPS")
    assert hasattr(config, "MODEL_VALIDATOR")
    assert hasattr(config, "CRITIC_MAX_TOTAL_FAILURES")
    assert hasattr(config, "VALIDATION_MAX_ATTEMPTS")
