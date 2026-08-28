from pathlib import Path

from tools.analysis import check_syntax, set_workspace


def test_dockerfile_syntax_ok(tmp_path: Path):
    set_workspace(str(tmp_path))
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("FROM node:20-alpine\nRUN echo ok\n", encoding="utf-8")
    result = check_syntax(str(dockerfile), language="dockerfile")
    assert result.startswith("OK:")


def test_dockerfile_missing_from_is_error(tmp_path: Path):
    set_workspace(str(tmp_path))
    dockerfile = tmp_path / "Dockerfile"
    dockerfile.write_text("RUN echo broken\n", encoding="utf-8")
    result = check_syntax(str(dockerfile), language="dockerfile")
    assert result.startswith("ERROR:")


def test_yaml_check_is_ok_or_skip_when_parser_missing(tmp_path: Path):
    set_workspace(str(tmp_path))
    yml = tmp_path / "sample.yml"
    yml.write_text("services:\n  app:\n    image: alpine\n", encoding="utf-8")
    result = check_syntax(str(yml), language="yaml")
    assert result.startswith("OK:") or result.startswith("SKIP:")
