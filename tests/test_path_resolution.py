from tools.analysis import set_workspace as set_analysis_workspace
from tools.analysis import search_code
from tools.docker_tools import set_workspace as set_docker_workspace
from tools.filesystem import list_files, set_workspace


def test_filesystem_list_files_handles_workspace_prefixed_relative_path(tmp_path):
    lab_root = tmp_path / "workspace" / "lab_abc123"
    src_dir = lab_root / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "app.js").write_text("console.log('ok')", encoding="utf-8")

    set_workspace(str(lab_root))

    out = list_files("workspace/lab_abc123/src")
    assert "app.js" in out
    assert "ERROR: Directory not found" not in out


def test_analysis_search_code_handles_workspace_prefixed_relative_path(tmp_path):
    lab_root = tmp_path / "workspace" / "lab_abc123"
    src_dir = lab_root / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / "main.js").write_text("const flag = 'x';", encoding="utf-8")

    set_analysis_workspace(str(lab_root))

    out = search_code("workspace/lab_abc123/src", "flag")
    assert "main.js" in out
    assert "No matches" not in out


def test_docker_resolver_accepts_workspace_prefixed_relative_path(tmp_path):
    # Smoke test via docker_down path resolution only. It may fail due to no docker,
    # but path duplication should not appear in the returned error.
    lab_root = tmp_path / "workspace" / "lab_abc123"
    lab_root.mkdir(parents=True, exist_ok=True)

    set_docker_workspace(str(lab_root))

    from tools.docker_tools import docker_down

    out = docker_down("workspace/lab_abc123")
    assert "workspace\\lab_abc123\\workspace\\lab_abc123" not in out
    assert "workspace/lab_abc123/workspace/lab_abc123" not in out
