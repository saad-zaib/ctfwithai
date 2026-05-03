from tools import TOOL_REGISTRY, execute_tool


def test_patch_file_alias_old_new_text_maps_to_find_replace(tmp_path):
    from tools.filesystem import set_workspace

    set_workspace(str(tmp_path))
    f = tmp_path / "a.txt"
    f.write_text("hello world", encoding="utf-8")

    out = execute_tool(
        "patch_file",
        {
            "path": "a.txt",
            "old_text": "world",
            "new_text": "ctf",
        },
    )
    assert out.startswith("OK:")
    assert f.read_text(encoding="utf-8") == "hello ctf"


def test_docker_exec_alias_command_maps_to_cmd(monkeypatch):
    def _fake_docker_exec(container: str, cmd: str):
        return f"container={container},cmd={cmd}"

    monkeypatch.setitem(TOOL_REGISTRY, "docker_exec", _fake_docker_exec)
    out = execute_tool(
        "docker_exec",
        {
            "container": "svc",
            "command": "echo hi",
        },
    )
    assert out == "container=svc,cmd=echo hi"

