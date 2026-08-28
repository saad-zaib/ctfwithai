from tools import get_tool_schemas


def test_tool_schemas_include_core_tools():
    schemas = get_tool_schemas(["write_file", "docker_build", "web_search"])
    names = {s["function"]["name"] for s in schemas}
    assert "write_file" in names
    assert "docker_build" in names
    assert "web_search" in names


def test_tool_schema_has_parameters_object():
    schema = get_tool_schemas(["write_file"])[0]
    params = schema["function"]["parameters"]
    assert params["type"] == "object"
    assert "properties" in params
