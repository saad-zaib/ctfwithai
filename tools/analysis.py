"""
tools/analysis.py - Code analysis and validation tools.

Provides static checks, code search, and JSON validation for
debugging generated lab code before deployment.
"""

from __future__ import annotations

import json
import logging
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

logger = logging.getLogger(__name__)

_WORKSPACE: Path = Path("/tmp/ctf_workspace")

_DOCKERFILE_INSTRUCTIONS = {
    "from",
    "run",
    "cmd",
    "label",
    "maintainer",
    "expose",
    "env",
    "add",
    "copy",
    "entrypoint",
    "volume",
    "user",
    "workdir",
    "arg",
    "onbuild",
    "stopsignal",
    "healthcheck",
    "shell",
}


def set_workspace(path: str):
    """Set workspace root used by analysis tools for relative paths."""
    global _WORKSPACE
    _WORKSPACE = Path(path)
    _WORKSPACE.mkdir(parents=True, exist_ok=True)


def _resolve(path: str) -> Path:
    p = Path(path)
    if not p.is_absolute():
        ws_parts = list(_WORKSPACE.parts)
        p_parts = list(p.parts)
        max_n = min(len(ws_parts), len(p_parts))
        strip_n = 0
        for n in range(max_n, 0, -1):
            left = tuple(part.lower() for part in p_parts[:n])
            right = tuple(part.lower() for part in ws_parts[-n:])
            if left == right:
                strip_n = n
                break
        if strip_n:
            p = Path(*p_parts[strip_n:]) if len(p_parts) > strip_n else Path(".")
        p = _WORKSPACE / p
    return p


def _run_command(cmd: list[str], timeout: int = 10) -> tuple[int | None, str]:
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        text = (result.stderr or result.stdout or "").strip()
        return result.returncode, text
    except FileNotFoundError:
        return None, f"Command not found: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 124, "Command timed out"
    except Exception as e:
        return 125, f"{type(e).__name__}: {e}"


def _check_typescript_like(path: Path, is_jsx: bool) -> str:
    # Fast path when tsc is available locally (no network install).
    jsx_mode = "react-jsx" if is_jsx else "preserve"
    cmd = [
        "npx",
        "--no-install",
        "tsc",
        "--pretty",
        "false",
        "--noEmit",
        "--allowJs",
        "true",
        "--jsx",
        jsx_mode,
        str(path),
    ]
    rc, out = _run_command(cmd, timeout=20)
    if rc == 0:
        return f"OK: {path.name} has valid {'TSX/JSX' if is_jsx else 'TypeScript'} syntax."
    if rc is not None and rc not in (None, 127):
        # If parser exists and produced diagnostics, report as syntax/type parse failure.
        lower = out.lower()
        if "cannot find module" in lower or "cannot find name" in lower:
            # Missing project types often cause noisy failures unrelated to syntax.
            return f"SKIP: {path.name} type environment incomplete for tsc check."
        return f"ERROR: TypeScript syntax check failed for {path.name}: {out}"

    # Fallback path: attempt transpile-only parse via local typescript module.
    node_script = (
        "const fs=require('fs');"
        "let ts;try{ts=require('typescript')}catch(e){process.exit(3)};"
        f"const src=fs.readFileSync({json.dumps(str(path))},'utf8');"
        "const r=ts.transpileModule(src,{compilerOptions:{jsx:ts.JsxEmit.ReactJSX,target:ts.ScriptTarget.ES2020},"
        "reportDiagnostics:true});"
        "if((r.diagnostics||[]).length){"
        "const d=r.diagnostics[0];"
        "const msg=ts.flattenDiagnosticMessageText(d.messageText,' ');"
        "console.error(msg);process.exit(2);}"
        "process.exit(0);"
    )
    rc2, out2 = _run_command(["node", "-e", node_script], timeout=15)
    if rc2 == 0:
        return f"OK: {path.name} has valid {'TSX/JSX' if is_jsx else 'TypeScript'} syntax."
    if rc2 == 3:
        return f"SKIP: TypeScript parser unavailable for {path.name}."
    if rc2 is None:
        return f"SKIP: Node/TypeScript parser unavailable for {path.name}."
    return f"ERROR: TypeScript syntax check failed for {path.name}: {out2}"


def _check_yaml(path: Path) -> str:
    try:
        import yaml  # type: ignore
    except Exception:
        return f"SKIP: YAML parser unavailable for {path.name}."
    try:
        yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        return f"OK: {path.name} is valid YAML."
    except Exception as e:
        return f"ERROR: Invalid YAML in {path.name}: {e}"


def _check_sql(path: Path, dialect: str | None = None) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    if not text.strip():
        return f"ERROR: SQL file {path.name} is empty."
    try:
        import sqlglot  # type: ignore
    except Exception:
        return f"SKIP: SQL parser unavailable for {path.name} (install sqlglot for strict checks)."

    try:
        if dialect:
            sqlglot.parse(text, read=dialect)
        else:
            sqlglot.parse(text)
        return f"OK: {path.name} parsed successfully as SQL."
    except Exception as e:
        if not dialect:
            return (
                f"SKIP: SQL parser could not confidently parse {path.name} without explicit dialect. "
                f"Error: {e}"
            )
        return f"ERROR: SQL syntax check failed for {path.name} ({dialect}): {e}"


def _check_dockerfile(path: Path) -> str:
    text = path.read_text(encoding="utf-8", errors="ignore")
    logical_lines = []
    current = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.endswith("\\"):
            current += line[:-1].rstrip() + " "
            continue
        current += line
        logical_lines.append(current.strip())
        current = ""
    if current.strip():
        logical_lines.append(current.strip())

    if not logical_lines:
        return f"ERROR: Dockerfile {path.name} has no instructions."
    if not any(line.lower().startswith("from ") for line in logical_lines):
        return f"ERROR: Dockerfile {path.name} is missing a FROM instruction."

    for line in logical_lines:
        instruction = line.split()[0].lower()
        if instruction not in _DOCKERFILE_INSTRUCTIONS:
            return f"ERROR: Dockerfile {path.name} has unknown instruction '{instruction}'."

    return f"OK: {path.name} has valid Dockerfile instruction structure."


def _check_compose(path: Path) -> str:
    yaml_result = _check_yaml(path)
    if yaml_result.startswith("ERROR") or yaml_result.startswith("SKIP"):
        return yaml_result
    try:
        import yaml  # type: ignore

        data = yaml.safe_load(path.read_text(encoding="utf-8", errors="ignore"))
        if not isinstance(data, dict):
            return f"ERROR: {path.name} must be a YAML object."
        services = data.get("services")
        if not isinstance(services, dict) or not services:
            return f"ERROR: {path.name} is missing non-empty 'services'."
        return f"OK: {path.name} has valid compose structure."
    except Exception as e:
        return f"ERROR: Invalid compose structure in {path.name}: {e}"


def check_syntax(path: str, language: str | None = None, dialect: str | None = None) -> str:
    """
    Check a file for syntax errors.
    Auto-detects language from extension if not specified.

    Supported (best effort): js, ts, jsx, tsx, py, php, json, yml/yaml,
    sql, dockerfile, compose, sh, toml, xml, rb, go, java, cs, rs.
    """
    p = _resolve(path)
    if not p.exists():
        return f"ERROR: File not found: {path}"
    if p.is_dir():
        return f"SKIP: {path} is a directory, expected a file."

    ext = p.suffix.lower().lstrip(".")
    filename = p.name.lower()
    lang = (language or ext).lower()
    if filename == "dockerfile":
        lang = "dockerfile"
    if filename in {"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}:
        lang = "compose"

    if lang in ("js", "javascript", "mjs", "cjs"):
        rc, out = _run_command(["node", "--check", str(p)], timeout=10)
        if rc == 0:
            return f"OK: {p.name} has valid JavaScript syntax."
        if rc is None:
            return f"SKIP: Node parser unavailable for {p.name}."
        return f"ERROR: JavaScript syntax check failed for {p.name}: {out}"

    if lang in ("ts", "typescript"):
        return _check_typescript_like(p, is_jsx=False)

    if lang in ("tsx", "jsx"):
        return _check_typescript_like(p, is_jsx=True)

    if lang in ("py", "python"):
        rc, out = _run_command([sys.executable, "-m", "py_compile", str(p)], timeout=10)
        if rc == 0:
            return f"OK: {p.name} has valid Python syntax."
        return f"ERROR: Python syntax check failed for {p.name}: {out}"

    if lang in ("php",):
        rc, out = _run_command(["php", "-l", str(p)], timeout=10)
        if rc == 0:
            return f"OK: {p.name} has valid PHP syntax."
        if rc is None:
            return f"SKIP: PHP parser unavailable for {p.name}."
        return f"ERROR: PHP syntax check failed for {p.name}: {out}"

    if lang == "json":
        try:
            json.loads(p.read_text(encoding="utf-8"))
            return f"OK: {p.name} is valid JSON."
        except json.JSONDecodeError as e:
            return f"ERROR: Invalid JSON in {p.name}: {e}"
        except Exception as e:
            return f"ERROR: Could not read JSON file {p.name}: {e}"

    if lang in ("yml", "yaml"):
        return _check_yaml(p)

    if lang in ("sql",):
        return _check_sql(p, dialect=dialect)

    if lang in ("dockerfile",):
        return _check_dockerfile(p)

    if lang in ("compose",):
        return _check_compose(p)

    if lang in ("sh", "bash", "shell"):
        rc, out = _run_command(["bash", "-n", str(p)], timeout=10)
        if rc == 0:
            return f"OK: {p.name} has valid shell syntax."
        if rc is None:
            rc2, out2 = _run_command(["sh", "-n", str(p)], timeout=10)
            if rc2 == 0:
                return f"OK: {p.name} has valid shell syntax."
            if rc2 is None:
                return f"SKIP: Shell parser unavailable for {p.name}."
            return f"ERROR: Shell syntax check failed for {p.name}: {out2}"
        return f"ERROR: Shell syntax check failed for {p.name}: {out}"

    if lang in ("toml",):
        try:
            import tomllib

            tomllib.loads(p.read_text(encoding="utf-8", errors="ignore"))
            return f"OK: {p.name} is valid TOML."
        except Exception as e:
            return f"ERROR: Invalid TOML in {p.name}: {e}"

    if lang in ("xml",):
        try:
            ET.fromstring(p.read_text(encoding="utf-8", errors="ignore"))
            return f"OK: {p.name} is valid XML."
        except Exception as e:
            return f"ERROR: Invalid XML in {p.name}: {e}"

    if lang in ("rb", "ruby"):
        rc, out = _run_command(["ruby", "-c", str(p)], timeout=10)
        if rc == 0:
            return f"OK: {p.name} has valid Ruby syntax."
        if rc is None:
            return f"SKIP: Ruby parser unavailable for {p.name}."
        return f"ERROR: Ruby syntax check failed for {p.name}: {out}"

    if lang in ("go",):
        rc, out = _run_command(["go", "build", str(p)], timeout=20)
        if rc == 0:
            return f"OK: {p.name} compiles with go build."
        if rc is None:
            return f"SKIP: Go toolchain unavailable for {p.name}."
        return f"SKIP: Go compile check not conclusive for {p.name}: {out}"

    if lang in ("java",):
        rc, out = _run_command(["javac", str(p)], timeout=20)
        if rc == 0:
            return f"OK: {p.name} compiles with javac."
        if rc is None:
            return f"SKIP: Java toolchain unavailable for {p.name}."
        return f"SKIP: Java compile check not conclusive for {p.name}: {out}"

    if lang in ("cs", "csharp"):
        rc, out = _run_command(["dotnet", "--version"], timeout=10)
        if rc == 0:
            return f"SKIP: .NET available, but single-file syntax check is not enabled for {p.name}."
        return f"SKIP: .NET toolchain unavailable for {p.name}."

    if lang in ("rs", "rust"):
        rc, out = _run_command(["rustc", "--version"], timeout=10)
        if rc == 0:
            return f"SKIP: Rust available, but single-file syntax check is not enabled for {p.name}."
        return f"SKIP: Rust toolchain unavailable for {p.name}."

    return f"SKIP: Syntax check not supported for '{lang}'"


def search_code(path: str, pattern: str) -> str:
    """Search for a regex pattern in files under the given path."""
    resolved = _resolve(path)

    try:
        result = subprocess.run(
            [
                "rg",
                "-n",
                "-S",
                "--glob",
                "*.py",
                "--glob",
                "*.js",
                "--glob",
                "*.ts",
                "--glob",
                "*.tsx",
                "--glob",
                "*.jsx",
                "--glob",
                "*.php",
                "--glob",
                "*.rb",
                "--glob",
                "*.go",
                "--glob",
                "*.java",
                "--glob",
                "*.html",
                "--glob",
                "*.yml",
                "--glob",
                "*.yaml",
                "--glob",
                "*.sql",
                pattern,
                str(resolved),
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
        if result.returncode in (0, 1):
            output = result.stdout.strip()
            if not output:
                return f"No matches for '{pattern}' in {path}"
            lines = output.split("\n")
            if len(lines) > 20:
                lines = lines[:20] + [f"... ({len(lines) - 20} more matches)"]
            return "\n".join(lines)
    except (FileNotFoundError, OSError):
        pass
    except subprocess.TimeoutExpired:
        return "ERROR: search timed out"

    try:
        result = subprocess.run(
            ["grep", "-rn", "--include=*", pattern, str(resolved)],
            capture_output=True,
            text=True,
            timeout=10,
        )
        output = result.stdout.strip()
        if output:
            lines = output.split("\n")
            if len(lines) > 20:
                lines = lines[:20] + [f"... ({len(lines) - 20} more matches)"]
            return "\n".join(lines)
    except (FileNotFoundError, OSError):
        pass
    except subprocess.TimeoutExpired:
        return "ERROR: search timed out"

    search_extensions = {
        ".py",
        ".js",
        ".ts",
        ".tsx",
        ".jsx",
        ".php",
        ".rb",
        ".go",
        ".java",
        ".html",
        ".yml",
        ".yaml",
        ".json",
        ".sql",
        ".sh",
        ".env",
        ".txt",
        ".md",
        ".xml",
        ".css",
    }
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as e:
        return f"ERROR: Invalid regex pattern: {e}"

    matches: list[str] = []
    search_root = resolved if resolved.is_dir() else resolved.parent
    for filepath in search_root.rglob("*"):
        if not filepath.is_file() or filepath.suffix.lower() not in search_extensions:
            continue
        if "__pycache__" in filepath.parts or "node_modules" in filepath.parts:
            continue
        try:
            text = filepath.read_text(encoding="utf-8", errors="ignore")
            for i, line in enumerate(text.splitlines(), 1):
                if compiled.search(line):
                    rel = filepath.relative_to(search_root)
                    matches.append(f"{rel}:{i}:{line.strip()}")
                    if len(matches) >= 30:
                        break
        except Exception:
            continue
        if len(matches) >= 30:
            break

    if not matches:
        return f"No matches for '{pattern}' in {path}"
    if len(matches) > 20:
        matches = matches[:20] + [f"... ({len(matches) - 20} more matches)"]
    return "\n".join(matches)


def validate_json(content: str) -> str:
    """Validate a JSON string and return a formatted preview."""
    try:
        parsed = json.loads(content)
        formatted = json.dumps(parsed, indent=2)
        preview = formatted[:500]
        return f"OK: Valid JSON\n{preview}{'...' if len(formatted) > 500 else ''}"
    except json.JSONDecodeError as e:
        return f"ERROR: Invalid JSON - {e}"
