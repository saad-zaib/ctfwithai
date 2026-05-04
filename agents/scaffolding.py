"""
scaffolding.py — CLI-based scaffolding for CTF lab generation.

Philosophy:
  CLI frameworks (Next.js, React, Django, Rails, Laravel):
    Run the real CLI inside the sandbox to generate a full working app skeleton.
    The coder then modifies existing files and/or adds new files.

  Non-CLI frameworks (Flask, FastAPI, Express, PHP, Gin, Spring):
    Write only infrastructure (Dockerfile, docker-compose, dependency manifest).
    The coder writes ALL application code from scratch.
"""
from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from agents.contracts import BuildPlan

logger = logging.getLogger(__name__)


# ── Path safety ───────────────────────────────────────────────────────────────

def _safe_rel_path(path: str) -> str | None:
    p = Path(path)
    if p.is_absolute():
        return None
    if not p.parts:
        return None
    if any(part == ".." for part in p.parts):
        return None
    return Path(*p.parts).as_posix()


# ── Default container ports per framework ─────────────────────────────────────

_DEFAULT_PORTS = {
    "nextjs": 3000, "react": 3000, "express": 3000,
    "flask": 5000, "fastapi": 8000, "django": 8000,
    "php": 80, "laravel": 80,
    "rails": 3000, "gin": 8080, "spring": 8080,
}

# Frameworks where the container port is fixed regardless of assigned_port
# docker-compose maps: ASSIGNED_PORT:FIXED_PORT
_FIXED_CONTAINER_PORTS = {
    "php": 80,
    "laravel": 80,
}


# ── CLI scaffold specs ────────────────────────────────────────────────────────

_CLI_SCAFFOLDS: dict[str, dict] = {
    "nextjs": {
        "marker": "next.config.js",
        "cmd": (
            "cd /workspace && "
            "npx -y create-next-app@{version} . "
            "--use-npm --app --no-tailwind --no-eslint --no-git --yes "
            "2>&1 | tail -30"
        ),
        "version_default": "14",
        "timeout": 300,
    },
    "react": {
        "marker": "src/App.js",
        "cmd": (
            "cd /workspace && "
            "npx -y create-react-app@latest . --use-npm "
            "2>&1 | tail -30"
        ),
        "version_default": "latest",
        "timeout": 300,
    },
    "django": {
        "marker": "manage.py",
        "cmd": (
            "pip3 install -q django=={version} 2>&1 | tail -3 && "
            "cd /workspace && "
            "django-admin startproject ctf_lab . 2>&1"
        ),
        "version_default": "5.0.6",
        "timeout": 120,
    },
    "rails": {
        "marker": "Gemfile",
        "cmd": (
            "gem install rails -v {version} --no-document -q 2>&1 | tail -5 && "
            "cd /workspace && "
            "rails new . --skip-git --database=sqlite3 -q 2>&1 | tail -20 && "
            "cd /workspace && bundle install --quiet 2>&1 | tail -10"
        ),
        "version_default": "7.1.3",
        "timeout": 600,
    },
    "laravel": {
        "marker": "artisan",
        "cmd": (
            "(which composer || "
            "curl -fsSL https://getcomposer.org/installer | "
            "php -- --install-dir=/usr/local/bin --filename=composer 2>&1 | tail -3) && "
            "cd /workspace && "
            "composer create-project laravel/laravel . '{version}' --no-interaction --prefer-dist "
            "2>&1 | tail -30"
        ),
        "version_default": "11.*",
        "timeout": 300,
    },
}


# ── Dockerfiles for CLI frameworks (written after CLI runs) ───────────────────

def _cli_dockerfile(framework: str, port: int) -> str:
    if framework == "nextjs":
        return (
            f"FROM node:20-alpine\n"
            f"WORKDIR /app\n"
            f"COPY package*.json ./\n"
            f"RUN npm ci --legacy-peer-deps\n"
            f"COPY . .\n"
            f"RUN npm run build\n"
            f"EXPOSE {port}\n"
            f'CMD ["npm", "start"]\n'
        )
    if framework == "react":
        return (
            f"FROM node:20-alpine\n"
            f"WORKDIR /app\n"
            f"COPY package*.json ./\n"
            f"RUN npm ci\n"
            f"COPY . .\n"
            f"RUN npm run build\n"
            f"EXPOSE {port}\n"
            f'RUN npm install -g serve\n'
            f'CMD ["serve", "-s", "build", "-l", "{port}"]\n'
        )
    if framework == "django":
        return (
            f"FROM python:3.11-slim\n"
            f"WORKDIR /app\n"
            f"COPY requirements.txt* ./\n"
            f"RUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || pip install django\n"
            f"COPY . .\n"
            f"EXPOSE {port}\n"
            f'CMD ["python", "manage.py", "runserver", "0.0.0.0:{port}"]\n'
        )
    if framework == "rails":
        return (
            f"FROM ruby:3.2-slim\n"
            f"RUN apt-get update -qq && apt-get install -y build-essential libsqlite3-dev nodejs npm\n"
            f"WORKDIR /app\n"
            f"COPY Gemfile* ./\n"
            f"RUN bundle install\n"
            f"COPY . .\n"
            f"EXPOSE {port}\n"
            f'CMD ["rails", "server", "-b", "0.0.0.0", "-p", "{port}"]\n'
        )
    if framework == "laravel":
        return (
            f"FROM php:8.2-apache\n"
            f"RUN docker-php-ext-install pdo pdo_mysql\n"
            f"COPY . /var/www/html/\n"
            f"RUN sed -i 's|/var/www/html|/var/www/html/public|g' /etc/apache2/sites-available/000-default.conf && "
            f"a2enmod rewrite\n"
            f"RUN chown -R www-data:www-data /var/www/html\n"
            f"EXPOSE 80\n"
        )
    return ""


# ── Infrastructure-only scaffolds (no app code) ───────────────────────────────

def _infra_only_files(framework: str, container_port: int, version: str) -> dict[str, str]:
    """Return infrastructure files only — no application logic."""
    if framework == "express":
        pkg = {
            "name": "ctf-lab", "version": "1.0.0", "main": "app.js",
            "scripts": {"start": "node app.js"},
            "dependencies": {"express": f"^{version}" if version else "^4.19.2"},
        }
        return {
            "package.json": json.dumps(pkg, indent=2) + "\n",
            "Dockerfile": (
                f"FROM node:20-alpine\n"
                f"WORKDIR /app\n"
                f"COPY package*.json ./\n"
                f"RUN npm install\n"
                f"COPY . .\n"
                f"EXPOSE {container_port}\n"
                f'CMD ["node", "app.js"]\n'
            ),
        }
    if framework == "flask":
        ver = version or "3.0.3"
        return {
            "requirements.txt": f"flask=={ver}\n",
            "Dockerfile": (
                f"FROM python:3.11-slim\n"
                f"WORKDIR /app\n"
                f"COPY requirements.txt .\n"
                f"RUN pip install --no-cache-dir -r requirements.txt\n"
                f"COPY . .\n"
                f"EXPOSE {container_port}\n"
                f'CMD ["python", "-u", "app.py"]\n'
            ),
        }
    if framework == "fastapi":
        ver = version or "0.111.0"
        return {
            "requirements.txt": f"fastapi=={ver}\nuvicorn[standard]==0.30.1\n",
            "Dockerfile": (
                f"FROM python:3.11-slim\n"
                f"WORKDIR /app\n"
                f"COPY requirements.txt .\n"
                f"RUN pip install --no-cache-dir -r requirements.txt\n"
                f"COPY . .\n"
                f"EXPOSE {container_port}\n"
                f'CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "{container_port}"]\n'
            ),
        }
    if framework == "php":
        return {
            "Dockerfile": (
                f"FROM php:8.2-apache\n"
                f"COPY . /var/www/html/\n"
                f"RUN chown -R www-data:www-data /var/www/html\n"
                f"EXPOSE 80\n"
            ),
        }
    if framework == "gin":
        return {
            "Dockerfile": (
                f"FROM golang:1.21-alpine AS builder\n"
                f"WORKDIR /app\n"
                f"COPY go.* ./\n"
                f"RUN go mod download\n"
                f"COPY . .\n"
                f"RUN CGO_ENABLED=0 go build -o server .\n\n"
                f"FROM alpine:latest\n"
                f"WORKDIR /app\n"
                f"COPY --from=builder /app/server .\n"
                f"EXPOSE {container_port}\n"
                f'CMD ["./server"]\n'
            ),
        }
    if framework == "spring":
        return {
            "Dockerfile": (
                f"FROM eclipse-temurin:17-jdk-alpine AS builder\n"
                f"WORKDIR /app\n"
                f"COPY . .\n"
                f"RUN ./mvnw package -DskipTests\n\n"
                f"FROM eclipse-temurin:17-jre-alpine\n"
                f"WORKDIR /app\n"
                f"COPY --from=builder /app/target/*.jar app.jar\n"
                f"EXPOSE {container_port}\n"
                f'CMD ["java", "-jar", "app.jar"]\n'
            ),
        }
    # Generic fallback
    return {
        "Dockerfile": (
            f"FROM python:3.11-slim\n"
            f"WORKDIR /app\n"
            f"COPY requirements.txt* ./\n"
            f"RUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || true\n"
            f"COPY . .\n"
            f"EXPOSE {container_port}\n"
            f'CMD ["python", "-u", "app.py"]\n'
        ),
    }


_COMPOSE_TEMPLATE = """\
services:
  app:
    build: .
    ports:
      - "{host_port}:{container_port}"
    environment:
      - FLAG=${{FLAG:-CTF{{flag_not_set}}}}
    restart: unless-stopped
"""


# ── Framework detection ────────────────────────────────────────────────────────

_ALL_FRAMEWORKS = set(_CLI_SCAFFOLDS) | {"express", "flask", "fastapi", "php", "gin", "spring"}

def _detect_framework(spec: dict | None, plan: BuildPlan) -> str:
    spec = spec or {}

    sf = (plan.scaffold_framework or "").strip().lower()
    if sf in _ALL_FRAMEWORKS:
        return sf

    dep_names: list[str] = []
    for dep in plan.dependencies or []:
        if isinstance(dep, dict):
            name = str(dep.get("name", "")).strip().lower()
            if name:
                dep_names.append(name)

    dep_map = {
        "next": "nextjs", "react": "react", "react-dom": "react",
        "express": "express", "fastapi": "fastapi", "flask": "flask",
        "django": "django", "laravel": "laravel",
        "rails": "rails", "sinatra": "rails",
        "gin": "gin", "echo": "gin", "fiber": "gin",
        "spring-boot": "spring", "spring": "spring",
    }
    for name in dep_names:
        if name in dep_map:
            return dep_map[name]

    for row in plan.files or []:
        if not isinstance(row, dict):
            continue
        raw = (row.get("path") or row.get("file") or row.get("filename") or row.get("target") or "")
        ext = Path(raw).suffix.lower()
        fname = Path(raw).name.lower()
        if ext == ".php" or fname == "composer.json":
            return "php"
        if fname == "gemfile" or ext == ".rb":
            return "rails"
        if ext == ".go" or fname == "go.mod":
            return "gin"

    return "flask"


def _detect_port(spec: dict | None, plan: BuildPlan) -> int:
    spec = spec or {}
    for key in ("port", "assigned_port"):
        p = spec.get(key)
        if p:
            try:
                return int(p)
            except (ValueError, TypeError):
                pass
    docker = plan.docker or {}
    if isinstance(docker, dict):
        for key in ("port", "expose", "container_port"):
            p = docker.get(key)
            if p:
                try:
                    return int(p)
                except (ValueError, TypeError):
                    pass
    return 0


# ── Workspace listing ──────────────────────────────────────────────────────────

_SKIP_DIRS = {"node_modules", ".git", ".next", "__pycache__", "vendor", ".bundle", "target", "storage"}

def _list_workspace(root: Path, max_depth: int = 3) -> list[str]:
    result: list[str] = []
    def _walk(p: Path, depth: int):
        if depth > max_depth:
            return
        try:
            for child in sorted(p.iterdir()):
                if child.name in _SKIP_DIRS or child.name.startswith("."):
                    continue
                rel = child.relative_to(root).as_posix()
                if child.is_file():
                    result.append(rel)
                elif child.is_dir():
                    _walk(child, depth + 1)
        except PermissionError:
            pass
    _walk(root, 0)
    return result


# ── Post-CLI port patching ────────────────────────────────────────────────────

def _patch_nextjs_port(root: Path, port: int):
    pkg = root / "package.json"
    if not pkg.exists():
        return
    content = pkg.read_text()
    content = re.sub(r'"next dev[^"]*"', f'"next dev -p {port}"', content)
    content = re.sub(r'"next start[^"]*"', f'"next start -p {port}"', content)
    pkg.write_text(content)

def _patch_rails_port(root: Path, port: int):
    puma = root / "config" / "puma.rb"
    if puma.exists():
        content = puma.read_text()
        content = re.sub(r'port\s+ENV\.fetch\("PORT"[^)]*\)', f'port {port}', content)
        puma.write_text(content)


# ── Main scaffold function ─────────────────────────────────────────────────────

def apply_minimal_scaffold(
    workspace_dir: str,
    plan: BuildPlan,
    spec: dict[str, Any] | None = None,
    sandbox=None,
) -> dict[str, Any]:
    """
    Scaffold the workspace before the coder runs.

    CLI frameworks: runs the real framework CLI in the sandbox (create-next-app,
    django-admin, rails new, etc.) to generate a full working app. Then writes
    Dockerfile + docker-compose on top.

    Non-CLI frameworks: writes only Dockerfile, docker-compose, and dependency
    manifest (package.json / requirements.txt). The coder writes all app code.

    On feedback re-runs (files already exist): skips CLI, only ensures
    Dockerfile and docker-compose are present.
    """
    root = Path(workspace_dir)
    root.mkdir(parents=True, exist_ok=True)

    framework = _detect_framework(spec, plan)
    version = str(plan.framework_version or "").strip()
    assigned_port = _detect_port(spec, plan)

    container_port = _FIXED_CONTAINER_PORTS.get(framework) or assigned_port or _DEFAULT_PORTS.get(framework, 5000)
    host_port = assigned_port or container_port

    cli_ran = False
    cli_output = ""
    cli_failed = False

    # ── CLI-based scaffold ──────────────────────────────────────────────────
    if framework in _CLI_SCAFFOLDS:
        spec_obj = _CLI_SCAFFOLDS[framework]
        marker = root / spec_obj["marker"]
        already_scaffolded = marker.exists()

        if not already_scaffolded:
            if sandbox is None:
                cli_output = "(sandbox not available — infrastructure-only fallback)"
                cli_failed = True
            else:
                ver = version or spec_obj["version_default"]
                cmd = spec_obj["cmd"].format(version=ver)
                logger.info("[Scaffold] Running CLI for %s (version=%s): %s", framework, ver, cmd[:80])
                try:
                    result = sandbox.execute_bash(cmd, timeout=spec_obj["timeout"])
                    cli_output = result
                    cli_ran = True
                    if "error" in result.lower() and marker.exists() is False:
                        cli_failed = True
                        logger.warning("[Scaffold] CLI may have failed: %s", result[:200])
                    else:
                        logger.info("[Scaffold] CLI completed for %s", framework)
                except Exception as exc:
                    cli_output = f"CLI exception: {exc}"
                    cli_failed = True
                    logger.warning("[Scaffold] CLI exception for %s: %s", framework, exc)

            # Post-CLI port patching
            if cli_ran and not cli_failed:
                if framework == "nextjs":
                    _patch_nextjs_port(root, container_port)
                elif framework == "rails":
                    _patch_rails_port(root, container_port)
        else:
            cli_output = f"(already scaffolded — {spec_obj['marker']} exists)"

        # Write Dockerfile after CLI
        df_path = root / "Dockerfile"
        if not df_path.exists():
            dockerfile = _cli_dockerfile(framework, container_port)
            if dockerfile:
                df_path.write_text(dockerfile)

    # ── Infrastructure-only scaffold ────────────────────────────────────────
    else:
        infra_files = _infra_only_files(framework, container_port, version)
        for filename, content in infra_files.items():
            p = root / filename
            if not p.exists():
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text(content)

    # ── Always ensure docker-compose.yml ────────────────────────────────────
    compose_path = root / "docker-compose.yml"
    if not compose_path.exists():
        compose_path.write_text(
            _COMPOSE_TEMPLATE.format(host_port=host_port, container_port=container_port)
        )

    # ── Build report ─────────────────────────────────────────────────────────
    workspace_files = _list_workspace(root)
    is_cli_framework = framework in _CLI_SCAFFOLDS
    scaffold_type = "cli" if (is_cli_framework and not cli_failed) else "infra-only"

    logger.info(
        "[Scaffold] framework=%s port=%s/%s type=%s files=%d cli_ran=%s",
        framework, host_port, container_port, scaffold_type, len(workspace_files), cli_ran,
    )

    return {
        "framework": framework,
        "version": version or "default",
        "host_port": host_port,
        "container_port": container_port,
        "scaffold_type": scaffold_type,
        "cli_ran": cli_ran,
        "cli_failed": cli_failed,
        "cli_output_tail": cli_output[-500:] if cli_output else "",
        "workspace_files": workspace_files,
        "is_cli_framework": is_cli_framework,
    }
