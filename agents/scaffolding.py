from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from agents.contracts import BuildPlan

logger = logging.getLogger(__name__)

# ── Path safety ───────────────────────────────────────────────────────────────

def _safe_rel_path(path: str) -> str | None:
    p = Path(path)
    if p.is_absolute():
        return None
    parts = p.parts
    if not parts:
        return None
    if any(part == ".." for part in parts):
        return None
    return Path(*parts).as_posix()


# ── Real boilerplate templates (not stubs) ────────────────────────────────────

_DOCKERFILE_NEXTJS = """\
FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install --legacy-peer-deps
COPY . .
RUN npm run build
EXPOSE 3000
CMD ["npm", "start"]
"""

_DOCKERFILE_EXPRESS = """\
FROM node:20-alpine
WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .
EXPOSE 3000
CMD ["node", "app.js"]
"""

_DOCKERFILE_FLASK = """\
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 5000
CMD ["python", "app.py"]
"""

_DOCKERFILE_FASTAPI = """\
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
"""

_DOCKERFILE_DJANGO = """\
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .
EXPOSE 8000
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]
"""

_DOCKERFILE_PHP = """\
FROM php:8.2-apache
COPY . /var/www/html/
RUN chown -R www-data:www-data /var/www/html
EXPOSE 80
"""

_DOCKERFILE_RAILS = """\
FROM ruby:3.2-slim
RUN apt-get update -qq && apt-get install -y build-essential libpq-dev nodejs
WORKDIR /app
COPY Gemfile* ./
RUN bundle install
COPY . .
EXPOSE 3000
CMD ["rails", "server", "-b", "0.0.0.0"]
"""

_DOCKERFILE_SPRING = """\
FROM eclipse-temurin:17-jdk-alpine AS builder
WORKDIR /app
COPY . .
RUN ./mvnw package -DskipTests

FROM eclipse-temurin:17-jre-alpine
WORKDIR /app
COPY --from=builder /app/target/*.jar app.jar
EXPOSE 8080
CMD ["java", "-jar", "app.jar"]
"""

_DOCKERFILE_GIN = """\
FROM golang:1.21-alpine AS builder
WORKDIR /app
COPY go.* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o server .

FROM alpine:latest
WORKDIR /app
COPY --from=builder /app/server .
EXPOSE 8080
CMD ["./server"]
"""

_DOCKERFILE_GENERIC = """\
FROM python:3.11-slim
WORKDIR /app
COPY requirements.txt* ./
RUN pip install --no-cache-dir -r requirements.txt 2>/dev/null || true
COPY . .
EXPOSE 5000
CMD ["python", "app.py"]
"""

_DOCKERCOMPOSE_TEMPLATE = """\
services:
  app:
    build: .
    ports:
      - "{port}:{port}"
    environment:
      - FLAG=${{FLAG:-CTF{{flag_not_set}}}}
    restart: unless-stopped
"""


# ── Per-framework real boilerplate ────────────────────────────────────────────

def _nextjs_boilerplate(port: int = 3000, version: str = "") -> dict[str, str]:
    next_ver = version if version else "14.2.3"
    # Ensure version looks like a full semver; if only major given, expand it
    if next_ver and "." not in next_ver:
        next_ver = f"{next_ver}.0.0"
    pkg = {
        "name": "ctf-lab",
        "version": "1.0.0",
        "private": True,
        "scripts": {
            "dev": f"next dev -p {port}",
            "build": "next build",
            "start": f"next start -p {port}",
        },
        "dependencies": {
            "next": next_ver,
            "react": "^18.3.0",
            "react-dom": "^18.3.0",
        },
    }
    layout = """\
export const metadata = { title: 'CTF Challenge', description: 'Security challenge' };
export default function RootLayout({ children }) {
  return (
    <html lang="en">
      <body style={{ fontFamily: 'sans-serif', maxWidth: '800px', margin: '40px auto', padding: '0 20px' }}>
        {children}
      </body>
    </html>
  );
}
"""
    page = """\
export default function Home() {
  return (
    <main>
      <h1>CTF Challenge</h1>
      <p>Analyze this application and find the flag.</p>
    </main>
  );
}
"""
    next_cfg = """\
/** @type {import('next').NextConfig} */
const nextConfig = { reactStrictMode: false };
module.exports = nextConfig;
"""
    df = _DOCKERFILE_NEXTJS.replace("3000", str(port))
    return {
        "package.json": json.dumps(pkg, indent=2) + "\n",
        "next.config.js": next_cfg,
        "app/layout.js": layout,
        "app/page.js": page,
        "Dockerfile": df,
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


def _express_boilerplate(port: int = 3000, version: str = "") -> dict[str, str]:
    express_ver = f"^{version}" if version else "^4.19.2"
    pkg = {
        "name": "ctf-lab",
        "version": "1.0.0",
        "main": "app.js",
        "scripts": {"start": "node app.js"},
        "dependencies": {"express": express_ver},
    }
    app_js = f"""\
const express = require('express');
const app = express();
const PORT = process.env.PORT || {port};
const FLAG = process.env.FLAG || 'CTF{{flag_not_set}}';

app.use(express.json());
app.use(express.urlencoded({{ extended: true }}));

app.get('/', (req, res) => {{
  res.send('<html><body><h1>CTF Challenge</h1><p>Find the flag.</p></body></html>');
}});

app.listen(PORT, () => console.log(`Server running on port ${{PORT}}`));
"""
    df = _DOCKERFILE_EXPRESS.replace("3000", str(port)).replace(
        'CMD ["node", "app.js"]', 'CMD ["node", "app.js"]'
    )
    return {
        "package.json": json.dumps(pkg, indent=2) + "\n",
        "app.js": app_js,
        "Dockerfile": df,
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


def _flask_boilerplate(port: int = 5000, version: str = "") -> dict[str, str]:
    app_py = f"""\
from flask import Flask, request, render_template_string, jsonify
import os

app = Flask(__name__)
FLAG = os.environ.get('FLAG', 'CTF{{flag_not_set}}')

@app.route('/')
def index():
    return '<html><body><h1>CTF Challenge</h1><p>Find the flag.</p></body></html>'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port={port}, debug=False)
"""
    flask_ver = version if version else "3.0.3"
    df = _DOCKERFILE_FLASK.replace("5000", str(port))
    df = df.replace('CMD ["python", "app.py"]', 'CMD ["python", "-u", "app.py"]')
    return {
        "app.py": app_py,
        "requirements.txt": f"flask=={flask_ver}\n",
        "Dockerfile": df,
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


def _fastapi_boilerplate(port: int = 8000, version: str = "") -> dict[str, str]:
    main_py = f"""\
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
import os

app = FastAPI()
FLAG = os.environ.get('FLAG', 'CTF{{flag_not_set}}')

@app.get('/', response_class=HTMLResponse)
async def root():
    return '<html><body><h1>CTF Challenge</h1><p>Find the flag.</p></body></html>'
"""
    fastapi_ver = version if version else "0.111.0"
    df = _DOCKERFILE_FASTAPI.replace("8000", str(port))
    return {
        "main.py": main_py,
        "requirements.txt": f"fastapi=={fastapi_ver}\nuvicorn[standard]==0.30.1\n",
        "Dockerfile": df,
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


def _django_boilerplate(port: int = 8000, version: str = "") -> dict[str, str]:
    settings = f"""\
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
SECRET_KEY = 'ctf-insecure-key-change-in-production'
DEBUG = True
ALLOWED_HOSTS = ['*']

INSTALLED_APPS = [
    'django.contrib.contenttypes',
    'django.contrib.staticfiles',
    'app',
]

MIDDLEWARE = [
    'django.middleware.common.CommonMiddleware',
]

ROOT_URLCONF = 'config.urls'

TEMPLATES = [{{
    'BACKEND': 'django.template.backends.django.DjangoTemplates',
    'DIRS': [],
    'APP_DIRS': True,
    'OPTIONS': {{'context_processors': [
        'django.template.context_processors.request',
    ]}},
}}]

DATABASES = {{
    'default': {{
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'db.sqlite3',
    }}
}}

STATIC_URL = '/static/'
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
FLAG = os.environ.get('FLAG', 'CTF{{flag_not_set}}')
"""
    urls_config = """\
from django.urls import path, include
urlpatterns = [path('', include('app.urls'))]
"""
    manage = """\
#!/usr/bin/env python
import os
import sys

def main():
    os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')
    from django.core.management import execute_from_command_line
    execute_from_command_line(sys.argv)

if __name__ == '__main__':
    main()
"""
    app_views = f"""\
from django.http import HttpResponse

def index(request):
    return HttpResponse('<html><body><h1>CTF Challenge</h1><p>Find the flag.</p></body></html>')
"""
    app_urls = """\
from django.urls import path
from . import views
urlpatterns = [path('', views.index, name='index')]
"""
    django_ver = version if version else "5.0.6"
    df = _DOCKERFILE_DJANGO.replace("8000", str(port))
    return {
        "manage.py": manage,
        "config/__init__.py": "",
        "config/settings.py": settings,
        "config/urls.py": urls_config,
        "app/__init__.py": "",
        "app/views.py": app_views,
        "app/urls.py": app_urls,
        "requirements.txt": f"django=={django_ver}\n",
        "Dockerfile": df,
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


def _php_boilerplate(port: int = 80) -> dict[str, str]:
    index_php = """\
<?php
$FLAG = getenv('FLAG') ?: 'CTF{flag_not_set}';
?>
<html><body>
<h1>CTF Challenge</h1>
<p>Find the flag.</p>
</body></html>
"""
    return {
        "index.php": index_php,
        "Dockerfile": _DOCKERFILE_PHP,
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


def _generic_boilerplate(port: int = 5000) -> dict[str, str]:
    return {
        "app.py": f"""\
from flask import Flask
import os
app = Flask(__name__)
FLAG = os.environ.get('FLAG', 'CTF{{flag_not_set}}')

@app.route('/')
def index():
    return '<h1>CTF Challenge</h1>'

if __name__ == '__main__':
    app.run(host='0.0.0.0', port={port})
""",
        "requirements.txt": "flask==3.0.3\n",
        "Dockerfile": _DOCKERFILE_GENERIC.replace("5000", str(port)),
        "docker-compose.yml": _DOCKERCOMPOSE_TEMPLATE.format(port=port),
    }


_FRAMEWORK_FACTORIES = {
    "nextjs": _nextjs_boilerplate,
    "express": _express_boilerplate,
    "flask": _flask_boilerplate,
    "fastapi": _fastapi_boilerplate,
    "django": _django_boilerplate,
    "php": _php_boilerplate,
    "rails": None,
    "gin": None,
    "spring": None,
}

# Files that must always exist — added even if not in the plan
_REQUIRED_FILES = {"Dockerfile", "docker-compose.yml"}


# ── Framework detection ────────────────────────────────────────────────────────

def _detect_framework(spec: dict[str, Any] | None, plan: BuildPlan) -> str:
    """
    Priority order:
    1. plan.scaffold_framework — set by architect LLM, canonical key, most reliable
    2. Dependency-based inference — unambiguous package names
    3. File extension inference — last resort fallback
    Spec-string guessing is removed: the architect is responsible for canonical naming.
    """
    # 1. Architect-set canonical key — always trust this first
    if plan.scaffold_framework and plan.scaffold_framework in _FRAMEWORK_FACTORIES:
        return plan.scaffold_framework

    # 2. Infer from plan dependencies (unambiguous package names)
    dep_names: list[str] = []
    for dep in plan.dependencies or []:
        if isinstance(dep, dict):
            name = str(dep.get("name", "")).strip().lower()
            if name:
                dep_names.append(name)

    if any(n == "next" for n in dep_names):
        return "nextjs"
    if any(n in {"react", "react-dom"} for n in dep_names):
        return "nextjs"
    if any(n == "express" for n in dep_names):
        return "express"
    if any(n == "fastapi" for n in dep_names):
        return "fastapi"
    if any(n == "flask" for n in dep_names):
        return "flask"
    if any(n == "django" for n in dep_names):
        return "django"
    if any(n == "laravel" for n in dep_names):
        return "php"
    if any(n in {"rails", "sinatra"} for n in dep_names):
        return "rails"
    if any(n in {"gin", "echo", "fiber"} for n in dep_names):
        return "gin"
    if any(n in {"spring-boot", "spring"} for n in dep_names):
        return "spring"

    # 3. File extension inference — last resort
    for row in plan.files or []:
        if not isinstance(row, dict):
            continue
        raw = (row.get("path") or row.get("file") or row.get("filename") or row.get("target") or "")
        ext = Path(raw).suffix.lower()
        name = Path(raw).name.lower()
        if ext == ".php" or name in ("composer.json",):
            return "php"
        if name in ("gemfile",) or ext == ".rb":
            return "rails"
        if ext == ".go" or name in ("go.mod",):
            return "gin"

    return ""


def _plan_paths(plan: BuildPlan) -> list[str]:
    paths: list[str] = []
    for row in plan.files or []:
        if not isinstance(row, dict):
            continue
        raw = (
            row.get("path")
            or row.get("file")
            or row.get("filename")
            or row.get("target")
            or row.get("name")  # extra alias
            or ""
        )
        if isinstance(raw, str) and raw.strip():
            safe = _safe_rel_path(raw.strip())
            if safe:
                paths.append(safe)
    return paths


def _detect_port(spec: dict | None, plan: BuildPlan) -> int:
    """Extract the intended container port from spec or plan."""
    spec = spec or {}
    # Check spec directly
    p = spec.get("port") or spec.get("assigned_port")
    if p:
        try:
            return int(p)
        except (ValueError, TypeError):
            pass
    # Check plan docker config
    docker = plan.docker or {}
    if isinstance(docker, dict):
        p = docker.get("port") or docker.get("expose") or docker.get("container_port")
        if p:
            try:
                return int(p)
            except (ValueError, TypeError):
                pass
    return 0  # caller picks framework default


# ── Main scaffold function ─────────────────────────────────────────────────────

def apply_minimal_scaffold(
    workspace_dir: str,
    plan: BuildPlan,
    spec: dict[str, Any] | None = None,
    sandbox=None,
) -> dict[str, Any]:
    """
    Create missing baseline files with REAL working boilerplate — not stubs.

    On first pass (no existing files) this gives the coder a working app
    skeleton so it only needs to inject the vulnerability, not write boilerplate.
    On subsequent passes (files already exist) this is a no-op.

    Never overwrites existing files.
    """
    root = Path(workspace_dir)
    root.mkdir(parents=True, exist_ok=True)

    framework = _detect_framework(spec, plan)
    framework_version = str(plan.framework_version or "").strip()
    port = _detect_port(spec, plan)

    _DEFAULT_PORTS = {
        "nextjs": 3000,
        "express": 3000,
        "flask": 5000,
        "fastapi": 8000,
        "django": 8000,
        "php": 80,
        "rails": 3000,
        "gin": 8080,
        "spring": 8080,
    }

    # Get real boilerplate for the detected framework
    factory = _FRAMEWORK_FACTORIES.get(framework)
    if factory:
        default_port = _DEFAULT_PORTS.get(framework, 5000)
        boilerplate = factory(port or default_port, version=framework_version)
    else:
        boilerplate = _generic_boilerplate(port or 5000)

    # Build full target set: boilerplate keys + plan paths + required files
    targets: dict[str, str] = {}
    for rel, content in boilerplate.items():
        safe = _safe_rel_path(rel)
        if safe:
            targets[safe] = content

    # Ensure required files are always in targets
    for req in _REQUIRED_FILES:
        safe = _safe_rel_path(req)
        if safe and safe not in targets:
            # Pick generic dockerfile if nothing matched
            targets[safe] = boilerplate.get(req, _DOCKERFILE_GENERIC)

    # Add plan-specified paths (with empty content — coder will fill these)
    for rel in _plan_paths(plan):
        if rel not in targets:
            targets[rel] = ""  # empty, coder writes real content

    created: list[str] = []
    existing: list[str] = []
    skipped_invalid: list[str] = []

    for rel, content in sorted(targets.items()):
        safe_rel = _safe_rel_path(rel)
        if not safe_rel:
            skipped_invalid.append(rel)
            continue
        p = root / safe_rel
        display_rel = Path(safe_rel).as_posix()
        if p.exists():
            existing.append(display_rel)
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        created.append(display_rel)

    logger.info(
        "[Scaffold] framework=%s version=%s port=%s | created=%s existing=%s",
        framework or "generic", framework_version or "default",
        port or "default", len(created), len(existing),
    )

    return {
        "framework_hint": framework or "generic",
        "framework_version": framework_version or "default",
        "created": created,
        "existing": existing,
        "skipped_invalid": skipped_invalid,
        "target_count": len(targets),
        "boilerplate_files": list(boilerplate.keys()),
    }
