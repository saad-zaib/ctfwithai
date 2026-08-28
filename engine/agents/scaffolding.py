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
    "python_script": 4000,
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
        # Use server.js as the canonical entry point so scaffolding and coder
        # agree by default.  The coder may rename it — when it does, it must
        # update package.json AND Dockerfile to match (enforced by prompt).
        entry = "server.js"
        pkg = {
            "name": "ctf-lab", "version": "1.0.0", "main": entry,
            "scripts": {"start": f"node {entry}"},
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
                f'CMD ["node", "{entry}"]\n'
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
    if framework == "python_script":
        return {
            "requirements.txt": (
                "pycryptodome==3.20.0\n"
                "gmpy2==2.1.5\n"
            ),
            "Dockerfile": (
                f"FROM python:3.11-slim\n"
                f"WORKDIR /app\n"
                f"RUN apt-get update -qq && apt-get install -y -q gcc python3-dev libgmp-dev libmpfr-dev libmpc-dev && rm -rf /var/lib/apt/lists/*\n"
                f"COPY requirements.txt .\n"
                f"RUN pip install --no-cache-dir -r requirements.txt\n"
                f"COPY . .\n"
                f"EXPOSE {container_port}\n"
                f'CMD ["python", "-u", "server.py"]\n'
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

_ALL_FRAMEWORKS = set(_CLI_SCAFFOLDS) | {"express", "flask", "fastapi", "php", "gin", "spring", "python_script"}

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


# ── Universal launch-reference sync ──────────────────────────────────────────

def _sync_launch_references(root: Path) -> None:
    """Auto-repair broken launch references in Dockerfile and package.json.

    Runs after every coder pass.  For each filename referenced in a launch
    config (Dockerfile CMD/ENTRYPOINT, package.json main/scripts.start), checks
    whether that file exists on disk.  If it does not, scans the workspace for
    the most plausible replacement (same extension, root-level, closest name)
    and patches the reference in-place.

    This is technology-agnostic: Node, Python, PHP, Go, Ruby, Java — any
    framework or CMS.  It never touches files whose references already resolve.
    """

    def _files_by_ext(ext: str) -> list[str]:
        """Root-level workspace files with the given extension, sorted by name."""
        return sorted(
            p.name for p in root.iterdir()
            if p.is_file() and p.suffix.lower() == ext
        )

    def _best_replacement(missing: str, root: Path) -> str | None:
        """Find the most plausible on-disk substitute for a missing filename."""
        ext = Path(missing).suffix.lower()
        candidates = _files_by_ext(ext) if ext else []
        if not candidates:
            return None
        # Prefer exact stem match, then shortest name
        stem = Path(missing).stem.lower()
        for c in candidates:
            if Path(c).stem.lower() == stem:
                return c
        return candidates[0]

    # ── Dockerfile CMD / ENTRYPOINT ───────────────────────────────────────────
    df_path = root / "Dockerfile"
    if df_path.exists():
        try:
            content = df_path.read_text(encoding="utf-8")
            lines = content.splitlines(keepends=True)
            new_lines = []
            changed = False
            for line in lines:
                stripped = line.strip().upper()
                # Only check CMD/ENTRYPOINT — never touch HEALTHCHECK (it contains
                # shell/Python one-liners that look like filenames but aren't)
                if stripped.startswith("HEALTHCHECK"):
                    new_lines.append(line)
                    continue
                if stripped.startswith("CMD ") or stripped.startswith("ENTRYPOINT "):
                    # Extract all token-like strings from the directive
                    tokens = re.findall(r'"([^"]+)"', line)
                    for tok in tokens:
                        # Skip tokens that are shell/Python code fragments:
                        # they contain semicolons, parentheses, or Python keywords
                        if any(c in tok for c in (';', '(', ')', 'import', 'socket')):
                            continue
                        if (
                            "." in tok
                            and not tok.startswith("/")
                            and not tok.startswith("-")
                            and not re.match(r'^[\d.]+$', tok)
                            and not re.match(r'^https?://', tok)
                            and not (root / tok).exists()
                        ):
                            replacement = _best_replacement(tok, root)
                            if replacement and replacement != tok:
                                line = line.replace(f'"{tok}"', f'"{replacement}"', 1)
                                changed = True
                                logger.info(
                                    "[Scaffold] Dockerfile: replaced missing ref '%s' → '%s'",
                                    tok, replacement,
                                )
                new_lines.append(line)
            if changed:
                df_path.write_text("".join(new_lines), encoding="utf-8")
        except Exception as exc:
            logger.warning("[Scaffold] Could not repair Dockerfile references: %s", exc)

    # ── package.json main + scripts.start (Node / JS only) ───────────────────
    pkg_path = root / "package.json"
    if pkg_path.exists():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8"))
            dirty = False

            main_file = pkg.get("main", "")
            if main_file and not (root / main_file).exists():
                replacement = _best_replacement(main_file, root)
                if replacement:
                    pkg["main"] = replacement
                    dirty = True
                    logger.info("[Scaffold] package.json main: '%s' → '%s'", main_file, replacement)

            scripts = pkg.get("scripts", {})
            start_cmd = scripts.get("start", "")
            # Match patterns like: node app.js / ts-node src/index.ts
            m = re.search(r'((?:node|ts-node|nodemon)\s+)(\S+\.\w+)', start_cmd)
            if m:
                ref_file = m.group(2)
                if not (root / ref_file).exists():
                    replacement = _best_replacement(ref_file, root)
                    if replacement:
                        scripts["start"] = start_cmd.replace(ref_file, replacement, 1)
                        pkg["scripts"] = scripts
                        dirty = True
                        logger.info(
                            "[Scaffold] package.json scripts.start: '%s' → '%s'",
                            ref_file, replacement,
                        )

            if dirty:
                pkg_path.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")
        except Exception as exc:
            logger.warning("[Scaffold] Could not repair package.json references: %s", exc)


# ── Dependency manifest sync ─────────────────────────────────────────────────

# Import names that don't match their install name — mapped to the real package.
# Covers the most common mismatches across languages.
_JS_IMPORT_TO_PKG: dict[str, str] = {}  # JS import == package name in almost all cases

_PY_IMPORT_TO_PKG: dict[str, str] = {
    "PIL": "Pillow",
    "cv2": "opencv-python",
    "bs4": "beautifulsoup4",
    "sklearn": "scikit-learn",
    "yaml": "PyYAML",
    "dotenv": "python-dotenv",
    "jwt": "PyJWT",
    "Crypto": "pycryptodome",
    "magic": "python-magic",
    "gi": "PyGObject",
    "usb": "pyusb",
    "serial": "pyserial",
    "Image": "Pillow",
}

_NODE_BUILTINS = {
    "fs", "path", "http", "https", "os", "url", "util", "crypto",
    "stream", "events", "buffer", "child_process", "cluster",
    "net", "dns", "tls", "zlib", "assert", "readline", "vm",
    "process", "module", "timers", "querystring", "string_decoder",
    "perf_hooks", "worker_threads", "v8", "domain", "punycode",
}

_PY_STDLIB = {
    "os", "sys", "re", "json", "time", "datetime", "math", "random",
    "hashlib", "hmac", "base64", "urllib", "http", "html", "xml",
    "csv", "io", "collections", "itertools", "functools", "pathlib",
    "shutil", "tempfile", "threading", "subprocess", "socket",
    "socketserver", "selectors", "asyncio", "concurrent",
    "logging", "traceback", "copy", "struct", "uuid", "enum",
    "abc", "typing", "dataclasses", "contextlib", "string",
    "secrets", "sqlite3", "pickle", "shelve", "marshal", "argparse",
    "unittest", "doctest", "pdb", "profile", "cProfile", "dis",
    "ast", "inspect", "importlib", "pkgutil", "zipfile", "tarfile",
    "gzip", "bz2", "lzma", "configparser", "tomllib", "platform",
}


def _sync_declared_deps(root: Path) -> None:
    """Auto-add undeclared dependencies to the relevant manifest.

    Scans source files for every package they import/require and adds
    any that are missing from the manifest.  Covers:
      - Node/JS  → package.json (require + ESM import)
      - Python   → requirements.txt
      - PHP      → composer.json
      - Ruby     → Gemfile

    Graceful degradation: if the resolved package name is wrong (e.g.
    import alias mismatch), the Docker build will fail with a clear error
    that the devops→coder routing will surface and fix — no deadlock.
    """

    # ── Node / JS ─────────────────────────────────────────────────────────────
    pkg_path = root / "package.json"
    if pkg_path.exists():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="ignore"))
            declared: set[str] = set()
            for section in ("dependencies", "devDependencies", "peerDependencies"):
                declared.update((pkg.get(section) or {}).keys())

            required: set[str] = set()
            for p in root.rglob("*.js"):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                try:
                    src = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for m in re.findall(r"""require\s*\(\s*['"]([^'"./][^'"]*)['"]\s*\)""", src):
                    pkg_name = m.split("/")[0]
                    if pkg_name.startswith("@"):
                        parts = m.split("/")
                        if len(parts) >= 2:
                            required.add(f"{parts[0]}/{parts[1]}")
                    else:
                        required.add(pkg_name)
                for m in re.findall(r"""from\s+['"]([^'"./][^'"]*)['"']""", src):
                    required.add(m.split("/")[0])

            missing = required - declared - _NODE_BUILTINS
            if missing:
                deps = pkg.setdefault("dependencies", {})
                for name in sorted(missing):
                    resolved = _JS_IMPORT_TO_PKG.get(name, name)
                    deps[resolved] = "*"
                    logger.info("[Scaffold] Auto-added JS dep '%s' to package.json", resolved)
                pkg_path.write_text(json.dumps(pkg, indent=2) + "\n", encoding="utf-8")
        except Exception as exc:
            logger.warning("[Scaffold] Could not sync JS deps: %s", exc)

    # ── Python ────────────────────────────────────────────────────────────────
    req_path = root / "requirements.txt"
    if req_path.exists():
        try:
            declared_py: set[str] = set()
            req_text = req_path.read_text(encoding="utf-8", errors="ignore")
            for line in req_text.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                name = re.split(r"[>=<!;\[~]", line)[0].strip().lower().replace("-", "_")
                if name:
                    declared_py.add(name)

            required_py: set[str] = set()
            for p in root.rglob("*.py"):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                try:
                    src = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for m in re.findall(r"^import\s+([\w]+)", src, re.MULTILINE):
                    required_py.add(m)
                for m in re.findall(r"^from\s+([\w]+)", src, re.MULTILINE):
                    required_py.add(m)

            missing_py: set[str] = set()
            for name in required_py:
                normalised = name.lower().replace("-", "_")
                resolved = _PY_IMPORT_TO_PKG.get(name, name).lower().replace("-", "_")
                if normalised not in declared_py and resolved not in declared_py and name not in _PY_STDLIB:
                    missing_py.add(name)

            if missing_py:
                lines = req_text.rstrip("\n").splitlines()
                for name in sorted(missing_py):
                    resolved = _PY_IMPORT_TO_PKG.get(name, name)
                    lines.append(resolved)
                    logger.info("[Scaffold] Auto-added Python dep '%s' to requirements.txt", resolved)
                req_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except Exception as exc:
            logger.warning("[Scaffold] Could not sync Python deps: %s", exc)

    # ── PHP / Composer ────────────────────────────────────────────────────────
    composer_path = root / "composer.json"
    if composer_path.exists():
        try:
            composer = json.loads(composer_path.read_text(encoding="utf-8", errors="ignore"))
            declared_php: set[str] = set((composer.get("require") or {}).keys())
            required_php: set[str] = set()
            for p in root.rglob("*.php"):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                try:
                    src = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for m in re.findall(r"""['"]([a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+)['"]""", src):
                    required_php.add(m)
            missing_php = required_php - declared_php - {"php"}
            if missing_php:
                req_obj = composer.setdefault("require", {})
                for name in sorted(missing_php):
                    req_obj[name] = "*"
                    logger.info("[Scaffold] Auto-added PHP dep '%s' to composer.json", name)
                composer_path.write_text(json.dumps(composer, indent=2) + "\n", encoding="utf-8")
        except Exception as exc:
            logger.warning("[Scaffold] Could not sync PHP deps: %s", exc)

    # ── Ruby / Gemfile ────────────────────────────────────────────────────────
    gemfile_path = root / "Gemfile"
    if gemfile_path.exists():
        try:
            gemfile_text = gemfile_path.read_text(encoding="utf-8", errors="ignore")
            declared_rb: set[str] = set(re.findall(r"""gem\s+['"]([^'"]+)['"]""", gemfile_text))
            required_rb: set[str] = set()
            for p in root.rglob("*.rb"):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                try:
                    src = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    continue
                for m in re.findall(r"""require\s+['"]([^'"./][^'"]*)['"']""", src):
                    required_rb.add(m)
            _RUBY_STDLIB = {"json", "uri", "net/http", "openssl", "base64", "digest",
                            "time", "date", "pathname", "fileutils", "tempfile", "logger"}
            missing_rb = required_rb - declared_rb - _RUBY_STDLIB
            if missing_rb:
                lines = gemfile_text.rstrip("\n").splitlines()
                for name in sorted(missing_rb):
                    lines.append(f"gem '{name}'")
                    logger.info("[Scaffold] Auto-added Ruby gem '%s' to Gemfile", name)
                gemfile_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        except Exception as exc:
            logger.warning("[Scaffold] Could not sync Ruby deps: %s", exc)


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

    # ── Universal launch-reference sync ──────────────────────────────────────
    # Runs after every coder pass for all frameworks / languages / CMSes.
    # Detects broken Dockerfile CMD and package.json references and patches
    # them to match what the coder actually wrote — no LLM involvement needed.
    _sync_launch_references(root)

    # ── Dependency manifest sync ──────────────────────────────────────────────
    # Scans source files for imported packages and auto-adds any that are
    # missing from the manifest (package.json, requirements.txt, Gemfile,
    # composer.json).  If the auto-added name turns out to be wrong the build
    # will fail with a clear error that devops surfaces back to coder — which
    # is still better than a silent deadlock at no_change_streak=3.
    _sync_declared_deps(root)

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
