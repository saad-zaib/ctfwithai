"""
agents/critic.py — Deterministic + LLM Code Review Agent

Performs two-pass review BEFORE Docker deployment:
1. Deterministic: Python/JS/PHP syntax, required files, cross-references
2. LLM: Logic review of vulnerability implementation

Cross-reference checking (ported from workspace_intelligence.py)
catches "COPY nonexistent_file" errors before they become Docker failures.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from agents.contracts import BuildPlan, CriticReview
from config import MODEL_CRITIC
from llm.client import call_llm_for_json
from tools.analysis import check_syntax

logger = logging.getLogger(__name__)

# Directories to skip in workspace scans
_SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".npm", ".cache"}

# Known scaffolding commands that create files INSIDE the container
_SCAFFOLD_PATTERNS = [
    r"create-next-app", r"create-react-app", r"create-vue",
    r"django-admin\s+startproject", r"rails\s+new",
    r"npx\s+(-y\s+)?create-\w+",
]


# ── Cross-Reference Engine (ported from workspace_intelligence.py) ───────────

class CrossReferenceEngine:
    """Parses Dockerfile, docker-compose, package.json and checks if
    referenced files actually exist in the workspace.

    Catches the most common Docker build failure: COPY of a file
    that was never written.
    """

    def __init__(self, workspace: Path):
        self.workspace = workspace

    def check_all(self) -> list[str]:
        """Full workspace cross-reference check."""
        issues = []
        for name in ["Dockerfile", "docker-compose.yml", "docker-compose.yaml",
                      "compose.yml", "compose.yaml", "package.json", "requirements.txt"]:
            path = self.workspace / name
            if path.exists():
                issues.extend(self._check_file(path))
        return issues

    def _check_file(self, path: Path) -> list[str]:
        basename = path.name.lower()
        if basename == "dockerfile":
            return self._check_dockerfile(path)
        elif basename in ("docker-compose.yml", "docker-compose.yaml",
                          "compose.yml", "compose.yaml"):
            return self._check_compose(path)
        elif basename == "package.json":
            return self._check_package_json(path)
        return []

    def _check_dockerfile(self, path: Path) -> list[str]:
        issues = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        scaffolded = any(re.search(p, content, re.IGNORECASE) for p in _SCAFFOLD_PATTERNS)

        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            upper = stripped.upper()

            # Check COPY / ADD sources
            if upper.startswith(("COPY ", "ADD ")):
                parts = stripped.split()
                if len(parts) < 2:
                    continue
                if any(p.lower().startswith("--from=") for p in parts):
                    continue  # Multi-stage copy
                sources = [
                    p for p in parts[1:-1]
                    if not p.startswith("--") and p not in (".", "./")
                ]
                for src in sources:
                    if "*" in src or "?" in src:
                        continue  # Skip wildcards
                    if not (self.workspace / src).exists():
                        issues.append(f"Dockerfile COPY/ADD '{src}' → file not found in workspace")

            # Check CMD / ENTRYPOINT targets (skip for scaffolded)
            if not scaffolded and upper.startswith(("CMD ", "ENTRYPOINT ")):
                targets = self._extract_cmd_targets(stripped)
                for t in targets:
                    if not (self.workspace / t).exists():
                        issues.append(f"Dockerfile CMD/ENTRYPOINT '{t}' → file not found")

        return issues

    _NON_FILE_RE = re.compile(
        r"^("
        r"\d+\.\d+\.\d+\.\d+"
        r"|[a-zA-Z0-9._-]+:\d+"
        r"|https?://"
        r"|[a-zA-Z0-9_-]+\d+\.\d+"
        r"|\d+\.\d+"
        r")"
    )

    def _extract_cmd_targets(self, cmd_line: str) -> list[str]:
        targets = []
        try:
            rest = cmd_line.split(None, 1)[1] if " " in cmd_line else ""
            rest = rest.strip()
            if rest.startswith("["):
                parts = json.loads(rest)
            else:
                parts = rest.split()
            for part in parts:
                part = part.strip()
                if ("." in part and not part.startswith("-")
                        and not part.startswith("/") and part not in (".", "./")
                        and not self._NON_FILE_RE.match(part)):
                    targets.append(part)
        except Exception:
            pass
        return targets

    def _check_compose(self, path: Path) -> list[str]:
        issues = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []
        try:
            import yaml
            data = yaml.safe_load(content)
            if not isinstance(data, dict):
                return []
            services = data.get("services", {}) or {}
            for svc_name, svc in services.items():
                if not isinstance(svc, dict):
                    continue
                build = svc.get("build", "")
                if isinstance(build, str) and build not in (".", "./", ""):
                    if not (self.workspace / build).is_dir():
                        issues.append(f"compose '{svc_name}' build context '{build}' → not found")
                elif isinstance(build, dict):
                    ctx = build.get("context", ".")
                    if ctx not in (".", "./") and not (self.workspace / ctx).is_dir():
                        issues.append(f"compose '{svc_name}' build context '{ctx}' → not found")
                    df = build.get("dockerfile", "")
                    if df and not (self.workspace / df).exists():
                        issues.append(f"compose '{svc_name}' dockerfile '{df}' → not found")
        except ImportError:
            # Regex fallback
            for m in re.finditer(r'build:\s*(\S+)', content):
                ctx = m.group(1).strip("'\"")
                if ctx not in (".", "./") and not (self.workspace / ctx).is_dir():
                    issues.append(f"compose build context '{ctx}' → not found")
        except Exception:
            pass
        return issues

    def _check_package_json(self, path: Path) -> list[str]:
        issues = []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return []
        main_file = data.get("main", "")
        if main_file and not (self.workspace / main_file).exists():
            issues.append(f"package.json 'main' → '{main_file}' not found")
        scripts = data.get("scripts", {})
        if isinstance(scripts, dict):
            start_cmd = scripts.get("start", "")
            if isinstance(start_cmd, str):
                for token in start_cmd.split():
                    if "." in token and not token.startswith("-") and not token.startswith("/"):
                        if not (self.workspace / token).exists():
                            issues.append(f"package.json scripts.start → '{token}' not found")
        return issues


# ── Critic Agent ─────────────────────────────────────────────────────────────

class CriticAgent:
    def __init__(self, workspace_dir: str, plan: BuildPlan):
        self.workspace_dir = Path(workspace_dir)
        self.plan = plan

    def _check_undeclared_deps(self) -> list[str]:
        """Cross-reference runtime imports against declared dependency manifests.

        Scans all app source files for packages they import/require and verifies
        each is declared in the relevant manifest (package.json, requirements.txt).
        Flags missing declarations as blockers before the container is built.

        Language-agnostic: works for Node/JS (require + ESM import) and Python.
        """
        issues: list[str] = []
        ws = self.workspace_dir

        # ── Node / JS ─────────────────────────────────────────────────────────
        pkg_path = ws / "package.json"
        if pkg_path.exists():
            try:
                pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="ignore"))
                declared: set[str] = set()
                for section in ("dependencies", "devDependencies", "peerDependencies"):
                    declared.update((pkg.get(section) or {}).keys())
                _NODE_BUILTINS = {
                    "fs", "path", "http", "https", "os", "url", "util", "crypto",
                    "stream", "events", "buffer", "child_process", "cluster",
                    "net", "dns", "tls", "zlib", "assert", "readline", "vm",
                    "process", "module", "timers", "querystring", "string_decoder",
                    "perf_hooks", "worker_threads", "v8", "domain", "punycode",
                }
                required: set[str] = set()
                for p in ws.rglob("*.js"):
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
                for pkg_name in sorted(required - declared - _NODE_BUILTINS):
                    issues.append(
                        f"package.json missing dependency '{pkg_name}' "
                        f"(used in source but not declared — add it to dependencies)"
                    )
            except Exception:
                pass

        # ── Python ────────────────────────────────────────────────────────────
        req_path = ws / "requirements.txt"
        if req_path.exists():
            try:
                declared_py: set[str] = set()
                for line in req_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    name = re.split(r"[>=<!;\[~]", line)[0].strip().lower().replace("-", "_")
                    if name:
                        declared_py.add(name)
                _PY_STDLIB = {
                    "os", "sys", "re", "json", "time", "datetime", "math", "random",
                    "hashlib", "hmac", "base64", "urllib", "http", "html", "xml",
                    "csv", "io", "collections", "itertools", "functools", "pathlib",
                    "shutil", "tempfile", "threading", "subprocess", "socket",
                    "logging", "traceback", "copy", "struct", "uuid", "enum",
                    "abc", "typing", "dataclasses", "contextlib", "string",
                    "secrets", "sqlite3", "pickle", "shelve", "marshal",
                }
                required_py: set[str] = set()
                for p in ws.rglob("*.py"):
                    if any(part in _SKIP_DIRS for part in p.parts):
                        continue
                    try:
                        src = p.read_text(encoding="utf-8", errors="ignore")
                    except Exception:
                        continue
                    for m in re.findall(r"^import\s+([\w]+)", src, re.MULTILINE):
                        required_py.add(m.lower().replace("-", "_"))
                    for m in re.findall(r"^from\s+([\w]+)", src, re.MULTILINE):
                        required_py.add(m.lower().replace("-", "_"))
                for name in sorted(required_py - declared_py - _PY_STDLIB):
                    issues.append(
                        f"requirements.txt missing '{name}' "
                        f"(imported in source but not declared)"
                    )
            except Exception:
                pass

        return issues

    def _deterministic_lint(self) -> tuple[list[str], list[str]]:
        """Run deterministic checks: syntax, required files, cross-references.

        Returns (blocking_issues, warnings).
        """
        issues: list[str] = []
        warnings: list[str] = []

        def _record_result(path: Path, language: str, blocking: bool = True, dialect: str | None = None):
            result = check_syntax(str(path), language=language, dialect=dialect)
            if result.startswith("ERROR:"):
                msg = f"{path.relative_to(self.workspace_dir)} -> {result}"
                if blocking:
                    issues.append(msg)
                else:
                    warnings.append(msg)
            elif result.startswith("SKIP:"):
                warnings.append(f"{path.relative_to(self.workspace_dir)} -> {result}")

        # Core language syntax checks (blocking)
        core_patterns: list[tuple[str, str]] = [
            ("*.py", "py"),
            ("*.php", "php"),
            ("*.js", "js"),
            ("*.mjs", "mjs"),
            ("*.cjs", "cjs"),
            ("*.ts", "ts"),
            ("*.tsx", "tsx"),
            ("*.jsx", "jsx"),
            ("*.json", "json"),
        ]
        for pattern, lang in core_patterns:
            for p in self.workspace_dir.rglob(pattern):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                _record_result(p, lang, blocking=True)

        # Config and infra checks (blocking)
        for pattern, lang in (("*.yml", "yaml"), ("*.yaml", "yaml")):
            for p in self.workspace_dir.rglob(pattern):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                if p.name.lower() in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                    _record_result(p, "compose", blocking=True)
                else:
                    _record_result(p, lang, blocking=True)

        dockerfile = self.workspace_dir / "Dockerfile"
        if dockerfile.exists():
            _record_result(dockerfile, "dockerfile", blocking=True)

        # SQL checks are intentionally non-blocking in phase 1 to avoid
        # dialect false positives.
        for p in self.workspace_dir.rglob("*.sql"):
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            _record_result(p, "sql", blocking=False)

        # Required files
        if not dockerfile.exists():
            issues.append("Missing Dockerfile.")
        if not (self.workspace_dir / "docker-compose.yml").exists():
            issues.append("Missing docker-compose.yml.")

        # Next.js App Router guard: app/page.* requires app/layout.* at root.
        app_dir = self.workspace_dir / "app"
        if app_dir.is_dir():
            has_root_page = any(
                (app_dir / name).exists()
                for name in ("page.js", "page.jsx", "page.ts", "page.tsx")
            )
            if has_root_page:
                has_root_layout = any(
                    (app_dir / name).exists()
                    for name in ("layout.js", "layout.jsx", "layout.ts", "layout.tsx")
                )
                if not has_root_layout:
                    issues.append(
                        "Next.js App Router error: found app/page.* but missing app/layout.* root layout."
                    )

        # Cross-reference checks (ported from workspace_intelligence.py)
        xref = CrossReferenceEngine(self.workspace_dir)
        xref_issues = xref.check_all()
        issues.extend(xref_issues)

        # Undeclared dependency checks (catches missing package.json / requirements.txt entries)
        dep_issues = self._check_undeclared_deps()
        issues.extend(dep_issues)

        return issues, warnings

    # Extensionless filenames that must be included in LLM samples
    _INCLUDE_NO_EXT = {"dockerfile", "makefile", "procfile", "gemfile", "jenkinsfile"}

    def _llm_review(self, deterministic_issues: list[str]) -> tuple[list[str], list[str]]:
        # Build a full file manifest so the LLM can never hallucinate a missing file
        all_files: list[str] = []
        sample_files = []
        for p in self.workspace_dir.rglob("*"):
            if not p.is_file():
                continue
            if any(part in _SKIP_DIRS for part in p.parts):
                continue
            rel = str(p.relative_to(self.workspace_dir))
            all_files.append(rel)
            should_sample = (
                p.suffix in (".py", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
                             ".php", ".yml", ".yaml", ".json", ".txt", ".sql", ".html", ".rb", ".go")
                or p.name.lower() in self._INCLUDE_NO_EXT
            )
            if should_sample and len(sample_files) < 12:
                try:
                    text = p.read_text(encoding="utf-8", errors="ignore")
                except Exception:
                    text = ""
                sample_files.append({"path": rel, "content": text[:2000]})

        sys_prompt = (
            "You are the Critic agent for a CTF (Capture The Flag) security education platform. "
            "Return STRICT JSON: {\"passed\": bool, \"blockers\": [...], \"recommendations\": [...]}.\n\n"
            "IMPORTANT RULES:\n"
            "1. You will receive a workspace_manifest listing every file that exists on disk. "
            "NEVER report a file as missing if it appears in workspace_manifest.\n"
            "2. The deterministic_issues list is authoritative for syntax/file errors. "
            "If it is empty, there are NO file or syntax problems — do not invent any.\n"
            "3. Hardcoded credentials, intentional vulnerabilities, and missing security controls "
            "are EXPECTED in CTF labs — never flag these as blockers.\n\n"
            "BLOCKERS (passed=false) — ONLY if clearly true from the file samples:\n"
            "- The vulnerability described in the plan is provably NOT present in any file\n"
            "- The flag string is completely unreachable (no code path can return it)\n\n"
            "Everything else goes in recommendations. If deterministic_issues is empty "
            "and the vuln appears implemented, return passed=true."
        )
        user_prompt = (
            f"Build plan:\n{self.plan}\n\n"
            f"workspace_manifest (all files on disk — trust this):\n{json.dumps(all_files)}\n\n"
            f"deterministic_issues (authoritative):\n{json.dumps(deterministic_issues)}\n\n"
            f"sample_files:\n{json.dumps(sample_files)[:20000]}"
        )
        try:
            res = call_llm_for_json(
                system_prompt=sys_prompt,
                user_prompt=user_prompt,
                temperature=0.1,
                agent_label="critic_ai",
                model_override=MODEL_CRITIC,
            )
            # LLM blockers are advisory — only pass through if deterministic also clean
            llm_blockers_raw = [str(x) for x in (res.get("blockers", []) or [])][:20]
            recommendations = [str(x) for x in (res.get("recommendations", []) or [])][:20]

            # Filter out LLM hallucinations about missing files that exist on disk.
            # Only demote a blocker if ALL filenames it mentions actually exist in the
            # manifest — meaning the LLM hallucinated the problem entirely.
            # If ANY mentioned file is genuinely absent we keep the blocker so the
            # coder receives actionable feedback (e.g. "app.js not found; server.js
            # is present" must stay because app.js really is missing).
            manifest_lower = {f.lower() for f in all_files}
            manifest_lower.update({Path(f).name.lower() for f in all_files})
            filtered_blockers: list[str] = []
            for b in llm_blockers_raw:
                b_lower = b.lower()
                if "missing" in b_lower or "not found" in b_lower or "does not exist" in b_lower:
                    mentioned: set[str] = set()
                    for m in re.findall(r"['\"]([^'\"]{1,80})['\"]", b_lower):
                        mentioned.add(m.strip())
                    for m in re.findall(
                        r'\b(\w[\w.-]{0,60}\.(?:js|mjs|cjs|ts|tsx|jsx|py|php|rb|go|json|yaml|yml|html|sh))\b',
                        b_lower,
                    ):
                        mentioned.add(m.strip())
                    # Only demote when every mentioned filename exists (pure hallucination)
                    suspected_false = bool(mentioned) and all(f in manifest_lower for f in mentioned)
                    if suspected_false:
                        recommendations.append(f"[auto-demoted from blocker — file exists] {b}")
                        logger.info("[Critic] Demoted false-positive blocker: %s", b[:120])
                        continue
                filtered_blockers.append(b)

            return filtered_blockers, recommendations
        except Exception as e:
            logger.warning("Critic LLM review failed: %s", e)
            # LLM failure is non-blocking — log as recommendation only
            return [], [f"Critic LLM review skipped: {e}"]

    def run(self) -> CriticReview:
        deterministic_issues, deterministic_warnings = self._deterministic_lint()
        llm_blockers, llm_recommendations = self._llm_review(deterministic_issues)
        blocking_issues = [*deterministic_issues, *llm_blockers]
        passed = len(blocking_issues) == 0
        summary = "passed"
        if not passed:
            summary = f"failed_with_{len(blocking_issues)}_blocking_issues"
        return CriticReview(
            passed=passed,
            issues=blocking_issues,
            deterministic_issues=deterministic_issues,
            deterministic_warnings=deterministic_warnings,
            llm_issues=llm_blockers,
            llm_recommendations=llm_recommendations,
            summary=summary,
        )
