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
from concurrent.futures import ThreadPoolExecutor, as_completed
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

        # python_script labs use a raw TCP server — HEALTHCHECK with Python socket
        # one-liners causes quote-escaping issues. Require it to be absent.
        is_tcp_scaffold = 'CMD ["python", "-u", "server.py"]' in content or "server.py" in content
        if is_tcp_scaffold and "HEALTHCHECK" in content.upper():
            issues.append(
                "Dockerfile must NOT contain a HEALTHCHECK for python_script (TCP) labs — "
                "remove the entire HEALTHCHECK line. The DevOps agent uses a TCP socket check instead."
            )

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

            # Check CMD / ENTRYPOINT targets (skip for scaffolded and HEALTHCHECK lines)
            if (not scaffolded
                    and upper.startswith(("CMD ", "ENTRYPOINT "))
                    and not upper.startswith("HEALTHCHECK")):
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
                    "socketserver", "selectors", "asyncio", "concurrent",
                    "logging", "traceback", "copy", "struct", "uuid", "enum",
                    "abc", "typing", "dataclasses", "contextlib", "string",
                    "secrets", "sqlite3", "pickle", "shelve", "marshal",
                }
                # Map lowercase import names to their pip package equivalents.
                # The scanner lowercases everything, so "Crypto" becomes "crypto" —
                # we need to know that "crypto" is satisfied by "pycryptodome".
                _IMPORT_TO_PKG = {
                    "crypto": "pycryptodome",
                    "cv2": "opencv_python",
                    "pil": "pillow",
                    "bs4": "beautifulsoup4",
                    "sklearn": "scikit_learn",
                    "yaml": "pyyaml",
                    "dotenv": "python_dotenv",
                    "jwt": "pyjwt",
                    "magic": "python_magic",
                    "nacl": "pynacl",
                    "gmpy2": "gmpy2",
                }
                # Collect all local module names (*.py stems) so we don't flag
                # them as missing pip packages — e.g. "from database import x"
                # when database.py exists in the workspace.
                local_py_modules: set[str] = set()
                for p in ws.rglob("*.py"):
                    if not any(part in _SKIP_DIRS for part in p.parts):
                        local_py_modules.add(p.stem.lower().replace("-", "_"))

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
                    # Skip imports satisfied by a local .py file in the workspace
                    if name in local_py_modules:
                        continue
                    # Resolve import alias to pip package name before checking
                    resolved = _IMPORT_TO_PKG.get(name, name)
                    if resolved in declared_py:
                        continue  # satisfied under the canonical pip name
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

        # Collect all (path, language, blocking) tasks first, then run in parallel.
        lint_tasks: list[tuple[Path, str, bool]] = []

        core_patterns: list[tuple[str, str]] = [
            ("*.py", "py"), ("*.php", "php"), ("*.js", "js"),
            ("*.mjs", "mjs"), ("*.cjs", "cjs"), ("*.ts", "ts"),
            ("*.tsx", "tsx"), ("*.jsx", "jsx"), ("*.json", "json"),
        ]
        for pattern, lang in core_patterns:
            for p in self.workspace_dir.rglob(pattern):
                if not any(part in _SKIP_DIRS for part in p.parts):
                    lint_tasks.append((p, lang, True))

        for pattern, lang in (("*.yml", "yaml"), ("*.yaml", "yaml")):
            for p in self.workspace_dir.rglob(pattern):
                if any(part in _SKIP_DIRS for part in p.parts):
                    continue
                if p.name.lower() in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                    lint_tasks.append((p, "compose", True))
                else:
                    lint_tasks.append((p, lang, True))

        dockerfile = self.workspace_dir / "Dockerfile"
        if dockerfile.exists():
            lint_tasks.append((dockerfile, "dockerfile", True))

        for p in self.workspace_dir.rglob("*.sql"):
            if not any(part in _SKIP_DIRS for part in p.parts):
                lint_tasks.append((p, "sql", False))

        def _run_check(task: tuple[Path, str, bool]) -> tuple[str | None, str | None]:
            path, language, blocking = task
            result = check_syntax(str(path), language=language)
            rel = str(path.relative_to(self.workspace_dir))
            if result.startswith("ERROR:"):
                msg = f"{rel} -> {result}"
                return (msg if blocking else None, None if blocking else msg)
            if result.startswith("SKIP:"):
                return (None, f"{rel} -> {result}")
            return (None, None)

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(_run_check, task): task for task in lint_tasks}
            for future in as_completed(futures):
                try:
                    issue, warning = future.result()
                    if issue:
                        issues.append(issue)
                    if warning:
                        warnings.append(warning)
                except Exception as exc:
                    logger.warning("[Critic] lint check raised: %s", exc)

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

        # Blueprint check — Validator fast-path requires meta/blueprint.md
        blueprint = self.workspace_dir / "meta" / "blueprint.md"
        if not blueprint.exists():
            issues.append(
                "Missing meta/blueprint.md — Coder must write this file before finishing. "
                "Use write_file with path='meta/blueprint.md' and include the exploit blueprint "
                "(Tier 1 quick commands, Tier 2 attack chain, or Tier 3 exploit script as appropriate)."
            )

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
            "You are the Critic agent for a CTF (Capture The Flag) security education platform.\n\n"
            "Return STRICT JSON with this exact shape:\n"
            "{\n"
            "  \"passed\": bool,\n"
            "  \"blockers\": [\n"
            "    {\"text\": \"...\", \"type\": \"vuln_missing\" | \"flag_unreachable\" | \"other\"}\n"
            "  ],\n"
            "  \"recommendations\": [\"...\"]\n"
            "}\n\n"
            "Blocker types:\n"
            "- \"vuln_missing\": the vulnerability described in the plan is provably absent "
            "(e.g. parameterized queries used everywhere, no injection sink exists at all)\n"
            "- \"flag_unreachable\": the flag cannot be obtained through any exploit path "
            "(only valid for non-blind labs where the flag should appear in a direct response)\n"
            "- \"other\": any other genuine structural blocker\n\n"
            "IMPORTANT RULES:\n"
            "1. workspace_manifest lists every file on disk — NEVER report a file as missing "
            "if it appears there.\n"
            "2. deterministic_issues is authoritative for syntax/file errors. If it is empty, "
            "there are NO such problems — do not invent any.\n"
            "3. Hardcoded credentials, intentional vulnerabilities, missing security controls "
            "are EXPECTED in CTF labs — never flag them as blockers.\n"
            "4. For BLIND EXTRACTION labs (blind SQLi, time-based injection, blind SSRF/XXE, "
            "exfiltration, side-channel, oracle-based): the flag is stored in a DB or env var "
            "and is INTENTIONALLY never in an HTTP response. The attacker extracts it via "
            "boolean/timing differences. Do NOT use type \"flag_unreachable\" for these — "
            "use \"flag_unreachable\" only when the flag is missing from a direct-response lab "
            "that should return it. If a solve/exploit script is present, the lab is exploitable.\n"
            "5. If deterministic_issues is empty and the vuln appears implemented, return passed=true."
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
            recommendations = [str(x) for x in (res.get("recommendations", []) or [])][:20]

            # Parse blockers — accept both old flat list and new typed list formats
            raw_blockers = res.get("blockers", []) or []
            typed_blockers: list[tuple[str, str]] = []  # (text, type)
            for b in raw_blockers[:20]:
                if isinstance(b, dict):
                    text = str(b.get("text", b.get("description", b.get("issue", ""))))
                    btype = str(b.get("type", "other"))
                    if btype not in ("vuln_missing", "flag_unreachable", "other"):
                        btype = "other"
                else:
                    text = str(b)
                    btype = "other"
                typed_blockers.append((text, btype))

            # Filter out LLM hallucinations about missing files that exist on disk.
            manifest_lower = {f.lower() for f in all_files}
            manifest_lower.update({Path(f).name.lower() for f in all_files})
            filtered_blockers: list[tuple[str, str]] = []
            for text, btype in typed_blockers:
                text_lower = text.lower()
                if "missing" in text_lower or "not found" in text_lower or "does not exist" in text_lower:
                    mentioned: set[str] = set()
                    for m in re.findall(r"['\"]([^'\"]{1,80})['\"]", text_lower):
                        mentioned.add(m.strip())
                    for m in re.findall(
                        r'\b(\w[\w.-]{0,60}\.(?:js|mjs|cjs|ts|tsx|jsx|py|php|rb|go|json|yaml|yml|html|sh))\b',
                        text_lower,
                    ):
                        mentioned.add(m.strip())
                    suspected_false = bool(mentioned) and all(f in manifest_lower for f in mentioned)
                    if suspected_false:
                        recommendations.append(f"[auto-demoted from blocker — file exists] {text}")
                        logger.info("[Critic] Demoted false-positive blocker: %s", text[:120])
                        continue
                filtered_blockers.append((text, btype))

            blocker_texts = [t for t, _ in filtered_blockers]
            blocker_types = [bt for _, bt in filtered_blockers]
            return blocker_texts, blocker_types, recommendations
        except Exception as e:
            logger.warning("Critic LLM review failed: %s", e)
            return [], [], [f"Critic LLM review skipped: {e}"]

    def run(self) -> CriticReview:
        deterministic_issues, deterministic_warnings = self._deterministic_lint()
        llm_blockers, llm_blocker_types, llm_recommendations = self._llm_review(deterministic_issues)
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
            llm_blocker_types=llm_blocker_types,
            llm_recommendations=llm_recommendations,
            summary=summary,
        )
