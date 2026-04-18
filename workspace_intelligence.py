"""
workspace_intelligence.py — Workspace Intelligence Layer

Provides the AI agent with rich, structured awareness of its workspace
so it never has to guess what files exist, what's inside them, or why
a build failed. Six components:

  1. PlanTracker          — Parses & tracks the AI's generation plan (revisable)
  2. WorkspaceManifest    — Live file inventory with content previews
  3. CrossReferenceEngine — Finds referenced-but-missing files in configs
  4. BuildOrderChecker    — Warns if container configs written before app code
  5. RepeatFailureDetector— Detects loop patterns & suggests course correction
  6. enrich_error()       — Augments tool errors with workspace context

Design principle: Don't restrict the AI. Inform the AI.
"""

import json
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

# Directories and files to skip in workspace scans
_SKIP_DIRS = {"node_modules", ".git", "__pycache__", ".npm", "meta", ".cache"}

# Config filenames that trigger cross-reference checks
_CONFIG_FILES = {
    "dockerfile", "docker-compose.yml", "docker-compose.yaml",
    "compose.yml", "compose.yaml",
}

# Source code extensions (application files, not config)
_SOURCE_EXTENSIONS = {
    ".js", ".ts", ".py", ".php", ".rb", ".go", ".java",
    ".jsx", ".tsx", ".vue", ".svelte",
}

# All text-based extensions for preview
_TEXT_EXTENSIONS = (
    _SOURCE_EXTENSIONS | {".json", ".yml", ".yaml", ".toml", ".ini",
    ".txt", ".md", ".html", ".css", ".sql", ".sh", ".env", ".xml"}
)


# Known scaffolding command patterns found in Dockerfiles.
# When detected, BuildOrderChecker suppresses the "write source first" warning
# and CrossReferenceEngine skips CMD/ENTRYPOINT target checks.
_SCAFFOLD_PATTERNS = [
    r"create-next-app",
    r"create-react-app",
    r"create-vue",
    r"create-nuxt",
    r"create-svelte",
    r"create-astro",
    r"create-expo-app",
    r"angular[/\\]cli\s+new",
    r"django-admin\s+startproject",
    r"flask\s+init",
    r"rails\s+new",
    r"start\.spring\.io",
    r"spring\s+init",
    r"npx\s+(-y\s+)?create-\w+",  # Broad catch-all for npm create patterns
]


def _should_skip(filepath: Path) -> bool:
    """Check if a file should be excluded from workspace scans."""
    return any(part in _SKIP_DIRS for part in filepath.parts)


def _is_scaffolded_dockerfile(content: str) -> bool:
    """Check if a Dockerfile uses framework CLI scaffolding.

    When True, the Dockerfile creates application boilerplate via
    RUN commands (e.g., npx create-next-app), so CMD/ENTRYPOINT targets
    won't exist in the workspace — they'll be generated inside the container.
    """
    for pattern in _SCAFFOLD_PATTERNS:
        if re.search(pattern, content, re.IGNORECASE):
            return True
    return False


# ═══════════════════════════════════════════════════════════════════════════════
# Component 1: Plan Tracker (Revisable)
# ═══════════════════════════════════════════════════════════════════════════════

class PlanTracker:
    """
    Tracks the AI's generation plan against actual workspace state.

    The plan is fully revisable — if the AI outputs a new plan at any point,
    the tracker replaces the old plan with the new one. This allows the AI
    to course-correct mid-build without being locked to a bad initial plan.
    """

    def __init__(self, workspace: Path):
        self.workspace = workspace
        self.planned_files: list[str] = []
        self.app_concept: str = ""
        self.flag_strategy: str = ""
        self.revision_count: int = 0

    def try_extract_plan(self, llm_response: str) -> bool:
        """
        Parse a generation plan from the AI's response text.
        Supports multiple formats:
          - <generation_plan>...</generation_plan> blocks
          - Markdown file lists (- filename.ext)
          - "Files to create:" sections
        If a new plan is found, REPLACES the old plan (allows revisions).
        Returns True if a plan was extracted or updated.
        """
        new_files = []

        # Strategy 1: Explicit <generation_plan> block
        plan_match = re.search(
            r'<generation_plan>(.*?)</generation_plan>',
            llm_response, re.DOTALL | re.IGNORECASE,
        )
        if plan_match:
            new_files = self._extract_filenames(plan_match.group(1))

        # Strategy 2: "Files:" or "Files to create:" section
        if not new_files:
            files_match = re.search(
                r'(?:files?\s*(?:to\s*create)?|file\s*list)\s*:\s*\n'
                r'((?:\s*[-•*]\s*.+\n?)+)',
                llm_response, re.IGNORECASE,
            )
            if files_match:
                new_files = self._extract_filenames(files_match.group(1))

        # Strategy 3: Numbered file list (1. server.js 2. package.json)
        if not new_files:
            numbered_match = re.search(
                r'(?:create|write|build)\s*:?\s*\n'
                r'((?:\s*\d+[.)]\s*.+\n?)+)',
                llm_response, re.IGNORECASE,
            )
            if numbered_match:
                new_files = self._extract_filenames(numbered_match.group(1))

        if not new_files:
            return False

        # Deduplicate while preserving order
        seen = set()
        deduped = []
        for f in new_files:
            if f not in seen:
                seen.add(f)
                deduped.append(f)
        new_files = deduped

        # Update the plan
        if self.planned_files and new_files != self.planned_files:
            self.revision_count += 1
            logger.info(
                f"[PlanTracker] Plan revised (rev {self.revision_count}): "
                f"{self.planned_files} → {new_files}"
            )
        elif not self.planned_files:
            logger.info(f"[PlanTracker] Initial plan: {new_files}")

        self.planned_files = new_files

        # Try to extract app concept
        concept_m = re.search(
            r'(?:app\s*concept|application|app)\s*:\s*(.+)',
            llm_response, re.IGNORECASE,
        )
        if concept_m:
            self.app_concept = concept_m.group(1).strip()[:200]

        # Try to extract flag strategy
        flag_m = re.search(
            r'(?:flag\s*strategy|flag\s*location)\s*:\s*(.+)',
            llm_response, re.IGNORECASE,
        )
        if flag_m:
            self.flag_strategy = flag_m.group(1).strip()[:200]

        return True

    def get_progress(self) -> str:
        """
        Build a progress summary comparing planned files against workspace.
        Returns empty string if no plan has been extracted yet.
        """
        if not self.planned_files:
            return ""

        created = []
        missing = []
        for f in self.planned_files:
            # Handle nested paths (e.g., "plain-crypto-js/package.json")
            if (self.workspace / f).exists():
                created.append(f"  ✅ {f}")
            else:
                missing.append(f"  ⬜ {f}")

        # Check for extra files not in the plan
        planned_set = {f.lower() for f in self.planned_files}
        extras = []
        for f in sorted(self.workspace.rglob("*")):
            if f.is_file() and not _should_skip(f):
                rel = str(f.relative_to(self.workspace)).replace("\\", "/")
                if rel.lower() not in planned_set:
                    extras.append(f"  ➕ {rel}")

        total = len(self.planned_files)
        done = len(created)

        lines = [f"[Plan Progress: {done}/{total} files]"]
        if missing:
            lines.append("Still needed:")
            lines.extend(missing)
        if extras and len(extras) <= 5:
            lines.append("Extra (not in plan):")
            lines.extend(extras)

        if self.revision_count > 0:
            lines.append(f"(Plan revised {self.revision_count} time(s))")

        return "\n".join(lines)

    def _extract_filenames(self, text: str) -> list[str]:
        """Extract filenames from list-formatted text."""
        files = []
        for line in text.splitlines():
            line = line.strip()
            if not line:
                continue
            # Match: "- server.js", "* package.json", "1. Dockerfile"
            # Also handles: "- server.js (Express server with vuln)"
            m = re.search(
                r'(?:[-•*]|\d+[.)])\s*[`"]?'
                r'([a-zA-Z0-9_][\w./\-]*\.\w+)'
                r'[`"]?',
                line,
            )
            if m:
                filename = m.group(1).strip()
                # Skip obvious non-files
                if filename not in ("e.g.", "etc.", "i.e."):
                    files.append(filename)
        return files


# ═══════════════════════════════════════════════════════════════════════════════
# Component 2: Workspace Manifest (with Content Previews)
# ═══════════════════════════════════════════════════════════════════════════════

class WorkspaceManifest:
    """
    Generates a live snapshot of the workspace showing every file and a
    compact preview of its contents. Injected into every LLM context so
    the AI never forgets what exists or what's inside each file.
    """

    def __init__(self, workspace: Path):
        self.workspace = workspace

    def snapshot(self) -> str:
        """Generate a full workspace snapshot with content previews."""
        files = []
        for f in sorted(self.workspace.rglob("*")):
            if f.is_file() and not _should_skip(f):
                rel = str(f.relative_to(self.workspace)).replace("\\", "/")
                try:
                    size = f.stat().st_size
                except OSError:
                    size = 0
                preview = self._preview(f)
                files.append((rel, size, preview))

        if not files:
            return "═══ WORKSPACE STATE: EMPTY — no files created yet ═══"

        lines = [f"═══ WORKSPACE STATE ({len(files)} files) ═══"]
        for name, size, preview in files:
            lines.append(f"  📄 {name} ({size} bytes)")
            if preview:
                lines.append(f"     → {preview}")
        lines.append("═══════════════════════════════════")
        return "\n".join(lines)

    def file_list_only(self) -> str:
        """Compact file list without previews (used in error enrichment)."""
        files = []
        for f in sorted(self.workspace.rglob("*")):
            if f.is_file() and not _should_skip(f):
                rel = str(f.relative_to(self.workspace)).replace("\\", "/")
                files.append(f"  • {rel}")
        return "\n".join(files) if files else "  (no files)"

    def _preview(self, filepath: Path, max_chars: int = 200) -> str:
        """Generate a compact content preview of a file."""
        # Skip binary / large files
        if filepath.suffix not in _TEXT_EXTENSIONS and filepath.name != "Dockerfile":
            return "(binary)"
        try:
            size = filepath.stat().st_size
        except OSError:
            return "(unreadable)"
        if size > 50_000:
            return f"(large file, {size} bytes)"
        if size == 0:
            return "(empty file)"

        try:
            text = filepath.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return "(unreadable)"

        # JSON: compact single-line representation
        if filepath.suffix == ".json":
            try:
                data = json.loads(text)
                return json.dumps(data, separators=(",", ":"))[:max_chars]
            except (json.JSONDecodeError, ValueError):
                pass

        # Other files: first few non-empty, non-comment lines joined by " | "
        meaningful = []
        for line in text.splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#"):
                meaningful.append(stripped)
            if len(meaningful) >= 6:
                break

        preview = " | ".join(meaningful)
        if len(preview) > max_chars:
            preview = preview[:max_chars] + "…"
        return preview


# ═══════════════════════════════════════════════════════════════════════════════
# Component 3: Cross-Reference Engine
# ═══════════════════════════════════════════════════════════════════════════════

class CrossReferenceEngine:
    """
    Dynamically parses whatever configuration files exist (Dockerfile,
    docker-compose.yml, package.json, requirements.txt, etc.) and finds
    files that are referenced but don't exist in the workspace.

    Language/framework agnostic — checks whatever is present.
    """

    def __init__(self, workspace: Path):
        self.workspace = workspace

    def check_file(self, filepath: str) -> list[str]:
        """
        Check a single config file for unresolved references.
        Called after write_file for recognized config files.
        Returns list of issue descriptions.
        """
        full_path = self.workspace / filepath
        if not full_path.exists():
            return []

        basename = full_path.name.lower()

        if basename == "dockerfile":
            return self._check_dockerfile(full_path)
        elif basename in ("docker-compose.yml", "docker-compose.yaml",
                          "compose.yml", "compose.yaml"):
            return self._check_compose(full_path)
        elif basename == "package.json":
            return self._check_package_json(full_path)
        elif basename == "requirements.txt":
            return self._check_requirements(full_path)

        return []

    def check_all(self) -> list[str]:
        """
        Full workspace cross-reference check.
        Called before docker_build and after build failures.
        """
        issues = []
        config_names = [
            "Dockerfile", "docker-compose.yml", "docker-compose.yaml",
            "compose.yml", "compose.yaml", "package.json", "requirements.txt",
        ]
        for name in config_names:
            path = self.workspace / name
            if path.exists():
                issues.extend(self.check_file(name))
        return issues

    # ── Dockerfile ──────────────────────────────────────────────────────────

    def _check_dockerfile(self, path: Path) -> list[str]:
        """Parse Dockerfile for COPY, ADD, CMD, ENTRYPOINT references.

        For scaffolded Dockerfiles (those using npx create-next-app, etc.),
        CMD/ENTRYPOINT checks are skipped because those targets are created
        inside the container by the scaffold command, not in the workspace.
        COPY checks are still performed since the AI must create overlay files.
        """
        issues = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        scaffolded = _is_scaffolded_dockerfile(content)

        for line in content.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            upper = stripped.upper()

            # ── COPY / ADD source files (always checked) ──────────────────
            if upper.startswith(("COPY ", "ADD ")):
                parts = stripped.split()
                if len(parts) < 2:
                    continue
                # Skip multi-stage copies entirely
                if any(p.lower().startswith("--from=") for p in parts):
                    continue
                # Filter out flags (--chown=...)
                sources = [
                    p for p in parts[1:-1]
                    if not p.startswith("--") and p not in (".", "./")
                ]
                for src in sources:
                    # Skip wildcard patterns
                    if "*" in src or "?" in src:
                        continue
                    if not (self.workspace / src).exists():
                        issues.append(
                            f"Dockerfile COPY/ADD '{src}' → file not found"
                        )

            # ── CMD / ENTRYPOINT targets (skip for scaffolded) ────────────
            if not scaffolded and upper.startswith(("CMD ", "ENTRYPOINT ")):
                targets = self._extract_cmd_targets(stripped)
                for t in targets:
                    if not (self.workspace / t).exists():
                        issues.append(
                            f"Dockerfile CMD/ENTRYPOINT '{t}' → file not found"
                        )

        return issues

    # Patterns that contain dots but are NOT file references
    _NON_FILE_RE = re.compile(
        r"^("
        r"\d+\.\d+\.\d+\.\d+"       # IPv4 addresses (0.0.0.0, 127.0.0.1)
        r"|[a-zA-Z0-9._-]+:\d+"     # host:port patterns (0.0.0.0:3000, localhost:8080)
        r"|https?://"                # URLs
        r"|[a-zA-Z0-9_-]+\d+\.\d+"  # versioned executables (python3.11, node18.0)
        r"|\d+\.\d+"                 # bare version numbers (3.11, 2.7)
        r")"
    )

    def _extract_cmd_targets(self, cmd_line: str) -> list[str]:
        """Extract file targets from CMD/ENTRYPOINT instructions."""
        targets = []
        try:
            # Split off the instruction keyword
            rest = cmd_line.split(None, 1)[1] if " " in cmd_line else ""
            rest = rest.strip()

            # JSON form: CMD ["node", "server.js"]
            if rest.startswith("["):
                parts = json.loads(rest)
            else:
                # Shell form: CMD node server.js
                parts = rest.split()

            for part in parts:
                part = part.strip()
                # A file target has a dot extension and isn't a flag or system path
                if ("." in part
                        and not part.startswith("-")
                        and not part.startswith("/")
                        and not part.endswith(".jar")
                        and part not in (".", "./")
                        and not self._NON_FILE_RE.match(part)):
                    targets.append(part)
        except Exception:
            pass
        return targets

    # ── docker-compose.yml ──────────────────────────────────────────────────

    def _check_compose(self, path: Path) -> list[str]:
        """Parse docker-compose.yml for build contexts and volume mounts."""
        issues = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        # Try PyYAML first, fall back to regex
        try:
            import yaml
            data = yaml.safe_load(content)
            if not isinstance(data, dict):
                return []
            services = data.get("services", {}) or {}
            for svc_name, svc in services.items():
                if not isinstance(svc, dict):
                    continue
                # Check build context
                build = svc.get("build", "")
                if isinstance(build, str) and build not in (".", "./", ""):
                    if not (self.workspace / build).is_dir():
                        issues.append(
                            f"compose service '{svc_name}' build context "
                            f"'{build}' → directory not found"
                        )
                elif isinstance(build, dict):
                    ctx = build.get("context", ".")
                    if ctx not in (".", "./") and not (self.workspace / ctx).is_dir():
                        issues.append(
                            f"compose service '{svc_name}' build context "
                            f"'{ctx}' → directory not found"
                        )
                    df = build.get("dockerfile", "")
                    if df and not (self.workspace / df).exists():
                        issues.append(
                            f"compose service '{svc_name}' dockerfile "
                            f"'{df}' → file not found"
                        )
                # Check volume mounts (host paths)
                volumes = svc.get("volumes", []) or []
                for vol in volumes:
                    if isinstance(vol, str) and ":" in vol:
                        host_path = vol.split(":")[0].strip()
                        if host_path.startswith("./") or host_path.startswith("../"):
                            if not (self.workspace / host_path).exists():
                                issues.append(
                                    f"compose service '{svc_name}' volume "
                                    f"'{host_path}' → path not found"
                                )
            return issues
        except ImportError:
            pass
        except Exception:
            pass

        # Regex fallback for compose parsing (no PyYAML)
        # Look for "build:" lines
        for m in re.finditer(r'build:\s*(\S+)', content):
            ctx = m.group(1).strip("'\"")
            if ctx not in (".", "./") and not (self.workspace / ctx).is_dir():
                issues.append(f"compose build context '{ctx}' → directory not found")

        return issues

    # ── package.json ────────────────────────────────────────────────────────

    def _check_package_json(self, path: Path) -> list[str]:
        """Parse package.json for main, scripts, and file: dependencies."""
        issues = []
        try:
            data = json.loads(path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            return []

        # Check "main" field
        main_file = data.get("main", "")
        if main_file and not (self.workspace / main_file).exists():
            issues.append(f"package.json 'main' → '{main_file}' not found")

        # Check scripts that reference local files
        scripts = data.get("scripts", {})
        if isinstance(scripts, dict):
            start_cmd = scripts.get("start", "")
            if isinstance(start_cmd, str):
                for token in start_cmd.split():
                    if ("." in token and not token.startswith("-")
                            and not token.startswith("/")):
                        if not (self.workspace / token).exists():
                            issues.append(
                                f"package.json scripts.start → '{token}' not found"
                            )

        # Check file: dependencies (local packages)
        for dep_section in ("dependencies", "devDependencies"):
            deps = data.get(dep_section, {})
            if not isinstance(deps, dict):
                continue
            for dep_name, ver in deps.items():
                if isinstance(ver, str) and ver.startswith("file:"):
                    dep_path = ver.replace("file:", "").lstrip("./")
                    dep_dir = self.workspace / dep_path
                    if not dep_dir.exists():
                        issues.append(
                            f"package.json {dep_section}.{dep_name} → "
                            f"'{dep_path}/' directory not found"
                        )
                    elif dep_dir.is_dir():
                        # Check that the local package has its own package.json + main
                        sub_pkg = dep_dir / "package.json"
                        if sub_pkg.exists():
                            try:
                                sub_data = json.loads(
                                    sub_pkg.read_text(encoding="utf-8", errors="ignore")
                                )
                                sub_main = sub_data.get("main", "index.js")
                                if not (dep_dir / sub_main).exists():
                                    issues.append(
                                        f"local dep '{dep_name}' main → "
                                        f"'{dep_path}/{sub_main}' not found"
                                    )
                                # Check postinstall script target
                                sub_scripts = sub_data.get("scripts", {})
                                postinstall = sub_scripts.get("postinstall", "")
                                if postinstall.startswith("node "):
                                    script_file = postinstall.split("node ", 1)[1].strip()
                                    if not (dep_dir / script_file).exists():
                                        issues.append(
                                            f"local dep '{dep_name}' postinstall → "
                                            f"'{dep_path}/{script_file}' not found"
                                        )
                            except Exception:
                                pass

        return issues

    # ── requirements.txt ────────────────────────────────────────────────────

    def _check_requirements(self, path: Path) -> list[str]:
        """Check requirements.txt for local editable installs."""
        issues = []
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            return []

        for line in content.splitlines():
            stripped = line.strip()
            if stripped.startswith("-e "):
                local_path = stripped.replace("-e ", "").strip()
                if local_path.startswith("./") or local_path.startswith("../"):
                    if not (self.workspace / local_path).exists():
                        issues.append(
                            f"requirements.txt editable install → "
                            f"'{local_path}' not found"
                        )
        return issues


# ═══════════════════════════════════════════════════════════════════════════════
# Component 4: Build Order Checker
# ═══════════════════════════════════════════════════════════════════════════════

class BuildOrderChecker:
    """
    Checks whether container configuration files (Dockerfile, docker-compose)
    are being written before any application source code exists.

    Returns a warning (not a block) — the file still gets written.
    """

    def __init__(self, workspace: Path):
        self.workspace = workspace

    def check(self, filepath: str) -> str | None:
        """
        Check if a container config is being written before app code.
        Returns a warning string if so, None if order is fine.

        Suppresses the warning for scaffolded Dockerfiles (e.g., those
        containing `npx create-next-app`) because the scaffold command
        creates the application code inside the container.
        """
        basename = Path(filepath).name.lower()
        if basename not in _CONFIG_FILES:
            return None

        # If this IS a Dockerfile, check if it uses scaffolding
        if basename == "dockerfile":
            dockerfile_path = self.workspace / filepath
            if dockerfile_path.exists():
                try:
                    content = dockerfile_path.read_text(
                        encoding="utf-8", errors="ignore"
                    )
                    if _is_scaffolded_dockerfile(content):
                        return None  # Scaffolded — no warning needed
                except Exception:
                    pass

        # Check if ANY application source files exist
        has_source = any(
            f.suffix in _SOURCE_EXTENSIONS
            for f in self.workspace.rglob("*")
            if f.is_file() and not _should_skip(f)
        )

        if not has_source:
            return (
                f"⚠️ BUILD ORDER: You're writing '{basename}' but no application "
                f"source files exist yet (no .js, .py, .php, etc.).\n"
                f"RECOMMENDED: Write your application code first (server.js, app.py, "
                f"etc.), then create Dockerfile/docker-compose.yml last. "
                f"The container config should reference files that already exist."
            )
        return None


# ═══════════════════════════════════════════════════════════════════════════════
# Component 5: Repeated Failure Detector + Graceful Infeasibility
# ═══════════════════════════════════════════════════════════════════════════════

class RepeatFailureDetector:
    """
    Detects when the AI is stuck in a loop by tracking failure patterns rather
    than trying to identify specific error types. Works for ANY error.

    Also provides a graceful exit for genuinely impossible tasks (e.g., trying
    to install an npm package that was removed from the registry).
    """

    def __init__(self):
        self.failure_history: list[dict] = []
        self.file_write_counts: dict[str, int] = {}
        self._total_errors: int = 0
        # Cross-tool tracking: build failures regardless of intervening successes
        self._build_failure_count: int = 0
        self._recent_tools: list[dict] = []  # last N tool calls (success + failure)

    def record_tool_result(
        self, tool_name: str, args: dict, output: str, is_error: bool,
    ):
        """Record every tool execution for pattern analysis."""
        # Track ALL recent tool calls (not just errors) for cross-tool patterns
        self._recent_tools.append({
            "tool": tool_name,
            "is_error": is_error,
            "snippet": output[:150],
        })
        if len(self._recent_tools) > 20:
            self._recent_tools = self._recent_tools[-15:]

        if is_error:
            self._total_errors += 1
            self.failure_history.append({
                "tool": tool_name,
                "args_key": self._args_fingerprint(tool_name, args),
                "error_snippet": output[:200],
                "iteration": self._total_errors,
            })
            # Keep history bounded
            if len(self.failure_history) > 30:
                self.failure_history = self.failure_history[-20:]

            # Track build failures specifically (cross-tool pattern)
            if tool_name in ("docker_build", "docker_up"):
                self._build_failure_count += 1
        else:
            # Only a SUCCESSFUL build resets the build failure counter
            if tool_name in ("docker_build", "docker_up"):
                self._build_failure_count = 0

        # Track file writes (success or error)
        if tool_name in ("write_file", "patch_file", "append_file"):
            path = args.get("path", "")
            if path:
                self.file_write_counts[path] = (
                    self.file_write_counts.get(path, 0) + 1
                )

    def get_guidance(self) -> str | None:
        """
        Analyze failure patterns and return guidance if a loop is detected.
        Returns None if no concerning patterns found.
        """
        guidance_parts = []

        # ── Tool categories reminder (used in multiple patterns) ──────────
        tool_categories = (
            "You have these tool categories available — pick whichever fits:\n"
            "  • Research: web_search (look up correct versions, Docker tags, error messages)\n"
            "  • Inspect:  docker_exec, docker_logs, read_file (see what's actually happening)\n"
            "  • Diagnose: check_syntax, search_code, list_files (find issues in your workspace)\n"
            "  • Fix:      write_file, patch_file (targeted repairs — not blind rewrites)\n"
            "  • Verify:   run_bash, http_request (test your fixes)\n"
            "Analyze the error and choose the most appropriate tool."
        )

        # ── Pattern 1: Same tool failing 3+ times consecutively ───────────
        if len(self.failure_history) >= 3:
            recent = self.failure_history[-3:]
            same_tool = all(f["tool"] == recent[0]["tool"] for f in recent)
            if same_tool:
                tool = recent[0]["tool"]
                guidance_parts.append(
                    f"⚠️ PATTERN: '{tool}' has failed {len(recent)} consecutive "
                    f"times. Your current approach is not working.\n"
                    f"Last error: '{recent[-1]['error_snippet'][:150]}'\n\n"
                    f"{tool_categories}"
                )

        # ── Pattern 2: Same file rewritten 4+ times ──────────────────────
        for path, count in self.file_write_counts.items():
            if count >= 4:
                guidance_parts.append(
                    f"📝 '{path}' has been rewritten {count} times. "
                    f"If the build keeps failing after rewriting this file, "
                    f"the problem may be in a DIFFERENT file, or your approach "
                    f"may need to change fundamentally."
                )

        # ── Pattern 3: Many total errors — offer infeasible escape ────────
        if self._total_errors >= 8:
            rewrite_loops = sum(
                1 for c in self.file_write_counts.values() if c >= 4
            )
            if rewrite_loops >= 1:
                guidance_parts.append(
                    "🚨 PERSISTENT FAILURE: You have encountered many errors "
                    "and rewritten files multiple times. If you believe this "
                    "lab CANNOT be generated because an external dependency is "
                    "unavailable (package removed from registry, Docker image "
                    "doesn't exist, service offline, etc.), you may call:\n"
                    '  <tool>DONE</tool>\n'
                    '  <args>{"summary": "INFEASIBLE: [explain why this lab '
                    'cannot be generated]"}</args>\n\n'
                    "Only do this if genuinely impossible."
                )

        # ── Pattern 4: Cross-tool build-write loop ────────────────────────
        # docker_build fails → write_file → docker_build fails → write_file ...
        # The write_file succeeds, hiding the loop from Pattern 1.
        if self._build_failure_count >= 2:
            # Check if we're in a build-write-build-write pattern
            recent_6 = self._recent_tools[-8:] if len(self._recent_tools) >= 6 else self._recent_tools
            build_fails = [
                t for t in recent_6
                if t["tool"] in ("docker_build", "docker_up") and t["is_error"]
            ]
            writes_between = [
                t for t in recent_6
                if t["tool"] in ("write_file", "patch_file") and not t["is_error"]
            ]
            if len(build_fails) >= 2 and len(writes_between) >= 1:
                last_err = build_fails[-1]["snippet"][:150] if build_fails else ""
                guidance_parts.append(
                    f"⚠️ BUILD-WRITE LOOP DETECTED: docker_build/docker_up has failed "
                    f"{self._build_failure_count} times. You are rewriting files between "
                    f"attempts, but the error keeps recurring.\n"
                    f"Last build error: '{last_err}'\n\n"
                    f"STOP rewriting files and DIAGNOSE the root cause first.\n"
                    f"{tool_categories}"
                )

        return "\n\n".join(guidance_parts) if guidance_parts else None

    def _args_fingerprint(self, tool_name: str, args: dict) -> str:
        """Create a short fingerprint of the args for comparison."""
        if tool_name in ("write_file", "patch_file"):
            return args.get("path", "")
        elif tool_name in ("docker_build", "docker_up"):
            return args.get("compose_file", args.get("context_path", "."))
        elif tool_name == "http_request":
            return args.get("url", "")
        return str(sorted(args.keys()))


# ═══════════════════════════════════════════════════════════════════════════════
# Component 6: Error Enrichment + Smart Truncation
# ═══════════════════════════════════════════════════════════════════════════════

def smart_truncate(output: str, max_chars: int = 3000) -> str:
    """
    Truncate long error output while preserving the most useful parts.
    Keeps start (what ran), end (final error), and middle error lines.
    Never filters out errors — just organizes them.
    """
    if len(output) <= max_chars:
        return output

    lines = output.splitlines()
    total_lines = len(lines)

    # Always keep: first 10 lines + last 20 lines
    head = lines[:10]
    tail = lines[-20:]

    # From the middle: keep any line containing "error" (case-insensitive)
    middle = lines[10:-20] if total_lines > 30 else []
    error_lines = [l for l in middle if "error" in l.lower()]

    result_lines = list(head)
    if middle:
        if error_lines:
            result_lines.append(
                f"\n... ({len(middle)} lines omitted, "
                f"showing {min(len(error_lines), 10)} error lines) ..."
            )
            result_lines.extend(error_lines[:10])
        else:
            result_lines.append(f"\n... ({len(middle)} lines omitted) ...")
    result_lines.extend(tail)

    result = "\n".join(result_lines)
    if len(result) > max_chars:
        result = result[:max_chars] + "\n...[truncated]"
    return result


def enrich_error(
    tool_name: str,
    error_output: str,
    manifest: WorkspaceManifest,
    xref: CrossReferenceEngine,
) -> str:
    """
    Append workspace context to any tool error so the AI can see exactly
    what files exist and what references are missing.
    Only enriches build/deploy tools — no noise for simple tool errors.
    """
    enrichable_tools = {
        "docker_build", "docker_up", "docker_logs",
        "npm_install", "pip_install", "run_bash",
        "wait_for_service",
    }
    if tool_name not in enrichable_tools:
        return error_output

    # Cross-reference analysis
    issues = xref.check_all()

    context_parts = [error_output]

    if issues:
        issues_str = "\n".join(f"  ⚠️ {i}" for i in issues)
        context_parts.append(
            f"\n--- MISSING FILE REFERENCES ---\n{issues_str}"
        )

    # Compact workspace listing
    file_list = manifest.file_list_only()
    context_parts.append(
        f"\n--- FILES IN WORKSPACE ---\n{file_list}"
    )

    return "\n".join(context_parts)


# ═══════════════════════════════════════════════════════════════════════════════
# Convenience: All-in-one Intelligence Hub
# ═══════════════════════════════════════════════════════════════════════════════

class WorkspaceIntelligence:
    """
    Convenience wrapper that bundles all intelligence components.
    Created once per agent run and threaded through the main loop.
    """

    def __init__(self, workspace: str | Path):
        self.workspace = Path(workspace)
        self.plan_tracker = PlanTracker(self.workspace)
        self.manifest = WorkspaceManifest(self.workspace)
        self.xref = CrossReferenceEngine(self.workspace)
        self.build_order = BuildOrderChecker(self.workspace)
        self.failure_detector = RepeatFailureDetector()

    def get_context_block(self) -> str:
        """
        Generate the full intelligence context block for injection
        into the AI's context before each LLM call.
        Combines workspace manifest + plan progress.
        """
        parts = [self.manifest.snapshot()]

        plan_progress = self.plan_tracker.get_progress()
        if plan_progress:
            parts.append(plan_progress)

        return "\n\n".join(parts)

    def after_write_file(self, filepath: str) -> str:
        """
        Called after a successful write_file. Returns any notices
        to append to the tool output (build order + cross-ref).
        """
        notices = []

        # Build order check
        order_warning = self.build_order.check(filepath)
        if order_warning:
            notices.append(order_warning)

        # Cross-reference check (only for config files)
        basename = Path(filepath).name.lower()
        if basename in _CONFIG_FILES or basename == "package.json":
            issues = self.xref.check_file(filepath)
            if issues:
                issues_str = "\n".join(f"  - {i}" for i in issues)
                notices.append(
                    f"ℹ️ Cross-reference note:\n{issues_str}\n(Informational — may be false positives. Proceed if you believe this is correct.)"
                )

        return "\n\n".join(notices) if notices else ""

    def after_tool_error(self, tool_name: str, output: str, args: dict) -> str:
        """
        Called after any tool error. Returns the enriched error output
        plus any failure pattern guidance.
        """
        # Record the failure
        self.failure_detector.record_tool_result(
            tool_name, args, output, is_error=True,
        )

        # Enrich the error with workspace context
        enriched = enrich_error(tool_name, output, self.manifest, self.xref)

        # Check for failure patterns
        guidance = self.failure_detector.get_guidance()
        if guidance:
            enriched += f"\n\n{guidance}"

        return enriched

    def record_success(self, tool_name: str, args: dict, output: str):
        """Record a successful tool execution (for failure detector state)."""
        self.failure_detector.record_tool_result(
            tool_name, args, output, is_error=False,
        )
