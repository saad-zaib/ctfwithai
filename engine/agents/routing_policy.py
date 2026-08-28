"""
agents/routing_policy.py — Universal DevOps failure routing policy.

Covers every lab type the engine produces:
  - HTTP single-service:  Flask, FastAPI, Express, PHP/Apache, Gin, Spring
  - HTTP multi-service:   Any of the above + MySQL/MariaDB/Postgres/Redis/MongoDB
  - TCP socket servers:   python_script (crypto_*, network_*)
  - CLI-scaffolded:       Django, Rails, Next.js, React, Laravel

Phase 1 — RuleBasedRoutingPolicy:
  Uses error_type + retry_count + same_error_streak to decide.
  Covers every failure mode observed across all lab types.
  Zero training data required. Ships immediately.

Phase 2 — QTableRoutingPolicy:
  Contextual bandit. Initialized from rule-based priors.
  Enable via ROUTING_POLICY_MODE=qtable after ~20 lab runs.

Actions:
  route_to_coder           Small targeted patch — same plan, fix the code
  route_to_coder_hard_reset Abandon current approach, rewrite from scratch
  route_to_architect        Redesign the BuildPlan entirely
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import random
from pathlib import Path
from typing import Literal

logger = logging.getLogger(__name__)

Action = Literal["route_to_coder", "route_to_coder_hard_reset", "route_to_architect"]

QTABLE_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "workspace", "routing_qtable.json"
)


# ── Error classification ───────────────────────────────────────────────────────
#
# Built from every real failure type observed across:
#   Flask/FastAPI/Express/PHP/Gin/Spring/Django/Rails/Next.js/React/Laravel
#   MySQL/MariaDB/Postgres/Redis/MongoDB multi-service labs
#   python_script TCP socket labs (crypto_*, network_*)
#
# Priority: signals are checked in order. First match wins.
# Each error_type maps to a distinct root cause and optimal escalation strategy.

_ERROR_CLASSIFICATION: list[tuple[str, tuple[str, ...]]] = [

    # ── Python import / module errors ─────────────────────────────────────────
    # Seen in: Flask, FastAPI, python_script, Django labs
    # Root cause: missing package in requirements.txt or wrong import name
    # Fix owner: CODER (add dep) for retry 1-2; ARCHITECT (wrong dep in BuildPlan) for retry 3+
    ("import_python", (
        "no module named",
        "modulenotfounderror",
        "importerror",
        "cannot import name",
        "from crypto",          # pycryptodome import path issue
        "from Crypto",
    )),

    # ── Node / JS module errors ───────────────────────────────────────────────
    # Seen in: Express, Next.js, React labs
    # Root cause: missing npm package or wrong require() path
    ("import_node", (
        "cannot find module",
        "unresolved import",
        "error: cannot find",
        "module not found",     # webpack / bundler variant
        "err_module_not_found",
    )),

    # ── PHP / Composer errors ─────────────────────────────────────────────────
    # Seen in: PHP/Apache, Laravel labs
    # Root cause: missing extension (pdo_mysql, mysqli) or composer package
    ("import_php", (
        "class not found",
        "fatal error: uncaught error: class",
        "call to undefined function",
        "undefined function mysqli",
        "undefined function pdo",
        "could not find driver",    # PDO driver missing
        "composer",
    )),

    # ── Syntax / parse errors (any language) ─────────────────────────────────
    # Seen in: all lab types
    # Root cause: coder generated broken code
    # Fix owner: always CODER (targeted patch to the broken file)
    ("syntax", (
        "syntaxerror",
        "syntax error",
        "parse error",
        "unexpected token",
        "unexpected end",
        "invalid syntax",
        "unterminated string",
        "referenceerror",
        "typeerror",              # JS type errors at parse/load time
        "nameerror",              # Python variable not defined
        "attributeerror",         # Python wrong attribute
        "indentationerror",       # Python indentation
        "taberror",
    )),

    # ── Dockerfile / image build failures ────────────────────────────────────
    # Seen in: PHP (docker-php-ext-install), Python (apt-get), Node (npm ci)
    # Root cause: bad Dockerfile instruction — wrong base image, bad apt package name,
    #   wrong extension name, npm install fails on broken package.json
    # Fix owner: CODER for retry 1; ARCHITECT for retry 2+ (wrong scaffold choice)
    ("dockerfile_build", (
        "failed to build",
        "dockerfile",
        "docker build",
        "error building image",
        "building image",
        "the command '/bin/sh -c",     # failed RUN step in Dockerfile
        "returned a non-zero code",
        "apt-get install",             # apt package not found
        "docker-php-ext-install",      # PHP extension compile failure
        "npm ci",                      # Node install failure
        "npm install",
        "bundle install",              # Ruby/Rails Gemfile failure
        "composer install",            # Laravel/PHP Composer failure
        "pip install",                 # Python requirements failure
        "go build",                    # Go compile failure
        "./mvnw",                      # Spring Maven failure
    )),

    # ── Service healthcheck / startup timing failures ─────────────────────────
    # Seen in: ALL multi-service labs (MySQL, MariaDB, Postgres, Redis, MongoDB)
    # Root cause: start_period too short, wrong healthcheck command, db init slow
    # Fix owner: CODER for retry 1 (adjust start_period/interval);
    #            ARCHITECT for retry 2+ (healthcheck config is wrong by design)
    # This is the #1 failure cause for PHP+MySQL and Express+MongoDB labs
    ("healthcheck", (
        "service_healthy",
        "start_period",
        "unhealthy",
        "health_status",
        "container is unhealthy",
        "dependency failed to start",
        "depends_on",
        "mysqladmin: connect to server",    # MySQL not ready
        "pg_isready",                       # Postgres not ready
        "redis-cli: could not connect",     # Redis not ready
        "mongosh",                          # MongoDB not ready
        "connection refused",               # DB port not open yet
        "could not connect to server",      # Postgres generic
    )),

    # ── Container runtime crashes ─────────────────────────────────────────────
    # Seen in: python_script (infinite loop in crypto param gen),
    #           Flask/Express (uncaught exception at startup),
    #           Rails (missing migration), Spring (bean wiring error)
    # Root cause: app crashes immediately after start
    # Fix owner: CODER for first crash; ARCHITECT if crash repeats (design flaw)
    ("container_crash", (
        "exited with code",
        "exit code 1",
        "exit code 2",
        "oomkilled",
        "killed",
        "segfault",
        "core dumped",
        "panic:",                   # Go runtime panic
        "traceback (most recent",   # Python unhandled exception
        "exception in thread",      # Java / JVM crash
        "unhandled exception",
        "process exited",
        "container crash",
        "restarting",               # Docker restart loop
    )),

    # ── Port / network binding failures ──────────────────────────────────────
    # Seen in: any lab where port is misconfigured
    # Root cause: port mismatch between app code, Dockerfile EXPOSE,
    #             docker-compose mapping — very common on retry cycles
    # Fix owner: CODER (targeted port fix); escalate to ARCHITECT if same on retry 3+
    ("port_mismatch", (
        "address already in use",
        "bind: address already in use",
        "eaddrinuse",
        "port is already allocated",
        "502 bad gateway",
        "failed to bind",
        "cannot bind to port",
        "port conflict",
        "listen tcp",               # Go: listen tcp 0.0.0.0:PORT: bind
    )),

    # ── HTTP 404 / routing not found ─────────────────────────────────────────
    # Seen in: Flask (wrong route), Express (missing route), PHP (wrong file path),
    #           Next.js (wrong page path), Django (missing URL conf)
    # Root cause: app runs but the expected endpoint doesn't exist
    # Fix owner: CODER (add/fix route); repeated → ARCHITECT (wrong endpoint design)
    ("route_missing", (
        "404 not found",
        "cannot get /",             # Express
        "not found: /",
        "no route matches",         # Rails
        "page not found",
        "endpoint not found",
        "werkzeug.exceptions.notfound",  # Flask
        "the requested url was not found",
    )),

    # ── TCP socket / crypto lab connection failures ───────────────────────────
    # Seen in: python_script labs (crypto_rsa_*, network_*, crypto_cbc_*)
    # Root cause: server.py not binding, socketserver misconfigured,
    #             gmpy2/pycryptodome slow install causing startup timeout
    # Fix owner: CODER for first failure; ARCHITECT if server.py design is wrong
    ("tcp_connect", (
        "tcp://",
        "connection reset by peer",
        "connection timed out",
        "no route to host",
        "timeout waiting for tcp",
        "tcp_ok",                   # inverse — absence means failure
        "socket.create_connection",
        "socketserver",
        "missing successful deploy checks: wait_for_service",
    )),

    # ── Missing required files ────────────────────────────────────────────────
    # Seen in: all lab types when coder forgets a required file
    # (entrypoint.sh not written, server.py missing, app.py missing)
    # Root cause: coder stopped before finishing
    # Fix owner: always CODER
    ("missing_file", (
        "no such file or directory",
        "file not found",
        "entrypoint.sh",
        "cannot open",
        "enoent",                   # Node ENOENT
        "open /app/",               # Go "open /app/main.go: no such file"
    )),

    # ── Generic deploy failure (catch-all) ────────────────────────────────────
    # Anything not matching above — treat conservatively
    ("unknown", ()),
]


def classify_error(error_text: str) -> str:
    """
    Classify a devops failure error string into one of the known error types.
    Returns the first matching type. Falls back to 'unknown'.
    """
    text = error_text.lower()
    for error_type, signals in _ERROR_CLASSIFICATION:
        if signals and any(s in text for s in signals):
            return error_type
    return "unknown"


def fingerprint_error(error_text: str) -> str:
    """
    Stable hash of the error's core content — strips timestamps and ports
    so the same logical error on different runs produces the same fingerprint.
    Used to detect same_error_streak reliably.
    """
    import re
    # Strip port numbers, timestamps, hex addresses, lab IDs from the text
    normalized = re.sub(r'\b\d{4,}\b', 'NUM', error_text.lower())
    normalized = re.sub(r'lab_[a-f0-9]{8}', 'LAB_ID', normalized)
    normalized = re.sub(r'0x[0-9a-f]+', 'HEX', normalized)
    normalized = " ".join(normalized.split())[:300]
    return hashlib.md5(normalized.encode(), usedforsecurity=False).hexdigest()[:12]


# ── Phase 1: Rule-based policy ─────────────────────────────────────────────────

class RuleBasedRoutingPolicy:
    """
    Universal escalation ladder for every lab type the engine produces.

    Design principles:
      1. First failure of any type → always try CODER (targeted patch).
         We don't escalate on the first attempt because the coder may have
         simply made a small mistake — architect redesign is expensive.

      2. Same error type repeating → CODER is not fixing the root cause.
         Escalate to CODER_HARD_RESET first, then ARCHITECT.

      3. Error types where CODER cannot help at all → go straight to
         ARCHITECT on retry 2 (healthcheck config, Dockerfile base image).

      4. Syntax errors → always CODER regardless of retry count.
         These are always code-level mistakes, never design issues.

      5. Missing file → always CODER regardless of retry count.
         The coder just needs to write the file.

    The escalation ladder by error type:

      syntax / missing_file:
        any retry  → coder (it's always a code-level fix)

      import_python / import_node / import_php:
        retry 1-2  → coder (add the package to requirements/package.json)
        retry 3+   → architect (wrong package in BuildPlan from the start)

      container_crash:
        retry 1    → coder (fix the startup crash)
        retry 2    → coder_hard_reset (different approach needed)
        retry 3+   → architect (app design is fundamentally broken)

      dockerfile_build:
        retry 1    → coder (fix the broken Dockerfile instruction)
        retry 2+   → architect (wrong base image or scaffold choice)

      healthcheck:
        retry 1    → coder (adjust start_period/interval/command)
        retry 2+   → architect (healthcheck config is wrong by design;
                                this is the PHP+MySQL 30s start_period problem)

      port_mismatch:
        retry 1-2  → coder (fix the port in code/Dockerfile/compose)
        retry 3+   → architect (ports are inconsistent by design)

      route_missing:
        retry 1-2  → coder (add/fix the route)
        retry 3+   → architect (wrong endpoint in BuildPlan)

      tcp_connect:
        retry 1    → coder (fix server.py binding)
        retry 2    → coder_hard_reset (rewrite server.py approach)
        retry 3+   → architect (TCP server design is wrong)

      unknown:
        retry 1-2  → coder (attempt generic fix)
        retry 3+   → architect (unknown repeated failures = design issue)

    Same-error streak override (applies on top of all rules above):
      streak >= 2  → escalate one level (coder → coder_hard_reset,
                                         coder_hard_reset → architect)
      streak >= 3  → always ARCHITECT regardless of error type or retry count
    """

    # Maps error_type → list of (max_retry_inclusive, action)
    # Checked in order; first matching (retry_count <= max_retry) wins.
    # A max_retry of 999 means "always this action regardless of count".
    _ESCALATION_TABLE: dict[str, list[tuple[int, Action]]] = {
        "syntax":          [(999, "route_to_coder")],
        "missing_file":    [(999, "route_to_coder")],
        "import_python":   [(2, "route_to_coder"),   (999, "route_to_architect")],
        "import_node":     [(2, "route_to_coder"),   (999, "route_to_architect")],
        "import_php":      [(2, "route_to_coder"),   (999, "route_to_architect")],
        "container_crash": [(1, "route_to_coder"),   (2, "route_to_coder_hard_reset"), (999, "route_to_architect")],
        "dockerfile_build":[(1, "route_to_coder"),   (999, "route_to_architect")],
        "healthcheck":     [(1, "route_to_coder"),   (999, "route_to_architect")],
        "port_mismatch":   [(2, "route_to_coder"),   (999, "route_to_architect")],
        "route_missing":   [(2, "route_to_coder"),   (999, "route_to_architect")],
        "tcp_connect":     [(1, "route_to_coder"),   (2, "route_to_coder_hard_reset"), (999, "route_to_architect")],
        "unknown":         [(2, "route_to_coder"),   (999, "route_to_architect")],
    }

    def decide(
        self,
        error_type: str,
        devops_retry_count: int,
        same_error_streak: int,
        fingerprint_history: list[str],
    ) -> tuple[Action, str]:
        """
        Returns (action, reason_string).

        reason_string is logged and stored in GraphState for debugging.
        It explains exactly why this routing decision was made.
        """

        # ── Hard streak override (applies to ALL error types) ─────────────────
        # If the coder has seen the same fingerprinted error 3+ consecutive times,
        # it has proven unable to fix it. Go straight to architect.
        if same_error_streak >= 3:
            return (
                "route_to_architect",
                f"streak_override | error_type={error_type} | streak={same_error_streak} | "
                f"coder failed to fix same error 3+ times — BuildPlan needs redesign"
            )

        # ── One-level escalation when streak >= 2 ─────────────────────────────
        # Same error twice in a row = targeted patch is not working.
        # Escalate one level from what the base rule would give.
        if same_error_streak >= 2:
            base_action, base_reason = self._base_decision(error_type, devops_retry_count)
            escalated = self._escalate_one_level(base_action)
            return (
                escalated,
                f"streak_escalation | error_type={error_type} | streak={same_error_streak} | "
                f"retry={devops_retry_count} | base={base_action} → escalated={escalated} | {base_reason}"
            )

        # ── Normal base decision ───────────────────────────────────────────────
        action, reason = self._base_decision(error_type, devops_retry_count)
        return (
            action,
            f"base_rule | error_type={error_type} | retry={devops_retry_count} | "
            f"streak={same_error_streak} | {reason}"
        )

    def _base_decision(self, error_type: str, retry_count: int) -> tuple[Action, str]:
        table = self._ESCALATION_TABLE.get(error_type, self._ESCALATION_TABLE["unknown"])
        for max_retry, action in table:
            if retry_count <= max_retry:
                return action, f"table_row max_retry={max_retry}"
        # Fallback — should never happen with 999 sentinel, but be safe
        return "route_to_architect", "fallback_sentinel"

    @staticmethod
    def _escalate_one_level(action: Action) -> Action:
        ladder: list[Action] = [
            "route_to_coder",
            "route_to_coder_hard_reset",
            "route_to_architect",
        ]
        idx = ladder.index(action) if action in ladder else 0
        return ladder[min(idx + 1, len(ladder) - 1)]


# ── Phase 2: Q-table bandit ────────────────────────────────────────────────────

class QTableRoutingPolicy:
    """
    Contextual bandit over (error_type × retry_bucket × streak_bucket) → action.

    State space:  10 error types × 5 retry buckets × 4 streak buckets = 200 cells
    Action space: 3 actions
    Total params: 600 floats — fits in a ~15KB JSON file

    Initialized from RuleBasedRoutingPolicy priors so early lab runs are not random.
    Epsilon-greedy exploration decreases as n_updates grows.
    Updates via Q-learning after each lab run outcome.
    """

    ACTIONS: list[Action] = [
        "route_to_coder",
        "route_to_coder_hard_reset",
        "route_to_architect",
    ]
    ALPHA = 0.1     # learning rate
    GAMMA = 0.9     # discount factor — future reward matters
    EPSILON = 0.15  # initial exploration rate
    MIN_EPSILON = 0.05

    def __init__(self, qtable_path: str = QTABLE_PATH):
        self._path = Path(qtable_path)
        self._q: dict[str, list[float]] = {}
        self._n_updates: int = 0
        self._rule_policy = RuleBasedRoutingPolicy()
        self._load()

    def _state_key(self, error_type: str, retry_count: int, streak: int) -> str:
        r = min(retry_count, 4)   # bucket: 0,1,2,3,4+
        s = min(streak, 3)        # bucket: 0,1,2,3+
        return f"{error_type}|r{r}|s{s}"

    def _load(self):
        try:
            if self._path.exists():
                data = json.loads(self._path.read_text())
                self._q = data.get("q", {})
                self._n_updates = data.get("n_updates", 0)
                logger.info(
                    "[RoutingPolicy] Q-table loaded: %d states, %d updates",
                    len(self._q), self._n_updates,
                )
            else:
                self._initialize_from_rules()
        except Exception as exc:
            logger.warning("[RoutingPolicy] Q-table load failed (%s) — using rule priors", exc)
            self._initialize_from_rules()

    def _initialize_from_rules(self):
        """
        Seed every Q-table cell with rule-based priors.
        The rule-recommended action gets +5, others start at 0.
        This means the bandit starts behaving identically to Phase 1
        and only diverges once it has evidence a different action works better.
        """
        all_error_types = [et for et, _ in _ERROR_CLASSIFICATION]
        for error_type in all_error_types:
            for retry in range(5):
                for streak in range(4):
                    action, _ = self._rule_policy.decide(error_type, retry, streak, [])
                    key = self._state_key(error_type, retry, streak)
                    q_vals = [0.0, 0.0, 0.0]
                    q_vals[self.ACTIONS.index(action)] = 5.0
                    self._q[key] = q_vals
        self._save()
        logger.info("[RoutingPolicy] Q-table initialized from rule-based priors (%d cells)", len(self._q))

    def _save(self):
        try:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.write_text(json.dumps(
                {"q": self._q, "n_updates": self._n_updates}, indent=2
            ))
        except Exception as exc:
            logger.warning("[RoutingPolicy] Q-table save failed: %s", exc)

    def decide(
        self,
        error_type: str,
        devops_retry_count: int,
        same_error_streak: int,
        fingerprint_history: list[str],
    ) -> tuple[Action, str]:
        key = self._state_key(error_type, devops_retry_count, same_error_streak)
        q_vals = self._q.get(key, [0.0, 0.0, 0.0])

        # Exploration rate shrinks as experience grows
        epsilon = max(self.MIN_EPSILON, self.EPSILON - self._n_updates * 0.001)

        if random.random() < epsilon:
            action = random.choice(self.ACTIONS)
            reason = f"q_explore | key={key} | epsilon={epsilon:.3f}"
        else:
            action = self.ACTIONS[q_vals.index(max(q_vals))]
            reason = f"q_exploit | key={key} | q={[round(v, 2) for v in q_vals]}"

        return action, reason

    def update(
        self,
        state_key: str,
        action: Action,
        reward: float,
        next_state_key: str | None = None,
    ):
        """
        Call this after the outcome of a routing decision is known.

        reward schedule (applied in graph/engine.py):
          +100  validation passed after this routing decision chain
          +10   devops succeeded (deploy passed, not yet validated)
          -1    each additional retry cycle (applied per failure)
          -10   terminal failure (validation_failed / critic_stalled)
        """
        if action not in self.ACTIONS:
            return
        q_vals = self._q.setdefault(state_key, [0.0, 0.0, 0.0])
        action_idx = self.ACTIONS.index(action)
        next_max = max(self._q.get(next_state_key, [0.0, 0.0, 0.0])) if next_state_key else 0.0

        old_q = q_vals[action_idx]
        q_vals[action_idx] += self.ALPHA * (
            reward + self.GAMMA * next_max - q_vals[action_idx]
        )
        self._q[state_key] = q_vals
        self._n_updates += 1
        self._save()
        logger.info(
            "[RoutingPolicy] Q updated | state=%s | action=%s | reward=%.1f | "
            "q: %.2f → %.2f | n_updates=%d",
            state_key, action, reward, old_q, q_vals[action_idx], self._n_updates,
        )
