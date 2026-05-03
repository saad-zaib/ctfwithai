"""
agents/runtime.py â€” Generic Agent Runner with Production-Grade Safeguards

Provides ToolAgentRunner: the shared loop used by ALL agents (researcher,
coder, devops, validator). Features ported from legacy architecture:

- Native JSON tool calling (no XML/regex parsing)
- RepeatFailureDetector: detects loops (same error 3Ã—, file rewritten 4Ã—)
- Circuit breaker: aborts early on identical consecutive errors
- Context window management: compresses old messages to save tokens
- ETag deduplication: detects identical HTTP responses across iterations
- Debug logging: writes structured per-agent session logs
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
from pathlib import Path
from typing import Any

from llm.client import call_llm_with_tools
from tools import execute_tool, get_tool_schemas, truncate_output

logger = logging.getLogger(__name__)

# â”€â”€ Configuration â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

MAX_IDENTICAL_ERRORS = 3       # Circuit breaker threshold
CONTEXT_COMPRESS_AFTER = 12    # Compress messages older than this count from end
CONTEXT_COMPRESS_THRESHOLD = 400  # Only compress messages longer than this

_TOOL_ERROR_PATTERNS = (
    re.compile(r"^\s*ERROR\b", re.IGNORECASE),
    re.compile(r"^\s*TIMEOUT\b", re.IGNORECASE),
    re.compile(r"^\s*\[[^\]]*\bFAILED\b[^\]]*\]", re.IGNORECASE),
    re.compile(r"^\s*VALIDATION_FAIL\b", re.IGNORECASE),
    re.compile(r"^\s*DEPLOY_FAIL\b", re.IGNORECASE),
    re.compile(r'^\s*\{"ok"\s*:\s*false', re.IGNORECASE),
)


def _is_tool_error(output: str) -> bool:
    text = str(output or "")
    return any(pattern.search(text) for pattern in _TOOL_ERROR_PATTERNS)


# â”€â”€ RepeatFailureDetector (ported from workspace_intelligence.py) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class RepeatFailureDetector:
    """Detects when the agent is stuck in a loop by tracking failure patterns.

    Patterns detected:
    1. Same tool failing 3+ times consecutively
    2. Same file rewritten 4+ times
    3. Build-write loops (docker fails â†’ rewrite â†’ docker fails again)
    4. High total error count with rewrite loops
    """

    def __init__(self):
        self.failure_history: list[dict] = []
        self.file_write_counts: dict[str, int] = {}
        self._total_errors: int = 0
        self._build_failure_count: int = 0
        self._recent_tools: list[dict] = []

    def record(self, tool_name: str, args: dict, output: str, is_error: bool):
        """Record a tool execution result for pattern analysis."""
        self._recent_tools.append({
            "tool": tool_name, "is_error": is_error, "snippet": output[:150],
        })
        if len(self._recent_tools) > 20:
            self._recent_tools = self._recent_tools[-15:]

        if is_error:
            self._total_errors += 1
            self.failure_history.append({
                "tool": tool_name,
                "args_key": self._fingerprint(tool_name, args),
                "error_snippet": output[:200],
            })
            if len(self.failure_history) > 30:
                self.failure_history = self.failure_history[-20:]
            if tool_name in ("docker_build", "docker_up"):
                self._build_failure_count += 1
        else:
            if tool_name in ("docker_build", "docker_up"):
                self._build_failure_count = 0

        if tool_name in ("write_file", "patch_file", "append_file"):
            path = args.get("path", "")
            if path:
                self.file_write_counts[path] = self.file_write_counts.get(path, 0) + 1

    def get_guidance(self) -> str | None:
        """Return loop-detection guidance if a pattern is found, else None."""
        parts = []

        # Pattern 1: Same tool failing 3+ times
        if len(self.failure_history) >= 3:
            recent = self.failure_history[-3:]
            if all(f["tool"] == recent[0]["tool"] for f in recent):
                parts.append(
                    f"âš ï¸ '{recent[0]['tool']}' has failed 3 consecutive times. "
                    f"Your current approach is NOT working. Change strategy.\n"
                    f"Last error: {recent[-1]['error_snippet'][:120]}"
                )

        # Pattern 2: Same file rewritten 4+ times
        for path, count in self.file_write_counts.items():
            if count >= 4:
                parts.append(
                    f"ðŸ“ '{path}' rewritten {count} times. The problem may be "
                    f"in a DIFFERENT file or your approach needs to change."
                )

        # Pattern 3: Build-write loop
        if self._build_failure_count >= 2:
            recent_8 = self._recent_tools[-8:]
            build_fails = [t for t in recent_8 if t["tool"] in ("docker_build", "docker_up") and t["is_error"]]
            writes = [t for t in recent_8 if t["tool"] in ("write_file", "patch_file") and not t["is_error"]]
            if len(build_fails) >= 2 and len(writes) >= 1:
                parts.append(
                    f"âš ï¸ BUILD-WRITE LOOP: docker has failed {self._build_failure_count} "
                    f"times. STOP rewriting and DIAGNOSE the root cause first."
                )

        # Pattern 4: High total errors
        if self._total_errors >= 8:
            rewrite_loops = sum(1 for c in self.file_write_counts.values() if c >= 4)
            if rewrite_loops >= 1:
                parts.append(
                    "ðŸš¨ PERSISTENT FAILURE: Many errors + multiple file rewrites. "
                    "Consider if this task is fundamentally blocked."
                )

        return "\n\n".join(parts) if parts else None

    @staticmethod
    def _fingerprint(tool_name: str, args: dict) -> str:
        if tool_name in ("write_file", "patch_file"):
            return args.get("path", "")
        if tool_name in ("docker_build", "docker_up"):
            return args.get("compose_file", args.get("context_path", "."))
        if tool_name == "http_request":
            return args.get("url", "")
        return str(sorted(args.keys()))


# â”€â”€ Context Window Management (ported from agent.py) â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

def _compress_message(msg: dict) -> dict:
    """Compress an old tool-result message to a one-line summary."""
    content = msg.get("content", "")
    if not isinstance(content, str) or len(content) <= CONTEXT_COMPRESS_THRESHOLD:
        return msg

    # Extract tool name and status from content
    tool_match = re.search(r"Tool:\s*(\w+)", content)
    tool_name = tool_match.group(1) if tool_match else "tool"

    status_match = re.search(r"(OK|FAILED|ERROR|SUCCESS|TIMEOUT)[^\n]*", content, re.IGNORECASE)
    status = status_match.group(0).strip()[:100] if status_match else "unknown"

    # Find one meaningful detail line
    detail = ""
    for line in content.splitlines():
        line = line.strip()
        if line and line not in (tool_name, status) and len(line) > 10:
            detail = line[:120]
            break

    summary = f"[{tool_name}] {status}"
    if detail:
        summary += f" | {detail}"

    return {**msg, "content": summary}


def manage_context(conversation: list[dict], max_recent: int = 15) -> list[dict]:
    """Trim and compress old messages to stay within context limits.

    Keeps the most recent `max_recent` messages uncompressed. Everything
    older gets compressed to one-line summaries.
    """
    if len(conversation) <= max_recent:
        return conversation

    old = conversation[:-max_recent]
    recent = conversation[-max_recent:]

    compressed = [_compress_message(m) for m in old]
    return compressed + recent


# â”€â”€ ETag Deduplication â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class ETagTracker:
    """Detects identical responses across iterations to avoid wasting tokens."""

    def __init__(self):
        self._seen: dict[str, int] = {}  # hash -> count

    def check(self, tool_name: str, output: str) -> str | None:
        """Returns a pivot warning if this exact response was seen before."""
        if tool_name not in ("http_request", "run_bash"):
            return None

        h = hashlib.md5(output.encode(), usedforsecurity=False).hexdigest()[:12]
        self._seen[h] = self._seen.get(h, 0) + 1

        if self._seen[h] >= 2:
            return (
                f"[SYSTEM] You have received the same response {self._seen[h]} times in a row. "
                f"This approach is not working. Do NOT retry it. "
                f"You must pivot to a fundamentally different exploit technique - "
                f"different payload structure, different attack vector, or deeper code analysis first."
            )
        return None

# â”€â”€ Debug Session Logger â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class AgentDebugLogger:
    """Writes structured per-agent session logs for debugging."""

    def __init__(self, agent_label: str, workspace_dir: str | None = None):
        self.agent_label = agent_label
        self._handle = None
        if workspace_dir:
            log_dir = Path(workspace_dir)
            log_dir.mkdir(parents=True, exist_ok=True)
            try:
                self._handle = (log_dir / f"{agent_label}_debug.log").open("a", encoding="utf-8")
                self._write(f"\n{'â•' * 60}")
                self._write(f"  {agent_label.upper()} SESSION STARTED")
                self._write(f"  {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
                self._write(f"{'â•' * 60}")
            except Exception:
                self._handle = None

    def _write(self, text: str):
        if self._handle:
            try:
                self._handle.write(text + "\n")
                self._handle.flush()
            except Exception:
                pass

    def log_tool(self, step: int, tool_name: str, args: dict, output: str):
        self._write(f"\nâ”€â”€ Step {step}: {tool_name} â”€â”€")
        self._write(f"Args: {json.dumps(args, indent=2, default=str)[:500]}")
        self._write(f"Output: {output[:4000]}")

    def log_done(self, step: int, content: str):
        self._write(f"\nâ”€â”€ DONE at step {step} â”€â”€")
        self._write(content[:2000])

    def close(self):
        if self._handle:
            try:
                self._handle.close()
            except Exception:
                pass


# â”€â”€ Main Agent Runner â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€

class ToolAgentRunner:
    """Generic agent loop with native tool calling + production safeguards.

    Used by all agents: researcher, coder, devops, validator.
    """

    def __init__(
        self,
        *,
        system_prompt: str,
        model: str,
        agent_label: str,
        tool_names: list[str],
        sandbox=None,
        max_iterations: int = 12,
        temperature: float = 0.2,
        max_tokens: int = 4096,
        workspace_dir: str | None = None,
    ):
        self.system_prompt = system_prompt
        self.model = model
        self.agent_label = agent_label
        self.tool_names = tool_names
        self.sandbox = sandbox
        self.max_iterations = max_iterations
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.tools = get_tool_schemas(tool_names)
        self.workspace_dir = workspace_dir

    @staticmethod
    def _summarize_text(text: str, limit: int = 140) -> str:
        one_line = " ".join((text or "").split())
        return one_line[:limit] + "..." if len(one_line) > limit else one_line

    @classmethod
    def _summarize_args(cls, args: dict[str, Any]) -> str:
        compact: dict[str, Any] = {}
        for k, v in (args or {}).items():
            if isinstance(v, str):
                if k in {"content", "script", "new_text", "old_text"}:
                    compact[k] = f"<{len(v)} chars>"
                else:
                    compact[k] = cls._summarize_text(v, 90)
            else:
                compact[k] = v
        raw = json.dumps(compact, ensure_ascii=True)
        return raw if len(raw) <= 240 else raw[:240] + "..."

    def run(self, *, user_message: str) -> dict[str, Any]:
        conversation: list[dict[str, Any]] = [{"role": "user", "content": user_message}]
        trace: list[dict[str, Any]] = []
        tool_events: list[dict[str, Any]] = []

        # Initialize safeguards
        failure_detector = RepeatFailureDetector()
        etag_tracker = ETagTracker()
        debug_logger = AgentDebugLogger(self.agent_label, self.workspace_dir)
        identical_error_count = 0
        last_error_snippet = ""

        logger.info(
            "[AGENT] name=%s | model=%s | max_iter=%s | tools=%s",
            self.agent_label, self.model, self.max_iterations,
            ",".join(self.tool_names),
        )

        for step in range(1, self.max_iterations + 1):
            # Context management: compress old messages for long-running agents
            if step > CONTEXT_COMPRESS_AFTER:
                conversation = manage_context(conversation)

            logger.info("[STEP ] agent=%s | iter=%s/%s | phase=request_action",
                        self.agent_label, step, self.max_iterations)

            resp = call_llm_with_tools(
                system_prompt=self.system_prompt,
                conversation=conversation,
                tools=self.tools,
                tool_choice="auto",
                temperature=self.temperature,
                max_tokens=self.max_tokens,
                model_override=self.model,
                agent_label=self.agent_label,
            )

            content = (resp.get("content") or "").strip()
            tool_calls = resp.get("tool_calls") or []
            trace.append({"step": step, "assistant": content, "tool_calls": tool_calls})
            logger.info(
                "[STEP ] agent=%s | iter=%s/%s | phase=llm_response | tool_calls=%s | summary=%s",
                self.agent_label, step, self.max_iterations,
                len(tool_calls), self._summarize_text(content, 160),
            )

            if not tool_calls:
                logger.info("[DONE ] agent=%s | iter=%s/%s | reason=no_more_tools",
                            self.agent_label, step, self.max_iterations)
                debug_logger.log_done(step, content)
                debug_logger.close()
                return {
                    "status": "completed",
                    "content": content,
                    "trace": trace,
                    "tool_events": tool_events,
                    "steps": step,
                }

            # Build assistant message with tool calls
            conversation.append({
                "role": "assistant",
                "content": content,
                "tool_calls": [
                    {
                        "id": tc.get("id") or f"call_{step}_{i}",
                        "type": "function",
                        "function": {
                            "name": tc.get("name", ""),
                            "arguments": json.dumps(tc.get("arguments", {})),
                        },
                    }
                    for i, tc in enumerate(tool_calls)
                ],
            })

            # Execute each tool call
            for i, tc in enumerate(tool_calls):
                tool_name = tc.get("name", "")
                args = tc.get("arguments", {}) or {}
                logger.info(
                    "[TOOL ] agent=%s | iter=%s/%s | action=execute | tool=%s | args=%s",
                    self.agent_label, step, self.max_iterations,
                    tool_name, self._summarize_args(args),
                )

                raw = execute_tool(tool_name, args, sandbox=self.sandbox)
                output = truncate_output(tool_name, str(raw))
                is_error = _is_tool_error(output)

                logger.info(
                    "[TOOL ] agent=%s | iter=%s/%s | action=result | tool=%s | status=%s | preview=%s",
                    self.agent_label, step, self.max_iterations,
                    tool_name, "error" if is_error else "ok",
                    self._summarize_text(str(output), 180),
                )

                debug_logger.log_tool(step, tool_name, args, output)
                tool_events.append(
                    {
                        "step": step,
                        "tool": tool_name,
                        "is_error": is_error,
                        "output": str(output)[:4000],
                    }
                )

                # Track for loop detection
                failure_detector.record(tool_name, args, output, is_error)

                # Circuit breaker: identical consecutive errors
                if is_error:
                    snippet = output[:150]
                    if snippet == last_error_snippet:
                        identical_error_count += 1
                        if identical_error_count >= MAX_IDENTICAL_ERRORS:
                            logger.warning(
                                "[ABORT] agent=%s | reason=circuit_breaker | same_error=%sx",
                                self.agent_label, identical_error_count,
                            )
                            debug_logger.close()
                            return {
                                "status": "circuit_breaker",
                                "content": (
                                    f"RUNTIME_FAIL[{self.agent_label}]: Aborted - same error repeated "
                                    f"{identical_error_count} times: {snippet[:200]}\n"
                                    f"LEGACY_ALIAS: VALIDATION_FAIL: Aborted - same error repeated "
                                    f"{identical_error_count} times."
                                ),
                                "trace": trace,
                                "tool_events": tool_events,
                                "steps": step,
                            }
                    else:
                        last_error_snippet = snippet
                        identical_error_count = 1
                else:
                    identical_error_count = 0
                    last_error_snippet = ""

                # ETag dedup check
                etag_warning = etag_tracker.check(tool_name, output)

                # Build tool result message
                tool_content = output
                if etag_warning:
                    tool_content += f"\n\n{etag_warning}"

                conversation.append({
                    "role": "tool",
                    "tool_call_id": tc.get("id") or f"call_{step}_{i}",
                    "name": tool_name,
                    "content": tool_content,
                })

            # Inject loop-detection guidance if patterns found
            guidance = failure_detector.get_guidance()
            if guidance:
                logger.info("[GUIDE] agent=%s | loop_guidance_injected", self.agent_label)
                conversation.append({
                    "role": "user",
                    "content": f"[SYSTEM GUIDANCE â€” read carefully]\n{guidance}",
                })

        logger.warning("[DONE ] agent=%s | reason=max_iterations_reached", self.agent_label)
        debug_logger.close()
        return {
            "status": "max_iterations",
            "content": "",
            "trace": trace,
            "tool_events": tool_events,
            "steps": self.max_iterations,
        }

