"""
agent.py — CTF Lab Generation Agent (Multi-Phase Architecture)

Phases:
  Phase 1: RESEARCH — web_search + architecture planning
  Phase 2: BUILD    — write all files using skill blueprints
  Phase 3: DEPLOY   — docker compose up, health checks, log validation, then DONE

DONE flow (no exploitation):
  1. docker_build  — build image, catch errors early
  2. docker_up     — start containers
  3. wait_for_service — wait for port to respond
  4. docker_logs   — check for errors; fix broken file if needed
  5. http_request  — confirm endpoint responds
  6. DONE (background checks: flag in workspace file, logs + http confirmed)
"""

import json
import logging
import os
import re
from pathlib import Path
from typing import Optional
from tools import (
    execute_tool, truncate_output, get_tool_descriptions,
    parse_all_tool_calls, parse_tool_call,
)
from config import LLM_MAX_TOKENS, MAX_AGENT_ITERATIONS
from llm.client import call_llm
from prompts import render_system_prompt
from skills import load_skill
from sandbox import DockerSandbox
from tools.filesystem import set_workspace as fs_set_workspace
from tools.docker_tools import set_workspace as docker_set_workspace
from tools.memory import set_spec as memory_set_spec
from tools.reporting import set_workspace as reporting_set_workspace
from workspace_intelligence import WorkspaceIntelligence

logger = logging.getLogger(__name__)

# ── Configuration ───────────────────────────────────────────────────────────────

MAX_ITERATIONS = MAX_AGENT_ITERATIONS   # 50
HISTORY_WINDOW = 60
HISTORY_PIN    = 3
WARN_AT_80_PCT = True
WARN_AT_97_PCT = True
RECENT_FULL       = 15
MAX_IDENTICAL_ERRORS = 3  # Circuit breaker: abort if same error repeats this many times

# ── Agent Phase Tracking ────────────────────────────────────────────────────────

class AgentPhase:
    RESEARCH = "research"
    BUILD    = "build"
    AUDIT    = "audit"
    DEPLOY   = "deploy"


PHASE_TRANSITIONS = {
    # web_search intentionally REMOVED — it's a universal utility tool now,
    # available in any phase without triggering a phase transition.
    "write_file":       AgentPhase.BUILD,
    "patch_file":       AgentPhase.BUILD,
    "docker_up":        AgentPhase.DEPLOY,
    "docker_build":     AgentPhase.DEPLOY,
    "docker_logs":      AgentPhase.DEPLOY,
    "docker_exec":      AgentPhase.DEPLOY,
    "wait_for_service": AgentPhase.DEPLOY,
}

PHASE_GOALS = {
    "research": (
        "GOAL: Understand the vulnerability and plan the implementation.\n"
        "All tools are available. Common actions: web_search for documentation, "
        "save_note to remember findings. When ready, start writing files."
    ),
    "build": (
        "GOAL: Write all application files needed for the lab.\n"
        "All tools are available. Use whatever helps — web_search for docs or "
        "version info, read_file to review what you wrote, check_syntax to validate. "
        "When all files are ready, proceed to build and deploy."
    ),
    "audit": (
        "GOAL: Verify the flag is not accidentally exposed before deploying.\n"
        "All tools are available. Read your source files and check that the flag "
        "cannot be obtained without exploiting the vulnerability. Fix any issues found."
    ),
    "deploy": (
        "GOAL: Build the Docker image, start containers, and verify the service runs.\n"
        "All tools are available. The general sequence is:\n"
        "  docker_build → docker_up → wait_for_service → docker_logs → http_request → DONE\n"
        "But if ANY step fails, use YOUR JUDGMENT to pick the right recovery approach:\n"
        "  - Image/tag not found? Research correct tags or use a different base image.\n"
        "  - Build error? Read logs, inspect files, search for solutions.\n"
        "  - Service won't start? Check logs, inspect container, review config.\n"
        "There is no fixed debugging sequence — analyze the error and choose wisely."
    ),
}


# ── Checkpoint / Memory ─────────────────────────────────────────────────────────

class Checkpoint:
    """Tracks milestone state that survives context window trimming."""

    def __init__(self, spec: dict):
        self.spec      = spec
        self.phase     = AgentPhase.RESEARCH
        self.built     = []
        self.deployed  = False
        self.port      = spec.get("assigned_port", 3000)
        self.errors    = []
        self.file_contents: dict[str, str] = {}
        # Audit tracking
        self.audit_done:     bool = False  # audit phase completed
        # Syntax validation tracking
        self.syntax_validated: bool = False  # syntax gate passed
        # Deploy sequence tracking — enforced before DONE is accepted
        self.docker_built:   bool = False  # docker_build succeeded
        self.docker_upped:   bool = False  # docker_up succeeded
        self.logs_checked:   bool = False  # docker_logs called after deploy
        self.http_confirmed: bool = False  # http_request called after deploy

    def record_file(self, path: str, content: str = ""):
        if path not in self.built:
            self.built.append(path)
        if content:
            self.file_contents[path] = content

    def record_deployment(self, port: int = None):
        self.deployed = True
        if port is not None:
            self.port = port

    def record_error(self, error: str):
        self.errors.append(error)
        if len(self.errors) > 5:
            self.errors = self.errors[-5:]

    def to_summary(self) -> str:
        flag          = self.spec.get("flag", "")
        deploy_status = f"✅ Running on port {self.port}" if self.deployed else "❌ Not deployed"
        lang_info = ""
        if self.spec.get("language"):
            lang_info = f" | Lang: {self.spec['language']}"
            if self.spec.get("framework"):
                lang_info += f"/{self.spec['framework']}"
        lines = [
            f"[CHECKPOINT — Phase: {self.phase.upper()}]",
        ]
        # Show vuln info (skill-based or generalist)
        vuln_info = self.spec.get('vuln_type', '')
        if not vuln_info and self.spec.get('context'):
            ctx = self.spec['context']
            summary = ctx.get('vuln_summary', '') or ctx.get('summary', '') or str(ctx)[:100]
            vuln_info = f"custom: {summary[:80]}"
        lines.append(f"Vuln: {vuln_info or 'unknown'}{lang_info}")
        lines.append(
            f"Files: {', '.join(self.built[-10:]) or 'none yet'}"
            + (f" (+{len(self.built)-10} more)" if len(self.built) > 10 else "")
        )
        lines.append(f"Deploy: {deploy_status}")
        lines.append(f"Flag to embed: {flag}")
        if self.errors:
            lines.append(f"Recent errors: {'; '.join(self.errors[-2:])}")

        # ── File Content Recall ──────────────────────────────────────────
        # Surface content previews so the AI remembers what it wrote
        # (prevents amnesia from context window trimming)
        if self.file_contents:
            lines.append("\n[FILE CONTENTS RECALL]")
            for fpath, content in list(self.file_contents.items())[-8:]:
                preview = content[:400].replace('\n', '\n  ')
                if len(content) > 400:
                    preview += f"\n  ...[{len(content) - 400} more chars]"
                lines.append(f"── {fpath} ({len(content)} bytes) ──")
                lines.append(f"  {preview}")

        return "\n".join(lines)


# ── Context Window Management ───────────────────────────────────────────────────

def _compress_message(msg: dict) -> dict:
    content = msg.get("content", "")
    if not isinstance(content, str) or len(content) <= 600:
        return msg

    tool_match = re.search(r"Tool:\s*(\w+)", content)
    tool_name  = tool_match.group(1) if tool_match else "tool"

    status_match = re.search(r"(OK|FAILED|ERROR|SUCCESS|TIMEOUT)[^\n]*", content, re.IGNORECASE)
    status       = status_match.group(0).strip() if status_match else "unknown"

    lines  = [l.strip() for l in content.splitlines() if l.strip()]
    detail = ""
    for line in lines:
        if line not in (tool_name, status) and len(line) > 10:
            detail = line[:120]
            break

    summary = f"[{tool_name}] {status}"
    if detail:
        summary += f" | {detail}"

    return {**msg, "content": summary}

def manage_context(messages: list, checkpoint: Checkpoint) -> list:
    # Always refresh pinned summary + phase goal
    if len(messages) > 1:
        messages[1] = {"role": "user", "content": checkpoint.to_summary()}
    if len(messages) > 2:
        messages[2] = {"role": "user", "content": PHASE_GOALS[checkpoint.phase]}

    if len(messages) <= HISTORY_PIN + HISTORY_WINDOW:
        return messages

    pinned  = messages[:HISTORY_PIN]
    rolling = messages[HISTORY_PIN:]
    recent  = rolling[-HISTORY_WINDOW:]

    # Keep last RECENT_FULL messages untouched, compress everything older
    if len(recent) > RECENT_FULL:
        old    = [_compress_message(m) for m in recent[:-RECENT_FULL]]
        recent = old + recent[-RECENT_FULL:]

    pinned[1] = {"role": "user", "content": checkpoint.to_summary()}
    pinned[2] = {"role": "user", "content": PHASE_GOALS[checkpoint.phase]}

    return pinned + recent

def get_phase_transition_message(
    system_prompt: str,
    checkpoint: Checkpoint,
    new_phase: str,
) -> dict:
    spec = checkpoint.spec
    port = spec.get("assigned_port", 3000)
    lab_id = spec.get("lab_id", "unknown")

    phase_briefs = {
        AgentPhase.BUILD: (
            f"[BUILD PHASE]\n"
            f"Research is complete. Now write ALL required files for your lab.\n\n"
            f"Flag to embed in source: {spec.get('flag', '')}\n"
            f"Vulnerability: {spec.get('vuln_type', '')}\n\n"
            f"CRITICAL: The system has assigned host port {port} for your lab.\n"
            f"In docker-compose.yml, you MUST use `{port}:<your_internal_port>` for port mapping.\n\n"
            f"All tools are available — use web_search to verify package versions or Docker \n"
            f"image tags, check_syntax to validate code, read_file to review, etc.\n\n"
            f"IMPORTANT — WEB UI: Every user-facing endpoint MUST return HTML pages "
            f"(with inline CSS styling), NOT JSON. Include HTML forms for user input."
        ),
        AgentPhase.AUDIT: (
            f"[AUDIT PHASE]\n"
            f"All files written. Before deploying, verify the flag is NOT accidentally exposed.\n\n"
            f"Read ALL written source files using read_file and check:\n"
            f"  1. Flag is NOT in any static file served by the web server\n"
            f"  2. Flag is NOT in HTML comments, hidden form fields, or page source\n"
            f"  3. Flag is NOT in client-side JavaScript\n"
            f"  4. Flag is NOT returned by any endpoint without exploitation\n"
            f"  5. Flag is NOT leaked in error messages or debug output\n\n"
            f"Flag value: {spec.get('flag', '')}\n"
            f"If all checks pass, proceed directly to docker_build.\n"
            f"If any issue found, fix with write_file then proceed to docker_build."
        ),
        AgentPhase.DEPLOY: (
            f"[DEPLOY PHASE]\n"
            f"All files written. Build, deploy, and verify the lab.\n\n"
            f"CRITICAL: Host port {port} is assigned. docker-compose.yml MUST use `{port}:<container_port>`.\n\n"
            f"General deployment flow:\n"
            f"  docker_build → docker_up → wait_for_service → docker_logs → http_request → DONE\n\n"
            f"If ANY step fails, you have FULL ACCESS to every tool:\n"
            f"  • Research: web_search (look up Docker tags, error messages, correct versions)\n"
            f"  • Inspect:  docker_exec, docker_logs, read_file (see what's actually happening)\n"
            f"  • Diagnose: check_syntax, list_files (find issues in your workspace)\n"
            f"  • Fix:      write_file, patch_file (targeted repairs — not blind rewrites)\n"
            f"  • Verify:   run_bash, http_request (test your fixes)\n\n"
            f"Container name pattern: {lab_id}-<service_name>-1\n"
            f"(service_name comes from your docker-compose.yml)\n\n"
            f"Do NOT blindly rewrite files without understanding the error.\n"
            f"Do NOT attempt to exploit the vulnerability.\n"
            f"Files ready: {', '.join(checkpoint.built)}\n"
            + (f"\n⚠️ LAST ERROR: {checkpoint.errors[-1]}\n"
               if checkpoint.errors else
               f"\nNo previous errors. Proceed to docker_build.")
        ),
    }

    brief = phase_briefs.get(new_phase, f"[{new_phase.upper()} PHASE]")

    return {
        "role": "user",
        "content": f"=== PHASE TRANSITION COMPLETE: NOW IN {new_phase.upper()} PHASE ===\n\n{brief}\n\n"
                   f"Do NOT regenerate your overall plan. Your current plan remains active."
    }


# ── ReAct Agent ─────────────────────────────────────────────────────────────────

class ReActAgent:
    """
    Multi-phase tool-using agent for CTF lab generation.
    Stops at DEPLOY — no exploit or finalize phases.
    """

    def __init__(self, spec: dict, sandbox: DockerSandbox, workspace: str):
        self.spec       = spec
        self.sandbox    = sandbox
        self.workspace  = workspace
        self.lab_id     = spec.get("lab_id", "unknown")
        self.flag       = spec.get("flag", "")
        self.checkpoint = Checkpoint(spec)

        fs_set_workspace(workspace)
        docker_set_workspace(workspace)
        reporting_set_workspace(workspace)
        memory_set_spec(spec)

        # ── Workspace Intelligence Layer ──────────────────────────────────
        self.intelligence = WorkspaceIntelligence(workspace)

        self.skill_content = load_skill(spec.get("vuln_type", "")) if spec.get("vuln_type") else None
        self.system_prompt = render_system_prompt(spec, self.skill_content)

    def _initial_messages(self) -> list:
        vuln_label = self.spec.get("vuln_type") or "the vulnerability described in the writeup context"
        research_goal = (
            PHASE_GOALS["research"] if not self.skill_content
            else (
                "The skill blueprint above provides the vulnerability pattern. "
                "You may still use web_search to verify Docker image tags, package versions, "
                "or framework compatibility before writing files. All tools remain available."
            )
        )

        # ── Extract vuln_nature info from context (generalist mode) ────────
        vuln_nature_info = ""
        ctx = self.spec.get("context", {})
        if isinstance(ctx, dict):
            vuln_nature = ctx.get("vuln_nature", "")
            vulnerable_pkg = ctx.get("vulnerable_package", {})
            setup_instructions = ctx.get("setup_instructions", "")
            condensed = ctx.get("condensed_context", {})
            vuln_summary = ctx.get("vuln_summary", "")
            attack_vector = ctx.get("attack_vector", "")
            # Extract framework from tech_stack for framework-specific guidance
            ts = ctx.get("tech_stack", {})
            framework = ts.get("framework", "") if isinstance(ts, dict) else ""

            # ── Surface condensed_context prominently ──
            if condensed and isinstance(condensed, dict):
                vuln_nature_info += "\n── BUILD INSTRUCTIONS ──\n"
                for key, val in condensed.items():
                    if val:
                        label = key.replace("_", " ").title()
                        vuln_nature_info += f"• {label}: {val}\n"
                vuln_nature_info += "── END BUILD INSTRUCTIONS ──\n"

            if vuln_nature:
                vuln_nature_info += f"\nVulnerability nature: {vuln_nature}\n"
            if vulnerable_pkg and isinstance(vulnerable_pkg, dict):
                pkg_name = vulnerable_pkg.get("name", "")
                pkg_ver = vulnerable_pkg.get("vulnerable_version", "")
                pkg_note = vulnerable_pkg.get("note", "")
                if pkg_name:
                    vuln_nature_info += f"Vulnerable package: {pkg_name} {pkg_ver}\n"
                if pkg_note:
                    vuln_nature_info += f"Note: {pkg_note}\n"
            if setup_instructions:
                vuln_nature_info += f"Setup instructions: {setup_instructions}\n"
            if attack_vector:
                vuln_nature_info += f"Attack vector: {attack_vector}\n"

            # ── VERSION-BASED: Override research_goal with strict instructions ──
            if vuln_nature == "version_based" and vulnerable_pkg:
                pkg_name = vulnerable_pkg.get("name", "unknown")
                pkg_ver = vulnerable_pkg.get("vulnerable_version", "unknown")

                # Get detailed setup from condensed_context
                setup_detail = ""
                if condensed and isinstance(condensed, dict):
                    setup_detail = condensed.get("how_to_set_it_up", "")

                vuln_nature_info += (
                    f"\n🚨 CRITICAL: This is a VERSION-BASED vulnerability.\n"
                    f"The vulnerability exists IN {pkg_name}@{pkg_ver} itself.\n"
                    f"You do NOT need to write any custom vulnerable code.\n"
                    f"Your job is:\n"
                    f"  1. Install {pkg_name}@{pkg_ver} (use scaffolding for complex frameworks)\n"
                    f"  2. Create the minimal attack surface ({setup_instructions or 'see condensed_context'})\n"
                    f"  3. In Dockerfile: COPY flag.txt /flag.txt (at filesystem ROOT, not /app/)\n"
                    f"  4. The exploit will use the framework's own vulnerability to achieve RCE\n"
                )

                if setup_detail:
                    vuln_nature_info += f"\nDETAILED SETUP: {setup_detail}\n"

                # Framework-specific clarifications
                framework_lower = (framework or "").lower() if framework else ""
                if "react" in framework_lower or "next" in framework_lower or "next" in setup_instructions.lower():
                    vuln_nature_info += (
                        f"\n⚠️ NEXT.JS SPECIFIC REQUIREMENTS:\n"
                        f"- Server Actions use the 'use server' directive in a separate file (e.g., app/actions.ts)\n"
                        f"- The form MUST invoke the Server Action directly: action={{submitFn}}\n"
                        f"- Do NOT use API Routes (app/api/*/route.ts) — they bypass the vulnerable code path\n"
                        f"- The exploit targets React Flight Protocol deserialization in Server Actions\n"
                        f"- Example correct structure:\n"
                        f"    app/actions.ts: 'use server' + export async function submitData(formData)\n"
                        f"    app/page.tsx: import {{ submitData }} from './actions'; <form action={{submitData}}>\n"
                    )

                vuln_nature_info += (
                    f"\nDo NOT fall back to XSS, SQLi, or any other generic vulnerability.\n"
                    f"Do NOT create a plain Express app — use the correct framework.\n"
                )

        return [
            {"role": "system", "content": self.system_prompt},
            {"role": "user",   "content": self.checkpoint.to_summary()},
            {
                "role": "user",
                "content": (
                    f"Build a CTF lab for '{vuln_label}'. "
                    f"The flag is: {self.flag}\n"
                    f"{vuln_nature_info}\n"
                    f"{research_goal}"
                ),
            },
        ]

    def run(self) -> dict:
        """Run the multi-phase ReAct loop until DONE or max iterations."""
        messages       = self._initial_messages()
        last_phase     = AgentPhase.RESEARCH
        no_tool_count  = 0
        consecutive_writes = 0
        # Circuit breaker: track consecutive identical errors
        _last_error_sig    = None
        _identical_error_count = 0

        # ── Chat history log for debugging ─────────────────────────────────
        chat_log_path = os.path.join(self.workspace, "chat_history.log")
        def _chat_log(entry: str):
            try:
                with open(chat_log_path, "a", encoding="utf-8") as f:
                    f.write(f"\n{'='*60}\n{entry}\n")
            except Exception:
                pass


        for iteration in range(1, MAX_ITERATIONS + 1):
            pct = (iteration / MAX_ITERATIONS) * 100
            logger.info(
                f"[Agent] Iteration {iteration}/{MAX_ITERATIONS} ({pct:.0f}%) "
                f"— Phase: {self.checkpoint.phase}"
            )

            # ── Iteration budget warnings ─────────────────────────────────────
            if WARN_AT_80_PCT and iteration == int(MAX_ITERATIONS * 0.8):
                messages.append({
                    "role": "user",
                    "content": (
                        "⚠️ WARNING: 80% of iteration budget used. "
                        "If the lab is deployed and responding, call DONE immediately."
                    ),
                })

            if WARN_AT_97_PCT and iteration == int(MAX_ITERATIONS * 0.97):
                messages.append({
                    "role": "user",
                    "content": (
                        "🚨 CRITICAL: Only 3% iterations remaining! "
                        "Call DONE now or generation will be marked failed."
                    ),
                })

            # ── Phase transition: compact context ─────────────────────────────
            current_phase = self.checkpoint.phase

            # ── Syntax gate: block AUDIT/DEPLOY until syntax is clean ─────────
            if (current_phase in (AgentPhase.AUDIT, AgentPhase.DEPLOY)
                    and last_phase == AgentPhase.BUILD
                    and not self.checkpoint.syntax_validated):
                syntax_errors = self._run_syntax_gate()
                if syntax_errors:
                    # Stay in BUILD phase — don't allow transition
                    self.checkpoint.phase = AgentPhase.BUILD
                    current_phase = AgentPhase.BUILD
                    error_report = "\n".join(f"  ❌ {e}" for e in syntax_errors)
                    messages.append({
                        "role": "user",
                        "content": (
                            f"[AGENT GUIDANCE]\n"
                            f"⚠️ SYNTAX VALIDATION FAILED — fix these errors before deploying:\n"
                            f"{error_report}\n\n"
                            f"Use write_file to rewrite the broken file(s) with correct syntax, "
                            f"then the system will re-check automatically."
                        ),
                    })
                    logger.warning(f"[Agent] Syntax gate blocked transition: {len(syntax_errors)} error(s)")
                else:
                    self.checkpoint.syntax_validated = True
                    logger.info("[Agent] ✅ Syntax gate passed — all source files valid")

            if current_phase != last_phase and current_phase in (
                AgentPhase.BUILD, AgentPhase.AUDIT, AgentPhase.DEPLOY
            ):
                logger.info(f"[Agent] Phase transition: {last_phase} → {current_phase}")
                transition_msg = get_phase_transition_message(self.system_prompt, self.checkpoint, current_phase)
                messages.append(transition_msg)
                last_phase = current_phase

            # ── Inject workspace intelligence context ─────────────────────
            intel_ctx = self.intelligence.get_context_block()
            # Update the pinned checkpoint message to include workspace state
            if len(messages) > 1:
                base_summary = self.checkpoint.to_summary()
                messages[1] = {
                    "role": "user",
                    "content": f"{base_summary}\n\n{intel_ctx}",
                }

            # ── Context management ────────────────────────────────────────────
            messages = manage_context(messages, self.checkpoint)

            # ── LLM input debug ──────────────────────────────────────────────
            logger.debug(f"\n{'='*60}")
            logger.debug(f"[LLM INPUT] Iteration {iteration} — {len(messages)} messages")
            for i, m in enumerate(messages):
                preview = m.get("content", "")
                if len(preview) > 300:
                    preview = preview[:300] + "...[truncated]"
                logger.debug(f"  [{i}] {m['role'].upper()}: {preview}")
            logger.debug(f"{'='*60}")

            # ── LLM call ─────────────────────────────────────────────────────
            try:
                response = call_llm(
                    system_prompt=self.system_prompt,
                    user_prompt="",
                    temperature=0.3,
                    max_tokens=LLM_MAX_TOKENS,
                    conversation=messages,
                )
                logger.debug(f"[LLM OUTPUT] Iteration {iteration}:\n{response}")
            except Exception as e:
                logger.error(f"[Agent] LLM call failed: {e}")
                self.checkpoint.record_error(f"LLM error: {e}")
                messages.append({
                    "role": "user",
                    "content": f"LLM error: {e}. Please try again with your next tool call.",
                })
                continue

            if not response:
                logger.warning("[Agent] LLM returned empty response — nudging")
                no_tool_count += 1
                nudge = (
                    "Output ONE tool call only. No reasoning, no explanation. Just:\n"
                    "<tool>tool_name</tool>\n"
                    "<args>{\"key\": \"value\"}</args>"
                ) if no_tool_count >= 2 else "No response received. Please output a <tool> block."
                messages.append({"role": "user", "content": nudge})
                continue

            # ── Extract think content for logging ────────────────────────────
            think_match = re.search(r"<think>(.*?)</think>", response, flags=re.DOTALL)
            if think_match:
                think_summary = think_match.group(1).strip()[:200]
                logger.debug(f"[Agent] AI reasoning: {think_summary}...")

            clean_response = re.sub(r"<think>.*?</think>", "", response, flags=re.DOTALL).strip()
            messages.append({"role": "assistant", "content": clean_response[:16000] or response[:300]})

            # ── Extract generation plan from AI response (Component 1) ────
            self.intelligence.plan_tracker.try_extract_plan(clean_response)

# ── Parse ALL tool calls (from think-free text!) ──────────────────
            tool_calls = parse_all_tool_calls(clean_response)
            if not tool_calls:
                # Fallback: try single-call parser on think-free text
                t, a = parse_tool_call(clean_response)
                if t and (a or t.upper() == "DONE"):
                    tool_calls = [(t, a)]
                elif t:
                    # Tool name found but args parsing completely failed
                    logger.warning(f"[Agent] Tool '{t}' found but args parsing failed — giving guidance")
                    messages.append({
                        "role": "user",
                        "content": (
                            f"[AGENT GUIDANCE]\n"
                            f"⚠️ Your {t}() call FAILED — the JSON in <args> was malformed "
                            f"(likely due to complex HTML content with nested quotes).\n\n"
                            f"FIX: Split large files into parts:\n"
                            f"  1. write_file(path, SKELETON_CODE) — just the Python/JS logic, NO inline HTML\n"
                            f"  2. write_file(path_template, HTML_CONTENT) — HTML in a SEPARATE template file\n"
                            f"OR keep ALL content short and use single quotes in HTML attributes.\n\n"
                            f"Keep the <args> JSON simple and SHORT."
                        ),
                    })
                    _chat_log(f"[ITER {iteration}] PARSE FAILURE for {t} — guided LLM to split files")
                    continue

            _chat_log(f"[ITER {iteration}] LLM → {len(tool_calls)} tool call(s)\n{clean_response[:2000]}")

            if not tool_calls:
                no_tool_count += 1
                logger.warning(f"[Agent] No tool call in response (miss #{no_tool_count})")
                if no_tool_count >= 3:
                    messages.append({
                        "role": "user",
                        "content": (
                            f"[AGENT GUIDANCE]\n"
                            "You MUST output a tool call. Format:\n"
                            "<tool>tool_name</tool>\n"
                            "<args>{\"key\": \"value\"}</args>"
                        ),
                    })
                else:
                    messages.append({
                        "role": "user",
                        "content": "[AGENT GUIDANCE]\nPlease output a tool call using <tool></tool> and <args></args> tags.",
                    })
                continue

            no_tool_count = 0

            # ── Execute ALL tool calls in sequence ────────────────────────────
            should_continue = False  # flag to skip to next iteration
            for tool_name, args in tool_calls:
                logger.debug(f"[TOOL CALL] {tool_name}({json.dumps(args, indent=2)})")

                # ── DONE signal ───────────────────────────────────────────────
                if tool_name.upper() == "DONE":
                    cp = self.checkpoint
                    summary_text = args.get("summary", "")
                    
                    # Allow INFEASIBLE to bypass deploy gate — the AI is saying it's impossible
                    is_infeasible = "INFEASIBLE" in summary_text.upper()
                    if is_infeasible:
                        logger.info(f"[Agent] Lab marked INFEASIBLE after {iteration} iterations")
                        return {
                            "status":     "failed",
                            "lab_id":     self.lab_id,
                            "iterations": iteration,
                            "reason":     summary_text,
                            "summary":    summary_text,
                        }
                    
                    missing = []
                    if self.flag and not self._flag_exists_in_workspace():
                        missing.append(
                            f"flag '{self.flag}' not found in any workspace file — "
                            f"ensure the flag is embedded in your application source or a flag.txt file"
                        )
                    if not cp.docker_upped:
                        missing.append(
                            "The lab has NOT been deployed yet. "
                            "You must docker_build and docker_up before calling DONE."
                        )
                    elif not cp.logs_checked:
                        missing.append(
                            "docker_logs not called — verify no startup errors before declaring done"
                        )
                    if cp.docker_upped and not cp.http_confirmed:
                        missing.append(
                            f"http_request not called — confirm the service responds at "
                            f"http://localhost:{cp.port}/"
                        )
                    if missing:
                        logger.warning(f"[Agent] DONE rejected — missing steps: {missing}")
                        steps_text = "\n".join(f"  - {m}" for m in missing)
                        # Add context-aware advice
                        advice = ""
                        if not cp.docker_upped:
                            advice = (
                                "\n\nIf previous deploy attempts failed, diagnose the root cause "
                                "using any available tool (web_search, docker_logs, read_file, etc.) "
                                "rather than blindly retrying the same approach.\n"
                                "If you believe this lab is genuinely impossible to build, call "
                                'DONE with summary starting with "INFEASIBLE: ..." to exit.'
                            )
                        messages.append({
                            "role": "user",
                            "content": f"[AGENT GUIDANCE]\nDONE rejected. Complete these first:\n{steps_text}{advice}",
                        })
                        should_continue = True
                        break

                    logger.info(f"[Agent] ✅ Lab complete after {iteration} iterations!")
                    return {
                        "status":     "success",
                        "lab_id":     self.lab_id,
                        "iterations": iteration,
                        "summary":    args.get("summary", "Lab generated and deployed successfully."),
                    }

                # ── Ensure port in args matches assigned port ─────────────────
                assigned = self.spec.get("assigned_port", 3000)
                
                if tool_name == "write_file" and "docker-compose" in args.get("path", ""):
                    content = args.get("content", "")
                    _port_warned = getattr(self, '_port_warned', False)
                    if not _port_warned and f'"{assigned}:' not in content and f"'{assigned}:" not in content and f" {assigned}:" not in content:
                        self._port_warned = True
                        messages.append({
                            "role": "user",
                            "content": (
                                f"[AGENT GUIDANCE]\n"
                                f"⚠️ WARNING: Your docker-compose.yml doesn't seem to map "
                                f"the assigned port {assigned}. You MUST use '{assigned}:<internal_port>' "
                                f"in the ports section."
                            ),
                        })

                if tool_name in ("wait_for_service", "http_request") and "url" in args:
                    port_match = re.search(r":(\d+)(/|$)", args["url"])
                    if port_match and port_match.group(1) != str(assigned):
                        called_port = port_match.group(1)
                        err_msg = (
                            f"ERROR: You attempted to access port {called_port}. "
                            f"However, the system STRICTLY requires you to use assigned port {assigned}. "
                            f"You MUST map `{assigned}:<container_port>` in docker-compose.yml and use "
                            f"`http://localhost:{assigned}` for requests. "
                            f"If you changed the port in docker-compose.yml, revert it immediately to {assigned} "
                            f"using patch_file."
                        )
                        logger.warning(f"[Agent] Port override rejected: {called_port} != {assigned}")
                        messages.append({"role": "user", "content": f"[Observation]\n{err_msg}"})
                        should_continue = True
                        break

                # ── Cross-Reference Advisory before Build (Component 3) ────
                # NOTE: Advisory only — the AI is informed, not blocked.
                # If the cross-ref is correct, the actual build error will
                # confirm it. If it's a false positive, no harm done.
                _xref_advisory = ""
                if tool_name == "docker_build":
                    xref_issues = self.intelligence.xref.check_all()
                    if xref_issues:
                        _xref_advisory = (
                            "\n\n⚠️ CROSS-REFERENCE ADVISORY (pre-build):\n"
                            + "\n".join(f"  - {m}" for m in xref_issues)
                            + "\n(These may be false positives — check actual build output.)"
                        )
                        logger.info(f"[Agent] Cross-reference advisory: {xref_issues}")
                        _chat_log(f"[ITER {iteration}] docker_build xref advisory: {xref_issues}")

                # ── Inject lab_id into docker_up for auto-diagnosis ───────────
                if tool_name == "docker_up" and "lab_id" not in args:
                    args = {**args, "lab_id": self.lab_id}
 
                # ── Execute tool ──────────────────────────────────────────────
                logger.info(f"[Agent] Tool: {tool_name}({json.dumps(args)[:150]})")
                raw_output = execute_tool(tool_name, args, sandbox=self.sandbox)
                output     = truncate_output(tool_name, raw_output)
                logger.debug(f"[TOOL RESULT] {tool_name} → {output[:500]}")

                # Append cross-reference advisory to build output (informational)
                if _xref_advisory:
                    output += _xref_advisory
                    _xref_advisory = ""

                # ── Post-write intelligence (Components 3 & 4) ────────────
                if tool_name in ("write_file", "patch_file") and not output.startswith("ERROR"):
                    write_notices = self.intelligence.after_write_file(
                        args.get("path", "")
                    )
                    if write_notices:
                        output += f"\n\n{write_notices}"

                # ── Error enrichment (Component 6) + failure tracking (5) ─
                is_error = output.startswith("ERROR")
                if is_error:
                    # Enrich with workspace context + failure pattern guidance
                    output = self.intelligence.after_tool_error(
                        tool_name, output, args,
                    )
                else:
                    # Record success for failure detector state
                    self.intelligence.record_success(tool_name, args, output)


                # ── Update checkpoint & phase ─────────────────────────────────
                self._update_checkpoint(tool_name, args, output)
                self._detect_phase(tool_name, output)

                # ── Stall detector: consecutive writes without building ───────
                if tool_name in ("write_file", "append_file", "patch_file"):
                    consecutive_writes += 1
                    
                    # Track per-file rewrites across ALL phases (not just deploy)
                    if not is_error:
                        target_path = args.get("path", "")
                        _all_phase_rewrites = getattr(self, '_all_phase_rewrites', {})
                        _all_phase_rewrites[target_path] = _all_phase_rewrites.get(target_path, 0) + 1
                        self._all_phase_rewrites = _all_phase_rewrites
                        file_count = _all_phase_rewrites[target_path]
                        
                        # Fire warning if same file rewritten 4+ times in ANY phase
                        if file_count >= 4 and file_count % 3 == 1:  # fire at 4, 7, 10...
                            messages.append({
                                "role": "user",
                                "content": (
                                    f"[AGENT GUIDANCE]\n"
                                    f"⚠️ You've rewritten '{target_path}' {file_count} times. "
                                    f"STOP and reconsider your approach:\n"
                                    f"  • Is '{target_path}' actually the file that needs fixing?\n"
                                    f"  • Could the error be in a DIFFERENT file (e.g., Dockerfile, config)?\n"
                                    f"  • Did you try docker_build to test your changes?\n"
                                    f"  • Use docker_exec or docker_logs to see what's actually wrong.\n"
                                    f"Do NOT keep rewriting the same file without testing or diagnosing."
                                ),
                            })
                            logger.warning(f"[Agent] Same file '{target_path}' rewritten {file_count} times")
                    
                    if consecutive_writes >= 3 and self.checkpoint.phase == AgentPhase.DEPLOY:
                        # Track how many times the stall warning has fired
                        _stall_count = getattr(self, '_stall_fire_count', 0) + 1
                        self._stall_fire_count = _stall_count
                        
                        if _stall_count >= 3:
                            stall_msg = (
                                f"[AGENT GUIDANCE]\n This file has been rewritten {consecutive_writes} additional times without "
                                f"a successful deployment. The same approach has now failed {_stall_count} times. "
                                f"Continuing on this path is unlikely to produce a different result. "
                                f"If this lab cannot be built due to an unavailable dependency or environment "
                                f"constraint, DONE with INFEASIBLE is the appropriate action."
                            )
                        elif _stall_count >= 2:
                            stall_msg = (
                                f"[AGENT GUIDANCE]\n Files have been rewritten {consecutive_writes} more times without success "
                                f"(warning {_stall_count}). The current strategy is not converging. "
                                f"A fundamentally different approach — different base image, different "
                                f"framework version, or simplified architecture — is worth considering."
                            )
                        else:
                            stall_msg = (
                                f"[AGENT GUIDANCE]\n {consecutive_writes} file rewrites have occurred without a successful deploy. "
                                f"Rewriting without new diagnostic information does not change the outcome. "
                                f"Consider: docker_logs or docker_exec to see what is actually failing, "
                                f"web_search to verify the correct image tag or package version, "
                                f"or read_file to confirm what was actually written."
                            )
                        messages.append({"role": "user", "content": stall_msg})
                        logger.warning(f"[Agent] Stall detected (fire #{_stall_count}): {consecutive_writes} consecutive writes in deploy phase")
                        consecutive_writes = 0  # reset so it fires again if needed
                        
                    # Semantic circuit breaker for Dockerfile
                    if not is_error and tool_name == "write_file":
                        _file_rewrite_count = getattr(self.checkpoint, "_file_rewrite_count", {})
                        target_file = args.get("path", "")
                        _file_rewrite_count[target_file] = _file_rewrite_count.get(target_file, 0) + 1
                        self.checkpoint._file_rewrite_count = _file_rewrite_count
                        
                        # Get last build error for context
                        _last_build_err = ""
                        if self.checkpoint.errors:
                            _last_build_err = self.checkpoint.errors[-1][:200]
                        
                        if target_file == "Dockerfile" and _file_rewrite_count["Dockerfile"] >= 2:
                            messages.append({
                                "role": "user",
                                "content": (
                                    f"[AGENT GUIDANCE]\n"
                                    f"🚨 CIRCUIT BREAKER: Dockerfile rewritten {_file_rewrite_count['Dockerfile']} times. "
                                    f"Your current approach is not working.\n"
                                    + (f"Last error: {_last_build_err}\n\n" if _last_build_err else "\n")
                                    + f"STOP and choose the right recovery tool:\n"
                                    f"  • web_search — look up the correct Docker image tag or error fix\n"
                                    f"  • docker_exec — inspect what's inside the current container\n"
                                    f"  • docker_logs — read the exact error from the last build/run\n"
                                    f"  • read_file — review what you actually wrote\n"
                                    f"Do NOT rewrite Dockerfile again without diagnosing the actual problem first."
                                ),
                            })
                            _file_rewrite_count["Dockerfile"] = 0

                elif tool_name in ("docker_build", "docker_up"):
                    consecutive_writes = 0

                # ── Retry-before-rewrite advisory ────────────────────────────
                # If the last docker_up failed and AI is now rewriting compose/dockerfile
                # without first checking logs, add a lightweight note.
                if (
                    tool_name in ("write_file", "patch_file")
                    and not self.checkpoint.docker_upped
                    and self.checkpoint.docker_built
                ):
                    target = args.get("path", "")
                    is_compose_or_docker = any(
                        x in target.lower()
                        for x in ("docker-compose", "compose.yml", "compose.yaml", "dockerfile")
                    )
                    if is_compose_or_docker:
                        output += (
                            "\n\nNote: the previous docker_up failure may be a container "
                            "startup issue rather than a compose file issue. If you have not "
                            "yet checked docker_logs, that may provide more specific information "
                            "than modifying the compose file."
                        )
 
                # ── Feed observation back ─────────────────────────────────────
                messages.append({"role": "user", "content": f"[Observation]\n{output}"})
                _chat_log(f"[TOOL] {tool_name}({str(args)[:200]}) → {output[:500]}")

                # ── Post-tool guidance ────────────────────────────────────────
                if tool_name == "docker_up" and not output.lstrip().upper().startswith("ERROR"):
                    messages.append({
                        "role": "user",
                        "content": (
                            f"[AGENT GUIDANCE]\n"
                            f"docker_up succeeded. "
                            f"Now call wait_for_service(url=\"http://localhost:{assigned}\", timeout=30)."
                        ),
                    })

                if tool_name == "wait_for_service":
                    if output.startswith("OK:"):
                        messages.append({
                            "role": "user",
                            "content": (
                                "[AGENT GUIDANCE]\n"
                                "✅ Service is up! Complete these final steps:\n\n"
                                f"STEP 1: docker_logs(container='<name>', tail=50)\n"
                                f"STEP 2: http_request(url=\"http://localhost:{assigned}/\", method=\"GET\")\n"
                                "STEP 3: DONE\n\n"
                                "IMPORTANT: Do NOT rewrite any files at this point. Just verify and call DONE."
                            ),
                        })
                    elif "TIMEOUT" in output:
                        import subprocess as _sp
                        ps = _sp.run(
                            ["docker", "ps", "-a", "--filter", f"name={self.lab_id}",
                             "--format", "{{.Names}}"],
                            capture_output=True, text=True,
                        )
                        container_name = (
                            ps.stdout.strip().split("\n")[0]
                            if ps.stdout.strip() else f"{self.lab_id}-app-1"
                        )
                        messages.append({
                            "role": "user",
                            "content": (
                                f"[AGENT GUIDANCE]\n"
                                f"Service timed out. Diagnose using any tool that fits:\n"
                                f"  • docker_logs(container=\"{container_name}\", tail=50) — see startup errors\n"
                                f"  • docker_exec(container=\"{container_name}\", cmd=\"ls -la /app/\") — check file structure\n"
                                f"  • docker_exec(container=\"{container_name}\", cmd=\"cat <config_file>\") — inspect configs\n"
                                f"  • web_search — look up the error if you don't recognize it\n"
                                f"Analyze the error, then make a targeted fix. Do NOT blindly rewrite everything."
                            ),
                        })

                # Stop executing remaining tools if this one errored
                if is_error:
                    logger.warning(f"[Agent] Tool {tool_name} errored — stopping batch, waiting for LLM decision")

                    # ── Circuit breaker: detect repeated identical errors ──
                    error_sig = f"{tool_name}:{output[:80]}"
                    if error_sig == _last_error_sig:
                        _identical_error_count += 1
                        logger.warning(
                            f"[Agent] Same error repeated {_identical_error_count}/{MAX_IDENTICAL_ERRORS} times"
                        )
                        if _identical_error_count >= MAX_IDENTICAL_ERRORS:
                            messages.append({
                                "role": "user",
                                "content": (
                                    f"[AGENT GUIDANCE]\n"
                                    f"🚨 CIRCUIT BREAKER: The SAME error has occurred {_identical_error_count} times "
                                    f"in a row. Your current approach is fundamentally broken.\n\n"
                                    f"STOP and pick a different recovery strategy. All tools available:\n"
                                    f"  • Research: web_search (look up correct versions, alternative images, error fixes)\n"
                                    f"  • Inspect:  docker_exec, docker_logs, read_file (understand what's actually wrong)\n"
                                    f"  • Redesign: write_file with a COMPLETELY different approach (different base image, \n"
                                    f"    different framework, simpler architecture)\n\n"
                                    f"Do NOT repeat the same fix. Change your approach NOW."
                                ),
                            })
                            _identical_error_count = 0
                            _last_error_sig = None
                    else:
                        _last_error_sig = error_sig
                        _identical_error_count = 1

                    break  # Stop batch on error — let LLM decide next step
                else:
                    # Reset circuit breaker on success
                    _last_error_sig = None
                    _identical_error_count = 0

        logger.error(f"[Agent] Max iterations ({MAX_ITERATIONS}) reached.")
        return {
            "status":       "failed",
            "lab_id":       self.lab_id,
            "iterations":   MAX_ITERATIONS,
            "reason":       f"Max iterations ({MAX_ITERATIONS}) reached without completion.",
            "phase":        self.checkpoint.phase,
            "deployed":     self.checkpoint.deployed,
            "files_created": len(self.checkpoint.built),
        }

    # ── Helpers ──────────────────────────────────────────────────────────────────

    def _flag_exists_in_workspace(self) -> bool:
        """
        Background check: does the flag value appear in any source file
        in the workspace? No exploitation — just confirms it was embedded
        correctly during the build phase.
        """
        source_extensions = {
            ".js", ".py", ".sql", ".json", ".ts",
            ".rb", ".go", ".php", ".env", ".txt",
            ".yml", ".yaml", ".sh", ".xml", ".properties",
            ".toml", ".ini", ".jsx", ".tsx", ".java",
            ".html", ".ejs", ".pug", ".hbs",
        }
        try:
            workspace = Path(self.workspace)
            for f in workspace.rglob("*"):
                if f.is_file() and (f.suffix in source_extensions or f.name == "Dockerfile"):
                    try:
                        content = f.read_text(encoding="utf-8", errors="ignore")
                        if self.flag in content:
                            return True
                    except Exception:
                        pass
        except Exception:
            pass
        return False


    def _run_syntax_gate(self) -> list[str]:
        """
        Run syntax checks on all source files inside the sandbox container.
        Returns a list of error strings (empty = all clean).
        """
        if not self.sandbox or not self.sandbox.is_running:
            logger.warning("[Agent] Syntax gate skipped — sandbox not running")
            return []

        # Find all source files in /workspace (exclude node_modules, .git, etc.)
        find_cmd = (
            "find /workspace -maxdepth 3 -type f "
            "\\( -name '*.js' -o -name '*.py' -o -name '*.php' -o -name '*.json' -o -name '*.rb' \\) "
            "! -path '*/node_modules/*' ! -path '*/.git/*' ! -path '*/meta/*' "
            "2>/dev/null"
        )
        files_output = self.sandbox.execute_bash(find_cmd, timeout=10)

        if files_output.startswith("Error:") or not files_output.strip():
            logger.info("[Agent] Syntax gate: no source files found or find failed")
            return []

        errors = []
        for filepath in files_output.strip().split('\n'):
            filepath = filepath.strip()
            if not filepath or filepath.startswith("Error:"):
                continue

            # Determine file extension
            ext = filepath.rsplit('.', 1)[-1].lower() if '.' in filepath else ''

            check_cmd = None
            error_keywords = []

            if ext == 'js':
                # Skip JSX files — node --check cannot parse JSX syntax,
                # but JSX-in-.js is standard in Next.js/React projects.
                # Detect JSX by checking for common patterns.
                peek_cmd = f'head -30 "{filepath}" 2>/dev/null'
                peek = self.sandbox.execute_bash(peek_cmd, timeout=5).strip()
                is_jsx = any(marker in peek for marker in [
                    '<html', '<div', '<main', '<form', '<input', '<button',
                    '<style jsx', 'React', 'from "react"', "from 'react'",
                    'className=', 'onClick=', '{children}',
                ])
                # Also skip if file is inside app/ or pages/ of a Next.js project
                is_nextjs_route = '/app/' in filepath or '/pages/' in filepath
                if is_jsx or is_nextjs_route:
                    continue  # Next.js compiler handles these, node --check can't
                check_cmd = f'node --check "{filepath}" 2>&1'
                error_keywords = ['SyntaxError', 'Error:', 'Unexpected']
            elif ext == 'py':
                check_cmd = f'python3 -m py_compile "{filepath}" 2>&1'
                error_keywords = ['SyntaxError', 'Error', 'Invalid']
            elif ext == 'php':
                check_cmd = f'php -l "{filepath}" 2>&1'
                error_keywords = ['Parse error', 'syntax error', 'Fatal error']
            elif ext == 'json':
                # Skip package-lock.json (too large) and meta files
                basename = filepath.rsplit('/', 1)[-1] if '/' in filepath else filepath
                if basename in ('package-lock.json',):
                    continue
                check_cmd = (
                    f'python3 -c "import json; json.load(open(\'{filepath}\'))" 2>&1'
                )
                error_keywords = ['Error', 'json.decoder', 'Expecting']
            elif ext == 'rb':
                check_cmd = f'ruby -c "{filepath}" 2>&1'
                error_keywords = ['SyntaxError', 'syntax error']

            if not check_cmd:
                continue

            result = self.sandbox.execute_bash(check_cmd, timeout=10)
            result = result.strip()

            # Check if the output indicates an error
            has_error = any(kw.lower() in result.lower() for kw in error_keywords)

            # For node --check: empty output or "ok" means success
            # For python py_compile: empty output means success
            # For php -l: "No syntax errors" means success
            if ext == 'php' and 'no syntax errors' in result.lower():
                has_error = False
            if ext == 'rb' and result.strip().startswith('Syntax OK'):
                has_error = False

            if has_error:
                # Clean up the filepath for display (show relative to /workspace)
                display_path = filepath.replace('/workspace/', '')
                # Truncate long error messages
                error_msg = result[:300] if len(result) > 300 else result
                errors.append(f"{display_path}: {error_msg}")
                logger.warning(f"[Agent] Syntax error in {display_path}: {error_msg[:100]}")

        if errors:
            logger.warning(f"[Agent] Syntax gate found {len(errors)} error(s)")
        else:
            logger.info("[Agent] Syntax gate: all files passed")

        return errors

    def _update_checkpoint(self, tool_name: str, args: dict, output: str):
        """Update the milestone checkpoint from tool results."""
        is_error = output.lstrip().upper().startswith("ERROR")

        if tool_name in ("write_file", "patch_file"):
            path    = args.get("path", args.get("file_path", ""))
            content_val = args.get("content", "")
            if path:
                self.checkpoint.record_file(path, content_val)
            # Any file change resets syntax validation — must re-check
            if not is_error:
                self.checkpoint.syntax_validated = False
            # Bug 4 fix: any successful file write after deployment means the
            # running container has stale code — force a rebuild/restart cycle
            if not is_error and self.checkpoint.docker_upped:
                self.checkpoint.docker_built = False
                self.checkpoint.docker_upped = False
                self.checkpoint.logs_checked = False
                self.checkpoint.http_confirmed = False
                logger.info(
                    f"[Agent] File written after deploy — resetting docker flags "
                    f"(container has stale code, rebuild required)"
                )
            elif tool_name == "patch_file" and not is_error:
                # Even if not deployed yet, patch resets build state
                self.checkpoint.docker_built = False

        elif tool_name == "docker_build":
            if not is_error:
                self.checkpoint.docker_built = True
                logger.info("[Agent] ✅ docker_build succeeded")

        elif tool_name == "docker_up":
            if not is_error:
                self.checkpoint.docker_upped = True
                self.checkpoint.record_deployment(
                    port=self.spec.get("assigned_port", 3000)
                )
                # Reset log/http flags so they are re-checked for this new deploy
                self.checkpoint.logs_checked   = False
                self.checkpoint.http_confirmed = False

        elif tool_name == "wait_for_service":
            if output.startswith("OK:") or "ready" in output.lower() or "200" in output:
                self.checkpoint.record_deployment(
                    port=self.spec.get("assigned_port", 3000)
                )
                self.checkpoint.http_confirmed = True

        elif tool_name == "docker_logs":
            # Mark logs as checked regardless of content — agent decides what to do
            if self.checkpoint.deployed:
                self.checkpoint.logs_checked = True

        elif tool_name == "http_request":
            # Any non-error HTTP response after deployment confirms the endpoint
            if self.checkpoint.deployed and not is_error:
                self.checkpoint.http_confirmed = True

        if is_error and tool_name not in ("web_search",):
            self.checkpoint.record_error(f"{tool_name}: {output[:100]}")

    def _detect_phase(self, tool_name: str, output: str):
        """Auto-detect current phase from tool usage (forward-only)."""
        detected = PHASE_TRANSITIONS.get(tool_name)
        if not detected:
            return

        current     = self.checkpoint.phase
        phase_order = [AgentPhase.RESEARCH, AgentPhase.BUILD, AgentPhase.AUDIT, AgentPhase.DEPLOY]

        # When transitioning from BUILD to DEPLOY, insert AUDIT phase first
        if (current == AgentPhase.BUILD and detected == AgentPhase.DEPLOY
                and not self.checkpoint.audit_done):
            detected = AgentPhase.AUDIT

        if phase_order.index(detected) >= phase_order.index(current):
            if detected != current:
                logger.info(f"[Agent] Phase auto-detected: {current} → {detected}")
            self.checkpoint.phase = detected
