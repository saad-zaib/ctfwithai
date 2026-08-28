import sys, io
# Force UTF-8 stdout/stderr so emoji prints don't crash on Windows cp1252
if sys.platform == "win32":
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding="utf-8", errors="replace")
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding="utf-8", errors="replace")

import ast, json, os, re, threading, time, uuid, secrets, logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from dotenv import load_dotenv
import requests as http_requests
# Legacy nginx script import removed in favor of Traefik
# Load .env from the project root (one level up from core/)
load_dotenv(dotenv_path=Path(__file__).resolve().parents[1] / ".env")

logger = logging.getLogger(__name__)
_TOKEN_USAGE_LOCK = threading.Lock()
_TOKEN_USAGE_JSONL = Path(__file__).resolve().parents[1] / "logs" / "token_usage_requests.jsonl"

# ─────────────────────────────────────────────────────────────────────────────
# CONFIG
# ─────────────────────────────────────────────────────────────────────────────

USE_AZURE = os.getenv("USE_AZURE", "false").lower() == "true"
USE_AWS = os.getenv("USE_AWS", "false").lower() == "true"

if USE_AZURE and USE_AWS:
    raise ValueError("Configuration Error: Cannot set both USE_AZURE and USE_AWS to true.")
if not USE_AZURE and not USE_AWS:
    raise ValueError("Configuration Error: Set exactly one provider: USE_AZURE=true or USE_AWS=true.")

if USE_AZURE:
    LLM_PROVIDER = "azure"
    LLM_MODEL = os.getenv("AZURE_LLM_MODEL", "azure/gpt-4o")
else:
    LLM_PROVIDER = "aws"
    LLM_MODEL = os.getenv("AWS_LLM_MODEL", "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0")

LLM_TIMEOUT_SEC = float(os.getenv("LLM_TIMEOUT", "25"))
LLM_MAX_RETRIES = int(os.getenv("LLM_MAX_RETRIES", "3"))
AI1_MAX_OUTPUT_TOKENS = int(os.getenv("AI1_MAX_OUTPUT_TOKENS", "3000"))
AI1_HISTORY_WINDOW = int(os.getenv("AI1_HISTORY_WINDOW", "20"))
SCRAPE_LIMIT_WITH_CODE = int(os.getenv("SCRAPE_LIMIT_WITH_CODE", "40000"))
SCRAPE_LIMIT_NO_CODE = int(os.getenv("SCRAPE_LIMIT_NO_CODE", "20000"))
ENGINE_SOURCE_CONTEXT_CHARS = int(os.getenv("ENGINE_SOURCE_CONTEXT_CHARS", "30000"))

AZURE_API_KEY = os.getenv("AZURE_API_KEY", "")
AZURE_API_BASE = os.getenv("AZURE_API_BASE", "")
AZURE_API_VERSION = os.getenv("AZURE_API_VERSION", "2024-02-15-preview")

AWS_ACCESS_KEY_ID = os.getenv("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY", "")
AWS_REGION_NAME = os.getenv("AWS_REGION_NAME", "us-east-1")

# Remote CTF Engine URL
CTF_ENGINE_URL = os.environ.get("CTF_ENGINE_URL", "http://127.0.0.1:9001")

# Public host used in ready-notification links
_SERVER_HOST = os.environ.get("SERVER_HOST", "http://localhost").rstrip("/")

def _short_lab_name(raw: str) -> str:
    """Trim a verbose vuln_summary to a short, readable lab name (max 40 chars)."""
    if not raw:
        return "Custom Lab"
    # Strip leading/trailing whitespace and truncate at first sentence boundary or comma
    name = raw.strip()
    for sep in ('.', ',', ';', ' - ', ' — ', ' through ', ' allowing ', ' via ', ' using ', ' in '):
        if sep in name:
            name = name[:name.index(sep)]
    # Hard cap at 40 chars, break at word boundary
    if len(name) > 40:
        name = name[:40].rsplit(' ', 1)[0]
    return name.strip() or raw[:40].strip()

def _detect_urls(text: str) -> list[str]:
    """Extract HTTP/HTTPS URLs from a user message."""
    import re
    return re.findall(r'https?://[^\s<>"\')\]]+', text)

def _classify_snippet_context(pre_tag) -> str:
    """Look at text near a <pre> tag to decide if it's vulnerable or patched code.
    
    Checks: the preceding sibling elements (paragraphs, headings, list items)
    for keywords indicating whether this snippet is the vulnerable version
    or the patched/fixed version.
    
    Returns: 'VULNERABLE', 'PATCHED', or 'UNKNOWN'
    """
    PATCH_KEYWORDS = {
        "fix", "fixed", "patch", "patched", "secure", "secured",
        "remediat", "mitigat", "safe", "sanitiz", "escap",
        "updated", "upgrade", "protect", "harden", "防",
        "recommend", "should use", "correct way", "proper way",
        "after the fix", "resolved", "solution",
    }
    VULN_KEYWORDS = {
        "vulnerab", "exploit", "attack", "malicious", "payload",
        "proof of concept", "poc", "unsafe", "danger", "flaw",
        "before the fix", "crafted", "inject", "rce", "remote code",
        "the bug", "the issue", "affected", "insecure",
    }
    
    # Gather surrounding text: walk backwards through siblings + parent
    context_parts = []
    for sib in pre_tag.previous_siblings:
        if hasattr(sib, 'get_text'):
            t = sib.get_text(strip=True)
            if t:
                context_parts.append(t)
                if len(context_parts) >= 3:
                    break
    # Also check the parent's heading if any
    parent = pre_tag.parent
    if parent:
        heading = parent.find_previous(["h1", "h2", "h3", "h4", "h5", "h6"])
        if heading:
            context_parts.append(heading.get_text(strip=True))
    
    context_text = " ".join(context_parts).lower()
    
    patch_score = sum(1 for kw in PATCH_KEYWORDS if kw in context_text)
    vuln_score = sum(1 for kw in VULN_KEYWORDS if kw in context_text)
    
    if patch_score > vuln_score and patch_score >= 1:
        return "PATCHED"
    elif vuln_score > patch_score and vuln_score >= 1:
        return "VULNERABLE"
    
    # Default to treating it as vulnerable PoC code if we aren't sure
    return "VULNERABLE"


def _fetch_url_content(url: str) -> str | None:
    """Scrape a writeup URL using BeautifulSoup.
    
    Highlights code snippets and classifies each as VULNERABLE or PATCHED
    by examining surrounding article text for contextual keywords.
    """
    try:
        from bs4 import BeautifulSoup
        resp = http_requests.get(url, timeout=15, headers={
            "User-Agent": "Mozilla/5.0 (compatible; VulnAI/1.0)"
        })
        if resp.status_code != 200:
            logger.warning(f"[SCRAPE] HTTP {resp.status_code} on {url}")
            return None
        soup = BeautifulSoup(resp.text, "html.parser")
        for tag in soup(["script", "style", "nav", "footer", "header"]):
            tag.decompose()
            
        # Extract, classify, and format code blocks prominently
        code_found = False
        snippet_idx = 1
        vuln_count = 0
        patch_count = 0
        for pre_tag in soup.find_all("pre"):
            code_text = pre_tag.get_text(separator="\n", strip=True)
            if code_text and len(code_text) > 15:
                code_found = True
                classification = _classify_snippet_context(pre_tag)
                
                if classification == "PATCHED":
                    patch_count += 1
                    label = f"=== CODE SNIPPET {snippet_idx} [⚠️ PATCHED/FIXED VERSION — DO NOT USE THIS] ==="
                    end_label = "=== END PATCHED SNIPPET (IGNORE THIS CODE) ==="
                elif classification == "VULNERABLE":
                    vuln_count += 1
                    label = f"=== CODE SNIPPET {snippet_idx} [🎯 VULNERABLE VERSION — USE THIS] ==="
                    end_label = "=== END VULNERABLE SNIPPET ==="
                else:
                    label = f"=== CODE SNIPPET {snippet_idx} ==="
                    end_label = "=== END CODE SNIPPET ==="
                
                new_str = soup.new_string(f"\n\n\n{label}\n{code_text}\n{end_label}\n\n\n")
                pre_tag.replace_with(new_str)
                snippet_idx += 1
                
        content = soup.find("article") or soup.find("main") or soup.find("body")
        text = content.get_text(separator="\n", strip=True) if content else ""
        if not text:
            logger.warning(f"[SCRAPE] Empty content on {url}")
            return None
            
        final_limit = SCRAPE_LIMIT_WITH_CODE if code_found else SCRAPE_LIMIT_NO_CODE
        logger.info(f"[SCRAPE] Scraped {url} (len:{len(text)}, snippets:{snippet_idx-1}, vuln:{vuln_count}, patched:{patch_count})")
        return text[:final_limit]
    except Exception as e:
        import traceback
        logger.error(f"[SCRAPE] Exception on {url}: {e}\n{traceback.format_exc()}")
        return None

def _build_messages_for_llm(system_prompt: str, history: list[tuple[str, str]], message: str) -> list[dict]:
    """Build LLM messages with stronger conversation continuity."""
    messages_list = [{"role": "system", "content": system_prompt}]
    for user_msg, bot_msg in history[-max(1, AI1_HISTORY_WINDOW):]:
        if user_msg:
            messages_list.append({"role": "user", "content": user_msg})
        if bot_msg:
            bot_visible = re.sub(r'<REQS>.*?</REQS>', '', bot_msg, flags=re.DOTALL).strip()
            if bot_visible:
                messages_list.append({"role": "assistant", "content": bot_visible})

    messages_list.append({"role": "user", "content": message})
    return messages_list


def _fuzzy_get(d: dict, *candidates, default=None):
    """Try multiple key name variations, return the first match."""
    if not isinstance(d, dict):
        return default
    for key in candidates:
        if key in d:
            return d[key]
    return default


def _parse_reqs_block(raw: str) -> Optional[dict]:
    """Best-effort parser for <REQS> payloads emitted by the model."""
    text = (raw or "").strip()
    if not text:
        return None

    try:
        data = json.loads(text)
        return data if isinstance(data, dict) else None
    except Exception:
        pass

    # Fallback: use json_repair to handle unescaped quotes inside string values
    # (common when the LLM includes SQL/code snippets with raw double-quote chars).
    try:
        import json_repair
        data = json_repair.repair_json(text, return_objects=True)
        if isinstance(data, dict) and data:
            return data
    except Exception:
        pass

    # Last-resort fallback for near-JSON (single quotes / Python booleans / trailing commas).
    try:
        py_like = re.sub(r"\btrue\b", "True", text, flags=re.IGNORECASE)
        py_like = re.sub(r"\bfalse\b", "False", py_like, flags=re.IGNORECASE)
        py_like = re.sub(r"\bnull\b", "None", py_like, flags=re.IGNORECASE)
        py_like = re.sub(r",\s*([}\]])", r"\1", py_like)
        data = ast.literal_eval(py_like)
        return data if isinstance(data, dict) else None
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# STARTUP
# ─────────────────────────────────────────────────────────────────────────────

def _ensure_azure_env() -> None:
    if AZURE_API_KEY and "AZURE_API_KEY" not in os.environ:
        os.environ["AZURE_API_KEY"] = AZURE_API_KEY
    if AZURE_API_BASE and "AZURE_API_BASE" not in os.environ:
        os.environ["AZURE_API_BASE"] = AZURE_API_BASE
    if AZURE_API_VERSION and "AZURE_API_VERSION" not in os.environ:
        os.environ["AZURE_API_VERSION"] = AZURE_API_VERSION


def _ensure_aws_env() -> None:
    if AWS_ACCESS_KEY_ID and "AWS_ACCESS_KEY_ID" not in os.environ:
        os.environ["AWS_ACCESS_KEY_ID"] = AWS_ACCESS_KEY_ID
    if AWS_SECRET_ACCESS_KEY and "AWS_SECRET_ACCESS_KEY" not in os.environ:
        os.environ["AWS_SECRET_ACCESS_KEY"] = AWS_SECRET_ACCESS_KEY
    if AWS_REGION_NAME and "AWS_REGION_NAME" not in os.environ:
        os.environ["AWS_REGION_NAME"] = AWS_REGION_NAME


def _validate_llm_provider_config() -> None:
    if LLM_PROVIDER == "azure":
        missing = []
        if not AZURE_API_KEY:
            missing.append("AZURE_API_KEY")
        if not AZURE_API_BASE:
            missing.append("AZURE_API_BASE")
        if missing:
            raise RuntimeError(
                f"Azure configuration incomplete: missing {', '.join(missing)}"
            )
    elif LLM_PROVIDER == "aws":
        if not AWS_REGION_NAME:
            raise RuntimeError("AWS configuration incomplete: missing AWS_REGION_NAME")


def _is_retryable_provider_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    keywords = (
        "rate limit",
        "429",
        "throttl",
        "too many requests",
        "timeout",
        "timed out",
        "temporar",
        "service unavailable",
        "internal server error",
    )
    return any(k in msg for k in keywords)


def _call_llm_with_retry(
    *,
    model: str,
    messages: list[dict],
    temperature: float,
    max_tokens: int,
    session_id: str = "default",
    request_id: Optional[str] = None,
):
    import litellm
    from litellm import completion

    if LLM_PROVIDER == "azure":
        litellm.drop_params = True
        _ensure_azure_env()
    else:
        _ensure_aws_env()

    kwargs = {
        "model": model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "timeout": LLM_TIMEOUT_SEC,
    }

    last_exc: Optional[Exception] = None
    for attempt in range(LLM_MAX_RETRIES + 1):
        try:
            response = completion(**kwargs)
            _log_token_usage_from_response(
                response,
                model,
                session_id=session_id,
                request_id=request_id,
            )
            return response
        except Exception as exc:
            last_exc = exc
            if attempt >= LLM_MAX_RETRIES or not _is_retryable_provider_error(exc):
                raise
            backoff = min(8, 2 ** (attempt + 1))
            logger.warning(
                f"[LLM:{LLM_PROVIDER}] transient failure "
                f"(attempt {attempt + 1}/{LLM_MAX_RETRIES + 1}): {exc}; retrying in {backoff}s"
            )
            time.sleep(backoff)

    raise RuntimeError(f"{LLM_PROVIDER} request failed unexpectedly.") from last_exc


def _get_user_skill_context(user_id: str) -> str:
    """Fetch user's skill scores and recent solves. Returns a short context string for the system prompt."""
    if not user_id or user_id.startswith("session_"):
        return ""
    try:
        from database import get_db
        db = get_db()
        solves = db.get_user_solves(user_id, limit=200)
        if not solves:
            # flag_submissions may be empty for users whose solves predate the audit log.
            # Fall back to machines_solved on the users table to avoid false "beginner" label.
            user_row = db.get_user(user_id) or {}
            machines_solved = int(user_row.get("machines_solved") or 0)
            if machines_solved >= 10:
                fallback_level = "advanced"
                fallback_suggestions = (
                    "a deserialization or SSRF lab (hard difficulty) to push their limits, "
                    "or a JWT algorithm confusion bypass (hard)"
                )
            elif machines_solved >= 3:
                fallback_level = "intermediate"
                fallback_suggestions = (
                    "a command injection lab (medium difficulty), "
                    "an IDOR access control bypass (medium), "
                    "or an XXE injection challenge (medium)"
                )
            else:
                fallback_level = "beginner"
                fallback_suggestions = (
                    "a SQL injection lab (easy difficulty), "
                    "an XSS reflected challenge (easy), "
                    "or a JWT authentication bypass (easy)"
                )
            return (
                f"== USER SKILL CONTEXT ==\n"
                f"Overall level: {fallback_level} ({machines_solved} labs solved — detailed category breakdown unavailable)\n"
                f"Skill scores by category: none on record\n"
                f"Recently practiced: none on record\n\n"
                f"ADAPTIVE BEHAVIOR RULES (follow these exactly):\n"
                f"- PROACTIVE SUGGESTIONS: When the user greets you or says hello, hi, hey, etc. — "
                f"after a warm one-sentence greeting, suggest 2-3 labs suited to a {fallback_level} hacker. "
                f"Good suggestions for this user: {fallback_suggestions}. "
                f"Keep it short and friendly — do NOT explain the vulnerabilities unless asked.\n"
                f"- NEVER block or refuse based on skill level. You are an advisor, not a gatekeeper.\n"
            )

        # Enrich solves with category/difficulty from generated_machines table
        machine_ids = list({s["machine_id"] for s in solves if s.get("machine_id")})
        machine_meta = {}
        for mid in machine_ids:
            m = db.get_generated_machine(mid)
            if m:
                machine_meta[mid] = m

        # Build enriched solve list with real metadata
        enriched = []
        for s in solves:
            mid = s.get("machine_id", "")
            m = machine_meta.get(mid, {})
            enriched.append({
                "machine_id": mid,
                "cve_id":     m.get("cve_id") or mid,
                "category":   (m.get("service_name") or s.get("category") or "web").lower(),
                "difficulty":  (m.get("difficulty") or s.get("difficulty") or "medium").lower(),
            })

        # Compute category skill scores
        from collections import defaultdict
        cat_data = defaultdict(lambda: {"easy": 0, "medium": 0, "hard": 0})
        for s in enriched:
            cat  = s["category"]
            diff = s["difficulty"]
            if diff in ("easy", "medium", "hard"):
                cat_data[cat][diff] += 1

        skills = {}
        for cat, counts in cat_data.items():
            raw = counts["easy"] * 1 + counts["medium"] * 2 + counts["hard"] * 3
            skills[cat] = min(100, int(raw / 0.6))

        total_solves = len(enriched)
        hard_count   = sum(1 for s in enriched if s["difficulty"] == "hard")
        medium_count = sum(1 for s in enriched if s["difficulty"] == "medium")

        if hard_count >= 5 or total_solves >= 20:
            overall = "advanced"
        elif medium_count >= 3 or total_solves >= 5:
            overall = "intermediate"
        else:
            overall = "beginner"

        skill_lines = ", ".join(f"{cat}: {score}/100" for cat, score in sorted(skills.items(), key=lambda x: -x[1])) or "no category data yet"
        recent_cats = list(dict.fromkeys(s["category"] for s in enriched[:5]))

        # Build a human-readable list of solved labs for direct "what have I solved" questions
        solved_labs_list = "; ".join(
            f"{s['cve_id']} ({s['category']}, {s['difficulty']})"
            for s in enriched
        ) or "none on record"

        # Pick 2 suggestion categories: weakest unseen + strongest seen for variety
        practiced_set = set(recent_cats)
        all_cats = list(skills.keys())
        unseen_cats = [c for c in all_cats if c not in practiced_set]
        weak_cat = min(skills, key=skills.get) if skills else "web"
        strong_cat = max(skills, key=skills.get) if skills else "crypto"

        if overall == "beginner":
            suggestion_a = weak_cat if weak_cat not in practiced_set else (unseen_cats[0] if unseen_cats else weak_cat)
            suggestion_b = "sql injection" if "sql" not in weak_cat else "xss"
            difficulty_hint = "easy"
        elif overall == "intermediate":
            suggestion_a = weak_cat
            suggestion_b = strong_cat if strong_cat != weak_cat else "command injection"
            difficulty_hint = "medium"
        else:
            suggestion_a = weak_cat
            suggestion_b = "deserialization" if "deserial" not in str(skills) else "ssrf"
            difficulty_hint = "hard"

        return (
            f"== USER SKILL CONTEXT ==\n"
            f"Overall level: {overall} ({total_solves} labs solved, {hard_count} hard)\n"
            f"Skill scores by category: {skill_lines}\n"
            f"Recently practiced: {', '.join(recent_cats) if recent_cats else 'none'}\n"
            f"Labs solved so far: {solved_labs_list}\n\n"
            f"ADAPTIVE BEHAVIOR RULES (follow these exactly):\n"
            f"- WHAT HAVE I SOLVED: If the user asks what labs they have solved, what their history is, or what they have practiced — "
            f"answer directly and specifically using the 'Labs solved so far' list above. Name the actual lab titles and categories. Do NOT say you don't have the breakdown.\n"
            f"- PROACTIVE SUGGESTIONS: When the user greets you or says hello, hi, hey, what's up, etc. — "
            f"after a warm one-sentence greeting, immediately suggest 2-3 specific vulnerability labs tailored to their skill level. "
            f"For example: 'Based on your history, you might enjoy a {suggestion_a} lab at {difficulty_hint} difficulty, "
            f"or a {suggestion_b} challenge to sharpen a different area. What sounds good, or do you have something else in mind?' "
            f"Keep the suggestions short and conversational — do NOT explain the vulnerabilities unless asked.\n"
            f"- You MAY mention the user's skill level ONCE if they ask for something outside their current level, as a friendly heads-up with a recommendation.\n"
            f"- Example: 'Based on your history you are at {overall} level — I would suggest [X] instead, but if you want to go with [their choice] I am totally on board.'\n"
            f"- If the user confirms they want to proceed with their original choice, DO NOT mention their skill level again. Just build what they asked for.\n"
            f"- NEVER block or refuse based on skill level. You are an advisor, not a gatekeeper.\n"
            f"- If the user is asking about a category they have already practiced (see recently practiced above), skip the suggestion entirely.\n"
        )
    except Exception:
        return ""


def _load_system_prompt(known_reqs: dict, is_ready: bool, url_context: str, user_context: str = "") -> str:
    """Load VulnAI system prompt from file and interpolate variables.
    
    Args:
        known_reqs: Dictionary of collected requirements
        is_ready: Boolean indicating if requirements are complete
        url_context: Scraped URL content or empty string
        
    Returns:
        Formatted system prompt string
        
    Raises:
        FileNotFoundError: If prompt file doesn't exist
        ValueError: If template interpolation fails
    """
    prompt_path = Path(__file__).resolve().parents[1] / "prompts" / "vulnai_system_prompt.txt"
    
    try:
        with open(prompt_path, 'r', encoding='utf-8') as f:
            template = f.read()
    except FileNotFoundError:
        raise FileNotFoundError(
            f"VulnAI system prompt not found at: {prompt_path}\n"
            f"Please create the file with the system prompt content."
        )
    
    try:
        # Perform f-string interpolation
        rendered = eval(f'f"""{template}"""')
        if user_context:
            rendered = rendered + "\n\n" + user_context
        return rendered
    except Exception as e:
        raise ValueError(f"Failed to interpolate prompt template: {e}")


def _log_token_usage(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    total_tokens: int,
    *,
    session_id: str = "default",
    request_id: Optional[str] = None,
) -> None:
    """Log token usage to persistent file.
    
    Args:
        model: Model name used for the request
        prompt_tokens: Number of tokens in the prompt
        completion_tokens: Number of tokens in the completion
        total_tokens: Total tokens consumed
        
    Returns:
        None
        
    Side Effects:
        Appends log entry to logs/token_usage.txt
        Creates log file if it doesn't exist
        Logs errors to stderr on failure
    """
    try:
        log_path = Path(__file__).resolve().parents[1] / "logs" / "token_usage.txt"
        
        # Create directory if needed
        log_path.parent.mkdir(parents=True, exist_ok=True)
        
        # Normalize values and ensure total is coherent.
        prompt_tokens = int(prompt_tokens or 0)
        completion_tokens = int(completion_tokens or 0)
        total_tokens = int(total_tokens or (prompt_tokens + completion_tokens))
        if total_tokens == 0 and (prompt_tokens or completion_tokens):
            total_tokens = prompt_tokens + completion_tokens
        
        # Format log entry with explicit token labels for easier reading.
        timestamp = datetime.now(timezone.utc).isoformat()
        header = "TIMESTAMP_UTC | MODEL | INPUT_TOKENS | OUTPUT_TOKENS | TOTAL_TOKENS\n"
        log_entry = (
            f"{timestamp} | {model} | "
            f"{prompt_tokens:,} | {completion_tokens:,} | {total_tokens:,}\n"
        )
        
        # Add header once for new/empty files, then append entries.
        with _TOKEN_USAGE_LOCK:
            with open(log_path, 'a', encoding='utf-8') as f:
                if log_path.stat().st_size == 0:
                    f.write(header)
                f.write(log_entry)

            # Structured per-request log for API consumption and session aggregation.
            _TOKEN_USAGE_JSONL.parent.mkdir(parents=True, exist_ok=True)
            record = {
                "timestamp_utc": timestamp,
                "model": model,
                "session_id": session_id or "default",
                "request_id": request_id,
                "input_tokens": prompt_tokens,
                "output_tokens": completion_tokens,
                "total_tokens": total_tokens,
            }
            with open(_TOKEN_USAGE_JSONL, 'a', encoding='utf-8') as jf:
                jf.write(json.dumps(record, ensure_ascii=True) + "\n")
    except Exception as e:
        sys.stderr.write(f"[TOKEN] Failed to log usage: {e}\n")

    # Best-effort DB accounting for billing/quota enforcement.
    try:
        if session_id and request_id and session_id != "default":
            from database import get_db
            usage_db = get_db()
            usage_db.record_token_usage(
                request_id=request_id,
                user_id=str(session_id),
                model=model,
                input_tokens=prompt_tokens,
                output_tokens=completion_tokens,
                total_tokens=total_tokens,
            )
    except Exception as e:
        logger.warning(f"[TOKEN] DB usage logging skipped: {e}")


def _log_token_usage_from_response(
    response,
    model: str,
    *,
    session_id: str = "default",
    request_id: Optional[str] = None,
) -> None:
    """Extract usage from response and log it.
    
    Args:
        response: Provider response object
        model: Model name used for the request
        
    Returns:
        None
        
    Side Effects:
        Calls _log_token_usage() with extracted or zero values
        Logs warnings/errors if metadata missing or extraction fails
    """
    try:
        usage = response.usage
        if usage:
            _log_token_usage(
                model=model,
                prompt_tokens=usage.prompt_tokens,
                completion_tokens=usage.completion_tokens,
                total_tokens=usage.total_tokens,
                session_id=session_id,
                request_id=request_id,
            )
        else:
            logger.warning("[TOKEN] No usage metadata in response")
            _log_token_usage(
                model=model,
                prompt_tokens=0,
                completion_tokens=0,
                total_tokens=0,
                session_id=session_id,
                request_id=request_id,
            )
    except Exception as e:
        logger.error(f"[TOKEN] Failed to log token usage: {e}")


def _read_token_usage_rows() -> list[dict]:
    """Read structured per-request token usage rows from JSONL log."""
    if not _TOKEN_USAGE_JSONL.exists():
        return []
    rows: list[dict] = []
    try:
        with open(_TOKEN_USAGE_JSONL, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                    if isinstance(row, dict):
                        rows.append(row)
                except json.JSONDecodeError:
                    continue
    except Exception as e:
        logger.error(f"[TOKEN] Failed reading structured token logs: {e}")
    return rows


_validate_llm_provider_config()
print(f"✅ LLM provider ready: {LLM_PROVIDER} ({LLM_MODEL})")

# Check CTF Engine connectivity on startup
try:
    _health = http_requests.get(f"{CTF_ENGINE_URL}/health", timeout=5)
    if _health.status_code == 200:
        print(f"✅ CTF Engine connected: {CTF_ENGINE_URL}")
    else:
        print(f"⚠️  CTF Engine returned status {_health.status_code}")
except Exception as e:
    print(f"⚠️  CTF Engine not reachable: {e} — will retry on first request")


def _recover_orphaned_jobs() -> None:
    """
    Called once at startup. Scans the engine's active lab registry for labs
    that completed (or failed) while the backend was down and never got
    registered in MySQL. Re-runs _register_in_mysql for each orphan.
    """
    try:
        db_search_paths = [
            Path(__file__).resolve().parent,
            Path(__file__).resolve().parents[1],
            Path(__file__).resolve().parents[1] / "web" / "database",
        ]
        for p in db_search_paths:
            if (p / "database.py").exists() and str(p) not in sys.path:
                sys.path.insert(0, str(p))
                break
        from database import get_db
        db = get_db()

        # Pull all jobs from the engine
        r = http_requests.get(f"{CTF_ENGINE_URL}/jobs", timeout=10)
        if r.status_code != 200:
            return
        jobs_data = r.json()
        # Engine returns {"jobs": [...]} or a list
        jobs = jobs_data.get("jobs", jobs_data) if isinstance(jobs_data, dict) else jobs_data
        if not isinstance(jobs, list):
            return

        for job in jobs:
            job_id  = job.get("job_id") or job.get("id", "")
            lab_id  = job.get("lab_id", job_id)
            user_id = job.get("user_id", "")
            status  = job.get("status", "unknown")
            if not lab_id:
                continue

            machine_id = f"engine_{lab_id}"

            # Already registered? Skip.
            existing = db.get_generated_machine(machine_id)
            if existing:
                continue

            # Not in DB — fetch full job details
            job_resp = http_requests.get(f"{CTF_ENGINE_URL}/jobs/{job_id or lab_id}", timeout=10)
            if job_resp.status_code != 200:
                continue
            job_data = job_resp.json()
            status   = job_data.get("status", "unknown")

            # user_id may be missing from older engine job records; fall back to
            # the engine's lab registry which always stores it correctly.
            if not user_id:
                user_id = job_data.get("user_id", "")
            if not user_id:
                try:
                    reg_resp = http_requests.get(f"{CTF_ENGINE_URL}/lab/{lab_id}", timeout=10)
                    if reg_resp.status_code == 200:
                        user_id = reg_resp.json().get("user_id", "")
                except Exception:
                    pass

            if status == "done" and user_id:
                print(f"[RECOVERY] 🔄 Orphaned completed job: {lab_id} (user={user_id}) — registering now")
                result  = job_data.get("result", {}) or {}
                requirements = {
                    "flag":          result.get("flag") or "CTF{UNKNOWN}",
                    "vuln_category": result.get("category", "injection"),
                    "vuln_summary":  result.get("challenge_title", lab_id),
                    "difficulty":    result.get("difficulty", "medium"),
                    "known_type":    result.get("category", "sqli"),
                }
                try:
                    _register_in_mysql(
                        engine_result=job_data,
                        lab_id=lab_id,
                        requirements=requirements,
                        user_id=user_id,
                        validation_status=result.get("validation_status", "unknown"),
                    )
                except Exception as reg_err:
                    print(f"[RECOVERY] ⚠️ Failed to register {lab_id}: {reg_err}")
            elif status == "failed":
                print(f"[RECOVERY] ℹ️ Orphaned failed job: {lab_id} — nothing to register")

    except Exception as e:
        print(f"[RECOVERY] ⚠️ Startup recovery skipped: {e}")


# Run orphan recovery in a background thread so startup isn't blocked
import threading as _threading
_threading.Thread(target=_recover_orphaned_jobs, daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# FLAG GENERATOR
# ─────────────────────────────────────────────────────────────────────────────

def generate_flag(vuln_type: str) -> str:
    """Generate a random flag tied to the vulnerability type."""
    suffix = secrets.token_hex(4).upper()
    prefix = vuln_type.upper().replace("_", "")[:8]
    return f"CTF{{{prefix}_{suffix}}}"


# ─────────────────────────────────────────────────────────────────────────────
# CTF ENGINE CONNECTOR
# ─────────────────────────────────────────────────────────────────────────────

def dispatch_to_engine_v2(payload: dict) -> dict:
    """
    Send a generation request to the remote CTF Engine.
    Returns the engine's immediate response (job_id, lab_id, status).
    """
    try:
        resp = http_requests.post(
            f"{CTF_ENGINE_URL}/generate",
            json=payload,
            timeout=60,
        )
        if resp.status_code == 200:
            result = resp.json()
            logger.info(f"[ENGINE] ✅ Job dispatched: {result.get('job_id')} → lab {result.get('lab_id')}")
            return result
        else:
            logger.error(f"[ENGINE] ❌ HTTP {resp.status_code}: {resp.text[:200]}")
            return {"error": f"Engine returned HTTP {resp.status_code}"}
    except http_requests.exceptions.ConnectionError:
        logger.error(f"[ENGINE] ❌ Connection refused — is the CTF Engine running at {CTF_ENGINE_URL}?")
        return {"error": "CTF Engine is not reachable"}
    except Exception as e:
        logger.error(f"[ENGINE] ❌ Error: {e}")
        return {"error": str(e)}


def poll_engine_job(engine_job_id: str) -> dict:
    """Poll the CTF Engine for job status."""
    try:
        resp = http_requests.get(
            f"{CTF_ENGINE_URL}/jobs/{engine_job_id}",
            timeout=10,
        )
        if resp.status_code == 200:
            return resp.json()
        return {"status": "unknown", "error": f"HTTP {resp.status_code}"}
    except Exception as e:
        return {"status": "unknown", "error": str(e)}


# ─────────────────────────────────────────────────────────────────────────────
# LOCAL WORKSPACE — where downloaded labs live on THIS (backend) server
# ─────────────────────────────────────────────────────────────────────────────

def _local_workspace_root() -> Path:
    """
    Directory on the BACKEND server where we store downloaded lab files.
    Reads LOCAL_WORKSPACE_DIR from .env, falls back to <project_root>/generated_machines
    """
    local = os.environ.get("LOCAL_WORKSPACE_DIR", "")
    if local:
        p = Path(local)
    else:
        p = Path(__file__).resolve().parents[1] / "generated_machines"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _transfer_lab_from_engine_workspace(lab_id: str) -> Optional[Path]:
    """
    Fast-path for co-located deployments:
    move/copy lab directory from engine workspace into backend workspace.
    """
    import shutil

    engine_workspace = os.environ.get("CTF_ENGINE_WORKSPACE_DIR", "").strip()
    if not engine_workspace:
        # Common local default when backend and engine run on same host.
        engine_workspace = str((Path(__file__).resolve().parents[2] / "engine" / "workspace"))

    source_dir = Path(engine_workspace) / lab_id
    if not source_dir.exists() or not source_dir.is_dir():
        return None

    target_dir = _local_workspace_root() / lab_id
    try:
        if target_dir.exists():
            shutil.rmtree(target_dir, ignore_errors=True)

        # Try atomic rename/move first.
        source_dir.replace(target_dir)
        print(f"[PULL] ✅ Moved lab workspace locally: {source_dir} -> {target_dir}")
        return target_dir
    except Exception:
        try:
            shutil.copytree(source_dir, target_dir, dirs_exist_ok=True)
            shutil.rmtree(source_dir, ignore_errors=True)
            print(f"[PULL] ✅ Copied lab workspace locally: {source_dir} -> {target_dir}")
            return target_dir
        except Exception as e:
            print(f"[PULL] ⚠️ Local workspace transfer failed: {e}")
            return None


def _pull_lab_from_engine(lab_id: str) -> Optional[Path]:
    """
    Download the lab workspace zip from the remote CTF Engine and extract it
    into the local workspace directory on this (backend) server.

    Returns the local extracted directory path, or None on failure.
    """
    local_transfer = _transfer_lab_from_engine_workspace(lab_id)
    if local_transfer is not None:
        return local_transfer

    import zipfile, io as _io
    download_url = f"{CTF_ENGINE_URL}/workspace/{lab_id}/download"
    print(f"[PULL] 📥 Downloading lab files from engine: {download_url}")
    try:
        resp = http_requests.get(download_url, timeout=120, stream=True)
        if resp.status_code != 200:
            print(f"[PULL] ❌ Engine returned HTTP {resp.status_code} for download")
            return None

        raw = resp.content
        local_dir = _local_workspace_root() / lab_id
        if local_dir.exists():
            import shutil; shutil.rmtree(local_dir)
        local_dir.mkdir(parents=True, exist_ok=True)

        with zipfile.ZipFile(_io.BytesIO(raw)) as zf:
            zf.extractall(local_dir)

        print(f"[PULL] ✅ Lab files extracted to: {local_dir}")
        return local_dir

    except Exception as e:
        print(f"[PULL] ❌ Failed to pull lab files: {e}")
        import traceback; traceback.print_exc()
        return None


def _find_free_port(start: int = 40000, end: int = 49999) -> Optional[int]:
    """Find a free TCP port on the local machine."""
    import socket
    for port in range(start, end + 1):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("0.0.0.0", port))
                return port
        except OSError:
            continue
    return None


def _create_terminal_nginx_config(machine_id: str, terminal_port: int):
    """
    Create an nginx server block for the terminal subdomain and reload nginx.
    Maps terminal-{machine_id}.ctfwithai.com → localhost:{terminal_port}
    with full WebSocket support for ttyd.
    """
    import subprocess

    conf_name = f"terminal-{machine_id}"
    conf_path = f"/etc/nginx/sites-enabled/{conf_name}.conf"

    nginx_block = f"""# Auto-generated terminal proxy for {machine_id}
server {{
    listen 443 ssl;
    server_name terminal-{machine_id}.ctfwithai.com;

    ssl_certificate /etc/ssl/cloudflare.pem;
    ssl_certificate_key /etc/ssl/cloudflare.key;

    location / {{
        proxy_pass http://127.0.0.1:{terminal_port};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket support (required for ttyd)
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 86400;
    }}
}}

server {{
    listen 80;
    server_name terminal-{machine_id}.ctfwithai.com;
    return 301 https://$host$request_uri;
}}
"""

    try:
        with open(conf_path, "w") as f:
            f.write(nginx_block)
        print(f"[NGINX] ✅ Created terminal config: {conf_path}")

        # Test config before reloading
        test = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=5)
        if test.returncode != 0:
            print(f"[NGINX] ❌ Config test failed: {test.stderr}")
            import os
            os.remove(conf_path)
            return False

        # Reload nginx gracefully
        subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=5)
        print(f"[NGINX] ✅ Reloaded → terminal-{machine_id}.ctfwithai.com → port {terminal_port}")
        return True
    except Exception as e:
        print(f"[NGINX] ❌ Failed to create terminal config: {e}")
        return False


def _create_machine_nginx_config(machine_id: str, machine_port: int):
    """
    Create an nginx server block for the machine subdomain.
    Maps {machine_id}.ctfwithai.com → localhost:{machine_port}
    """
    import subprocess

    conf_path = f"/etc/nginx/sites-enabled/machine-{machine_id}.conf"

    nginx_block = f"""# Auto-generated machine proxy for {machine_id}
server {{
    listen 443 ssl;
    server_name {machine_id}.ctfwithai.com;

    ssl_certificate /etc/ssl/cloudflare.pem;
    ssl_certificate_key /etc/ssl/cloudflare.key;

    location / {{
        proxy_pass http://127.0.0.1:{machine_port};
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }}
}}

server {{
    listen 80;
    server_name {machine_id}.ctfwithai.com;
    return 301 https://$host$request_uri;
}}
"""

    try:
        with open(conf_path, "w") as f:
            f.write(nginx_block)

        test = subprocess.run(["nginx", "-t"], capture_output=True, text=True, timeout=5)
        if test.returncode != 0:
            print(f"[NGINX] ❌ Machine config test failed: {test.stderr}")
            import os
            os.remove(conf_path)
            return False

        subprocess.run(["nginx", "-s", "reload"], capture_output=True, text=True, timeout=5)
        print(f"[NGINX] ✅ Mapped {machine_id}.ctfwithai.com → port {machine_port}")
        return True
    except Exception as e:
        print(f"[NGINX] ❌ Failed to create machine config: {e}")
        return False


def _start_docker_locally(lab_dir: Path, flag: str, machine_id: str = None, access_profile: dict = None) -> Optional[int]:
    """
    Start the lab Docker container on THIS (backend) server.
    Tries docker-compose up first, then falls back to plain docker build+run.
    Returns the host port the container is exposed on, or None on failure.
    """
    import subprocess
    import yaml

    if access_profile is None:
        access_profile = {}

    port = _find_free_port()
    if port is None:
        print("[DOCKER] ❌ No free port available in range 40000-49999")
        return None

    # Prefer docker-compose if compose file exists
    compose_file = None
    for name in ("docker-compose.yml", "docker-compose.yaml"):
        if (lab_dir / name).exists():
            compose_file = lab_dir / name
            break

    if compose_file:
        # ── Patch the compose file to use OUR chosen port and Traefik ──────────────
        try:
            with open(compose_file, "r") as f:
                d = yaml.safe_load(f)
            
            # Identify main service and container port
            if 'services' in d and d['services']:
                main_svc = list(d['services'].keys())[0]
                svc_data = d['services'][main_svc]
                
                # Determine the real container port from Dockerfile EXPOSE, falling
                # back to the compose ports mapping. EXPOSE is the ground truth —
                # the engine sometimes writes an incorrect port in the compose file.
                c_port = 80
                build_ctx = svc_data.get("build", ".")
                if isinstance(build_ctx, dict):
                    build_ctx = build_ctx.get("context", ".")
                dockerfile_path = lab_dir / build_ctx / "Dockerfile"
                if not dockerfile_path.exists():
                    dockerfile_path = lab_dir / "Dockerfile"
                if dockerfile_path.exists():
                    try:
                        expose_match = re.search(r'EXPOSE\s+(\d+)', dockerfile_path.read_text())
                        if expose_match:
                            c_port = int(expose_match.group(1))
                    except Exception:
                        pass
                if c_port == 80 and 'ports' in svc_data and svc_data['ports']:
                    # Only use compose ports as fallback if Dockerfile didn't have EXPOSE
                    compose_c_port = str(svc_data['ports'][0]).split(':')[-1]
                    if compose_c_port not in ("80", ""):
                        c_port = int(compose_c_port)

                # Overwrite the port to our chosen host port
                svc_data['ports'] = [f"{port}:{c_port}"]

                terminal_en = access_profile.get("terminal_enabled")
                ssh_en = access_profile.get("ssh_enabled")
                
                if terminal_en or ssh_en:
                    # Provide fixed container name to reference from sidecars
                    container_name = f"{machine_id}_{main_svc}"
                    svc_data['container_name'] = container_name

                    ssh_user = access_profile.get("ssh_user", "root")
                    ssh_pass = access_profile.get("ssh_password", "toor")
                    
                    setup_cmd = (
                        f"docker exec {container_name} sh -c '"
                        f"id -u {ssh_user} >/dev/null 2>&1 || (useradd -m -s /bin/sh {ssh_user} 2>/dev/null || adduser -D -s /bin/sh {ssh_user} 2>/dev/null) ; "
                        f"echo \"{ssh_user}:{ssh_pass}\" | chpasswd 2>/dev/null"
                        f"' || true"
                    )

                # ── Inject ttyd sidecar when terminal is enabled ──────────
                if terminal_en:
                    ttyd_port = _find_free_port(start=50000, end=59999)
                    if ttyd_port:
                        ttyd_svc_name = f"terminal_{machine_id}"
                        
                        cmd_script = (
                            "apk add --no-cache ttyd docker-cli && "
                            f"{setup_cmd} && "
                            f"ttyd --writable --port 7681 docker exec -itu {ssh_user} {container_name} /bin/sh"
                        )

                        d['services'][ttyd_svc_name] = {
                            'image': 'alpine:latest',
                            'command': ['sh', '-c', cmd_script],
                            'ports': [f"{ttyd_port}:7681"],
                            'depends_on': [main_svc],
                            'restart': 'unless-stopped',
                            'volumes': ['/var/run/docker.sock:/var/run/docker.sock:ro']
                        }
                        # Store the terminal port so the API can build the correct URL
                        access_profile["terminal_port"] = ttyd_port
                        # Create nginx proxy for terminal subdomain
                        _create_terminal_nginx_config(machine_id, ttyd_port)
                        print(f"[DOCKER] 🖥️ Added ttyd sidecar on port {ttyd_port}")
                    else:
                        print(f"[DOCKER] ⚠️ No free port for ttyd sidecar")

                # ── Inject SSH Proxy Sidecar when SSH is enabled ──────────
                if ssh_en:
                    ssh_svc_name = f"sshproxy_{machine_id}"
                    
                    proxy_shell = (
                        "#!/bin/sh\\n"
                        f"exec docker exec -itu {ssh_user} {container_name} /bin/sh\\n"
                    )
                    
                    ssh_cmd = (
                        "apk add --no-cache openssh-server docker-cli && "
                        "ssh-keygen -A && "
                        f"printf '{proxy_shell}' > /bin/proxy-shell && "
                        "chmod +x /bin/proxy-shell && "
                        f"(adduser -D -s /bin/proxy-shell {ssh_user} 2>/dev/null || true) && "
                        "DOCKER_GID=$(stat -c %g /var/run/docker.sock) && "
                        "addgroup -g $DOCKER_GID dockerhostgrp || true && "
                        f"addgroup {ssh_user} dockerhostgrp && "
                        f"echo \"{ssh_user}:{ssh_pass}\" | chpasswd && "
                        f"{setup_cmd} && "
                        "/usr/sbin/sshd -D -e"
                    )

                    d['services'][ssh_svc_name] = {
                        'image': 'alpine:latest',
                        'command': ['sh', '-c', ssh_cmd],
                        'network_mode': f"service:{main_svc}",
                        'depends_on': [main_svc],
                        'restart': 'unless-stopped',
                        'volumes': ['/var/run/docker.sock:/var/run/docker.sock:ro']
                    }
                    print(f"[DOCKER] 🔐 Added SSH proxy sidecar for VPN access")

                # ── Connect to WireGuard network when VPN is enabled ──────
                if access_profile.get("vpn_enabled"):
                    if 'networks' not in d:
                        d['networks'] = {}
                    d['networks']['wg_net'] = {'external': True}
                    
                    if 'networks' not in svc_data:
                        svc_data['networks'] = []
                        
                    if 'wg_net' not in svc_data['networks']:
                        svc_data['networks'].append('wg_net')
                    print(f"[DOCKER] 🔒 Connected to WireGuard network")

                # Sync ttyd networks to ensure it can DNS resolve main_svc
                if terminal_en:
                    ttyd_svc_name = f"terminal_{machine_id}"
                    if ttyd_svc_name in d.get('services', {}):
                        d['services'][ttyd_svc_name]['networks'] = list(svc_data.get('networks', ['default']))
                        if 'networks' not in svc_data:
                            svc_data['networks'] = ['default']

            with open(compose_file, "w") as f:
                yaml.dump(d, f)
            print(f"[DOCKER] 🔧 Patched compose with Traefik labels and port {port}")
        except Exception as e:
            print(f"[DOCKER] ⚠️ Could not patch compose ports/labels: {e}")

        env = {**os.environ, "LAB_PORT": str(port), "FLAG": flag}
        print(f"[DOCKER] 🚀 docker compose up on port {port} from {lab_dir}")
        subprocess.run(["docker", "network", "create", "traefik_net"], capture_output=True)
        result = subprocess.run(
            ["docker", "compose", "-f", str(compose_file), "up", "-d", "--build"],
            cwd=str(lab_dir),
            capture_output=True, text=True, timeout=300,
            env=env,
        )
        if result.returncode != 0:
            print(f"[DOCKER] ❌ docker compose failed:\n{result.stderr[:1000]}")
            # Fallback to Dockerfile
        else:
            print(f"[DOCKER] ✅ Containers started via docker compose on port {port}")
            return port

    # Fallback: plain Dockerfile
    dockerfile = lab_dir / "Dockerfile"
    if not dockerfile.exists():
        # Try one level deeper (app/Dockerfile)
        for child in lab_dir.iterdir():
            if child.is_dir() and (child / "Dockerfile").exists():
                dockerfile = child / "Dockerfile"
                lab_dir = child
                break

    if not dockerfile.exists():
        print(f"[DOCKER] ❌ No Dockerfile or docker-compose.yml found in {lab_dir}")
        return None

    # Read the Dockerfile to find the EXPOSE port (container internal port)
    container_port = 80
    try:
        df_text = dockerfile.read_text()
        expose_match = re.search(r'EXPOSE\s+(\d+)', df_text)
        if expose_match:
            container_port = int(expose_match.group(1))
    except Exception:
        pass

    image_name = f"ctflab_{lab_dir.parent.name}_{port}".lower().replace("-", "_")
    print(f"[DOCKER] 🔨 Building Docker image: {image_name}")
    build = subprocess.run(
        ["docker", "build", "-t", image_name, "."],
        cwd=str(lab_dir), capture_output=True, text=True, timeout=300,
    )
    if build.returncode != 0:
        print(f"[DOCKER] ❌ Build failed:\n{build.stderr[:1000]}")
        return None

    print(f"[DOCKER] ▶️  Starting container on port {port} → container:{container_port}")
    run_cmd = [
        "docker", "run", "-d",
        "--name", image_name,
        "-p", f"{port}:{container_port}",
        "-e", f"FLAG={flag}",
    ]
    if machine_id:
        host_rule = f"{machine_id}.ctfwithai.com"
        run_cmd.extend([
            "--network", "traefik_net",
            "--label", "traefik.enable=true",
            "--label", f"traefik.http.routers.{machine_id}.rule=Host(`{host_rule}`)",
            "--label", f"traefik.http.routers.{machine_id}.entrypoints=web",
            "--label", f"traefik.http.services.{machine_id}.loadbalancer.server.port={container_port}"
        ])
    run_cmd.append(image_name)

    subprocess.run(["docker", "network", "create", "traefik_net"], capture_output=True)
    run = subprocess.run(
        run_cmd,
        capture_output=True, text=True, timeout=60,
    )
    if run.returncode != 0:
        print(f"[DOCKER] ❌ Run failed:\n{run.stderr[:500]}")
        return None

    print(f"[DOCKER] ✅ Container running on port {port}")

    return port


# ─────────────────────────────────────────────────────────────────────────────
# BACKGROUND POLLING + REGISTRATION
# ─────────────────────────────────────────────────────────────────────────────

def _clear_build_lock(user_id: str) -> None:
    """Remove _triggered from the live history_data so the user can generate again."""
    live = history_data.get(user_id, {}).get("requirements")
    if live is not None:
        live.pop("_triggered", None)
        live.pop("_triggered_time", None)
        live.pop("_engine_job_id", None)
        live.pop("_lab_id", None)
        live.pop("_session_locked", None)


def _background_poll_and_register(engine_job_id: str, lab_id: str,
                                   requirements: dict, user_id: str):
    """
    Background thread:
    1. Polls CTF Engine until job status is 'done'.
    2. Downloads the generated lab files from Engine Server → Backend Server.
    3. Starts Docker containers locally on the Backend Server.
    4. Registers the machine in MySQL with the real local port & access URL.
    """
    max_polls = 720  # 60 minutes at 5s intervals
    for i in range(max_polls):
        time.sleep(5)
        result = poll_engine_job(engine_job_id)
        status = result.get("status", "unknown")

        if status == "done":
            print(f"[ENGINE] ✅ Job {engine_job_id} completed")
            # Extract validation_status from engine result so we can store it in DB
            inner = result.get("result", {}) or {}
            validation_status = inner.get("validation_status", "unknown")
            _register_in_mysql(
                result, lab_id, requirements, user_id,
                validation_status=validation_status,
            )
            # Clear build lock so the user can generate another machine in the same session
            _clear_build_lock(user_id)
            return
        elif status == "failed":
            print(f"[ENGINE] ❌ Job {engine_job_id} failed: "
                  f"{result.get('result', {}).get('error', 'unknown')}")
            # Clear the build lock so the user can try again
            _clear_build_lock(user_id)
            return
        elif status in ("pending", "running", "queued"):
            if i % 6 == 0:  # log every 30s
                print(f"[ENGINE] ⏳ Job {engine_job_id} still {status}... ({i*5}s)")
            continue
        else:
            print(f"[ENGINE] ❓ Job {engine_job_id} unexpected status: {status}")

    print(f"[ENGINE] ⏰ Job {engine_job_id} timed out after {max_polls * 5}s")
    # Clear the build lock on timeout too
    _clear_build_lock(user_id)


def _safe_int(value: object) -> int:
    try:
        return max(0, int(value or 0))
    except Exception:
        return 0


def _parse_iso_utc(value: object) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        ts = datetime.fromisoformat(text)
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts
    except Exception:
        return None


def _record_engine_token_usage(engine_result: dict, user_id: str, lab_id: str) -> None:
    """
    Persist CTF engine token usage into backend token_usage_records so
    billing/quota calculations include both backend AI and engine AI usage.
    """
    try:
        db_search_paths = [
            Path(__file__).resolve().parent,
            Path(__file__).resolve().parents[1],
            Path(__file__).resolve().parents[1] / "web" / "database",
        ]
        for p in db_search_paths:
            if (p / "database.py").exists() and str(p) not in sys.path:
                sys.path.insert(0, str(p))
                break

        from database import get_db
        usage_db = get_db()
        result_data = engine_result.get("result", {}) or {}
        usage = result_data.get("token_usage", {}) or {}
        per_response = usage.get("per_response", []) or []
        totals = usage.get("totals", {}) or {}

        if not isinstance(per_response, list):
            per_response = []

        inserted = 0
        for idx, event in enumerate(per_response):
            if not isinstance(event, dict):
                continue

            response_id = event.get("response_id")
            if response_id is None:
                response_id = idx + 1

            request_id = f"engine:{lab_id}:{response_id}"
            input_tokens = _safe_int(event.get("input_tokens"))
            output_tokens = _safe_int(event.get("output_tokens"))
            total_tokens = _safe_int(event.get("total_tokens"))
            if total_tokens == 0 and (input_tokens or output_tokens):
                total_tokens = input_tokens + output_tokens
            model = str(event.get("model") or f"engine/{event.get('agent', 'unknown')}")
            created_at = _parse_iso_utc(event.get("timestamp_utc"))

            if usage_db.record_token_usage(
                request_id=request_id,
                user_id=str(user_id),
                model=model,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                total_tokens=total_tokens,
                created_at=created_at,
            ):
                inserted += 1

        # Fallback for older engine payloads with totals but no per_response.
        if not per_response:
            aggregate_total = _safe_int(totals.get("total_tokens"))
            if aggregate_total > 0:
                aggregate_in = _safe_int(totals.get("input_tokens"))
                aggregate_out = _safe_int(totals.get("output_tokens"))
                if aggregate_in == 0 and aggregate_out == 0:
                    aggregate_in = aggregate_total
                usage_db.record_token_usage(
                    request_id=f"engine:{lab_id}:aggregate",
                    user_id=str(user_id),
                    model="engine/aggregate",
                    input_tokens=aggregate_in,
                    output_tokens=aggregate_out,
                    total_tokens=aggregate_total,
                )
                inserted += 1

        if inserted > 0:
            print(f"[TOKEN] ✅ Recorded {inserted} engine usage row(s) for user {user_id} / lab {lab_id}")
    except Exception as e:
        print(f"[TOKEN] ⚠️ Could not persist engine token usage: {e}")


def _register_in_mysql(engine_result: dict, lab_id: str,
                        requirements: dict, user_id: str,
                        validation_status: str = "unknown"):
    """
    1. Transfer lab files from engine workspace (or fallback to download).
    2. Start Docker locally on the backend server.
    3. Write the machine record to MySQL.
    """
    try:
        # ── DB path bootstrap ─────────────────────────────────────────────────
        db_search_paths = [
            Path(__file__).resolve().parent,
            Path(__file__).resolve().parents[1],
            Path(__file__).resolve().parents[1] / "web" / "database",
        ]
        for p in db_search_paths:
            if (p / "database.py").exists() and str(p) not in sys.path:
                sys.path.insert(0, str(p))
                break

        from database import get_db
        db = get_db()

        # Persist engine-side token usage into backend billing usage records.
        _record_engine_token_usage(engine_result, user_id=user_id, lab_id=lab_id)

        machine_id = f"engine_{lab_id}"

        # ── Step 1: Generate AI-driven access profile ─────────────────────────
        vuln_type = requirements.get("known_type") or requirements.get("vuln_type") or requirements.get("vuln_category") or "custom"
        vuln_summary = requirements.get("vuln_summary", "")
        access_profile = _generate_access_profile(vuln_type, machine_id)
        print(f"[ACCESS] 🔐 Profile: {access_profile.get('access_type')} | "
              f"terminal={access_profile.get('terminal_enabled')} "
              f"vpn={access_profile.get('vpn_enabled')} "
              f"ssh={access_profile.get('ssh_enabled')}")

        # ── Step 2: Pull lab files from engine server ─────────────────────────
        local_lab_dir = _pull_lab_from_engine(lab_id)
        if local_lab_dir is None:
            print(f"[REGISTER] ❌ Could not transfer lab files locally or via download — using engine URL as fallback")
            result_data = engine_result.get("result", {}) or engine_result
            service_urls = result_data.get("service_urls", {})
            app_url = service_urls.get("app", "")
            port_num = None
            if app_url:
                try:
                    port_num = int(app_url.split(":")[-1])
                except (ValueError, IndexError):
                    pass
            engine_ip = CTF_ENGINE_URL.replace("http://", "").split(":")[0]
            access_url = f"http://{engine_ip}:{port_num}" if port_num else ""
            machine_dir = str(_local_workspace_root() / lab_id)
        else:
            # ── Step 3: Start Docker on backend server ────────────────────────
            port_num = _start_docker_locally(
                local_lab_dir,
                requirements.get("flag", "CTF{UNKNOWN}"),
                machine_id,
                access_profile,
            )
            if port_num is None:
                print(f"[REGISTER] ⚠️ Docker failed — machine will be registered without port")
            machine_dir = str(local_lab_dir)

            # ── Step 4: Create public access URL ─────────────────────────────
            if port_num:
                nginx_ok = _create_machine_nginx_config(machine_id, port_num)
                if nginx_ok:
                    access_url = f"https://{machine_id}.ctfwithai.com"
                else:
                    aws_ip = os.environ.get("AWS_PUBLIC_IP", "").strip()
                    access_url = f"http://{aws_ip}:{port_num}" if aws_ip else f"http://127.0.0.1:{port_num}"
                print(f"[ACCESS] ✅ URL: {access_url}")
            else:
                access_url = ""

        # ── Step 5: Register in MySQL ─────────────────────────────────────────
        inner_result = engine_result.get("result", {}) or engine_result
        writeup_md = inner_result.get("writeup_md", "") or ""
        # Fallback: read writeup.md from the lab directory if not in engine result
        if not writeup_md and local_lab_dir:
            writeup_file = Path(local_lab_dir) / "writeup.md"
            if writeup_file.exists():
                try:
                    writeup_md = writeup_file.read_text(encoding="utf-8")
                except Exception:
                    writeup_md = ""

        db.register_generated_machine({
            "machine_id":       machine_id,
            "job_id":           requirements.get("_engine_job_id") or lab_id,
            "user_id":          user_id,
            "cve_id":           _short_lab_name(vuln_summary or vuln_type),
            "difficulty":       requirements.get("difficulty", "medium"),
            "port":             port_num,
            "access_url":       access_url,
            "machine_dir":      machine_dir,
            "service_name":     requirements.get("vuln_category") or vuln_type,
            "flag_location":    "/app/flag.txt",
            "flag_content":     requirements.get("flag", "CTF{UNKNOWN}"),
            "access_profile":   access_profile,
            "validation_status": validation_status,
            "generation_tier":  requirements.get("generation_tier", "code_gen"),
            "target_software":  requirements.get("target_software"),
            "writeup_md":       writeup_md,
        })
        v_note = " ⚠️ (validation failed)" if validation_status == "validation_failed" else ""
        print(f"[MySQL] ✅ Machine registered: {machine_id} → {access_url or 'no URL'}{v_note}")

    except Exception as e:
        print(f"[MySQL] ⚠️  Could not register machine: {e}")
        import traceback; traceback.print_exc()


def _generate_access_profile(vuln_type: str, machine_id: str) -> dict:
    """
    AI-driven access profile generator.
    Determines what type of access a lab machine needs based on the
    vulnerability category. The AI decides — no forced difficulty levels.

    Categories that involve code/command execution or file system access
    get terminal + VPN + SSH. Pure web vulns get HTTP only.
    """
    import secrets
    import string

    # Vuln types that need shell/network access
    SHELL_VULNS = {
        "cmdi", "deserialization", "prototype_pollution",
        "file_upload", "lfi", "path_traversal",
    }
    # Vuln types that benefit from terminal but don't need full VPN
    TERMINAL_VULNS = {
        "ssti", "ssti_nunjucks", "xxe", "ssrf",
    }

    vuln_lower = vuln_type.lower().strip()

    # Generate a random SSH password
    ssh_password = ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(12))

    if vuln_lower in SHELL_VULNS:
        return {
            "access_type": "network",
            "terminal_enabled": True,
            "vpn_enabled": True,
            "ssh_enabled": True,
            "ssh_user": "ctfuser",
            "ssh_password": ssh_password,
            "exposed_ports": [80, 22, 7681],
            "vpn_ip": None,  # assigned when VPN peer is created
        }
    elif vuln_lower in TERMINAL_VULNS:
        return {
            "access_type": "shell",
            "terminal_enabled": True,
            "vpn_enabled": False,
            "ssh_enabled": False,
            "ssh_user": None,
            "ssh_password": None,
            "exposed_ports": [80, 7681],
            "vpn_ip": None,
        }
    else:
        # HTTP-only for pure web vulns (sqli, xss, idor, jwt, etc.)
        return {
            "access_type": "http_only",
            "terminal_enabled": False,
            "vpn_enabled": False,
            "ssh_enabled": False,
            "ssh_user": None,
            "ssh_password": None,
            "exposed_ports": [80],
            "vpn_ip": None,
        }


# ─────────────────────────────────────────────────────────────────────────────
# VULN TYPE MATCHING HELPER
# ─────────────────────────────────────────────────────────────────────────────

# (Removed: _match_known_vuln_type)


# ─────────────────────────────────────────────────────────────────────────────
# PHASE C & D HELPER FUNCTIONS
# ─────────────────────────────────────────────────────────────────────────────

def _filter_mitigation(text: str) -> str:
    """Keyword-based backup filter to remove mitigation sections from scraped content."""
    lines = text.split('\n')
    filtered = []
    skip_mode = False
    
    mitigation_keywords = [
        "how to protect", "mitigation", "remediation", "patching", 
        "how to fix", "recommended steps", "prevention"
    ]
    
    for line in lines:
        lower_line = line.lower().strip()
        # Assume a heading if it's short and doesn't end with typical punctuation
        is_heading = len(lower_line) > 0 and len(lower_line) < 100 and not lower_line.endswith('.')
        
        if is_heading:
            if any(keyword in lower_line for keyword in mitigation_keywords):
                skip_mode = True
                continue
            elif skip_mode and (line.startswith('#') or len(lower_line) < 50):
                # We found a new heading that isn't a mitigation keyword
                skip_mode = False
                
        if not skip_mode:
            filtered.append(line)
            
    return '\n'.join(filtered)

def _web_search_enrich(query: str) -> str:
    """Use Tavily to search for vulnerability details."""
    try:
        import requests
        import os
        tavily_key = os.environ.get("TAVILY_API_KEY", "")
        if not tavily_key:
            return ""
        resp = requests.post(
            "https://api.tavily.com/search",
            json={"query": query, "max_results": 3, "api_key": tavily_key},
            timeout=10,
        )
        results = resp.json().get("results", [])
        return "\n".join(
            f"- {r.get('title', '')}: {r.get('content', '')[:300]}"
            for r in results
        )
    except Exception:
        return ""




# ─────────────────────────────────────────────────────────────────────────────
# CORE CHAT FUNCTION
# ─────────────────────────────────────────────────────────────────────────────

def chat_with_model(
    message: str,
    history: list,
    requirements: dict,
    session_id: str = "default",
    request_id: Optional[str] = None,
):
    """
    Strict input validator chat.
    Collects: vuln_type + difficulty. Auto-generates flag.
    Dispatches to CTF Engine when both are set.
    """

    # ── Already triggered? Block duplicate requests while building ──
    if requirements.get("_triggered"):
        engine_job_id = requirements.get("_engine_job_id", "")

        if engine_job_id:
            status = poll_engine_job(engine_job_id)
            job_status = status.get("status", "running")
            if job_status == "done":
                access = "pending"
                db_validation_status = "unknown"
                try:
                    from database import get_db
                    db = get_db()
                    machine_id = f"engine_{requirements.get('_lab_id', '')}"
                    machine = db.get_generated_machine(machine_id)
                    if machine and machine.get("access_url"):
                        access = machine["access_url"]
                    db_validation_status = machine.get("status", "unknown") if machine else "unknown"
                except Exception:
                    result = status.get("result", {})
                    db_validation_status = result.get("validation_status", "unknown")
                    urls = result.get("service_urls", {})
                    app_url = urls.get("app", "")
                    if app_url:
                        port = app_url.split(":")[-1]
                        aws_ip = os.environ.get("AWS_PUBLIC_IP", "52.87.168.111")
                        access = f"http://{aws_ip}:{port}"

                if db_validation_status == "validation_failed":
                    return (
                        f"⚠️ Your lab has been generated but automated validation did not confirm the vulnerability.\n\n"
                        f"🎯 **Access URL**: {access}\n"
                        f"🔑 **Difficulty**: {requirements.get('difficulty', '?')}\n"
                        f"🐛 **Vulnerability**: {requirements.get('vuln_type', requirements.get('category', 'Custom/Generalist'))}\n\n"
                        f"The machine is live and accessible. The vulnerability may still be present — "
                        f"give it a try! If it's not exploitable, please report it.",
                        requirements, None
                    )
                return (
                    f"✅ Your lab is ready!\n\n"
                    f"🎯 **Access URL**: {access}\n"
                    f"🔑 **Difficulty**: {requirements.get('difficulty', '?')}\n"
                    f"🐛 **Vulnerability**: {requirements.get('vuln_type', requirements.get('category', 'Custom/Generalist'))}\n\n"
                    f"Good luck! Find the flag hidden in the application.",
                    requirements, None
                )
            elif job_status == "failed":
                requirements.pop("_triggered", None)
                requirements.pop("_triggered_time", None)
                return (
                    "❌ Lab generation failed. Please try again with a new request.",
                    requirements, None
                )

        return (
            "⚙️ Your lab is currently being generated. This typically takes 2-8 minutes. "
            "Please wait for it to complete before starting a new lab.",
            requirements, None
        )

    # ── Pre-process: detect and scrape URLs ──
    url_context = ""
    urls = _detect_urls(message)
    if urls:
        scraped = _fetch_url_content(urls[0])
        if scraped:
            # Phase D: Auto-research for CVEs
            cve_match = re.search(r'(CVE-\d{4}-\d+)', scraped, re.IGNORECASE)
            if cve_match:
                cve_id = cve_match.group(1).upper()
                search_results = _web_search_enrich(f"{cve_id} exploit proof of concept setup")
                if search_results:
                    scraped += f"\n\n== AUTO-RESEARCH RESULTS ==\n{search_results}"

            # Phase C: Keyword mitigation filter (backup to AI)
            scraped_filtered = _filter_mitigation(scraped)

            requirements["_source_url"] = urls[0]
            requirements["_source_content"] = scraped
            requirements["verified_source_content"] = scraped_filtered

            url_context = (
                f"== SCRAPED WRITEUP CONTENT ==\n"
                f"The user provided this URL: {urls[0]}\n"
                f"Here is the extracted content with mitigation sections removed:\n\n"
                f"\"\"\"\n{scraped_filtered}\n\"\"\"\n\n"
                f"Analyze this writeup. Identify the vulnerability type, affected tech stack, "
                f"and summarize it for vuln_summary.\n"
                f"If you see sections marked '=== CODE SNIPPET ===', pay EXTREME attention to them. "
                f"They usually contain the actual vulnerable code logic or exploit payloads you need "
                f"to integrate into your challenge design."
            )
        else:
            url_context = f"== URL NOTE ==\nThe user shared {urls[0]} but it could not be scraped. Ask them to paste the relevant text directly."
    elif requirements.get("verified_source_content") or requirements.get("_source_content"):
        url_context = f"== PREVIOUSLY SCRAPED WRITEUP ==\nURL: {requirements.get('_source_url', 'unknown')}\nContent available from previous turn. Use it to inform your analysis."



    known_reqs = {k: v for k, v in requirements.items() if not k.startswith("_")}
    
    # ── Check if we're ready to dispatch ──
    is_ready = bool(
        requirements.get("vuln_summary")
        and requirements.get("vuln_nature")
    )

    user_context  = _get_user_skill_context(session_id)
    system_prompt = _load_system_prompt(
        known_reqs=known_reqs,
        is_ready=is_ready,
        url_context=url_context,
        user_context=user_context,
    )

    messages_list = _build_messages_for_llm(system_prompt, history, message)

    # ── Call configured provider (Azure or AWS Bedrock) ──
    response = _call_llm_with_retry(
        model=LLM_MODEL, messages=messages_list,
        temperature=0.35, max_tokens=AI1_MAX_OUTPUT_TOKENS,
        session_id=session_id,
        request_id=request_id,
    )
    resp = response.choices[0].message.content.strip()

    # ── Parse <REQS> from AI response ──
    job_id_out = None
    reqs_match = re.search(r'<REQS>(.*?)</REQS>', resp, re.DOTALL)
    if reqs_match:
        try:
            extracted = _parse_reqs_block(reqs_match.group(1))
            if not extracted:
                extracted = {}
            
            # Update requirements with extracted values
            for key in ("vuln_summary", "attack_vector", "vuln_category"):
                val = extracted.get(key)
                if val and val != "null":
                    requirements[key] = val
            
            # Tech stack (fuzzy key matching)
            ts = _fuzzy_get(extracted, "tech_stack", "techstack", "stack", "technology")
            if ts and isinstance(ts, dict):
                requirements["tech_stack"] = ts
            
            # Challenge design
            cd = extracted.get("challenge_design")
            if cd and isinstance(cd, dict) and cd.get("app_concept"):
                requirements["challenge_design"] = cd
            
            # Source URL
            src_url = extracted.get("source_url")
            if src_url and src_url != "null":
                requirements["_source_url"] = src_url
            
            # Vuln nature and setup
            for key in ("vuln_nature", "setup_instructions"):
                val = extracted.get(key)
                if val is not None and val != "null":
                    requirements[key] = val
                    
            vuln_pkg = extracted.get("vulnerable_package")
            if vuln_pkg and isinstance(vuln_pkg, dict) and vuln_pkg.get("name"):
                requirements["vulnerable_package"] = vuln_pkg

            # Condensed context (distilled writeup for AI 2)
            cc = extracted.get("condensed_context")
            if cc and isinstance(cc, dict) and cc.get("what_the_vuln_is"):
                requirements["condensed_context"] = cc

            # Feasibility
            if extracted.get("feasible") is False:
                reason = extracted.get("rejection_reason", "Not suitable for Docker-based lab")
                print(f"[AI1] ❌ REJECTED: {reason}")

            # Check if ready to dispatch
            elif (extracted.get("ready") is True
                  and requirements.get("vuln_summary")
                  and requirements.get("vuln_nature")):
                
                # ── USER QUOTA ENFORCEMENT ──────────────────────────────
                MAX_MACHINES_PER_USER = 9999
                COOLDOWN_HOURS = 0
                try:
                    from database import get_db
                    quota_db = get_db()
                    machine_count = quota_db.count_user_active_machines(session_id)
                    if machine_count >= MAX_MACHINES_PER_USER:
                        return (
                            f"⚠️ You currently have **{machine_count} machines** which is the maximum allowed.\n\n"
                            f"Please delete an existing machine from the **Machines** page before generating a new one.",
                            requirements, None
                        )
                    last_created = quota_db.get_user_latest_machine_created_at(session_id)
                    if last_created:
                        from datetime import datetime, timedelta, timezone
                        now_utc = datetime.now(timezone.utc)
                        if last_created.tzinfo is None:
                            last_created = last_created.replace(tzinfo=timezone.utc)
                        hours_since = (now_utc - last_created).total_seconds() / 3600
                        if hours_since < COOLDOWN_HOURS:
                            remaining = COOLDOWN_HOURS - hours_since
                            hrs = int(remaining)
                            mins = int((remaining - hrs) * 60)
                            return (
                                f"⏳ You can only generate **one machine every {COOLDOWN_HOURS} hours**.\n\n"
                                f"Please wait quota limit refreshes in **{hrs}h {mins}m**.",
                                requirements, None
                            )
                except Exception as e:
                    print(f"[QUOTA] Warning: quota check failed: {e}")
                # ── END QUOTA ENFORCEMENT ────────────────────────────────

                flag = generate_flag(requirements.get("vuln_category", "custom"))
                requirements["flag"] = flag
                requirements["_triggered"] = True
                requirements["_triggered_time"] = time.time()
                
                # Build engine payload — always generalist with full context
                engine_payload = {
                    "flag": flag,
                    "difficulty": "medium",
                    "user_id": session_id,
                    "context": {
                        "vuln_summary": requirements.get("vuln_summary", ""),
                        "attack_vector": requirements.get("attack_vector", ""),
                        "source_url": requirements.get("_source_url", ""),
                        "tech_stack": requirements.get("tech_stack", {}),
                        "category": requirements.get("vuln_category", "web"),
                        "vuln_nature": requirements.get("vuln_nature", "code_level"),
                        "vulnerable_package": requirements.get("vulnerable_package", {}),
                        "setup_instructions": requirements.get("setup_instructions", ""),
                        "condensed_context": requirements.get("condensed_context", {}),
                        "challenge_design": requirements.get("challenge_design", {}),
                        "verified_source_content": (requirements.get("verified_source_content", "") or "")[:ENGINE_SOURCE_CONTEXT_CHARS],
                        "source_content": (requirements.get("_source_content", "") or "")[:ENGINE_SOURCE_CONTEXT_CHARS],
                    }
                }
                logger.info(f"[AI1] 🌐 Dispatching: {requirements.get('vuln_summary', '')[:80]}")
                
                # === LOG THE FULL PAYLOAD FOR INSPECTION ===
                payload_json = json.dumps(engine_payload, indent=2, default=str)
                logger.info(f"\n{'='*60}\n[AI1] DISPATCH PAYLOAD TO AI2:\n{payload_json}\n{'='*60}\n")
                
                # Write to a file so the user can easily see it
                try:
                    with open("last_payload.json", "w", encoding="utf-8") as f:
                        f.write(payload_json)
                except Exception as e:
                    logger.error(f"Failed to write last_payload.json: {e}")
                
                # Dispatch to CTF Engine
                engine_resp = dispatch_to_engine_v2(engine_payload)

                if "error" not in engine_resp:
                    engine_job_id = engine_resp.get("job_id", "")
                    lab_id = engine_resp.get("lab_id", "")
                    requirements["_engine_job_id"] = engine_job_id
                    requirements["_lab_id"] = lab_id
                    job_id_out = engine_job_id

                    # Start background polling thread
                    threading.Thread(
                        target=_background_poll_and_register,
                        args=(engine_job_id, lab_id, dict(requirements), session_id),
                        daemon=True,
                    ).start()

                    logger.info(f"[DISPATCH] ✅ Payload sent → job={engine_job_id}")
                else:
                    # Engine error — reset
                    requirements.pop("_triggered", None)
                    requirements.pop("_triggered_time", None)
                    resp = re.sub(r'<REQS>.*', '', resp, flags=re.DOTALL).strip()
                    resp += f"\n\n⚠️ Could not connect to the lab generation engine. Please try again in a moment."

        except json.JSONDecodeError as e:
            logger.warning(f"[WARN] REQS parse failed: {e}")

    # Strip markdown bold from AI response before returning to user
    visible = re.sub(r'<REQS>.*', '', resp, flags=re.DOTALL).strip()
    visible = visible.replace("**", "")
    return visible, requirements, job_id_out


# ─────────────────────────────────────────────────────────────────────────────
# SESSION STORE
# ─────────────────────────────────────────────────────────────────────────────

history_data: dict = {}


def _get_billing_token_status(user_id: str) -> dict:
    """Return monthly token status for a user; fail-open on DB errors."""
    try:
        from database import get_db
        qdb = get_db()
        return qdb.get_user_billing_quota(user_id)
    except Exception as e:
        logger.warning(f"[BILLING] Token status unavailable for {user_id}: {e}")
        return {
            "user_id": user_id,
            "plan_code": "free",
            "subscription_status": "unknown",
            "period_key": datetime.now(timezone.utc).strftime("%Y-%m"),
            "monthly_token_limit": 0,
            "used_tokens": 0,
            "remaining_tokens": 0,
            "limit_enforced": False,
            "blocked": False,
            "error": str(e),
        }

# ─────────────────────────────────────────────────────────────────────────────
# FASTAPI ROUTER
# ─────────────────────────────────────────────────────────────────────────────

router = APIRouter(prefix="/api/lab", tags=["lab"])

_JWT_SECRET    = os.getenv("JWT_SECRET", "change-this-to-a-strong-random-secret")
_JWT_ALGORITHM = "HS256"

def _user_id_from_request(request: Request, fallback_session_id: str) -> str:
    """
    Extract the real user_id from the JWT in the Authorization header.
    Falls back to fallback_session_id when no valid token is present
    (e.g. unauthenticated or legacy clients).
    """
    try:
        from jose import jwt as _jwt
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return fallback_session_id
        token = auth[7:]
        payload = _jwt.decode(token, _JWT_SECRET, algorithms=[_JWT_ALGORITHM])
        uid = payload.get("sub") or payload.get("user_id") or ""
        return uid if uid else fallback_session_id
    except Exception:
        return fallback_session_id


class ChatRequest(BaseModel):
    message: str
    session_id: str = "default"


class ResetRequest(BaseModel):
    session_id: str = "default"


class LabChatReviewRequest(BaseModel):
    user_id: str
    would_pay: bool
    why: str = Field(..., min_length=1, max_length=500)
    machine_id: Optional[str] = None


@router.post("/chat")
async def chat(request: Request, body: ChatRequest):
    message    = body.message.strip()
    # Always resolve user_id from the JWT — session_id in the body is the fallback
    # for unauthenticated/legacy clients only.
    session_id = _user_id_from_request(request, body.session_id)
    request_id = uuid.uuid4().hex

    if not message:
        return JSONResponse({"response": "Please say something."})

    if session_id not in history_data:
        history_data[session_id] = {"history": [], "requirements": {}}

    # Billing quota gate: block generation/chat if monthly token budget is exhausted.
    token_status = _get_billing_token_status(session_id)
    if token_status.get("blocked"):
        plan_code = str(token_status.get("plan_code") or "free").replace("_", " ").title()
        limit = int(token_status.get("monthly_token_limit") or 0)
        used = int(token_status.get("used_tokens") or 0)
        return JSONResponse(
            {
                "response": (
                    f"⚠️ Your monthly token limit has been reached for the {plan_code} plan.\n\n"
                    f"Used **{used:,} / {limit:,}** tokens this month. "
                    "Upgrade your plan or wait for the monthly reset."
                ),
                "billing": token_status,
            },
            status_code=402,
        )

    session      = history_data[session_id]
    history      = session["history"]
    requirements = session["requirements"]

    try:
        response, requirements, job_id = chat_with_model(
            message, history, requirements, session_id, request_id
        )
        history.append((message, response))
        session["requirements"] = requirements
        if len(history) > 20:
            session["history"] = history[-20:]

        result: dict = {"response": response}
        if job_id:
            result["job_id"] = job_id
        result["billing"] = _get_billing_token_status(session_id)
        return JSONResponse(result)

    except Exception as e:
        import traceback; traceback.print_exc()
        if _is_retryable_provider_error(e):
            return JSONResponse(
                {
                    "response": "⚠️ We're currently experiencing high demand. Please try again in a moment.",
                    "detail": str(e),
                },
                status_code=503,
            )
        return JSONResponse({"response": f"Error: {str(e)}"}, status_code=500)


@router.post("/reset")
async def reset(request: Request, body: ResetRequest):
    session_id = _user_id_from_request(request, body.session_id)
    history_data.pop(session_id, None)
    return JSONResponse({"status": "reset"})


@router.get("/token-usage/requests")
async def token_usage_requests(
    session_id: Optional[str] = Query(default=None),
    limit: int = Query(default=100, ge=1, le=5000),
):
    """Per-request token usage rows (latest-first)."""
    rows = _read_token_usage_rows()
    if session_id:
        rows = [r for r in rows if str(r.get("session_id", "")) == session_id]
    rows_sorted = sorted(rows, key=lambda r: str(r.get("timestamp_utc", "")), reverse=True)
    trimmed = rows_sorted[:limit]

    return JSONResponse({
        "scope": "request",
        "count": len(trimmed),
        "session_id": session_id,
        "items": trimmed,
    })


@router.get("/token-usage/sessions")
async def token_usage_sessions(limit: int = Query(default=200, ge=1, le=5000)):
    """Aggregated token usage per session (latest activity first)."""
    rows = _read_token_usage_rows()
    agg: dict[str, dict] = {}
    for r in rows:
        sid = str(r.get("session_id") or "default")
        ts = str(r.get("timestamp_utc", ""))
        input_tokens = int(r.get("input_tokens", 0) or 0)
        output_tokens = int(r.get("output_tokens", 0) or 0)
        total_tokens = int(r.get("total_tokens", input_tokens + output_tokens) or 0)

        if sid not in agg:
            agg[sid] = {
                "session_id": sid,
                "requests": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "first_seen_utc": ts,
                "last_seen_utc": ts,
            }
        row = agg[sid]
        row["requests"] += 1
        row["input_tokens"] += input_tokens
        row["output_tokens"] += output_tokens
        row["total_tokens"] += total_tokens
        if ts and (not row["first_seen_utc"] or ts < row["first_seen_utc"]):
            row["first_seen_utc"] = ts
        if ts and (not row["last_seen_utc"] or ts > row["last_seen_utc"]):
            row["last_seen_utc"] = ts

    items = sorted(agg.values(), key=lambda r: r.get("last_seen_utc", ""), reverse=True)[:limit]
    return JSONResponse({
        "scope": "session",
        "count": len(items),
        "items": items,
    })


@router.get("/token-usage/sessions/{session_id}")
async def token_usage_session_detail(
    session_id: str,
    limit_requests: int = Query(default=100, ge=1, le=5000),
):
    """Detailed token usage for a single session."""
    rows = _read_token_usage_rows()
    session_rows = [r for r in rows if str(r.get("session_id", "")) == session_id]
    session_rows = sorted(session_rows, key=lambda r: str(r.get("timestamp_utc", "")), reverse=True)

    input_sum = sum(int(r.get("input_tokens", 0) or 0) for r in session_rows)
    output_sum = sum(int(r.get("output_tokens", 0) or 0) for r in session_rows)
    total_sum = sum(int(r.get("total_tokens", int(r.get("input_tokens", 0) or 0) + int(r.get("output_tokens", 0) or 0)) or 0) for r in session_rows)

    return JSONResponse({
        "scope": "session_detail",
        "session_id": session_id,
        "requests": len(session_rows),
        "input_tokens": input_sum,
        "output_tokens": output_sum,
        "total_tokens": total_sum,
        "items": session_rows[:limit_requests],
    })


@router.get("/quota/{user_id}")
async def check_quota(user_id: str):
    """Pre-check whether a user is allowed to generate a new machine."""
    MAX_MACHINES = 9999
    COOLDOWN_HOURS = 0
    try:
        from database import get_db
        db = get_db()
        machine_count = db.count_user_active_machines(user_id)
        last_created = db.get_user_latest_machine_created_at(user_id)
        
        cooldown_remaining = 0
        if last_created:
            from datetime import datetime, timezone
            now_utc = datetime.now(timezone.utc)
            if last_created.tzinfo is None:
                last_created = last_created.replace(tzinfo=timezone.utc)
            hours_since = (now_utc - last_created).total_seconds() / 3600
            if hours_since < COOLDOWN_HOURS:
                cooldown_remaining = COOLDOWN_HOURS - hours_since

        billing = _get_billing_token_status(user_id)
        token_blocked = bool(billing.get("blocked"))
        is_building = bool(
            history_data.get(user_id, {}).get("requirements", {}).get("_triggered")
        )
        can_generate = (machine_count < MAX_MACHINES and cooldown_remaining <= 0 and not token_blocked and not is_building)
        reason = None
        if is_building:
            reason = "Your lab is currently building. Please wait for it to complete."
        elif machine_count >= MAX_MACHINES:
            reason = f"You have {machine_count}/{MAX_MACHINES} machines. Delete one to continue."
        elif cooldown_remaining > 0:
            hrs = int(cooldown_remaining)
            mins = int((cooldown_remaining - hrs) * 60)
            reason = f"Please wait quota limit refreshes in **{hrs}h {mins}m**."
        elif token_blocked:
            used = int(billing.get("used_tokens") or 0)
            limit = int(billing.get("monthly_token_limit") or 0)
            reason = f"Monthly token limit reached ({used:,}/{limit:,}). Upgrade your plan or wait for reset."

        return JSONResponse({
            "can_generate": can_generate,
            "machine_count": machine_count,
            "max_machines": MAX_MACHINES,
            "cooldown_remaining_hours": round(cooldown_remaining, 2),
            "is_building": is_building,
            "reason": reason,
            "billing": billing,
        })
    except Exception as e:
        return JSONResponse({"can_generate": True, "error": str(e)})


@router.get("/engine-status/{job_id}")
@router.get("/status/{job_id}")
async def engine_job_status(job_id: str):
    """Poll the CTF Engine for job status."""
    result = poll_engine_job(job_id)
    if result.get("status") == "done":
        # Remap service URLs to public IP
        inner = result.get("result", {})
        urls = inner.get("service_urls", {})
        if urls.get("app"):
            port = urls["app"].split(":")[-1]
            inner["access_url"] = f"{_SERVER_HOST}:{port}"
    return JSONResponse(result)


@router.get("/review/status/{user_id}")
async def labchat_review_status(user_id: str):
    """Return whether review prompt should be shown for this user."""
    try:
        from database import get_db
        db = get_db()
        machine_count_all = db.count_user_generated_machines_all(user_id)
        review = db.get_user_labchat_review(user_id)
        # Prompt whenever user has at least one machine and no review yet.
        # Using >=1 avoids race conditions where first prompt check happened
        # before machine registration and the second machine was created later.
        should_prompt = machine_count_all >= 1 and review is None
        return JSONResponse(jsonable_encoder({
            "user_id": user_id,
            "machine_count_all": machine_count_all,
            "has_review": review is not None,
            "should_prompt": should_prompt,
            "review": review,
        }))
    except Exception as e:
        return JSONResponse(
            {"should_prompt": False, "error": str(e)},
            status_code=500,
        )


@router.post("/review")
async def submit_labchat_review(body: LabChatReviewRequest):
    """Store/update LabChat review response for a user."""
    try:
        from database import get_db
        db = get_db()
        machine_count_all = db.count_user_generated_machines_all(body.user_id)
        if machine_count_all < 1:
            return JSONResponse(
                {"detail": "User has no generated machines yet."},
                status_code=400,
            )
        saved = db.upsert_user_labchat_review(
            user_id=body.user_id.strip(),
            would_pay=body.would_pay,
            why=body.why.strip(),
            machine_id=(body.machine_id or "").strip() or None,
        )
        return JSONResponse(jsonable_encoder({"ok": True, "review": saved}))
    except Exception as e:
        return JSONResponse({"detail": str(e)}, status_code=500)


@router.get("/categories")
async def list_categories():
    """Return the list of supported vulnerability categories."""
    return JSONResponse({
        "categories": [
            {"key": "autonomous", "name": "AI Generalist Mode"},
        ],
        "vulnerability_categories": [
            {"id": "injection", "name": "Injection", "subtypes": ["SQL Injection", "NoSQL Injection", "OS Command Injection", "SSTI", "XXE", "XPath", "CRLF", "GraphQL"]},
            {"id": "xss", "name": "Cross-Site Scripting", "subtypes": ["Reflected XSS", "Stored XSS"]},
            {"id": "access_control", "name": "Broken Access Control", "subtypes": ["IDOR", "Path Traversal", "LFI", "Mass Assignment", "CORS Misconfiguration", "Directory Listing"]},
            {"id": "auth", "name": "Authentication & Session", "subtypes": ["JWT Bypass", "Broken Session", "Simulated OAuth"]},
            {"id": "file_access", "name": "File Access & Upload", "subtypes": ["Unrestricted File Upload"]},
            {"id": "crypto", "name": "Cryptographic Weaknesses", "subtypes": ["Weak Hashing", "Hardcoded Secrets", "JWT Weak Secrets", "Insecure RNG", "AES-ECB Detection"]},
            {"id": "deserialization", "name": "Deserialization & Code Exec", "subtypes": ["Python Pickle RCE", "Prototype Pollution", "Type Juggling"]},
            {"id": "ssrf", "name": "SSRF", "subtypes": ["Basic SSRF", "SSRF with Redis", "SSRF with Internal API"]},
            {"id": "open_redirect", "name": "Open Redirect", "subtypes": ["Unvalidated Redirect"]},
            {"id": "ldap", "name": "LDAP Injection", "subtypes": ["OpenLDAP Injection"]},
            {"id": "business_logic", "name": "Business Logic", "subtypes": ["Price Manipulation", "Negative Quantity", "Workflow Skip", "Rate Limiting"]},
            {"id": "race_condition", "name": "Race Conditions", "subtypes": ["TOCTOU Double-Spend"]},
            {"id": "supply_chain", "name": "Supply Chain", "subtypes": ["NPM Backdoor", "PIP Backdoor"]},
            {"id": "version_cve", "name": "Version-Based CVE", "subtypes": ["Library CVE", "Framework CVE"]},
            {"id": "real_software", "name": "Real Software CVE", "subtypes": ["WordPress", "Joomla", "Apache httpd", "Tomcat", "NGINX", "Webmin", "phpMyAdmin", "Grafana", "Prometheus", "Jenkins", "Redis", "MongoDB", "Nextcloud", "Roundcube", "Swagger UI"]},
        ],
        "supported_frameworks": {
            "python": ["Flask", "Django", "FastAPI", "Flask-RESTful", "Flask-RESTX"],
            "javascript": ["Express", "Next.js", "React", "Vue.js", "Nuxt.js", "NestJS", "Angular", "Fastify"],
            "php": ["Vanilla PHP", "Laravel", "Symfony"],
            "ruby": ["Rails"],
            "go": ["Gin"],
            "java": ["Spring Boot"],
        },
        "generation_tiers": ["code_gen", "pre_built", "hybrid"],
        "total": 15,
    })


@router.get("/status")
async def lab_info():
    return JSONResponse({
        "categories_count":  15,
        "active_sessions":   len(history_data),
        "provider":          LLM_PROVIDER,
        "model":             LLM_MODEL,
        "engine_url":        CTF_ENGINE_URL,
        "generation_tiers":  ["code_gen", "pre_built", "hybrid"],
        "supported_languages": ["Python", "JavaScript", "PHP", "Ruby", "Go", "Java"],
        "framework_count":   32,
        "software_targets":  19,
        "max_memory_mb":     512,
    })
