"""
llm/client.py

Universal LLM client.
- Ollama:  Direct HTTP to /api/chat (bypasses LiteLLM's broken timeout handling)
- Bedrock: AWS Bedrock via LiteLLM (boto3 credential chain, no api_key)
- Cloud:   OpenAI, Anthropic direct, etc. via LiteLLM

The startup probe auto-detects the provider and uses the appropriate health check.
"""

import json
import logging
import re
import sys
import time
from collections.abc import Mapping
from typing import Optional, Any
import os
import httpx
from pathlib import Path
from datetime import datetime, timezone
import threading

from config import (
    LLM_MODEL,
    LLM_API_BASE,
    LLM_API_KEY,
    LLM_TIMEOUT,
    LLM_TEMPERATURE,
    LLM_MAX_TOKENS,
    WORKSPACE_DIR,
    AWS_ACCESS_KEY_ID,
    AWS_SECRET_ACCESS_KEY,
    AWS_REGION_NAME,
    AZURE_API_KEY,
    AZURE_API_BASE,
    AZURE_API_VERSION,
)

logger = logging.getLogger(__name__)


class LLMCooldownError(RuntimeError):
    """Raised when upstream provider is rate-limited and likely in cooldown."""


def _disable_broken_localhost_proxy() -> None:
    """
    Neutralize known-broken proxy envs like http://127.0.0.1:9 that cause
    all outbound model calls to fail with connection-refused.
    """
    proxy_keys = [
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
        "http_proxy", "https_proxy", "all_proxy",
    ]
    bad_markers = ("127.0.0.1:9", "localhost:9")
    removed = []
    for key in proxy_keys:
        val = os.getenv(key, "")
        if val and any(m in val for m in bad_markers):
            os.environ.pop(key, None)
            removed.append(key)
    if removed:
        logger.warning(
            "Detected broken localhost proxy env (%s). Ignoring it for LLM traffic.",
            ", ".join(removed),
        )


# ── Request Stats Tracking ────────────────────────────────────────────────────

class RequestStats:
    """Track cumulative LLM usage across all calls."""

    def __init__(self):
        self.total_input_tokens = 0
        self.total_output_tokens = 0
        self.total_requests = 0
        self.total_errors = 0

    def record(self, input_tokens: int = 0, output_tokens: int = 0):
        self.total_requests += 1
        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens

    def summary(self) -> dict:
        return {
            "requests": self.total_requests,
            "input_tokens": self.total_input_tokens,
            "output_tokens": self.total_output_tokens,
            "errors": self.total_errors,
        }


_stats = RequestStats()

# Apply once at module load so all provider probes/calls are protected.
_disable_broken_localhost_proxy()

# ── Bedrock inter-call throttle ───────────────────────────────────────────────
# Bedrock Claude Sonnet has a low requests-per-minute quota on the default
# on-demand tier. Spacing calls by at least 0.5s prevents bursting into the
# rate limit when the agent loop fires iterations back-to-back.
_bedrock_last_call: float = 0.0
_bedrock_throttle_lock = threading.Lock()
_BEDROCK_MIN_INTERVAL = float(os.getenv("BEDROCK_MIN_INTERVAL", "0.6"))  # seconds


def _bedrock_throttle():
    """Block until the minimum inter-call interval has elapsed."""
    global _bedrock_last_call
    with _bedrock_throttle_lock:
        now = time.monotonic()
        elapsed = now - _bedrock_last_call
        if elapsed < _BEDROCK_MIN_INTERVAL:
            time.sleep(_BEDROCK_MIN_INTERVAL - elapsed)
        _bedrock_last_call = time.monotonic()


def _backoff_wait(attempt: int, is_rate_limit: bool) -> float:
    """Return backoff seconds. Rate-limit errors use longer waits."""
    if is_rate_limit:
        # 5s → 15s → 30s for rate limits — Bedrock needs more breathing room
        return min(30, 5 * (attempt + 1))
    # Standard: 2s → 4s → 8s
    return min(10, 2 ** (attempt + 1))

# Per-response usage events for Builder/Validation AI tracking.
_usage_events: list[dict] = []
_usage_lock = threading.Lock()
_usage_sequence = 0
_usage_report_path = Path(
    os.getenv(
        "TOKEN_USAGE_REPORT_PATH",
        str(Path(WORKSPACE_DIR) / "token_usage_report.txt"),
    )
)


def _ensure_usage_report_header() -> None:
    _usage_report_path.parent.mkdir(parents=True, exist_ok=True)
    if _usage_report_path.exists():
        return
    _usage_report_path.write_text(
        "Token Usage Report (Builder AI + Validation AI)\n"
        f"Generated (UTC): {datetime.now(timezone.utc).isoformat()}\n"
        "Columns: response_id | timestamp_utc | agent | model | input_tokens | output_tokens | total_tokens\n\n",
        encoding="utf-8",
    )


def _record_usage_event(
    *,
    agent_label: str,
    model_name: str,
    input_tokens: int,
    output_tokens: int,
) -> None:
    global _usage_sequence
    total_tokens = input_tokens + output_tokens
    _stats.record(input_tokens=input_tokens, output_tokens=output_tokens)

    with _usage_lock:
        _usage_sequence += 1
        event = {
            "response_id": _usage_sequence,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "agent": agent_label or "unknown",
            "model": model_name or LLM_MODEL,
            "input_tokens": int(input_tokens),
            "output_tokens": int(output_tokens),
            "total_tokens": int(total_tokens),
        }
        _usage_events.append(event)
        _ensure_usage_report_header()
        with _usage_report_path.open("a", encoding="utf-8") as f:
            f.write(
                f"{event['response_id']} | {event['timestamp_utc']} | "
                f"{event['agent']} | {event['model']} | "
                f"{event['input_tokens']} | {event['output_tokens']} | {event['total_tokens']}\n"
            )


def get_stats() -> dict:
    return _stats.summary()


def get_usage_events() -> list[dict]:
    with _usage_lock:
        return list(_usage_events)


def _extract_usage_tokens(resp) -> tuple[int, int]:
    """
    Normalize token usage across provider/SDK response variants.

    Supports both legacy keys (prompt_tokens/completion_tokens) and newer
    keys (input_tokens/output_tokens), whether usage is an object or dict.
    """
    usage = getattr(resp, "usage", None)
    if not usage:
        return 0, 0

    if isinstance(usage, Mapping):
        usage_dict = dict(usage)
    elif hasattr(usage, "model_dump"):
        usage_dict = usage.model_dump() or {}
    elif hasattr(usage, "dict"):
        usage_dict = usage.dict() or {}
    else:
        usage_dict = {}

    def _read_int(*keys: str) -> int:
        for k in keys:
            if k in usage_dict and usage_dict[k] is not None:
                try:
                    return int(usage_dict[k])
                except Exception:
                    pass
            v = getattr(usage, k, None)
            if v is not None:
                try:
                    return int(v)
                except Exception:
                    pass
        return 0

    input_tokens = _read_int("prompt_tokens", "input_tokens")
    output_tokens = _read_int("completion_tokens", "output_tokens")

    # Fallback from total_tokens if one side is missing.
    total_tokens = _read_int("total_tokens")
    if total_tokens > 0 and (input_tokens == 0 or output_tokens == 0):
        known = input_tokens + output_tokens
        remaining = max(total_tokens - known, 0)
        if input_tokens == 0 and output_tokens > 0:
            input_tokens = remaining
        elif output_tokens == 0 and input_tokens > 0:
            output_tokens = remaining

    return input_tokens, output_tokens


def _is_rate_limited_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    keywords = (
        "too many requests",
        "ratelimit",
        "rate limit",
        "429",
        "throttl",
        "capacity",
    )
    return any(k in msg for k in keywords)


# ── Provider Detection ────────────────────────────────────────────────────────

def _is_ollama(model: str = "") -> bool:
    m = (model or LLM_MODEL).lower()
    return any(p in m for p in ["ollama", "ollama_chat"])


def _is_bedrock(model: str = "") -> bool:
    return (model or LLM_MODEL).lower().startswith("bedrock/")


def _is_azure(model: str = "") -> bool:
    return (model or LLM_MODEL).lower().startswith("azure/")


def _normalize_temperature_for_model(model_name: str, temperature: float) -> float:
    """
    Normalize temperature for provider/model quirks.
    GPT-5 family currently expects temperature=1 in many tool-calling paths.
    """
    m = (model_name or "").lower()
    if "gpt-5" in m:
        return 1.0
    return temperature


def _ollama_model_name() -> str:
    """Strip ollama/ or ollama_chat/ prefix to get raw model name."""
    if "/" in LLM_MODEL:
        return LLM_MODEL.split("/", 1)[-1]
    return LLM_MODEL


def _ensure_aws_env():
    """Ensure AWS credentials are set in os.environ for boto3/LiteLLM."""
    if AWS_ACCESS_KEY_ID and "AWS_ACCESS_KEY_ID" not in os.environ:
        os.environ["AWS_ACCESS_KEY_ID"] = AWS_ACCESS_KEY_ID
    if AWS_SECRET_ACCESS_KEY and "AWS_SECRET_ACCESS_KEY" not in os.environ:
        os.environ["AWS_SECRET_ACCESS_KEY"] = AWS_SECRET_ACCESS_KEY
    if AWS_REGION_NAME and "AWS_REGION_NAME" not in os.environ:
        os.environ["AWS_REGION_NAME"] = AWS_REGION_NAME


def _ensure_azure_env():
    """Ensure Azure credentials are set in os.environ for LiteLLM."""
    if AZURE_API_KEY and "AZURE_API_KEY" not in os.environ:
        os.environ["AZURE_API_KEY"] = AZURE_API_KEY
    if AZURE_API_BASE and "AZURE_API_BASE" not in os.environ:
        os.environ["AZURE_API_BASE"] = AZURE_API_BASE
    if AZURE_API_VERSION and "AZURE_API_VERSION" not in os.environ:
        os.environ["AZURE_API_VERSION"] = AZURE_API_VERSION


# ── Startup Health Check ─────────────────────────────────────────────────────

def probe_llm() -> bool:
    if _is_ollama():
        return _probe_ollama()
    if _is_bedrock():
        return _probe_bedrock()
    if _is_azure():
        return _probe_azure()
    return _probe_cloud()


def _probe_ollama() -> bool:
    """Check Ollama server is up and model is available."""
    try:
        base = LLM_API_BASE.rstrip("/")
        resp = httpx.get(f"{base}/api/tags", timeout=5)
        if resp.status_code != 200:
            return False

        model_name = _ollama_model_name()
        models = [m["name"] for m in resp.json().get("models", [])]

        if not any(model_name in m for m in models):
            logger.warning(
                f"Ollama is up but model '{model_name}' not found. "
                f"Loaded models: {models}"
            )
            return False

        logger.info(f"✅ LLM ready: {LLM_MODEL} at {base}")
        return True
    except Exception as e:
        logger.warning(f"LLM probe failed: {e}")
        return False


def _probe_bedrock() -> bool:
    """Check AWS Bedrock connectivity with a tiny completion."""
    _ensure_aws_env()
    try:
        from litellm import completion
        resp = completion(
            model=LLM_MODEL,
            messages=[{"role": "user", "content": "ping"}],
            max_tokens=5,
            timeout=15,
            # DO NOT pass api_key — Bedrock uses boto3 credential chain
        )
        logger.info(f"✅ LLM ready (Bedrock): {LLM_MODEL} in {AWS_REGION_NAME}")
        return True
    except Exception as e:
        msg = str(e).lower()
        if "too many requests" in msg or "ratelimit" in msg or "rate limit" in msg:
            logger.warning(f"Bedrock probe rate-limited but reachable: {e}")
            return True
        logger.warning(f"Bedrock probe failed: {e}")
        return False


def _probe_azure() -> bool:
    """Check Azure Foundry connectivity with a tiny completion."""
    _ensure_azure_env()
    try:
        from litellm import completion
        resp = completion(
            model=LLM_MODEL,
            messages=[{"role": "user", "content": "ping"}],
            max_tokens=20,
            timeout=15,
        )
        logger.info(f"✅ LLM ready (Azure Foundry): {LLM_MODEL}")
        return True
    except Exception as e:
        msg = str(e).lower()
        if "too many requests" in msg or "ratelimit" in msg or "rate limit" in msg:
            logger.warning(f"Azure probe rate-limited but reachable: {e}")
            return True
        logger.warning(f"Azure probe failed: {e}")
        return False


def _probe_cloud() -> bool:
    """Check cloud provider with a tiny completion."""
    try:
        from litellm import completion
        resp = completion(
            model=LLM_MODEL,
            messages=[{"role": "user", "content": "ping"}],
            max_tokens=5,
            api_key=LLM_API_KEY or None,
            timeout=10,
        )
        logger.info(f"✅ LLM ready: {LLM_MODEL}")
        return True
    except Exception as e:
        msg = str(e).lower()
        if "too many requests" in msg or "ratelimit" in msg or "rate limit" in msg:
            logger.warning(f"Cloud probe rate-limited but reachable: {e}")
            return True
        logger.warning(f"LLM probe failed: {e}")
        return False


def unload_ollama_model() -> bool:
    """Manually tell Ollama to unload the current model from VRAM."""
    if not _is_ollama():
        return True
    try:
        base = LLM_API_BASE.rstrip("/")
        model_name = _ollama_model_name()
        logger.info(f"🧹 Unloading Ollama model '{model_name}' from VRAM...")
        # Sending keep_alive=0 unloads it immediately
        resp = httpx.post(
            f"{base}/api/generate",
            json={"model": model_name, "keep_alive": 0},
            timeout=10.0
        )
        if resp.status_code == 200:
            logger.info("✅ Model unloaded successfully.")
            return True
        logger.warning(f"Failed to unload model: {resp.text}")
    except Exception as e:
        logger.warning(f"Error unloading model: {e}")
    return False


def wait_for_ollama(max_wait: int = 30) -> bool:
    """Wait for Ollama server to become responsive."""
    if not _is_ollama():
        return True
    logger.info(f"⏳ Waiting up to {max_wait}s for Ollama to become responsive...")
    base = LLM_API_BASE.rstrip("/")
    start = time.time()
    while time.time() - start < max_wait:
        try:
            resp = httpx.get(f"{base}/api/tags", timeout=3.0)
            if resp.status_code == 200:
                logger.info("✅ Ollama is responsive!")
                return True
        except Exception:
            pass
        time.sleep(2)
    logger.warning("❌ Ollama did not respond in time.")
    return False


# ── Direct Ollama Call ────────────────────────────────────────────────────────

def _call_ollama(
    messages: list,
    temperature: float,
    max_tokens: int,
    agent_label: str = "unknown",
    model_name: str = "",
) -> str:
    """
    Call Ollama's /api/chat with streaming enabled.
    Waits infinitely for the model to think (no timeouts).
    Tokens are printed instantly to the console.
    """
    base = LLM_API_BASE.rstrip("/")
    url = f"{base}/api/chat"
    model_name = _ollama_model_name()

    payload = {
        "model": model_name,
        "messages": messages,
        "stream": True,
        "options": {
            "temperature": temperature,
            "num_predict": max_tokens,
            "num_ctx": int(os.getenv("NUM_CTX", "32768")),
        },
    }

    logger.info(
        f"Ollama request: model={model_name}, msgs={len(messages)} "
        f"(Infinite Timeout — waiting for first token...)"
    )

    print(f"\n{'─'*70}", flush=True)
    print(f"🤖 QWEN STREAMING [{model_name}]:", flush=True)
    print(f"{'─'*70}", flush=True)

    full_text = []
    in_tokens = 0
    out_tokens = 0

    # Ensure memory-safe timeout fallback based on system configured timeout bound
    timeout_duration = float(LLM_TIMEOUT) if LLM_TIMEOUT else 1800.0
    timeout = httpx.Timeout(timeout_duration)
    
    with httpx.Client(timeout=timeout) as client:
        # We MUST use iter_bytes() to avoid buffering issues waiting for newlines
        with client.stream("POST", url, json=payload) as resp:
            resp.raise_for_status()
            
            buffer = ""
            for byte_chunk in resp.iter_bytes():
                if not byte_chunk:
                    continue
                    
                buffer += byte_chunk.decode("utf-8")
                
                # Try to parse complete JSON objects out of the buffer
                while "\n" in buffer:
                    line, buffer = buffer.split("\n", 1)
                    line = line.strip()
                    if not line:
                        continue
                        
                    try:
                        chunk = json.loads(line)
                    except json.JSONDecodeError:
                        # If a single line is cut off (rare for Ollama, but possible), put it back
                        buffer = line + "\n" + buffer
                        break

                    token = chunk.get("message", {}).get("content", "")
                    if token:
                        sys.stdout.write(token)
                        sys.stdout.flush()
                        full_text.append(token)

                    if chunk.get("done"):
                        in_tokens  = chunk.get("prompt_eval_count", 0)
                        out_tokens = chunk.get("eval_count", 0)
                        eval_dur   = chunk.get("eval_duration", 0) / 1e9
                        total_dur  = chunk.get("total_duration", 0) / 1e9
                        tok_rate   = out_tokens / max(eval_dur, 0.001)
                        print(f"\n{'─'*70}", flush=True)
                        print(
                            f"✅ Done — in: {in_tokens} tok | out: {out_tokens} tok | "
                            f"{tok_rate:.1f} tok/s | total: {total_dur:.1f}s",
                            flush=True,
                        )
                        print(f"{'─'*70}\n", flush=True)

    _record_usage_event(
        agent_label=agent_label,
        model_name=model_name or LLM_MODEL,
        input_tokens=in_tokens,
        output_tokens=out_tokens,
    )
    text = "".join(full_text).strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
    return text



# ── Bedrock Call via LiteLLM ──────────────────────────────────────────────────

def _call_bedrock(
    messages: list,
    temperature: float,
    max_tokens: int,
    model: str = "",
    agent_label: str = "unknown",
) -> str:
    """Call AWS Bedrock via LiteLLM (handles boto3 internally)."""
    from litellm import completion

    _ensure_aws_env()
    use_model = model or LLM_MODEL

    logger.info(
        f"Bedrock request: model={use_model}, msgs={len(messages)}, "
        f"region={AWS_REGION_NAME}"
    )

    kwargs = {
        "model": use_model,
        "messages": messages,
        "temperature": temperature,
        "max_tokens": max_tokens,
        "timeout": LLM_TIMEOUT,
        # DO NOT pass api_key — Bedrock uses boto3 credential chain
    }

    resp = completion(**kwargs)

    # Track usage
    in_tok, out_tok = _extract_usage_tokens(resp)
    if in_tok or out_tok:
        _record_usage_event(
            agent_label=agent_label,
            model_name=use_model,
            input_tokens=in_tok,
            output_tokens=out_tok,
        )
        logger.info(f"✅ Bedrock done — in: {in_tok} tok | out: {out_tok} tok")
    else:
        _record_usage_event(
            agent_label=agent_label,
            model_name=use_model,
            input_tokens=0,
            output_tokens=0,
        )
        logger.warning(
            "Bedrock response did not include token usage; recorded zeros "
            f"(agent={agent_label}, model={use_model})"
        )

    text = resp.choices[0].message.content.strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    return text


# ── Azure Call via LiteLLM ────────────────────────────────────────────────────

def _call_azure(
    messages: list,
    temperature: float,
    max_tokens: int,
    model: str = "",
    agent_label: str = "unknown",
) -> str:
    """Call Azure Foundry via LiteLLM."""
    import litellm
    from litellm import completion

    # GPT-5 models reject custom temperatures; this tells LiteLLM to auto-drop them
    litellm.drop_params = True

    _ensure_azure_env()
    use_model = model or LLM_MODEL

    logger.info(f"Azure Foundry request: model={use_model}, msgs={len(messages)}")

    safe_temperature = _normalize_temperature_for_model(use_model, temperature)
    kwargs = {
        "model": use_model,
        "messages": messages,
        "temperature": safe_temperature,
        "max_tokens": max_tokens,
        "timeout": LLM_TIMEOUT,
    }

    resp = completion(**kwargs)

    # Track usage
    in_tok, out_tok = _extract_usage_tokens(resp)
    if in_tok or out_tok:
        _record_usage_event(
            agent_label=agent_label,
            model_name=use_model,
            input_tokens=in_tok,
            output_tokens=out_tok,
        )
        logger.info(f"✅ Azure done — in: {in_tok} tok | out: {out_tok} tok")
    else:
        _record_usage_event(
            agent_label=agent_label,
            model_name=use_model,
            input_tokens=0,
            output_tokens=0,
        )
        logger.warning(
            "Azure response did not include token usage; recorded zeros "
            f"(agent={agent_label}, model={use_model})"
        )

    text = resp.choices[0].message.content.strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    return text


# ── Cloud Call via LiteLLM ────────────────────────────────────────────────────

def _call_cloud(
    messages: list,
    temperature: float,
    max_tokens: int,
    agent_label: str = "unknown",
) -> str:
    """Call cloud providers via LiteLLM."""
    from litellm import completion

    safe_temperature = _normalize_temperature_for_model(LLM_MODEL, temperature)
    kwargs = {
        "model": LLM_MODEL,
        "messages": messages,
        "temperature": safe_temperature,
        "max_tokens": max_tokens,
        "timeout": LLM_TIMEOUT,
    }

    if LLM_API_KEY:
        kwargs["api_key"] = LLM_API_KEY

    resp = completion(**kwargs)

    # Track usage
    in_tok, out_tok = _extract_usage_tokens(resp)
    if in_tok or out_tok:
        _record_usage_event(
            agent_label=agent_label,
            model_name=LLM_MODEL,
            input_tokens=in_tok,
            output_tokens=out_tok,
        )
    else:
        _record_usage_event(
            agent_label=agent_label,
            model_name=LLM_MODEL,
            input_tokens=0,
            output_tokens=0,
        )
        logger.warning(
            "Cloud response did not include token usage; recorded zeros "
            f"(agent={agent_label}, model={LLM_MODEL})"
        )

    text = resp.choices[0].message.content.strip()
    text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()

    return text


# ── Main LLM Call ─────────────────────────────────────────────────────────────

def call_llm(
    system_prompt: str,
    user_prompt: str,
    temperature: float = LLM_TEMPERATURE,
    max_tokens: int = LLM_MAX_TOKENS,
    json_mode: bool = False,
    conversation: Optional[list] = None,
    model_override: Optional[str] = None,
    agent_label: str = "unknown",
) -> str:
    """
    Call the LLM. Routes to Ollama, Bedrock, or cloud (LiteLLM).

    Args:
        system_prompt: Sets the LLM identity/role.
        user_prompt:   The actual task/question.
        temperature:   0.0 = deterministic, 1.0 = creative.
        max_tokens:    Max response length.
        json_mode:     If True, instructs model to respond with raw JSON only.
        conversation:  Optional full conversation history (overrides system+user).
        model_override: Optional model name to use instead of LLM_MODEL.
                        Used by hacker_agent to call a different (cheaper) model.

    Returns:
        The model's response text (think-blocks stripped).
    """
    effective_model = model_override or LLM_MODEL

    if json_mode:
        system_prompt += (
            "\n\nCRITICAL: Respond ONLY with valid JSON. "
            "No markdown, no explanation, no code fences. Raw JSON only."
        )

    # Build messages
    if conversation:
        messages = conversation
    else:
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ]

    # Pick the right backend based on the effective model
    if _is_ollama(effective_model):
        backend_fn = _call_ollama
        call_args = (messages, temperature, max_tokens, agent_label, effective_model)
    elif _is_bedrock(effective_model):
        backend_fn = _call_bedrock
        call_args = (messages, temperature, max_tokens, effective_model, agent_label)
    elif _is_azure(effective_model):
        backend_fn = _call_azure
        call_args = (messages, temperature, max_tokens, effective_model, agent_label)
    else:
        backend_fn = _call_cloud
        call_args = (messages, temperature, max_tokens, agent_label)

    # Apply Bedrock inter-call throttle before the first attempt
    if _is_bedrock(effective_model):
        _bedrock_throttle()

    # Retry with backoff (longer waits for rate-limit errors)
    max_retries = 3
    last_error = None

    for attempt in range(max_retries + 1):
        try:
            return backend_fn(*call_args)

        except Exception as e:
            last_error = e
            _stats.total_errors += 1
            is_rl = _is_rate_limited_error(e)

            if attempt < max_retries:
                wait = _backoff_wait(attempt, is_rl)
                logger.warning(
                    f"LLM call failed (attempt {attempt + 1}/{max_retries + 1}): "
                    f"{type(e).__name__}: {e}. Retrying in {wait}s..."
                )
                time.sleep(wait)
                if _is_bedrock(effective_model):
                    _bedrock_throttle()
            else:
                logger.error(f"LLM call failed after {max_retries + 1} attempts: {e}")

    if last_error and _is_rate_limited_error(last_error):
        raise LLMCooldownError(
            f"LLM cooldown required after repeated rate-limit responses: {last_error}"
        )

    raise RuntimeError(
        f"LLM request failed after {max_retries + 1} attempts: "
        f"{type(last_error).__name__}: {last_error}"
    )


def call_llm_with_tools(
    *,
    system_prompt: str,
    conversation: list[dict],
    tools: list[dict],
    tool_choice: str | dict = "auto",
    temperature: float = LLM_TEMPERATURE,
    max_tokens: int = LLM_MAX_TOKENS,
    model_override: Optional[str] = None,
    agent_label: str = "unknown",
) -> dict[str, Any]:
    """
    Native function-calling wrapper for LiteLLM.

    Returns:
      {
        "content": str,
        "tool_calls": [{"id": str, "name": str, "arguments": dict}],
        "raw": response_object,
      }
    """
    import litellm
    from litellm import completion

    effective_model = model_override or LLM_MODEL
    messages = [{"role": "system", "content": system_prompt}] + list(conversation)

    litellm.drop_params = True
    safe_temperature = _normalize_temperature_for_model(effective_model, temperature)

    kwargs: dict[str, Any] = {
        "model": effective_model,
        "messages": messages,
        "tools": tools,
        "tool_choice": tool_choice,
        "temperature": safe_temperature,
        "max_tokens": max_tokens,
        "timeout": LLM_TIMEOUT,
    }

    # Keep provider-specific env bridges
    if _is_azure(effective_model):
        _ensure_azure_env()
        # IMPORTANT: do not pass generic LLM_API_BASE for Azure calls.
        # LiteLLM should use AZURE_API_BASE/AZURE_API_KEY from env.
    elif _is_bedrock(effective_model):
        _ensure_aws_env()
        # IMPORTANT: Bedrock uses boto credential chain; no generic api_base/api_key.
    else:
        # Generic cloud providers (OpenAI-compatible, etc.)
        if LLM_API_BASE:
            kwargs["api_base"] = LLM_API_BASE
        if LLM_API_KEY:
            kwargs["api_key"] = LLM_API_KEY

    # Apply Bedrock inter-call throttle before the first attempt
    if _is_bedrock(effective_model):
        _bedrock_throttle()

    max_retries = 3
    last_error = None
    for attempt in range(max_retries + 1):
        try:
            resp = completion(**kwargs)
            in_tok, out_tok = _extract_usage_tokens(resp)
            _record_usage_event(
                agent_label=agent_label,
                model_name=effective_model,
                input_tokens=in_tok,
                output_tokens=out_tok,
            )

            msg = resp.choices[0].message
            raw_calls = getattr(msg, "tool_calls", None) or []
            parsed_calls = []
            for tc in raw_calls:
                fn = getattr(tc, "function", None)
                if fn is None:
                    continue
                raw_args = getattr(fn, "arguments", "{}") or "{}"
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
                except Exception:
                    args = {}
                parsed_calls.append({
                    "id": getattr(tc, "id", ""),
                    "name": getattr(fn, "name", ""),
                    "arguments": args,
                })

            content = getattr(msg, "content", "") or ""
            content = re.sub(r"<think>.*?</think>", "", content, flags=re.DOTALL).strip()
            return {"content": content, "tool_calls": parsed_calls, "raw": resp}
        except Exception as e:
            last_error = e
            _stats.total_errors += 1
            is_rl = _is_rate_limited_error(e)

            if attempt < max_retries:
                wait = _backoff_wait(attempt, is_rl)
                logger.warning(
                    f"LLM tool call failed (attempt {attempt + 1}/{max_retries + 1}): "
                    f"{type(e).__name__}: {e}. Retrying in {wait}s..."
                )
                time.sleep(wait)
                if _is_bedrock(effective_model):
                    _bedrock_throttle()
            else:
                logger.error(f"LLM tool call failed after {max_retries + 1} attempts: {e}")

    if last_error and _is_rate_limited_error(last_error):
        raise LLMCooldownError(
            f"LLM tool cooldown required after repeated rate-limit responses: {last_error}"
        )

    raise RuntimeError(
        f"LLM tool request failed after {max_retries + 1} attempts: "
        f"{type(last_error).__name__}: {last_error}"
    )


# ── Async LLM Call ────────────────────────────────────────────────────────────

async def call_llm_async(
    system_prompt: str,
    user_prompt: str,
    temperature: float = LLM_TEMPERATURE,
    max_tokens: int = LLM_MAX_TOKENS,
    json_mode: bool = False,
    agent_label: str = "unknown",
) -> str:
    """Async version of call_llm."""
    import asyncio

    if json_mode:
        system_prompt += (
            "\n\nCRITICAL: Respond ONLY with valid JSON. "
            "No markdown, no explanation, no code fences. Raw JSON only."
        )

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": user_prompt},
    ]

    if _is_ollama():
        # Run synchronous Ollama call in a thread pool
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, _call_ollama, messages, temperature, max_tokens, agent_label, LLM_MODEL,
        )
    elif _is_bedrock():
        # Run synchronous Bedrock call in a thread pool
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, _call_bedrock, messages, temperature, max_tokens, LLM_MODEL, agent_label,
        )
    elif _is_azure():
        # Run synchronous Azure call in a thread pool
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(
            None, _call_azure, messages, temperature, max_tokens, LLM_MODEL, agent_label,
        )
    else:
        from litellm import acompletion

        kwargs = {
            "model": LLM_MODEL,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
            "timeout": LLM_TIMEOUT,
        }
        if LLM_API_KEY:
            kwargs["api_key"] = LLM_API_KEY

        max_retries = 3
        last_error = None

        for attempt in range(max_retries + 1):
            try:
                resp = await acompletion(**kwargs)
                in_tok, out_tok = _extract_usage_tokens(resp)
                if in_tok or out_tok:
                    _record_usage_event(
                        agent_label=agent_label,
                        model_name=LLM_MODEL,
                        input_tokens=in_tok,
                        output_tokens=out_tok,
                    )
                else:
                    _record_usage_event(
                        agent_label=agent_label,
                        model_name=LLM_MODEL,
                        input_tokens=0,
                        output_tokens=0,
                    )
                    logger.warning(
                        "Async cloud response did not include token usage; "
                        f"recorded zeros (agent={agent_label}, model={LLM_MODEL})"
                    )
                text = resp.choices[0].message.content.strip()
                text = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL).strip()
                return text
            except Exception as e:
                last_error = e
                _stats.total_errors += 1
                if attempt < max_retries:
                    wait = min(10, 2 ** (attempt + 1))
                    logger.warning(f"Async LLM call failed (attempt {attempt + 1}): {e}")
                    await asyncio.sleep(wait)

        raise RuntimeError(f"Async LLM failed after {max_retries + 1} attempts: {last_error}")


# ── JSON Helper ───────────────────────────────────────────────────────────────

def call_llm_for_json(
    system_prompt: str,
    user_prompt: str,
    temperature: float = 0.1,
    agent_label: str = "unknown",
    model_override: Optional[str] = None,
) -> dict:
    """
    Call LLM and parse the response as JSON.
    Retries once with a correction prompt if parsing fails.
    """
    raw = call_llm(
        system_prompt, user_prompt,
        json_mode=True, temperature=temperature,
        agent_label=agent_label,
        model_override=model_override,
    )

    def _clean_and_parse(text: str) -> dict:
        text = text.strip()
        # Strip markdown fences if the model still added them
        if text.startswith("```"):
            lines = text.split("\n")
            text = "\n".join(
                lines[1:-1] if lines[-1].strip() == "```" else lines[1:]
            )
        # Try to extract JSON from surrounding text
        if not text.startswith("{") and not text.startswith("["):
            for i, c in enumerate(text):
                if c in "{[":
                    text = text[i:]
                    break
        return json.loads(text, strict=False)

    try:
        return _clean_and_parse(raw)
    except json.JSONDecodeError:
        logger.warning("JSON parse failed — retrying with correction prompt")
        correction = (
            f"Your previous response could not be parsed as JSON:\n\n{raw[:500]}\n\n"
            "Return ONLY valid JSON. No other text."
        )
        raw2 = call_llm(
            system_prompt, correction,
            json_mode=True, temperature=0.0,
            agent_label=agent_label,
            model_override=model_override,
        )
        return _clean_and_parse(raw2)
