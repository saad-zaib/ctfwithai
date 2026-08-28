"""
config.py — All configuration in one place.
"""

import os
from dotenv import load_dotenv

load_dotenv()

# ─────────────────────────────────────────────
# PROVIDER SELECTION
# ─────────────────────────────────────────────
USE_AZURE = os.getenv("USE_AZURE", "false").lower() == "true"
USE_AWS = os.getenv("USE_AWS", "false").lower() == "true"

if USE_AZURE and USE_AWS:
    raise ValueError("Configuration Error: Cannot set both USE_AZURE and USE_AWS to true.")

if USE_AZURE:
    LLM_MODEL = os.getenv("AZURE_LLM_MODEL", "azure/gpt-4o")
    VALIDATOR_MODEL = os.getenv("AZURE_VALIDATOR_MODEL", "azure/gpt-4o-mini")
elif USE_AWS:
    LLM_MODEL = os.getenv("AWS_LLM_MODEL", "bedrock/us.anthropic.claude-sonnet-4-5-20250929-v1:0")
    VALIDATOR_MODEL = os.getenv("AWS_VALIDATOR_MODEL", "bedrock/us.anthropic.claude-haiku-4-5-20251001-v1:0")
else:
    # Fallback (e.g. Ollama)
    LLM_MODEL = os.getenv("LLM_MODEL", os.getenv("QWEN_MODEL_NAME", "ollama_chat/qwen3:30b-a3b"))
    VALIDATOR_MODEL = os.getenv("VALIDATOR_MODEL", "")

# New architecture defaults (2026 cutover):
# Every agent model is independently routable from .env.
# We allow friendly aliases (e.g., "GPT-5500 Codex") and resolve them to
# provider-qualified model IDs for LiteLLM compatibility.
DEFAULT_AGENT_MODEL = os.getenv("DEFAULT_AGENT_MODEL", "GPT-5500 Codex")


def _resolve_agent_model(raw_model: str) -> str:
    m = (raw_model or "").strip()
    if not m:
        return LLM_MODEL
    # Provider-qualified models are passed through directly.
    if "/" in m:
        return m
    alias = m.lower()
    # Friendly alias mapping. Override target via env if needed.
    if alias in {"gpt-5500 codex", "gpt5500 codex", "gpt_5500_codex"}:
        return os.getenv("MODEL_ALIAS_GPT_5500_CODEX", LLM_MODEL)
    # Unknown non-qualified model names fall back to current provider model.
    return LLM_MODEL


MODEL_RESEARCHER = _resolve_agent_model(os.getenv("MODEL_RESEARCHER", DEFAULT_AGENT_MODEL))
MODEL_ARCHITECT = _resolve_agent_model(os.getenv("MODEL_ARCHITECT", DEFAULT_AGENT_MODEL))
MODEL_CODER = _resolve_agent_model(os.getenv("MODEL_CODER", DEFAULT_AGENT_MODEL))
MODEL_CRITIC = _resolve_agent_model(os.getenv("MODEL_CRITIC", DEFAULT_AGENT_MODEL))
MODEL_DEVOPS = _resolve_agent_model(os.getenv("MODEL_DEVOPS", DEFAULT_AGENT_MODEL))
MODEL_VALIDATOR = _resolve_agent_model(os.getenv("MODEL_VALIDATOR", VALIDATOR_MODEL or DEFAULT_AGENT_MODEL))

LLM_API_BASE = os.getenv(
    "LLM_API_BASE",
    os.getenv("QWEN_BASE_URL", "http://localhost:11434"),
)

LLM_API_KEY  = os.getenv("LLM_API_KEY", os.getenv("OPENAI_API_KEY", ""))
LLM_TIMEOUT  = int(os.getenv("LLM_TIMEOUT", os.getenv("QWEN_TIMEOUT", "300")))
LLM_TEMPERATURE = float(os.getenv("LLM_TEMPERATURE", "0.3"))
LLM_MAX_TOKENS  = int(os.getenv("LLM_MAX_TOKENS", "16384" if (USE_AZURE or USE_AWS) else "8192"))

# Per-agent runtime settings
RESEARCHER_MAX_ITERATIONS = int(os.getenv("RESEARCHER_MAX_ITERATIONS", "6"))
ARCHITECT_MAX_TOKENS = int(os.getenv("ARCHITECT_MAX_TOKENS", "4000"))
CODER_MAX_ITERATIONS = int(os.getenv("CODER_MAX_ITERATIONS", "20"))
CRITIC_MAX_ITERATIONS = int(os.getenv("CRITIC_MAX_ITERATIONS", "6"))
CRITIC_MAX_FAIL_STREAK = int(os.getenv("CRITIC_MAX_FAIL_STREAK", "3"))
CRITIC_MAX_TOTAL_FAILURES = int(os.getenv("CRITIC_MAX_TOTAL_FAILURES", "12"))
DEVOPS_MAX_ITERATIONS = int(os.getenv("DEVOPS_MAX_ITERATIONS", "12"))
VALIDATOR_MAX_ITERATIONS = int(os.getenv("VALIDATOR_MAX_ITERATIONS", "15"))
VALIDATION_MAX_ATTEMPTS = int(os.getenv("VALIDATION_MAX_ATTEMPTS", "1"))

PIPELINE_MAX_ROUTING_STEPS = int(os.getenv("PIPELINE_MAX_ROUTING_STEPS", "60"))

# ─────────────────────────────────────────────
# CONTEXT WINDOW (auto-scales with provider)
# ─────────────────────────────────────────────
# Frontier models (GPT-5, Claude, Qwen 200B+) have 128K-200K context.
# Local models (Qwen 30B via Ollama) typically have 32K.
_IS_FRONTIER = USE_AZURE or USE_AWS
CONTEXT_HISTORY_WINDOW = int(os.getenv("CONTEXT_HISTORY_WINDOW", "120" if _IS_FRONTIER else "60"))
CONTEXT_RECENT_FULL    = int(os.getenv("CONTEXT_RECENT_FULL", "40" if _IS_FRONTIER else "15"))
CONTEXT_COMPRESS_THRESHOLD = int(os.getenv("CONTEXT_COMPRESS_THRESHOLD", "1200" if _IS_FRONTIER else "600"))

# ─────────────────────────────────────────────
# AWS BEDROCK
# ─────────────────────────────────────────────
AWS_ACCESS_KEY_ID     = os.getenv("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY", "")
AWS_REGION_NAME       = os.getenv("AWS_REGION_NAME", "us-east-1")

# ─────────────────────────────────────────────
# AZURE FOUNDRY (OPENAI)
# ─────────────────────────────────────────────
AZURE_API_KEY     = os.getenv("AZURE_API_KEY", "")
AZURE_API_BASE    = os.getenv("AZURE_API_BASE", "")
AZURE_API_VERSION = os.getenv("AZURE_API_VERSION", "2024-02-15-preview")

# ─────────────────────────────────────────────
# BACKWARD COMPAT
# ─────────────────────────────────────────────
QWEN_BASE_URL   = LLM_API_BASE
QWEN_MODEL_NAME = LLM_MODEL.split("/", 1)[-1] if "/" in LLM_MODEL else LLM_MODEL
QWEN_TIMEOUT    = LLM_TIMEOUT

# ─────────────────────────────────────────────
# ENGINE SERVER
# ─────────────────────────────────────────────
ENGINE_HOST = os.getenv("ENGINE_HOST", "0.0.0.0")
ENGINE_PORT = int(os.getenv("ENGINE_PORT", "9001"))

# ─────────────────────────────────────────────
# WORKSPACE & DOCKER
# ─────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE_DIR        = os.getenv("WORKSPACE_DIR", os.path.join(BASE_DIR, "workspace"))

# Override incorrect hardcoded root paths if accidentally loaded from old .env
if "root/ctf-engine/workspace" in WORKSPACE_DIR:
    WORKSPACE_DIR = os.path.join(BASE_DIR, "workspace")
MAX_RETRIES          = int(os.getenv("MAX_RETRIES", "5"))
DOCKER_NETWORK_PREFIX = "ctflab"
LAB_SESSION_HOURS    = int(os.getenv("LAB_SESSION_HOURS", "0"))  # 0 = never expires

LAB_PORT_RANGE_START = int(os.getenv("LAB_PORT_RANGE_START", "3000"))
LAB_PORT_RANGE_END   = int(os.getenv("LAB_PORT_RANGE_END", "3999"))

# ─────────────────────────────────────────────
# AGENT SETTINGS
# Lowered from 150 — research+build+deploy only, no exploit phase
# ─────────────────────────────────────────────
MAX_AGENT_ITERATIONS = int(os.getenv("MAX_AGENT_ITERATIONS", "50"))
MAX_STEPS_PER_PHASE  = int(os.getenv("MAX_STEPS_PER_PHASE", "15"))

# ─────────────────────────────────────────────
# SEARCH (Tavily)
# ─────────────────────────────────────────────
TAVILY_API_KEY = os.getenv("TAVILY_API_KEY", "")

# ─────────────────────────────────────────────
# PHASE 4 — VALIDATION
# ─────────────────────────────────────────────
# Enable/disable the validation step
VALIDATOR_ENABLED = os.getenv("VALIDATOR_ENABLED", "true").lower() == "true"

# Phase 2: Max generation+validation retry attempts
MAX_GENERATION_RETRIES = int(os.getenv("MAX_GENERATION_RETRIES", "3"))

# ─────────────────────────────────────────────
# GENERATION TIERS
# ─────────────────────────────────────────────
# Per-tier timeout configuration (seconds)
# code_gen: AI writes all code from scratch
TIER_CODE_GEN_BUILD_TIMEOUT   = int(os.getenv("TIER_CODE_GEN_BUILD_TIMEOUT", "300"))
TIER_CODE_GEN_STARTUP_TIMEOUT = int(os.getenv("TIER_CODE_GEN_STARTUP_TIMEOUT", "30"))
TIER_CODE_GEN_TOTAL_MAX       = int(os.getenv("TIER_CODE_GEN_TOTAL_MAX", "330"))

# pre_built: Deploy real software from Docker Hub images
TIER_PRE_BUILT_BUILD_TIMEOUT   = int(os.getenv("TIER_PRE_BUILT_BUILD_TIMEOUT", "120"))
TIER_PRE_BUILT_STARTUP_TIMEOUT = int(os.getenv("TIER_PRE_BUILT_STARTUP_TIMEOUT", "120"))
TIER_PRE_BUILT_TOTAL_MAX       = int(os.getenv("TIER_PRE_BUILT_TOTAL_MAX", "240"))

# hybrid: AI writes custom app + deploys real backend software
TIER_HYBRID_BUILD_TIMEOUT   = int(os.getenv("TIER_HYBRID_BUILD_TIMEOUT", "360"))
TIER_HYBRID_STARTUP_TIMEOUT = int(os.getenv("TIER_HYBRID_STARTUP_TIMEOUT", "240"))
TIER_HYBRID_TOTAL_MAX       = int(os.getenv("TIER_HYBRID_TOTAL_MAX", "600"))

# Memory limits (MB) — enforced in docker-compose deploy.resources.limits.memory
LAB_MAX_MEMORY_MB = int(os.getenv("LAB_MAX_MEMORY_MB", "512"))

# Maximum Docker image size (bytes) — 1GB
LAB_MAX_IMAGE_SIZE_BYTES = int(os.getenv("LAB_MAX_IMAGE_SIZE_BYTES", str(1024 * 1024 * 1024)))

# Maximum acceptable CMS boot time (seconds)
LAB_MAX_STARTUP_WAIT = int(os.getenv("LAB_MAX_STARTUP_WAIT", "120"))
