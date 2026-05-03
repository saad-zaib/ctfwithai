"""
tools/memory.py - Context and memory tools.

Provides web search via Tavily and session-scoped notes so agents can
persist important findings across long runs.
"""

import json
import logging
from typing import Any

from config import TAVILY_API_KEY

logger = logging.getLogger(__name__)

_session_notes: dict[str, Any] = {}
_spec: dict = {}


def set_spec(spec: dict):
    """Called by the agent at start to make the original spec available."""
    global _spec
    _spec = spec


def _normalize_tavily_results(results: list[dict[str, Any]]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    for item in results or []:
        normalized.append(
            {
                "title": str(item.get("title", "")).strip(),
                "url": str(item.get("url", "")).strip(),
                "snippet": str(item.get("content", "")).strip()[:1200],
                "score": item.get("score"),
                "published_date": item.get("published_date"),
            }
        )
    return normalized


def web_search(query: str, max_results: int = 5, output_format: str = "text") -> str:
    """
    Search the web for dependency compatibility and exploit feasibility hints.

    output_format:
      - text (default): compact human-readable bullets
      - json: normalized JSON payload (stable shape for agents)
    """
    try:
        from tavily import TavilyClient

        docker_keywords = ["docker", "image", "tag", "dockerfile", "from", "base image"]
        is_docker_query = any(kw in query.lower() for kw in docker_keywords)

        client = TavilyClient(TAVILY_API_KEY)

        search_kwargs: dict[str, Any] = {
            "query": query,
            "max_results": max_results,
            "search_depth": "basic",
        }

        if is_docker_query:
            search_kwargs["include_domains"] = ["hub.docker.com", "docs.docker.com"]
            search_kwargs["query"] = f"docker hub {query}"

        response = client.search(**search_kwargs)
        normalized = _normalize_tavily_results(response.get("results", []))
        payload = {
            "engine": "tavily",
            "query": query,
            "max_results": max_results,
            "result_count": len(normalized),
            "results": normalized,
        }

        if output_format.lower() in {"json", "structured"}:
            # Return normalized evidence only; avoid raw payload bloat.
            return json.dumps(payload, ensure_ascii=False)

        if not normalized:
            return f"No results for: {query}"

        formatted = []
        for item in normalized:
            title = item.get("title", "")
            content = item.get("snippet", "")
            url = item.get("url", "")
            score = item.get("score")
            score_text = f" [score={score}]" if score is not None else ""
            formatted.append(f"- {title}{score_text}\n  {content}\n  {url}")

        return f"Search: '{query}'\n\n" + "\n\n".join(formatted)

    except ImportError:
        return (
            "ERROR: tavily-python is not installed.\n"
            "Run: pip install tavily-python"
        )
    except Exception as e:
        return f"ERROR: Web search failed: {type(e).__name__}: {e}"


def save_note(key: str, value: str) -> str:
    """Save a key-value note that persists within this generation session."""
    _session_notes[key] = value
    return f"OK: Note saved - '{key}'"


def get_note(key: str) -> str:
    """Retrieve a previously saved note by key."""
    if key not in _session_notes:
        return f"NOTE NOT FOUND: '{key}'. Available keys: {list(_session_notes.keys())}"
    return _session_notes[key]


def list_notes() -> str:
    """List all notes saved in this session."""
    if not _session_notes:
        return "(no notes saved yet)"
    lines = [f"  {k}: {str(v)[:100]}" for k, v in _session_notes.items()]
    return "Session Notes:\n" + "\n".join(lines)


def get_spec() -> str:
    """Return the original lab specification as JSON text."""
    if not _spec:
        return "ERROR: No spec loaded."
    return json.dumps(_spec, indent=2)
