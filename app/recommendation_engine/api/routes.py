"""
Recommendation Engine API routes.

Endpoints:
  GET  /api/users/{user_id}/recommendations   — get Top-N recommendations
  POST /api/users/{user_id}/interaction       — log a challenge interaction
  GET  /api/recommendations/trending          — trending challenges this week/month
"""

from fastapi import APIRouter, HTTPException, Depends, BackgroundTasks
from pydantic import BaseModel
from typing import Optional

from web.api.routes.auth import get_current_user
from web.api.dependencies import db
from web.api.config import logger
from recommendation_engine.engine import RecommendationEngine
from recommendation_engine.data.synthetic_generator import get_trend_scores

router = APIRouter(tags=["recommendations"])


def _assert_self_or_staff(user_id: str, current_user: dict):
    cuid = current_user.get("user_id", "")
    role = current_user.get("role", "")
    if cuid != user_id and role not in ("admin", "staff", "teacher"):
        raise HTTPException(status_code=403, detail="Access denied.")


def _fetch_context(user_id: str):
    """Fetch solve history, skill categories, and trend data for a user."""
    solves = db.get_user_solves(user_id, limit=500)

    # Enrich solves with vuln_type from machine metadata
    for solve in solves:
        mid = solve.get("machine_id", "")
        if mid and not solve.get("vuln_type"):
            machine = db.get_generated_machine(mid)
            if machine:
                solve["vuln_type"]  = machine.get("service_name") or ""
                solve["difficulty"] = machine.get("difficulty") or "medium"

    # Build skill categories (reuse logic from users route)
    diff_pts = {"easy": 1, "medium": 2, "hard": 3, "insane": 4}
    _cat_map = {
        "web": "Web", "injection": "Web", "xss": "Web", "sqli": "Web",
        "ssrf": "Web", "xxe": "Web", "ssti": "Web", "csrf": "Web",
        "auth": "Web", "access_control": "Web", "file_access": "Web",
        "code_execution": "Web", "redirect": "Web", "logic": "Web",
        "info_disclosure": "Web",
        "crypto": "Crypto", "crypto_rsa_small_e": "Crypto",
        "crypto_rsa_common_modulus": "Crypto", "crypto_xor_repeating_key": "Crypto",
        "crypto_ecb_byte_at_a_time": "Crypto", "crypto_cbc_padding_oracle": "Crypto",
        "crypto_hash_length_extension": "Crypto", "weak_crypto": "Crypto",
        "network": "Network", "network_tcp_service": "Network",
        "network_protocol_exploit": "Network",
    }

    category_scores: dict = {}
    category_solves: dict = {}
    for solve in solves:
        vt = (solve.get("vuln_type") or "").lower().strip()
        cat = _cat_map.get(vt, "Web")
        diff = (solve.get("difficulty") or "medium").lower()
        pts = diff_pts.get(diff, 2)
        category_scores[cat] = category_scores.get(cat, 0) + pts
        category_solves[cat] = category_solves.get(cat, 0) + 1

    CAP = 60
    all_cats = ["Web", "Crypto", "Network", "OS/Privesc"]
    skill_categories = []
    for cat in all_cats:
        score = category_scores.get(cat, 0)
        pct = min(int(score / CAP * 100), 100)
        skill_categories.append({
            "category": cat,
            "score": pct,
            "solves": category_solves.get(cat, 0),
            "level": "Expert" if pct >= 80 else "Advanced" if pct >= 50 else "Intermediate" if pct >= 20 else "Beginner",
        })

    # Trend data from all recent solves in the platform
    try:
        all_recent = db.get_recent_solves(limit=2000)
        for s in all_recent:
            mid = s.get("machine_id", "")
            if mid and not s.get("vuln_type"):
                machine = db.get_generated_machine(mid)
                if machine:
                    s["vuln_type"]    = machine.get("service_name") or ""
                    s["submitted_at"] = s.get("submitted_at")
        trend_data = get_trend_scores(all_recent)
    except Exception as e:
        logger.warning(f"[RecEngine] Trend fetch failed: {e}")
        trend_data = {"weekly": {}, "monthly": {}}

    return solves, skill_categories, trend_data


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/api/users/{user_id}/recommendations")
async def get_recommendations(
    user_id: str,
    top_n: int = 5,
    current_user: dict = Depends(get_current_user),
):
    """Get personalised challenge recommendations for a user."""
    _assert_self_or_staff(user_id, current_user)
    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    try:
        solves, skill_categories, trend_data = _fetch_context(user_id)
        engine = RecommendationEngine.get()
        recs = engine.get_recommendations(
            real_user_id=user_id,
            solve_history=solves,
            skill_categories=skill_categories,
            trend_data=trend_data,
            top_n=min(top_n, 10),
        )
        return {
            "user_id": user_id,
            "recommendations": recs,
            "total_solves": len(solves),
            "trend_data": {
                "top_weekly":  sorted(trend_data.get("weekly", {}).items(),  key=lambda x: -x[1])[:5],
                "top_monthly": sorted(trend_data.get("monthly", {}).items(), key=lambda x: -x[1])[:5],
            },
        }
    except Exception as e:
        logger.error(f"[RecEngine] Recommendation error for {user_id}: {e}")
        raise HTTPException(status_code=500, detail=f"Recommendation engine error: {str(e)}")


class InteractionPayload(BaseModel):
    vuln_type: str
    outcome: str  # "solved" | "attempted" | "skipped"
    machine_id: Optional[str] = None


@router.post("/api/users/{user_id}/interaction")
async def log_interaction(
    user_id: str,
    payload: InteractionPayload,
    background_tasks: BackgroundTasks,
    current_user: dict = Depends(get_current_user),
):
    """Log a challenge interaction — triggers online model update in background."""
    _assert_self_or_staff(user_id, current_user)

    if payload.outcome not in ("solved", "attempted", "skipped"):
        raise HTTPException(status_code=400, detail="outcome must be: solved | attempted | skipped")

    def _update():
        try:
            engine = RecommendationEngine.get()
            engine.log_interaction(user_id, payload.vuln_type, payload.outcome)
            logger.info(f"[RecEngine] Interaction logged: user={user_id} vt={payload.vuln_type} outcome={payload.outcome}")
        except Exception as e:
            logger.error(f"[RecEngine] Online update failed: {e}")

    background_tasks.add_task(_update)
    return {"status": "logged", "user_id": user_id, "vuln_type": payload.vuln_type, "outcome": payload.outcome}


@router.get("/api/recommendations/trending")
async def get_trending(
    current_user: dict = Depends(get_current_user),
):
    """Get platform-wide trending challenges this week and month."""
    try:
        all_recent = db.get_recent_solves(limit=2000)
        for s in all_recent:
            mid = s.get("machine_id", "")
            if mid and not s.get("vuln_type"):
                machine = db.get_generated_machine(mid)
                if machine:
                    s["vuln_type"] = machine.get("service_name") or ""
        trend_data = get_trend_scores(all_recent)

        from recommendation_engine.catalog import VULN_CATALOG

        def _enrich(items):
            return [
                {
                    "vuln_type":  vt,
                    "trend_score": score,
                    "category":   VULN_CATALOG.get(vt, {}).get("category", "Web"),
                    "difficulty": {1:"Easy",2:"Medium",3:"Hard"}.get(
                        VULN_CATALOG.get(vt, {}).get("difficulty", 2), "Medium"
                    ),
                }
                for vt, score in items
            ]

        return {
            "trending_weekly":  _enrich(sorted(trend_data.get("weekly",  {}).items(), key=lambda x: -x[1])[:10]),
            "trending_monthly": _enrich(sorted(trend_data.get("monthly", {}).items(), key=lambda x: -x[1])[:10]),
        }
    except Exception as e:
        logger.error(f"[RecEngine] Trending fetch error: {e}")
        raise HTTPException(status_code=500, detail=str(e))
