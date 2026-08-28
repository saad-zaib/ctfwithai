"""
Synthetic data generator for NCF training.

Generates realistic CTF user-challenge interaction matrices with:
- 8 distinct learner personas (beginner, web-focused, crypto-expert, etc.)
- Prerequisite graph: solving A increases probability of attempting B
- Difficulty progression: users tend to level up within a category
- Trend signal: recent spikes in certain vuln types
- Implicit feedback: solve=1.0, attempt_fail=0.3, skip=0.0
"""

import numpy as np
from typing import List, Dict, Tuple
from recommendation_engine.catalog import (
    ALL_VULN_TYPES, VULN_CATALOG, PREREQ_GRAPH, CHALLENGE_IDX, NUM_CHALLENGES
)

N_SYNTHETIC_USERS = 800
SEED = 42

# ── Persona definitions ──────────────────────────────────────────────────────
PERSONAS = [
    {
        "name": "web_beginner",
        "weight": 0.20,
        "category_affinity": {"Web": 0.85, "Crypto": 0.05, "Network": 0.10},
        "max_difficulty": 1,
        "solve_rate": 0.60,
    },
    {
        "name": "web_intermediate",
        "weight": 0.18,
        "category_affinity": {"Web": 0.75, "Crypto": 0.10, "Network": 0.15},
        "max_difficulty": 2,
        "solve_rate": 0.55,
    },
    {
        "name": "web_expert",
        "weight": 0.12,
        "category_affinity": {"Web": 0.60, "Crypto": 0.20, "Network": 0.20},
        "max_difficulty": 3,
        "solve_rate": 0.70,
    },
    {
        "name": "crypto_focused",
        "weight": 0.12,
        "category_affinity": {"Web": 0.20, "Crypto": 0.70, "Network": 0.10},
        "max_difficulty": 3,
        "solve_rate": 0.65,
    },
    {
        "name": "network_focused",
        "weight": 0.08,
        "category_affinity": {"Web": 0.25, "Crypto": 0.25, "Network": 0.50},
        "max_difficulty": 3,
        "solve_rate": 0.60,
    },
    {
        "name": "all_rounder",
        "weight": 0.15,
        "category_affinity": {"Web": 0.40, "Crypto": 0.30, "Network": 0.30},
        "max_difficulty": 3,
        "solve_rate": 0.65,
    },
    {
        "name": "completionist",
        "weight": 0.08,
        "category_affinity": {"Web": 0.40, "Crypto": 0.30, "Network": 0.30},
        "max_difficulty": 3,
        "solve_rate": 0.80,
    },
    {
        "name": "casual",
        "weight": 0.07,
        "category_affinity": {"Web": 0.60, "Crypto": 0.20, "Network": 0.20},
        "max_difficulty": 1,
        "solve_rate": 0.30,
    },
]


def _challenge_prob(persona: dict, vt: str, solved_set: set) -> float:
    """Compute probability this persona attempts a given challenge."""
    info = VULN_CATALOG[vt]
    cat = info["category"]
    diff = info["difficulty"]

    # Base: category affinity
    prob = persona["category_affinity"].get(cat, 0.10)

    # Difficulty filter: harder than max → near-zero
    if diff > persona["max_difficulty"]:
        prob *= 0.05

    # Prerequisite boost: if prereq solved → 2x more likely
    for prereq, unlocks in PREREQ_GRAPH.items():
        if vt in unlocks and prereq in solved_set:
            prob *= 2.0

    # Already solved → skip
    if vt in solved_set:
        prob = 0.0

    return min(prob, 1.0)


def generate_interactions(n_users: int = N_SYNTHETIC_USERS, seed: int = SEED) -> Tuple[np.ndarray, List[str]]:
    """
    Returns:
        interaction_matrix: (n_users, n_challenges) float32
            1.0 = solved, 0.3 = attempted (failed), 0.0 = no interaction
        persona_labels: list of persona names per user (for cold-start mapping)
    """
    rng = np.random.default_rng(seed)
    matrix = np.zeros((n_users, NUM_CHALLENGES), dtype=np.float32)
    persona_labels = []

    persona_weights = [p["weight"] for p in PERSONAS]
    persona_weights = np.array(persona_weights) / sum(persona_weights)

    for uid in range(n_users):
        persona = PERSONAS[rng.choice(len(PERSONAS), p=persona_weights)]
        persona_labels.append(persona["name"])
        solved_set: set = set()

        # Each user attempts 5–25 challenges
        n_attempts = int(rng.integers(5, 26))
        for _ in range(n_attempts):
            # Build probability vector
            probs = np.array([
                _challenge_prob(persona, vt, solved_set)
                for vt in ALL_VULN_TYPES
            ], dtype=np.float64)

            total = probs.sum()
            if total < 1e-9:
                break
            probs /= total

            chosen_idx = rng.choice(NUM_CHALLENGES, p=probs)
            chosen_vt  = ALL_VULN_TYPES[chosen_idx]

            # Determine outcome
            if rng.random() < persona["solve_rate"]:
                matrix[uid, chosen_idx] = 1.0
                solved_set.add(chosen_vt)
            else:
                matrix[uid, chosen_idx] = 0.3  # attempted, failed

    return matrix, persona_labels


def get_trend_scores(
    real_solves: List[Dict],
    period_days_weekly: int = 7,
    period_days_monthly: int = 30,
) -> Dict[str, Dict[str, float]]:
    """
    Compute trend scores from real solve events.
    real_solves: list of {"vuln_type": str, "solved_at": datetime}
    Returns: {"weekly": {vt: score}, "monthly": {vt: score}}
    """
    from datetime import datetime, timezone, timedelta

    now = datetime.now(timezone.utc)
    cutoff_week  = now - timedelta(days=period_days_weekly)
    cutoff_month = now - timedelta(days=period_days_monthly)

    weekly_counts:  Dict[str, int] = {}
    monthly_counts: Dict[str, int] = {}

    for solve in real_solves:
        vt = solve.get("vuln_type") or solve.get("service_name") or ""
        ts = solve.get("solved_at") or solve.get("submitted_at")
        if not vt or not ts:
            continue
        if isinstance(ts, str):
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except Exception:
                continue
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)

        if ts >= cutoff_month:
            monthly_counts[vt] = monthly_counts.get(vt, 0) + 1
        if ts >= cutoff_week:
            weekly_counts[vt] = weekly_counts.get(vt, 0) + 1

    def _normalise(counts: Dict[str, int]) -> Dict[str, float]:
        if not counts:
            return {}
        max_c = max(counts.values()) or 1
        return {vt: round(c / max_c, 4) for vt, c in counts.items()}

    return {
        "weekly":  _normalise(weekly_counts),
        "monthly": _normalise(monthly_counts),
    }
