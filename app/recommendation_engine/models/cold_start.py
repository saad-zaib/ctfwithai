"""
Cold-start handler using persona-based cosine similarity.

When a new user has < MIN_INTERACTIONS real solves, we:
1. Build a skill vector from their solve history (category × difficulty)
2. Compute cosine similarity to each synthetic persona centroid
3. Map them to the nearest persona's embedding index in the NCF model
4. Use that embedding to seed recommendations

As the user accumulates real interactions, their real embedding progressively
replaces the cold-start proxy via online learning.
"""

import numpy as np
from typing import Dict, List, Optional
from recommendation_engine.catalog import VULN_CATALOG, ALL_VULN_TYPES, CHALLENGE_IDX

MIN_INTERACTIONS = 5  # below this → cold start

# Persona centroids in skill-space: {category: affinity, max_difficulty, solve_rate}
# Must match synthetic_generator.PERSONAS order exactly.
PERSONA_VECTORS = {
    "web_beginner":      [0.85, 0.05, 0.10, 1, 0.60],
    "web_intermediate":  [0.75, 0.10, 0.15, 2, 0.55],
    "web_expert":        [0.60, 0.20, 0.20, 3, 0.70],
    "crypto_focused":    [0.20, 0.70, 0.10, 3, 0.65],
    "network_focused":   [0.25, 0.25, 0.50, 3, 0.60],
    "all_rounder":       [0.40, 0.30, 0.30, 3, 0.65],
    "completionist":     [0.40, 0.30, 0.30, 3, 0.80],
    "casual":            [0.60, 0.20, 0.20, 1, 0.30],
}
PERSONA_NAMES = list(PERSONA_VECTORS.keys())


def _user_skill_vector(solve_history: List[Dict]) -> np.ndarray:
    """
    Convert solve history to a 5-dim vector:
    [web_affinity, crypto_affinity, network_affinity, avg_difficulty, solve_rate]
    """
    if not solve_history:
        return np.array([0.33, 0.33, 0.33, 1.0, 0.0])

    cat_counts = {"Web": 0, "Crypto": 0, "Network": 0}
    difficulties = []

    for solve in solve_history:
        vt = solve.get("vuln_type") or solve.get("service_name") or ""
        info = VULN_CATALOG.get(vt)
        if info:
            cat = info["category"]
            if cat in cat_counts:
                cat_counts[cat] += 1
            difficulties.append(info["difficulty"])

    total = sum(cat_counts.values()) or 1
    web_aff     = cat_counts["Web"]     / total
    crypto_aff  = cat_counts["Crypto"]  / total
    network_aff = cat_counts["Network"] / total
    avg_diff    = np.mean(difficulties) if difficulties else 1.0
    solve_rate  = len([s for s in solve_history if s.get("correct", True)]) / len(solve_history)

    return np.array([web_aff, crypto_aff, network_aff, avg_diff, solve_rate])


def find_nearest_persona(solve_history: List[Dict]) -> str:
    """Return the name of the closest synthetic persona."""
    user_vec = _user_skill_vector(solve_history)
    best_name, best_sim = "web_beginner", -1.0

    for name, vec in PERSONA_VECTORS.items():
        a = np.array(vec, dtype=np.float64)
        b = user_vec.astype(np.float64)
        norm_a = np.linalg.norm(a)
        norm_b = np.linalg.norm(b)
        if norm_a < 1e-9 or norm_b < 1e-9:
            sim = 0.0
        else:
            sim = float(np.dot(a, b) / (norm_a * norm_b))
        if sim > best_sim:
            best_sim = sim
            best_name = name

    return best_name


def persona_name_to_uid(persona_name: str, base_uid_offset: int = 0) -> int:
    """Map persona name → a synthetic user ID to use as embedding proxy."""
    idx = PERSONA_NAMES.index(persona_name) if persona_name in PERSONA_NAMES else 0
    return base_uid_offset + idx
