"""
RecommendationEngine — main entry point.

Responsibilities:
  1. Train NCF model on synthetic data (on first run, cached to disk)
  2. Maintain a registry: real_user_id → internal NCF user_id
  3. Generate Top-N recommendations fusing:
       a) NCF affinity score
       b) Skill-gap score (weak categories get a boost)
       c) Trend score (weekly/monthly hot topics)
       d) Prerequisite graph bonus
       e) Already-solved penalty
  4. Online update: log a real interaction → single SGD step

Thread safety: uses a single threading.Lock around model writes.
"""

import os
import json
import pickle
import threading
import numpy as np
from typing import Dict, List, Optional, Tuple
from datetime import datetime, timezone

from recommendation_engine.catalog import (
    ALL_VULN_TYPES, VULN_CATALOG, PREREQ_GRAPH, CHALLENGE_IDX, NUM_CHALLENGES
)
from recommendation_engine.data.synthetic_generator import (
    generate_interactions, get_trend_scores, N_SYNTHETIC_USERS
)
from recommendation_engine.models.ncf import NCFTrainer, DEVICE
from recommendation_engine.models.cold_start import (
    find_nearest_persona, persona_name_to_uid, MIN_INTERACTIONS
)

# ── Paths ─────────────────────────────────────────────────────────────────────
_HERE = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH    = os.path.join(_HERE, "data", "ncf_model.pt")
REGISTRY_PATH = os.path.join(_HERE, "data", "user_registry.json")
SYNTH_PATH    = os.path.join(_HERE, "data", "synthetic_matrix.npy")

# Weights for score fusion (must sum to 1.0)
W_NCF      = 0.40   # model affinity
W_SKILLGAP = 0.25   # category weakness
W_TREND    = 0.15   # trending challenges (weekly + monthly)
W_PREREQ   = 0.10   # prerequisite unlock bonus
W_DIFF     = 0.10   # difficulty progression fit


class RecommendationEngine:
    _instance: Optional["RecommendationEngine"] = None
    _lock = threading.Lock()

    def __init__(self):
        self._model_lock = threading.Lock()
        self.trainer: Optional[NCFTrainer] = None
        self.synthetic_matrix: Optional[np.ndarray] = None
        # Maps real_user_id (str) → internal NCF user index (int)
        self._user_registry: Dict[str, int] = {}
        self._next_real_uid: int = N_SYNTHETIC_USERS  # real users start after synthetic
        self._initialised = False

    @classmethod
    def get(cls) -> "RecommendationEngine":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
                    cls._instance._init()
        return cls._instance

    # ── Initialisation ─────────────────────────────────────────────────────────

    def _init(self):
        print("[RecEngine] Initialising recommendation engine...")
        self._load_registry()

        if os.path.exists(MODEL_PATH) and os.path.exists(SYNTH_PATH):
            print("[RecEngine] Loading cached model...")
            self.trainer = NCFTrainer.load(MODEL_PATH)
            self.synthetic_matrix = np.load(SYNTH_PATH)
        else:
            print("[RecEngine] Generating synthetic data and training NCF model...")
            self._train_from_scratch()

        self._initialised = True
        print(f"[RecEngine] Ready. Device={DEVICE}, users={self.trainer.model.gmf_user.num_embeddings}")

    def _train_from_scratch(self, epochs: int = 40):
        matrix, _ = generate_interactions()
        self.synthetic_matrix = matrix
        np.save(SYNTH_PATH, matrix)

        # Total users = synthetic + room for real users (preallocate 10k slots)
        n_total_users = N_SYNTHETIC_USERS + 10_000
        self.trainer = NCFTrainer(
            n_users=n_total_users,
            n_items=NUM_CHALLENGES,
            emb_dim=32,
            lr=1e-3,
        )
        self.trainer.train(matrix, epochs=epochs, verbose=True)
        self.trainer.save(MODEL_PATH)
        print(f"[RecEngine] Model trained and saved → {MODEL_PATH}")

    # ── User Registry ──────────────────────────────────────────────────────────

    def _load_registry(self):
        if os.path.exists(REGISTRY_PATH):
            with open(REGISTRY_PATH) as f:
                data = json.load(f)
            self._user_registry = {k: int(v) for k, v in data.get("registry", {}).items()}
            self._next_real_uid = int(data.get("next_uid", N_SYNTHETIC_USERS))

    def _save_registry(self):
        os.makedirs(os.path.dirname(REGISTRY_PATH), exist_ok=True)
        with open(REGISTRY_PATH, "w") as f:
            json.dump({
                "registry": self._user_registry,
                "next_uid": self._next_real_uid,
            }, f)

    def _get_or_create_uid(self, real_user_id: str) -> int:
        if real_user_id not in self._user_registry:
            with self._model_lock:
                if real_user_id not in self._user_registry:
                    self._user_registry[real_user_id] = self._next_real_uid
                    self._next_real_uid += 1
                    self._save_registry()
        return self._user_registry[real_user_id]

    # ── Score Fusion ───────────────────────────────────────────────────────────

    def _ncf_scores(self, uid: int) -> np.ndarray:
        return self.trainer.model.predict_all_items(uid, NUM_CHALLENGES)

    def _skillgap_scores(self, skill_categories: List[Dict]) -> np.ndarray:
        """
        Boost challenges whose category has a low skill score.
        skill_categories: [{"category": "Crypto", "score": 20, ...}]
        """
        cat_gap = {}
        for cat_data in skill_categories:
            cat = cat_data.get("category", "")
            score = cat_data.get("score", 50)
            cat_gap[cat] = (100 - score) / 100.0

        scores = np.zeros(NUM_CHALLENGES, dtype=np.float32)
        for idx, vt in enumerate(ALL_VULN_TYPES):
            cat = VULN_CATALOG[vt]["category"]
            scores[idx] = cat_gap.get(cat, 0.5)
        return scores

    def _trend_scores(self, trend_data: Dict) -> np.ndarray:
        """Combine weekly (higher weight) and monthly trend signals."""
        weekly  = trend_data.get("weekly", {})
        monthly = trend_data.get("monthly", {})
        scores = np.zeros(NUM_CHALLENGES, dtype=np.float32)
        for idx, vt in enumerate(ALL_VULN_TYPES):
            w = weekly.get(vt, 0.0) * 0.6 + monthly.get(vt, 0.0) * 0.4
            scores[idx] = float(w)
        return scores

    def _prereq_scores(self, solved_set: set) -> np.ndarray:
        """Bonus for challenges unlocked by already-solved prerequisites."""
        scores = np.zeros(NUM_CHALLENGES, dtype=np.float32)
        for prereq, unlocks in PREREQ_GRAPH.items():
            if prereq in solved_set:
                for vt in unlocks:
                    if vt in CHALLENGE_IDX:
                        scores[CHALLENGE_IDX[vt]] += 0.5
        return np.clip(scores, 0, 1)

    def _difficulty_fit_scores(self, skill_categories: List[Dict]) -> np.ndarray:
        """
        Prefer challenges at the user's next difficulty step.
        Users at Beginner → prefer easy; Intermediate → prefer medium, etc.
        """
        cat_level = {}
        for cat_data in skill_categories:
            cat = cat_data.get("category", "")
            score = cat_data.get("score", 0)
            # Map score → suggested next difficulty
            if score < 20:
                cat_level[cat] = 1
            elif score < 50:
                cat_level[cat] = 2
            else:
                cat_level[cat] = 3

        scores = np.zeros(NUM_CHALLENGES, dtype=np.float32)
        for idx, vt in enumerate(ALL_VULN_TYPES):
            info = VULN_CATALOG[vt]
            cat = info["category"]
            diff = info["difficulty"]
            target = cat_level.get(cat, 1)
            # Exact match = 1.0, one step away = 0.5, two steps = 0.1
            delta = abs(diff - target)
            scores[idx] = [1.0, 0.5, 0.1].pop(min(delta, 2))
        return scores

    # ── Public API ─────────────────────────────────────────────────────────────

    def get_recommendations(
        self,
        real_user_id: str,
        solve_history: List[Dict],
        skill_categories: List[Dict],
        trend_data: Dict,
        top_n: int = 5,
        exclude_solved: bool = True,
    ) -> List[Dict]:
        """
        Return top-N recommendations with scores and explanations.

        solve_history: list of {"vuln_type": str, "correct": bool, ...}
        skill_categories: output of /api/users/{id}/skills endpoint
        trend_data: {"weekly": {vt: score}, "monthly": {vt: score}}
        """
        if not self._initialised or self.trainer is None:
            return []

        solved_set = {
            s.get("vuln_type") or s.get("service_name") or ""
            for s in solve_history
            if s.get("correct", True)
        }

        # Determine user embedding: cold-start or real
        n_real_interactions = len([s for s in solve_history if s.get("correct", True)])
        if n_real_interactions < MIN_INTERACTIONS:
            persona = find_nearest_persona(solve_history)
            uid = persona_name_to_uid(persona, base_uid_offset=0)
            cold_start = True
            persona_name = persona
        else:
            uid = self._get_or_create_uid(real_user_id)
            cold_start = False
            persona_name = None

        # Compute individual score vectors
        ncf_s     = self._ncf_scores(uid)
        gap_s     = self._skillgap_scores(skill_categories)
        trend_s   = self._trend_scores(trend_data)
        prereq_s  = self._prereq_scores(solved_set)
        diff_s    = self._difficulty_fit_scores(skill_categories)

        # Normalise each to [0,1]
        def _norm(v):
            mn, mx = v.min(), v.max()
            return (v - mn) / (mx - mn + 1e-9)

        fused = (
            W_NCF      * _norm(ncf_s)   +
            W_SKILLGAP * _norm(gap_s)   +
            W_TREND    * _norm(trend_s) +
            W_PREREQ   * _norm(prereq_s) +
            W_DIFF     * _norm(diff_s)
        )

        # Zero-out already solved
        if exclude_solved:
            for vt in solved_set:
                if vt in CHALLENGE_IDX:
                    fused[CHALLENGE_IDX[vt]] = 0.0

        # Top-N
        top_idx = np.argsort(fused)[::-1][:top_n * 3]  # grab extra, filter below
        results = []
        for idx in top_idx:
            vt = ALL_VULN_TYPES[idx]
            if exclude_solved and vt in solved_set:
                continue
            info = VULN_CATALOG[vt]

            # Build explanation
            reasons = []
            if gap_s[idx] > 0.6:
                reasons.append(f"Strengthen your {info['category']} skills")
            if trend_s[idx] > 0.5:
                weekly_rank  = trend_data.get("weekly", {}).get(vt, 0)
                monthly_rank = trend_data.get("monthly", {}).get(vt, 0)
                if weekly_rank > 0.5:
                    reasons.append("Trending this week")
                elif monthly_rank > 0.5:
                    reasons.append("Trending this month")
            if prereq_s[idx] > 0:
                reasons.append("Unlocked by your recent solves")
            if diff_s[idx] >= 0.9:
                reasons.append("Perfect difficulty match")
            if not reasons:
                reasons.append("Recommended based on your learning path")

            diff_label = {1: "Easy", 2: "Medium", 3: "Hard"}.get(info["difficulty"], "Medium")
            results.append({
                "vuln_type":   vt,
                "category":    info["category"],
                "difficulty":  diff_label,
                "tags":        info["tags"],
                "score":       round(float(fused[idx]), 4),
                "confidence":  round(float(ncf_s[idx]), 4),
                "trend_score": round(float(trend_s[idx]), 4),
                "reasons":     reasons,
                "cold_start":  cold_start,
                "persona":     persona_name,
            })
            if len(results) >= top_n:
                break

        return results

    def log_interaction(
        self,
        real_user_id: str,
        vuln_type: str,
        outcome: str,  # "solved" | "attempted" | "skipped"
    ):
        """
        Log a real user interaction and trigger an online model update.
        outcome → label: solved=1.0, attempted=0.3, skipped=0.0
        """
        if not self._initialised or self.trainer is None:
            return
        if vuln_type not in CHALLENGE_IDX:
            return

        label_map = {"solved": 1.0, "attempted": 0.3, "skipped": 0.0}
        label = label_map.get(outcome, 0.0)
        if label == 0.0:
            return  # skip no-op interactions

        uid      = self._get_or_create_uid(real_user_id)
        item_id  = CHALLENGE_IDX[vuln_type]

        with self._model_lock:
            self.trainer.online_update(uid, item_id, label)
            # Persist model every 50 updates (cheap checkpoint)
            self._update_counter = getattr(self, "_update_counter", 0) + 1
            if self._update_counter % 50 == 0:
                self.trainer.save(MODEL_PATH)
                print(f"[RecEngine] Model checkpointed after {self._update_counter} updates")
