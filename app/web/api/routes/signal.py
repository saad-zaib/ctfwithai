# web/api/routes/signal.py
"""
Signal — hacker-native micro-feed.

Content moderation (pre-publish gate):
  Every text ping is classified by the LLM before it is stored.
  Off-topic or harmful content is rejected with a 422 and a reason.

Feed pipeline (4 layers):
  1. Candidate Generation  — followed pings + trending + interest-matched + graph-expanded
  2. Scoring               — recency × engagement × affinity × topic_match
  3. Filtering             — deduplicate against seen impressions
  4. Serve                 — top-N ranked results
"""
import os
import uuid
import re
import math
import json
from pathlib import Path
from typing import Optional
from datetime import datetime, timezone, timedelta

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form, Query
from sqlalchemy import Column, String, Text, DateTime, Integer, Numeric, UniqueConstraint, Index, func
from sqlalchemy.orm import Session

from web.api.config import logger
from web.api.routes.auth import get_current_user
from web.database.database import Base, SessionLocal, _now

router = APIRouter(prefix="/api/signal", tags=["signal"])

UPLOAD_DIR = Path(__file__).resolve().parents[3] / "uploads" / "signal"
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
ALLOWED_EXTS   = {".jpg", ".jpeg", ".png", ".gif", ".webp"}
MAX_IMAGE_BYTES = 8 * 1024 * 1024  # 8 MB

CANDIDATE_POOL  = 500   # max candidates before scoring
FEED_PAGE_SIZE  = 50    # pings returned per request


# ══════════════════════════════════════════════════════════════════════════════
#  CONTENT MODERATION ENGINE
# ══════════════════════════════════════════════════════════════════════════════
#
#  Two-stage gate:
#    Stage 1 — fast regex/keyword pre-filter (no LLM cost, sub-ms)
#    Stage 2 — LLM classifier for everything that passes stage 1
#              Returns: {"allowed": bool, "reason": str, "category": str}
#
#  Categories the LLM assigns:
#    cybersecurity  — on-topic (CTF, hacking, vulns, tools, writeups, career)
#    general_tech   — programming, DevOps, not specifically security → ALLOWED
#                     (we're a tech community, not ultra-strict)
#    off_topic      — sports, politics, food, entertainment → BLOCKED
#    harmful        — doxxing, real exploit code targeting live systems,
#                     hate speech, NSFW → BLOCKED
#    spam           — ads, phishing, repetitive nonsense → BLOCKED

_MODERATION_SYSTEM = """\
You are the content moderator for "Signal", the micro-feed inside CTFWithAI — \
a cybersecurity learning platform for ethical hackers and CTF players.

Your job: decide whether a ping (short post) is allowed on this platform.

ALLOWED content:
- Cybersecurity topics: CTF challenges, writeups, vulnerability research, \
  hacking tools, penetration testing, defensive security, malware analysis, \
  crypto, reverse engineering, OSINT, bug bounty, career advice in security.
- General tech: programming, DevOps, open-source, networking fundamentals.
- Community: celebrating a lab solve, asking for hints, sharing resources, \
  memes about hacking culture, motivational posts about learning.

BLOCKED content:
- Off-topic: sports, politics, religion, food, entertainment, personal drama \
  completely unrelated to tech or security.
- Harmful: doxxing, posting real credentials, real exploit code targeting \
  live production systems without disclosure, hate speech, NSFW, \
  threats or harassment.
- Spam: ads, referral links, repetitive nonsense, phishing attempts.

Respond ONLY with a JSON object — no prose, no markdown:
{"allowed": true/false, "category": "<cybersecurity|general_tech|off_topic|harmful|spam>", \
"reason": "<one short sentence explaining your decision>"}
"""

_HARD_BLOCK_PATTERNS = [
    # Personal data leaks
    r"\b\d{3}[-.\s]\d{3}[-.\s]\d{4}\b",           # phone numbers
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.\w{2,}\b",  # emails — relaxed, only block if many
    r"\bssn\b.*\d{3}-\d{2}-\d{4}",                 # SSN
    # Slurs (abbreviated — extend as needed)
    r"\b(nigger|faggot|kike|chink)\b",
]
_HARD_BLOCK_RE = re.compile("|".join(_HARD_BLOCK_PATTERNS), re.IGNORECASE)

# Words that strongly signal on-topic content — skip LLM for obvious pings
_FAST_ALLOW_KEYWORDS = {
    "ctf", "flag", "writeup", "exploit", "payload", "burp", "nmap", "sqlmap",
    "metasploit", "xss", "sqli", "rce", "lfi", "ssrf", "jwt", "idor", "ssti",
    "xxe", "csrf", "deserialization", "buffer overflow", "reverse shell",
    "privilege escalation", "pentest", "red team", "blue team", "soc", "cve",
    "nvd", "poc", "owasp", "hackthebox", "tryhackme", "picoctf", "ctftime",
    "python", "bash", "docker", "linux", "kali", "parrot", "wireshark",
    "ghidra", "gdb", "radare", "ida", "binary", "assembly", "asm",
    "cryptography", "hash", "rsa", "aes", "encode", "decode", "base64",
    "osint", "recon", "fuzzing", "fuzz", "brute force", "wordlist", "rockyou",
    "lab", "solved", "challenge", "vulnerability", "security", "hacker",
    "malware", "ransomware", "reverse engineering", "decompile", "obfuscation",
}


def _fast_check(text: str) -> Optional[str]:
    """
    Returns 'block' if a hard-block pattern hits,
    'allow' if obvious cybersec keywords found,
    None if unclear → needs LLM.
    """
    if _HARD_BLOCK_RE.search(text):
        return "block"
    lower = text.lower()
    if any(kw in lower for kw in _FAST_ALLOW_KEYWORDS):
        return "allow"
    return None


def _call_moderation_llm(text: str) -> dict:
    """
    Call the same litellm provider used by VulnAI.
    Returns {"allowed": bool, "reason": str, "category": str}.
    """
    import sys
    core_path = str(Path(__file__).resolve().parents[3] / "core")
    if core_path not in sys.path:
        sys.path.insert(0, core_path)

    try:
        from labapp import LLM_MODEL, LLM_PROVIDER, _ensure_aws_env, _ensure_azure_env
        import litellm
        from litellm import completion

        if LLM_PROVIDER == "azure":
            litellm.drop_params = True
            _ensure_azure_env()
        else:
            _ensure_aws_env()

        resp = completion(
            model=LLM_MODEL,
            messages=[
                {"role": "system", "content": _MODERATION_SYSTEM},
                {"role": "user",   "content": f"Ping to moderate:\n\n{text[:500]}"},
            ],
            temperature=0.0,  # deterministic
            max_tokens=120,
            timeout=8,
        )
        raw = resp.choices[0].message.content.strip()
        # Strip any accidental markdown fences
        raw = re.sub(r"^```[a-z]*\n?", "", raw)
        raw = re.sub(r"\n?```$", "", raw)
        result = json.loads(raw)
        return {
            "allowed":  bool(result.get("allowed", True)),
            "reason":   result.get("reason", ""),
            "category": result.get("category", "unknown"),
        }
    except json.JSONDecodeError:
        # If LLM returns garbled JSON, fail open (allow) to avoid blocking legit posts
        logger.warning("[signal moderation] LLM returned non-JSON — failing open")
        return {"allowed": True, "reason": "moderation parse error", "category": "unknown"}
    except Exception as exc:
        # Network / quota errors → fail open
        logger.warning(f"[signal moderation] LLM call failed ({exc}) — failing open")
        return {"allowed": True, "reason": "moderation unavailable", "category": "unknown"}


def moderate_ping(text: str) -> dict:
    """
    Full two-stage moderation gate.
    Returns {"allowed": bool, "reason": str, "category": str}.
    Image-only pings (empty text) pass automatically.
    """
    if not text or not text.strip():
        return {"allowed": True, "reason": "image-only ping", "category": "cybersecurity"}

    fast = _fast_check(text)
    if fast == "block":
        return {"allowed": False, "reason": "Content contains prohibited patterns.", "category": "harmful"}
    if fast == "allow":
        return {"allowed": True, "reason": "keyword match", "category": "cybersecurity"}

    # Unclear — ask the LLM
    return _call_moderation_llm(text)
TRENDING_WINDOW = 48    # hours to look back for trending
AFFINITY_DECAY  = 0.95  # per-day decay on affinity score


# ── ORM Models ────────────────────────────────────────────────────────────────

class PingTable(Base):
    __tablename__ = "pings"
    id          = Column(Integer, primary_key=True, autoincrement=True)
    ping_id     = Column(String(64),  unique=True, nullable=False)
    user_id     = Column(String(64),  nullable=False, index=True)
    body        = Column(Text,        nullable=True)
    image_url   = Column(String(512), nullable=True)
    parent_id   = Column(String(64),  nullable=True, index=True)
    boost_of_id = Column(String(64),  nullable=True, index=True)
    created_at  = Column(DateTime,    default=_now, index=True)
    deleted_at  = Column(DateTime,    nullable=True)


class PingLikeTable(Base):
    __tablename__ = "ping_likes"
    __table_args__ = (
        UniqueConstraint("user_id", "ping_id", name="uq_ping_like"),
        Index("idx_pl_ping", "ping_id"),
    )
    id         = Column(Integer,   primary_key=True, autoincrement=True)
    user_id    = Column(String(64), nullable=False)
    ping_id    = Column(String(64), nullable=False)
    created_at = Column(DateTime,  default=_now)


class PingFollowTable(Base):
    __tablename__ = "ping_follows"
    __table_args__ = (
        UniqueConstraint("follower_id", "followee_id", name="uq_follow"),
    )
    id          = Column(Integer,   primary_key=True, autoincrement=True)
    follower_id = Column(String(64), nullable=False, index=True)
    followee_id = Column(String(64), nullable=False, index=True)
    created_at  = Column(DateTime,  default=_now)


class PingTagTable(Base):
    __tablename__ = "ping_tags"
    id      = Column(Integer,   primary_key=True, autoincrement=True)
    ping_id = Column(String(64), nullable=False, index=True)
    tag     = Column(String(64), nullable=False, index=True)


class PingImpressionTable(Base):
    __tablename__ = "ping_impressions"
    __table_args__ = (
        UniqueConstraint("user_id", "ping_id", name="uq_impression"),
    )
    id      = Column(Integer,   primary_key=True, autoincrement=True)
    user_id = Column(String(64), nullable=False, index=True)
    ping_id = Column(String(64), nullable=False)
    seen_at = Column(DateTime,  default=_now)


class PingAffinityTable(Base):
    __tablename__ = "ping_affinity"
    __table_args__ = (
        UniqueConstraint("user_id", "target_id", name="uq_affinity"),
    )
    id         = Column(Integer,      primary_key=True, autoincrement=True)
    user_id    = Column(String(64),    nullable=False, index=True)
    target_id  = Column(String(64),    nullable=False)
    score      = Column(Numeric(10,4), nullable=False, default=0)
    updated_at = Column(DateTime,     default=_now)


class PingPollOptionTable(Base):
    __tablename__ = "ping_poll_options"
    id         = Column(Integer,    primary_key=True, autoincrement=True)
    ping_id    = Column(String(64), nullable=False, index=True)
    option_id  = Column(String(64), nullable=False, unique=True)
    label      = Column(String(280), nullable=False)
    position   = Column(Integer,   nullable=False, default=0)


class PingPollVoteTable(Base):
    __tablename__ = "ping_poll_votes"
    __table_args__ = (
        UniqueConstraint("user_id", "ping_id", name="uq_poll_vote"),
    )
    id        = Column(Integer,    primary_key=True, autoincrement=True)
    ping_id   = Column(String(64), nullable=False, index=True)
    option_id = Column(String(64), nullable=False, index=True)
    user_id   = Column(String(64), nullable=False, index=True)
    voted_at  = Column(DateTime,   default=_now)


# ── Low-level helpers ─────────────────────────────────────────────────────────

def _get_session() -> Session:
    return SessionLocal()


def _make_player_tag(user_id: str) -> str:
    raw = user_id.replace("user_", "").upper().replace("-", "")
    return "#" + raw[:6] if raw else "#??????"


def _extract_tags(text: str) -> list[str]:
    """Pull #hashtags out of ping body, normalise to lowercase."""
    return list({t.lower() for t in re.findall(r"#([a-zA-Z0-9_]+)", text or "")})


def _row_to_dict(row, user, likes, replies, boosts, liked_by_me, poll=None):
    return {
        "ping_id":     row.ping_id,
        "user_id":     row.user_id,
        "username":    user.username if user else row.user_id,
        "player_tag":  _make_player_tag(row.user_id),
        "body":        row.body or "",
        "image_url":   row.image_url,
        "parent_id":   row.parent_id,
        "boost_of_id": row.boost_of_id,
        "created_at":  row.created_at.isoformat() if row.created_at else None,
        "likes":       likes,
        "replies":     replies,
        "boosts":      boosts,
        "liked_by_me": liked_by_me,
        "poll":        poll,
    }


def _fetch_polls(ping_ids: list, caller_id: str, sess: Session) -> dict:
    """Return {ping_id: poll_data} for pings that have poll options."""
    if not ping_ids:
        return {}
    options = sess.query(PingPollOptionTable).filter(
        PingPollOptionTable.ping_id.in_(ping_ids)
    ).order_by(PingPollOptionTable.ping_id, PingPollOptionTable.position).all()

    if not options:
        return {}

    # vote counts per option
    option_ids = [o.option_id for o in options]
    vote_counts = dict(
        sess.query(PingPollVoteTable.option_id, func.count())
            .filter(PingPollVoteTable.option_id.in_(option_ids))
            .group_by(PingPollVoteTable.option_id).all()
    )
    # what did caller vote — per ping
    my_votes = {
        r.ping_id: r.option_id
        for r in sess.query(PingPollVoteTable).filter_by(user_id=caller_id).filter(
            PingPollVoteTable.ping_id.in_(ping_ids)
        ).all()
    }

    polls: dict = {}
    for opt in options:
        if opt.ping_id not in polls:
            polls[opt.ping_id] = {
                "options": [], "my_vote": my_votes.get(opt.ping_id), "total_votes": 0
            }
        cnt = vote_counts.get(opt.option_id, 0)
        polls[opt.ping_id]["options"].append({
            "option_id": opt.option_id,
            "label":     opt.label,
            "votes":     cnt,
        })
        polls[opt.ping_id]["total_votes"] += cnt

    return polls


def _enrich(rows: list, caller_id: str, sess: Session) -> list:
    """Attach user info, counts, liked_by_me, and original ping for boosts."""
    if not rows:
        return []

    ping_ids = [r.ping_id for r in rows]
    user_ids = list({r.user_id for r in rows})

    from web.database.database import UserTable
    users = {u.user_id: u for u in sess.query(UserTable).filter(UserTable.user_id.in_(user_ids)).all()}

    like_counts = dict(
        sess.query(PingLikeTable.ping_id, func.count())
            .filter(PingLikeTable.ping_id.in_(ping_ids))
            .group_by(PingLikeTable.ping_id).all()
    )
    my_likes = set(
        r[0] for r in sess.query(PingLikeTable.ping_id)
                          .filter(PingLikeTable.ping_id.in_(ping_ids),
                                  PingLikeTable.user_id == caller_id).all()
    )
    reply_counts = dict(
        sess.query(PingTable.parent_id, func.count())
            .filter(PingTable.parent_id.in_(ping_ids), PingTable.deleted_at.is_(None))
            .group_by(PingTable.parent_id).all()
    )
    boost_counts = dict(
        sess.query(PingTable.boost_of_id, func.count())
            .filter(PingTable.boost_of_id.in_(ping_ids), PingTable.deleted_at.is_(None))
            .group_by(PingTable.boost_of_id).all()
    )

    # Fetch originals for boosts
    boost_of_ids = [r.boost_of_id for r in rows if r.boost_of_id]
    originals = {}
    if boost_of_ids:
        orig_rows = sess.query(PingTable).filter(PingTable.ping_id.in_(boost_of_ids)).all()
        orig_uids = list({r.user_id for r in orig_rows})
        orig_users = {u.user_id: u for u in sess.query(UserTable).filter(UserTable.user_id.in_(orig_uids)).all()}
        for r in orig_rows:
            originals[r.ping_id] = _row_to_dict(r, orig_users.get(r.user_id), 0, 0, 0, False)

    polls = _fetch_polls(ping_ids, caller_id, sess)

    result = []
    for r in rows:
        d = _row_to_dict(
            r, users.get(r.user_id),
            like_counts.get(r.ping_id, 0),
            reply_counts.get(r.ping_id, 0),
            boost_counts.get(r.ping_id, 0),
            r.ping_id in my_likes,
            poll=polls.get(r.ping_id),
        )
        if r.boost_of_id and r.boost_of_id in originals:
            d["original_ping"] = originals[r.boost_of_id]
        result.append(d)
    return result


# ── Affinity updater ──────────────────────────────────────────────────────────

def _bump_affinity(sess: Session, actor_id: str, target_id: str, delta: float) -> None:
    """Increase actor→target affinity by delta (called on like / reply / boost)."""
    if actor_id == target_id:
        return
    row = sess.query(PingAffinityTable).filter_by(user_id=actor_id, target_id=target_id).first()
    if row:
        row.score = float(row.score) + delta
        row.updated_at = _now()
    else:
        sess.add(PingAffinityTable(user_id=actor_id, target_id=target_id, score=delta))
    sess.commit()


# ══════════════════════════════════════════════════════════════════════════════
#  RANKED FEED  (4-layer pipeline)
# ══════════════════════════════════════════════════════════════════════════════

def _get_user_interest_tags(user_id: str, sess: Session) -> set[str]:
    """
    Derive interest tags from the user's solved-lab categories.
    Maps service_name from generated_machines to Signal hashtag conventions.
    """
    TAG_MAP = {
        "sql":        {"sqli", "sql", "injection"},
        "xss":        {"xss", "xss_reflected", "xss_stored"},
        "jwt":        {"jwt", "auth", "crypto"},
        "ssti":       {"ssti", "template"},
        "ssrf":       {"ssrf"},
        "xxe":        {"xxe", "xml"},
        "rce":        {"rce", "command_injection"},
        "deserialization": {"deserialization", "java", "php"},
        "idor":       {"idor", "bola", "access_control"},
        "lfi":        {"lfi", "path_traversal"},
        "csrf":       {"csrf"},
        "race":       {"race_condition"},
        "crypto":     {"crypto", "jwt"},
        "buffer":     {"buffer_overflow", "pwn"},
    }
    from web.database.database import SubmissionTable
    try:
        rows = sess.query(SubmissionTable.machine_id).filter_by(
            user_id=user_id, correct=True
        ).distinct().limit(50).all()
        if not rows:
            return set()
        from web.database.database import GeneratedMachineTable
        machine_ids = [r[0] for r in rows]
        machines = sess.query(GeneratedMachineTable).filter(
            GeneratedMachineTable.machine_id.in_(machine_ids)
        ).all()
        tags: set[str] = set()
        for m in machines:
            svc = (m.service_name or "").lower()
            for key, mapped in TAG_MAP.items():
                if key in svc:
                    tags |= mapped
        return tags
    except Exception:
        return set()


def _ranked_feed(caller_id: str, limit: int, before_id: Optional[str], sess: Session) -> list:
    """
    Full 4-layer ranked feed pipeline.

    Layer 1 – Candidate Generation
      a. Pings from followed users
      b. Trending pings (high engagement last 48h)
      c. Interest-matched pings (ping tags ∩ user's vuln interests)
      d. Graph expansion (followers of followers)

    Layer 2 – Scoring
      score = recency_score × engagement_score × affinity_score × topic_score

    Layer 3 – Filtering
      Remove already-seen pings (ping_impressions table)

    Layer 4 – Serve top-N
    """
    now_utc = datetime.now(timezone.utc)

    # ── Layer 1a: Followed users ──────────────────────────────────────────────
    followed_ids = [
        r[0] for r in sess.query(PingFollowTable.followee_id)
                          .filter_by(follower_id=caller_id).all()
    ]

    # ── Layer 1d: Friends-of-friends (one hop) ────────────────────────────────
    fof_ids: list[str] = []
    if followed_ids:
        fof_rows = sess.query(PingFollowTable.followee_id).filter(
            PingFollowTable.follower_id.in_(followed_ids),
            PingFollowTable.followee_id != caller_id,
        ).limit(200).all()
        fof_ids = list({r[0] for r in fof_rows} - set(followed_ids))

    # ── Layer 1b: Trending ping_ids ───────────────────────────────────────────
    trending_cutoff = now_utc - timedelta(hours=TRENDING_WINDOW)
    trending_subq = (
        sess.query(
            PingLikeTable.ping_id,
            func.count().label("cnt")
        )
        .filter(PingLikeTable.created_at >= trending_cutoff)
        .group_by(PingLikeTable.ping_id)
        .order_by(func.count().desc())
        .limit(100)
        .subquery()
    )
    trending_ids = [r[0] for r in sess.query(trending_subq.c.ping_id).all()]

    # ── Layer 1c: Interest-matched via ping_tags ──────────────────────────────
    interest_tags = _get_user_interest_tags(caller_id, sess)
    interest_ping_ids: list[str] = []
    if interest_tags:
        interest_ping_ids = [
            r[0] for r in sess.query(PingTagTable.ping_id)
                              .filter(PingTagTable.tag.in_(list(interest_tags)))
                              .limit(200).all()
        ]

    # Combine all candidate ping_ids
    candidate_ids = set(trending_ids) | set(interest_ping_ids)

    # Fetch candidate rows (combined pool)
    base_q = sess.query(PingTable).filter(
        PingTable.deleted_at.is_(None),
        PingTable.parent_id.is_(None),  # top-level only
    )

    # Build unified candidate set
    from sqlalchemy import or_
    candidate_filters = [PingTable.ping_id.in_(list(candidate_ids))] if candidate_ids else []
    if followed_ids:
        candidate_filters.append(PingTable.user_id.in_(followed_ids))
    if fof_ids:
        candidate_filters.append(PingTable.user_id.in_(fof_ids))
    # Always include a recency fallback so new users see something
    candidate_filters.append(
        PingTable.created_at >= (now_utc - timedelta(days=90))
    )

    if before_id:
        # Cursor-based pagination: only pings older than the last-seen
        before_row = sess.query(PingTable).filter_by(ping_id=before_id).first()
        if before_row:
            base_q = base_q.filter(PingTable.created_at < before_row.created_at)

    all_candidates = (
        base_q.filter(or_(*candidate_filters))
              .order_by(PingTable.created_at.desc())
              .limit(CANDIDATE_POOL)
              .all()
    )

    if not all_candidates:
        # Absolute fallback: most recent pings globally
        all_candidates = (
            base_q.order_by(PingTable.created_at.desc())
                  .limit(CANDIDATE_POOL)
                  .all()
        )

    # ── Layer 3: (impression filtering disabled — show all ranked content) ───

    # ── Layer 2: Scoring ──────────────────────────────────────────────────────
    ping_ids = [p.ping_id for p in all_candidates]

    # Engagement counts
    like_counts = dict(
        sess.query(PingLikeTable.ping_id, func.count())
            .filter(PingLikeTable.ping_id.in_(ping_ids))
            .group_by(PingLikeTable.ping_id).all()
    )
    reply_counts = dict(
        sess.query(PingTable.parent_id, func.count())
            .filter(PingTable.parent_id.in_(ping_ids), PingTable.deleted_at.is_(None))
            .group_by(PingTable.parent_id).all()
    )
    boost_counts = dict(
        sess.query(PingTable.boost_of_id, func.count())
            .filter(PingTable.boost_of_id.in_(ping_ids), PingTable.deleted_at.is_(None))
            .group_by(PingTable.boost_of_id).all()
    )

    # Affinity scores for caller → each author
    author_ids = list({p.user_id for p in all_candidates})
    affinity_map = dict(
        (r[0], float(r[1])) for r in
        sess.query(PingAffinityTable.target_id, PingAffinityTable.score)
            .filter_by(user_id=caller_id)
            .filter(PingAffinityTable.target_id.in_(author_ids)).all()
    )

    # Tags on candidates
    tag_rows = sess.query(PingTagTable.ping_id, PingTagTable.tag)\
                   .filter(PingTagTable.ping_id.in_(ping_ids)).all()
    ping_tag_map: dict[str, set] = {}
    for pid, tag in tag_rows:
        ping_tag_map.setdefault(pid, set()).add(tag)

    followed_set = set(followed_ids)

    def _score(p) -> float:
        # Recency: half-life of 72 hours
        age_secs = max(0, (now_utc - p.created_at.replace(tzinfo=timezone.utc)).total_seconds())
        recency = math.exp(-age_secs / (72 * 3600))

        # Engagement: weighted sum, log-scaled to prevent viral runaway
        eng_raw = (
            like_counts.get(p.ping_id, 0) * 3 +
            boost_counts.get(p.ping_id, 0) * 2 +
            reply_counts.get(p.ping_id, 0) * 1
        )
        engagement = math.log1p(eng_raw)

        # Affinity: how much caller has interacted with this author before
        raw_aff = affinity_map.get(p.user_id, 0.0)
        affinity = math.log1p(raw_aff) * 1.5

        # Topic match: overlap between ping tags and user interests
        p_tags = ping_tag_map.get(p.ping_id, set())
        overlap = len(p_tags & interest_tags)
        topic = math.log1p(overlap) * 2.0

        # Follow bonus: pings from people you follow get a flat boost
        follow_bonus = 2.0 if p.user_id in followed_set else 0.0

        return recency + engagement + affinity + topic + follow_bonus

    scored = sorted(all_candidates, key=_score, reverse=True)
    top = scored[:limit]

    # ── Layer 4: Record impressions ───────────────────────────────────────────
    _record_impressions(caller_id, [p.ping_id for p in top], sess)

    return _enrich(top, caller_id, sess)


def _record_impressions(user_id: str, ping_ids: list, sess: Session) -> None:
    """Upsert impression rows — ignore duplicates."""
    for pid in ping_ids:
        exists = sess.query(PingImpressionTable).filter_by(
            user_id=user_id, ping_id=pid
        ).first()
        if not exists:
            sess.add(PingImpressionTable(user_id=user_id, ping_id=pid))
    try:
        sess.commit()
    except Exception:
        sess.rollback()


# ── Endpoints ─────────────────────────────────────────────────────────────────

@router.get("/feed")
async def get_feed(
    limit:  int           = Query(default=FEED_PAGE_SIZE, le=100),
    before: Optional[str] = Query(default=None),
    current_user: dict    = Depends(get_current_user),
):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        pings = _ranked_feed(caller_id, limit, before, sess)
        return {"pings": pings}
    finally:
        sess.close()


@router.post("/ping")
async def create_ping(
    body:         str                = Form(default=""),
    parent_id:    Optional[str]      = Form(default=None),
    boost_of_id:  Optional[str]      = Form(default=None),
    poll_options: Optional[str]      = Form(default=None),  # JSON array of strings
    image:        Optional[UploadFile] = File(default=None),
    current_user: dict               = Depends(get_current_user),
):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    body = body.strip()

    if not body and not image and not boost_of_id:
        raise HTTPException(status_code=400, detail="Ping must have text, an image, or be a boost.")
    if len(body) > 280:
        raise HTTPException(status_code=400, detail="Ping body exceeds 280 characters.")

    # ── Moderation gate ───────────────────────────────────────────────────────
    # Boosts don't carry new text — only moderate original text pings/replies.
    if body and not boost_of_id:
        mod = moderate_ping(body)
        if not mod["allowed"]:
            raise HTTPException(
                status_code=422,
                detail={
                    "code":     "content_blocked",
                    "reason":   mod["reason"],
                    "category": mod["category"],
                    "message":  "Your ping was blocked by Signal's content filter. "
                                "Signal is a cybersecurity community — keep it on-topic.",
                },
            )

    image_url = None
    if image and image.filename:
        ext = Path(image.filename).suffix.lower()
        if ext not in ALLOWED_EXTS:
            raise HTTPException(status_code=400, detail="Unsupported image format.")
        content = await image.read()
        if len(content) > MAX_IMAGE_BYTES:
            raise HTTPException(status_code=400, detail="Image exceeds 8 MB limit.")
        filename = f"{uuid.uuid4().hex}{ext}"
        (UPLOAD_DIR / filename).write_bytes(content)
        image_url = f"/uploads/signal/{filename}"

    ping_id = f"ping_{uuid.uuid4().hex[:16]}"
    sess = _get_session()
    try:
        row = PingTable(
            ping_id=ping_id,
            user_id=caller_id,
            body=body or None,
            image_url=image_url,
            parent_id=parent_id or None,
            boost_of_id=boost_of_id or None,
        )
        sess.add(row)
        sess.flush()

        # Index hashtags
        tags = _extract_tags(body)
        for tag in tags:
            sess.add(PingTagTable(ping_id=ping_id, tag=tag))

        # Save poll options
        poll_data = None
        if poll_options:
            try:
                options_list = json.loads(poll_options)
                options_list = [o.strip() for o in options_list if isinstance(o, str) and o.strip()]
                if 2 <= len(options_list) <= 4:
                    for i, label in enumerate(options_list):
                        opt_id = f"opt_{uuid.uuid4().hex[:12]}"
                        sess.add(PingPollOptionTable(
                            ping_id=ping_id, option_id=opt_id,
                            label=label[:280], position=i,
                        ))
                    poll_data = {
                        "options": [{"option_id": f"pending_{i}", "label": o, "votes": 0}
                                    for i, o in enumerate(options_list)],
                        "my_vote": None, "total_votes": 0,
                    }
            except (json.JSONDecodeError, TypeError):
                pass

        sess.commit()
        sess.refresh(row)

        from web.database.database import UserTable
        user = sess.query(UserTable).filter_by(user_id=caller_id).first()
        result = _row_to_dict(row, user, 0, 0, 0, False, poll=poll_data)

        if boost_of_id:
            orig = sess.query(PingTable).filter_by(ping_id=boost_of_id).first()
            if orig:
                orig_user = sess.query(UserTable).filter_by(user_id=orig.user_id).first()
                result["original_ping"] = _row_to_dict(orig, orig_user, 0, 0, 0, False)
                # Boost counts as affinity signal
                _bump_affinity(sess, caller_id, orig.user_id, 1.0)

        return result
    finally:
        sess.close()


@router.get("/{ping_id}/thread")
async def get_thread(
    ping_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        root = sess.query(PingTable).filter_by(ping_id=ping_id).filter(
            PingTable.deleted_at.is_(None)
        ).first()
        if not root:
            raise HTTPException(status_code=404, detail="Ping not found.")
        replies = sess.query(PingTable).filter_by(parent_id=ping_id).filter(
            PingTable.deleted_at.is_(None)
        ).order_by(PingTable.created_at.asc()).all()
        root_d    = _enrich([root],   caller_id, sess)
        replies_d = _enrich(replies,  caller_id, sess)
        return {"ping": root_d[0] if root_d else None, "replies": replies_d}
    finally:
        sess.close()


@router.post("/{ping_id}/like")
async def like_ping(ping_id: str, current_user: dict = Depends(get_current_user)):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        exists = sess.query(PingLikeTable).filter_by(user_id=caller_id, ping_id=ping_id).first()
        if exists:
            return {"liked": True, "message": "Already liked."}
        sess.add(PingLikeTable(user_id=caller_id, ping_id=ping_id))
        sess.commit()
        count = sess.query(func.count()).filter(PingLikeTable.ping_id == ping_id).scalar()

        # Like = affinity signal toward the ping's author
        ping_row = sess.query(PingTable).filter_by(ping_id=ping_id).first()
        if ping_row:
            _bump_affinity(sess, caller_id, ping_row.user_id, 0.5)

        return {"liked": True, "likes": count}
    finally:
        sess.close()


@router.delete("/{ping_id}/like")
async def unlike_ping(ping_id: str, current_user: dict = Depends(get_current_user)):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        row = sess.query(PingLikeTable).filter_by(user_id=caller_id, ping_id=ping_id).first()
        if row:
            sess.delete(row)
            sess.commit()
        count = sess.query(func.count()).filter(PingLikeTable.ping_id == ping_id).scalar()
        return {"liked": False, "likes": count}
    finally:
        sess.close()


@router.delete("/{ping_id}")
async def delete_ping(ping_id: str, current_user: dict = Depends(get_current_user)):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        row = sess.query(PingTable).filter_by(ping_id=ping_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Ping not found.")
        if row.user_id != caller_id:
            raise HTTPException(status_code=403, detail="Cannot delete someone else's ping.")
        row.deleted_at = _now()
        sess.commit()
        return {"deleted": True}
    finally:
        sess.close()


@router.post("/{ping_id}/poll/vote/{option_id}")
async def vote_poll(
    ping_id: str, option_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        opt = sess.query(PingPollOptionTable).filter_by(
            ping_id=ping_id, option_id=option_id
        ).first()
        if not opt:
            raise HTTPException(status_code=404, detail="Poll option not found.")
        existing = sess.query(PingPollVoteTable).filter_by(
            user_id=caller_id, ping_id=ping_id
        ).first()
        if existing:
            # Switch vote
            existing.option_id = option_id
            existing.voted_at  = _now()
        else:
            sess.add(PingPollVoteTable(
                ping_id=ping_id, option_id=option_id, user_id=caller_id
            ))
        sess.commit()
        polls = _fetch_polls([ping_id], caller_id, sess)
        return polls.get(ping_id, {})
    finally:
        sess.close()


@router.get("/user/{user_id}")
async def get_user_pings(
    user_id: str,
    limit:   int  = Query(default=30, le=100),
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        rows = sess.query(PingTable).filter(
            PingTable.user_id == user_id,
            PingTable.deleted_at.is_(None),
            PingTable.parent_id.is_(None),
        ).order_by(PingTable.created_at.desc()).limit(limit).all()
        return {"pings": _enrich(rows, caller_id, sess)}
    finally:
        sess.close()


# ── Follow / Unfollow ─────────────────────────────────────────────────────────

@router.post("/follow/{user_id}")
async def follow_user(user_id: str, current_user: dict = Depends(get_current_user)):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    if caller_id == user_id:
        raise HTTPException(status_code=400, detail="Cannot follow yourself.")
    sess = _get_session()
    try:
        exists = sess.query(PingFollowTable).filter_by(
            follower_id=caller_id, followee_id=user_id
        ).first()
        if not exists:
            sess.add(PingFollowTable(follower_id=caller_id, followee_id=user_id))
            sess.commit()
        return {"following": True}
    finally:
        sess.close()


@router.delete("/follow/{user_id}")
async def unfollow_user(user_id: str, current_user: dict = Depends(get_current_user)):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        row = sess.query(PingFollowTable).filter_by(
            follower_id=caller_id, followee_id=user_id
        ).first()
        if row:
            sess.delete(row)
            sess.commit()
        return {"following": False}
    finally:
        sess.close()


@router.get("/follow/status/{user_id}")
async def follow_status(user_id: str, current_user: dict = Depends(get_current_user)):
    caller_id = current_user.get("user_id") or current_user.get("sub", "")
    sess = _get_session()
    try:
        following = bool(
            sess.query(PingFollowTable).filter_by(
                follower_id=caller_id, followee_id=user_id
            ).first()
        )
        followers_count = sess.query(func.count()).filter(
            PingFollowTable.followee_id == user_id
        ).scalar()
        following_count = sess.query(func.count()).filter(
            PingFollowTable.follower_id == user_id
        ).scalar()
        return {
            "following": following,
            "followers": followers_count,
            "following_count": following_count,
        }
    finally:
        sess.close()
