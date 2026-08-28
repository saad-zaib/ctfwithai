# forge/web/api/routes/users.py
"""
User management endpoints
"""
from fastapi import APIRouter, HTTPException, Depends, Query, UploadFile, File
from pydantic import BaseModel
from typing import Optional
import uuid
from pathlib import Path
from web.api.models.user import UserCreate
from web.api.dependencies import db
from web.api.config import logger
from web.api.routes.auth import hash_password, get_current_user   # reuse the same helper from auth.py

_AVATAR_DIR = Path(__file__).resolve().parents[3] / "uploads" / "avatars"
_AVATAR_DIR.mkdir(parents=True, exist_ok=True)
_ALLOWED_IMAGE_TYPES = {"image/jpeg", "image/png", "image/gif", "image/webp"}
_MAX_AVATAR_BYTES = 5 * 1024 * 1024  # 5 MB

router = APIRouter(prefix="/api/users", tags=["users"])


@router.post("")
async def create_user(user: UserCreate, _: dict = Depends(get_current_user)):
    """Create a new user"""
    user_id = f"user_{uuid.uuid4().hex[:12]}"

    user_data = {
        'user_id':             user_id,
        'username':            user.username,
        'email':               user.email,
        'password':            hash_password(user.password),  # CHANGED: hash before saving
        'role':                'individual',
        'total_points':        0,
        'machines_solved':     0,
        'campaigns_completed': 0,
    }

    try:
        created_user = db.create_user(user_data)
        created_user.pop('password', None)   # never return password in response
        return created_user
    except Exception as e:
        logger.error(f"create_user failed: {e}")
        raise HTTPException(status_code=400, detail="Failed to create user. Please try again.")


@router.get("/search")
async def search_users(q: str, _: dict = Depends(get_current_user)):
    """Search users by username or email"""
    try:
        results = db.search_users(q)
        # Strip sensitive data
        for r in results:
            r.pop('password', None)
        return {"users": results}
    except Exception as e:
        logger.error(f"Error searching users: {e}")
        raise HTTPException(status_code=500, detail="Search failed")


class ProfileUpdateBody(BaseModel):
    username:  Optional[str] = None
    bio:       Optional[str] = None
    location:  Optional[str] = None
    website:   Optional[str] = None


@router.patch("/{user_id}/profile")
async def update_profile(
    user_id: str,
    body: ProfileUpdateBody,
    current_user: dict = Depends(get_current_user),
):
    """Update own profile fields (bio, location, website, username)."""
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="You can only update your own profile.")

    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")

    updates = {}

    if body.username is not None:
        u = body.username.strip()
        if not u:
            raise HTTPException(status_code=400, detail="Username cannot be empty.")
        updates['username'] = u

    # Store bio/location/website inside preferences JSON
    if body.bio is not None or body.location is not None or body.website is not None:
        prefs = dict(user.get('preferences') or {})
        if body.bio      is not None: prefs['bio']      = body.bio.strip()
        if body.location is not None: prefs['location'] = body.location.strip()
        if body.website  is not None: prefs['website']  = body.website.strip()
        updates['preferences'] = prefs

    if updates:
        db.update_user(user_id, updates)

    return {"ok": True}


@router.post("/{user_id}/avatar")
async def upload_avatar(
    user_id: str,
    file: UploadFile = File(...),
    current_user: dict = Depends(get_current_user),
):
    """Upload a profile picture. Stores it on disk and saves the URL in preferences.avatar."""
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="You can only update your own avatar.")

    if file.content_type not in _ALLOWED_IMAGE_TYPES:
        raise HTTPException(status_code=400, detail="Unsupported image format. Use JPEG, PNG, GIF, or WebP.")

    content = await file.read()
    if len(content) > _MAX_AVATAR_BYTES:
        raise HTTPException(status_code=400, detail="Image too large. Maximum size is 5 MB.")

    ext = Path(file.filename or "avatar").suffix.lower() or ".jpg"
    filename = f"{user_id}{ext}"
    dest = _AVATAR_DIR / filename
    dest.write_bytes(content)

    avatar_url = f"/uploads/avatars/{filename}"

    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    prefs = dict(user.get('preferences') or {})
    prefs['avatar'] = avatar_url
    db.update_user(user_id, {'preferences': prefs})

    return {"ok": True, "avatar_url": avatar_url}


@router.delete("/{user_id}/avatar")
async def delete_avatar(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    """Remove the profile picture."""
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="You can only update your own avatar.")

    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found.")
    prefs = dict(user.get('preferences') or {})
    old_url = prefs.pop('avatar', None)
    db.update_user(user_id, {'preferences': prefs})

    if old_url:
        old_file = Path(__file__).resolve().parents[3] / old_url.lstrip('/')
        if old_file.exists():
            old_file.unlink(missing_ok=True)

    return {"ok": True}


def _assert_self_or_staff(user_id: str, current_user: dict) -> None:
    """Allow access only when the caller is the owner, a staff, or an admin."""
    caller_id   = current_user.get('user_id') or current_user.get('sub', '')
    caller_role = current_user.get('role', 'individual')
    if caller_id != user_id and caller_role not in ('enterprise_staff', 'enterprise_admin'):
        raise HTTPException(status_code=403, detail="Access denied.")


@router.get("/{user_id}")
async def get_user(user_id: str, current_user: dict = Depends(get_current_user)):
    """Get user details"""
    _assert_self_or_staff(user_id, current_user)
    user = db.get_user(user_id)

    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    rank = db.get_user_rank(user_id)
    user['rank'] = rank

    # Never send password back to frontend
    user.pop('password', None)

    return user


@router.get("/{user_id}/progress")
async def get_user_progress(user_id: str, current_user: dict = Depends(get_current_user)):
    """Get user's overall progress"""
    _assert_self_or_staff(user_id, current_user)
    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    user.pop('password', None)

    rank = db.get_user_rank(user_id)
    user['rank'] = rank

    campaigns   = db.get_user_campaigns(user_id)
    submissions = db.get_user_submissions(user_id, limit=10)
    solves      = db.get_user_solves(user_id, limit=50)

    return {
        'user':               user,
        'campaigns':          campaigns,
        'recent_submissions': submissions,
        'solves':             solves,
    }


@router.get("/{user_id}/skills")
async def get_user_skills(user_id: str, current_user: dict = Depends(get_current_user)):
    """
    Return skill scores per category and vuln type, plus recommendations.
    Skill score = weighted sum: easy=1pt, medium=2pt, hard=3pt per solve.
    Max score per category is capped at 100.
    """
    _assert_self_or_staff(user_id, current_user)
    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    solves = db.get_user_solves(user_id, limit=500)

    # Map difficulty string → points
    diff_pts = {"easy": 1, "medium": 2, "hard": 3, "insane": 4}

    # Category normalisation map (service_name values → display category)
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
        "linux_privesc": "OS/Privesc", "privesc": "OS/Privesc",
        "forensics": "Forensics", "reversing": "Reversing", "pwn": "Pwn",
    }

    # Fetch machine metadata for solves to get category/difficulty
    machine_ids = list({s["machine_id"] for s in solves if s.get("machine_id")})
    machines_by_id = {}
    for mid in machine_ids:
        m = db.get_generated_machine(mid)
        if m:
            machines_by_id[mid] = m

    # Aggregate scores per category
    category_scores: dict[str, int] = {}
    category_solves: dict[str, int] = {}
    vuln_type_solves: dict[str, int] = {}

    for solve in solves:
        mid = solve.get("machine_id", "")
        machine = machines_by_id.get(mid, {})
        raw_cat = (machine.get("service_name") or "web").lower().strip()
        category = _cat_map.get(raw_cat, "Web")
        difficulty = (machine.get("difficulty") or "medium").lower()
        pts = diff_pts.get(difficulty, 2)

        category_scores[category] = category_scores.get(category, 0) + pts
        category_solves[category] = category_solves.get(category, 0) + 1
        vuln_type_solves[raw_cat] = vuln_type_solves.get(raw_cat, 0) + 1

    # Normalise scores to 0–100 (cap at 20 hard solves = 60 pts → 100)
    CAP = 60
    skill_categories = []
    for cat, score in category_scores.items():
        pct = min(int(score / CAP * 100), 100)
        skill_categories.append({
            "category": cat,
            "score": pct,
            "raw_score": score,
            "solves": category_solves.get(cat, 0),
            "level": "Expert" if pct >= 80 else "Advanced" if pct >= 50 else "Intermediate" if pct >= 20 else "Beginner",
        })
    skill_categories.sort(key=lambda x: x["score"], reverse=True)

    # All known categories — fill in zeros for ones not yet attempted
    all_categories = ["Web", "Crypto", "Network", "OS/Privesc", "Forensics", "Reversing", "Pwn"]
    present = {c["category"] for c in skill_categories}
    for cat in all_categories:
        if cat not in present:
            skill_categories.append({"category": cat, "score": 0, "raw_score": 0, "solves": 0, "level": "Beginner"})

    # Recommendations: weakest categories with available labs
    weak = sorted([c for c in skill_categories if c["solves"] < 10], key=lambda x: x["score"])
    recommendations = [
        {
            "category": c["category"],
            "reason": f"Only {c['solves']} solve(s) — strengthen this area",
            "suggested_difficulty": "easy" if c["score"] < 20 else "medium" if c["score"] < 50 else "hard",
        }
        for c in weak[:3]
    ]

    # Badges earned
    badges = []
    badge_map = {
        "Web": ("🌐", "Web Warrior"),
        "Crypto": ("🔐", "Crypto Cracker"),
        "Network": ("📡", "Packet Master"),
        "OS/Privesc": ("🐧", "Root Hunter"),
        "Forensics": ("🔍", "Digital Detective"),
        "Reversing": ("⚙️", "Binary Breaker"),
        "Pwn": ("💥", "Exploit Artist"),
    }
    for cat_data in skill_categories:
        if cat_data["solves"] >= 1:
            cat = cat_data["category"]
            if cat in badge_map:
                icon, name = badge_map[cat]
                badges.append({"icon": icon, "name": name, "category": cat, "earned": True})

    return {
        "user_id": user_id,
        "total_solves": len(solves),
        "skill_categories": skill_categories,
        "vuln_type_breakdown": [
            {"vuln_type": k, "solves": v} for k, v in
            sorted(vuln_type_solves.items(), key=lambda x: x[1], reverse=True)
        ],
        "badges": badges,
        "recommendations": recommendations,
    }


@router.get("/{user_id}/solves")
async def get_user_solves(user_id: str, limit: int = Query(default=100, ge=1, le=1000), current_user: dict = Depends(get_current_user)):
    """Get all machines this user has solved (correct flag submissions only)."""
    _assert_self_or_staff(user_id, current_user)
    user = db.get_user(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    solves = db.get_user_solves(user_id, limit=limit)
    return {"solves": solves, "total": len(solves)}


@router.get("/{user_id}/campaigns")
async def get_user_campaigns_list(user_id: str, current_user: dict = Depends(get_current_user)):
    """Get list of user's campaigns"""
    _assert_self_or_staff(user_id, current_user)
    try:
        logger.info(f"Fetching campaigns for user: {user_id}")
        campaigns = db.get_user_campaigns(user_id)
        logger.info(f"Found {len(campaigns)} campaigns")

        for campaign in campaigns:
            try:
                if '_id' in campaign:
                    del campaign['_id']

                progress_list = db.get_campaign_progress(user_id, campaign['campaign_id'])
                solved = sum(1 for p in progress_list if p.get('solved', False))
                campaign['machines_solved']     = solved
                campaign['progress_percentage'] = (solved / campaign['machine_count'] * 100) if campaign['machine_count'] > 0 else 0
            except Exception as e:
                logger.error(f"Error processing campaign {campaign.get('campaign_id')}: {e}")
                campaign['machines_solved']     = 0
                campaign['progress_percentage'] = 0

        return campaigns
    except Exception as e:
        logger.error(f"Error in get_user_campaigns_list: {e}")
        import traceback
        logger.error(traceback.format_exc())
        raise HTTPException(status_code=500, detail=f"Failed to fetch campaigns: {str(e)}")