# web/api/routes/social.py
"""
Social features: public profiles, friend requests, notifications.
"""
from fastapi import APIRouter, HTTPException, Depends, Query
from pydantic import BaseModel
from typing import Optional
from web.api.dependencies import db
from web.api.config import logger
from web.api.routes.auth import get_current_user

router = APIRouter(prefix="/api/social", tags=["social"])


# ── helpers ───────────────────────────────────────────────────────────────────

def _public_profile(user: dict, solves: list, skills: dict, rank: int,
                    friendship_status: Optional[str]) -> dict:
    prefs = user.get('preferences') or {}
    return {
        'user_id':    user['user_id'],
        'username':   user['username'],
        'full_name':  user.get('full_name') or '',
        'bio':        prefs.get('bio', ''),
        'location':   prefs.get('location', ''),
        'website':    prefs.get('website', ''),
        'total_points':      user.get('total_points', 0),
        'machines_solved':   user.get('machines_solved', 0),
        'current_streak':    user.get('current_streak', 0),
        'longest_streak':    user.get('longest_streak', 0),
        'rank':              rank,
        'skills':            skills,
        'recent_solves':     solves[:10],
        'is_private':        bool(prefs.get('is_private', False)),
        'friendship_status': friendship_status,
    }


def _skills_for(user_id: str) -> dict:
    """Reuse same logic as /skills endpoint — simplified inline version."""
    try:
        solves = db.get_user_solves(user_id, limit=500)
        from web.api.routes.users import _compute_skills
        return _compute_skills(solves)
    except Exception:
        return {}


# ── Public profile ─────────────────────────────────────────────────────────────

@router.get("/profiles/{username}")
async def get_public_profile(
    username: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')

    target = db.get_user_by_username(username)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    target_id = target['user_id']
    friendship_status = None
    if caller_id and caller_id != target_id:
        friendship_status = db.get_friendship_status(caller_id, target_id)

    is_private = bool((target.get('preferences') or {}).get('is_private', False))

    # Private profile: only friends (or self) can see stats
    if is_private and caller_id != target_id and friendship_status != 'friends':
        return {
            'user_id':   target_id,
            'username':  target['username'],
            'full_name': target.get('full_name') or '',
            'is_private': True,
            'friendship_status': friendship_status,
        }

    solves = db.get_user_solves(target_id, limit=500)
    rank   = db.get_user_rank(target_id) or 0

    # compute skills inline
    from collections import defaultdict
    cat_data = defaultdict(lambda: {'easy': 0, 'medium': 0, 'hard': 0})
    for s in solves:
        cat  = (s.get('category') or 'web').lower()
        diff = (s.get('difficulty') or 'easy').lower()
        if diff in ('easy', 'medium', 'hard'):
            cat_data[cat][diff] += 1

    skills = {}
    for cat, counts in cat_data.items():
        raw = counts['easy'] * 1 + counts['medium'] * 2 + counts['hard'] * 3
        skills[cat] = min(100, int(raw / 0.6))

    return _public_profile(target, solves, skills, rank, friendship_status)


# ── Friend requests ────────────────────────────────────────────────────────────

@router.post("/friends/request/{addressee_id}")
async def send_friend_request(
    addressee_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id == addressee_id:
        raise HTTPException(status_code=400, detail="Cannot send friend request to yourself.")

    target = db.get_user(addressee_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")

    result = db.send_friend_request(caller_id, addressee_id)

    if result.get('already_exists') and result['status'] in ('accepted', 'pending'):
        return {'message': 'Already friends or request pending.', **result}

    # Notify addressee
    caller = db.get_user(caller_id)
    caller_name = caller['username'] if caller else caller_id
    if result['status'] == 'pending':
        db.create_notification(
            user_id=addressee_id,
            actor_id=caller_id,
            notif_type='friend_request',
            message=f"{caller_name} sent you a friend request.",
            ref_id=str(result['id']),
        )
    elif result.get('auto_accepted'):
        # Notify both
        db.create_notification(
            user_id=addressee_id,
            actor_id=caller_id,
            notif_type='friend_accepted',
            message=f"You and {caller_name} are now friends!",
            ref_id=str(result['id']),
        )
        db.create_notification(
            user_id=caller_id,
            actor_id=addressee_id,
            notif_type='friend_accepted',
            message=f"You and {target['username']} are now friends!",
            ref_id=str(result['id']),
        )

    return {'message': 'Friend request sent.', **result}


class RespondBody(BaseModel):
    action: str   # 'accepted' | 'declined'


@router.post("/friends/respond/{friendship_id}")
async def respond_friend_request(
    friendship_id: int,
    body: RespondBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if body.action not in ('accepted', 'declined'):
        raise HTTPException(status_code=400, detail="action must be 'accepted' or 'declined'.")

    ok = db.respond_friend_request(friendship_id, caller_id, body.action)
    if not ok:
        raise HTTPException(status_code=404, detail="Friend request not found or already responded.")

    # Get requester to notify them
    row = None
    try:
        from web.database.database import FriendshipTable, SessionLocal
        _sess = SessionLocal()
        row = _sess.query(FriendshipTable).filter_by(id=friendship_id).first()
        requester_id = row.requester_id if row else None
        _sess.close()
    except Exception:
        requester_id = None

    caller = db.get_user(caller_id)
    caller_name = caller['username'] if caller else caller_id

    if requester_id and body.action == 'accepted':
        db.create_notification(
            user_id=requester_id,
            actor_id=caller_id,
            notif_type='friend_accepted',
            message=f"{caller_name} accepted your friend request. You are now friends!",
            ref_id=str(friendship_id),
        )
    elif requester_id and body.action == 'declined':
        db.create_notification(
            user_id=requester_id,
            actor_id=caller_id,
            notif_type='friend_declined',
            message=f"{caller_name} declined your friend request.",
            ref_id=str(friendship_id),
        )

    return {'message': f'Friend request {body.action}.'}


@router.delete("/friends/{friend_id}")
async def remove_friend(
    friend_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    ok = db.remove_friend(caller_id, friend_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Friendship not found.")
    return {'message': 'Removed from friends.'}


@router.get("/friends/{user_id}")
async def get_friends(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    # Only self can see their own friends list (others see it via public profile)
    if caller_id != user_id:
        # Check if profile is private
        is_private = db.is_profile_private(user_id)
        if is_private:
            status = db.get_friendship_status(caller_id, user_id)
            if status != 'friends':
                raise HTTPException(status_code=403, detail="This profile is private.")
    return {'friends': db.get_friends(user_id)}


@router.get("/friends/{user_id}/pending")
async def get_pending_requests(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="Cannot view others' pending requests.")
    return {'pending': db.get_pending_requests(user_id)}


# ── Notifications ──────────────────────────────────────────────────────────────

@router.get("/notifications/{user_id}")
async def get_notifications(
    user_id: str,
    limit: int = Query(default=30, ge=1, le=100),
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="Cannot view others' notifications.")
    notifications = db.get_notifications(user_id, limit=limit)
    unread = db.count_unread_notifications(user_id)
    return {'notifications': notifications, 'unread_count': unread}


@router.get("/notifications/{user_id}/unread-count")
async def get_unread_count(
    user_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="Forbidden.")
    return {'unread_count': db.count_unread_notifications(user_id)}


class MarkReadBody(BaseModel):
    notif_ids: Optional[list] = None   # None = mark all


@router.post("/notifications/{user_id}/read")
async def mark_read(
    user_id: str,
    body: MarkReadBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="Forbidden.")
    count = db.mark_notifications_read(user_id, body.notif_ids)
    return {'marked_read': count}


# ── Privacy setting ────────────────────────────────────────────────────────────

class PrivacyBody(BaseModel):
    is_private: bool


@router.post("/privacy/{user_id}")
async def set_privacy(
    user_id: str,
    body: PrivacyBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = current_user.get('user_id') or current_user.get('sub', '')
    if caller_id != user_id:
        raise HTTPException(status_code=403, detail="Forbidden.")
    db.set_profile_privacy(user_id, body.is_private)
    return {'is_private': body.is_private}
