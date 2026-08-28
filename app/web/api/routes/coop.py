"""
web/api/routes/coop.py
Co-op and Race "Hacking with Friends" feature.
"""
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Depends
from pydantic import BaseModel
from typing import Optional

from web.api.dependencies import db
from web.api.routes.auth import get_current_user
from web.database.database import verify_flag

router = APIRouter(prefix="/api/coop", tags=["coop"])


# ── Helpers ────────────────────────────────────────────────────────────────────

def _caller_id(current_user: dict) -> str:
    return current_user.get('user_id') or current_user.get('sub', '')


def _are_friends(user_a: str, user_b: str) -> bool:
    status = db.get_friendship_status(user_a, user_b)
    return status == 'friends'


_DIFFICULTY_POINTS = {'easy': 100, 'medium': 200, 'hard': 300}


def _difficulty_points(machine: dict) -> int:
    diff = (machine.get('difficulty') or 'medium').lower()
    return _DIFFICULTY_POINTS.get(diff, 200)


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _seconds_since(dt: Optional[datetime]) -> int:
    if dt is None:
        return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    delta = _utc_now() - dt
    return max(0, int(delta.total_seconds()))


def _session_or_404(session_id: str) -> dict:
    s = db.get_coop_session(session_id)
    if not s:
        raise HTTPException(status_code=404, detail="Session not found.")
    return s


def _assert_participant(session: dict, caller_id: str):
    if caller_id not in (session['owner_id'], session['partner_id']):
        raise HTTPException(status_code=403, detail="Not a participant in this session.")


# ── Request bodies ─────────────────────────────────────────────────────────────

class InviteBody(BaseModel):
    machine_id: str
    friend_id: str
    mode: str   # 'coop' | 'race'


class RespondBody(BaseModel):
    action: str   # 'accept' | 'decline'


class ChatBody(BaseModel):
    message: str


class SolveBody(BaseModel):
    flag: str


# ── Endpoints ──────────────────────────────────────────────────────────────────

@router.post("/invite")
async def invite_to_session(
    body: InviteBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)

    if body.mode not in ('coop', 'race'):
        raise HTTPException(status_code=400, detail="mode must be 'coop' or 'race'.")

    if caller_id == body.friend_id:
        raise HTTPException(status_code=400, detail="Cannot invite yourself.")

    if not _are_friends(caller_id, body.friend_id):
        raise HTTPException(status_code=403, detail="You are not friends with this user.")

    # Verify machine exists
    machine = db.get_generated_machine(body.machine_id)
    if not machine:
        raise HTTPException(status_code=404, detail="Machine not found.")

    caller = db.get_user(caller_id)
    caller_username = caller['username'] if caller else caller_id

    session_id = str(uuid.uuid4()).replace('-', '')[:32]
    db.create_coop_session(
        session_id=session_id,
        machine_id=body.machine_id,
        mode=body.mode,
        owner_id=caller_id,
        partner_id=body.friend_id,
    )

    db.create_notification(
        user_id=body.friend_id,
        actor_id=caller_id,
        notif_type='coop_invite',
        message=f"{caller_username} invited you to a {body.mode} session!",
        ref_id=session_id,
    )

    return {'session_id': session_id, 'mode': body.mode}


@router.post("/respond/{session_id}")
async def respond_to_session(
    session_id: str,
    body: RespondBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    if body.action not in ('accept', 'decline'):
        raise HTTPException(status_code=400, detail="action must be 'accept' or 'decline'.")

    s = _session_or_404(session_id)

    if s['partner_id'] != caller_id:
        raise HTTPException(status_code=403, detail="Only the invited partner can respond.")

    if s['status'] != 'pending':
        raise HTTPException(status_code=400, detail="Session is no longer pending.")

    owner = db.get_user(s['owner_id'])
    owner_name = owner['username'] if owner else s['owner_id']
    caller = db.get_user(caller_id)
    caller_name = caller['username'] if caller else caller_id

    if body.action == 'accept':
        db.update_coop_session(session_id, status='active', started_at=_utc_now())
        db.create_notification(
            user_id=s['owner_id'],
            actor_id=caller_id,
            notif_type='coop_accepted',
            message=f"{caller_name} accepted your {s['mode']} session invite!",
            ref_id=session_id,
        )
        return {'message': 'Session accepted.', 'session_id': session_id}
    else:
        db.update_coop_session(session_id, status='cancelled')
        db.create_notification(
            user_id=s['owner_id'],
            actor_id=caller_id,
            notif_type='coop_declined',
            message=f"{caller_name} declined your {s['mode']} session invite.",
            ref_id=session_id,
        )
        return {'message': 'Session declined.'}


@router.get("/session/{session_id}")
async def get_session(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    s = _session_or_404(session_id)
    _assert_participant(s, caller_id)

    messages = db.get_chat_messages(session_id, limit=50)
    s['chat'] = messages
    return s


@router.get("/sessions")
async def get_sessions(
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    sessions = db.get_coop_sessions_for_user(caller_id)

    # Enrich with partner/owner usernames
    enriched = []
    for s in sessions:
        owner = db.get_user(s['owner_id'])
        partner = db.get_user(s['partner_id']) if s['partner_id'] else None
        s['owner_username'] = owner['username'] if owner else s['owner_id']
        s['partner_username'] = partner['username'] if partner else None
        enriched.append(s)

    return {'sessions': enriched}


@router.post("/session/{session_id}/chat")
async def send_chat_message(
    session_id: str,
    body: ChatBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    s = _session_or_404(session_id)
    _assert_participant(s, caller_id)

    if s['status'] not in ('active', 'completed'):
        raise HTTPException(status_code=400, detail="Chat is only available for active or completed sessions.")

    message = body.message.strip()[:512]
    if not message:
        raise HTTPException(status_code=400, detail="Message cannot be empty.")

    caller = db.get_user(caller_id)
    username = caller['username'] if caller else caller_id

    msg = db.add_chat_message(session_id, caller_id, username, message)
    return msg


@router.get("/session/{session_id}/chat")
async def get_chat(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    s = _session_or_404(session_id)
    _assert_participant(s, caller_id)

    messages = db.get_chat_messages(session_id, limit=50)
    return {'messages': messages}


@router.post("/session/{session_id}/solve")
async def submit_flag(
    session_id: str,
    body: SolveBody,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    s = _session_or_404(session_id)
    _assert_participant(s, caller_id)

    if s['status'] != 'active':
        raise HTTPException(status_code=400, detail="Session is not active.")

    caller = db.get_user(caller_id)
    caller_username = caller['username'] if caller else caller_id

    is_owner   = (caller_id == s['owner_id'])
    is_partner = (caller_id == s['partner_id'])

    mode = s['mode']

    # ── Determine which machine to verify against ──────────────────────────────
    if mode == 'race':
        if is_owner:
            machine_id = s['machine_id']
        else:
            machine_id = s['partner_machine_id'] or s['machine_id']
    else:
        machine_id = s['machine_id']

    stored_hash = db.get_generated_machine_flag_hash(machine_id)
    if not stored_hash:
        raise HTTPException(status_code=400, detail="Machine flag not available.")

    machine = db.get_generated_machine(machine_id)
    if not machine:
        raise HTTPException(status_code=404, detail="Machine not found.")

    correct = verify_flag(body.flag, stored_hash)

    if not correct:
        # Track attempts
        if is_owner:
            db.update_coop_session(session_id, owner_attempts=s['owner_attempts'] + 1)
        else:
            db.update_coop_session(session_id, partner_attempts=s['partner_attempts'] + 1)
        return {'correct': False, 'points_awarded': 0}

    # ── Correct submission ─────────────────────────────────────────────────────
    full_points = _difficulty_points(machine)
    now = _utc_now()

    if mode == 'coop':
        # Co-op scoring
        solve_seconds = _seconds_since(s.get('started_at'))

        if is_owner:
            already_solved = s['owner_solve_time'] is not None
            other_solve_time = s['partner_solve_time']
        else:
            already_solved = s['partner_solve_time'] is not None
            other_solve_time = s['owner_solve_time']

        if already_solved:
            return {'correct': True, 'points_awarded': 0, 'mode': 'coop', 'already_submitted': True}

        # Determine split
        if other_solve_time is None:
            # First solver — gets 60%
            pct = 0.60
        else:
            # Second solver; only bonus if within 10 min (600 s) of first
            time_gap = abs(solve_seconds - other_solve_time)
            pct = 0.40 if time_gap <= 600 else 0.20

        # Attempt bonus: zero extra attempts beyond first => +10%
        if is_owner:
            attempts_made = s['owner_attempts']
        else:
            attempts_made = s['partner_attempts']

        if attempts_made == 0:
            pct = min(1.0, pct + 0.10)

        points = max(1, int(full_points * pct))
        db.add_points(caller_id, points)
        db.increment_solved(caller_id)

        # Update solve time
        if is_owner:
            db.update_coop_session(session_id, owner_solve_time=solve_seconds)
        else:
            db.update_coop_session(session_id, partner_solve_time=solve_seconds)

        # Reload to check if both have solved
        s_refreshed = db.get_coop_session(session_id)
        both_solved = (
            s_refreshed['owner_solve_time'] is not None
            and s_refreshed['partner_solve_time'] is not None
        )
        if both_solved:
            db.update_coop_session(session_id, status='completed', completed_at=now)
            db.add_chat_message(session_id, 'system', 'System', f"{caller_username} captured the flag! Session complete!")
        else:
            db.add_chat_message(session_id, 'system', 'System', f"{caller_username} captured the flag!")

        return {'correct': True, 'points_awarded': points, 'mode': 'coop'}

    else:
        # Race mode
        if s['winner_id']:
            # Race already won — consolation points for late solver
            if caller_id != s['winner_id']:
                loser_points = max(1, int(full_points * 0.30))
                db.add_points(caller_id, loser_points)
                db.increment_solved(caller_id)
                db.add_chat_message(session_id, 'system', 'System', f"{caller_username} also captured the flag!")
                return {'correct': True, 'points_awarded': loser_points, 'mode': 'race', 'winner_id': s['winner_id']}
            else:
                return {'correct': True, 'points_awarded': 0, 'mode': 'race', 'winner_id': s['winner_id'], 'already_submitted': True}

        # First correct submission — this user wins
        db.add_points(caller_id, full_points)
        db.increment_solved(caller_id)
        db.update_coop_session(session_id, status='completed', completed_at=now, winner_id=caller_id)
        db.add_chat_message(session_id, 'system', 'System', f"{caller_username} captured the flag first and wins the race!")

        return {'correct': True, 'points_awarded': full_points, 'mode': 'race', 'winner_id': caller_id}


@router.post("/session/{session_id}/cancel")
async def cancel_session(
    session_id: str,
    current_user: dict = Depends(get_current_user),
):
    caller_id = _caller_id(current_user)
    s = _session_or_404(session_id)

    if s['owner_id'] != caller_id:
        raise HTTPException(status_code=403, detail="Only the session owner can cancel.")

    if s['status'] != 'pending':
        raise HTTPException(status_code=400, detail="Only pending sessions can be cancelled.")

    db.update_coop_session(session_id, status='cancelled')
    return {'message': 'Session cancelled.'}
