# forge/web/api/routes/campaigns.py
"""
Campaign management endpoints.

Roles:
  - enterprise_staff (teacher): create, assign to students, view progress, grade
  - individual (user):          create, share with friends (max 5, fixed 30 min)
  - enterprise_admin:           read-only monitoring via /org endpoint
"""
import uuid
import os
from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request, Depends
from web.api.dependencies import db
from web.api.config import logger
from web.api.routes.auth import get_current_user, require_roles
from web.api.models.campaign import (
    CampaignCreateRequest,
    CampaignAssignRequest,
    CampaignShareRequest,
    CampaignGradeRequest,
    CampaignBulkGradeRequest,
)

router = APIRouter(prefix="/api/campaigns", tags=["campaigns"])
CAMPAIGN_EXTEND_MINUTES = int(os.getenv("CAMPAIGN_TIMER_EXTEND_MINUTES", "60"))
MAX_EXTENSIONS = int(os.getenv("CAMPAIGN_MAX_EXTENSIONS", "3"))


def _utcnow():
    return datetime.now(timezone.utc)


# ── helpers ───────────────────────────────────────────────────────────────────

def _verify_campaign_owner(campaign, user_id: str, role: str):
    """Verify the current user is the campaign creator."""
    if campaign['user_id'] == user_id:
        return
    raise HTTPException(status_code=403, detail="Only the campaign creator can perform this action.")


def _check_timer_expired(assignment: dict) -> bool:
    """Return True if the assignment timer has expired."""
    if not assignment:
        return False
    if assignment.get('status') == 'expired':
        return True
    expires_at = assignment.get('expires_at')
    if expires_at and isinstance(expires_at, datetime):
        if _utcnow() > expires_at:
            return True
    return False


# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGN CRUD
# ══════════════════════════════════════════════════════════════════════════════

@router.post("")
async def create_campaign(
    body: CampaignCreateRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """
    Create a campaign.
    - enterprise_staff: can set custom time_limit_minutes
    - individual: fixed 30-minute timer, max_shares=5
    """
    user_id = current_user['user_id']
    role = current_user.get('role', 'individual')

    if role not in ('enterprise_staff', 'individual'):
        raise HTTPException(status_code=403, detail="Only staff and individual users can create campaigns.")

    # Parse difficulty string into integer, default to 2
    def _parse_diff(d) -> int:
        if isinstance(d, int) or str(d).isdigit():
            return int(d)
        d_str = str(d).lower()
        if "beg" in d_str or "eas" in d_str: return 1
        if "med" in d_str: return 2
        if "har" in d_str: return 4
        if "exp" in d_str: return 5
        return 2

    # Validate machine_ids exist and belong to the user
    machine_ids = body.machine_ids
    machines_data = []
    for mid in machine_ids:
        machine = db.get_generated_machine(mid)
        if not machine:
            raise HTTPException(status_code=404, detail=f"Machine {mid} not found.")
        if machine.get('user_id') != user_id:
            raise HTTPException(status_code=403, detail=f"Machine {mid} does not belong to you.")
        machines_data.append({
            'machine_id':   mid,
            'blueprint_id': (machine.get('cve_id') or 'custom'),
            'variant':      machine.get('service_name') or machine.get('cve_id', 'unknown'),
            'difficulty':   _parse_diff(machine.get('difficulty', 2)),
            'flag':         '',  # flag_hash already stored in generated_machines
            'port':         machine.get('port'),
        })

    # Role-based constraints
    time_limit = body.time_limit_minutes
    if role == 'individual':
        time_limit = 30  # fixed for friends

    campaign_id = f"campaign_{uuid.uuid4().hex[:12]}"
    user_data = db.get_user(user_id)
    org_id = user_data.get('organization_id') if user_data else None

    overall_diff = max((m['difficulty'] for m in machines_data), default=2)

    campaign_data = {
        'campaign_id':        campaign_id,
        'campaign_name':      body.campaign_name,
        'user_id':            user_id,
        'difficulty':         overall_diff,
        'machine_count':      len(machines_data),
        'machines':           machines_data,
        'time_limit_minutes': time_limit,
        'created_by_role':    role,
        'organization_id':    org_id if role == 'enterprise_staff' else None,
        'max_shares':         5 if role == 'individual' else 999,
    }

    # Copy flag_hash from generated_machines to campaign_machines
    for m in machines_data:
        gen_machine = db.get_generated_machine(m['machine_id'])
        if gen_machine:
            flag_hash = db.get_generated_machine_flag_hash(m['machine_id'])
            if flag_hash:
                m['flag'] = ''  # _insert_machines will hash it, but we need the real hash
    
    # We need to set flag_hash directly since machines have flag_hash in generated_machines
    result = db.create_campaign(campaign_data)

    # Now update flag_hashes from the generated machines
    for m in machines_data:
        gen_flag_hash = db.get_generated_machine_flag_hash(m['machine_id'])
        if gen_flag_hash:
            # Update campaign_machine flag_hash to match the generated machine's flag_hash
            from web.database.database import SessionLocal, CampaignMachineTable
            session = SessionLocal()
            try:
                cm_row = session.query(CampaignMachineTable).filter_by(
                    campaign_id=campaign_id,
                    machine_id=m['machine_id'],
                ).first()
                if cm_row:
                    cm_row.flag_hash = gen_flag_hash
                    session.commit()
            except Exception:
                session.rollback()
            finally:
                session.close()

    logger.info(f"Campaign created: {campaign_id} by {user_id} ({role})")
    return result


@router.get("")
async def list_campaigns(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """List campaigns owned by the current user."""
    user_id = current_user['user_id']
    campaigns = db.get_user_campaigns(user_id)
    return {"campaigns": campaigns, "total": len(campaigns)}


@router.get("/assigned")
async def list_assigned_campaigns(
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """List campaigns assigned to the current user (student/friend view)."""
    user_id = current_user['user_id']
    rows = db.get_user_assigned_campaigns(user_id)

    # Normalize legacy/new DB return shapes to campaign objects with `assignment`.
    campaigns = []
    for row in rows:
        if not isinstance(row, dict):
            continue

        # Shape A: {"campaign": {...}, "status": "...", ...assignment_fields}
        if isinstance(row.get('campaign'), dict):
            assignment = {k: v for k, v in row.items() if k != 'campaign'}
            campaign = dict(row['campaign'])
            campaign['assignment'] = assignment
            campaigns.append(campaign)
            continue

        # Shape B: campaign dict with nested assignment already attached
        if isinstance(row.get('assignment'), dict):
            campaigns.append(dict(row))
            continue

        # Shape C: assignment-only dict; fetch campaign and attach assignment
        campaign_id = row.get('campaign_id')
        if campaign_id:
            campaign = db.get_campaign(campaign_id)
            if campaign:
                campaign['assignment'] = dict(row)
                campaigns.append(campaign)

    # Check for expired timers and update status
    for c in campaigns:
        assignment = c.get('assignment') or {}
        if assignment.get('status') == 'active' and _check_timer_expired(assignment):
            db.expire_campaign_assignment(c.get('campaign_id'), user_id)
            assignment['status'] = 'expired'
            c['assignment'] = assignment

    # Keep both keys for backward compatibility with current/older frontend callers.
    return {"campaigns": campaigns, "assignments": campaigns, "total": len(campaigns)}


@router.get("/org")
async def list_org_campaigns(
    request: Request,
    current_user: dict = Depends(require_roles("enterprise_admin")),
):
    """Admin: list all campaigns in the organization."""
    user = db.get_user(current_user['user_id'])
    if not user or not user.get('organization_id'):
        raise HTTPException(status_code=400, detail="No organization found.")
    campaigns = db.get_org_campaigns(user['organization_id'])
    return {"campaigns": campaigns, "total": len(campaigns)}




@router.get("/{campaign_id}")
async def get_campaign(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Get campaign detail. Owner, assigned user, or org admin can view."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    user_id = current_user['user_id']
    role = current_user.get('role', 'individual')

    # Check access: owner, assigned user, or org admin
    is_owner = campaign['user_id'] == user_id
    assignment = db.get_campaign_assignment(campaign_id, user_id)
    is_assigned = assignment is not None
    is_org_admin = False
    if role == 'enterprise_admin':
        user = db.get_user(user_id)
        if user and user.get('organization_id') == campaign.get('organization_id'):
            is_org_admin = True

    if not (is_owner or is_assigned or is_org_admin):
        raise HTTPException(status_code=403, detail="Access denied.")

    # Attach assignment info if the user is assigned
    if assignment:
        campaign['assignment'] = assignment
        if _check_timer_expired(assignment) and assignment['status'] == 'active':
            db.expire_campaign_assignment(campaign_id, user_id)
            campaign['assignment']['status'] = 'expired'

    # Creator-only visibility: full assignment roster
    if is_owner:
        campaign['assignments'] = db.get_campaign_assignments(campaign_id)
    else:
        campaign['assignments'] = []

    # Machine access shaping:
    # - Creator keeps full campaign machine metadata.
    # - Assignee can still solve flags, and sees terminal URL only when enabled.
    for m in campaign.get('machines', []):
        gm = db.get_generated_machine(m.get('machine_id'))
        access_profile = (gm or {}).get('access_profile') or {}
        terminal_enabled = bool(access_profile.get('terminal_enabled'))
        m['terminal_url'] = (
            f"http://terminal-{m.get('machine_id')}.ctfwithai.com"
            if terminal_enabled else None
        )
        m['writeup_md'] = (gm or {}).get('writeup_md') or None

    # Attach progress for the viewing user
    progress = db.get_campaign_progress(user_id, campaign_id)
    solved_count = sum(1 for p in progress if p.get('solved'))
    total_points = sum(p.get('points_earned', 0) for p in progress)

    # Merge progress into machines
    progress_map = {p['machine_id']: p for p in progress}
    for m in campaign.get('machines', []):
        p = progress_map.get(m['machine_id'], {})
        m['solved'] = p.get('solved', False)
        m['attempts'] = p.get('attempts', 0)
        m['points_earned'] = p.get('points_earned', 0)

    campaign['progress'] = {
        'solved': solved_count,
        'total': campaign.get('machine_count', 0),
        'total_points': total_points,
    }
    campaign['is_owner'] = is_owner

    return campaign


@router.delete("/{campaign_id}")
async def delete_campaign(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Delete a campaign (owner only)."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))
    db.delete_campaign(campaign_id)
    return {"message": "Campaign deleted.", "campaign_id": campaign_id}


# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGN ASSIGNMENT (Teacher → Students)
# ══════════════════════════════════════════════════════════════════════════════

@router.post("/{campaign_id}/assign")
async def assign_campaign(
    campaign_id: str,
    body: CampaignAssignRequest,
    request: Request,
    current_user: dict = Depends(require_roles("enterprise_staff")),
):
    """Teacher assigns a campaign to students."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))

    # Validate all user_ids are real individual accounts
    valid_ids = []
    for uid in body.user_ids:
        user = db.get_user(uid)
        if not user:
            raise HTTPException(status_code=404, detail=f"User {uid} not found.")
        if user.get("role") != "individual":
            raise HTTPException(
                status_code=400,
                detail=f"User {uid} is not an individual account and cannot be assigned a campaign."
            )
        valid_ids.append(uid)

    assignments = db.create_campaign_assignments_batch(
        campaign_id=campaign_id,
        user_ids=valid_ids,
        assigned_by=current_user['user_id'],
    )
    logger.info(f"Campaign {campaign_id} assigned to {len(assignments)} students by {current_user['user_id']}")
    return {"assigned": len(assignments), "assignments": assignments}


@router.get("/{campaign_id}/assignments")
async def get_assignments(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """List all assignments for a campaign (owner or org admin)."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))
    assignments = db.get_campaign_assignments(campaign_id)
    return {"assignments": assignments, "total": len(assignments)}


@router.get("/{campaign_id}/my-assignment")
async def get_my_assignment(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Get the current user's assignment record for a campaign (used by student timer)."""
    user_id = current_user['user_id']
    assignment = db.get_campaign_assignment(campaign_id, user_id)
    if not assignment:
        raise HTTPException(status_code=404, detail="You are not assigned to this campaign.")

    # Auto-expire if timer has run out
    if _check_timer_expired(assignment) and assignment.get('status') == 'active':
        db.expire_campaign_assignment(campaign_id, user_id)
        assignment['status'] = 'expired'

    return assignment


# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGN SHARING (Individual → Friends, max 5)
# ══════════════════════════════════════════════════════════════════════════════

@router.post("/{campaign_id}/share")
async def share_campaign(
    campaign_id: str,
    body: CampaignShareRequest,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Share a campaign with friends (individual users only, max 5 total)."""
    role = current_user.get('role', 'individual')
    if role != 'individual':
        raise HTTPException(status_code=403, detail="Only individual users can share campaigns with friends.")

    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    if campaign['user_id'] != current_user['user_id']:
        raise HTTPException(status_code=403, detail="You can only share your own campaigns.")

    # Check share limit
    current_shares = db.get_campaign_share_count(campaign_id)
    new_total = current_shares + len(body.user_ids)
    max_shares = campaign.get('max_shares', 5)
    if new_total > max_shares:
        raise HTTPException(
            status_code=400,
            detail=f"Share limit exceeded. Currently shared with {current_shares}, max is {max_shares}."
        )

    # Validate friends exist
    for uid in body.user_ids:
        user = db.get_user(uid)
        if not user:
            raise HTTPException(status_code=404, detail=f"User {uid} not found.")
        if uid == current_user['user_id']:
            raise HTTPException(status_code=400, detail="You cannot share a campaign with yourself.")

    assignments = db.create_campaign_assignments_batch(
        campaign_id=campaign_id,
        user_ids=body.user_ids,
        assigned_by=current_user['user_id'],
    )
    logger.info(f"Campaign {campaign_id} shared with {len(assignments)} friends by {current_user['user_id']}")
    return {"shared": len(assignments), "assignments": assignments}


# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGN TIMER (Student starts / checks timer)
# ══════════════════════════════════════════════════════════════════════════════

@router.post("/{campaign_id}/start")
async def start_campaign(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Student starts a campaign — begins the countdown timer."""
    user_id = current_user['user_id']
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    assignment = db.get_campaign_assignment(campaign_id, user_id)
    if not assignment:
        raise HTTPException(status_code=403, detail="You are not assigned to this campaign.")

    if assignment['status'] != 'pending':
        return {
            "message": "Campaign already started.",
            "assignment": assignment,
        }

    time_limit = campaign.get('time_limit_minutes', 30)
    result = db.start_campaign_assignment(campaign_id, user_id, time_limit)

    # Create progress entries for all machines
    for machine in campaign.get('machines', []):
        db.create_progress({
            'user_id':     user_id,
            'machine_id':  machine['machine_id'],
            'campaign_id': campaign_id,
        })

    logger.info(f"Campaign {campaign_id} started by {user_id} ({time_limit} min)")
    return {"message": "Campaign started.", "assignment": result}


@router.post("/{campaign_id}/expire")
async def expire_campaign(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Mark a campaign assignment as expired (called by frontend on timer expiry)."""
    user_id = current_user['user_id']
    assignment = db.get_campaign_assignment(campaign_id, user_id)
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found.")

    db.expire_campaign_assignment(campaign_id, user_id)
    return {"message": "Campaign expired.", "campaign_id": campaign_id}


@router.post("/{campaign_id}/extend")
async def extend_my_campaign_timer(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Assigned user extends their own campaign timer by +1 hour (default)."""
    user_id = current_user['user_id']
    assignment = db.get_campaign_assignment(campaign_id, user_id)
    if not assignment:
        raise HTTPException(status_code=404, detail="Assignment not found.")

    extensions_used = assignment.get("extensions_used", 0)
    if extensions_used >= MAX_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Maximum extensions ({MAX_EXTENSIONS}) reached."
        )

    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")

    updated = db.extend_campaign_assignment(
        campaign_id=campaign_id,
        user_id=user_id,
        minutes=CAMPAIGN_EXTEND_MINUTES,
    )
    if not updated:
        raise HTTPException(status_code=500, detail="Failed to extend campaign timer.")

    logger.info(
        f"Campaign {campaign_id} timer extended by {CAMPAIGN_EXTEND_MINUTES} min for {user_id}"
    )
    # Keep machine TTL in sync with campaign-time extension.
    for machine in campaign.get("machines", []):
        mid = machine.get("machine_id")
        if mid:
            db.extend_generated_machine_expiry(mid, hours=max(1, CAMPAIGN_EXTEND_MINUTES // 60))
    return {
        "message": "Campaign timer extended.",
        "extended_minutes": CAMPAIGN_EXTEND_MINUTES,
        "assignment": updated,
    }


@router.post("/{campaign_id}/extend-active")
async def extend_active_campaign_timers(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Campaign owner extends all active assignee timers by +1 hour (default)."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))

    changed = db.extend_active_campaign_assignments(
        campaign_id=campaign_id,
        minutes=CAMPAIGN_EXTEND_MINUTES,
    )
    for machine in campaign.get("machines", []):
        mid = machine.get("machine_id")
        if mid:
            db.extend_generated_machine_expiry(mid, hours=max(1, CAMPAIGN_EXTEND_MINUTES // 60))
    return {
        "message": "Active campaign timers extended.",
        "extended_minutes": CAMPAIGN_EXTEND_MINUTES,
        "assignments_extended": changed,
    }


# ══════════════════════════════════════════════════════════════════════════════
# CAMPAIGN PROGRESS & GRADING (Teacher view)
# ══════════════════════════════════════════════════════════════════════════════

@router.get("/{campaign_id}/progress")
async def get_all_student_progress(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Teacher view: progress of all assigned students in a campaign."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))
    progress = db.get_campaign_progress_for_all_students(campaign_id)
    return {"progress": progress, "total": len(progress)}


@router.post("/{campaign_id}/grades")
async def submit_grades(
    campaign_id: str,
    body: CampaignBulkGradeRequest,
    request: Request,
    current_user: dict = Depends(require_roles("enterprise_staff")),
):
    """Teacher submits grades for students in a campaign."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))

    results = []
    for g in body.grades:
        result = db.upsert_campaign_grade(
            campaign_id=campaign_id,
            student_id=g.student_id,
            graded_by=current_user['user_id'],
            grade=g.grade,
            score=g.score,
            feedback=g.feedback,
        )
        results.append(result)

    logger.info(f"Grades submitted for campaign {campaign_id}: {len(results)} students")
    return {"graded": len(results), "grades": results}


@router.get("/{campaign_id}/grades")
async def get_grades(
    campaign_id: str,
    request: Request,
    current_user: dict = Depends(get_current_user),
):
    """Get all grades for a campaign (teacher/admin only)."""
    campaign = db.get_campaign(campaign_id)
    if not campaign:
        raise HTTPException(status_code=404, detail="Campaign not found.")
    _verify_campaign_owner(campaign, current_user['user_id'], current_user.get('role', ''))
    grades = db.get_campaign_grades(campaign_id)
    return {"grades": grades, "total": len(grades)}
