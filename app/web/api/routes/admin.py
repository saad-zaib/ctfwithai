"""
CTFWithAI — Admin Panel
Serves a premium HTML admin dashboard at /api/admin
and a set of /api/admin/data/* endpoints that query MySQL directly.
"""

import os, sys, uuid, json
from pathlib import Path
from typing import Any, Dict, List, Optional
import bcrypt

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, FileResponse
from pydantic import BaseModel
from web.api.dependencies import db

# ── path bootstrap so database.py is importable ──────────────────────────────
_ROOT = Path(__file__).resolve().parents[3]
_DB_DIR = _ROOT / "web" / "database"
for _p in [str(_ROOT), str(_DB_DIR)]:
    if _p not in sys.path:
        sys.path.insert(0, _p)

from web.database.database import (
    SessionLocal,
    UserTable, CampaignTable, CampaignMachineTable,
    ProgressTable, SubmissionTable, HintUsageTable,
    AchievementTable, UserAchievementTable,
    SessionTable, SessionMachineVisitTable,
    PasswordResetTokenTable, PendingRegistrationTable,
    GeneratedMachineTable, TeacherStudentTable,
    TeacherSettingsTable, CampaignAssignmentTable,
    CampaignGradeTable, OrganizationTable, LabChatReviewTable,
    VPNPeerTable, UserSubscriptionTable, UserLegalAcceptanceTable,
    BillingWebhookEventTable, BillingPaymentRequestTable,
    BillingPaymentRequestEventTable, TokenUsageRecordTable,
)
# ─────────────────────────────────────────────────────────────────────────────

router = APIRouter(tags=["admin"])

# ── Admin credentials from environment ───────────────────────────────────────
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")
if not ADMIN_USERNAME or not ADMIN_PASSWORD:
    raise RuntimeError("ADMIN_USERNAME and ADMIN_PASSWORD must be set via environment variables.")

import secrets
from datetime import datetime, timedelta
import threading

_admin_tokens: dict = {}
_admin_token_lock = threading.Lock()
ADMIN_TOKEN_TTL_MINUTES = 60


def _serialize(obj):
    """Convert SQLAlchemy row to JSON-safe dict."""
    if obj is None:
        return None
    d = {}
    for col in obj.__table__.columns:
        val = getattr(obj, col.name)
        if hasattr(val, "isoformat"):
            val = val.isoformat()
        d[col.name] = val
    return d


def _query_all(model, order_by=None, limit: int = 500):
    session = SessionLocal()
    try:
        q = session.query(model)
        if order_by is not None:
            q = q.order_by(order_by)
        rows = q.limit(limit).all()
        return [_serialize(r) for r in rows]
    finally:
        session.close()


def _count(model) -> int:
    session = SessionLocal()
    try:
        return session.query(model).count()
    finally:
        session.close()


def _load_labapp_request_session_map() -> Dict[str, str]:
    """
    Best-effort mapping from request_id -> session_id using labapp JSONL logs.
    Engine-originated request rows may not exist here.
    """
    out: Dict[str, str] = {}
    path = _ROOT / "logs" / "token_usage_requests.jsonl"
    if not path.exists():
        return out
    try:
        with path.open("r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except Exception:
                    continue
                req_id = str(row.get("request_id") or "").strip()
                sess_id = str(row.get("session_id") or "").strip()
                if req_id and sess_id:
                    out[req_id] = sess_id
    except Exception:
        return {}
    return out


def _token_source(request_id: str, model: str) -> str:
    rid = str(request_id or "")
    m = str(model or "")
    if rid.startswith("engine:") or m.startswith("engine/"):
        return "engine"
    return "backend"


def _token_agent_label(source: str, model: str) -> str:
    m = str(model or "")
    if source == "backend":
        return "ai1_labapp"
    if "validation_ai" in m:
        return "ai3_validation"
    if "builder_ai" in m:
        return "ai2_builder"
    if "aggregate" in m:
        return "engine_aggregate"
    return "engine_unknown"


# ── Auth check (simple token carried in header) ───────────────────────────────
class LoginRequest(BaseModel):
    username: str
    password: str


class CreateEnterpriseAdminRequest(BaseModel):
    organization_name: str
    email: str
    password: str


class CreateEnterpriseStaffRequest(BaseModel):
    organization_id: str
    email: str
    password: str


def _hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


@router.post("/api/admin/login")
async def admin_login(body: LoginRequest):
    if body.username != ADMIN_USERNAME or body.password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = secrets.token_hex(32)
    expires = datetime.utcnow() + timedelta(minutes=ADMIN_TOKEN_TTL_MINUTES)
    with _admin_token_lock:
        _admin_tokens[token] = expires
    return JSONResponse({"ok": True, "token": token})


def _require_token(request: Request):
    token = request.headers.get("X-Admin-Token", "")
    now = datetime.utcnow()
    with _admin_token_lock:
        expired = [t for t, exp in _admin_tokens.items() if now > exp]
        for t in expired:
            del _admin_tokens[t]
        if token not in _admin_tokens:
            raise HTTPException(status_code=403, detail="Forbidden")
    return True


# ── Data endpoints ─────────────────────────────────────────────────────────────

@router.get("/api/admin/data/summary")
async def admin_summary(_=Depends(_require_token)):
    return JSONResponse({
        "users":                  _count(UserTable),
        "campaigns":              _count(CampaignTable),
        "generated_machines":     _count(GeneratedMachineTable),
        "campaign_machines":      _count(CampaignMachineTable),
        "flag_submissions":       _count(SubmissionTable),
        "progress_records":       _count(ProgressTable),
        "hint_usages":            _count(HintUsageTable),
        "sessions":               _count(SessionTable),
        "achievements":           _count(AchievementTable),
        "user_achievements":      _count(UserAchievementTable),
        "organizations":          _count(OrganizationTable),
        "pending_registrations":  _count(PendingRegistrationTable),
        "password_reset_tokens":  _count(PasswordResetTokenTable),
        "teacher_student_links":  _count(TeacherStudentTable),
        "campaign_assignments":   _count(CampaignAssignmentTable),
        "campaign_grades":        _count(CampaignGradeTable),
        "labchat_reviews":        _count(LabChatReviewTable),
        "user_subscriptions":     _count(UserSubscriptionTable),
        "user_legal_acceptances": _count(UserLegalAcceptanceTable),
        "billing_webhook_events": _count(BillingWebhookEventTable),
        "billing_payment_requests": _count(BillingPaymentRequestTable),
        "billing_payment_request_events": _count(BillingPaymentRequestEventTable),
        "token_usage_records":    _count(TokenUsageRecordTable),
    })


@router.get("/api/admin/data/users")
async def admin_users(_=Depends(_require_token)):
    rows = _query_all(UserTable, order_by=UserTable.created_at.desc())
    # Never expose hashed passwords
    for r in rows:
        r.pop("password", None)
    return JSONResponse(rows)


@router.get("/api/admin/data/users-with-pending")
async def admin_users_with_pending(_=Depends(_require_token)):
    """Combined view: verified users (UserTable) + pending registrations side by side."""
    dbs = SessionLocal()
    try:
        verified_rows = dbs.query(UserTable).order_by(UserTable.created_at.desc()).all()
        pending_rows = dbs.query(PendingRegistrationTable).order_by(PendingRegistrationTable.created_at.desc()).all()
    finally:
        dbs.close()
    out = []
    for u in verified_rows:
        d = _serialize(u)
        d.pop("password", None)
        d["email_status"] = "verified"
        out.append(d)
    for p in pending_rows:
        d = _serialize(p)
        d.pop("password", None)
        d.pop("otp", None)
        d["email_status"] = "pending"
        out.append(d)
    return JSONResponse(out)


@router.get("/api/admin/data/organizations")
async def admin_organizations(_=Depends(_require_token)):
    return JSONResponse(_query_all(OrganizationTable, order_by=OrganizationTable.created_at.desc()))


@router.get("/api/admin/data/campaigns")
async def admin_campaigns(_=Depends(_require_token)):
    return JSONResponse(_query_all(CampaignTable, order_by=CampaignTable.created_at.desc()))


@router.get("/api/admin/data/generated-machines")
async def admin_generated_machines(_=Depends(_require_token)):
    return JSONResponse(_query_all(GeneratedMachineTable, order_by=GeneratedMachineTable.created_at.desc()))


@router.get("/api/admin/data/campaign-machines")
async def admin_campaign_machines(_=Depends(_require_token)):
    return JSONResponse(_query_all(CampaignMachineTable, order_by=CampaignMachineTable.created_at.desc()))


@router.get("/api/admin/data/flag-submissions")
async def admin_flag_submissions(_=Depends(_require_token)):
    return JSONResponse(_query_all(SubmissionTable, order_by=SubmissionTable.submitted_at.desc()))


@router.get("/api/admin/data/progress")
async def admin_progress(_=Depends(_require_token)):
    return JSONResponse(_query_all(ProgressTable, order_by=ProgressTable.started_at.desc()))


@router.get("/api/admin/data/hints")
async def admin_hints(_=Depends(_require_token)):
    return JSONResponse(_query_all(HintUsageTable, order_by=HintUsageTable.used_at.desc()))


@router.get("/api/admin/data/sessions")
async def admin_sessions(_=Depends(_require_token)):
    return JSONResponse(_query_all(SessionTable, order_by=SessionTable.started_at.desc()))


@router.get("/api/admin/data/login-activity")
async def admin_login_activity(limit: int = 1000, _=Depends(_require_token)):
    """Sessions enriched with username + email from UserTable, newest first."""
    hard_limit = max(1, min(int(limit or 1000), 5000))
    dbs = SessionLocal()
    try:
        sessions = (
            dbs.query(SessionTable)
            .order_by(SessionTable.started_at.desc())
            .limit(hard_limit)
            .all()
        )
        user_ids = {str(s.user_id) for s in sessions if s.user_id}
        users = dbs.query(UserTable).filter(UserTable.user_id.in_(user_ids)).all() if user_ids else []
        user_map: Dict[str, Dict] = {
            str(u.user_id): {"username": u.username or "", "email": u.email or ""}
            for u in users
        }
    finally:
        dbs.close()

    out = []
    for s in sessions:
        d = _serialize(s)
        uid = str(d.get("user_id") or "")
        ident = user_map.get(uid, {})
        d["username"] = ident.get("username", "")
        d["email"] = ident.get("email", "")
        out.append(d)
    return JSONResponse(out)


@router.get("/api/admin/data/achievements")
async def admin_achievements(_=Depends(_require_token)):
    return JSONResponse(_query_all(AchievementTable))


@router.get("/api/admin/data/user-achievements")
async def admin_user_achievements(_=Depends(_require_token)):
    return JSONResponse(_query_all(UserAchievementTable, order_by=UserAchievementTable.earned_at.desc()))


@router.get("/api/admin/data/pending-registrations")
async def admin_pending(_=Depends(_require_token)):
    rows = _query_all(PendingRegistrationTable, order_by=PendingRegistrationTable.created_at.desc())
    for r in rows:
        r.pop("password", None)
        r.pop("otp", None)
    return JSONResponse(rows)


@router.get("/api/admin/data/password-reset-tokens")
async def admin_reset_tokens(_=Depends(_require_token)):
    rows = _query_all(PasswordResetTokenTable, order_by=PasswordResetTokenTable.created_at.desc())
    for r in rows:
        if r.get("token"):
            r["token"] = r["token"][:8] + "…[redacted]"
    return JSONResponse(rows)


@router.get("/api/admin/data/teacher-students")
async def admin_teacher_students(_=Depends(_require_token)):
    return JSONResponse(_query_all(TeacherStudentTable, order_by=TeacherStudentTable.created_at.desc()))


@router.get("/api/admin/data/teacher-settings")
async def admin_teacher_settings(_=Depends(_require_token)):
    return JSONResponse(_query_all(TeacherSettingsTable))


@router.get("/api/admin/data/campaign-assignments")
async def admin_campaign_assignments(_=Depends(_require_token)):
    return JSONResponse(_query_all(CampaignAssignmentTable, order_by=CampaignAssignmentTable.assigned_at.desc()))


@router.get("/api/admin/data/campaign-grades")
async def admin_campaign_grades(_=Depends(_require_token)):
    return JSONResponse(_query_all(CampaignGradeTable, order_by=CampaignGradeTable.graded_at.desc()))


@router.get("/api/admin/data/labchat-reviews")
async def admin_labchat_reviews(_=Depends(_require_token)):
    return JSONResponse(_query_all(LabChatReviewTable, order_by=LabChatReviewTable.created_at.desc()))


@router.get("/api/admin/data/user-subscriptions")
async def admin_user_subscriptions(_=Depends(_require_token)):
    return JSONResponse(_query_all(UserSubscriptionTable, order_by=UserSubscriptionTable.updated_at.desc()))


@router.get("/api/admin/data/user-legal-acceptances")
async def admin_user_legal_acceptances(_=Depends(_require_token)):
    return JSONResponse(_query_all(UserLegalAcceptanceTable, order_by=UserLegalAcceptanceTable.accepted_at.desc()))


@router.get("/api/admin/data/billing-webhook-events")
async def admin_billing_webhook_events(_=Depends(_require_token)):
    return JSONResponse(_query_all(BillingWebhookEventTable, order_by=BillingWebhookEventTable.received_at.desc()))


@router.get("/api/admin/data/billing-payment-requests")
async def admin_billing_payment_requests(_=Depends(_require_token)):
    return JSONResponse(_query_all(BillingPaymentRequestTable, order_by=BillingPaymentRequestTable.created_at.desc()))


@router.get("/api/admin/data/billing-payment-request-events")
async def admin_billing_payment_request_events(_=Depends(_require_token)):
    return JSONResponse(_query_all(BillingPaymentRequestEventTable, order_by=BillingPaymentRequestEventTable.created_at.desc()))


@router.get("/api/admin/data/token-usage-records")
async def admin_token_usage_records(_=Depends(_require_token)):
    return JSONResponse(_query_all(TokenUsageRecordTable, order_by=TokenUsageRecordTable.created_at.desc()))


@router.get("/api/admin/data/token-usage-hierarchy")
async def admin_token_usage_hierarchy(
    user_id: Optional[str] = None,
    limit: int = 5000,
    _=Depends(_require_token),
):
    """
    Hierarchical token view:
      user -> sessions -> requests
    Combines labapp and engine rows from token_usage_records.
    """
    hard_limit = max(1, min(int(limit or 5000), 20000))
    request_to_session = _load_labapp_request_session_map()

    dbs = SessionLocal()
    try:
        users = dbs.query(UserTable).all()
        user_lookup: Dict[str, Dict[str, str]] = {
            str(u.user_id): {
                "username": str(getattr(u, "username", "") or ""),
                "email": str(getattr(u, "email", "") or ""),
            }
            for u in users
        }

        q = dbs.query(TokenUsageRecordTable)
        if user_id:
            q = q.filter(TokenUsageRecordTable.user_id == user_id)
        token_rows = q.order_by(TokenUsageRecordTable.created_at.desc()).limit(hard_limit).all()
    finally:
        dbs.close()

    by_user: Dict[str, dict] = {}
    for row_obj in token_rows:
        row = _serialize(row_obj) or {}
        uid = str(row.get("user_id") or "unknown")
        rid = str(row.get("request_id") or "")
        model = str(row.get("model") or "")
        created_at = row.get("created_at")
        source = _token_source(rid, model)
        agent = _token_agent_label(source, model)

        sess = request_to_session.get(rid)
        inferred_session = False
        if not sess:
            if source == "engine" and rid.startswith("engine:"):
                # Keep engine request rows grouped by lab_id when labapp session_id is unavailable.
                parts = rid.split(":")
                lab_id = parts[1] if len(parts) > 1 else "unknown"
                sess = f"engine_lab:{lab_id}"
            else:
                sess = f"user:{uid}"
            inferred_session = True

        in_tok = int(row.get("input_tokens") or 0)
        out_tok = int(row.get("output_tokens") or 0)
        total_tok = int(row.get("total_tokens") or 0)

        if uid not in by_user:
            ident = user_lookup.get(uid, {})
            by_user[uid] = {
                "user_id": uid,
                "username": ident.get("username", ""),
                "email": ident.get("email", ""),
                "requests": 0,
                "sessions": 0,
                "backend_requests": 0,
                "engine_requests": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "backend_input_tokens": 0,
                "backend_output_tokens": 0,
                "backend_total_tokens": 0,
                "engine_input_tokens": 0,
                "engine_output_tokens": 0,
                "engine_total_tokens": 0,
                "first_seen": created_at,
                "last_seen": created_at,
                "_sessions": {},
            }
        u = by_user[uid]
        u["requests"] += 1
        u["input_tokens"] += in_tok
        u["output_tokens"] += out_tok
        u["total_tokens"] += total_tok
        if source == "engine":
            u["engine_requests"] += 1
            u["engine_input_tokens"] += in_tok
            u["engine_output_tokens"] += out_tok
            u["engine_total_tokens"] += total_tok
        else:
            u["backend_requests"] += 1
            u["backend_input_tokens"] += in_tok
            u["backend_output_tokens"] += out_tok
            u["backend_total_tokens"] += total_tok
        if created_at and (not u["first_seen"] or created_at < u["first_seen"]):
            u["first_seen"] = created_at
        if created_at and (not u["last_seen"] or created_at > u["last_seen"]):
            u["last_seen"] = created_at

        sessions_map = u["_sessions"]
        if sess not in sessions_map:
            sessions_map[sess] = {
                "session_id": sess,
                "session_inferred": inferred_session,
                "requests": 0,
                "backend_requests": 0,
                "engine_requests": 0,
                "input_tokens": 0,
                "output_tokens": 0,
                "total_tokens": 0,
                "backend_input_tokens": 0,
                "backend_output_tokens": 0,
                "backend_total_tokens": 0,
                "engine_input_tokens": 0,
                "engine_output_tokens": 0,
                "engine_total_tokens": 0,
                "first_seen": created_at,
                "last_seen": created_at,
                "_requests": [],
            }
        s = sessions_map[sess]
        s["session_inferred"] = bool(s.get("session_inferred") and inferred_session)
        s["requests"] += 1
        s["input_tokens"] += in_tok
        s["output_tokens"] += out_tok
        s["total_tokens"] += total_tok
        if source == "engine":
            s["engine_requests"] += 1
            s["engine_input_tokens"] += in_tok
            s["engine_output_tokens"] += out_tok
            s["engine_total_tokens"] += total_tok
        else:
            s["backend_requests"] += 1
            s["backend_input_tokens"] += in_tok
            s["backend_output_tokens"] += out_tok
            s["backend_total_tokens"] += total_tok
        if created_at and (not s["first_seen"] or created_at < s["first_seen"]):
            s["first_seen"] = created_at
        if created_at and (not s["last_seen"] or created_at > s["last_seen"]):
            s["last_seen"] = created_at
        s["_requests"].append({
            "id": row.get("id"),
            "request_id": rid,
            "source": source,
            "agent": agent,
            "model": model,
            "period_key": row.get("period_key"),
            "input_tokens": in_tok,
            "output_tokens": out_tok,
            "total_tokens": total_tok,
            "created_at": created_at,
            "session_inferred": inferred_session,
        })

    users_out = []
    for u in by_user.values():
        sessions_out = []
        for s in u["_sessions"].values():
            reqs = sorted(
                s["_requests"],
                key=lambda x: str(x.get("created_at") or ""),
                reverse=True,
            )
            s_out = {
                "session_id": s["session_id"],
                "session_inferred": bool(s["session_inferred"]),
                "requests": s["requests"],
                "backend_requests": s["backend_requests"],
                "engine_requests": s["engine_requests"],
                "input_tokens": s["input_tokens"],
                "output_tokens": s["output_tokens"],
                "total_tokens": s["total_tokens"],
                "backend_input_tokens": s["backend_input_tokens"],
                "backend_output_tokens": s["backend_output_tokens"],
                "backend_total_tokens": s["backend_total_tokens"],
                "engine_input_tokens": s["engine_input_tokens"],
                "engine_output_tokens": s["engine_output_tokens"],
                "engine_total_tokens": s["engine_total_tokens"],
                "first_seen": s["first_seen"],
                "last_seen": s["last_seen"],
                "items": reqs,
            }
            sessions_out.append(s_out)
        sessions_out.sort(key=lambda x: str(x.get("last_seen") or ""), reverse=True)
        u["sessions"] = len(sessions_out)
        users_out.append({
            "user_id": u["user_id"],
            "username": u["username"],
            "email": u["email"],
            "requests": u["requests"],
            "sessions": u["sessions"],
            "backend_requests": u["backend_requests"],
            "engine_requests": u["engine_requests"],
            "input_tokens": u["input_tokens"],
            "output_tokens": u["output_tokens"],
            "total_tokens": u["total_tokens"],
            "backend_input_tokens": u["backend_input_tokens"],
            "backend_output_tokens": u["backend_output_tokens"],
            "backend_total_tokens": u["backend_total_tokens"],
            "engine_input_tokens": u["engine_input_tokens"],
            "engine_output_tokens": u["engine_output_tokens"],
            "engine_total_tokens": u["engine_total_tokens"],
            "first_seen": u["first_seen"],
            "last_seen": u["last_seen"],
            "items": sessions_out,
        })

    users_out.sort(key=lambda x: str(x.get("last_seen") or ""), reverse=True)
    return JSONResponse({
        "scope": "token_usage_hierarchy",
        "count_users": len(users_out),
        "count_requests": len(token_rows),
        "user_id": user_id or None,
        "limit": hard_limit,
        "items": users_out,
    })


# ── Provisioning endpoints (super-admin only) ───────────────────────────────
# TODO: consolidate with /api/auth/enterprise/create-admin
@router.post("/api/admin/actions/create-enterprise-admin")
async def admin_create_enterprise_admin(
    body: CreateEnterpriseAdminRequest,
    _: bool = Depends(_require_token),
):
    org_name = body.organization_name.strip()
    email = body.email.strip().lower()
    password = body.password

    if not org_name:
        raise HTTPException(status_code=400, detail="Organization name is required.")
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
    if db.get_user_by_email(email):
        raise HTTPException(status_code=400, detail="Email already in use.")

    username = email.split("@")[0]
    if db.get_user_by_username(username):
        username = f"{username}_{uuid.uuid4().hex[:4]}"

    organization_id = f"org_{uuid.uuid4().hex[:12]}"
    db.create_organization({
        "organization_id": organization_id,
        "name": org_name,
    })

    user_id = f"user_{uuid.uuid4().hex[:12]}"
    db.create_enterprise_user({
        "user_id": user_id,
        "username": username,
        "full_name": "",
        "email": email,
        "password": _hash_password(password),
        "role": "enterprise_admin",
        "organization_id": organization_id,
    })

    return JSONResponse({
        "message": "Enterprise admin created successfully.",
        "organization_id": organization_id,
        "organization_name": org_name,
        "user_id": user_id,
        "username": username,
        "email": email,
        "role": "enterprise_admin",
    })


@router.post("/api/admin/actions/create-enterprise-staff")
async def admin_create_enterprise_staff(
    body: CreateEnterpriseStaffRequest,
    _: bool = Depends(_require_token),
):
    organization_id = body.organization_id.strip()
    email = body.email.strip().lower()
    password = body.password

    if not organization_id:
        raise HTTPException(status_code=400, detail="Organization ID is required.")
    if len(password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
    if db.get_user_by_email(email):
        raise HTTPException(status_code=400, detail="Email already in use.")

    # Ensure organization exists
    session = SessionLocal()
    try:
        org = session.query(OrganizationTable).filter_by(organization_id=organization_id).first()
    finally:
        session.close()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found.")

    username = email.split("@")[0]
    if db.get_user_by_username(username):
        username = f"{username}_{uuid.uuid4().hex[:4]}"

    user_id = f"user_{uuid.uuid4().hex[:12]}"
    db.create_enterprise_user({
        "user_id": user_id,
        "username": username,
        "full_name": "",
        "email": email,
        "password": _hash_password(password),
        "role": "enterprise_staff",
        "organization_id": organization_id,
    })

    return JSONResponse({
        "message": "Enterprise staff (teacher) created successfully.",
        "organization_id": organization_id,
        "user_id": user_id,
        "username": username,
        "email": email,
        "role": "enterprise_staff",
    })


@router.delete("/api/admin/actions/delete-user/{user_id}")
async def admin_delete_user(
    user_id: str,
    _: bool = Depends(_require_token),
):
    target_user_id = (user_id or "").strip()
    if not target_user_id:
        raise HTTPException(status_code=400, detail="User ID is required.")

    session = SessionLocal()
    try:
        user_row = session.query(UserTable).filter_by(user_id=target_user_id).first()
        if not user_row:
            raise HTTPException(status_code=404, detail="User not found.")
        target_email = (user_row.email or "").strip().lower()

        deleted_counts: Dict[str, int] = {}

        campaign_ids = [
            cid for (cid,) in session.query(CampaignTable.campaign_id).filter(
                CampaignTable.user_id == target_user_id
            ).all()
        ]
        if campaign_ids:
            deleted_counts["campaign_machines"] = session.query(CampaignMachineTable).filter(
                CampaignMachineTable.campaign_id.in_(campaign_ids)
            ).delete(synchronize_session=False)
            deleted_counts["campaign_assignments_by_campaign"] = session.query(CampaignAssignmentTable).filter(
                CampaignAssignmentTable.campaign_id.in_(campaign_ids)
            ).delete(synchronize_session=False)
            deleted_counts["campaign_grades_by_campaign"] = session.query(CampaignGradeTable).filter(
                CampaignGradeTable.campaign_id.in_(campaign_ids)
            ).delete(synchronize_session=False)
            deleted_counts["campaigns"] = session.query(CampaignTable).filter(
                CampaignTable.campaign_id.in_(campaign_ids)
            ).delete(synchronize_session=False)

        session_ids = [
            sid for (sid,) in session.query(SessionTable.session_id).filter(
                SessionTable.user_id == target_user_id
            ).all()
        ]
        if session_ids:
            deleted_counts["session_machine_visits"] = session.query(SessionMachineVisitTable).filter(
                SessionMachineVisitTable.session_id.in_(session_ids)
            ).delete(synchronize_session=False)
            deleted_counts["sessions"] = session.query(SessionTable).filter(
                SessionTable.session_id.in_(session_ids)
            ).delete(synchronize_session=False)

        deleted_counts["generated_machines"] = session.query(GeneratedMachineTable).filter(
            GeneratedMachineTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["labchat_reviews"] = session.query(LabChatReviewTable).filter(
            LabChatReviewTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["vpn_peers"] = session.query(VPNPeerTable).filter(
            VPNPeerTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["progress"] = session.query(ProgressTable).filter(
            ProgressTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["submissions"] = session.query(SubmissionTable).filter(
            SubmissionTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["hints"] = session.query(HintUsageTable).filter(
            HintUsageTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["user_achievements"] = session.query(UserAchievementTable).filter(
            UserAchievementTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["teacher_settings"] = session.query(TeacherSettingsTable).filter(
            TeacherSettingsTable.teacher_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["teacher_student_links_as_teacher"] = session.query(TeacherStudentTable).filter(
            TeacherStudentTable.teacher_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["teacher_student_links_as_student"] = session.query(TeacherStudentTable).filter(
            TeacherStudentTable.student_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["campaign_assignments_as_user"] = session.query(CampaignAssignmentTable).filter(
            CampaignAssignmentTable.user_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["campaign_assignments_assigned_by"] = session.query(CampaignAssignmentTable).filter(
            CampaignAssignmentTable.assigned_by == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["campaign_grades_as_student"] = session.query(CampaignGradeTable).filter(
            CampaignGradeTable.student_id == target_user_id
        ).delete(synchronize_session=False)
        deleted_counts["campaign_grades_graded_by"] = session.query(CampaignGradeTable).filter(
            CampaignGradeTable.graded_by == target_user_id
        ).delete(synchronize_session=False)

        if target_email:
            deleted_counts["password_reset_tokens"] = session.query(PasswordResetTokenTable).filter(
                PasswordResetTokenTable.email == target_email
            ).delete(synchronize_session=False)
            deleted_counts["pending_registrations"] = session.query(PendingRegistrationTable).filter(
                PendingRegistrationTable.email == target_email
            ).delete(synchronize_session=False)

        deleted_counts["users"] = session.query(UserTable).filter(
            UserTable.user_id == target_user_id
        ).delete(synchronize_session=False)

        session.commit()
        return JSONResponse({
            "ok": True,
            "message": f"User {target_user_id} deleted successfully.",
            "user_id": target_user_id,
            "deleted": deleted_counts,
        })
    except HTTPException:
        session.rollback()
        raise
    except Exception as e:
        session.rollback()
        raise HTTPException(status_code=500, detail=f"Failed to delete user: {e}")
    finally:
        session.close()


@router.get("/api/admin/actions/billing-payment-requests/{request_id}/proof-file")
async def admin_download_billing_proof_file(
    request_id: str,
    _: bool = Depends(_require_token),
):
    req_id = (request_id or "").strip()
    if not req_id:
        raise HTTPException(status_code=400, detail="Request ID is required.")

    session = SessionLocal()
    try:
        row = session.query(BillingPaymentRequestTable).filter_by(request_id=req_id).first()
        if not row:
            raise HTTPException(status_code=404, detail="Payment request not found.")
        proof_path = Path(str(row.proof_attachment_url or "").strip())
        if not proof_path.exists() or not proof_path.is_file():
            raise HTTPException(status_code=404, detail="Proof file not found.")
        return FileResponse(path=str(proof_path), filename=proof_path.name, media_type="application/octet-stream")
    finally:
        session.close()


# ── HTML Admin Panel ───────────────────────────────────────────────────────────

@router.get("/api/admin", response_class=HTMLResponse)
async def admin_panel():
    """Serve the full admin dashboard."""
    return HTMLResponse(content=_ADMIN_HTML)


# ─────────────────────────────────────────────────────────────────────────────
# HTML payload (kept at bottom to keep Python logic readable)
# ─────────────────────────────────────────────────────────────────────────────

_ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>CTFWithAI — Admin</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
  *{box-sizing:border-box;margin:0;padding:0}
  :root{
    --bg:#0b0f1a;--surface:#111827;--surface2:#1e2533;--border:#1f2d3d;
    --accent:#3b82f6;--accent2:#8b5cf6;--green:#10b981;--red:#ef4444;
    --yellow:#f59e0b;--text:#f1f5f9;--muted:#64748b;--muted2:#94a3b8;
  }
  body{font-family:'Inter',sans-serif;background:var(--bg);color:var(--text);height:100vh;overflow:hidden;display:flex}
  
  /* ── Scrollbar ── */
  ::-webkit-scrollbar{width:6px;height:6px}
  ::-webkit-scrollbar-track{background:transparent}
  ::-webkit-scrollbar-thumb{background:#1e2533;border-radius:3px}

  /* ── Auth Wall ── */
  #auth{position:fixed;inset:0;z-index:100;background:radial-gradient(ellipse at 60% 40%,#1a1f3a 0%,#0b0f1a 70%);display:flex;align-items:center;justify-content:center}
  .auth-card{background:rgba(17,24,39,.95);border:1px solid var(--border);border-radius:16px;padding:40px;width:380px;text-align:center;box-shadow:0 25px 60px rgba(0,0,0,.5)}
  .auth-logo{width:56px;height:56px;background:linear-gradient(135deg,var(--accent),var(--accent2));border-radius:14px;display:flex;align-items:center;justify-content:center;margin:0 auto 24px;font-size:24px}
  .auth-card h2{font-size:22px;font-weight:700;margin-bottom:6px}
  .auth-card p{color:var(--muted2);font-size:13px;margin-bottom:28px}
  .field{position:relative;margin-bottom:14px}
  .field input{width:100%;background:#0b0f1a;border:1px solid var(--border);border-radius:8px;padding:12px 14px;color:var(--text);font-size:14px;font-family:inherit;outline:none;transition:border-color .2s}
  .field input:focus{border-color:var(--accent)}
  .auth-btn{width:100%;background:linear-gradient(135deg,var(--accent),var(--accent2));border:none;border-radius:8px;padding:13px;color:#fff;font-size:14px;font-weight:600;font-family:inherit;cursor:pointer;margin-top:4px;transition:opacity .2s}
  .auth-btn:hover{opacity:.9}
  #auth-err{color:var(--red);font-size:12px;margin-top:12px;display:none}

  /* ── Layout ── */
  #app{display:none;width:100%;height:100vh;flex-direction:row}

  /* ── Sidebar ── */
  aside{width:230px;background:var(--surface);border-right:1px solid var(--border);display:flex;flex-direction:column;flex-shrink:0;overflow-y:auto}
  .logo{padding:20px 18px;display:flex;align-items:center;gap:10px;border-bottom:1px solid var(--border)}
  .logo-icon{width:32px;height:32px;background:linear-gradient(135deg,var(--accent),var(--accent2));border-radius:8px;display:flex;align-items:center;justify-content:center;font-size:14px}
  .logo span{font-size:16px;font-weight:700}
  .nav{flex:1;padding:12px 8px}
  .nav-section{font-size:10px;font-weight:600;color:var(--muted);text-transform:uppercase;letter-spacing:.08em;padding:8px 10px 4px}
  .nav-item{display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:8px;cursor:pointer;font-size:13.5px;color:var(--muted2);transition:all .15s;margin-bottom:1px;white-space:nowrap}
  .nav-item:hover{background:var(--surface2);color:var(--text)}
  .nav-item.active{background:rgba(59,130,246,.12);color:var(--accent);font-weight:500}
  .nav-item .badge{margin-left:auto;background:var(--accent);color:#fff;border-radius:10px;padding:1px 7px;font-size:11px;font-weight:600}
  .nav-bottom{padding:12px 8px;border-top:1px solid var(--border)}
  .logout-btn{width:100%;background:none;border:1px solid var(--border);border-radius:8px;padding:8px 12px;color:var(--muted2);font-size:13px;font-family:inherit;cursor:pointer;display:flex;align-items:center;justify-content:center;gap:8px;transition:all .2s}
  .logout-btn:hover{border-color:var(--red);color:var(--red)}

  /* ── Main Content ── */
  main{flex:1;display:flex;flex-direction:column;overflow:hidden}
  header{height:56px;background:var(--surface);border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;padding:0 24px;flex-shrink:0}
  header h1{font-size:16px;font-weight:600}
  .header-right{display:flex;align-items:center;gap:12px}
  .status-pill{display:flex;align-items:center;gap:6px;background:rgba(16,185,129,.08);border:1px solid rgba(16,185,129,.2);color:var(--green);padding:5px 12px;border-radius:20px;font-size:12px;font-weight:500}
  .status-dot{width:6px;height:6px;border-radius:50%;background:var(--green);animation:pulse 2s infinite}
  @keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
  .refresh-btn{background:none;border:1px solid var(--border);border-radius:8px;padding:6px;color:var(--muted2);cursor:pointer;display:flex;transition:all .2s}
  .refresh-btn:hover{border-color:var(--accent);color:var(--accent)}

  /* ── Content Area ── */
  .content{flex:1;overflow-y:auto;padding:24px}

  /* ── Dashboard Cards ── */
  .stats-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px;margin-bottom:24px}
  .stat-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:16px;cursor:pointer;transition:all .2s}
  .stat-card:hover{border-color:var(--accent);transform:translateY(-1px)}
  .stat-card .label{font-size:11px;font-weight:500;color:var(--muted);text-transform:uppercase;letter-spacing:.06em;margin-bottom:8px}
  .stat-card .value{font-size:28px;font-weight:700;font-family:'JetBrains Mono',monospace}
  .stat-card .sub{font-size:11px;color:var(--muted);margin-top:4px}

  /* ── Table Panel ── */
  .panel{background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow:hidden}
  .panel-header{padding:14px 18px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
  .panel-header h2{font-size:14px;font-weight:600}
  .search-box{background:var(--bg);border:1px solid var(--border);border-radius:8px;padding:6px 12px;color:var(--text);font-size:13px;font-family:inherit;outline:none;width:220px;transition:border-color .2s}
  .search-box:focus{border-color:var(--accent)}
  .table-wrap{overflow-x:auto;max-height:calc(100vh - 220px)}
  table{width:100%;border-collapse:collapse;font-size:13px}
  thead th{background:#0d1420;color:var(--muted);font-size:11px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;padding:10px 14px;text-align:left;white-space:nowrap;position:sticky;top:0;z-index:1}
  tbody tr{border-bottom:1px solid rgba(31,45,61,.6);transition:background .12s}
  tbody tr:hover{background:rgba(30,37,51,.6)}
  tbody td{padding:10px 14px;color:var(--muted2);white-space:nowrap;max-width:260px;overflow:hidden;text-overflow:ellipsis}
  tbody td.primary{color:var(--text);font-weight:500}
  tbody td.mono{font-family:'JetBrains Mono',monospace;font-size:12px}
  tbody td.link a{color:var(--accent);text-decoration:none}
  tbody td.link a:hover{text-decoration:underline}
  .empty{text-align:center;padding:48px;color:var(--muted)}

  /* ── Badges ── */
  .badge{display:inline-flex;align-items:center;gap:4px;padding:2px 8px;border-radius:6px;font-size:11px;font-weight:600;white-space:nowrap}
  .badge-green{background:rgba(16,185,129,.12);color:var(--green);border:1px solid rgba(16,185,129,.2)}
  .badge-red{background:rgba(239,68,68,.12);color:var(--red);border:1px solid rgba(239,68,68,.2)}
  .badge-yellow{background:rgba(245,158,11,.12);color:var(--yellow);border:1px solid rgba(245,158,11,.2)}
  .badge-blue{background:rgba(59,130,246,.12);color:#60a5fa;border:1px solid rgba(59,130,246,.2)}
  .badge-purple{background:rgba(139,92,246,.12);color:#a78bfa;border:1px solid rgba(139,92,246,.2)}
  .badge-gray{background:rgba(100,116,139,.12);color:var(--muted2);border:1px solid rgba(100,116,139,.2)}
  .danger-btn{background:rgba(239,68,68,.12);border:1px solid rgba(239,68,68,.35);color:#fca5a5;border-radius:7px;padding:4px 8px;font-size:11px;font-weight:600;cursor:pointer;transition:all .15s}
  .danger-btn:hover{background:rgba(239,68,68,.2);color:#fecaca}

  /* ── Loader ── */
  .loader-wrap{display:flex;align-items:center;justify-content:center;padding:60px}
  .spinner{width:32px;height:32px;border:3px solid var(--border);border-top-color:var(--accent);border-radius:50%;animation:spin .7s linear infinite}
  @keyframes spin{to{transform:rotate(360deg)}}

  /* ── Toast ── */
  #toast{position:fixed;bottom:24px;right:24px;background:var(--surface2);border:1px solid var(--border);border-radius:10px;padding:12px 18px;font-size:13px;color:var(--text);box-shadow:0 8px 24px rgba(0,0,0,.4);transform:translateY(80px);opacity:0;transition:all .3s;z-index:999}
  #toast.show{transform:translateY(0);opacity:1}

  /* ── Hidden ── */
  .hidden{display:none!important}
  .tab{display:none}
  .tab.active{display:block}
</style>
</head>
<body>

<!-- ═══ Auth Wall ═══════════════════════════════════════════════════ -->
<div id="auth">
  <div class="auth-card">
    <div class="auth-logo">🛡️</div>
    <h2>Admin Panel</h2>
    <p>CTFWithAI — Database Control Center</p>
    <div class="field"><input type="text"     id="u" placeholder="Username" autocomplete="off"></div>
    <div class="field"><input type="password" id="p" placeholder="Password"></div>
    <button class="auth-btn" onclick="doLogin()">Sign In</button>
    <div id="auth-err">Invalid username or password</div>
  </div>
</div>

<!-- ═══ Main App ═══════════════════════════════════════════════════ -->
<div id="app">

  <!-- Sidebar -->
  <aside>
    <div class="logo">
      <div class="logo-icon">⚡</div>
      <span>CTF Admin</span>
    </div>
    <nav class="nav">
      <div class="nav-section">Overview</div>
      <div class="nav-item active" onclick="switchTab('dashboard',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><rect x="3" y="3" width="7" height="7" rx="1" stroke-width="2"/><rect x="14" y="3" width="7" height="7" rx="1" stroke-width="2"/><rect x="3" y="14" width="7" height="7" rx="1" stroke-width="2"/><rect x="14" y="14" width="7" height="7" rx="1" stroke-width="2"/></svg>
        Dashboard
      </div>

      <div class="nav-section" style="margin-top:8px">Users &amp; Auth</div>
      <div class="nav-item" onclick="switchTab('users',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2" stroke-width="2" stroke-linecap="round"/><circle cx="9" cy="7" r="4" stroke-width="2"/><path d="M23 21v-2a4 4 0 00-3-3.87M16 3.13a4 4 0 010 7.75" stroke-width="2" stroke-linecap="round"/></svg>
        Users
        <span class="badge" id="cnt-users">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('email-verification',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M22 16.92v3a2 2 0 01-2.18 2 19.79 19.79 0 01-8.63-3.07A19.5 19.5 0 013.21 10.78a19.79 19.79 0 01-3.07-8.68A2 2 0 012.12 0h3a2 2 0 012 1.72c.127.96.361 1.903.7 2.81a2 2 0 01-.45 2.11L6.91 7.09a16 16 0 006 6l.86-.86a2 2 0 012.11-.45c.907.339 1.85.573 2.81.7A2 2 0 0122 14.92z" stroke-width="2"/><path d="M14.05 2a9 9 0 018 7.94M14.05 6A5 5 0 0119 11" stroke-width="2"/></svg>
        Email Verification
      </div>
      <div class="nav-item" onclick="switchTab('login-activity',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" stroke-width="2"/><polyline points="12 6 12 12 16 14" stroke-width="2"/></svg>
        Login Activity
      </div>
      <div class="nav-item" onclick="switchTab('orgs',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M3 9l9-7 9 7v11a2 2 0 01-2 2H5a2 2 0 01-2-2z" stroke-width="2"/><polyline points="9 22 9 12 15 12 15 22" stroke-width="2"/></svg>
        Organizations
        <span class="badge" id="cnt-orgs">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('pending',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" stroke-width="2"/><polyline points="12 6 12 12 16 14" stroke-width="2"/></svg>
        Pending Registrations
        <span class="badge" id="cnt-pending">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('pwresets',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><rect x="3" y="11" width="18" height="11" rx="2" stroke-width="2"/><path d="M7 11V7a5 5 0 0110 0v4" stroke-width="2"/></svg>
        Password Resets
        <span class="badge" id="cnt-pwresets">…</span>
      </div>

      <div class="nav-section" style="margin-top:8px">Labs &amp; Machines</div>
      <div class="nav-item" onclick="switchTab('genmachines',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><rect x="2" y="3" width="20" height="14" rx="2" stroke-width="2"/><line x1="8" y1="21" x2="16" y2="21" stroke-width="2"/><line x1="12" y1="17" x2="12" y2="21" stroke-width="2"/></svg>
        Generated Machines
        <span class="badge" id="cnt-genmachines">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('campaigns',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M14 2H6a2 2 0 00-2 2v16a2 2 0 002 2h12a2 2 0 002-2V8z" stroke-width="2"/><polyline points="14 2 14 8 20 8" stroke-width="2"/></svg>
        Campaigns
        <span class="badge" id="cnt-campaigns">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('campaignmachines',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><polyline points="22 12 18 12 15 21 9 3 6 12 2 12" stroke-width="2"/></svg>
        Campaign Machines
        <span class="badge" id="cnt-campaign-machines">…</span>
      </div>

      <div class="nav-section" style="margin-top:8px">Activity</div>
      <div class="nav-item" onclick="switchTab('submissions',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M22 11.08V12a10 10 0 11-5.93-9.14" stroke-width="2"/><polyline points="22 4 12 14.01 9 11.01" stroke-width="2"/></svg>
        Flag Submissions
        <span class="badge" id="cnt-submissions">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('progress',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><line x1="18" y1="20" x2="18" y2="10" stroke-width="2"/><line x1="12" y1="20" x2="12" y2="4" stroke-width="2"/><line x1="6" y1="20" x2="6" y2="14" stroke-width="2"/></svg>
        Progress Records
        <span class="badge" id="cnt-progress">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('hints',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="12" r="10" stroke-width="2"/><path d="M9.09 9a3 3 0 015.83 1c0 2-3 3-3 3" stroke-width="2"/><line x1="12" y1="17" x2="12.01" y2="17" stroke-width="2" stroke-linecap="round"/></svg>
        Hint Usage
        <span class="badge" id="cnt-hints">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('sessions',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" stroke-width="2"/></svg>
        Sessions
        <span class="badge" id="cnt-sessions">…</span>
      </div>

      <div class="nav-section" style="margin-top:8px">Achievements</div>
      <div class="nav-item" onclick="switchTab('achievements',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="8" r="6" stroke-width="2"/><path d="M15.477 12.89L17 22l-5-3-5 3 1.523-9.11" stroke-width="2"/></svg>
        Achievements
        <span class="badge" id="cnt-achievements">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('userachievements',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 2l3.09 6.26L22 9.27l-5 4.87 1.18 6.88L12 17.77l-6.18 3.25L7 14.14 2 9.27l6.91-1.01L12 2z" stroke-width="2"/></svg>
        User Achievements
        <span class="badge" id="cnt-user-achievements">…</span>
      </div>

      <div class="nav-section" style="margin-top:8px">Enterprise</div>
      <div class="nav-item" onclick="switchTab('provisioning',this)" style="color:var(--green);font-weight:600">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 6v12M6 12h12" stroke-width="2"/><circle cx="12" cy="12" r="9" stroke-width="2"/></svg>
        Create Business Admin
      </div>
      <div class="nav-item" onclick="switchTab('teacher-students',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M17 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2" stroke-width="2"/><circle cx="9" cy="7" r="4" stroke-width="2"/><path d="M23 21v-2a4 4 0 00-3-3.87" stroke-width="2"/><path d="M16 3.13a4 4 0 010 7.75" stroke-width="2"/></svg>
        Teacher-Student Links
        <span class="badge" id="cnt-teacher-students">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('teacher-settings',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><circle cx="12" cy="12" r="3" stroke-width="2"/><path d="M19.4 15a1.65 1.65 0 00.33 1.82l.06.06a2 2 0 010 2.83 2 2 0 01-2.83 0l-.06-.06a1.65 1.65 0 00-1.82-.33 1.65 1.65 0 00-1 1.51V21a2 2 0 01-2 2 2 2 0 01-2-2v-.09A1.65 1.65 0 009 19.4a1.65 1.65 0 00-1.82.33l-.06.06a2 2 0 01-2.83 0 2 2 0 010-2.83l.06-.06A1.65 1.65 0 004.68 15a1.65 1.65 0 00-1.51-1H3a2 2 0 01-2-2 2 2 0 012-2h.09A1.65 1.65 0 004.6 9a1.65 1.65 0 00-.33-1.82l-.06-.06a2 2 0 010-2.83 2 2 0 012.83 0l.06.06A1.65 1.65 0 009 4.68a1.65 1.65 0 001-1.51V3a2 2 0 012-2 2 2 0 012 2v.09a1.65 1.65 0 001 1.51 1.65 1.65 0 001.82-.33l.06-.06a2 2 0 012.83 0 2 2 0 010 2.83l-.06.06A1.65 1.65 0 0019.4 9a1.65 1.65 0 001.51 1H21a2 2 0 012 2 2 2 0 01-2 2h-.09a1.65 1.65 0 00-1.51 1z" stroke-width="2"/></svg>
        Teacher Settings
      </div>
      <div class="nav-item" onclick="switchTab('campaign-assignments',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M16 4h2a2 2 0 012 2v14a2 2 0 01-2 2H6a2 2 0 01-2-2V6a2 2 0 012-2h2" stroke-width="2"/><rect x="8" y="2" width="8" height="4" rx="1" ry="1" stroke-width="2"/></svg>
        Campaign Assignments
        <span class="badge" id="cnt-campaign-assignments">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('campaign-grades',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M22 10v6M2 10l10-5 10 5-10 5z" stroke-width="2"/><path d="M6 12v5c3 3 9 3 12 0v-5" stroke-width="2"/></svg>
        Campaign Grades
        <span class="badge" id="cnt-campaign-grades">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('labchat-reviews',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M21 15a2 2 0 01-2 2H7l-4 4V5a2 2 0 012-2h14a2 2 0 012 2z" stroke-width="2"/></svg>
        LabChat Reviews
        <span class="badge" id="cnt-labchat-reviews">…</span>
      </div>

      <div class="nav-section" style="margin-top:8px">Billing &amp; Pricing</div>
      <div class="nav-item" onclick="switchTab('user-subscriptions',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M20 6H4a2 2 0 00-2 2v8a2 2 0 002 2h16a2 2 0 002-2V8a2 2 0 00-2-2z" stroke-width="2"/><path d="M2 10h20" stroke-width="2"/></svg>
        User Subscriptions
        <span class="badge" id="cnt-user-subscriptions">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('user-legal-acceptances',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M9 12l2 2 4-4" stroke-width="2"/><path d="M21 12a9 9 0 11-9-9 9 9 0 019 9z" stroke-width="2"/></svg>
        Legal Acceptances
        <span class="badge" id="cnt-user-legal-acceptances">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('billing-payment-requests',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01" stroke-width="2" stroke-linecap="round"/></svg>
        Payment Requests
        <span class="badge" id="cnt-billing-payment-requests">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('billing-payment-request-events',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M12 8v4l3 3" stroke-width="2"/><circle cx="12" cy="12" r="9" stroke-width="2"/></svg>
        Payment Events
        <span class="badge" id="cnt-billing-payment-request-events">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('billing-webhook-events',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M4 4h16v16H4z" stroke-width="2"/><path d="M4 9h16M9 4v16" stroke-width="2"/></svg>
        Billing Webhooks
        <span class="badge" id="cnt-billing-webhook-events">…</span>
      </div>
      <div class="nav-item" onclick="switchTab('token-usage-records',this)">
        <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M4 12h16M12 4v16" stroke-width="2"/><circle cx="12" cy="12" r="9" stroke-width="2"/></svg>
        Token Usage
        <span class="badge" id="cnt-token-usage-records">…</span>
      </div>
    </nav>
    <div class="nav-bottom">
      <button class="logout-btn" onclick="logout()">
        <svg width="14" height="14" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9" stroke-width="2"/></svg>
        Sign Out
      </button>
    </div>
  </aside>

  <!-- Main -->
  <main>
    <header>
      <h1 id="page-title">Dashboard</h1>
      <div class="header-right">
        <div class="status-pill"><span class="status-dot"></span>Live DB</div>
        <button class="refresh-btn" onclick="loadCurrentTab()" title="Refresh">
          <svg width="16" height="16" fill="none" stroke="currentColor" viewBox="0 0 24 24"><polyline points="23 4 23 10 17 10" stroke-width="2"/><polyline points="1 20 1 14 7 14" stroke-width="2"/><path d="M3.51 9a9 9 0 0114.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0020.49 15" stroke-width="2"/></svg>
        </button>
      </div>
    </header>
    <div class="content">

      <!-- Dashboard Tab -->
      <div id="tab-dashboard" class="tab active">
        <div class="stats-grid" id="stats-grid">
          <div class="loader-wrap"><div class="spinner"></div></div>
        </div>
      </div>

      <!-- Generic table tabs are created dynamically via JS -->
      <div id="tab-users"              class="tab"></div>
      <div id="tab-email-verification" class="tab"></div>
      <div id="tab-login-activity"     class="tab"></div>
      <div id="tab-orgs"               class="tab"></div>
      <div id="tab-pending"            class="tab"></div>
      <div id="tab-pwresets"           class="tab"></div>
      <div id="tab-genmachines"        class="tab"></div>
      <div id="tab-campaigns"          class="tab"></div>
      <div id="tab-campaignmachines"   class="tab"></div>
      <div id="tab-submissions"        class="tab"></div>
      <div id="tab-progress"           class="tab"></div>
      <div id="tab-hints"              class="tab"></div>
      <div id="tab-sessions"           class="tab"></div>
      <div id="tab-achievements"       class="tab"></div>
      <div id="tab-userachievements"   class="tab"></div>
      <div id="tab-teacher-students"   class="tab"></div>
      <div id="tab-teacher-settings"   class="tab"></div>
      <div id="tab-campaign-assignments" class="tab"></div>
      <div id="tab-campaign-grades"    class="tab"></div>
      <div id="tab-labchat-reviews"    class="tab"></div>
      <div id="tab-user-subscriptions" class="tab"></div>
      <div id="tab-user-legal-acceptances" class="tab"></div>
      <div id="tab-billing-payment-requests" class="tab"></div>
      <div id="tab-billing-payment-request-events" class="tab"></div>
      <div id="tab-billing-webhook-events" class="tab"></div>
      <div id="tab-token-usage-records" class="tab"></div>
      <div id="tab-provisioning"       class="tab"></div>

    </div>
  </main>
</div>

<div id="toast"></div>

<script>
// ── State ──────────────────────────────────────────────────────────────────
let TOKEN = sessionStorage.getItem('ctf_admin_token') || '';
let currentTab = 'dashboard';
let summaryData = {};
let tokenUsageUserFilter = '';

// ── Auth ───────────────────────────────────────────────────────────────────
async function doLogin(){
  const u = document.getElementById('u').value.trim();
  const p = document.getElementById('p').value;
  document.getElementById('auth-err').style.display = 'none';
  try {
    const res = await fetch('/api/admin/login', {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({username:u, password:p})
    });
    if (!res.ok) throw new Error('bad');
    const d = await res.json();
    TOKEN = d.token;
    sessionStorage.setItem('ctf_admin_token', TOKEN);
    document.getElementById('auth').style.display = 'none';
    document.getElementById('app').style.display  = 'flex';
    init();
  } catch {
    document.getElementById('auth-err').style.display = 'block';
  }
}
document.addEventListener('keydown', e => { if(e.key==='Enter') doLogin(); });

function logout(){
  TOKEN = ''; sessionStorage.removeItem('ctf_admin_token');
  document.getElementById('auth').style.display = 'flex';
  document.getElementById('app').style.display  = 'none';
  document.getElementById('u').value = '';
  document.getElementById('p').value = '';
}

// ── Init ───────────────────────────────────────────────────────────────────
async function init(){
  // Try auto-login from stored token
  if(TOKEN){
    document.getElementById('auth').style.display = 'none';
    document.getElementById('app').style.display  = 'flex';
  }
  await loadSummary();
  await loadDashboard();
}

// ── API helper ─────────────────────────────────────────────────────────────
async function api(path){
  const res = await fetch(path, { headers:{'X-Admin-Token': TOKEN} });
  if(res.status === 403){ logout(); throw new Error('Auth expired'); }
  if(!res.ok) throw new Error('API error '+res.status);
  return res.json();
}

async function apiPost(path, body){
  const res = await fetch(path, {
    method:'POST',
    headers:{
      'Content-Type':'application/json',
      'X-Admin-Token': TOKEN,
    },
    body: JSON.stringify(body),
  });
  if(res.status === 403){ logout(); throw new Error('Auth expired'); }
  const data = await res.json().catch(() => ({}));
  if(!res.ok) throw new Error(data.detail || ('API error '+res.status));
  return data;
}

async function apiDelete(path){
  const res = await fetch(path, {
    method:'DELETE',
    headers:{'X-Admin-Token': TOKEN},
  });
  if(res.status === 403){ logout(); throw new Error('Auth expired'); }
  const data = await res.json().catch(() => ({}));
  if(!res.ok) throw new Error(data.detail || ('API error '+res.status));
  return data;
}

// ── Toast ──────────────────────────────────────────────────────────────────
function toast(msg){
  const el = document.getElementById('toast');
  el.textContent = msg; el.classList.add('show');
  setTimeout(()=>el.classList.remove('show'), 2800);
}

async function deleteUser(userId, label){
  if(!userId) return;
  const targetLabel = label || userId;
  const ok = confirm(`Delete user "${targetLabel}" (${userId})? This will permanently remove related records.`);
  if(!ok) return;
  try {
    await apiDelete(`/api/admin/actions/delete-user/${encodeURIComponent(userId)}`);
    toast(`Deleted user ${userId}`);
    await loadSummary();
    await loadCurrentTab();
  } catch(err){
    toast('Delete failed: ' + err.message);
  }
}

async function downloadBillingProofFromAdmin(requestId){
  if(!requestId) return;
  try {
    const res = await fetch(`/api/admin/actions/billing-payment-requests/${encodeURIComponent(requestId)}/proof-file`, {
      headers:{'X-Admin-Token': TOKEN},
    });
    if(res.status === 403){ logout(); throw new Error('Auth expired'); }
    if(!res.ok){
      const data = await res.json().catch(() => ({}));
      throw new Error(data.detail || ('API error ' + res.status));
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${requestId}-proof`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  } catch(err){
    toast('Proof download failed: ' + err.message);
  }
}

// ── Summary ────────────────────────────────────────────────────────────────
async function loadSummary(){
  try {
    summaryData = await api('/api/admin/data/summary');
    const m = {
      'cnt-users':               summaryData.users,
      'cnt-orgs':                summaryData.organizations,
      'cnt-pending':             summaryData.pending_registrations,
      'cnt-pwresets':            summaryData.password_reset_tokens,
      'cnt-genmachines':         summaryData.generated_machines,
      'cnt-campaigns':           summaryData.campaigns,
      'cnt-campaign-machines':   summaryData.campaign_machines,
      'cnt-submissions':         summaryData.flag_submissions,
      'cnt-progress':            summaryData.progress_records,
      'cnt-hints':               summaryData.hint_usages,
      'cnt-sessions':            summaryData.sessions,
      'cnt-achievements':        summaryData.achievements,
      'cnt-user-achievements':   summaryData.user_achievements,
      'cnt-teacher-students':    summaryData.teacher_student_links,
      'cnt-campaign-assignments':summaryData.campaign_assignments,
      'cnt-campaign-grades':     summaryData.campaign_grades,
      'cnt-labchat-reviews':     summaryData.labchat_reviews,
      'cnt-user-subscriptions':  summaryData.user_subscriptions,
      'cnt-user-legal-acceptances': summaryData.user_legal_acceptances,
      'cnt-billing-payment-requests': summaryData.billing_payment_requests,
      'cnt-billing-payment-request-events': summaryData.billing_payment_request_events,
      'cnt-billing-webhook-events': summaryData.billing_webhook_events,
      'cnt-token-usage-records': summaryData.token_usage_records,
    };
    for(const [id, val] of Object.entries(m)){
      const el = document.getElementById(id);
      if(el) el.textContent = val ?? '0';
    }
  } catch(e){ toast('⚠️ Could not load summary: '+e.message); }
}

// ── Dashboard ──────────────────────────────────────────────────────────────
function loadDashboard(){
  const cards = [
    {label:'Total Users',           key:'users',                  color:'#3b82f6', sub:'Registered accounts',   tab:'users'},
    {label:'Organizations',         key:'organizations',          color:'#8b5cf6', sub:'Enterprise orgs',        tab:'orgs'},
    {label:'Generated Machines',    key:'generated_machines',     color:'#10b981', sub:'AI-built labs',          tab:'genmachines'},
    {label:'Campaigns',             key:'campaigns',              color:'#f59e0b', sub:'Learning paths',         tab:'campaigns'},
    {label:'Campaign Machines',     key:'campaign_machines',      color:'#06b6d4', sub:'Machines in campaigns',  tab:'campaignmachines'},
    {label:'Flag Submissions',      key:'flag_submissions',       color:'#ec4899', sub:'Total flag attempts',    tab:'submissions'},
    {label:'Progress Records',      key:'progress_records',       color:'#84cc16', sub:'Machine starts',         tab:'progress'},
    {label:'Hint Usages',           key:'hint_usages',            color:'#f97316', sub:'Hints requested',        tab:'hints'},
    {label:'Sessions',              key:'sessions',               color:'#14b8a6', sub:'Login sessions',         tab:'sessions'},
    {label:'Achievements',          key:'achievements',           color:'#a855f7', sub:'Badge definitions',      tab:'achievements'},
    {label:'User Achievements',     key:'user_achievements',      color:'#eab308', sub:'Earned badges',          tab:'userachievements'},
    {label:'Pending Registrations', key:'pending_registrations',  color:'#f43f5e', sub:'OTP not confirmed',      tab:'pending'},
    {label:'Password Resets',       key:'password_reset_tokens',  color:'#64748b', sub:'Active tokens',          tab:'pwresets'},
    {label:'Teacher-Student Links', key:'teacher_student_links',  color:'#0ea5e9', sub:'Relationships',          tab:'teacher-students'},
    {label:'Campaign Assignments',  key:'campaign_assignments',   color:'#d946ef', sub:'Assigned campaigns',     tab:'campaign-assignments'},
    {label:'Campaign Grades',       key:'campaign_grades',        color:'#22c55e', sub:'Student grades',         tab:'campaign-grades'},
    {label:'LabChat Reviews',       key:'labchat_reviews',        color:'#06b6d4', sub:'First machine feedback', tab:'labchat-reviews'},
    {label:'User Subscriptions',    key:'user_subscriptions',     color:'#14b8a6', sub:'Plan states',            tab:'user-subscriptions'},
    {label:'Legal Acceptances',     key:'user_legal_acceptances', color:'#6366f1', sub:'Terms acceptance log',   tab:'user-legal-acceptances'},
    {label:'Payment Requests',      key:'billing_payment_requests', color:'#f97316', sub:'Manual billing flows', tab:'billing-payment-requests'},
    {label:'Payment Events',        key:'billing_payment_request_events', color:'#eab308', sub:'Request timeline', tab:'billing-payment-request-events'},
    {label:'Billing Webhooks',      key:'billing_webhook_events', color:'#8b5cf6', sub:'Gateway event audit',    tab:'billing-webhook-events'},
    {label:'Token Usage Records',   key:'token_usage_records',    color:'#22c55e', sub:'Quota accounting',       tab:'token-usage-records'},
  ];
  const grid = document.getElementById('stats-grid');
  grid.innerHTML = cards.map(c =>`
    <div class="stat-card" onclick="switchTabById('${c.tab}')">
      <div class="label">${c.label}</div>
      <div class="value" style="color:${c.color}">${summaryData[c.key] ?? '…'}</div>
      <div class="sub">${c.sub}</div>
    </div>
  `).join('');
}

// ── Tab switching ──────────────────────────────────────────────────────────
const TAB_CONFIG = {
  'dashboard':            {title:'Dashboard',              endpoint:null},
  'users':                {title:'Users',                  endpoint:'/api/admin/data/users',                cols:['user_id','username','email','phone','full_name','role','organization_id','total_points','machines_solved','campaigns_completed','current_streak','longest_streak','created_at','last_activity_at']},
  'email-verification':   {title:'Email Verification',     endpoint:'/api/admin/data/users-with-pending',   cols:[]},
  'login-activity':       {title:'Login Activity',         endpoint:'/api/admin/data/login-activity',       cols:[]},
  'orgs':                 {title:'Organizations',          endpoint:'/api/admin/data/organizations',         cols:['organization_id','name','created_at']},
  'pending':              {title:'Pending Registrations',  endpoint:'/api/admin/data/pending-registrations', cols:['id','username','email','full_name','phone','role','expires_at','created_at']},
  'pwresets':             {title:'Password Reset Tokens',  endpoint:'/api/admin/data/password-reset-tokens', cols:['token','email','expires_at','created_at']},
  'genmachines':          {title:'Generated Machines',     endpoint:'/api/admin/data/generated-machines',    cols:['machine_id','job_id','user_id','cve_id','difficulty','port','access_url','service_name','flag_location','status','created_at','ready_at']},
  'campaigns':            {title:'Campaigns',              endpoint:'/api/admin/data/campaigns',             cols:['campaign_id','campaign_name','user_id','difficulty','machine_count','status','machines_solved','total_points','time_limit_minutes','created_by_role','organization_id','created_at','started_at','completed_at']},
  'campaignmachines':     {title:'Campaign Machines',      endpoint:'/api/admin/data/campaign-machines',     cols:['id','campaign_id','machine_id','blueprint_id','variant','difficulty','port','position','created_at']},
  'submissions':          {title:'Flag Submissions',       endpoint:'/api/admin/data/flag-submissions',      cols:['submission_id','user_id','machine_id','campaign_id','correct','points_awarded','ip_address','submitted_at']},
  'progress':             {title:'Progress Records',       endpoint:'/api/admin/data/progress',              cols:['id','user_id','machine_id','campaign_id','solved','attempts','hints_used','time_spent','solve_time','points_earned','started_at','completed_at']},
  'hints':                {title:'Hint Usage',             endpoint:'/api/admin/data/hints',                 cols:['id','user_id','machine_id','campaign_id','hint_number','points_cost','used_at']},
  'sessions':             {title:'Sessions',               endpoint:'/api/admin/data/sessions',              cols:['session_id','user_id','ip_address','flags_submitted','hints_requested','started_at','last_activity','ended_at']},
  'achievements':         {title:'Achievements',           endpoint:'/api/admin/data/achievements',          cols:['achievement_id','name','description','achievement_type','points','badge_url']},
  'userachievements':     {title:'User Achievements',      endpoint:'/api/admin/data/user-achievements',     cols:['id','user_id','achievement_id','earned_at','related_machine_id','related_campaign_id']},
  'teacher-students':     {title:'Teacher-Student Links',  endpoint:'/api/admin/data/teacher-students',      cols:['id','teacher_id','student_id','created_at']},
  'teacher-settings':     {title:'Teacher Settings',       endpoint:'/api/admin/data/teacher-settings',      cols:['id','teacher_id','max_students','csv_uploaded','updated_at','updated_by']},
  'campaign-assignments': {title:'Campaign Assignments',   endpoint:'/api/admin/data/campaign-assignments',  cols:['id','campaign_id','user_id','assigned_by','assigned_at','started_at','expires_at','status']},
  'campaign-grades':      {title:'Campaign Grades',        endpoint:'/api/admin/data/campaign-grades',       cols:['id','campaign_id','student_id','graded_by','grade','score','feedback','graded_at']},
  'labchat-reviews':      {title:'LabChat Reviews',        endpoint:'/api/admin/data/labchat-reviews',       cols:['id','user_id','machine_id','would_pay','why','created_at','updated_at']},
  'user-subscriptions':   {title:'User Subscriptions',     endpoint:'/api/admin/data/user-subscriptions',    cols:['id','user_id','plan_code','status','monthly_token_limit','paddle_customer_id','paddle_subscription_id','paddle_price_id','cancel_at_period_end','current_period_start','current_period_end','metadata','created_at','updated_at']},
  'user-legal-acceptances': {title:'User Legal Acceptances', endpoint:'/api/admin/data/user-legal-acceptances', cols:['id','user_id','doc_type','version','accepted_at','source','created_at','updated_at']},
  'billing-payment-requests': {title:'Billing Payment Requests', endpoint:'/api/admin/data/billing-payment-requests', cols:['id','request_id','user_id','target_plan_code','amount_usd','currency','reference_code','status','expires_at','payee_details','metadata','proof_submitted_at','proof_transaction_id','proof_payer_name','proof_payer_email','proof_amount','proof_currency','proof_paid_at','proof_notes','proof_attachment_url','review_admin_user_id','review_decision','review_reason','reviewed_at','applied_at','canceled_at','created_at','updated_at']},
  'billing-payment-request-events': {title:'Billing Payment Request Events', endpoint:'/api/admin/data/billing-payment-request-events', cols:['id','request_id','actor_user_id','event_type','details','created_at']},
  'billing-webhook-events': {title:'Billing Webhook Events', endpoint:'/api/admin/data/billing-webhook-events', cols:['id','event_id','event_type','status','payload','received_at','processed_at']},
  'token-usage-records':  {title:'Token Usage (User/Session/Request)', endpoint:'/api/admin/data/token-usage-hierarchy', cols:[]},
  'provisioning':         {title:'Provisioning',           endpoint:null},
};

function switchTabById(tabId){
  // Find the nav item for this tab and click it
  const navItem = [...document.querySelectorAll('.nav-item')].find(el =>
    el.getAttribute('onclick') && el.getAttribute('onclick').includes(`'${tabId}'`)
  );
  if(navItem){ navItem.click(); }
}

function switchTab(tabId, navEl){
  // Update nav styles
  document.querySelectorAll('.nav-item').forEach(el =>{ el.classList.remove('active'); });
  if(navEl) navEl.classList.add('active');

  // Update tab visibility
  document.querySelectorAll('.tab').forEach(el => el.classList.remove('active'));
  const tabEl = document.getElementById('tab-'+tabId);
  if(tabEl) tabEl.classList.add('active');

  // Update header title
  document.getElementById('page-title').textContent = TAB_CONFIG[tabId]?.title || tabId;

  currentTab = tabId;
  loadCurrentTab();
}

async function loadCurrentTab(){
  if(currentTab === 'dashboard'){ await loadSummary(); loadDashboard(); return; }
  if(currentTab === 'provisioning'){
    const el = document.getElementById('tab-provisioning');
    renderProvisioningTab(el);
    return;
  }
  const cfg = TAB_CONFIG[currentTab];
  if(!cfg || !cfg.endpoint) return;
  const el = document.getElementById('tab-'+currentTab);
  el.innerHTML = '<div class="loader-wrap"><div class="spinner"></div></div>';
  try {
    let endpoint = cfg.endpoint;
    if(currentTab === 'token-usage-records' && tokenUsageUserFilter){
      endpoint += `?user_id=${encodeURIComponent(tokenUsageUserFilter)}`;
    }
    const data = await api(endpoint);
    if(currentTab === 'token-usage-records'){
      renderTokenUsageHierarchy(el, data);
      return;
    }
    if(currentTab === 'email-verification'){
      renderEmailVerification(el, Array.isArray(data) ? data : []);
      return;
    }
    if(currentTab === 'login-activity'){
      renderLoginActivity(el, Array.isArray(data) ? data : []);
      return;
    }
    renderTable(el, cfg, data);
  } catch(e){
    el.innerHTML = `<div class="empty">Failed to load: ${e.message}</div>`;
  }
}

async function renderProvisioningTab(container){
  container.innerHTML = '<div class="loader-wrap"><div class="spinner"></div></div>';
  let orgs = [];
  try { orgs = await api('/api/admin/data/organizations'); } catch {}

  const orgOptions = orgs.map(o =>
    `<option value="${esc(o.organization_id)}">${esc(o.name || o.organization_id)} (${esc(o.organization_id)})</option>`
  ).join('');

  container.innerHTML = `
    <div class="panel" style="padding:18px">
      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(340px,1fr));gap:14px">
        <div class="panel" style="padding:18px">
          <h2 style="font-size:15px;margin-bottom:14px;color:var(--text)">&#43; Create Business / Enterprise Admin</h2>
          <p style="font-size:12px;color:var(--muted2);margin-bottom:14px">Creates a new organization and an admin account that can manage teachers and students.</p>
          <div class="field"><input id="ce-org-name" type="text" placeholder="Organization / Business name" autocomplete="off"></div>
          <div class="field"><input id="ce-admin-email" type="email" placeholder="Admin email address" autocomplete="off"></div>
          <div class="field"><input id="ce-admin-pass" type="password" placeholder="Password (min 8 characters)"></div>
          <button class="auth-btn" style="margin-top:8px" type="button" onclick="provCreateAdmin()">Create Business Admin</button>
        </div>

        <div class="panel" style="padding:18px">
          <h2 style="font-size:15px;margin-bottom:14px;color:var(--text)">&#43; Create Teacher / Staff Account</h2>
          <p style="font-size:12px;color:var(--muted2);margin-bottom:14px">Adds a teacher under an existing organization.</p>
          <div class="field">
            <select id="ce-org-id" style="width:100%;background:#0b0f1a;border:1px solid var(--border);border-radius:8px;padding:12px 14px;color:var(--text);font-size:14px;font-family:inherit;outline:none">
              <option value="">— Select organization —</option>
              ${orgOptions}
            </select>
          </div>
          <div class="field"><input id="ce-staff-email" type="email" placeholder="Teacher email address" autocomplete="off"></div>
          <div class="field"><input id="ce-staff-pass" type="password" placeholder="Password (min 8 characters)"></div>
          <button class="auth-btn" style="margin-top:8px" type="button" onclick="provCreateStaff()">Create Teacher / Staff</button>
        </div>
      </div>
      <div id="prov-msg" style="margin-top:14px;font-size:13px;padding:10px 14px;border-radius:8px;display:none"></div>
    </div>
  `;
}

function _provMsg(text, ok){
  const el = document.getElementById('prov-msg');
  if(!el) return;
  el.textContent = text;
  el.style.display = 'block';
  el.style.background = ok ? 'rgba(16,185,129,.1)' : 'rgba(239,68,68,.1)';
  el.style.border = ok ? '1px solid rgba(16,185,129,.3)' : '1px solid rgba(239,68,68,.3)';
  el.style.color = ok ? 'var(--green)' : 'var(--red)';
}

async function provCreateAdmin(){
  const orgName = (document.getElementById('ce-org-name')?.value || '').trim();
  const email   = (document.getElementById('ce-admin-email')?.value || '').trim();
  const pass    = (document.getElementById('ce-admin-pass')?.value || '');
  if(!orgName){ _provMsg('Organization name is required.', false); return; }
  if(!email)  { _provMsg('Email is required.', false); return; }
  if(pass.length < 8){ _provMsg('Password must be at least 8 characters.', false); return; }
  try {
    const d = await apiPost('/api/admin/actions/create-enterprise-admin', {
      organization_name: orgName, email, password: pass,
    });
    _provMsg(`✓ Business admin created: ${d.email} | Org: ${d.organization_name} (${d.organization_id})`, true);
    toast('Business admin created successfully');
    await loadSummary();
    // Clear fields
    document.getElementById('ce-org-name').value = '';
    document.getElementById('ce-admin-email').value = '';
    document.getElementById('ce-admin-pass').value = '';
    // Reload tab to refresh org dropdown
    renderProvisioningTab(document.getElementById('tab-provisioning'));
  } catch(err) {
    _provMsg('Error: ' + err.message, false);
    toast('Failed to create admin');
  }
}

async function provCreateStaff(){
  const orgId = (document.getElementById('ce-org-id')?.value || '').trim();
  const email = (document.getElementById('ce-staff-email')?.value || '').trim();
  const pass  = (document.getElementById('ce-staff-pass')?.value || '');
  if(!orgId)  { _provMsg('Please select an organization.', false); return; }
  if(!email)  { _provMsg('Email is required.', false); return; }
  if(pass.length < 8){ _provMsg('Password must be at least 8 characters.', false); return; }
  try {
    const d = await apiPost('/api/admin/actions/create-enterprise-staff', {
      organization_id: orgId, email, password: pass,
    });
    _provMsg(`✓ Teacher account created: ${d.email} in org ${d.organization_id}`, true);
    toast('Teacher account created successfully');
    await loadSummary();
    document.getElementById('ce-staff-email').value = '';
    document.getElementById('ce-staff-pass').value = '';
  } catch(err) {
    _provMsg('Error: ' + err.message, false);
    toast('Failed to create teacher');
  }
}

function applyTokenUsageUserFilter(){
  const input = document.getElementById('token-user-filter');
  tokenUsageUserFilter = String(input?.value || '').trim();
  loadCurrentTab();
}

function clearTokenUsageUserFilter(){
  tokenUsageUserFilter = '';
  loadCurrentTab();
}

function renderTokenUsageHierarchy(container, payload){
  const users = Array.isArray(payload?.items) ? payload.items : [];
  const fmt = (n) => Number(n || 0).toLocaleString();
  const selectedUser = String(payload?.user_id || tokenUsageUserFilter || '');
  const dt = (v) => {
    if(!v) return '<span style="color:var(--muted);font-size:11px">n/a</span>';
    try { return `<span style="color:var(--muted2);font-size:12px">${new Date(v).toLocaleString()}</span>`; } catch { return esc(String(v)); }
  };

  const html = `
    <div class="panel">
      <div class="panel-header">
        <h2>Token Usage (All Sources) <span style="color:var(--muted);font-weight:400;font-size:13px">(${users.length} users, ${fmt(payload?.count_requests || 0)} requests)</span></h2>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;padding:0 12px 10px 12px">
        <input id="token-user-filter" type="text" placeholder="Filter by user_id (exact)" value="${esc(selectedUser)}" style="min-width:260px;max-width:380px;background:#0b0f1a;border:1px solid var(--border);border-radius:8px;padding:8px 10px;color:var(--text);font-size:12px;font-family:inherit;outline:none">
        <button class="auth-btn" style="padding:8px 12px;font-size:12px;border-radius:8px" onclick="applyTokenUsageUserFilter()">Apply</button>
        <button class="auth-btn" style="padding:8px 12px;font-size:12px;border-radius:8px;background:transparent;border:1px solid var(--border)" onclick="clearTokenUsageUserFilter()">Clear</button>
      </div>
      <div style="display:flex;flex-direction:column;gap:10px">
        ${users.length ? users.map((u, ui) => `
          <details ${ui < 3 ? 'open' : ''} style="border:1px solid var(--line);border-radius:10px;background:rgba(255,255,255,.02)">
            <summary style="cursor:pointer;list-style:none;padding:12px 14px;display:flex;justify-content:space-between;gap:12px;align-items:center">
              <div style="display:flex;flex-direction:column;gap:3px">
                <div style="font-weight:700">${esc(u.user_id || 'unknown')}</div>
                <div style="font-size:12px;color:var(--muted2)">${esc(u.username || '—')} ${u.email ? `· ${esc(u.email)}` : ''}</div>
              </div>
              <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end">
                <span class="badge badge-blue">sessions: ${fmt(u.sessions)}</span>
                <span class="badge badge-yellow">requests: ${fmt(u.requests)}</span>
                <span class="badge badge-green">backend: ${fmt(u.backend_total_tokens)} tok</span>
                <span class="badge badge-yellow">engine: ${fmt(u.engine_total_tokens)} tok</span>
                <span class="badge badge-green">total: ${fmt(u.total_tokens)} tok</span>
              </div>
            </summary>
            <div style="padding:0 12px 12px 12px">
              ${Array.isArray(u.items) && u.items.length ? u.items.map((s, si) => `
                <details ${si < 1 ? 'open' : ''} style="margin-top:8px;border:1px solid var(--line);border-radius:8px;background:rgba(255,255,255,.01)">
                  <summary style="cursor:pointer;list-style:none;padding:10px 12px;display:flex;justify-content:space-between;gap:12px;align-items:center">
                    <div style="display:flex;flex-direction:column;gap:3px">
                      <div style="font-weight:600">${esc(s.session_id || 'unknown-session')}</div>
                      <div style="font-size:12px;color:var(--muted2)">
                        ${s.session_inferred ? 'inferred session' : 'session from labapp logs'} · last: ${dt(s.last_seen)}
                      </div>
                    </div>
                    <div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end">
                      <span class="badge badge-blue">requests: ${fmt(s.requests)}</span>
                      <span class="badge badge-green">backend: ${fmt(s.backend_total_tokens)} tok</span>
                      <span class="badge badge-yellow">engine: ${fmt(s.engine_total_tokens)} tok</span>
                      <span class="badge badge-green">total: ${fmt(s.total_tokens)} tok</span>
                    </div>
                  </summary>
                  <div class="table-wrap" style="max-height:440px">
                    <table>
                      <thead>
                        <tr>
                          <th>request_id</th>
                          <th>source</th>
                          <th>agent</th>
                          <th>model</th>
                          <th>input</th>
                          <th>output</th>
                          <th>total</th>
                          <th>created_at</th>
                        </tr>
                      </thead>
                      <tbody>
                        ${Array.isArray(s.items) && s.items.length ? s.items.map((r) => `
                          <tr>
                            <td><span title="${esc(r.request_id || '')}">${esc(String(r.request_id || '').slice(0, 72))}</span></td>
                            <td>${esc(r.source || '')}</td>
                            <td>${esc(r.agent || '')}</td>
                            <td><span title="${esc(r.model || '')}">${esc(String(r.model || '').slice(0, 56))}</span></td>
                            <td>${fmt(r.input_tokens)}</td>
                            <td>${fmt(r.output_tokens)}</td>
                            <td><strong>${fmt(r.total_tokens)}</strong></td>
                            <td>${dt(r.created_at)}</td>
                          </tr>
                        `).join('') : `<tr><td colspan="8" class="empty">No request rows</td></tr>`}
                      </tbody>
                    </table>
                  </div>
                </details>
              `).join('') : `<div class="empty" style="margin:8px 0">No sessions for this user</div>`}
            </div>
          </details>
        `).join('') : `<div class="empty">No token usage data found</div>`}
      </div>
    </div>
  `;
  container.innerHTML = html;
}

// ── Email Verification renderer ────────────────────────────────────────────
let _emailVerifFilter = 'all';

function renderEmailVerification(container, rows){
  const verified = rows.filter(r => r.email_status === 'verified');
  const pending  = rows.filter(r => r.email_status === 'pending');
  const filtered = _emailVerifFilter === 'verified' ? verified
                 : _emailVerifFilter === 'pending'  ? pending
                 : rows;

  const pill = (label, key, count) =>
    `<button onclick="setEmailVerifFilter('${key}')" style="padding:5px 14px;border-radius:20px;font-size:12px;font-weight:600;cursor:pointer;border:1px solid ${_emailVerifFilter===key?'var(--accent)':'var(--border)'};background:${_emailVerifFilter===key?'rgba(59,130,246,.15)':'transparent'};color:${_emailVerifFilter===key?'var(--accent)':'var(--muted2)'}">${label} <span style="opacity:.7">(${count})</span></button>`;

  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <h2>Email Verification <span style="color:var(--muted);font-weight:400;font-size:13px">(${rows.length} total)</span></h2>
        <input class="search-box" id="search-email-verification" placeholder="Search…" oninput="filterTbl('tbody-email-verification','search-email-verification')">
      </div>
      <div style="display:flex;gap:8px;padding:10px 14px;border-bottom:1px solid var(--border)">
        ${pill('All', 'all', rows.length)}
        ${pill('Verified', 'verified', verified.length)}
        ${pill('Pending', 'pending', pending.length)}
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr>
            <th>email_status</th><th>email</th><th>username</th><th>role</th>
            <th>full_name</th><th>phone</th><th>created_at</th><th>expires_at</th>
          </tr></thead>
          <tbody id="tbody-email-verification">
            ${filtered.length ? filtered.map(r => {
              const isVerif = r.email_status === 'verified';
              const statusBadge = isVerif
                ? '<span class="badge badge-green">✓ Verified</span>'
                : '<span class="badge badge-yellow">⏳ Pending</span>';
              const roleBadge = r.role
                ? `<span class="badge ${r.role==='enterprise_admin'?'badge-purple':r.role==='enterprise_staff'?'badge-yellow':'badge-blue'}">${esc(r.role)}</span>`
                : '<span style="color:var(--muted);font-size:11px">—</span>';
              const dt = v => v ? `<span style="color:var(--muted2);font-size:12px">${new Date(v).toLocaleString()}</span>` : '<span style="color:var(--muted);font-size:11px">—</span>';
              return `<tr>
                <td>${statusBadge}</td>
                <td class="primary">${esc(r.email||'')}</td>
                <td>${esc(r.username||'')}</td>
                <td>${roleBadge}</td>
                <td>${esc(r.full_name||'')}</td>
                <td>${esc(r.phone||'')}</td>
                <td>${dt(r.created_at)}</td>
                <td>${dt(r.expires_at)}</td>
              </tr>`;
            }).join('') : `<tr><td colspan="8" class="empty">No records found</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function setEmailVerifFilter(key){
  _emailVerifFilter = key;
  loadCurrentTab();
}

// ── Login Activity renderer ────────────────────────────────────────────────
function renderLoginActivity(container, rows){
  const dt = v => v ? `<span style="color:var(--muted2);font-size:12px">${new Date(v).toLocaleString()}</span>`
                    : '<span style="color:var(--muted);font-size:11px">—</span>';
  container.innerHTML = `
    <div class="panel">
      <div class="panel-header">
        <h2>Login Activity <span style="color:var(--muted);font-weight:400;font-size:13px">(${rows.length} sessions)</span></h2>
        <input class="search-box" id="search-login-activity" placeholder="Search by user / IP…" oninput="filterTbl('tbody-login-activity','search-login-activity')">
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr>
            <th>username</th><th>email</th><th>user_id</th>
            <th>ip_address</th><th>logged_in_at</th><th>last_activity</th>
            <th>ended_at</th><th>flags_submitted</th><th>hints_requested</th>
            <th>user_agent</th>
          </tr></thead>
          <tbody id="tbody-login-activity">
            ${rows.length ? rows.map(r => `
              <tr>
                <td class="primary">${esc(r.username||'')}</td>
                <td>${esc(r.email||'')}</td>
                <td class="mono">${esc(r.user_id||'')}</td>
                <td class="mono">${esc(r.ip_address||'')}</td>
                <td>${dt(r.started_at)}</td>
                <td>${dt(r.last_activity)}</td>
                <td>${r.ended_at ? dt(r.ended_at) : '<span class="badge badge-green" style="font-size:10px">active</span>'}</td>
                <td><span style="color:var(--yellow);font-family:\'JetBrains Mono\',monospace">${r.flags_submitted||0}</span></td>
                <td>${r.hints_requested||0}</td>
                <td><span title="${esc(r.user_agent||'')}" style="color:var(--muted);font-size:11px">${esc(String(r.user_agent||'').slice(0,60))}</span></td>
              </tr>
            `).join('') : `<tr><td colspan="10" class="empty">No sessions found</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

// ── Table renderer ─────────────────────────────────────────────────────────
function renderTable(container, cfg, rows){
  const searchId = 'search-'+currentTab;
  const tbodyId  = 'tbody-'+currentTab;
  const hasDeleteActions = currentTab === 'users';
  const hasProofActions = currentTab === 'billing-payment-requests';

  // ── Column formatter ──
  function formatCell(col, val){
    if(val === null || val === undefined) return '<span style="color:var(--muted);font-size:11px">null</span>';
    if(typeof val === 'object'){
      const js = JSON.stringify(val);
      if(!js) return '<span style="color:var(--muted);font-size:11px">null</span>';
      if(js.length > 120) return `<span title="${esc(js)}">${esc(js.slice(0,118))}…</span>`;
      return `<span style="font-family:'JetBrains Mono',monospace;font-size:12px">${esc(js)}</span>`;
    }
    if(col === 'correct' || col === 'solved' || col === 'csv_uploaded' || col === 'would_pay'){
      return val
        ? '<span class="badge badge-green">✓ Yes</span>'
        : '<span class="badge badge-red">✗ No</span>';
    }
    if(col === 'role'){
      const m = {individual:'badge-blue',enterprise_admin:'badge-purple',enterprise_staff:'badge-yellow'};
      return `<span class="badge ${m[val]||'badge-gray'}">${val}</span>`;
    }
    if(col === 'status'){
      const m = {
        active:'badge-green', ready:'badge-green', completed:'badge-blue', failed:'badge-red',
        stopped:'badge-gray', building:'badge-yellow', pending:'badge-yellow', abandoned:'badge-gray',
        expired:'badge-gray', awaiting_payment:'badge-yellow', proof_submitted:'badge-blue',
        under_review:'badge-blue', rejected:'badge-red', canceled:'badge-gray', applied:'badge-green',
        processed:'badge-green', received:'badge-yellow', ignored:'badge-gray'
      };
      return `<span class="badge ${m[val]||'badge-gray'}">${val}</span>`;
    }
    if(col === 'access_url' && val){
      return `<a href="${esc(val)}" target="_blank" style="color:var(--accent)">${esc(val)}</a>`;
    }
    if(col.endsWith('_at') || col === 'last_activity' || col === 'updated_at'){
      try { return '<span style="color:var(--muted2);font-size:12px">'+new Date(val).toLocaleString()+'</span>'; } catch{}
    }
    if(col === 'points_awarded' || col === 'total_points' || col === 'score'){
      return `<span style="color:var(--yellow);font-family:'JetBrains Mono',monospace">${val}</span>`;
    }
    const s = String(val);
    if(s.length > 52) return `<span title="${esc(s)}">${esc(s.slice(0,50))}…</span>`;
    return esc(s);
  }

  const html = `
    <div class="panel">
      <div class="panel-header">
        <h2>${cfg.title} <span style="color:var(--muted);font-weight:400;font-size:13px">(${rows.length} rows)</span></h2>
        <input class="search-box" id="${searchId}" placeholder="Search…" oninput="filterTbl('${tbodyId}','${searchId}')">
      </div>
      <div class="table-wrap">
        <table>
          <thead><tr>${cfg.cols.map(c=>`<th>${c}</th>`).join('')}${hasDeleteActions ? '<th>actions</th>' : ''}${hasProofActions ? '<th>proof_file</th>' : ''}</tr></thead>
          <tbody id="${tbodyId}">
            ${rows.length ? rows.map(row=>`
              <tr>
                ${cfg.cols.map(col=>`<td>${formatCell(col,row[col])}</td>`).join('')}
                ${hasDeleteActions ? `<td><button class="danger-btn" onclick='deleteUser(${JSON.stringify(String(row.user_id || ""))}, ${JSON.stringify(String(row.username || row.email || row.user_id || ""))})'>Delete</button></td>` : ''}
                ${hasProofActions ? `<td>${row.proof_attachment_url ? `<button class="auth-btn" style="padding:6px 10px;font-size:11px;border-radius:6px" onclick='downloadBillingProofFromAdmin(${JSON.stringify(String(row.request_id || ""))})'>Download</button>` : '<span style="color:var(--muted);font-size:11px">none</span>'}</td>` : ''}
              </tr>
            `).join('') : `<tr><td colspan="${cfg.cols.length + (hasDeleteActions ? 1 : 0) + (hasProofActions ? 1 : 0)}" class="empty">No records found</td></tr>`}
          </tbody>
        </table>
      </div>
    </div>
  `;
  container.innerHTML = html;
}

function filterTbl(tbodyId, searchId){
  const term = document.getElementById(searchId).value.toLowerCase();
  const rows = document.getElementById(tbodyId).querySelectorAll('tr');
  rows.forEach(r => { r.style.display = r.textContent.toLowerCase().includes(term) ? '' : 'none'; });
}

function esc(s){
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// ── Boot ───────────────────────────────────────────────────────────────────
if(TOKEN){
  document.getElementById('auth').style.display = 'none';
  document.getElementById('app').style.display  = 'flex';
  init();
}
</script>
</body>
</html>
"""
