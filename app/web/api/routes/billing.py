import html
import os
import secrets
from pathlib import Path
from datetime import datetime, timedelta
from typing import Any, Dict, Optional

import resend
from fastapi import APIRouter, Depends, HTTPException, Query, Request, UploadFile, File, Form
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from web.api.config import logger
from web.api.dependencies import db
from web.api.routes.auth import get_current_user, require_roles

router = APIRouter(prefix="/api/billing", tags=["billing"])


TERMS_VERSION = os.getenv("TERMS_VERSION", "v1")
resend.api_key = os.getenv("RESEND_API_KEY")
EMAIL_FROM_NAME = os.getenv("EMAIL_FROM_NAME", "ctfWithAi")
EMAIL_FROM_ADDRESS = os.getenv("EMAIL_FROM_ADDRESS", "account@ctfwithai.com")
EMAIL_FROM = f"{EMAIL_FROM_NAME} <{EMAIL_FROM_ADDRESS}>"
SUPPORT_EMAIL = os.getenv("SUPPORT_EMAIL", "support@ctfwithai.com")
BILLING_SUPPORT_EMAIL = os.getenv("BILLING_SUPPORT_EMAIL", "billing@ctfwithai.com")
FINANCE_REVIEW_EMAIL = os.getenv("FINANCE_REVIEW_EMAIL", BILLING_SUPPORT_EMAIL)
SALES_CONTACT_EMAIL = os.getenv("SALES_CONTACT_EMAIL", BILLING_SUPPORT_EMAIL)
PAYONEER_PAYEE_NAME = os.getenv("PAYONEER_PAYEE_NAME", "ctfWithAi Billing (DUMMY)")
PAYONEER_PAYEE_EMAIL = os.getenv("PAYONEER_PAYEE_EMAIL", "dummy-billing@ctfwithai.com")
PAYONEER_PAYEE_ACCOUNT_ID = os.getenv("PAYONEER_PAYEE_ACCOUNT_ID", "DUMMY-PAYONEER-ACC-0001")
PAYONEER_PAYEE_ACCOUNT_HOLDER = os.getenv("PAYONEER_PAYEE_ACCOUNT_HOLDER", "CTFWITHAI TRAINING LTD (DUMMY)")
PAYONEER_PAYEE_COUNTRY = os.getenv("PAYONEER_PAYEE_COUNTRY", "US")
PAYONEER_PAYEE_NETWORK = os.getenv("PAYONEER_PAYEE_NETWORK", "Payoneer Transfer")
PAYONEER_PAYEE_WARNING = os.getenv(
    "PAYONEER_PAYEE_WARNING",
    "DUMMY RECEIVER DETAILS FOR TESTING ONLY. Replace via environment variables before production payments.",
)
PAYONEER_PAYMENT_NOTE = os.getenv(
    "PAYONEER_PAYMENT_NOTE",
    "Include the reference code in your payment note.",
)
PAYMENT_REQUEST_EXPIRY_HOURS = int(os.getenv("PAYMENT_REQUEST_EXPIRY_HOURS", "72"))
PAYMENT_PROOF_UPLOAD_DIR = os.getenv("PAYMENT_PROOF_UPLOAD_DIR", "/root/backend/logs/billing_proofs")
MAX_PROOF_FILE_SIZE_BYTES = int(os.getenv("MAX_PROOF_FILE_SIZE_BYTES", str(10 * 1024 * 1024)))
ALLOWED_PROOF_EXTS = {".pdf", ".png", ".jpg", ".jpeg", ".webp"}

_provider_raw = os.getenv("BILLING_PROVIDER", "payoneer_manual").strip().lower()
_provider_aliases = {
    "payoneer_manual": "payoneer_manual",
    "payoneer": "payoneer_manual",
    "pioneer": "payoneer_manual",
}
BILLING_PROVIDER = _provider_aliases.get(_provider_raw, _provider_raw)
BILLING_MANUAL_MODE = os.getenv("BILLING_MANUAL_MODE", "false").strip().lower() == "true"
PAYMENT_ACCEPT_ANY_CURRENCY = os.getenv("PAYMENT_ACCEPT_ANY_CURRENCY", "true").strip().lower() == "true"
PAYMENT_TARGET_CURRENCY = os.getenv("PAYMENT_TARGET_CURRENCY", "USD").strip().upper()
PAYMENT_ACTIVATION_TARGET_HOURS = int(os.getenv("PAYMENT_ACTIVATION_TARGET_HOURS", "12"))
PAYMENT_ACTIVATION_MAX_HOURS = int(os.getenv("PAYMENT_ACTIVATION_MAX_HOURS", "24"))

FREE_LIMIT = int(os.getenv("BILLING_FREE_MONTHLY_TOKENS", "10000"))
PRO_LIMIT = int(os.getenv("BILLING_PRO_MONTHLY_TOKENS", "30000"))
PRO_PLUS_LIMIT = int(os.getenv("BILLING_PRO_PLUS_MONTHLY_TOKENS", "300000"))
PLAN_PRICE_PRO_USD = float(os.getenv("PLAN_PRICE_PRO_USD", "19"))
PLAN_PRICE_PRO_PLUS_USD = float(os.getenv("PLAN_PRICE_PRO_PLUS_USD", "79"))
PLAN_PRICE_ENTERPRISE_USD = float(os.getenv("PLAN_PRICE_ENTERPRISE_USD", "0"))

def _fmt_usd(amount: float) -> str:
    value = float(amount)
    if value.is_integer():
        return f"${int(value)}"
    return f"${value:.2f}"

PLAN_DEFS: Dict[str, Dict[str, Any]] = {
    "free": {
        "plan_code": "free",
        "display_name": "Free Tier",
        "monthly_token_limit": FREE_LIMIT,
        "price_label": "$0/month",
        "price_usd": 0,
        "billing_period": "month",
        "price_id": None,
    },
    "pro": {
        "plan_code": "pro",
        "display_name": "Pro",
        "monthly_token_limit": PRO_LIMIT,
        "price_label": f"{_fmt_usd(PLAN_PRICE_PRO_USD)}/month",
        "price_usd": PLAN_PRICE_PRO_USD,
        "billing_period": "month",
        "price_id": None,
    },
    "pro_plus": {
        "plan_code": "pro_plus",
        "display_name": "Pro Plus",
        "monthly_token_limit": PRO_PLUS_LIMIT,
        "price_label": f"{_fmt_usd(PLAN_PRICE_PRO_PLUS_USD)}/month",
        "price_usd": PLAN_PRICE_PRO_PLUS_USD,
        "billing_period": "month",
        "price_id": None,
    },
    "enterprise": {
        "plan_code": "enterprise",
        "display_name": "Enterprise",
        "monthly_token_limit": 0,
        "price_label": (
            f"{_fmt_usd(PLAN_PRICE_ENTERPRISE_USD)}/month"
            if PLAN_PRICE_ENTERPRISE_USD > 0
            else "Contact us"
        ),
        "price_usd": PLAN_PRICE_ENTERPRISE_USD,
        "billing_period": "month",
        "price_id": None,
    },
}

PLAN_RANKS: Dict[str, int] = {
    "free": 0,
    "pro": 1,
    "pro_plus": 2,
    "enterprise": 3,
}


class CheckoutRequest(BaseModel):
    plan_code: str


class PaymentRequestCreateBody(BaseModel):
    plan_code: str


class PaymentProofBody(BaseModel):
    transaction_id: Optional[str] = Field(default=None, max_length=128)
    payer_name: Optional[str] = Field(default=None, max_length=256)
    payer_email: Optional[str] = Field(default=None, max_length=256)
    amount: Optional[float] = None
    currency: Optional[str] = Field(default=None, max_length=8)
    paid_at: Optional[str] = Field(default=None, max_length=64)
    notes: Optional[str] = Field(default=None, max_length=4000)
    attachment_url: Optional[str] = Field(default=None, max_length=1024)


class PaymentDecisionBody(BaseModel):
    decision: str
    reason: Optional[str] = Field(default=None, max_length=4000)


class ContactSalesRequest(BaseModel):
    subject: str = Field(..., min_length=3, max_length=200)
    description: str = Field(..., min_length=10, max_length=4000)


def _resolve_optional_user_from_request(request: Request) -> Optional[dict]:
    auth = request.headers.get("Authorization", "").strip()
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    try:
        from web.api.routes.auth import decode_token
        payload = decode_token(token)
        user_id = payload.get("user_id") or payload.get("sub")
        if not user_id:
            return None
        user = db.get_user(str(user_id))
        if not user:
            return None
        return user
    except Exception:
        return None


def _utcnow() -> datetime:
    return datetime.utcnow()


def _normalize_current_plan_for_upgrade(user_id: str) -> str:
    current_sub = db.get_user_subscription(user_id) or {}
    current_plan = str(current_sub.get("plan_code") or "free").strip().lower()
    current_status = str(current_sub.get("status") or "").strip().lower()
    if current_status in ("canceled", "cancelled", "expired", "paused", "past_due"):
        current_plan = "free"
    if current_plan not in PLAN_RANKS:
        current_plan = "free"
    return current_plan


def _assert_upgrade_allowed(user_id: str, target_plan_code: str) -> str:
    current_plan = _normalize_current_plan_for_upgrade(user_id)
    current_rank = PLAN_RANKS.get(current_plan, 0)
    target_rank = PLAN_RANKS.get(target_plan_code, 0)
    if target_rank <= current_rank:
        if target_rank == current_rank:
            raise HTTPException(status_code=400, detail=f"You're already on the {target_plan_code} plan.")
        raise HTTPException(
            status_code=400,
            detail=(
                "Downgrades are not available via billing upgrade flow. "
                f"Current plan is '{current_plan}', requested '{target_plan_code}'."
            ),
        )
    return current_plan


def _new_request_id() -> str:
    return f"payreq_{secrets.token_hex(8)}"


def _new_reference_code() -> str:
    now = _utcnow().strftime("%Y%m%d")
    tail = secrets.token_hex(3).upper()
    return f"CTFAI-{now}-{tail}"


def _parse_paid_at(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text)
    except Exception:
        return None


def _payment_request_receipt(pr: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "request_id": pr.get("request_id"),
        "reference_code": pr.get("reference_code"),
        "target_plan_code": pr.get("target_plan_code"),
        "amount_usd": pr.get("amount_usd"),
        "currency": pr.get("currency"),
        "status": pr.get("status"),
        "expires_at": pr.get("expires_at"),
        "payee_details": pr.get("payee_details") or {},
        "instructions": [
            "Send payment via Payoneer using the payee details shown.",
            "Include the reference code in the transfer note.",
            "Submit the transaction receipt/proof in the app for admin verification.",
        ],
    }


def _public_payment_request(pr: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not pr:
        return None
    return {
        "request_id": pr.get("request_id"),
        "user_id": pr.get("user_id"),
        "target_plan_code": pr.get("target_plan_code"),
        "amount_usd": pr.get("amount_usd"),
        "currency": pr.get("currency"),
        "reference_code": pr.get("reference_code"),
        "status": pr.get("status"),
        "expires_at": pr.get("expires_at"),
        "payee_details": pr.get("payee_details") or {},
        "payment_metadata": pr.get("payment_metadata") or {},
        "proof_submitted_at": pr.get("proof_submitted_at"),
        "proof_transaction_id": pr.get("proof_transaction_id"),
        "proof_payer_name": pr.get("proof_payer_name"),
        "proof_payer_email": pr.get("proof_payer_email"),
        "proof_amount": pr.get("proof_amount"),
        "proof_currency": pr.get("proof_currency"),
        "proof_paid_at": pr.get("proof_paid_at"),
        "proof_notes": pr.get("proof_notes"),
        "proof_attachment_url": pr.get("proof_attachment_url"),
        "review_admin_user_id": pr.get("review_admin_user_id"),
        "review_decision": pr.get("review_decision"),
        "review_reason": pr.get("review_reason"),
        "reviewed_at": pr.get("reviewed_at"),
        "applied_at": pr.get("applied_at"),
        "canceled_at": pr.get("canceled_at"),
        "created_at": pr.get("created_at"),
        "updated_at": pr.get("updated_at"),
    }


def _ensure_proof_dir() -> Path:
    p = Path(PAYMENT_PROOF_UPLOAD_DIR)
    p.mkdir(parents=True, exist_ok=True)
    return p


def _store_proof_file(request_id: str, f: UploadFile) -> str:
    filename = (f.filename or "").strip()
    ext = Path(filename).suffix.lower()
    if ext not in ALLOWED_PROOF_EXTS:
        raise HTTPException(
            status_code=400,
            detail="Unsupported proof file type. Allowed: PDF, PNG, JPG, JPEG, WEBP.",
        )
    safe_name = f"{request_id}_{secrets.token_hex(6)}{ext}"
    target = _ensure_proof_dir() / safe_name
    total = 0
    with target.open("wb") as out:
        while True:
            chunk = f.file.read(1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_PROOF_FILE_SIZE_BYTES:
                try:
                    target.unlink(missing_ok=True)
                except Exception:
                    pass
                raise HTTPException(
                    status_code=400,
                    detail=f"Proof file too large. Max {MAX_PROOF_FILE_SIZE_BYTES} bytes.",
                )
            out.write(chunk)
    return str(target)


@router.get("/plans")
async def plans():
    return {
        "terms_version": TERMS_VERSION,
        "billing_provider": BILLING_PROVIDER,
        "manual_mode": BILLING_MANUAL_MODE,
        "payment_policy": {
            "target_currency": PAYMENT_TARGET_CURRENCY,
            "accept_any_currency": PAYMENT_ACCEPT_ANY_CURRENCY,
            "activation_target_hours": PAYMENT_ACTIVATION_TARGET_HOURS,
            "activation_max_hours": PAYMENT_ACTIVATION_MAX_HOURS,
        },
        "contact": {
            "support_email": SUPPORT_EMAIL,
            "billing_email": BILLING_SUPPORT_EMAIL,
            "finance_email": FINANCE_REVIEW_EMAIL,
            "sales_email": SALES_CONTACT_EMAIL,
        },
        "plans": [
            PLAN_DEFS["free"],
            PLAN_DEFS["pro"],
            PLAN_DEFS["pro_plus"],
            PLAN_DEFS["enterprise"],
        ],
    }


@router.post("/contact")
async def contact_sales(body: ContactSalesRequest, request: Request):
    if not resend.api_key:
        raise HTTPException(status_code=500, detail="Email service is not configured.")

    sender = _resolve_optional_user_from_request(request)
    sender_user_id = sender.get("user_id") if sender else None
    sender_email = sender.get("email") if sender else None
    sender_name = sender.get("full_name") or sender.get("username") if sender else None

    safe_subject = body.subject.strip()
    safe_description = body.description.strip()
    if not safe_subject or not safe_description:
        raise HTTPException(status_code=400, detail="Subject and description are required.")

    now_utc = datetime.utcnow().isoformat() + "Z"
    esc_subject = html.escape(safe_subject)
    esc_description = html.escape(safe_description)
    esc_user_id = html.escape(str(sender_user_id or "anonymous"))
    esc_name = html.escape(str(sender_name or "not provided"))
    esc_email = html.escape(str(sender_email or "not provided"))
    html_body = f"""
<!DOCTYPE html>
<html>
<body style="font-family:Arial,sans-serif;line-height:1.5;color:#111;">
  <h2 style="margin:0 0 12px;">New Enterprise Contact Request</h2>
  <p style="margin:0 0 8px;"><strong>Submitted At (UTC):</strong> {now_utc}</p>
  <p style="margin:0 0 8px;"><strong>User ID:</strong> {esc_user_id}</p>
  <p style="margin:0 0 8px;"><strong>Name:</strong> {esc_name}</p>
  <p style="margin:0 0 8px;"><strong>Email:</strong> {esc_email}</p>
  <p style="margin:0 0 8px;"><strong>Subject:</strong> {esc_subject}</p>
  <hr style="margin:16px 0;border:none;border-top:1px solid #ddd;">
  <p style="white-space:pre-wrap;margin:0;">{esc_description}</p>
</body>
</html>
""".strip()
    try:
        resend.Emails.send({
            "from": EMAIL_FROM,
            "to": SALES_CONTACT_EMAIL,
            "subject": f"[ctfWithAi Enterprise] {safe_subject}",
            "html": html_body,
            "reply_to": sender_email or EMAIL_FROM_ADDRESS,
        })
    except Exception as e:
        logger.error(f"Billing contact email failed: {e}", exc_info=True)
        raise HTTPException(status_code=502, detail="Failed to send contact request email.")

    return {"ok": True, "message": "Contact request sent."}


@router.get("/me")
async def my_billing(user: dict = Depends(get_current_user)):
    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    quota = db.get_user_billing_quota(user_id)
    sub = db.get_user_subscription(user_id)
    legal = db.get_user_legal_acceptance(user_id, "terms")

    return {
        "subscription": sub,
        "quota": quota,
        "terms": {
            "accepted": legal is not None,
            "version": legal.get("version") if legal else None,
            "accepted_at": legal.get("accepted_at") if legal else None,
        },
    }


@router.post("/payment-requests")
async def create_payment_request(body: PaymentRequestCreateBody, user: dict = Depends(get_current_user)):
    plan_code = (body.plan_code or "").strip().lower()
    if plan_code not in ("pro", "pro_plus"):
        raise HTTPException(status_code=400, detail="Payment request is only available for Pro and Pro Plus.")

    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    app_user = db.get_user(user_id)
    if not app_user:
        raise HTTPException(status_code=404, detail="User not found.")

    _assert_upgrade_allowed(user_id, plan_code)

    active_any = db.get_user_active_billing_payment_request(user_id)
    if active_any:
        if str(active_any.get("target_plan_code") or "") != plan_code:
            raise HTTPException(
                status_code=400,
                detail=(
                    "You already have an active payment request for "
                    f"'{active_any.get('target_plan_code')}'. Complete or cancel it before creating a new one."
                ),
            )
        return {
            "ok": True,
            "existing": True,
            "payment_request": _public_payment_request(active_any),
            "receipt": _payment_request_receipt(active_any),
        }

    plan = PLAN_DEFS[plan_code]
    expires_at = _utcnow() + timedelta(hours=max(1, PAYMENT_REQUEST_EXPIRY_HOURS))
    request_id = _new_request_id()
    reference_code = _new_reference_code()
    payee_details = {
        "provider": "payoneer",
        "payee_name": PAYONEER_PAYEE_NAME,
        "payee_email": PAYONEER_PAYEE_EMAIL,
        "payee_account_id": PAYONEER_PAYEE_ACCOUNT_ID,
        "payee_account_holder": PAYONEER_PAYEE_ACCOUNT_HOLDER,
        "payee_country": PAYONEER_PAYEE_COUNTRY,
        "payee_network": PAYONEER_PAYEE_NETWORK,
        "payment_note": PAYONEER_PAYMENT_NOTE,
        "warning": PAYONEER_PAYEE_WARNING,
    }
    metadata = {
        "username": app_user.get("username"),
        "email": app_user.get("email"),
        "created_via": "upgrade",
    }
    created = db.create_billing_payment_request(
        request_id=request_id,
        user_id=user_id,
        target_plan_code=plan_code,
        amount_usd=float(plan.get("price_usd") or 0),
        currency=PAYMENT_TARGET_CURRENCY or "USD",
        reference_code=reference_code,
        status="awaiting_payment",
        expires_at=expires_at,
        payee_details=payee_details,
        metadata=metadata,
    )
    db.add_billing_payment_request_event(
        request_id=request_id,
        actor_user_id=user_id,
        event_type="created",
        details={"target_plan_code": plan_code, "amount_usd": created.get("amount_usd")},
    )
    return {
        "ok": True,
        "existing": False,
        "payment_request": _public_payment_request(created),
        "receipt": _payment_request_receipt(created),
    }


@router.get("/payment-requests/me")
async def my_payment_requests(limit: int = Query(default=30, ge=1, le=200), user: dict = Depends(get_current_user)):
    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")
    rows = db.list_user_billing_payment_requests(user_id, limit=limit)
    active = db.get_user_active_billing_payment_request(user_id)
    return {
        "count": len(rows),
        "active_request": _public_payment_request(active),
        "items": [_public_payment_request(r) for r in rows],
    }


@router.get("/payment-requests/{request_id}")
async def get_payment_request(request_id: str, user: dict = Depends(get_current_user)):
    user_id = user.get("user_id") or user.get("sub")
    role = str(user.get("role") or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")
    row = db.get_billing_payment_request(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Payment request not found.")
    if row.get("user_id") != user_id and role != "enterprise_admin":
        raise HTTPException(status_code=403, detail="Not allowed.")
    events = db.get_billing_payment_request_events(request_id)
    return {"payment_request": _public_payment_request(row), "receipt": _payment_request_receipt(row), "events": events}


@router.post("/payment-requests/{request_id}/proof")
async def submit_payment_proof(request_id: str, body: PaymentProofBody, user: dict = Depends(get_current_user)):
    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    row = db.get_billing_payment_request(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Payment request not found.")
    if row.get("user_id") != user_id:
        raise HTTPException(status_code=403, detail="Not allowed.")

    status = str(row.get("status") or "")
    if status in ("approved", "applied", "rejected", "canceled"):
        raise HTTPException(status_code=400, detail=f"Cannot submit proof in status '{status}'.")

    txn = (body.transaction_id or "").strip() or None
    if not txn and not (body.attachment_url or "").strip():
        raise HTTPException(status_code=400, detail="Provide transaction_id or attachment_url.")

    paid_at = _parse_paid_at(body.paid_at)
    updated = db.submit_billing_payment_proof(
        request_id,
        transaction_id=txn,
        payer_name=(body.payer_name or "").strip() or None,
        payer_email=(body.payer_email or "").strip() or None,
        amount=body.amount,
        currency=(body.currency or "").strip() or None,
        paid_at=paid_at,
        notes=(body.notes or "").strip() or None,
        attachment_url=(body.attachment_url or "").strip() or None,
    )
    if not updated:
        raise HTTPException(status_code=404, detail="Payment request not found.")

    db.add_billing_payment_request_event(
        request_id=request_id,
        actor_user_id=user_id,
        event_type="proof_submitted",
        details={"transaction_id": txn, "attachment_url": (body.attachment_url or "").strip() or None},
    )
    return {"ok": True, "payment_request": _public_payment_request(updated)}


@router.post("/payment-requests/{request_id}/proof-upload")
async def upload_payment_proof_file(
    request_id: str,
    file: UploadFile = File(...),
    transaction_id: Optional[str] = Form(default=None),
    notes: Optional[str] = Form(default=None),
    user: dict = Depends(get_current_user),
):
    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    row = db.get_billing_payment_request(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Payment request not found.")
    if row.get("user_id") != user_id:
        raise HTTPException(status_code=403, detail="Not allowed.")

    status = str(row.get("status") or "")
    if status in ("approved", "applied", "rejected", "canceled"):
        raise HTTPException(status_code=400, detail=f"Cannot submit proof in status '{status}'.")

    path = _store_proof_file(request_id, file)
    txn = (transaction_id or "").strip() or None
    updated = db.submit_billing_payment_proof(
        request_id,
        transaction_id=txn,
        notes=(notes or "").strip() or None,
        attachment_url=path,
    )
    db.add_billing_payment_request_event(
        request_id=request_id,
        actor_user_id=user_id,
        event_type="proof_file_uploaded",
        details={"transaction_id": txn, "attachment_url": path},
    )
    return {"ok": True, "payment_request": _public_payment_request(updated)}


@router.get("/payment-requests/{request_id}/proof-file")
async def download_payment_proof_file(request_id: str, user: dict = Depends(get_current_user)):
    user_id = user.get("user_id") or user.get("sub")
    role = str(user.get("role") or "")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    row = db.get_billing_payment_request(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Payment request not found.")
    if row.get("user_id") != user_id and role != "enterprise_admin":
        raise HTTPException(status_code=403, detail="Not allowed.")

    raw_path = str(row.get("proof_attachment_url") or "").strip()
    if not raw_path:
        raise HTTPException(status_code=404, detail="Proof file not found.")
    p = Path(raw_path).resolve()
    proof_dir = Path(PAYMENT_PROOF_UPLOAD_DIR).resolve()
    if not str(p).startswith(str(proof_dir)):
        raise HTTPException(status_code=404, detail="Proof file not found.")
    if not p.exists() or not p.is_file():
        raise HTTPException(status_code=404, detail="Proof file not found.")
    return FileResponse(path=str(p), filename=p.name, media_type="application/octet-stream")


@router.post("/payment-requests/{request_id}/cancel")
async def cancel_payment_request(request_id: str, user: dict = Depends(get_current_user)):
    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    row = db.get_billing_payment_request(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Payment request not found.")
    if row.get("user_id") != user_id:
        raise HTTPException(status_code=403, detail="Not allowed.")

    status = str(row.get("status") or "")
    cancellable = {"awaiting_payment", "proof_submitted", "under_review"}
    if status not in cancellable:
        raise HTTPException(status_code=400, detail=f"Cannot cancel request in status '{status}'.")

    updated = db.set_billing_payment_request_status(
        request_id,
        status="canceled",
        canceled_at=_utcnow(),
    )
    db.add_billing_payment_request_event(
        request_id=request_id,
        actor_user_id=user_id,
        event_type="canceled_by_user",
        details={},
    )
    return {"ok": True, "payment_request": _public_payment_request(updated)}


@router.get("/admin/users")
async def admin_users_billing_overview(
    q: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    org_id = (caller.get("organization_id") or "").strip()
    if not org_id:
        raise HTTPException(status_code=400, detail="Organization context missing for enterprise admin.")

    users = db.get_users_by_org(org_id)
    if q:
        ql = q.strip().lower()
        users = [
            u for u in users
            if ql in str(u.get("username", "")).lower()
            or ql in str(u.get("email", "")).lower()
            or ql in str(u.get("full_name", "")).lower()
        ]

    users = users[:limit]
    items = []
    for u in users:
        uid = u.get("user_id")
        if not uid:
            continue
        sub = db.get_user_subscription(uid)
        quota = db.get_user_billing_quota(uid)
        legal = db.get_user_legal_acceptance(uid, "terms")
        items.append(
            {
                "user_id": uid,
                "username": u.get("username"),
                "email": u.get("email"),
                "full_name": u.get("full_name"),
                "role": u.get("role"),
                "subscription": sub,
                "quota": quota,
                "terms": {
                    "accepted": legal is not None,
                    "version": legal.get("version") if legal else None,
                    "accepted_at": legal.get("accepted_at") if legal else None,
                },
            }
        )

    return {
        "organization_id": org_id,
        "count": len(items),
        "items": items,
    }


@router.get("/admin/payment-requests")
async def admin_payment_requests(
    status: Optional[str] = Query(default=None),
    q: Optional[str] = Query(default=None),
    limit: int = Query(default=200, ge=1, le=2000),
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    _ = caller
    rows = db.list_billing_payment_requests(status=(status or "").strip() or None, q=q, limit=limit)
    return {"count": len(rows), "items": [_public_payment_request(r) for r in rows]}


@router.post("/admin/payment-requests/{request_id}/decision")
async def admin_payment_request_decision(
    request_id: str,
    body: PaymentDecisionBody,
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    decision = (body.decision or "").strip().lower()
    if decision not in ("approve", "reject"):
        raise HTTPException(status_code=400, detail="Decision must be 'approve' or 'reject'.")

    admin_user_id = caller.get("user_id") or caller.get("sub")
    if not admin_user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    row = db.get_billing_payment_request(request_id)
    if not row:
        raise HTTPException(status_code=404, detail="Payment request not found.")

    current_status = str(row.get("status") or "")
    if current_status in ("applied", "canceled"):
        raise HTTPException(status_code=400, detail=f"Cannot decide request in status '{current_status}'.")

    reason = (body.reason or "").strip() or None
    now = _utcnow()
    if decision == "reject":
        updated = db.set_billing_payment_request_status(
            request_id,
            status="rejected",
            review_admin_user_id=admin_user_id,
            review_decision="reject",
            review_reason=reason,
            reviewed_at=now,
        )
        db.add_billing_payment_request_event(
            request_id=request_id,
            actor_user_id=admin_user_id,
            event_type="rejected",
            details={"reason": reason},
        )
        return {"ok": True, "payment_request": _public_payment_request(updated)}

    target_plan = str(row.get("target_plan_code") or "").strip().lower()
    if target_plan not in ("pro", "pro_plus"):
        raise HTTPException(status_code=400, detail=f"Unsupported target plan '{target_plan}'.")
    monthly_limit = int(PLAN_DEFS[target_plan]["monthly_token_limit"])
    db.upsert_user_subscription(
        row["user_id"],
        plan_code=target_plan,
        status="active",
        monthly_token_limit=monthly_limit,
        metadata={
            "source": "payoneer_manual_admin_approval",
            "payment_request_id": request_id,
            "approved_by": admin_user_id,
        },
    )
    updated = db.set_billing_payment_request_status(
        request_id,
        status="applied",
        review_admin_user_id=admin_user_id,
        review_decision="approve",
        review_reason=reason,
        reviewed_at=now,
        applied_at=now,
    )
    db.add_billing_payment_request_event(
        request_id=request_id,
        actor_user_id=admin_user_id,
        event_type="approved_and_applied",
        details={"target_plan_code": target_plan, "reason": reason},
    )
    return {"ok": True, "payment_request": _public_payment_request(updated)}


@router.post("/checkout-link")
async def create_checkout_link(body: CheckoutRequest, user: dict = Depends(get_current_user)):
    plan_code = (body.plan_code or "").strip().lower()
    if plan_code not in ("pro", "pro_plus"):
        raise HTTPException(status_code=400, detail="Checkout is only available for Pro and Pro Plus.")

    if BILLING_PROVIDER == "payoneer_manual" or BILLING_MANUAL_MODE:
        raise HTTPException(
            status_code=400,
            detail=(
                "Payoneer billing is currently verified manually. "
                f"Please contact {BILLING_SUPPORT_EMAIL} to complete payment."
            ),
        )

    user_id = user.get("user_id") or user.get("sub")
    if not user_id:
        raise HTTPException(status_code=401, detail="Invalid token payload.")

    app_user = db.get_user(user_id)
    if not app_user:
        raise HTTPException(status_code=404, detail="User not found.")

    current_sub = db.get_user_subscription(user_id) or {}
    current_plan = str(current_sub.get("plan_code") or "free").strip().lower()
    current_status = str(current_sub.get("status") or "").strip().lower()
    if current_status in ("canceled", "cancelled", "expired", "paused", "past_due"):
        current_plan = "free"

    current_rank = PLAN_RANKS.get(current_plan, 0)
    target_rank = PLAN_RANKS.get(plan_code, 0)
    if target_rank <= current_rank:
        if target_rank == current_rank:
            raise HTTPException(
                status_code=400,
                detail=f"You're already on the {plan_code} plan.",
            )
        raise HTTPException(
            status_code=400,
            detail=(
                "Downgrades are not available via checkout-link. "
                f"Current plan is '{current_plan}', requested '{plan_code}'."
            ),
        )

    raise HTTPException(
        status_code=400,
        detail=(
            "Automatic gateway checkout is disabled. "
            f"Please contact {BILLING_SUPPORT_EMAIL} to complete Payoneer billing."
        ),
    )
