# forge/web/api/routes/auth.py
"""
Authentication routes — Login, Register (with OTP), Forgot Password, Reset Password
Enterprise: portal-separated login, admin create-user

RBAC role values:
    individual        — regular hacker user
    enterprise_staff  — teacher / staff created by enterprise admin
    enterprise_admin  — enterprise administrator
"""
import uuid
import secrets
import random
import os
import bcrypt
import hmac
from datetime import datetime, timedelta

import resend
from fastapi import APIRouter, HTTPException, Request, Depends
from pydantic import BaseModel
from typing import Optional
from jose import jwt
from google.oauth2 import id_token as google_id_token
from google.auth.transport import requests as google_requests

from web.api.dependencies import db
from web.api.config import logger
from web.api.limiter import limiter

router = APIRouter(prefix="/api/auth", tags=["auth"])


# ─── Config ───────────────────────────────────────────────────────────────────

resend.api_key = os.getenv("RESEND_API_KEY")

FRONTEND_URL                = os.getenv("FRONTEND_URL", "http://localhost:3000")
SKIP_EMAIL_VERIFICATION     = os.getenv("SKIP_EMAIL_VERIFICATION", "false").lower() in ("true", "1", "yes")
RESET_TOKEN_TTL_MINUTES     = 30
OTP_TTL_MINUTES             = 5
OTP_MAX_ATTEMPTS            = 3
TERMS_VERSION               = os.getenv("TERMS_VERSION", "v1")

JWT_SECRET    = os.getenv("JWT_SECRET", "change-this-to-a-strong-random-secret")
JWT_ALGORITHM = "HS256"
JWT_TTL_DAYS  = 7

EMAIL_FROM_NAME    = os.getenv("EMAIL_FROM_NAME", "ctfWithAi")
EMAIL_FROM_ADDRESS = os.getenv("EMAIL_FROM_ADDRESS", "account@ctfwithai.com")
EMAIL_FROM         = f"{EMAIL_FROM_NAME} <{EMAIL_FROM_ADDRESS}>"

ENTERPRISE_ROLES = ("enterprise_staff", "enterprise_admin")


def _s(value: str) -> str:
    """Sanitize log values to prevent log injection."""
    return str(value).replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")


# ── Internal API key for Appsmith — add INTERNAL_API_KEY to your .env ─────────
# Generate: python -c "import secrets; print(secrets.token_hex(32))"
# Set the same value in Appsmith Headers as:  X-Internal-Key: <your_value>
INTERNAL_API_KEY = os.getenv("INTERNAL_API_KEY", "change-this-to-a-strong-internal-key")

# Google OAuth2 — Client ID for verifying Google Sign-In tokens
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")


# ─── Password Helpers ─────────────────────────────────────────────────────────

def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(plain: str, hashed: str) -> bool:
    return bcrypt.checkpw(plain.encode("utf-8"), hashed.encode("utf-8"))


# ─── JWT Helpers ──────────────────────────────────────────────────────────────

def create_token(
    user_id: str,
    username: str,
    role: str,
    organization_id: str | None = None,
) -> str:
    now = datetime.utcnow()
    payload = {
        "sub":             user_id,
        "username":        username,
        "role":            role,
        "organization_id": organization_id,
        "iat":             now,
        "jti":             uuid.uuid4().hex,
        "exp":             now + timedelta(days=JWT_TTL_DAYS),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if "sub" in payload and "user_id" not in payload:
            payload["user_id"] = payload["sub"]
        return payload
    except Exception:
        raise HTTPException(status_code=401, detail="Invalid or expired token.")


# ─── Auth Dependencies ────────────────────────────────────────────────────────

def get_current_user(request: Request) -> dict:
    auth_header = request.headers.get("Authorization", "")
    if not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing or invalid authorization header.")
    token = auth_header[7:]
    return decode_token(token)


def require_roles(*allowed_roles: str):
    def _guard(request: Request) -> dict:
        payload = get_current_user(request)
        if payload.get("role") not in allowed_roles:
            raise HTTPException(status_code=403, detail="Access denied.")
        return payload
    return _guard


# ─── Request / Response Models ────────────────────────────────────────────────

class LoginRequest(BaseModel):
    email:    str
    password: str
    portal:   str = "individual"

class RegisterRequest(BaseModel):
    username:  str
    full_name: str
    email:     str
    password:  str
    phone:     Optional[str] = None
    role:      str = "individual"
    terms_accepted: bool = False

class VerifyOTPRequest(BaseModel):
    email: str
    otp:   str

class ForgotPasswordRequest(BaseModel):
    email: str

class ResetPasswordRequest(BaseModel):
    token:        str
    new_password: str

class EnterpriseUserCreateRequest(BaseModel):
    first_name: str
    last_name:  str = ""
    email:      str
    password:   str

# ── NEW ───────────────────────────────────────────────────────────────────────
class EnterpriseAdminCreateRequest(BaseModel):
    organization_name: str
    email:             str
    password:          str

class EnterpriseStaffUpdateRequest(BaseModel):
    first_name: Optional[str] = None
    last_name:  Optional[str] = None
    email:      Optional[str] = None
    password:   Optional[str] = None


# ─── Email Helpers ────────────────────────────────────────────────────────────

def _send_otp_email(to_email: str, otp: str, username: str) -> None:
    html = f"""
<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#000;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#000;padding:40px 0;">
    <tr><td align="center">
      <table width="420" cellpadding="0" cellspacing="0"
             style="background:#0a0a0a;border:1px solid #1f1f1f;border-radius:16px;padding:36px 32px;">
        <tr>
          <td align="center" style="padding-bottom:24px;">
            <h1 style="color:#fff;font-size:20px;font-weight:700;margin:12px 0 4px;">ctfWithAi</h1>
            <p style="color:#555;font-size:13px;margin:0;">Verify your email address</p>
          </td>
        </tr>
        <tr>
          <td style="color:#888;font-size:13px;line-height:1.7;padding-bottom:24px;">
            <p style="margin:0;">Hi <strong style="color:#fff;">{username}</strong>, thanks for signing up!
            Enter the code below to verify your email and activate your account.</p>
          </td>
        </tr>
        <tr>
          <td align="center" style="padding-bottom:24px;">
            <div style="display:inline-block;background:#111;border:2px solid #ff7300;
                        border-radius:12px;padding:18px 40px;">
              <span style="font-size:36px;font-weight:900;letter-spacing:12px;color:#ff7300;font-family:monospace;">
                {otp}
              </span>
            </div>
            <p style="color:#555;font-size:11px;margin:10px 0 0;">
              Expires in <strong style="color:#fff;">{OTP_TTL_MINUTES} minutes</strong>.
              You have <strong style="color:#fff;">{OTP_MAX_ATTEMPTS} attempts</strong>.
            </p>
          </td>
        </tr>
        <tr>
          <td style="border-top:1px solid #1a1a1a;padding-top:20px;">
            <p style="color:#444;font-size:11px;line-height:1.6;margin:0;text-align:center;">
              If you didn't create a ctfWithAi account, you can safely ignore this email.
            </p>
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>""".strip()

    try:
        resend.Emails.send({
            "from":    EMAIL_FROM,
            "to":      to_email,
            "subject": f"{otp} is your ctfWithAi verification code",
            "html":    html,
        })
    except Exception as e:
        logger.error(f"OTP email failed for {to_email}: {e}")
        raise RuntimeError("Failed to send verification email. Please try again.")


def _send_reset_email(to_email: str, reset_link: str) -> None:
    html = f"""
<!DOCTYPE html>
<html>
<body style="margin:0;padding:0;background:#000;font-family:Arial,sans-serif;">
  <table width="100%" cellpadding="0" cellspacing="0" style="background:#000;padding:40px 0;">
    <tr><td align="center">
      <table width="420" cellpadding="0" cellspacing="0"
             style="background:#0a0a0a;border:1px solid #1f1f1f;border-radius:16px;padding:36px 32px;">
        <tr>
          <td align="center" style="padding-bottom:24px;">
            <h1 style="color:#fff;font-size:20px;font-weight:700;margin:12px 0 4px;">ctfWithAi</h1>
            <p style="color:#555;font-size:13px;margin:0;">Password Reset Request</p>
          </td>
        </tr>
        <tr>
          <td style="color:#888;font-size:13px;line-height:1.7;padding-bottom:28px;">
            <p style="margin:0 0 12px;">We received a request to reset the password for
            <span style="color:#ff7300;">{to_email}</span>.</p>
            <p style="margin:0;">This link is valid for
            <strong style="color:#fff;">{RESET_TOKEN_TTL_MINUTES} minutes</strong>.</p>
          </td>
        </tr>
        <tr>
          <td align="center" style="padding-bottom:28px;">
            <a href="{reset_link}" style="display:inline-block;padding:12px 32px;background:#ff7300;
               color:#fff;font-size:14px;font-weight:700;border-radius:10px;text-decoration:none;">
              Reset Password
            </a>
          </td>
        </tr>
        <tr>
          <td style="padding-bottom:20px;">
            <p style="color:#444;font-size:11px;line-height:1.6;margin:0;text-align:center;">
              Button not working? Copy this link:<br>
              <span style="color:#ff7300;word-break:break-all;">{reset_link}</span>
            </p>
          </td>
        </tr>
        <tr>
          <td style="border-top:1px solid #1a1a1a;padding-top:20px;">
            <p style="color:#444;font-size:11px;line-height:1.6;margin:0;text-align:center;">
              If you didn't request this, you can safely ignore this email.
            </p>
          </td>
        </tr>
      </table>
    </td></tr>
  </table>
</body>
</html>""".strip()

    try:
        resend.Emails.send({
            "from":    EMAIL_FROM,
            "to":      to_email,
            "subject": "ctfWithAi — Password Reset Request",
            "html":    html,
        })
    except Exception as e:
        logger.error(f"Reset email failed for {to_email}: {e}")
        raise RuntimeError("Failed to send email. Please try again later.")


# ─── Login ────────────────────────────────────────────────────────────────────

@router.post("/login")
@limiter.limit("5/minute")
async def login(request: Request, body: LoginRequest):
    email = body.email.strip().lower()
    portal = body.portal.strip().lower()

    user = db.get_user_by_email(email)

    if not user or not verify_password(body.password, user.get("password", "")):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    user_id         = user.get("user_id")
    username        = user.get("username", "User")
    role            = user.get("role", "individual")
    organization_id = user.get("organization_id")

    if portal == "enterprise":
        if role not in ENTERPRISE_ROLES:
            raise HTTPException(status_code=403, detail="This account does not have enterprise access.")
    else:
        if role in ENTERPRISE_ROLES:
            raise HTTPException(status_code=403, detail="Please use the enterprise login page.")

    token = create_token(user_id, username, role, organization_id)
    logger.info(f"User logged in: {_s(user_id)} (role={_s(role)})")

    if role == "enterprise_admin":
        redirect_url = "/enterprise/admin/dashboard"
    elif role == "enterprise_staff":
        redirect_url = "/enterprise/portal"
    else:
        redirect_url = "/dashboard"

    return {
        "token":        token,
        "userId":       user_id,
        "username":     username,
        "role":         role,
        "redirect_url": redirect_url,
        "message":      "Login successful"
    }


# ─── Register — Step 1 ───────────────────────────────────────────────────────

@router.post("/register")
@limiter.limit("5/minute")
async def register(request: Request, body: RegisterRequest):
    email    = body.email.strip().lower()
    username = body.username.strip()

    if not body.terms_accepted:
        raise HTTPException(status_code=400, detail="You must accept the Terms and Conditions.")

    if db.get_user_by_email(email):
        raise HTTPException(status_code=400, detail="Email already in use")
    if db.get_user_by_username(username):
        raise HTTPException(status_code=400, detail="Username already taken")
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    hashed_password = hash_password(body.password)

    if SKIP_EMAIL_VERIFICATION:
        user_id = f"user_{uuid.uuid4().hex[:12]}"
        role    = "individual"

        user_data = {
            "user_id":             user_id,
            "username":            username,
            "full_name":           body.full_name.strip(),
            "email":               email,
            "phone":               body.phone.strip() if body.phone else None,
            "password":            hashed_password,
            "role":                role,
            "total_points":        0,
            "machines_solved":     0,
            "campaigns_completed": 0,
        }

        try:
            db.create_user(user_data)
            db.upsert_user_legal_acceptance(
                user_id=user_id,
                doc_type="terms",
                version=TERMS_VERSION,
                source="register",
            )
            logger.info(f"New user created (email verification skipped): {user_id} ({email})")
        except Exception as e:
            logger.error(f"Failed to create user {user_id}: {e}")
            raise HTTPException(status_code=400, detail="Registration failed. Please try again.")

        token = create_token(user_id, username, role)
        return {
            "token":    token,
            "userId":   user_id,
            "username": username,
            "role":     role,
            "message":  "Account created successfully!",
            "verified": True,
            "terms_version": TERMS_VERSION,
        }

    otp        = str(secrets.randbelow(9000) + 1000)
    expires_at = datetime.utcnow() + timedelta(minutes=OTP_TTL_MINUTES)

    db.create_pending_registration({
        "username":   username,
        "full_name":  body.full_name.strip(),
        "email":      email,
        "phone":      body.phone.strip() if body.phone else None,
        "password":   hashed_password,
        "role":       "individual",
        "otp":        otp,
        "expires_at": expires_at,
    })

    try:
        _send_otp_email(email, otp, username)
        logger.info(f"OTP sent to: {email}")
    except RuntimeError as e:
        raise HTTPException(status_code=500, detail=str(e))

    return {
        "message": "OTP sent to your email. Please verify to complete registration.",
        "email":   email,
    }


# ─── Register — Step 2 ───────────────────────────────────────────────────────

@router.post("/register/verify")
@limiter.limit("5/minute")
async def verify_otp(request: Request, body: VerifyOTPRequest):
    email = body.email.strip().lower()
    otp   = body.otp.strip()

    pending = db.get_pending_registration(email)

    if not pending:
        raise HTTPException(status_code=400, detail="No pending registration found. Please sign up again.")

    if datetime.utcnow() > pending["expires_at"]:
        db.delete_pending_registration(email)
        raise HTTPException(status_code=400, detail="OTP has expired. Please sign up again to get a new code.")

    if pending["attempts"] >= OTP_MAX_ATTEMPTS:
        db.delete_pending_registration(email)
        raise HTTPException(status_code=400, detail="Too many wrong attempts. Please sign up again.")

    if not hmac.compare_digest(otp, pending["otp"]):
        new_attempts = db.increment_otp_attempts(email)
        remaining    = OTP_MAX_ATTEMPTS - new_attempts
        if remaining <= 0:
            db.delete_pending_registration(email)
            raise HTTPException(status_code=400, detail="Too many wrong attempts. Please sign up again.")
        raise HTTPException(status_code=400,
            detail=f"Incorrect OTP. {remaining} attempt{'s' if remaining != 1 else ''} remaining.")

    user_id  = f"user_{uuid.uuid4().hex[:12]}"
    username = pending["username"]
    role     = "individual"

    user_data = {
        "user_id":             user_id,
        "username":            username,
        "full_name":           pending.get("full_name", ""),
        "email":               pending["email"],
        "phone":               pending.get("phone", None),
        "password":            pending["password"],
        "role":                role,
        "total_points":        0,
        "machines_solved":     0,
        "campaigns_completed": 0,
    }

    try:
        db.create_user(user_data)
        db.upsert_user_legal_acceptance(
            user_id=user_id,
            doc_type="terms",
            version=TERMS_VERSION,
            source="register",
        )
        logger.info(f"New verified user created: {user_id} ({email})")
    except Exception as e:
        logger.error(f"Failed to create user {user_id}: {e}")
        raise HTTPException(status_code=400, detail="Registration failed. Please try again.")

    db.delete_pending_registration(email)
    token = create_token(user_id, username, role)

    return {
        "token":    token,
        "userId":   user_id,
        "username": username,
        "role":     role,
        "message":  "Account verified and created successfully!",
        "terms_version": TERMS_VERSION,
    }


# ─── Forgot Password ──────────────────────────────────────────────────────────

@router.post("/forgot-password")
@limiter.limit("5/minute")
async def forgot_password(request: Request, body: ForgotPasswordRequest):
    email = body.email.strip().lower()
    user  = db.get_user_by_email(email)

    if user and user.get("role", "individual") in ENTERPRISE_ROLES:
        raise HTTPException(status_code=403,
            detail="Password reset is not available for enterprise accounts. Contact your administrator.")

    if user:
        token      = secrets.token_urlsafe(48)
        expires_at = datetime.utcnow() + timedelta(minutes=RESET_TOKEN_TTL_MINUTES)
        db.save_reset_token(token, email, expires_at)
        reset_link = f"{FRONTEND_URL}/reset-password?token={token}"
        try:
            _send_reset_email(email, reset_link)
            logger.info(f"Password reset email sent to: {_s(email)}")
        except RuntimeError as e:
            raise HTTPException(status_code=500, detail=str(e))
    else:
        logger.info(f"Password reset for unregistered email: {_s(email)}")

    return {"message": "If that email is registered, a reset link has been sent."}


# ─── Reset Password ───────────────────────────────────────────────────────────

@router.post("/reset-password")
@limiter.limit("5/minute")
async def reset_password(request: Request, body: ResetPasswordRequest):
    token = body.token.strip()

    if not token:
        raise HTTPException(status_code=400, detail="Reset token is required.")
    if not body.new_password or len(body.new_password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    record = db.get_reset_token(token)

    if not record:
        raise HTTPException(status_code=400, detail="This reset link is invalid or has already been used.")

    if datetime.utcnow() > record["expires_at"]:
        db.delete_reset_token(token)
        raise HTTPException(status_code=400, detail="This reset link has expired. Please request a new one.")

    email = record["email"]
    user  = db.get_user_by_email(email)

    if not user:
        db.delete_reset_token(token)
        raise HTTPException(status_code=404, detail="Account not found.")

    if user.get("role", "individual") in ENTERPRISE_ROLES:
        db.delete_reset_token(token)
        raise HTTPException(status_code=403,
            detail="Password reset is not available for enterprise accounts. Contact your administrator.")

    user_id = user.get("user_id")

    try:
        db.update_user(user_id, {"password": hash_password(body.new_password)})
        logger.info(f"Password reset for user: {user_id}")
    except Exception as e:
        logger.error(f"Failed to update password for {user_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update password. Please try again.")

    db.delete_reset_token(token)
    return {"message": "Password updated successfully. You can now sign in."}


# ─── Enterprise: Admin creates staff/teacher account ─────────────────────────

@router.post("/enterprise/create-user")
async def enterprise_create_user(
    body: EnterpriseUserCreateRequest,
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    email    = body.email.strip().lower()
    username = email.split("@")[0]

    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
    if db.get_user_by_email(email):
        raise HTTPException(status_code=400, detail="Email already in use.")
    if db.get_user_by_username(username):
        username = f"{username}_{uuid.uuid4().hex[:4]}"

    full_name = ""

    user_id = f"user_{uuid.uuid4().hex[:12]}"
    hashed  = hash_password(body.password)
    org_id  = caller.get("organization_id")

    user_data = {
        "user_id":         user_id,
        "username":        username,
        "full_name":       full_name,
        "email":           email,
        "password":        hashed,
        "role":            "enterprise_staff",
        "organization_id": org_id,
    }

    try:
        db.create_enterprise_user(user_data)
        logger.info(f"Enterprise staff created: {user_id} by admin {caller.get('sub')}")
    except Exception as e:
        logger.error(f"Failed to create enterprise user: {e}")
        raise HTTPException(status_code=400, detail="Failed to create account. Please try again.")

    return {
        "userId":   user_id,
        "username": username,
        "email":    email,
        "role":     "enterprise_staff",
        "message":  "Staff account created successfully."
    }


# ─── NEW: Internal endpoint — ctfwithai team creates enterprise org + admin ───
# Called ONLY via Appsmith by you. Protected by X-Internal-Key header.
# Add INTERNAL_API_KEY=<your_secret> to your .env file.
# Set the same value in Appsmith Headers: X-Internal-Key → <your_secret>

@router.post("/enterprise/create-admin")
async def create_enterprise_admin(request: Request, body: EnterpriseAdminCreateRequest):
    """
    Creates a new organization + enterprise_admin account in one call.
    Protected by a secret API key (X-Internal-Key header), NOT a JWT.
    This is the Tier 1 endpoint — bootstraps a new enterprise client.
    """

    # ── Verify internal API key ───────────────────────────────────────────────
    provided_key = request.headers.get("X-Internal-Key", "")
    if not provided_key or provided_key != INTERNAL_API_KEY:
        raise HTTPException(status_code=403, detail="Access denied.")

    # ── Validate inputs ───────────────────────────────────────────────────────
    if not body.organization_name.strip():
        raise HTTPException(status_code=400, detail="Organization name is required.")
    if len(body.password) < 8:
        raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")

    email = body.email.strip().lower()

    if db.get_user_by_email(email):
        raise HTTPException(status_code=400, detail="Email already in use.")

    username = email.split("@")[0]
    if db.get_user_by_username(username):
        username = f"{username}_{uuid.uuid4().hex[:4]}"

    full_name = ""

    # ── Step 1: Create the organization ──────────────────────────────────────
    org_id = f"org_{uuid.uuid4().hex[:12]}"
    try:
        db.create_organization({
            "organization_id": org_id,
            "name":            body.organization_name.strip(),
        })
        logger.info(f"Organization created: {org_id} ({body.organization_name.strip()})")
    except Exception as e:
        logger.error(f"Failed to create organization: {e}")
        raise HTTPException(status_code=400, detail="Failed to create organization. Please try again.")

    # ── Step 2: Create the enterprise_admin user linked to that org ───────────
    user_id = f"user_{uuid.uuid4().hex[:12]}"
    hashed  = hash_password(body.password)

    user_data = {
        "user_id":         user_id,
        "username":        username,
        "full_name":       full_name,
        "email":           email,
        "password":        hashed,
        "role":            "enterprise_admin",
        "organization_id": org_id,
    }

    try:
        db.create_enterprise_user(user_data)
        logger.info(f"Enterprise admin created: {user_id} for org {org_id}")
    except Exception as e:
        logger.error(f"Failed to create enterprise admin: {e}")
        raise HTTPException(status_code=400, detail="Failed to create admin account. Please try again.")

    return {
        "organizationId":   org_id,
        "organizationName": body.organization_name.strip(),
        "userId":           user_id,
        "username":         username,
        "email":            email,
        "role":             "enterprise_admin",
        "message":          "Enterprise organization and admin account created successfully."
    }


# ─── Enterprise: Admin lists staff accounts ───────────────────────────────────

@router.get("/enterprise/staff")
async def list_enterprise_staff(
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    """
    Returns all staff accounts created under the admin's organization.
    """
    org_id = caller.get("organization_id")
    if not org_id:
        raise HTTPException(status_code=400, detail="No organization linked to this admin account.")

    staff = db.get_staff_by_organization(org_id)
    return {"staff": staff, "count": len(staff)}


# ─── Enterprise: Admin updates a staff account ────────────────────────────────

@router.put("/enterprise/staff/{user_id}")
async def update_enterprise_staff(
    user_id: str,
    body: EnterpriseStaffUpdateRequest,
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    """
    Allows the admin to update a staff account's name, email, or password.
    Validates that the target user belongs to the same organization.
    """
    org_id = caller.get("organization_id")
    if not org_id:
        raise HTTPException(status_code=400, detail="No organization linked to this admin account.")

    # Verify the target user exists and belongs to the same org
    target = db.get_user(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Staff account not found.")
    if target.get("organization_id") != org_id:
        raise HTTPException(status_code=403, detail="This user does not belong to your organization.")
    if target.get("role") != "enterprise_staff":
        raise HTTPException(status_code=403, detail="You can only edit staff accounts.")

    update_fields = {}

    if body.first_name is not None or body.last_name is not None:
        first = body.first_name.strip() if body.first_name else ""
        last  = body.last_name.strip() if body.last_name else ""
        update_fields["full_name"] = f"{first} {last}".strip()

    if body.email is not None:
        new_email = body.email.strip().lower()
        if new_email != target.get("email"):
            existing = db.get_user_by_email(new_email)
            if existing:
                raise HTTPException(status_code=400, detail="Email already in use.")
            update_fields["email"] = new_email

    if body.password is not None:
        if len(body.password) < 8:
            raise HTTPException(status_code=400, detail="Password must be at least 8 characters.")
        update_fields["password"] = hash_password(body.password)

    if not update_fields:
        raise HTTPException(status_code=400, detail="No fields to update.")

    try:
        db.update_user(user_id, update_fields)
        logger.info(f"Staff {user_id} updated by admin {caller.get('sub')}: {list(update_fields.keys())}")
    except Exception as e:
        logger.error(f"Failed to update staff {user_id}: {e}")
        raise HTTPException(status_code=500, detail="Failed to update account. Please try again.")

    return {"message": "Staff account updated successfully.", "updated_fields": list(update_fields.keys())}



# ─── Teacher Settings (Admin manages) ─────────────────────────────────────────

class UpdateTeacherSettingsRequest(BaseModel):
    max_students: Optional[int] = None
    csv_uploaded: Optional[bool] = None

@router.get("/enterprise/staff/{user_id}/settings")
async def get_teacher_settings(
    user_id: str,
    request: Request,
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    """Admin views a teacher's settings (CSV limit, upload status)."""
    admin = db.get_user(caller['user_id'])
    if not admin or not admin.get('organization_id'):
        raise HTTPException(status_code=400, detail="No organization linked.")

    target = db.get_user(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Staff not found.")
    if target.get('organization_id') != admin.get('organization_id'):
        raise HTTPException(status_code=403, detail="Not in your organization.")
    if target.get('role') != 'enterprise_staff':
        raise HTTPException(status_code=400, detail="User is not staff.")

    settings = db.get_teacher_settings(user_id)
    student_count = db.get_teacher_student_count(user_id)
    settings['current_student_count'] = student_count
    return settings


@router.put("/enterprise/staff/{user_id}/settings")
async def update_teacher_settings(
    user_id: str,
    body: UpdateTeacherSettingsRequest,
    request: Request,
    caller: dict = Depends(require_roles("enterprise_admin")),
):
    """Admin updates a teacher's settings (e.g. increase CSV limit, reset upload flag)."""
    admin = db.get_user(caller['user_id'])
    if not admin or not admin.get('organization_id'):
        raise HTTPException(status_code=400, detail="No organization linked.")

    target = db.get_user(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="Staff not found.")
    if target.get('organization_id') != admin.get('organization_id'):
        raise HTTPException(status_code=403, detail="Not in your organization.")
    if target.get('role') != 'enterprise_staff':
        raise HTTPException(status_code=400, detail="User is not staff.")

    update = {}
    if body.max_students is not None:
        if body.max_students < 1 or body.max_students > 500:
            raise HTTPException(status_code=400, detail="max_students must be 1-500.")
        update['max_students'] = body.max_students
    if body.csv_uploaded is not None:
        update['csv_uploaded'] = body.csv_uploaded

    if not update:
        raise HTTPException(status_code=400, detail="No settings to update.")

    db.update_teacher_settings(user_id, update, admin_id=caller['user_id'])
    logger.info(f"Admin {caller['user_id']} updated teacher {user_id} settings: {update}")
    return {"message": "Teacher settings updated.", "updated": update}


# ─── Google OAuth2: "Continue with Google" ────────────────────────────────────

class GoogleAuthRequest(BaseModel):
    credential: str          # The Google ID token from the frontend


@router.post("/google")
@limiter.limit("10/minute")
async def google_auth(request: Request, body: GoogleAuthRequest):
    """
    Authenticate via Google Sign-In.

    Flow:
      1. Frontend sends the Google ID token (credential).
      2. Backend verifies it against Google's public keys.
      3. If the user exists (by email) → log them in (issue our JWT).
      4. If new → auto-create account, accept terms, issue JWT.

    This endpoint works for BOTH login and registration.
    Enterprise accounts are excluded — Google sign-in is individual only.
    """
    if not GOOGLE_CLIENT_ID:
        logger.error("Google OAuth attempted but GOOGLE_CLIENT_ID is not set")
        raise HTTPException(status_code=500, detail="Google sign-in is not configured.")

    # ── Step 1: Verify the Google ID token ────────────────────────────────────
    try:
        idinfo = google_id_token.verify_oauth2_token(
            body.credential,
            google_requests.Request(),
            GOOGLE_CLIENT_ID,
        )
    except ValueError as e:
        logger.warning(f"Google token verification failed: {e}")
        raise HTTPException(status_code=401, detail="Invalid Google token. Please try again.")

    # ── Step 2: Extract user info ─────────────────────────────────────────────
    google_email   = idinfo.get("email", "").strip().lower()
    google_name    = idinfo.get("name", "").strip()
    email_verified = idinfo.get("email_verified", False)

    if not google_email:
        raise HTTPException(status_code=400, detail="Google account has no email address.")
    if not email_verified:
        raise HTTPException(status_code=400, detail="Google email is not verified.")

    # ── Step 3: Check if user already exists ──────────────────────────────────
    user = db.get_user_by_email(google_email)

    if user:
        # Existing user — check for enterprise block
        role = user.get("role", "individual")
        if role in ENTERPRISE_ROLES:
            raise HTTPException(
                status_code=403,
                detail="Enterprise accounts cannot use Google sign-in. Please use the enterprise login page."
            )

        user_id         = user.get("user_id")
        username        = user.get("username", "User")
        organization_id = user.get("organization_id")

        token = create_token(user_id, username, role, organization_id)
        logger.info(f"Google login for existing user: {user_id} ({google_email})")

        return {
            "token":        token,
            "userId":       user_id,
            "username":     username,
            "role":         role,
            "redirect_url": "/dashboard",
            "message":      "Login successful",
            "is_new_user":  False,
        }

    # ── Step 4: Auto-create new account ───────────────────────────────────────
    user_id  = f"user_{uuid.uuid4().hex[:12]}"
    role     = "individual"

    # Generate username from email prefix, avoid collisions
    base_username = google_email.split("@")[0].replace(".", "").replace("+", "")[:20]
    username = base_username
    if db.get_user_by_username(username):
        username = f"{base_username}_{uuid.uuid4().hex[:4]}"

    # Google users get a random unusable password hash (they sign in via Google)
    random_password_hash = hash_password(secrets.token_hex(32))

    user_data = {
        "user_id":             user_id,
        "username":            username,
        "full_name":           google_name or base_username,
        "email":               google_email,
        "phone":               None,
        "password":            random_password_hash,
        "role":                role,
        "total_points":        0,
        "machines_solved":     0,
        "campaigns_completed": 0,
    }

    try:
        db.create_user(user_data)
        db.upsert_user_legal_acceptance(
            user_id=user_id,
            doc_type="terms",
            version=TERMS_VERSION,
            source="google_oauth",
        )
        logger.info(f"New Google user created: {user_id} ({google_email})")
    except Exception as e:
        logger.error(f"Failed to create Google user {user_id}: {e}")
        raise HTTPException(status_code=400, detail="Account creation failed. Please try again.")

    token = create_token(user_id, username, role)

    return {
        "token":        token,
        "userId":       user_id,
        "username":     username,
        "role":         role,
        "redirect_url": "/dashboard",
        "message":      "Account created successfully!",
        "is_new_user":  True,
    }
